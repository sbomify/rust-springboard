//! The persistent work queue: restarts, the scheduled refresh, and the admin API.

mod common;

use std::time::Duration;

use common::{cyclonedx, eventually, publish, publish_metadata, spring_boot_jar, start};
use rusty_springboard::admin::{self, BackfillResult};
use rusty_springboard::config::Settings;
use rusty_springboard::jobs::{self, NewJob, QueueStatus};
use rusty_springboard::maven::MavenRepository;
use rusty_springboard::purl::MavenCoordinates;
use rusty_springboard::resolver::{RefreshCounts, Resolver};
use rusty_springboard::store::{Store, now};
use url::Url;
use wiremock::MockServer;

fn jar_path(version: &str) -> String {
    format!("com/example/demo/{version}/demo-{version}.jar")
}

fn key(version: &str) -> String {
    format!("maven:com.example:demo:{version}::jar")
}

async fn publish_demo(repo: &MockServer, version: &str) {
    let sbom = cyclonedx("com.example", "demo", version);
    publish(
        repo,
        &jar_path(version),
        spring_boot_jar(Some(&sbom)),
        true,
        Duration::ZERO,
    )
    .await;
}

async fn stored(store: &Store, key: String) -> bool {
    store
        .call(move |s| s.release_of_component(&key))
        .await
        .unwrap()
        .is_some()
}

async fn queue_total(store: &Store) -> u64 {
    store.call(|s| s.queue_status(now())).await.unwrap().total
}

async fn requests_to(repo: &MockServer, path: &str) -> usize {
    let path = format!("/maven2/{path}");
    repo.received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == path)
        .count()
}

#[tokio::test]
async fn restart_resumes_leased_jobs() {
    let repo = MockServer::start().await;
    publish_demo(&repo, "1.0.0").await;
    let dir = tempfile::tempdir().unwrap();
    let (db, sboms) = (dir.path().join("springboard.duckdb"), dir.path().join("sboms"));

    // A server queues a backfill job, claims it, and dies before finishing it.
    {
        let store = Store::open(&db, &sboms).unwrap();
        let job = NewJob::archive(MavenCoordinates::parse("pkg:maven/com.example/demo@1.0.0").unwrap());
        assert_eq!(store.enqueue(&[job], jobs::PRIORITY_BACKFILL, None).unwrap(), 1);
        let claimed = store.claim(now(), jobs::LEASE).unwrap().unwrap();
        assert_eq!(claimed.key, key("1.0.0"));
        assert_eq!(store.queue_status(now()).unwrap().running, 1);
    }

    // The next start resumes it at once, without waiting for the lease to lapse.
    let settings = Settings {
        maven_repository_url: Some(Url::parse(&format!("{}/maven2/", repo.uri())).unwrap()),
        ..Settings::default()
    };
    let client = reqwest::Client::new();
    let maven = MavenRepository::new(
        settings.maven_repository_url.clone().unwrap(),
        client.clone(),
        settings.max_archive_bytes,
    );
    let store = Store::open(&db, &sboms).unwrap();
    let resolver = Resolver::new(store.clone(), Some(maven), client, &settings);
    resolver.spawn_worker().await.unwrap();
    eventually("the resumed job", || stored(&store, key("1.0.0"))).await;
    eventually("an empty queue", || async { queue_total(&store).await == 0 }).await;
}

#[tokio::test]
async fn refresh_queues_versions_not_stored_yet() {
    let repo = MockServer::start().await;
    for version in ["1.0.0", "1.1.0"] {
        publish_demo(&repo, version).await;
    }
    // 1.2.0 is listed but not published; snapshots are never queued.
    publish_metadata(
        &repo,
        "com.example",
        "demo",
        &["1.0.0", "1.1.0", "1.2.0", "1.3.0-SNAPSHOT"],
    )
    .await;
    let server = start(Some(&repo), |_| {}).await;
    let store = server.resolver.store().clone();

    let coords = MavenCoordinates::parse("pkg:maven/com.example/demo@1.0.0").unwrap();
    assert!(server.resolver.release(&coords).await.unwrap().is_some());
    let fetched_before = requests_to(&repo, &jar_path("1.0.0")).await;

    let counts = server.resolver.enqueue_refresh(false, None).await.unwrap();
    assert_eq!(
        counts,
        RefreshCounts {
            products: 1,
            archives: 0
        }
    );
    eventually("the new version", || stored(&store, key("1.1.0"))).await;
    eventually("an empty queue", || async { queue_total(&store).await == 0 }).await;

    // The stored version wasn't fetched again; the unpublished one is remembered as missing.
    assert_eq!(requests_to(&repo, &jar_path("1.0.0")).await, fetched_before);
    assert!(store.call(|s| s.missing_since(&key("1.2.0"), 0)).await.unwrap());
    assert!(!stored(&store, key("1.3.0-SNAPSHOT")).await);
    assert_eq!(requests_to(&repo, &jar_path("1.3.0-SNAPSHOT")).await, 0);

    // `--existing` also queues the stored archives to be resolved again.
    let counts = server.resolver.enqueue_refresh(true, None).await.unwrap();
    assert_eq!(
        counts,
        RefreshCounts {
            products: 1,
            archives: 2
        }
    );
    eventually("the re-resolve", || async {
        requests_to(&repo, &jar_path("1.0.0")).await > fetched_before
    })
    .await;
}

#[tokio::test]
async fn scheduled_refresh_starts_the_clock_then_runs_when_due() {
    let server = start(None, |_| {}).await;
    let hour = Duration::from_secs(3600);
    assert_eq!(server.resolver.refresh_if_due(hour).await.unwrap(), None);
    assert_eq!(server.resolver.refresh_if_due(hour).await.unwrap(), None);
    // Due once the interval has passed (here: none at all).
    assert!(server.resolver.refresh_if_due(Duration::ZERO).await.unwrap().is_some());
}

#[tokio::test]
async fn admin_api_backfills_and_reports_the_queue() {
    let repo = MockServer::start().await;
    for version in ["1.0.0", "2.0.0"] {
        publish_demo(&repo, version).await;
    }
    publish_metadata(&repo, "com.example", "demo", &["2.0.0"]).await;
    let server = start(Some(&repo), |_| {}).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(admin::serve(listener, admin::router(server.resolver.clone())));
    let http = reqwest::Client::new();

    let result: BackfillResult = http
        .post(format!("{base}/queue/backfill"))
        .body(
            "# a release, and every version of the product\n\
             pkg:maven/com.example/demo@1.0.0\n\
             pkg:maven/com.example/demo\n\
             pkg:npm/left-pad@1.0.0\n",
        )
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .map(|b| serde_json::from_slice(&b).unwrap())
        .unwrap();
    assert_eq!((result.queued, result.skipped, result.invalid_count), (2, 0, 1));
    assert_eq!(result.invalid[0].line, 4);

    let store = server.resolver.store().clone();
    eventually("the backfilled release", || stored(&store, key("1.0.0"))).await;
    eventually("every listed version", || stored(&store, key("2.0.0"))).await;

    // Each stored jar's signature check runs after it; then the queue is empty.
    eventually("an empty queue", || {
        let (http, base) = (http.clone(), base.clone());
        async move {
            let status: QueueStatus = http
                .get(format!("{base}/queue"))
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .map(|b| serde_json::from_slice(&b).unwrap())
                .unwrap();
            status == QueueStatus::default()
        }
    })
    .await;

    // Stored archives are skipped.
    let again: BackfillResult = http
        .post(format!("{base}/queue/backfill"))
        .body("pkg:maven/com.example/demo@1.0.0")
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .map(|b| serde_json::from_slice(&b).unwrap())
        .unwrap();
    assert_eq!((again.queued, again.skipped), (0, 1));

    let counts: RefreshCounts = http
        .post(format!("{base}/queue/refresh?existing=true&limit=10"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .map(|b| serde_json::from_slice(&b).unwrap())
        .unwrap();
    assert_eq!(counts.products, 1);
    assert_eq!(counts.archives, 2);
}
