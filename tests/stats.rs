//! Statistics: running counters, the timeseries, usage counters, the cache, and the dashboard.

mod common;

use std::time::Duration;

use common::{cyclonedx, eventually, publish, spring_boot_jar, start};
use rusty_springboard::purl::MavenCoordinates;
use serde_json::{Value, json};
use wiremock::MockServer;

async fn stored(repo: &MockServer, server: &common::TestServer, artifact: &str, sbom: Option<Vec<u8>>) {
    publish(
        repo,
        &format!("com/example/{artifact}/1.0.0/{artifact}-1.0.0.jar"),
        spring_boot_jar(sbom.as_deref()),
        true,
        Duration::ZERO,
    )
    .await;
    let coords = MavenCoordinates::parse(&format!("pkg:maven/com.example/{artifact}@1.0.0")).unwrap();
    server.resolver.release(&coords).await.unwrap().unwrap();
}

async fn get_json(server: &common::TestServer, path: &str) -> Value {
    serde_json::from_slice(
        &reqwest::get(format!("{}{path}", server.root))
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap()
}

async fn queue_empty(server: &common::TestServer) {
    let store = server.resolver.store().clone();
    eventually("an empty queue", || {
        let store = store.clone();
        async move {
            store
                .call(|s| s.queue_status(rusty_springboard::store::now()))
                .await
                .unwrap()
                .total
                == 0
        }
    })
    .await;
}

#[tokio::test]
async fn counters_follow_every_save() {
    let repo = MockServer::start().await;
    let server = start(Some(&repo), |s| s.stats_cache = Duration::ZERO).await;
    stored(
        &repo,
        &server,
        "orders",
        Some(cyclonedx("com.example", "orders", "1.0.0")),
    )
    .await;
    stored(&repo, &server, "plain", None).await;
    // Signature checks run after each save, and change the counters again.
    queue_empty(&server).await;

    let stats = get_json(&server, "/stats").await;
    assert_eq!(
        stats["releases"],
        json!({"total_explored": 2, "with_sbom": 1, "without_sbom": 1, "sbom_percentage": 50.0})
    );
    assert_eq!(stats["components"]["with_sbom"], 1);
    assert_eq!(stats["components"]["without_sbom"], 1);
    assert_eq!(stats["sbom_formats"], json!({"CycloneDX/1.6": 1}));
    assert_eq!(stats["sbom_validation"], json!({"valid": 1}));
    assert_eq!(stats["sbom_encodings"], json!({"application/vnd.cyclonedx+json": 1}));
    assert_eq!(stats["signatures"], json!({"not_available": 2}));

    // Storing a release again (a refresh) doesn't count it twice; incremental equals rebuilt.
    let coords = MavenCoordinates::parse("pkg:maven/com.example/orders@1.0.0").unwrap();
    server.resolver.enqueue_refresh(true, None).await.unwrap();
    queue_empty(&server).await;
    let store = server.resolver.store().clone();
    let incremental = store.call(rusty_springboard::store::Store::counters).await.unwrap();
    store
        .call(rusty_springboard::store::Store::rebuild_counters)
        .await
        .unwrap();
    assert_eq!(
        store.call(rusty_springboard::store::Store::counters).await.unwrap(),
        incremental
    );
    assert_eq!(get_json(&server, "/stats").await, stats);
    assert!(server.resolver.release(&coords).await.unwrap().is_some());

    // The timeseries: today, two releases explored, one with an SBOM.
    let series = get_json(&server, "/stats/timeseries").await;
    let days = series.as_array().unwrap();
    assert_eq!(days.len(), 1);
    assert_eq!(days[0]["releases"], json!({"new_explored": 2, "new_with_sbom": 1}));
    assert_eq!(days[0]["sbom_formats"], json!({"CycloneDX/1.6": 1}));
    assert_eq!(days[0]["timestamp"].as_i64().unwrap() % 86_400, 0);

    assert_eq!(get_json(&server, "/stats/invalid-sboms").await, json!([]));
}

#[tokio::test]
async fn usage_is_counted_and_flushed() {
    let repo = MockServer::start().await;
    let server = start(Some(&repo), |s| s.stats_cache = Duration::ZERO).await;
    stored(
        &repo,
        &server,
        "orders",
        Some(cyclonedx("com.example", "orders", "1.0.0")),
    )
    .await;
    let base = server.base();
    for purl in [
        "pkg:maven/com.example/orders@1.0.0",
        "pkg:maven/com.example/orders@1.0.0",
        "pkg:maven/com.example/orders@1.0.0?classifier=exec",
    ] {
        reqwest::get(format!(
            "{base}/productReleases?idType=PURL&idValue={}",
            purl.replace('?', "%3F").replace('=', "%3D")
        ))
        .await
        .unwrap();
    }
    eventually("the usage flush", || async {
        get_json(&server, "/stats/usage").await["total_queries"] == 3
    })
    .await;
    let usage = get_json(&server, "/stats/usage").await;
    assert_eq!(
        usage["top_packages"][0],
        json!({"package": "pkg:maven/com.example/orders@1.0.0", "queries": 3})
    );
    assert_eq!(usage["qualifier_queries"], 1);
    assert_eq!(usage["qualifiers"]["classifier"], json!({"exec": 1}));
    assert_eq!(usage["endpoints"]["/productReleases"], 3);
    assert_eq!(usage["recent"].as_array().unwrap().len(), 3);
    assert_eq!(usage["recent"][0]["has_sbom"], false, "the exec jar isn't stored");
    assert_eq!(usage["recent"][1]["has_sbom"], true);
    assert_eq!(usage["daily_queries"][0]["queries"], 3);
}

#[tokio::test]
async fn responses_are_cached() {
    let repo = MockServer::start().await;
    let server = start(Some(&repo), |s| s.stats_cache = Duration::from_secs(3600)).await;
    let first = get_json(&server, "/stats").await;
    assert_eq!(first["releases"]["total_explored"], 0);
    stored(
        &repo,
        &server,
        "orders",
        Some(cyclonedx("com.example", "orders", "1.0.0")),
    )
    .await;
    assert_eq!(get_json(&server, "/stats").await, first, "served from the cache");
    let resp = reqwest::get(format!("{}/stats", server.root)).await.unwrap();
    assert_eq!(resp.headers()["cache-control"], "public, max-age=60");
}

#[tokio::test]
async fn dashboard_loads_charts_locally() {
    let server = start(None, |_| {}).await;
    let home = reqwest::get(format!("{}/", server.root))
        .await
        .unwrap()
        .text()
        .await
        .unwrap()
        .replace("&#x2f;", "/");
    assert!(home.contains("/static/vendor/chart.umd.min.js"));
    assert!(home.contains("/static/vendor/chartjs-adapter-date-fns.bundle.min.js"));
    assert!(!home.contains("cdn.jsdelivr"));
    assert!(home.contains("fetch(u)"));
    for asset in ["chart.umd.min.js", "chartjs-adapter-date-fns.bundle.min.js"] {
        let resp = reqwest::get(format!("{}/static/vendor/{asset}", server.root))
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "{asset}");
        assert!(resp.text().await.unwrap().contains("Released under the MIT"));
    }
}
