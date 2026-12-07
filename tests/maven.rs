//! Resolving Spring Boot jars from a Maven repository, end to end through the libtea client.

mod common;

use std::time::Duration;

use common::{cyclonedx, publish, sha256_hex, spring_boot_jar, start};
use libtea::{ArtifactType, ChecksumAlgorithm, DownloadOptions, Error, ErrorType, IdentifierType, PageOptions};
use wiremock::MockServer;

const JAR: &str = "com/example/demo/1.0.0/demo-1.0.0.jar";
const PURL: &str = "pkg:maven/com.example/demo@1.0.0";

#[tokio::test]
async fn discovers_and_downloads_the_embedded_sbom() {
    let repo = MockServer::start().await;
    let sbom = cyclonedx("com.example", "demo", "1.0.0");
    let jar = spring_boot_jar(Some(&sbom));
    publish(&repo, JAR, jar.clone(), true, Duration::ZERO).await;
    let server = start(Some(&repo), |_| {}).await;
    let client = server.client();

    let found = client.discover_by_purl(PURL).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].servers[0].root_url, server.root);

    let release = client.get_product_release(found[0].product_release_uuid).await.unwrap();
    assert_eq!(release.release.product_name.as_deref(), Some("com.example:demo"));
    assert_eq!(release.release.version, "1.0.0");
    assert_eq!(release.release.identifiers[0].id_value, PURL);
    assert_eq!(
        release.release.release_date.unwrap().to_string(),
        "2024-06-05T10:00:00Z",
        "releaseDate is the jar's Last-Modified"
    );
    let artifacts = &release.latest_collection.artifacts;
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0].artifact_type, ArtifactType::Bom);
    assert_eq!(artifacts[0].name.as_deref(), Some("application.cdx.json"));
    let format = &artifacts[0].formats[0];
    assert_eq!(format.media_type, "application/vnd.cyclonedx+json");
    assert_eq!(format.url, None, "the server hosts the content");
    assert_eq!(format.checksums[0].value, sha256_hex(&sbom));

    // The component is the jar, with its download and the repository's checksum.
    let component_release = client
        .get_component_release(release.release.components[0].release.unwrap())
        .await
        .unwrap();
    assert_eq!(
        component_release.release.component_name.as_deref(),
        Some("demo-1.0.0.jar")
    );
    let dist = &component_release.release.distributions[0];
    assert_eq!(
        dist.url.as_deref(),
        Some(format!("{}/maven2/{JAR}", repo.uri()).as_str())
    );
    assert_eq!(dist.checksums[0].algorithm, ChecksumAlgorithm::Sha256);
    assert_eq!(dist.checksums[0].value, sha256_hex(&jar));
    assert_eq!(component_release.latest_collection.artifacts, *artifacts);

    // Download through the TEA API, verified against the advertised checksum.
    let dir = tempfile::tempdir().unwrap();
    let sbom_path = dir.path().join("sbom.json");
    let options = DownloadOptions::new().verify(format.checksums.clone());
    client
        .download_artifact_content(artifacts[0].uuid, &sbom_path, &format.media_type, Some(1), &options)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&sbom_path).unwrap(), sbom);

    // Only ranges of the jar crossed the wire, never the whole file.
    let jar_requests: Vec<_> = repo
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.url.path() == format!("/maven2/{JAR}"))
        .collect();
    assert!(jar_requests.iter().all(|r| r.headers.contains_key("range")));
    assert!(jar_requests.len() <= 4, "{} jar requests", jar_requests.len());

    // A second lookup is answered from the store.
    let before = repo.received_requests().await.unwrap().len();
    client.discover_by_purl(PURL).await.unwrap();
    assert_eq!(repo.received_requests().await.unwrap().len(), before);
}

#[tokio::test]
async fn reads_whole_jars_from_repositories_without_range() {
    let repo = MockServer::start().await;
    let sbom = cyclonedx("com.example", "demo", "1.0.0");
    publish(&repo, JAR, spring_boot_jar(Some(&sbom)), false, Duration::ZERO).await;
    let server = start(Some(&repo), |_| {}).await;

    let found = server.client().discover_by_purl(PURL).await.unwrap();
    let collection = server
        .client()
        .get_product_release_collection_latest(found[0].product_release_uuid)
        .await
        .unwrap();
    assert_eq!(collection.artifacts.len(), 1);
}

#[tokio::test]
async fn refuses_whole_jars_over_the_limit() {
    let repo = MockServer::start().await;
    publish(&repo, JAR, spring_boot_jar(Some(b"{}")), false, Duration::ZERO).await;
    let server = start(Some(&repo), |s| s.max_archive_bytes = 1024).await;

    let found = server.client().discover_by_purl(PURL).await.unwrap();
    let release = server
        .client()
        .get_product_release(found[0].product_release_uuid)
        .await
        .unwrap();
    assert_eq!(release.latest_collection.artifacts, []);
}

#[tokio::test]
async fn jar_without_an_sbom_is_a_release_with_no_artifacts() {
    let repo = MockServer::start().await;
    publish(&repo, JAR, spring_boot_jar(None), true, Duration::ZERO).await;
    let server = start(Some(&repo), |_| {}).await;

    let found = server.client().discover_by_purl(PURL).await.unwrap();
    let release = server
        .client()
        .get_product_release(found[0].product_release_uuid)
        .await
        .unwrap();
    assert_eq!(release.release.components.len(), 1);
    assert_eq!(release.latest_collection.artifacts, []);
}

#[tokio::test]
async fn corrupt_jar_is_stored_with_no_artifacts() {
    let repo = MockServer::start().await;
    publish(
        &repo,
        JAR,
        b"this is not a zip file, just some bytes".repeat(10),
        true,
        Duration::ZERO,
    )
    .await;
    let server = start(Some(&repo), |_| {}).await;

    let found = server.client().discover_by_purl(PURL).await.unwrap();
    let release = server
        .client()
        .get_product_release(found[0].product_release_uuid)
        .await
        .unwrap();
    assert_eq!(release.latest_collection.artifacts, []);
}

#[tokio::test]
async fn unknown_release_is_404_and_remembered() {
    let repo = MockServer::start().await;
    let server = start(Some(&repo), |_| {}).await;
    let client = server.client();

    let err = client.discover_by_purl(PURL).await.unwrap_err();
    assert!(
        matches!(
            err,
            Error::NotFound {
                error_type: Some(ErrorType::ObjectUnknown),
                ..
            }
        ),
        "{err:?}"
    );
    let before = repo.received_requests().await.unwrap().len();
    assert!(client.discover_by_purl(PURL).await.is_err());
    assert_eq!(
        repo.received_requests().await.unwrap().len(),
        before,
        "a missing jar is not asked for again"
    );

    // Not Maven, not versioned, not a PURL: nothing to find, and the repository isn't asked.
    for purl in ["pkg:pypi/requests@2.0", "pkg:maven/com.example/demo", "nonsense"] {
        assert!(client.discover_by_purl(purl).await.is_err(), "{purl}");
    }
    assert_eq!(repo.received_requests().await.unwrap().len(), before);
}

#[tokio::test]
async fn slow_resolution_answers_503_then_completes() {
    let repo = MockServer::start().await;
    let sbom = cyclonedx("com.example", "demo", "1.0.0");
    publish(
        &repo,
        JAR,
        spring_boot_jar(Some(&sbom)),
        true,
        Duration::from_millis(300),
    )
    .await;
    let server = start(Some(&repo), |s| s.resolve_wait = Duration::from_millis(50)).await;

    let resp = reqwest::get(format!("{}/discovery?purl={PURL}", server.base()))
        .await
        .unwrap();
    assert_eq!(resp.status(), 503);
    assert_eq!(resp.headers()["retry-after"], "5");

    // The resolution carried on without the client and stored its result.
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Ok(found) = server.client().discover_by_purl(PURL).await {
            assert_eq!(found.len(), 1);
            return;
        }
    }
    panic!("the release was never stored");
}

#[tokio::test]
async fn sheds_lookups_past_the_pending_limit() {
    let repo = MockServer::start().await;
    publish(&repo, JAR, spring_boot_jar(None), true, Duration::from_secs(2)).await;
    let server = start(Some(&repo), |s| {
        s.resolve_wait = Duration::from_millis(50);
        s.max_pending_lookups = 1;
    })
    .await;
    let first = reqwest::get(format!("{}/discovery?purl={PURL}", server.base()))
        .await
        .unwrap();
    assert_eq!(first.status(), 503);
    let other = reqwest::get(format!(
        "{}/discovery?purl=pkg:maven/com.example/other@1",
        server.base()
    ))
    .await
    .unwrap();
    assert_eq!(other.status(), 503);
    assert!(other.text().await.unwrap().contains("too many"));
}

#[tokio::test]
async fn classifier_selects_its_own_component() {
    let repo = MockServer::start().await;
    let sbom = cyclonedx("com.example", "demo", "1.0.0");
    publish(&repo, JAR, spring_boot_jar(None), true, Duration::ZERO).await;
    publish(
        &repo,
        "com/example/demo/1.0.0/demo-1.0.0-exec.jar",
        spring_boot_jar(Some(&sbom)),
        true,
        Duration::ZERO,
    )
    .await;
    let server = start(Some(&repo), |_| {}).await;
    let client = server.client();

    let exec = format!("{PURL}?classifier=exec");
    let components = client
        .search_components(&IdentifierType::Purl, &exec, &PageOptions::new())
        .await
        .unwrap();
    assert_eq!(components.results.len(), 1);
    assert_eq!(components.results[0].name, "demo-1.0.0-exec.jar");

    // The plain jar joins the same product release as a second component.
    let found = client.discover_by_purl(PURL).await.unwrap();
    let release = client.get_product_release(found[0].product_release_uuid).await.unwrap();
    assert_eq!(release.release.components.len(), 2);
    assert_eq!(release.latest_collection.artifacts.len(), 1);
}

#[tokio::test]
async fn discovery_by_tei() {
    let repo = MockServer::start().await;
    publish(
        &repo,
        JAR,
        spring_boot_jar(Some(&cyclonedx("com.example", "demo", "1.0.0"))),
        true,
        Duration::ZERO,
    )
    .await;
    let server = start(Some(&repo), |_| {}).await;

    let tei = libtea::purl_tei("tea.example.com", PURL).unwrap();
    let found = server.client().discover_by_tei(&tei).await.unwrap();
    assert_eq!(
        found[0].product_release_uuid,
        server.client().discover_by_purl(PURL).await.unwrap()[0].product_release_uuid
    );

    // A TEI of another type names nothing here.
    let err = server
        .client()
        .discover_by_tei("tei://tea.example.com/uuid/d4d9f54a-abcf-11ee-ac79-1a52914d44b1")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::NotFound { .. }), "{err:?}");
}
