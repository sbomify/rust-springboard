//! Resolving Spring Boot jars from a Maven repository, end to end through libtea-client.

mod common;

use std::time::Duration;

use common::{cyclonedx, publish, sha256_hex, spring_boot_jar, start};
use libtea_client::{ClientError, FileDownloadOptions};
use libtea_core::enums::{ArtifactType, IdentifierType, TeaErrorCode};
use libtea_core::{ChecksumAlgorithm, IntegrityOutcome, ListParams, Purl, Tei};
use wiremock::MockServer;

const JAR: &str = "com/example/demo/1.0.0/demo-1.0.0.jar";
const PURL: &str = "pkg:maven/com.example/demo@1.0.0";

#[tokio::test]
async fn discovers_and_downloads_the_embedded_sbom() {
    let repo = MockServer::start().await;
    let sbom = cyclonedx("com.example", "demo", "1.0.0");
    let jar = spring_boot_jar(Some(&sbom));
    publish(&repo, JAR, jar.clone(), true, Duration::ZERO).await;
    // This test counts repository requests. A signature check would fetch the whole jar and its
    // `.asc` in the background, at an unpredictable moment; it has its own tests.
    let server = start(Some(&repo), |s| s.signature_verification = false).await;
    let service = server.service();

    let found = service.discover_identifier(None, Some(PURL)).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].servers[0].root_url, server.root);

    let release = service.get_product_release(found[0].product_release).await.unwrap();
    assert_eq!(release.release.product_name.as_deref(), Some("com.example:demo"));
    assert_eq!(release.release.version, "1.0.0");
    assert_eq!(release.release.identifiers.as_ref().unwrap()[0].id_value, PURL);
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
    let checksums = format.checksums.as_deref().unwrap();
    assert_eq!(checksums[0].hex_value(), sha256_hex(&sbom));

    // The component is the jar, with its download and the repository's checksum.
    let component_release = service
        .get_component_release(release.release.components[0].release.unwrap())
        .await
        .unwrap();
    assert_eq!(
        component_release.release.component_name.as_deref(),
        Some("demo-1.0.0.jar")
    );
    let dist = &component_release.release.distributions.as_ref().unwrap()[0];
    assert_eq!(
        dist.url.as_deref(),
        Some(format!("{}/maven2/{JAR}", repo.uri()).as_str())
    );
    let dist_checksums = dist.checksums.as_deref().unwrap();
    assert_eq!(*dist_checksums[0].algorithm(), ChecksumAlgorithm::Sha256);
    assert_eq!(dist_checksums[0].hex_value(), sha256_hex(&jar));
    assert_eq!(component_release.latest_collection.artifacts, *artifacts);

    // Download through the TEA API, verified against the advertised checksum.
    let dir = tempfile::tempdir().unwrap();
    let sbom_path = dir.path().join("sbom.json");
    let downloaded = service
        .download_artifact_to_file(
            artifacts[0].uuid,
            1,
            Some(&format.media_type),
            checksums,
            &sbom_path,
            &FileDownloadOptions::new(),
        )
        .await
        .unwrap();
    assert_eq!(downloaded.download.integrity.outcome, IntegrityOutcome::Verified);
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
    // The archive itself, plus its one nested library jar (local header, then its tail).
    assert!(jar_requests.len() <= 4 + 2, "{} jar requests", jar_requests.len());

    // A second lookup is answered from the store.
    let before = repo.received_requests().await.unwrap().len();
    service.discover_identifier(None, Some(PURL)).await.unwrap();
    assert_eq!(repo.received_requests().await.unwrap().len(), before);
}

#[tokio::test]
async fn reads_whole_jars_from_repositories_without_range() {
    let repo = MockServer::start().await;
    let sbom = cyclonedx("com.example", "demo", "1.0.0");
    publish(&repo, JAR, spring_boot_jar(Some(&sbom)), false, Duration::ZERO).await;
    let server = start(Some(&repo), |_| {}).await;

    let service = server.service();
    let found = service.discover_identifier(None, Some(PURL)).await.unwrap();
    let collection = service
        .get_latest_product_release_collection(found[0].product_release)
        .await
        .unwrap();
    assert_eq!(collection.artifacts.len(), 1);
}

#[tokio::test]
async fn refuses_whole_jars_over_the_limit() {
    let repo = MockServer::start().await;
    publish(&repo, JAR, spring_boot_jar(Some(b"{}")), false, Duration::ZERO).await;
    let server = start(Some(&repo), |s| s.max_archive_bytes = 1024).await;

    let service = server.service();
    let found = service.discover_identifier(None, Some(PURL)).await.unwrap();
    let release = service.get_product_release(found[0].product_release).await.unwrap();
    assert_eq!(release.latest_collection.artifacts, []);
}

#[tokio::test]
async fn jar_without_an_sbom_is_a_release_with_no_artifacts() {
    let repo = MockServer::start().await;
    publish(&repo, JAR, spring_boot_jar(None), true, Duration::ZERO).await;
    let server = start(Some(&repo), |_| {}).await;

    let service = server.service();
    let found = service.discover_identifier(None, Some(PURL)).await.unwrap();
    let release = service.get_product_release(found[0].product_release).await.unwrap();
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

    let service = server.service();
    let found = service.discover_identifier(None, Some(PURL)).await.unwrap();
    let release = service.get_product_release(found[0].product_release).await.unwrap();
    assert_eq!(release.latest_collection.artifacts, []);
}

#[tokio::test]
async fn unknown_release_is_404_and_remembered() {
    let repo = MockServer::start().await;
    let server = start(Some(&repo), |_| {}).await;
    let service = server.service();

    let err = service.discover_identifier(None, Some(PURL)).await.unwrap_err();
    assert!(
        matches!(&err, ClientError::Unresolved { error, .. } if error == TeaErrorCode::ObjectUnknown.as_str()),
        "{err:?}"
    );
    let before = repo.received_requests().await.unwrap().len();
    assert!(service.discover_identifier(None, Some(PURL)).await.is_err());
    assert_eq!(
        repo.received_requests().await.unwrap().len(),
        before,
        "a missing jar is not asked for again"
    );

    // Not Maven, not versioned, not a PURL: nothing to find, and the repository isn't asked.
    for purl in ["pkg:pypi/requests@2.0", "pkg:maven/com.example/demo", "nonsense"] {
        assert!(service.discover_identifier(None, Some(purl)).await.is_err(), "{purl}");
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
        if let Ok(found) = server.service().discover_identifier(None, Some(PURL)).await {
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
    let service = server.service();

    let exec = format!("{PURL}?classifier=exec");
    let components = service
        .query_components(
            &ListParams::default()
                .with_id_type(IdentifierType::Purl)
                .with_id_value(&exec),
        )
        .await
        .unwrap();
    assert_eq!(components.results.len(), 1);
    assert_eq!(components.results[0].name, "demo-1.0.0-exec.jar");

    // The plain jar joins the same product release as a second component.
    let found = service.discover_identifier(None, Some(PURL)).await.unwrap();
    let release = service.get_product_release(found[0].product_release).await.unwrap();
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

    let service = server.service();

    let tei = Tei::from_purl("tea.example.com", &Purl::parse(PURL).unwrap()).unwrap();
    let found = service.discover_identifier(Some(tei.as_str()), None).await.unwrap();
    assert_eq!(
        found[0].product_release,
        service.discover_identifier(None, Some(PURL)).await.unwrap()[0].product_release
    );

    // A TEI of another type names nothing here.
    let err = service
        .discover_identifier(
            Some("tei://tea.example.com/uuid/d4d9f54a-abcf-11ee-ac79-1a52914d44b1"),
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Unresolved { .. }), "{err:?}");
}

#[tokio::test]
async fn streams_a_large_sbom_end_to_end() {
    let repo = MockServer::start().await;
    // About 6 MiB of mostly incompressible JSON: even deflated, the member spans several fetches.
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    let noise: Vec<u8> = (0..3_000_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x.to_le_bytes()[0]
        })
        .collect();
    let sbom = serde_json::to_vec(&serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{"type": "data", "name": "blob", "description": hex::encode(noise)}],
        "metadata": {"component": {"name": "demo", "version": "1.0.0", "purl": PURL}},
    }))
    .unwrap();
    publish(&repo, JAR, spring_boot_jar(Some(&sbom)), true, Duration::ZERO).await;
    // Resolving a 6 MB member takes seconds on a slow CI runner: don't let the 5 s test default turn
    // that into a 503.
    let server = start(Some(&repo), |s| s.resolve_wait = Duration::from_secs(120)).await;
    let service = server.service();

    let found = service.discover_identifier(None, Some(PURL)).await.unwrap();
    let release = service.get_product_release(found[0].product_release).await.unwrap();
    let artifact = &release.latest_collection.artifacts[0];
    let format = &artifact.formats[0];
    assert_eq!(format.media_type, "application/vnd.cyclonedx+json");
    assert_eq!(format.checksums.as_deref().unwrap()[0].hex_value(), sha256_hex(&sbom));

    // The body is streamed from disk, with its length declared up front.
    let resp = reqwest::get(format!("{}/artifact/{}/latest/download", server.base(), artifact.uuid))
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.content_length(), Some(sbom.len() as u64));
    assert_eq!(resp.bytes().await.unwrap(), sbom);
}

/// A private repository: every request without the credential is refused.
async fn private_repo(expected: &'static str) -> MockServer {
    use wiremock::{Mock, ResponseTemplate};
    let repo = MockServer::start().await;
    Mock::given(move |r: &wiremock::Request| {
        r.headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(expected)
    })
    .respond_with(ResponseTemplate::new(401))
    .with_priority(1)
    .mount(&repo)
    .await;
    publish(
        &repo,
        JAR,
        spring_boot_jar(Some(&cyclonedx("com.example", "demo", "1.0.0"))),
        true,
        Duration::ZERO,
    )
    .await;
    repo
}

#[tokio::test]
async fn private_repository_with_basic_auth() {
    // "reader:s3cret"
    let repo = private_repo("Basic cmVhZGVyOnMzY3JldA==").await;
    let keyserver = MockServer::start().await;
    let ks = format!("{}/", keyserver.uri());
    let server = start(Some(&repo), move |s| {
        s.maven_credential = Some(rusty_springboard::maven::Credential::Basic {
            username: "reader".into(),
            password: "s3cret".into(),
        });
        s.keyserver_url = ks.parse().unwrap();
    })
    .await;
    let found = server.service().discover_identifier(None, Some(PURL)).await.unwrap();
    let release = server
        .service()
        .get_product_release(found[0].product_release)
        .await
        .unwrap();
    assert_eq!(release.latest_collection.artifacts.len(), 1);

    // The signature check asks the repository for the .asc (with the credential) and never sends
    // it anywhere else.
    common::eventually("the signature check", || async {
        repo.received_requests()
            .await
            .unwrap()
            .iter()
            .any(|r| r.url.path().ends_with(".jar.asc"))
    })
    .await;
    for r in repo.received_requests().await.unwrap() {
        assert!(
            r.headers.contains_key("authorization"),
            "{} without the credential",
            r.url
        );
    }
    for r in keyserver.received_requests().await.unwrap() {
        assert!(
            !r.headers.contains_key("authorization"),
            "the keyserver got the credential"
        );
    }
}

#[tokio::test]
async fn private_repository_with_a_token_and_without_one() {
    let repo = private_repo("Bearer t0ken").await;
    let server = start(Some(&repo), |s| {
        s.maven_credential = Some(rusty_springboard::maven::Credential::Bearer("t0ken".into()));
    })
    .await;
    assert_eq!(
        server
            .service()
            .discover_identifier(None, Some(PURL))
            .await
            .unwrap()
            .len(),
        1
    );

    // Without it, the repository's 401 is an upstream failure, not "no such release".
    let anonymous = start(Some(&repo), |_| {}).await;
    let coords = rusty_springboard::purl::MavenCoordinates::parse(PURL).unwrap();
    assert!(anonymous.resolver.release(&coords).await.is_err());
}

async fn snapshot_metadata(repo: &MockServer, build: &str) {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};
    let xml = format!(
        "<metadata><versioning><snapshot><timestamp>20261201.083000</timestamp><buildNumber>{build}</buildNumber>\
         </snapshot><snapshotVersions><snapshotVersion><extension>jar</extension>\
         <value>1.1.0-20261201.083000-{build}</value></snapshotVersion></snapshotVersions></versioning></metadata>"
    );
    Mock::given(method("GET"))
        .and(path("/maven2/com/example/demo/1.1.0-SNAPSHOT/maven-metadata.xml"))
        .respond_with(ResponseTemplate::new(200).set_body_string(xml))
        .mount(repo)
        .await;
}

#[tokio::test]
async fn snapshots_resolve_to_their_latest_build() {
    let repo = MockServer::start().await;
    snapshot_metadata(&repo, "1").await;
    let dir = "com/example/demo/1.1.0-SNAPSHOT";
    publish(
        &repo,
        &format!("{dir}/demo-1.1.0-20261201.083000-1.jar"),
        spring_boot_jar(Some(&cyclonedx("com.example", "demo", "1.1.0-SNAPSHOT"))),
        true,
        Duration::ZERO,
    )
    .await;
    let server = start(Some(&repo), |_| {}).await;
    let snapshot =
        rusty_springboard::purl::MavenCoordinates::parse("pkg:maven/com.example/demo@1.1.0-SNAPSHOT").unwrap();
    let release = server.resolver.release(&snapshot).await.unwrap().unwrap();
    let component = &release.components[0];
    assert_eq!(component.name, "demo-1.1.0-20261201.083000-1.jar");
    assert!(
        component
            .url
            .as_deref()
            .unwrap()
            .ends_with("/1.1.0-SNAPSHOT/demo-1.1.0-20261201.083000-1.jar")
    );
    assert_eq!(component.sboms.len(), 1);

    // A timestamped build can be named directly; it lives in the -SNAPSHOT directory.
    let pinned =
        rusty_springboard::purl::MavenCoordinates::parse("pkg:maven/com.example/demo@1.1.0-20261201.083000-1").unwrap();
    assert_eq!(
        server
            .resolver
            .release(&pinned)
            .await
            .unwrap()
            .unwrap()
            .components
            .len(),
        1
    );

    // A new build: the scheduled refresh re-reads the snapshot and replaces the last build.
    repo.reset().await;
    snapshot_metadata(&repo, "2").await;
    publish(
        &repo,
        &format!("{dir}/demo-1.1.0-20261201.083000-2.jar"),
        spring_boot_jar(Some(&cyclonedx("com.example", "demo", "1.1.0-SNAPSHOT"))),
        true,
        Duration::ZERO,
    )
    .await;
    assert!(server.resolver.enqueue_refresh(false, None).await.unwrap().archives >= 1);
    let resolver = server.resolver.clone();
    common::eventually("the new snapshot build", || {
        let (resolver, snapshot) = (resolver.clone(), snapshot.clone());
        async move {
            resolver.release(&snapshot).await.ok().flatten().is_some_and(|r| {
                r.components
                    .iter()
                    .any(|c| c.name == "demo-1.1.0-20261201.083000-2.jar")
            })
        }
    })
    .await;
}

#[tokio::test]
async fn sidecar_sboms_published_beside_the_jar() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};
    let repo = MockServer::start().await;
    // A plain jar, with its SBOM published by the CycloneDX Maven plugin instead of embedded.
    publish(&repo, JAR, spring_boot_jar(None), true, Duration::ZERO).await;
    Mock::given(method("GET"))
        .and(path("/maven2/com/example/demo/1.0.0/demo-1.0.0-cyclonedx.json"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(cyclonedx("com.example", "demo", "1.0.0")))
        .mount(&repo)
        .await;
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">
  <metadata><component type="application"><group>com.example</group><name>demo</name><version>1.0.0</version></component></metadata>
</bom>"#;
    Mock::given(method("GET"))
        .and(path("/maven2/com/example/demo/1.0.0/demo-1.0.0-cyclonedx.xml"))
        .respond_with(ResponseTemplate::new(200).set_body_string(xml))
        .mount(&repo)
        .await;
    let server = start(Some(&repo), |_| {}).await;
    let coords = rusty_springboard::purl::MavenCoordinates::parse(PURL).unwrap();
    let release = server.resolver.release(&coords).await.unwrap().unwrap();
    let mut found: Vec<(&str, &str)> = release.components[0]
        .sboms
        .iter()
        .map(|s| (s.path.as_str(), s.media_type.as_str()))
        .collect();
    found.sort_unstable();
    assert_eq!(
        found,
        [
            ("demo-1.0.0-cyclonedx.json", "application/vnd.cyclonedx+json"),
            ("demo-1.0.0-cyclonedx.xml", "application/vnd.cyclonedx+xml"),
        ]
    );

    // A classifier jar is its own component, and the plugin attaches nothing to it.
    let exec = rusty_springboard::purl::MavenCoordinates::parse(&format!("{PURL}?classifier=exec")).unwrap();
    publish(
        &repo,
        "com/example/demo/1.0.0/demo-1.0.0-exec.jar",
        spring_boot_jar(None),
        true,
        Duration::ZERO,
    )
    .await;
    let release = server.resolver.release(&exec).await.unwrap().unwrap();
    let exec_component = release.components.iter().find(|c| c.name.contains("exec")).unwrap();
    assert_eq!(exec_component.sboms, Vec::new());
}

/// A zip of `members`, each `(name, content, stored)`.
fn zip_of(members: &[(&str, &[u8], bool)]) -> Vec<u8> {
    use std::io::Write as _;
    use zip::write::SimpleFileOptions;
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, content, stored) in members {
        let method = if *stored {
            zip::CompressionMethod::Stored
        } else {
            zip::CompressionMethod::Deflated
        };
        w.start_file(*name, SimpleFileOptions::default().compression_method(method))
            .unwrap();
        w.write_all(content).unwrap();
    }
    w.finish().unwrap().into_inner()
}

#[tokio::test]
async fn sboms_of_nested_library_jars() {
    let lib_sbom = cyclonedx("org.example", "lib", "2.0.0");
    let lib = zip_of(&[
        ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n\r\n", false),
        ("META-INF/sbom/bom.cdx.json", &lib_sbom, false),
    ]);
    let plain_lib = zip_of(&[("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n\r\n", false)]);
    let app_sbom = cyclonedx("com.example", "demo", "1.0.0");
    let manifest = b"Manifest-Version: 1.0\r\nSbom-Location: META-INF/sbom/application.cdx.json\r\n\r\n";
    let jar = zip_of(&[
        ("META-INF/MANIFEST.MF", manifest, false),
        ("META-INF/sbom/application.cdx.json", &app_sbom, false),
        ("BOOT-INF/lib/lib-2.0.0.jar", &lib, true),
        ("BOOT-INF/lib/plain-1.0.jar", &plain_lib, true),
        // Compressed: a Spring Boot loader can't use it, and neither can a range read.
        ("BOOT-INF/lib/squashed-1.0.jar", &lib, false),
        (
            "BOOT-INF/lib/broken-1.0.jar",
            b"not a zip at all, but long enough to have a tail",
            true,
        ),
    ]);
    let repo = MockServer::start().await;
    publish(&repo, JAR, jar, true, Duration::ZERO).await;
    let server = start(Some(&repo), |_| {}).await;
    let coords = rusty_springboard::purl::MavenCoordinates::parse(PURL).unwrap();
    let release = server.resolver.release(&coords).await.unwrap().unwrap();
    let mut paths: Vec<&str> = release.components[0].sboms.iter().map(|s| s.path.as_str()).collect();
    paths.sort_unstable();
    assert_eq!(
        paths,
        [
            "BOOT-INF/lib/lib-2.0.0.jar!/META-INF/sbom/bom.cdx.json",
            "META-INF/sbom/application.cdx.json"
        ]
    );
    let nested = release.components[0]
        .sboms
        .iter()
        .find(|s| s.path.starts_with("BOOT-INF"))
        .unwrap();
    assert_eq!(nested.valid, Some(true));
    // Downloadable like any other.
    let bytes = reqwest::get(format!("{}/artifact/{}/latest/download", server.base(), nested.uuid))
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(bytes.as_ref(), lib_sbom.as_slice());
}
