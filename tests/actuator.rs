//! Polling running applications' /actuator/sbom.

mod common;

use common::{cyclonedx, spdx, start};
use libtea_client::FileDownloadOptions;
use libtea_core::enums::IdentifierType;
use libtea_core::{IntegrityOutcome, ListParams};
use rusty_springboard::config::parse_targets;
use serde_json::json;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn actuator(app: &MockServer, application: Vec<u8>) {
    Mock::given(method("GET"))
        .and(path("/actuator/sbom"))
        .and(header("authorization", "Bearer s3cret"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ids": ["application", "jvm"]})))
        .mount(app)
        .await;
    Mock::given(method("GET"))
        .and(path("/actuator/sbom/application"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(application, "application/vnd.cyclonedx+json"))
        .mount(app)
        .await;
    Mock::given(method("GET"))
        .and(path("/actuator/sbom/jvm"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(spdx(), "application/spdx+json"))
        .mount(app)
        .await;
}

fn target(app: &MockServer, extra: &str) -> rusty_springboard::config::ActuatorTarget {
    parse_targets(&format!(
        "[[target]]\nname = \"orders\"\nurl = \"{}/actuator\"\nheaders = {{ Authorization = \"Bearer s3cret\" }}\n{extra}",
        app.uri()
    ))
    .unwrap()
    .remove(0)
}

#[tokio::test]
async fn running_application_becomes_a_release() {
    let app = MockServer::start().await;
    let sbom = cyclonedx("com.example", "orders", "2.1.0");
    actuator(&app, sbom.clone()).await;
    // No Maven repository: everything comes from the actuator.
    let server = start(None, |_| {}).await;
    server.resolver.poll_target(&target(&app, "")).await.unwrap();
    let service = server.service();

    let found = service
        .discover_identifier(None, Some("pkg:maven/com.example/orders@2.1.0"))
        .await
        .unwrap();
    let release = service.get_product_release(found[0].product_release).await.unwrap();
    assert_eq!(release.release.product_name.as_deref(), Some("com.example:orders"));
    let artifacts = &release.latest_collection.artifacts;
    let formats: Vec<_> = artifacts.iter().map(|a| a.formats[0].media_type.as_str()).collect();
    assert_eq!(formats, ["application/vnd.cyclonedx+json", "application/spdx+json"]);

    let component = service.get_component(release.release.components[0].uuid).await.unwrap();
    assert_eq!(component.name, "orders (actuator)");
    let component_release = service
        .get_component_release(release.release.components[0].release.unwrap())
        .await
        .unwrap();
    assert!(
        component_release
            .release
            .distributions
            .as_ref()
            .is_none_or(Vec::is_empty),
        "actuator URLs are not published"
    );

    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("sbom.json");
    let format = &artifacts[0].formats[0];
    let downloaded = service
        .download_latest_artifact_to_file(
            artifacts[0].uuid,
            Some(&format.media_type),
            format.checksums.as_deref().unwrap(),
            &dest,
            &FileDownloadOptions::new(),
        )
        .await
        .unwrap();
    assert_eq!(downloaded.download.integrity.outcome, IntegrityOutcome::Verified);
    assert_eq!(std::fs::read(&dest).unwrap(), sbom);

    // Polling again (same version) replaces the content in place, keeping UUIDs.
    server.resolver.poll_target(&target(&app, "")).await.unwrap();
    let again = service.get_product_release(found[0].product_release).await.unwrap();
    assert_eq!(again.latest_collection.artifacts, *artifacts);
}

#[tokio::test]
async fn reported_release_is_not_looked_up_in_the_repository() {
    let app = MockServer::start().await;
    actuator(&app, cyclonedx("com.example", "orders", "2.1.0")).await;
    let repo = MockServer::start().await;
    let server = start(Some(&repo), |_| {}).await;
    server.resolver.poll_target(&target(&app, "")).await.unwrap();

    let found = server
        .service()
        .discover_identifier(None, Some("pkg:maven/com.example/orders@2.1.0"))
        .await
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(repo.received_requests().await.unwrap().len(), 0);
}

#[tokio::test]
async fn configured_purl_names_a_non_maven_product() {
    let app = MockServer::start().await;
    actuator(&app, cyclonedx("com.example", "orders", "2.1.0")).await;
    let server = start(None, |_| {}).await;
    server
        .resolver
        .poll_target(&target(&app, "purl = \"pkg:generic/acme-orders\""))
        .await
        .unwrap();

    let service = server.service();
    let products = service
        .query_products(
            &ListParams::default()
                .with_id_type(IdentifierType::Purl)
                .with_id_value("pkg:generic/acme-orders"),
        )
        .await
        .unwrap();
    assert_eq!(products.results.len(), 1);
    // The version still comes from the SBOM.
    let found = service
        .discover_identifier(None, Some("pkg:generic/acme-orders@2.1.0"))
        .await
        .unwrap();
    assert_eq!(found.len(), 1);

    // It has a page too, by its product release UUID, listed and in the sitemap.
    let path = format!("/release/{}", found[0].product_release);
    let page = reqwest::get(format!("{}{path}", server.root)).await.unwrap();
    assert_eq!(page.status(), 200);
    assert!(
        page.text()
            .await
            .unwrap()
            .replace("&#x2f;", "/")
            .contains("pkg:generic/acme-orders@2.1.0")
    );
    let md = reqwest::get(format!("{}{path}.md", server.root)).await.unwrap();
    assert_eq!(md.status(), 200);
    assert_eq!(md.headers()["x-robots-tag"], "noindex");
    let store = server.resolver.store().clone();
    rusty_springboard::pages::refresh(&store).await.unwrap();
    let listing = reqwest::get(format!("{}/packages.md", server.root))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(listing.contains(&path), "{listing}");
    let shard = reqwest::get(format!("{}/sitemap-1.xml", server.root))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(shard.contains(&path));
    assert_eq!(
        reqwest::get(format!("{}/release/not-a-uuid", server.root))
            .await
            .unwrap()
            .status(),
        404
    );
}

#[tokio::test]
async fn a_maven_release_uuid_redirects_to_its_package_page() {
    let app = MockServer::start().await;
    actuator(&app, cyclonedx("com.example", "orders", "2.1.0")).await;
    let server = start(None, |_| {}).await;
    server.resolver.poll_target(&target(&app, "")).await.unwrap();
    let found = server
        .service()
        .discover_identifier(None, Some("pkg:maven/com.example/orders@2.1.0"))
        .await
        .unwrap();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let resp = client
        .get(format!("{}/release/{}.json", server.root, found[0].product_release))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 301);
    assert_eq!(resp.headers()["location"], "/package/com.example/orders/2.1.0.json");
}

#[tokio::test]
async fn sbom_without_identity_is_refused() {
    let app = MockServer::start().await;
    actuator(&app, br#"{"bomFormat":"CycloneDX","specVersion":"1.6"}"#.to_vec()).await;
    let server = start(None, |_| {}).await;
    let err = server.resolver.poll_target(&target(&app, "")).await.unwrap_err();
    assert!(err.to_string().contains("set `purl`"), "{err}");
}

#[tokio::test]
async fn unreachable_or_unauthorised_target_fails() {
    let app = MockServer::start().await;
    actuator(&app, cyclonedx("com.example", "orders", "2.1.0")).await;
    let server = start(None, |_| {}).await;
    let mut t = target(&app, "");
    t.headers.clear();
    assert!(server.resolver.poll_target(&t).await.is_err());
}

#[tokio::test]
async fn changed_sboms_make_a_new_collection_version() {
    use libtea_core::enums::CollectionUpdateReasonType;
    let app = MockServer::start().await;
    let first = cyclonedx("com.example", "orders", "2.1.0");
    actuator(&app, first.clone()).await;
    let server = start(None, |_| {}).await;
    server.resolver.poll_target(&target(&app, "")).await.unwrap();
    let service = server.service();
    let found = service
        .discover_identifier(None, Some("pkg:maven/com.example/orders@2.1.0"))
        .await
        .unwrap();
    let v1 = service.get_product_release(found[0].product_release).await.unwrap();
    assert_eq!(v1.latest_collection.version, 1);

    // Same version, new content: a redeploy with an updated dependency.
    let mut second: serde_json::Value = serde_json::from_slice(&first).unwrap();
    second["components"] = json!([{"type": "library", "name": "snakeyaml", "version": "2.2"}]);
    let second = serde_json::to_vec(&second).unwrap();
    app.reset().await;
    actuator(&app, second.clone()).await;
    server.resolver.poll_target(&target(&app, "")).await.unwrap();

    let v2 = service.get_product_release(found[0].product_release).await.unwrap();
    assert_eq!(v2.latest_collection.version, 2);
    assert_eq!(
        v2.latest_collection.update_reason.reason_type,
        CollectionUpdateReasonType::ArtifactUpdated
    );
    let application = |c: &libtea_core::Collection| {
        c.artifacts
            .iter()
            .find(|a| a.formats[0].media_type == "application/vnd.cyclonedx+json")
            .unwrap()
            .clone()
    };
    let (old, new) = (application(&v1.latest_collection), application(&v2.latest_collection));
    assert_eq!(old.uuid, new.uuid, "the same artifact, a new version");
    assert_eq!((old.version, new.version), (1, 2));
    // The unchanged SPDX SBOM keeps version 1.
    assert!(v2.latest_collection.artifacts.iter().any(|a| a.version == 1));

    // Both collection versions, and both artifact versions with their own content.
    let all = service
        .list_product_release_collections(found[0].product_release, &ListParams::default())
        .await
        .unwrap();
    let mut versions: Vec<u64> = all.results.iter().map(|c| c.version).collect();
    versions.sort_unstable();
    assert_eq!(versions, [1, 2]);
    let old_collection = service
        .get_product_release_collection(found[0].product_release, 1)
        .await
        .unwrap();
    assert_eq!(application(&old_collection), old);
    let body = |v: u64| {
        let url = format!("{}/artifact/{}/{v}/download", server.base(), new.uuid);
        async move { reqwest::get(url).await.unwrap().bytes().await.unwrap().to_vec() }
    };
    assert_eq!(body(1).await, first);
    assert_eq!(body(2).await, second);
    assert_eq!(
        reqwest::get(format!("{}/artifact/{}/3", server.base(), new.uuid))
            .await
            .unwrap()
            .status(),
        404
    );
    let artifact_v1 = service.get_artifact(new.uuid, 1).await.unwrap();
    assert_eq!(artifact_v1.formats[0].checksums, old.formats[0].checksums);

    // Polling again with nothing new changes nothing.
    server.resolver.poll_target(&target(&app, "")).await.unwrap();
    let v2_again = service.get_product_release(found[0].product_release).await.unwrap();
    assert_eq!(v2_again.latest_collection, v2.latest_collection);
}

#[tokio::test]
async fn scheduled_polls_run_through_the_queue() {
    let app = MockServer::start().await;
    actuator(&app, cyclonedx("com.example", "orders", "2.1.0")).await;
    let down = MockServer::start().await; // serves nothing: every poll fails
    let server = start(None, |_| {}).await;
    let broken = parse_targets(&format!(
        "[[target]]\nname = \"billing\"\nurl = \"{}/actuator\"\n",
        down.uri()
    ))
    .unwrap()
    .remove(0);
    tokio::spawn(
        server
            .resolver
            .clone()
            .poll_targets_forever(vec![target(&app, ""), broken], std::time::Duration::from_secs(3600)),
    );
    let coords = rusty_springboard::purl::MavenCoordinates::parse("pkg:maven/com.example/orders@2.1.0").unwrap();
    let store = server.resolver.store().clone();
    common::eventually("the queued poll", || {
        let store = store.clone();
        async move {
            store
                .call(|s| s.release("pkg:maven/com.example/orders", "2.1.0"))
                .await
                .unwrap()
                .is_some()
        }
    })
    .await;
    // The failing target's poll stays queued, waiting out its retry delay.
    common::eventually("the failed poll to wait for a retry", || {
        let store = store.clone();
        async move {
            store
                .call(|s| s.queue_status(rusty_springboard::store::now()))
                .await
                .unwrap()
                .retrying
                == 1
        }
    })
    .await;
    assert!(server.resolver.release(&coords).await.unwrap().is_some());
}
