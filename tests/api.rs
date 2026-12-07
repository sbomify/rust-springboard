//! TEA behaviour beyond resolution: listing, paging, sorting, artifacts and errors.

mod common;

use std::time::Duration;

use common::{cyclonedx, publish, spring_boot_jar, start};
use futures_util::TryStreamExt;
use libtea::{Error, ErrorType, IdentifierType, PageOptions, SortOrder};
use wiremock::MockServer;

async fn catalog() -> (MockServer, common::TestServer) {
    let repo = MockServer::start().await;
    for (artifact, version) in [("beta", "1.0"), ("alpha", "1.0"), ("alpha", "2.0"), ("gamma", "0.1")] {
        let jar = spring_boot_jar(Some(&cyclonedx("com.example", artifact, version)));
        publish(
            &repo,
            &format!("com/example/{artifact}/{version}/{artifact}-{version}.jar"),
            jar,
            true,
            Duration::ZERO,
        )
        .await;
    }
    let server = start(Some(&repo), |_| {}).await;
    for purl in [
        "pkg:maven/com.example/beta@1.0",
        "pkg:maven/com.example/alpha@1.0",
        "pkg:maven/com.example/alpha@2.0",
        "pkg:maven/com.example/gamma@0.1",
    ] {
        server.client().discover_by_purl(purl).await.unwrap();
    }
    (repo, server)
}

#[tokio::test]
async fn well_known() {
    let server = start(None, |_| {}).await;
    let body = reqwest::get(format!("{}/.well-known/tea", server.root))
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        body,
        serde_json::json!({"schemaVersion": 1, "endpoints": [{"url": server.root, "versions": ["1.0.0"], "priority": 1.0}]})
    );
    assert_eq!(
        reqwest::get(format!("{}/healthz", server.root)).await.unwrap().status(),
        200
    );
}

#[tokio::test]
async fn products_page_by_name() {
    let (_repo, server) = catalog().await;
    let client = server.client();
    let first = client.list_products(&PageOptions::new().page_size(2)).await.unwrap();
    let names: Vec<_> = first.results.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["com.example:alpha", "com.example:beta"]);
    assert!(first.has_next);
    let second = client
        .list_products(
            &PageOptions::new()
                .page_size(2)
                .page_token(first.next_page_token.unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(second.results.len(), 1);
    assert!(!second.has_next);

    let desc = client
        .list_products(&PageOptions::new().sort("name", SortOrder::Desc))
        .await
        .unwrap();
    assert_eq!(desc.results[0].name, "com.example:gamma");

    // The root mount serves the same API.
    let root = common::builder().spec_version("1.0.0").build(&server.root).unwrap();
    assert_eq!(root.list_products(&PageOptions::new()).await.unwrap().results.len(), 3);
}

#[tokio::test]
async fn product_releases() {
    let (_repo, server) = catalog().await;
    let client = server.client();
    let alpha = client
        .search_products(
            &IdentifierType::Purl,
            "pkg:maven/com.example/alpha",
            &PageOptions::new(),
        )
        .await
        .unwrap()
        .results
        .remove(0);
    let releases = client
        .get_product_releases(alpha.uuid, &PageOptions::new().sort("version", SortOrder::Desc))
        .await
        .unwrap();
    let versions: Vec<_> = releases.results.iter().map(|r| r.version.as_str()).collect();
    assert_eq!(versions, ["2.0", "1.0"]);

    // Followed to the end by libtea's paginating stream.
    let all: Vec<_> = client
        .iter_releases_for_product(alpha.uuid)
        .try_collect()
        .await
        .unwrap();
    assert_eq!(all.len(), 2);

    // The catalog, in the order releases were stored.
    let page = client
        .list_product_releases(&PageOptions::new().page_size(3))
        .await
        .unwrap();
    assert_eq!(page.results[0].product_name.as_deref(), Some("com.example:beta"));
    assert!(page.has_next);

    let err = client
        .list_product_releases(&PageOptions::new().sort("version", SortOrder::Asc))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Request { status: Some(400), .. }), "{err:?}");
}

#[tokio::test]
async fn components_and_component_releases() {
    let (_repo, server) = catalog().await;
    let client = server.client();
    let components = client.list_components(&PageOptions::new().page_size(2)).await.unwrap();
    let names: Vec<_> = components.results.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["alpha-1.0.jar", "alpha-2.0.jar"]);
    let releases = client
        .list_component_releases(&PageOptions::new().page_size(10))
        .await
        .unwrap();
    assert_eq!(releases.results.len(), 4);
    let first = &components.results[0];
    let of_component = client.get_component_releases(first.uuid).await.unwrap();
    assert_eq!(of_component.len(), 1);
    let collections = client
        .get_component_release_collections(of_component[0].uuid)
        .await
        .unwrap();
    assert_eq!(collections.len(), 1);
    assert_eq!(collections[0].version, 1);
}

#[tokio::test]
async fn bad_page_tokens_and_parameters() {
    let (_repo, server) = catalog().await;
    let client = server.client();
    let err = client
        .list_products(&PageOptions::new().page_token("bm90IGEgdG9rZW4"))
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            Error::Request {
                error_type: Some(ErrorType::InvalidPageToken),
                ..
            }
        ),
        "{err:?}"
    );
    // A token is bound to its query.
    let page = client.list_products(&PageOptions::new().page_size(1)).await.unwrap();
    let err = client
        .list_components(&PageOptions::new().page_token(page.next_page_token.unwrap()))
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Request {
            error_type: Some(ErrorType::InvalidPageToken),
            ..
        }
    ));

    for query in [
        "pageSize=0",
        "pageSize=101",
        "sortOrder=sideways",
        "sortField=uuid",
        "idType=NOPE&idValue=x",
    ] {
        let resp = reqwest::get(format!("{}/products?{query}", server.base()))
            .await
            .unwrap();
        assert_eq!(resp.status(), 400, "{query}");
    }
}

#[tokio::test]
async fn artifact_downloads() {
    let (_repo, server) = catalog().await;
    let client = server.client();
    let found = client.discover_by_purl("pkg:maven/com.example/beta@1.0").await.unwrap();
    let artifact = client
        .get_product_release(found[0].product_release_uuid)
        .await
        .unwrap()
        .latest_collection
        .artifacts
        .remove(0);
    assert_eq!(client.get_artifact(artifact.uuid).await.unwrap(), artifact);
    assert_eq!(client.get_artifact_version(artifact.uuid, 1).await.unwrap(), artifact);
    assert!(matches!(
        client.get_artifact_version(artifact.uuid, 2).await,
        Err(Error::NotFound { .. })
    ));

    let url = format!("{}/artifact/{}/latest/download", server.base(), artifact.uuid);
    let http = reqwest::Client::new();
    let resp = http.get(&url).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "application/vnd.cyclonedx+json");
    assert_eq!(resp.headers()["cache-control"], "public, no-cache");
    assert_eq!(
        resp.headers()["content-location"].to_str().unwrap(),
        format!(
            "{}/artifact/{}/1/download?mediaType=application%2Fvnd%2Ecyclonedx%2Bjson",
            server.base(),
            artifact.uuid
        )
    );
    let etag = resp.headers()["etag"].clone();
    assert_eq!(
        etag.to_str().unwrap(),
        format!("\"{}\"", artifact.formats[0].checksums[0].value)
    );
    let cached = http.get(&url).header("if-none-match", etag).send().await.unwrap();
    assert_eq!(cached.status(), 304);

    let wrong = http
        .get(format!("{url}?mediaType=application/spdx%2Bjson"))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), 406);
    let signature = http
        .get(format!(
            "{}/artifact/{}/1/signature/download",
            server.base(),
            artifact.uuid
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(signature.status(), 404);
    let body: serde_json::Value = serde_json::from_slice(&signature.bytes().await.unwrap()).unwrap();
    assert_eq!(body["error"], "SIGNATURE_NOT_FOUND");
}

#[tokio::test]
async fn cle_is_not_implemented_and_unknown_uuids_are_404() {
    let (_repo, server) = catalog().await;
    let client = server.client();
    let product = client
        .list_products(&PageOptions::new())
        .await
        .unwrap()
        .results
        .remove(0);
    let err = client.get_product_cle(product.uuid).await.unwrap_err();
    assert!(
        matches!(
            err,
            Error::NotFound {
                error_type: Some(ErrorType::NotImplemented),
                ..
            }
        ),
        "{err:?}"
    );
    let unknown = uuid::Uuid::nil();
    for err in [
        client.get_product(unknown).await.unwrap_err(),
        client.get_product_release(unknown).await.unwrap_err(),
        client.get_component(unknown).await.unwrap_err(),
        client.get_artifact(unknown).await.unwrap_err(),
        client.get_product_cle(unknown).await.unwrap_err(),
    ] {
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
    }
    // A product UUID is not a product release.
    assert!(client.get_product_release(product.uuid).await.is_err());
}
