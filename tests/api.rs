//! TEA behaviour beyond resolution: listing, paging, sorting, artifacts and errors.

mod common;

use std::time::Duration;

use common::{all_pages, api_error, cyclonedx, publish, spring_boot_jar, start};
use libtea_client::{ArtifactFetch, CleFetch, ClientError, SignatureFetch};
use libtea_core::enums::{
    CollectionSort, ComponentSort, IdentifierType, ProductSort, ReleaseSort, SortOrder, TeaErrorCode,
};
use libtea_core::{ArtifactId, ComponentId, IntegrityOutcome, ListParams, Page, Product, ProductId, ProductReleaseId};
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
        server.service().discover_identifier(None, Some(purl)).await.unwrap();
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
    let service = server.service();
    let mut query = ListParams::<ProductSort>::default().with_page_size(2);
    let first = service.query_products(&query).await.unwrap();
    let names: Vec<_> = first.results.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["com.example:alpha", "com.example:beta"]);
    assert!(first.has_next);
    query.page_token = first.next_page_token;
    let second = service.query_products(&query).await.unwrap();
    assert_eq!(second.results.len(), 1);
    assert!(!second.has_next);

    let desc = service
        .query_products(
            &ListParams::default()
                .with_sort_field(ProductSort::Name)
                .with_sort_order(SortOrder::Desc),
        )
        .await
        .unwrap();
    assert_eq!(desc.results[0].name, "com.example:gamma");

    // The root mount serves the same API. A libtea-client `Service` always calls
    // `{root}/v{version}/`, so the unversioned mount is read directly.
    let root = reqwest::get(format!("{}/products", server.root))
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let root: Page<Product> = serde_json::from_slice(&root).unwrap();
    assert_eq!(root.results.len(), 3);
}

#[tokio::test]
async fn product_releases() {
    let (_repo, server) = catalog().await;
    let service = server.service();
    let alpha = service
        .query_products(
            &ListParams::default()
                .with_id_type(IdentifierType::Purl)
                .with_id_value("pkg:maven/com.example/alpha"),
        )
        .await
        .unwrap()
        .results
        .remove(0);
    let releases = service
        .list_product_releases(
            alpha.uuid,
            &ListParams::default()
                .with_sort_field(ReleaseSort::Version)
                .with_sort_order(SortOrder::Desc),
        )
        .await
        .unwrap();
    let versions: Vec<_> = releases.results.iter().map(|r| r.version.as_str()).collect();
    assert_eq!(versions, ["2.0", "1.0"]);

    // Followed to the end, one release per page, by libtea-client's page follower.
    let all = all_pages(ListParams::<ReleaseSort>::default().with_page_size(1), {
        let service = service.clone();
        move |params| {
            let service = service.clone();
            async move { service.list_product_releases(alpha.uuid, &params).await }
        }
    })
    .await;
    let versions: Vec<_> = all.iter().map(|r| r.version.as_str()).collect();
    assert_eq!(versions.len(), 2);
    assert!(versions.contains(&"1.0") && versions.contains(&"2.0"), "{versions:?}");

    // The catalog, in the order releases were stored.
    let page = service
        .query_product_releases(&ListParams::default().with_page_size(3))
        .await
        .unwrap();
    assert_eq!(page.results[0].product_name.as_deref(), Some("com.example:beta"));
    assert!(page.has_next);

    let err = service
        .query_product_releases(
            &ListParams::default()
                .with_sort_field(ReleaseSort::Version)
                .with_sort_order(SortOrder::Asc),
        )
        .await
        .unwrap_err();
    assert!(matches!(api_error(&err), Some((400, _))), "{err:?}");
}

#[tokio::test]
async fn components_and_component_releases() {
    let (_repo, server) = catalog().await;
    let service = server.service();
    let components = service
        .query_components(&ListParams::<ComponentSort>::default().with_page_size(2))
        .await
        .unwrap();
    let names: Vec<_> = components.results.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["alpha-1.0.jar", "alpha-2.0.jar"]);
    let releases = service
        .query_component_releases(&ListParams::default().with_page_size(10))
        .await
        .unwrap();
    assert_eq!(releases.results.len(), 4);
    let first: ComponentId = components.results[0].uuid;
    let of_component = all_pages(ListParams::<ReleaseSort>::default(), {
        let service = service.clone();
        move |params| {
            let service = service.clone();
            async move { service.list_component_releases(first, &params).await }
        }
    })
    .await;
    assert_eq!(of_component.len(), 1);
    let release = of_component[0].uuid;
    let collections = all_pages(ListParams::<CollectionSort>::default(), {
        let service = service.clone();
        move |params| {
            let service = service.clone();
            async move { service.list_component_release_collections(release, &params).await }
        }
    })
    .await;
    assert_eq!(collections.len(), 1);
    assert_eq!(collections[0].version, 1);
}

#[tokio::test]
async fn bad_page_tokens_and_parameters() {
    let (_repo, server) = catalog().await;
    let service = server.service();
    let err = service
        .query_products(&ListParams::default().with_page_token("bm90IGEgdG9rZW4"))
        .await
        .unwrap_err();
    assert_eq!(
        api_error(&err),
        Some((400, Some(TeaErrorCode::InvalidPageToken))),
        "{err:?}"
    );
    // A token is bound to its query.
    let page = service
        .query_products(&ListParams::default().with_page_size(1))
        .await
        .unwrap();
    let err = service
        .query_components(&ListParams::default().with_page_token(page.next_page_token.unwrap()))
        .await
        .unwrap_err();
    assert_eq!(
        api_error(&err),
        Some((400, Some(TeaErrorCode::InvalidPageToken))),
        "{err:?}"
    );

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
    let service = server.service();
    let found = service
        .discover_identifier(None, Some("pkg:maven/com.example/beta@1.0"))
        .await
        .unwrap();
    let artifact = service
        .get_product_release(found[0].product_release)
        .await
        .unwrap()
        .latest_collection
        .artifacts
        .remove(0);
    assert_eq!(service.get_latest_artifact(artifact.uuid).await.unwrap(), artifact);
    assert_eq!(service.get_artifact(artifact.uuid, 1).await.unwrap(), artifact);
    let err = service.get_artifact(artifact.uuid, 2).await.unwrap_err();
    assert!(matches!(api_error(&err), Some((404, _))), "{err:?}");

    // The client downloads the hosted format and checks it against the declared checksums.
    let format = &artifact.formats[0];
    let checksums = format.checksums.clone().unwrap();
    let ArtifactFetch::Body(by_format) = service
        .download_format(&artifact, &format.media_type, None)
        .await
        .unwrap()
    else {
        panic!("not a body");
    };
    assert_eq!(by_format.integrity.outcome, IntegrityOutcome::Verified);
    let ArtifactFetch::Body(latest) = service
        .download_latest_artifact(artifact.uuid, None, &checksums, None)
        .await
        .unwrap()
    else {
        panic!("not a body");
    };
    assert_eq!(latest.integrity.outcome, IntegrityOutcome::Verified);
    assert_eq!(latest.bytes, by_format.bytes);
    assert_eq!(latest.content_type.as_deref(), Some("application/vnd.cyclonedx+json"));
    // A conditional download with the advertised ETag is answered 304.
    let not_modified = service
        .download_latest_artifact(artifact.uuid, None, &checksums, latest.etag.as_deref())
        .await
        .unwrap();
    assert!(
        matches!(not_modified, ArtifactFetch::NotModified { .. }),
        "{not_modified:?}"
    );
    // No signature is published for the format.
    assert_eq!(
        service
            .download_signature_for_format(&artifact, &format.media_type, None)
            .await
            .unwrap(),
        SignatureFetch::NotPublished
    );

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
    assert_eq!(etag.to_str().unwrap(), format!("\"{}\"", checksums[0].hex_value()));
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
    let service = server.service();
    let product = service
        .query_products(&ListParams::default())
        .await
        .unwrap()
        .results
        .remove(0);
    // libtea-client reports the server's 404 NOT_IMPLEMENTED as `CleFetch::NotImplemented`.
    let cle = service.get_product_cle(product.uuid).await.unwrap();
    assert!(matches!(cle, CleFetch::NotImplemented { .. }), "{cle:?}");
    let unknown = uuid::Uuid::nil();
    let errors: [ClientError; 5] = [
        service.get_product(ProductId::from_uuid(unknown)).await.unwrap_err(),
        service
            .get_product_release(ProductReleaseId::from_uuid(unknown))
            .await
            .unwrap_err(),
        service
            .get_component(ComponentId::from_uuid(unknown))
            .await
            .unwrap_err(),
        service
            .get_latest_artifact(ArtifactId::from_uuid(unknown))
            .await
            .unwrap_err(),
        service
            .get_product_cle(ProductId::from_uuid(unknown))
            .await
            .unwrap_err(),
    ];
    for err in errors {
        assert_eq!(
            api_error(&err),
            Some((404, Some(TeaErrorCode::ObjectUnknown))),
            "{err:?}"
        );
    }
    // A product UUID is not a product release.
    let err = service
        .get_product_release(ProductReleaseId::from_tea_uuid(*product.uuid.as_tea_uuid()))
        .await
        .unwrap_err();
    assert_eq!(
        api_error(&err),
        Some((404, Some(TeaErrorCode::ObjectUnknown))),
        "{err:?}"
    );
}
