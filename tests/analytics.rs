//! Product analytics: events sent to a fake PostHog, never on the request path, and off without a key.

mod common;

use std::time::{Duration, Instant};

use common::{cyclonedx, publish, spring_boot_jar, start};
use serde_json::Value;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const PURL: &str = "pkg:maven/com.example/demo@1.0.0";
const IP: &str = "203.0.113.77";
const UA: &str = "libtea/26.12.0 (+https://example.com/ci-runner-7)";

async fn posthog(delay: Duration) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/batch/"))
        .respond_with(ResponseTemplate::new(200).set_delay(delay))
        .mount(&server)
        .await;
    server
}

/// Every event PostHog received.
async fn events(ph: &MockServer) -> Vec<Value> {
    ph.received_requests()
        .await
        .unwrap()
        .iter()
        .flat_map(|r| {
            let body: Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!(body["api_key"], "phc_test");
            body["batch"].as_array().cloned().unwrap_or_default()
        })
        .collect()
}

async fn repo() -> MockServer {
    let repo = MockServer::start().await;
    publish(
        &repo,
        "com/example/demo/1.0.0/demo-1.0.0.jar",
        spring_boot_jar(Some(&cyclonedx("com.example", "demo", "1.0.0"))),
        true,
        Duration::ZERO,
    )
    .await;
    repo
}

async fn server_with(ph: &MockServer, repo: &MockServer) -> common::TestServer {
    let host = format!("{}/", ph.uri());
    let server = start(Some(repo), move |s| {
        s.posthog_api_key = "phc_test".into();
        s.posthog_host = host.parse().unwrap();
    })
    .await;
    server
        .resolver
        .start_analytics(&rusty_springboard::config::Settings {
            posthog_api_key: "phc_test".into(),
            posthog_host: format!("{}/", ph.uri()).parse().unwrap(),
            ..Default::default()
        })
        .await
        .unwrap();
    server
}

fn client() -> reqwest::Client {
    reqwest::Client::builder().user_agent(UA).build().unwrap()
}

async fn get(server: &common::TestServer, path: &str) -> reqwest::Response {
    client()
        .get(format!("{}{path}", server.base()))
        .header("x-forwarded-for", IP)
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn api_events_are_anonymous() {
    let ph = posthog(Duration::ZERO).await;
    let repo = repo().await;
    let server = server_with(&ph, &repo).await;

    let found = get(&server, &format!("/discovery?purl={PURL}")).await;
    assert_eq!(found.status(), 200);
    let release: Value = serde_json::from_slice(&found.bytes().await.unwrap()).unwrap();
    let release_uuid = release[0]["productReleaseUuid"].as_str().unwrap().to_owned();
    let full: Value = serde_json::from_slice(
        &get(&server, &format!("/productRelease/{release_uuid}/collection/latest"))
            .await
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    let artifact = full["artifacts"][0]["uuid"].as_str().unwrap().to_owned();
    assert_eq!(
        get(&server, &format!("/artifact/{artifact}/latest/download"))
            .await
            .status(),
        200
    );
    assert_eq!(
        get(&server, "/discovery?purl=pkg:maven/com.example/demo")
            .await
            .status(),
        404
    );

    let mut seen = Vec::new();
    for _ in 0..100 {
        seen = events(&ph).await;
        let names: Vec<&str> = seen.iter().filter_map(|e| e["event"].as_str()).collect();
        if [
            "tea_api_called",
            "sbom_lookup",
            "sbom_lookup_failed",
            "sbom_downloaded",
            "release_indexed",
        ]
        .iter()
        .all(|n| names.contains(n))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let find = |name: &str| {
        seen.iter()
            .find(|e| e["event"] == name)
            .unwrap_or_else(|| panic!("no {name} in {seen:#?}"))
            .clone()
    };

    let lookup = find("sbom_lookup");
    let props = &lookup["properties"];
    assert_eq!(props["package"], "pkg:maven/com.example/demo");
    assert_eq!(props["version"], "1.0.0");
    assert_eq!(props["has_sbom"], true);
    assert_eq!(props["sbom_formats"], serde_json::json!(["CycloneDX"]));
    assert_eq!(props["client"], "libtea");
    assert_eq!(props["client_version"], "26.12.0");
    assert_eq!(props["$process_person_profile"], false);
    let id = lookup["distinct_id"].as_str().unwrap();
    assert!(id.starts_with("anon-"));

    let call = find("tea_api_called");
    assert_eq!(call["properties"]["endpoint"], "discovery");
    assert_eq!(call["properties"]["status_code"], 200);
    assert_eq!(call["properties"]["versioned_url"], true);
    assert_eq!(call["distinct_id"], id, "one caller, one id");

    assert_eq!(find("sbom_lookup_failed")["properties"]["reason"], "unversioned");
    assert_eq!(find("sbom_downloaded")["properties"]["artifact_uuid"], artifact);
    let indexed = find("release_indexed");
    assert_eq!(indexed["distinct_id"], "rusty-springboard");
    assert_eq!(indexed["properties"]["has_sbom"], true);

    // Neither the IP nor the User-Agent ever leaves the process.
    for r in ph.received_requests().await.unwrap() {
        let body = String::from_utf8_lossy(&r.body);
        assert!(!body.contains(IP), "the IP was sent");
        assert!(!body.contains("ci-runner-7"), "the User-Agent was sent");
    }
}

#[tokio::test]
async fn a_slow_posthog_never_slows_a_request() {
    let ph = posthog(Duration::from_secs(5)).await;
    let repo = repo().await;
    let server = server_with(&ph, &repo).await;
    get(&server, &format!("/discovery?purl={PURL}")).await;
    for _ in 0..20 {
        let started = Instant::now();
        assert_eq!(get(&server, &format!("/discovery?purl={PURL}")).await.status(), 200);
        assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
    }
}

#[tokio::test]
async fn pages_carry_the_browser_snippet_only_with_a_key() {
    let ph = posthog(Duration::ZERO).await;
    let repo = repo().await;
    let on = server_with(&ph, &repo).await;
    let html = reqwest::get(format!("{}/packages", on.root))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(html.contains("posthog.init(\"phc_test\""));
    let tag = html.split("var page = ").nth(1).unwrap().split(';').next().unwrap();
    assert!(tag.contains("package_list"), "{tag}");
    assert!(html.contains("data-ph-event=\"package_list_filtered\""));

    let off = start(Some(&repo), |_| {}).await;
    assert!(off.resolver.analytics().is_none());
    let html = reqwest::get(format!("{}/packages", off.root))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!html.contains("posthog"));
}
