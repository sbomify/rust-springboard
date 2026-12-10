//! Public pages: package pages and their twins, the listing, the sitemap, robots and llms.txt.

mod common;

use std::time::Duration;

use common::{cyclonedx, eventually, publish, spdx, spring_boot_jar, start};
use rusty_springboard::jobs::{self, NewJob};
use rusty_springboard::purl::MavenCoordinates;
use rusty_springboard::store::now;
use wiremock::MockServer;

async fn stored(repo: &MockServer, server: &common::TestServer, artifact: &str, version: &str, sbom: Vec<u8>) {
    publish(
        repo,
        &format!("com/example/{artifact}/{version}/{artifact}-{version}.jar"),
        spring_boot_jar(Some(&sbom)),
        true,
        Duration::ZERO,
    )
    .await;
    let coords = MavenCoordinates::parse(&format!("pkg:maven/com.example/{artifact}@{version}")).unwrap();
    server.resolver.release(&coords).await.unwrap().unwrap();
}

/// HTML as text, with the `&#x2f;` escaping of attribute slashes undone.
async fn page_text(server: &common::TestServer, path: &str) -> String {
    get(server, path).await.text().await.unwrap().replace("&#x2f;", "/")
}

async fn get(server: &common::TestServer, path: &str) -> reqwest::Response {
    reqwest::Client::builder()
        .no_gzip()
        .build()
        .unwrap()
        .get(format!("{}{path}", server.root))
        .send()
        .await
        .unwrap()
}

async fn catalog() -> (MockServer, common::TestServer) {
    let repo = MockServer::start().await;
    let server = start(Some(&repo), |_| {}).await;
    stored(
        &repo,
        &server,
        "orders",
        "1.0.0",
        cyclonedx("com.example", "orders", "1.0.0"),
    )
    .await;
    stored(
        &repo,
        &server,
        "billing",
        "2.1.0",
        cyclonedx("com.example", "billing", "2.1.0"),
    )
    .await;
    stored(&repo, &server, "billing", "2.2.0", spdx()).await;
    // Wait for the listing to catch up.
    // Wait for the listing to have all three: the upkeep task may run between two saves.
    eventually("the listing", || async {
        get(&server, "/packages.md")
            .await
            .text()
            .await
            .unwrap()
            .matches("](")
            .count()
            >= 3
    })
    .await;
    (repo, server)
}

#[tokio::test]
async fn package_page_and_twins() {
    let (_repo, server) = catalog().await;
    let path = "/package/com.example/orders/1.0.0";
    let canonical = format!("{}{path}", server.root);

    let page = get(&server, path).await;
    assert_eq!(page.status(), 200);
    assert!(
        page.headers()["cache-control"]
            .to_str()
            .unwrap()
            .contains("stale-if-error")
    );
    let html = page.text().await.unwrap().replace("&#x2f;", "/");
    assert!(html.contains("SBOM for com.example:orders <span class=\"version\">1.0.0</span>"));
    assert!(html.contains(&format!("<link rel=\"canonical\" href=\"{canonical}\">")));
    assert!(html.contains("application.cdx.json"));
    assert!(html.contains("/latest/download"));
    assert!(html.contains("pkg:maven/com.example/orders@1.0.0"));
    assert!(html.contains("href=\"/package/com.example/orders/1.0.0.md\""));

    let md = get(&server, &format!("{path}.md")).await;
    assert_eq!(md.status(), 200);
    assert_eq!(md.headers()["x-robots-tag"], "noindex");
    assert_eq!(
        md.headers()["link"],
        format!("<{canonical}>; rel=\"canonical\"").as_str()
    );
    assert!(
        md.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/markdown")
    );
    let md = md.text().await.unwrap();
    assert!(md.starts_with("# SBOM for com.example:orders 1.0.0"));
    assert!(md.contains(&format!("({}/artifact/", server.root)));

    let json = get(&server, &format!("{path}.json")).await;
    assert_eq!(json.status(), 200);
    assert_eq!(json.headers()["x-robots-tag"], "noindex");
    let json: serde_json::Value = serde_json::from_slice(&json.bytes().await.unwrap()).unwrap();
    assert_eq!(json["url"], canonical);
    assert_eq!(json["formats"], serde_json::json!(["CycloneDX"]));
    let sbom = &json["components"][0]["sboms"][0];
    assert!(sbom["download_url"].as_str().unwrap().starts_with(&server.root));
    assert_eq!(sbom["valid"], true);
    assert!(sbom["vulnerability_count"].is_null(), "not scanned: nothing claimed");

    // Unknown, not Maven-shaped, and queued.
    assert_eq!(get(&server, "/package/com.example/orders/9.9.9").await.status(), 404);
    assert_eq!(get(&server, "/package/com.example/orders/9.9.9.md").await.status(), 404);
    assert_eq!(get(&server, "/package/com..example/x/1").await.status(), 404);
    let job = NewJob::archive(MavenCoordinates::parse("pkg:maven/com.example/queued@1.0").unwrap());
    server
        .resolver
        .store()
        .call(move |s| s.enqueue(&[job], jobs::PRIORITY_REFRESH, None))
        .await
        .unwrap();
    let queued = get(&server, "/package/com.example/queued/1.0").await;
    assert_eq!(queued.status(), 503);
    assert_eq!(queued.headers()["retry-after"], "3600");
}

#[tokio::test]
async fn listing_home_and_agents() {
    let (_repo, server) = catalog().await;
    assert_eq!(get(&server, "/packages").await.status(), 200);
    let all = page_text(&server, "/packages").await;
    // By name, then release order.
    let billing = all.find("/package/com.example/billing/2.1.0").unwrap();
    let billing2 = all.find("/package/com.example/billing/2.2.0").unwrap();
    let orders = all.find("/package/com.example/orders/1.0.0").unwrap();
    assert!(billing < billing2 && billing2 < orders);
    assert!(all.contains("3 releases found"));

    let spdx = page_text(&server, "/packages?format=SPDX").await;
    assert!(spdx.contains("billing/2.2.0") && !spdx.contains("orders/1.0.0"));
    let md = get(&server, "/packages.md?format=CycloneDX").await;
    assert_eq!(md.headers()["x-robots-tag"], "noindex");
    let md = md.text().await.unwrap();
    assert!(md.contains("2 Spring Boot releases ship a CycloneDX SBOM"));
    assert_eq!(get(&server, "/packages?page=2").await.status(), 404);
    assert_eq!(get(&server, "/packages?format=XML").await.status(), 404);

    let home = page_text(&server, "/").await;
    assert!(home.contains("SBOMs for Spring Boot applications"));
    let index = get(&server, "/index.md").await.text().await.unwrap();
    assert!(index.contains("Releases with an SBOM: 3"));
    let llms = get(&server, "/llms.txt").await.text().await.unwrap();
    assert!(llms.contains(&format!("{}/package/<groupId>/<artifactId>/<version>", server.root)));
    let robots = get(&server, "/robots.txt").await.text().await.unwrap();
    assert!(robots.contains("Disallow: /v1.0.0"));
    assert!(robots.contains(&format!("Sitemap: {}/sitemap.xml", server.root)));

    let css = get(&server, "/static/css/site.css").await;
    assert_eq!(css.status(), 200);
    assert!(css.headers()["content-type"].to_str().unwrap().starts_with("text/css"));
    assert_eq!(get(&server, "/static/../Cargo.toml").await.status(), 404);
}

#[tokio::test]
async fn sitemap_over_http() {
    let (_repo, server) = catalog().await;
    // The upkeep task may have run between two of the three saves: wait for all three pages.
    eventually("the sitemap", || async {
        get(&server, "/sitemap-1.xml")
            .await
            .text()
            .await
            .unwrap()
            .matches("<url>")
            .count()
            == 3
    })
    .await;
    let index = get(&server, "/sitemap.xml").await.text().await.unwrap();
    assert!(index.contains(&format!("<loc>{}/sitemap-pages.xml</loc>", server.root)));
    let shard = get(&server, "/sitemap-1.xml").await.text().await.unwrap();
    assert_eq!(shard.matches("<url>").count(), 3);
    assert!(shard.contains(&format!("<loc>{}/package/com.example/orders/1.0.0</loc>", server.root)));
    assert_eq!(get(&server, "/sitemap-2.xml").await.status(), 404);

    let client = reqwest::Client::builder().no_gzip().build().unwrap();
    let gz = client
        .get(format!("{}/sitemap-1.xml", server.root))
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(gz.headers()["content-encoding"], "gzip");
    assert_eq!(gz.headers()["vary"], "Accept-Encoding");
    let mut xml = String::new();
    std::io::Read::read_to_string(
        &mut flate2::read::GzDecoder::new(gz.bytes().await.unwrap().as_ref()),
        &mut xml,
    )
    .unwrap();
    // Background upkeep can bump a lastmod between the two requests, so compare without them.
    assert_eq!(without_lastmod(&xml), without_lastmod(&shard));
}

fn without_lastmod(xml: &str) -> String {
    let mut out = String::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<lastmod>") {
        out.push_str(&rest[..start]);
        let end = rest[start..].find("</lastmod>").expect("closed lastmod");
        rest = &rest[start + end + "</lastmod>".len()..];
    }
    out.push_str(rest);
    out
}

/// A resolver with no page upkeep task and no signature checks, so nothing but the test changes the
/// sitemap.
async fn quiet_server(repo: &MockServer) -> common::TestServer {
    use rusty_springboard::config::Settings;
    use rusty_springboard::maven::MavenRepository;
    use rusty_springboard::resolver::Resolver;
    use rusty_springboard::store::Store;
    let settings = Settings {
        maven_repository_url: Some(format!("{}/maven2/", repo.uri()).parse().unwrap()),
        signature_verification: false,
        ..Settings::default()
    };
    let client = reqwest::Client::new();
    let maven = MavenRepository::new(
        settings.maven_repository_url.clone().unwrap(),
        client.clone(),
        settings.max_archive_bytes,
    );
    let sbom_dir = tempfile::tempdir().unwrap();
    let resolver = Resolver::new(
        Store::in_memory(sbom_dir.path()).unwrap(),
        Some(maven),
        client,
        &settings,
    );
    resolver.spawn_worker().await.unwrap();
    common::TestServer {
        root: String::new(),
        resolver,
        sbom_dir,
    }
}

#[tokio::test]
async fn sitemap_shards_are_stable() {
    let repo = MockServer::start().await;
    let server = quiet_server(&repo).await;
    let store = server.resolver.store().clone();
    let update = |at: i64| {
        let store = store.clone();
        async move { store.call(move |s| s.update_sitemap(at, 2)).await.unwrap() }
    };
    let shards = || {
        let store = store.clone();
        async move {
            store
                .call(|s| {
                    let mut out = Vec::new();
                    for (shard, _) in s.sitemap_shards()? {
                        for (purl, version, lastmod) in s.sitemap_shard(shard)? {
                            out.push((shard, format!("{purl}@{version}"), lastmod));
                        }
                    }
                    Ok(out)
                })
                .await
                .unwrap()
        }
    };

    for v in ["1.0", "2.0", "3.0"] {
        stored(&repo, &server, "app", v, cyclonedx("com.example", "app", v)).await;
    }
    assert_eq!(update(100).await, (3, 0, 0));
    let first = shards().await;
    assert_eq!(
        first.iter().map(|(s, p, _)| (*s, p.as_str())).collect::<Vec<_>>(),
        [
            (1, "pkg:maven/com.example/app@1.0"),
            (1, "pkg:maven/com.example/app@2.0"),
            (2, "pkg:maven/com.example/app@3.0"),
        ]
    );
    // Nothing changed: nothing moves.
    assert_eq!(update(200).await, (0, 0, 0));
    assert_eq!(shards().await, first);

    // New pages fill the last shard, then a new one; old ones keep theirs.
    for v in ["4.0", "5.0"] {
        stored(&repo, &server, "app", v, cyclonedx("com.example", "app", v)).await;
    }
    assert_eq!(update(300).await, (2, 0, 0));
    let second = shards().await;
    assert_eq!(&second[..3], &first[..]);
    assert_eq!(second[3].0, 2);
    assert_eq!(second[4].0, 3);

    // A page whose content changes (a vulnerability scan) moves its lastmod, and only its own.
    let sha = store
        .call(|s| Ok(s.release("pkg:maven/com.example/app", "2.0")?.unwrap()))
        .await
        .unwrap()
        .components[0]
        .sboms[0]
        .sha256
        .clone();
    store
        .call(move |s| {
            s.save_osv_scans(
                "osv-scanner test",
                now(),
                &[(sha, rusty_springboard::osv::ScanResult::default())],
            )
        })
        .await
        .unwrap();
    assert_eq!(update(400).await, (0, 1, 0));
    let third = shards().await;
    for (before, after) in second.iter().zip(&third) {
        if after.1.ends_with("@2.0") {
            assert_eq!(after.2, 400);
        } else {
            assert_eq!(before, after);
        }
    }
}
