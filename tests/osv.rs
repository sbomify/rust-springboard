//! Vulnerability scans, with a stand-in for osv-scanner, so no test needs the binary or the
//! network. The stand-in is this test binary itself, copied under the name
//! `osv-scanner-stand-in-<mode>`: started under that name, `main` acts as osv-scanner instead of
//! running the tests. That works on every platform (a shell script wouldn't on Windows), so this
//! file has its own `main` (`harness = false` in Cargo.toml).

mod common;

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::Duration;

use common::{publish, spring_boot_jar, start};
use rusty_springboard::purl::MavenCoordinates;
use rusty_springboard::resolver::ScanError;
use serde_json::{Value, json};
use wiremock::MockServer;

const STAND_IN: &str = "osv-scanner-stand-in-";

/// The finding the stand-in reports for an SBOM that contains `VULNERABLE`.
fn finding() -> Value {
    json!([{
        "package": {"name": "org.yaml:snakeyaml", "version": "1.33", "ecosystem": "Maven",
                    "purl": "pkg:maven/org.yaml/snakeyaml@1.33"},
        "vulnerabilities": [{"id": "GHSA-mjmj-j48q-9wg2", "aliases": ["CVE-2022-1471"],
            "summary": "SnakeYaml Constructor RCE",
            "affected": [{"package": {"name": "org.yaml:snakeyaml", "ecosystem": "Maven"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}]}]}],
        "groups": [{"ids": ["GHSA-mjmj-j48q-9wg2"], "aliases": ["CVE-2022-1471"], "max_severity": "8.3"}]
    }])
}

/// Act as osv-scanner v2 (`mode` is `ok` or `down`): report one vulnerability for every SBOM that
/// contains `VULNERABLE`, reject (as osv-scanner does) any run that includes an SBOM containing
/// `BROKEN`, and fail every run in `down` mode. Each run's files are appended to `runs.log` beside
/// the executable. Returns the exit code.
fn act_as_scanner(mode: &str) -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--version") {
        println!("osv-scanner version: 2.9.9");
        return 0;
    }
    let (mut out, mut files) = (None, Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--output-file" => out = it.next().cloned(),
            "--lockfile" => files.extend(it.next().cloned()),
            _ => {}
        }
    }
    let exe = std::env::current_exe().unwrap();
    let log = exe.parent().unwrap().join("runs.log");
    let mut line = std::fs::read_to_string(&log).unwrap_or_default();
    line.push_str(&files.join(" "));
    line.push('\n');
    std::fs::write(&log, line).unwrap();
    if mode == "down" {
        eprintln!("fetching vulnerabilities: connection refused");
        return 127;
    }
    let content = |f: &String| std::fs::read_to_string(f).unwrap_or_default();
    if let Some(f) = files.iter().find(|f| content(f).contains("BROKEN")) {
        eprintln!("failed: extracting as sbom/cdx-json: {f}: bad document");
        return 127;
    }
    let mut found = 0;
    let results: Vec<Value> = files
        .iter()
        .map(|f| {
            let packages = if content(f).contains("VULNERABLE") {
                found = 1;
                finding()
            } else {
                json!([])
            };
            json!({"source": {"path": f, "type": "sbom"}, "packages": packages})
        })
        .collect();
    std::fs::write(out.unwrap(), serde_json::to_vec(&json!({"results": results})).unwrap()).unwrap();
    found
}

/// A stand-in for osv-scanner in `dir`, in `mode`: this binary, linked or copied under its name.
fn stand_in(dir: &Path, mode: &str) -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let name = format!("{STAND_IN}{mode}{}", std::env::consts::EXE_SUFFIX);
    let path = dir.join(name);
    if std::fs::hard_link(&exe, &path).is_err() {
        std::fs::copy(&exe, &path).unwrap();
    }
    path
}

type Test = fn() -> Pin<Box<dyn Future<Output = ()>>>;

fn main() {
    let exe = std::env::current_exe().unwrap();
    let stem = exe.file_stem().and_then(|s| s.to_str()).unwrap_or_default();
    if let Some(mode) = stem.strip_prefix(STAND_IN) {
        std::process::exit(act_as_scanner(mode));
    }
    let tests: [(&str, Test); 3] = [
        ("findings_are_a_tea_vulnerabilities_artifact", || {
            Box::pin(findings_are_a_tea_vulnerabilities_artifact())
        }),
        ("scans_store_findings_by_sbom", || {
            Box::pin(scans_store_findings_by_sbom())
        }),
        ("an_unavailable_scanner_records_nothing", || {
            Box::pin(an_unavailable_scanner_records_nothing())
        }),
    ];
    let filters: Vec<String> = std::env::args().skip(1).filter(|a| !a.starts_with('-')).collect();
    let mut failed = 0;
    let mut ran = 0;
    for (name, test) in tests {
        if !filters.is_empty() && !filters.iter().any(|f| name.contains(f.as_str())) {
            continue;
        }
        ran += 1;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| runtime.block_on(test()))).is_ok();
        println!("test {name} ... {}", if ok { "ok" } else { "FAILED" });
        if !ok {
            failed += 1;
        }
    }
    println!(
        "\ntest result: {}. {} passed; {failed} failed; 0 ignored; 0 measured; 0 filtered out",
        if failed == 0 { "ok" } else { "FAILED" },
        ran - failed
    );
    std::process::exit(i32::from(failed > 0));
}

fn runs(dir: &Path) -> Vec<usize> {
    std::fs::read_to_string(dir.join("runs.log"))
        .unwrap_or_default()
        .lines()
        .map(|l| l.split_whitespace().count())
        .collect()
}

fn sbom(name: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {"type": "application", "name": name, "version": "1.0.0"}},
        "components": [{"type": "library", "name": "snakeyaml", "version": "1.33",
                        "purl": "pkg:maven/org.yaml/snakeyaml@1.33"}]
    }))
    .unwrap()
}

/// Publish `com.example:<name>:1.0.0` with an SBOM naming `marker`, and store it.
async fn stored(repo: &MockServer, server: &common::TestServer, name: &str, marker: &str) {
    let jar = spring_boot_jar(Some(&sbom(marker)));
    publish(
        repo,
        &format!("com/example/{name}/1.0.0/{name}-1.0.0.jar"),
        jar,
        true,
        Duration::ZERO,
    )
    .await;
    let coords = MavenCoordinates::parse(&format!("pkg:maven/com.example/{name}@1.0.0")).unwrap();
    server.resolver.release(&coords).await.unwrap().unwrap();
}

async fn report(server: &common::TestServer, name: &str) -> Value {
    let url = format!(
        "{}/vulnerabilities?purl=pkg:maven/com.example/{name}@1.0.0",
        server.root
    );
    serde_json::from_slice(&reqwest::get(url).await.unwrap().bytes().await.unwrap()).unwrap()
}

async fn scans_store_findings_by_sbom() {
    let tools = tempfile::tempdir().unwrap();
    let scanner = stand_in(tools.path(), "ok");
    let repo = MockServer::start().await;
    let server = start(Some(&repo), |s| {
        s.osv_scanner_path = Some(scanner.clone());
        s.osv_batch_size = 10;
    })
    .await;
    stored(&repo, &server, "vulnerable", "app-VULNERABLE").await;
    stored(&repo, &server, "clean", "app-clean").await;
    stored(&repo, &server, "broken", "app-BROKEN").await;
    // The same document in another jar: scanned once.
    stored(&repo, &server, "copy", "app-clean").await;

    // Before a scan, nothing is claimed either way.
    let before = report(&server, "vulnerable").await;
    assert_eq!(before["scanned"], 0);
    assert!(before["sboms"][0]["scan"].is_null());

    let summary = server.resolver.scan_vulnerabilities(None, false).await.unwrap();
    assert_eq!((summary.scanned, summary.vulnerable, summary.unreadable), (3, 1, 1));
    // One batch run, failed on the broken SBOM, then each of the three on its own.
    assert_eq!(runs(tools.path()), [3, 1, 1, 1]);

    let vulnerable = report(&server, "vulnerable").await;
    let scan = &vulnerable["sboms"][0]["scan"];
    assert_eq!(scan["scanner"], "osv-scanner 2.9.9");
    let finding = &scan["findings"][0];
    assert_eq!(finding["id"], "CVE-2022-1471");
    assert_eq!(finding["aliases"], json!(["GHSA-mjmj-j48q-9wg2"]));
    assert_eq!(finding["severity"], "high");
    assert_eq!(finding["fixed"], json!(["2.0"]));

    let clean = report(&server, "clean").await;
    assert_eq!(clean["sboms"][0]["scan"]["findings"], json!([]));
    assert!(clean["sboms"][0]["scan"]["error"].is_null());
    let broken = report(&server, "broken").await;
    assert!(
        broken["sboms"][0]["scan"]["error"]
            .as_str()
            .unwrap()
            .contains("extracting as sbom")
    );

    // Nothing is due again until the rescan interval, unless everything is asked for.
    assert_eq!(
        server.resolver.scan_vulnerabilities(None, false).await.unwrap().scanned,
        0
    );
    assert_eq!(
        server
            .resolver
            .scan_vulnerabilities(Some(2), true)
            .await
            .unwrap()
            .scanned,
        2
    );
}

async fn an_unavailable_scanner_records_nothing() {
    let tools = tempfile::tempdir().unwrap();
    let scanner = stand_in(tools.path(), "down");
    let repo = MockServer::start().await;
    let server = start(Some(&repo), |s| s.osv_scanner_path = Some(scanner.clone())).await;
    stored(&repo, &server, "vulnerable", "app-VULNERABLE").await;

    let err = server.resolver.scan_vulnerabilities(None, false).await.unwrap_err();
    assert!(matches!(err, ScanError::Unavailable(_)), "{err}");
    assert!(report(&server, "vulnerable").await["sboms"][0]["scan"].is_null());

    // A missing binary is unavailable too.
    let server = start(Some(&repo), |s| {
        s.osv_scanner_path = Some(tools.path().join("no-such-binary"));
    })
    .await;
    assert!(matches!(
        server.resolver.scan_vulnerabilities(None, false).await,
        Err(ScanError::Unavailable(_))
    ));
    // Off: no path.
    let server = start(Some(&repo), |_| {}).await;
    assert!(matches!(
        server.resolver.scan_vulnerabilities(None, false).await,
        Err(ScanError::Disabled)
    ));
}

async fn findings_are_a_tea_vulnerabilities_artifact() {
    use libtea_core::enums::{ArtifactType, CollectionUpdateReasonType};
    let tools = tempfile::tempdir().unwrap();
    let scanner = stand_in(tools.path(), "ok");
    let repo = MockServer::start().await;
    let server = start(Some(&repo), |s| s.osv_scanner_path = Some(scanner.clone())).await;
    stored(&repo, &server, "vulnerable", "app-VULNERABLE").await;
    let service = server.service();
    let found = service
        .discover_identifier(None, Some("pkg:maven/com.example/vulnerable@1.0.0"))
        .await
        .unwrap();
    let before = service.get_product_release(found[0].product_release).await.unwrap();
    assert_eq!(before.latest_collection.version, 1);
    assert_eq!(before.latest_collection.artifacts.len(), 1);

    server.resolver.scan_vulnerabilities(None, false).await.unwrap();
    let after = service.get_product_release(found[0].product_release).await.unwrap();
    assert_eq!(after.latest_collection.version, 2);
    assert_eq!(
        after.latest_collection.update_reason.reason_type,
        CollectionUpdateReasonType::VexUpdated
    );
    let report = after
        .latest_collection
        .artifacts
        .iter()
        .find(|a| a.artifact_type == ArtifactType::Vulnerabilities)
        .expect("a VULNERABILITIES artifact");
    let url = format!("{}/artifact/{}/latest/download", server.base(), report.uuid);
    let body = reqwest::get(url).await.unwrap().bytes().await.unwrap();
    let doc: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(doc["vulnerabilities"][0]["id"], "CVE-2022-1471");
    assert_eq!(
        doc["vulnerabilities"][0]["affects"][0]["ref"],
        "pkg:maven/org.yaml/snakeyaml@1.33"
    );
    assert_eq!(
        doc["vulnerabilities"][0]["recommendation"],
        "Upgrade org.yaml:snakeyaml to 2.0"
    );
    // It is a valid CycloneDX 1.6 document.
    let validation =
        rusty_springboard::validate::validate("CycloneDX/1.6", "application/vnd.cyclonedx+json", body.as_ref());
    assert_eq!(validation.as_flag(), Some(true), "{:?}", validation.error());

    // The same findings again: nothing changes.
    server.resolver.scan_vulnerabilities(None, true).await.unwrap();
    let again = service.get_product_release(found[0].product_release).await.unwrap();
    assert_eq!(again.latest_collection, after.latest_collection);
    // It isn't an SBOM: not on the pages' SBOM list, not scanned itself.
    let json = report_json(&server).await;
    assert_eq!(json["sbom_count"], 1);
}

async fn report_json(server: &common::TestServer) -> Value {
    let url = format!("{}/package/com.example/vulnerable/1.0.0.json", server.root);
    serde_json::from_slice(&reqwest::get(url).await.unwrap().bytes().await.unwrap()).unwrap()
}
