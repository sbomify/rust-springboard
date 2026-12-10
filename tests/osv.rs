//! Vulnerability scans, with a stand-in for osv-scanner (a shell script), so no test needs the
//! binary or the network.
#![cfg(unix)]

mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{publish, spring_boot_jar, start};
use rusty_springboard::purl::MavenCoordinates;
use rusty_springboard::resolver::ScanError;
use serde_json::{Value, json};
use wiremock::MockServer;

/// A stand-in for osv-scanner v2. It reports one vulnerability for every SBOM that contains
/// `VULNERABLE`, rejects (as osv-scanner does) any run that includes an SBOM containing `BROKEN`,
/// and fails every run with `down` as its mode. Each run's files are appended to `log`.
fn stand_in(dir: &Path, mode: &str) -> PathBuf {
    let log = dir.join("runs.log");
    let script = dir.join("osv-scanner");
    std::fs::write(
        &script,
        format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "osv-scanner version: 2.9.9"; exit 0; fi
out=""; files=""
while [ $# -gt 0 ]; do
  case "$1" in
    --output-file) out="$2"; shift 2;;
    --lockfile) files="$files $2"; shift 2;;
    *) shift;;
  esac
done
echo "$files" >> "{log}"
if [ "{mode}" = down ]; then echo "fetching vulnerabilities: connection refused" >&2; exit 127; fi
for f in $files; do
  if grep -q BROKEN "$f"; then echo "failed: extracting as sbom/cdx-json: $f: bad document" >&2; exit 127; fi
done
found=0; sep=""
printf '{{"results":[' > "$out"
for f in $files; do
  if grep -q VULNERABLE "$f"; then
    pkgs='[{{"package":{{"name":"org.yaml:snakeyaml","version":"1.33","ecosystem":"Maven","purl":"pkg:maven/org.yaml/snakeyaml@1.33"}},"vulnerabilities":[{{"id":"GHSA-mjmj-j48q-9wg2","aliases":["CVE-2022-1471"],"summary":"SnakeYaml Constructor RCE","affected":[{{"package":{{"name":"org.yaml:snakeyaml","ecosystem":"Maven"}},"ranges":[{{"type":"ECOSYSTEM","events":[{{"introduced":"0"}},{{"fixed":"2.0"}}]}}]}}]}}],"groups":[{{"ids":["GHSA-mjmj-j48q-9wg2"],"aliases":["CVE-2022-1471"],"max_severity":"8.3"}}]}}]'
    found=1
  else
    pkgs='[]'
  fi
  printf '%s{{"source":{{"path":"%s","type":"sbom"}},"packages":%s}}' "$sep" "$f" "$pkgs" >> "$out"
  sep=","
done
printf ']}}' >> "$out"
exit $found
"#,
            log = log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    script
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

#[tokio::test]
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

#[tokio::test]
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
