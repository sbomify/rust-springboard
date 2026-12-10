//! Schema validation against the upstream specifications' own test documents.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use rusty_springboard::sbom_format;
use rusty_springboard::validate::{self, Validation};

fn fixtures(dir: &str) -> Vec<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/sboms")
        .join(dir);
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no fixtures in {}", dir.display());
    files
}

/// Detect and validate a file, streamed, as the server does. `None` if it isn't recognised.
fn check(path: &Path) -> Option<(String, Validation)> {
    let mut prefix = vec![0; 64 * 1024];
    let n = File::open(path).unwrap().read(&mut prefix).unwrap();
    let detected = sbom_format::inspect(&prefix[..n], || File::open(path).ok())?.detected;
    let reader = BufReader::new(File::open(path).unwrap());
    Some((
        detected.format.clone(),
        validate::validate(&detected.format, detected.media_type, reader),
    ))
}

#[test]
fn upstream_valid_documents_are_valid() {
    // Upstream examples that break a rule of the specification no schema keyword expresses: this
    // one gives two different workspaces the bom-ref "workspace-1", which CycloneDX says MUST be
    // unique (its own invalid-component-ref examples are exactly that, and are invalid).
    const BREAK_THE_SPEC: &[&str] = &["valid-formulation-1.5.json"];
    let mut files = fixtures("cyclonedx/valid");
    files.extend(fixtures("spdx"));
    for path in files {
        let (format, result) = check(&path).unwrap_or_else(|| panic!("{} not recognised", path.display()));
        if BREAK_THE_SPEC.contains(&path.file_name().unwrap().to_str().unwrap()) {
            assert!(result.error().is_some_and(|e| e.contains("bom-ref")), "{result:?}");
            continue;
        }
        assert_eq!(result, Validation::Valid, "{} ({format})", path.display());
    }
}

#[test]
fn upstream_invalid_documents_are_invalid() {
    let mut caught = 0;
    for path in fixtures("cyclonedx/invalid") {
        let name = path.file_name().unwrap().to_str().unwrap();
        // A document whose bomFormat is wrong isn't recognised as an SBOM, so it is never stored.
        let Some((format, result)) = check(&path) else {
            assert!(name.starts_with("invalid-bomformat"), "{name} not recognised");
            continue;
        };
        assert!(
            matches!(result, Validation::Invalid(_)),
            "{name} ({format}) passed validation"
        );
        caught += 1;
    }
    assert!(caught >= 60, "only {caught} invalid documents caught");
}

mod common;

#[tokio::test]
async fn stored_sboms_carry_their_validation() {
    use common::{cyclonedx, publish, spring_boot_jar, start};
    use std::time::Duration;
    use wiremock::MockServer;

    let repo = MockServer::start().await;
    let good = cyclonedx("com.example", "good", "1.0.0");
    let mut bad: serde_json::Value = serde_json::from_slice(&cyclonedx("com.example", "bad", "1.0.0")).unwrap();
    bad["components"][0]["type"] = serde_json::json!("widget");
    let bad = serde_json::to_vec(&bad).unwrap();
    for (name, sbom) in [("good", &good), ("bad", &bad)] {
        publish(
            &repo,
            &format!("com/example/{name}/1.0.0/{name}-1.0.0.jar"),
            spring_boot_jar(Some(sbom)),
            true,
            Duration::ZERO,
        )
        .await;
    }
    let server = start(Some(&repo), |_| {}).await;
    let service = server.service();

    let note = |name: &'static str| {
        let service = service.clone();
        async move {
            let purl = format!("pkg:maven/com.example/{name}@1.0.0");
            let found = service.discover_identifier(None, Some(&purl)).await.unwrap();
            let release = service.get_product_release(found[0].product_release).await.unwrap();
            release.latest_collection.artifacts[0].formats[0].description.clone()
        }
    };
    assert_eq!(
        note("good").await.as_deref(),
        Some("Conforms to the CycloneDX 1.6 JSON schema")
    );
    let bad_note = note("bad").await.unwrap();
    assert!(
        bad_note.starts_with("Does not conform to the CycloneDX 1.6 JSON schema: /components/0/type"),
        "{bad_note}"
    );

    // The admin API lists it.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router = rusty_springboard::admin::router(server.resolver.clone());
    tokio::spawn(rusty_springboard::admin::serve(listener, router));
    let body = reqwest::get(format!("{base}/sboms/invalid"))
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let invalid: Vec<rusty_springboard::store::InvalidSbom> = serde_json::from_slice(&body).unwrap();
    assert_eq!(invalid.len(), 1);
    assert_eq!(invalid[0].product_purl, "pkg:maven/com.example/bad");
    assert_eq!(invalid[0].path, "META-INF/sbom/application.cdx.json");
}

#[test]
fn upstream_tag_value_examples_are_valid() {
    for name in ["SPDXTagExample-v2.2.spdx", "SPDXTagExample-v2.3.spdx"] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/sboms/spdx")
            .join(name);
        let (format, result) = check(&path).unwrap();
        assert_eq!(result, Validation::Valid, "{name} ({format})");
    }
}
