//! The TEA conformance suite of libtea-rs (`libtea_client::conformance`, py-libtea's checks for
//! TEA 1.x) against the real server: wiremock Maven repository, embedded server, `/v1.0.0` mount.
//!
//! Every check passes, or is skipped with a stated reason. Only the CLE checks may skip: Maven
//! publishes no lifecycle data, so the server answers CLE with `NOT_IMPLEMENTED`. Any other skip
//! fails the test.

mod common;

use std::fmt::Write as _;
use std::time::Duration;

use common::{cyclonedx, publish, spring_boot_jar, start};
use libtea_client::conformance::{self, CHECKS, CLE_CHECKS, CheckStatus, Context};
use libtea_core::{Purl, Tei};
use rusty_springboard::purl::MavenCoordinates;
use wiremock::MockServer;

#[tokio::test]
async fn the_server_passes_the_libtea_conformance_suite() {
    let repo = MockServer::start().await;
    // Two products, so pageToken has a second page to follow.
    for artifact in ["demo", "orders"] {
        publish(
            &repo,
            &format!("com/example/{artifact}/1.0.0/{artifact}-1.0.0.jar"),
            spring_boot_jar(Some(&cyclonedx("com.example", artifact, "1.0.0"))),
            true,
            Duration::ZERO,
        )
        .await;
    }
    let server = start(Some(&repo), |_| {}).await;
    for artifact in ["demo", "orders"] {
        let coords = MavenCoordinates::parse(&format!("pkg:maven/com.example/{artifact}@1.0.0")).unwrap();
        server.resolver.release(&coords).await.unwrap().unwrap();
    }
    let purl = Purl::parse("pkg:maven/com.example/demo@1.0.0").unwrap();
    let tei = Tei::from_purl("tea.example.com", &purl).unwrap();

    let (results, ctx) = conformance::run(&server.service(), Context::with_tei(tei.as_str())).await;
    assert_eq!(results.len(), CHECKS.len());
    let mut report = String::new();
    for r in &results {
        let _ = writeln!(report, "{:<36} {:<5} {}", r.name, r.status.as_str(), r.message);
    }
    for r in &results {
        match r.status {
            CheckStatus::Pass => {}
            CheckStatus::Skip if CLE_CHECKS.contains(&r.name) => {}
            _ => panic!("{} did not pass: {}\n\n{report}", r.name, r.message),
        }
    }
    // The run reached the whole graph from the TEI.
    assert!(ctx.product.is_some() && ctx.component_release.is_some() && ctx.artifact.is_some());
    println!("{report}");
}
