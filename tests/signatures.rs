//! OpenPGP signatures of jars (`.asc`), against a fake repository and a fake keyserver.

mod common;

use std::time::Duration;

use common::{cyclonedx, eventually, publish, spring_boot_jar, start};
use pgp::composed::{
    ArmorOptions, DetachedSignature, KeyType, SecretKeyParamsBuilder, SignedPublicKey, SignedSecretKey,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData};
use pgp::types::{KeyDetails, Password, Timestamp};
use rusty_springboard::purl::MavenCoordinates;
use rusty_springboard::signatures::{SignatureRecord, SignatureStatus};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const DIR: &str = "com/example/demo/1.0.0";
const PURL: &str = "pkg:maven/com.example/demo@1.0.0";

fn keygen() -> SignedSecretKey {
    let mut params = SecretKeyParamsBuilder::default();
    params
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("Release Bot <release@example.com>".into());
    params.build().unwrap().generate(rand::thread_rng()).unwrap()
}

fn sign(key: &SignedSecretKey, data: &[u8]) -> String {
    DetachedSignature::sign_binary_data(
        rand::thread_rng(),
        &key.primary_key,
        &Password::empty(),
        HashAlgorithm::Sha256,
        data,
    )
    .unwrap()
    .to_armored_string(ArmorOptions::default())
    .unwrap()
}

fn public(key: &SignedSecretKey) -> SignedPublicKey {
    key.to_public_key()
}

fn revoked(key: &SignedSecretKey) -> SignedPublicKey {
    let mut public = key.to_public_key();
    let mut config = SignatureConfig::v4(
        SignatureType::KeyRevocation,
        key.primary_key.algorithm(),
        HashAlgorithm::Sha256,
    );
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::IssuerFingerprint(key.fingerprint())).unwrap(),
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
    ];
    let revocation = config
        .sign_key(&key.primary_key, &Password::empty(), &public.primary_key)
        .unwrap();
    public.details.revocation_signatures.push(revocation);
    public
}

fn fingerprint(key: &SignedSecretKey) -> String {
    format!("{:X}", key.fingerprint())
}

async fn serve(server: &MockServer, at: &str, body: impl Into<Vec<u8>>) {
    Mock::given(method("GET"))
        .and(path(at.to_owned()))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body.into()))
        .mount(server)
        .await;
}

async fn serve_key(keyserver: &MockServer, key: &SignedSecretKey, public: &SignedPublicKey) {
    serve(
        keyserver,
        &format!("/vks/v1/by-fingerprint/{}", fingerprint(key)),
        public.to_armored_string(ArmorOptions::default()).unwrap(),
    )
    .await;
}

/// A repository with the demo jar and its POM; `asc` signs (jar bytes, POM bytes), if given.
async fn repository(asc: Option<(&SignedSecretKey, Option<&[u8]>)>) -> (MockServer, Vec<u8>) {
    let repo = MockServer::start().await;
    let jar = spring_boot_jar(Some(&cyclonedx("com.example", "demo", "1.0.0")));
    let pom = b"<project><modelVersion>4.0.0</modelVersion></project>".to_vec();
    publish(
        &repo,
        &format!("{DIR}/demo-1.0.0.jar"),
        jar.clone(),
        true,
        Duration::ZERO,
    )
    .await;
    serve(&repo, &format!("/maven2/{DIR}/demo-1.0.0.pom"), pom.clone()).await;
    if let Some((key, signed)) = asc {
        let signed = signed.unwrap_or(&jar);
        serve(&repo, &format!("/maven2/{DIR}/demo-1.0.0.jar.asc"), sign(key, signed)).await;
        serve(&repo, &format!("/maven2/{DIR}/demo-1.0.0.pom.asc"), sign(key, &pom)).await;
    }
    (repo, jar)
}

/// Look the release up, then wait for its signature check.
async fn checked(server: &common::TestServer) -> SignatureRecord {
    let coords = MavenCoordinates::parse(PURL).unwrap();
    server.resolver.release(&coords).await.unwrap().unwrap();
    let store = server.resolver.store().clone();
    let key = coords.component_key();
    let read = || {
        let (store, key) = (store.clone(), key.clone());
        async move {
            store
                .call(move |s| s.component(&key))
                .await
                .unwrap()
                .and_then(|c| c.signature)
        }
    };
    eventually("the signature check", || {
        let check = read();
        async move { check.await.is_some() }
    })
    .await;
    read().await.unwrap()
}

#[tokio::test]
async fn verified_jar_and_pom() {
    let key = keygen();
    let (repo, _) = repository(Some((&key, None))).await;
    let keyserver = MockServer::start().await;
    serve_key(&keyserver, &key, &public(&key)).await;
    let server = start(Some(&repo), |s| {
        s.keyserver_url = format!("{}/", keyserver.uri()).parse().unwrap();
    })
    .await;

    let record = checked(&server).await;
    match &record.jar {
        SignatureStatus::Verified {
            fingerprint: fp,
            user_ids,
            signed_at,
        } => {
            assert_eq!(*fp, fingerprint(&key));
            assert_eq!(user_ids, &["Release Bot <release@example.com>"]);
            assert!(signed_at.is_some());
        }
        other => panic!("expected verified, got {other:?}"),
    }
    assert_eq!(record.pom.as_deref(), Some("verified"));

    // TEA points at the .asc; /signature reports the check.
    let found = server.service().discover_identifier(None, Some(PURL)).await.unwrap();
    let release = server
        .service()
        .get_product_release(found[0].product_release)
        .await
        .unwrap();
    let component = &release.release.components[0];
    let component_release = server
        .service()
        .get_component_release(component.release.unwrap())
        .await
        .unwrap();
    let distribution = &component_release.release.distributions.as_ref().unwrap()[0];
    assert!(
        distribution
            .signature_url
            .as_deref()
            .unwrap()
            .ends_with("demo-1.0.0.jar.asc")
    );
    let body: serde_json::Value = serde_json::from_slice(
        &reqwest::get(format!("{}/signature?purl={PURL}", server.root))
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["components"][0]["signature"]["status"], "verified");
    assert_eq!(body["components"][0]["signature"]["fingerprint"], fingerprint(&key));

    // The key is revoked later: the next re-check fails the jar.
    keyserver.reset().await;
    serve_key(&keyserver, &key, &revoked(&key)).await;
    assert_eq!(server.resolver.recheck_keys(Duration::ZERO).await.unwrap(), 1);
    let key_id = MavenCoordinates::parse(PURL).unwrap().component_key();
    let after = server
        .resolver
        .store()
        .call(move |s| s.component(&key_id))
        .await
        .unwrap()
        .unwrap()
        .signature
        .unwrap();
    assert!(
        matches!(&after.jar, SignatureStatus::Failed { reason, .. } if reason.contains("revoked")),
        "{after:?}"
    );
}

#[tokio::test]
async fn tampered_jar_fails() {
    let key = keygen();
    // The .asc signs other bytes than the jar the repository serves.
    let (repo, _) = repository(Some((&key, Some(b"another jar")))).await;
    let keyserver = MockServer::start().await;
    serve_key(&keyserver, &key, &public(&key)).await;
    let server = start(Some(&repo), |s| {
        s.keyserver_url = format!("{}/", keyserver.uri()).parse().unwrap();
    })
    .await;
    let record = checked(&server).await;
    assert!(
        matches!(&record.jar, SignatureStatus::Failed { reason, fingerprint: Some(fp) }
            if reason.contains("does not match") && *fp == fingerprint(&key)),
        "{record:?}"
    );
    // The POM's own signature still holds.
    assert_eq!(record.pom.as_deref(), Some("verified"));
}

#[tokio::test]
async fn missing_signature_is_not_available() {
    let (repo, _) = repository(None).await;
    let server = start(Some(&repo), |_| {}).await;
    let record = checked(&server).await;
    assert_eq!(record.jar, SignatureStatus::NotAvailable);
    assert_eq!(record.pom.as_deref(), Some("not_available"));
}

#[tokio::test]
async fn unknown_key() {
    let key = keygen();
    let (repo, _) = repository(Some((&key, None))).await;
    let keyserver = MockServer::start().await; // knows no keys
    let server = start(Some(&repo), |s| {
        s.keyserver_url = format!("{}/", keyserver.uri()).parse().unwrap();
    })
    .await;
    let record = checked(&server).await;
    assert_eq!(
        record.jar,
        SignatureStatus::UnknownKey {
            issuer: fingerprint(&key)
        }
    );
}

#[tokio::test]
async fn revoked_key_fails() {
    let key = keygen();
    let (repo, _) = repository(Some((&key, None))).await;
    let keyserver = MockServer::start().await;
    serve_key(&keyserver, &key, &revoked(&key)).await;
    let server = start(Some(&repo), |s| {
        s.keyserver_url = format!("{}/", keyserver.uri()).parse().unwrap();
    })
    .await;
    let record = checked(&server).await;
    assert!(
        matches!(&record.jar, SignatureStatus::Failed { reason, .. } if reason.contains("revoked")),
        "{record:?}"
    );
}

#[tokio::test]
async fn disabled() {
    let key = keygen();
    let (repo, _) = repository(Some((&key, None))).await;
    let server = start(Some(&repo), |s| s.signature_verification = false).await;
    let record = checked(&server).await;
    assert_eq!(record.jar, SignatureStatus::Disabled);
    let asked: Vec<_> = repo
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| {
            std::path::Path::new(r.url.path())
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("asc"))
        })
        .collect();
    assert!(asked.is_empty(), "no .asc is fetched");
}

#[tokio::test]
async fn module_sources_javadoc_and_trusted_keys() {
    use rusty_springboard::signatures::{Trust, TrustedKeys};
    let key = keygen();
    let other = keygen();
    let (repo, _) = repository(Some((&key, None))).await;
    // Module metadata and sources, signed; javadoc published without a signature (left out).
    let module = br#"{"formatVersion":"1.1"}"#.to_vec();
    let sources = b"PK fake sources".to_vec();
    serve(&repo, &format!("/maven2/{DIR}/demo-1.0.0.module"), module.clone()).await;
    serve(
        &repo,
        &format!("/maven2/{DIR}/demo-1.0.0.module.asc"),
        sign(&key, &module),
    )
    .await;
    serve(&repo, &format!("/maven2/{DIR}/demo-1.0.0-sources.jar"), sources.clone()).await;
    // Signed by another key over other bytes: fails.
    serve(
        &repo,
        &format!("/maven2/{DIR}/demo-1.0.0-sources.jar.asc"),
        sign(&key, b"different"),
    )
    .await;
    serve(
        &repo,
        &format!("/maven2/{DIR}/demo-1.0.0-javadoc.jar"),
        b"javadoc".to_vec(),
    )
    .await;
    let keyserver = MockServer::start().await;
    serve_key(&keyserver, &key, &public(&key)).await;
    let trusted = |fp: String| {
        TrustedKeys::parse(&format!(
            "[[group]]\nprefix = \"com.example\"\nfingerprints = [\"{fp}\"]\n"
        ))
        .unwrap()
    };
    let server = start(Some(&repo), |s| {
        s.keyserver_url = format!("{}/", keyserver.uri()).parse().unwrap();
        s.trusted_keys = trusted(fingerprint(&key));
    })
    .await;
    let record = checked(&server).await;
    assert!(matches!(record.jar, SignatureStatus::Verified { .. }), "{record:?}");
    assert_eq!(record.trust, Some(Trust::Trusted));
    assert_eq!(record.files.get("module").map(String::as_str), Some("verified"));
    assert_eq!(record.files.get("sources").map(String::as_str), Some("failed"));
    assert!(!record.files.contains_key("javadoc"), "no .asc: left out");

    // The same jar, under a list that names another key.
    let server = start(Some(&repo), |s| {
        s.keyserver_url = format!("{}/", keyserver.uri()).parse().unwrap();
        s.trusted_keys = trusted(fingerprint(&other));
    })
    .await;
    assert_eq!(checked(&server).await.trust, Some(Trust::Untrusted));
    // And /signature reports it.
    let body: serde_json::Value = serde_json::from_slice(
        &reqwest::get(format!("{}/signature?purl={PURL}", server.root))
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["components"][0]["signature"]["trust"], "untrusted");
    assert_eq!(body["components"][0]["signature"]["files"]["module"], "verified");
}
