//! Verify the OpenPGP signatures Maven Central requires beside every file (`<file>.asc`): the Maven
//! counterpart of pypi-tea's PEP 740 attestations.
//!
//! - **What it means.** `verified` says the jar's bytes were signed by the key with that
//!   fingerprint, and that the key was neither revoked nor expired when it signed. It does **not**
//!   say the key belongs to the project: nothing ties a Maven groupId to an OpenPGP key.
//! - **The whole jar is needed** (the signature covers every byte), far more traffic than the range
//!   reads used for SBOMs. So it runs as a [`PRIORITY_SIGNATURE`](crate::jobs::PRIORITY_SIGNATURE)
//!   job after the SBOMs are stored, never on the lookup path. The jar is streamed through the
//!   verifier chunk by chunk, never held in memory or written to disk, and capped at
//!   `SPRINGBOARD_MAX_ARCHIVE_BYTES`.
//! - **Keys** are fetched by the signature's issuer fingerprint (or key ID) from a keyserver's VKS
//!   API (`keys.openpgp.org` by default), cached in DuckDB (at most [`MAX_KEY_BYTES`] each), and
//!   re-fetched every `SPRINGBOARD_KEY_RECHECK_SECONDS` so a later revocation is noticed.
//! - The `.pom`'s signature is checked too (a POM is small), and reported beside the jar's.

use std::io::{self, Read};

use bytes::Bytes;
use pgp::composed::{Deserializable, DetachedSignature, SignedPublicKey};
use pgp::packet::{PublicKey, PublicSubkey, Signature, SignatureType};
use pgp::types::KeyDetails;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::maven::{FetchError, RepoAuth, authorize, read_bounded};
use crate::models::Seconds;

/// Largest `.asc` read.
pub const MAX_SIGNATURE_BYTES: u64 = 64 * 1024;
/// Largest public key (certificate) accepted from the keyserver. keys.openpgp.org strips third-party
/// signatures, so real keys are a few KB.
pub const MAX_KEY_BYTES: u64 = 1024 * 1024;
/// Largest `.pom` whose signature is checked.
pub const MAX_POM_BYTES: u64 = 4 * 1024 * 1024;
/// Most user IDs kept from a key, and longest of each.
const MAX_USER_IDS: usize = 20;
const MAX_USER_ID_CHARS: usize = 256;

/// The signature check of one jar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SignatureStatus {
    /// Signed by the key with this fingerprint, which was valid when it signed.
    Verified {
        /// The primary key's fingerprint, upper-case hex.
        fingerprint: String,
        /// The key's user IDs (as the key states them; not verified).
        user_ids: Vec<String>,
        /// When the signature was made.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signed_at: Option<Seconds>,
    },
    /// The repository has no `.asc` for it.
    NotAvailable,
    /// The signing key can't be fetched from the keyserver.
    UnknownKey {
        /// The issuer the signature names (fingerprint or key ID).
        issuer: String,
    },
    /// A bad signature, a revoked or expired key, or a signature over different bytes.
    Failed {
        /// Why.
        reason: String,
        /// The key's fingerprint, when it was found.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fingerprint: Option<String>,
    },
    /// The jar couldn't be checked (over the size limit).
    Unchecked {
        /// Why.
        reason: String,
    },
    /// Signature verification is turned off (`SPRINGBOARD_SIGNATURE_VERIFICATION=false`).
    Disabled,
}

impl SignatureStatus {
    /// The status name, as serialised.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Verified { .. } => "verified",
            Self::NotAvailable => "not_available",
            Self::UnknownKey { .. } => "unknown_key",
            Self::Failed { .. } => "failed",
            Self::Unchecked { .. } => "unchecked",
            Self::Disabled => "disabled",
        }
    }
}

/// Whether a verified key is on the trusted list of the artifact's groupId
/// (`SPRINGBOARD_TRUSTED_KEYS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    /// The signing key is on the list.
    Trusted,
    /// The groupId has a list and the signing key is not on it.
    Untrusted,
}

/// Signing keys trusted per groupId prefix, from a TOML file:
///
/// ```toml
/// [[group]]
/// prefix = "org.springframework"   # the groupId, and every groupId under it
/// fingerprints = ["9E2A0F7C..."]   # primary-key fingerprints, hex
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedKeys(Vec<(String, Vec<String>)>);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustedFile {
    #[serde(default)]
    group: Vec<TrustedGroup>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustedGroup {
    prefix: String,
    fingerprints: Vec<String>,
}

impl TrustedKeys {
    /// Parse a trusted-keys file.
    pub fn parse(text: &str) -> Result<Self, String> {
        let file: TrustedFile = toml::from_str(text).map_err(|e| e.to_string())?;
        let mut groups = Vec::new();
        for g in file.group {
            if g.prefix.is_empty() || !g.prefix.split('.').all(|p| !p.is_empty()) {
                return Err(format!("group prefix {:?} is not a groupId", g.prefix));
            }
            let mut fps = Vec::new();
            for fp in g.fingerprints {
                let fp: String = fp
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect::<String>()
                    .to_ascii_uppercase();
                if !matches!(fp.len(), 40 | 64) || !fp.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!("{fp:?} is not a v4 or v6 key fingerprint"));
                }
                fps.push(fp);
            }
            groups.push((g.prefix, fps));
        }
        // Longest prefix first, so the most specific group decides.
        groups.sort_by_key(|(p, _)| std::cmp::Reverse(p.len()));
        Ok(Self(groups))
    }

    /// Whether this has any group.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The trust of `fingerprint` for `group_id`: `None` when no prefix covers the groupId.
    #[must_use]
    pub fn trust(&self, group_id: &str, fingerprint: &str) -> Option<Trust> {
        let (_, fps) = self.0.iter().find(|(prefix, _)| {
            group_id == prefix
                || group_id
                    .strip_prefix(prefix.as_str())
                    .is_some_and(|r| r.starts_with('.'))
        })?;
        Some(if fps.iter().any(|f| f.eq_ignore_ascii_case(fingerprint)) {
            Trust::Trusted
        } else {
            Trust::Untrusted
        })
    }
}

/// The files published beside a main archive whose signatures are checked too, by name: the
/// Gradle module metadata, and the sources and javadoc jars.
pub const OTHER_FILES: [(&str, &str); 3] = [
    ("module", ".module"),
    ("sources", "-sources.jar"),
    ("javadoc", "-javadoc.jar"),
];

/// The signature check of a jar, and of its `.pom`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureRecord {
    /// The jar's.
    #[serde(flatten)]
    pub jar: SignatureStatus,
    /// The `.pom`'s, by status name (`verified`, `not_available`, `unknown_key`, `failed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pom: Option<String>,
    /// The other files published beside a main archive that have a `.asc` ([`OTHER_FILES`]), by
    /// name, with their status names.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub files: std::collections::BTreeMap<String, String>,
    /// Whether the jar's (verified) signing key is on its groupId's trusted list; absent when the
    /// groupId has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<Trust>,
    /// When it was checked.
    pub checked_at: Seconds,
}

/// Who a signature says signed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Issuer {
    /// A fingerprint, upper-case hex.
    Fingerprint(String),
    /// A 64-bit key ID, upper-case hex (older signatures name only this).
    KeyId(String),
}

impl Issuer {
    /// Its upper-case hex: the cache key of the key it names.
    #[must_use]
    pub fn hex(&self) -> &str {
        match self {
            Self::Fingerprint(h) | Self::KeyId(h) => h,
        }
    }
}

/// Parse a detached signature, ASCII-armored (as Maven Central requires) or binary.
pub fn parse_signature(bytes: &[u8]) -> Result<Signature, String> {
    let detached = match DetachedSignature::from_armor_single(bytes) {
        Ok((sig, _headers)) => sig,
        Err(armored) => DetachedSignature::from_bytes(bytes).map_err(|_| format!("unreadable signature: {armored}"))?,
    };
    Ok(detached.signature)
}

/// The issuer a signature names: its fingerprint if it has one, else its key ID.
pub fn issuer(signature: &Signature) -> Option<Issuer> {
    if let Some(fp) = signature.issuer_fingerprint().first() {
        return Some(Issuer::Fingerprint(format!("{fp:X}")));
    }
    signature
        .issuer_key_id()
        .first()
        .map(|id| Issuer::KeyId(hex::encode_upper(id.as_ref())))
}

/// The key that made a signature: the primary key or one of its subkeys.
#[derive(Debug, Clone)]
pub enum Signer {
    /// The primary key.
    Primary(PublicKey),
    /// A signing subkey.
    Subkey(PublicSubkey),
}

/// A key found fit to have made `signature`, with what to record about it.
#[derive(Debug, Clone)]
pub struct CheckedKey {
    /// The key to verify the data with.
    pub signer: Signer,
    /// The primary key's fingerprint, upper-case hex.
    pub fingerprint: String,
    /// User IDs.
    pub user_ids: Vec<String>,
}

/// Parse an armored public key.
pub fn parse_key(armored: &[u8]) -> Result<SignedPublicKey, String> {
    SignedPublicKey::from_armor_single(armored)
        .map(|(key, _)| key)
        .map_err(|e| format!("unreadable key: {e}"))
}

/// The primary key's fingerprint, upper-case hex.
#[must_use]
pub fn primary_fingerprint(key: &SignedPublicKey) -> String {
    format!("{:X}", key.primary_key.fingerprint())
}

/// Whether the key (primary) carries a revocation.
#[must_use]
pub fn is_revoked(key: &SignedPublicKey) -> bool {
    !key.details.revocation_signatures.is_empty()
}

fn matches(issuer: &Issuer, key: &impl KeyDetails) -> bool {
    match issuer {
        Issuer::Fingerprint(fp) => format!("{:X}", key.fingerprint()) == *fp,
        Issuer::KeyId(id) => hex::encode_upper(key.legacy_key_id().as_ref()) == *id,
    }
}

/// Whether a key created at `created`, expiring `expiration` after that, had expired by `at`.
fn expired(created: u32, expiration: Option<std::time::Duration>, at: Option<u32>) -> bool {
    match (expiration, at) {
        (Some(e), Some(at)) if !e.is_zero() => u64::from(at) > u64::from(created) + e.as_secs(),
        _ => false,
    }
}

/// Check that `key` can have made `signature`: its self-signatures hold, neither it nor the subkey
/// that signed is revoked, and it hadn't expired when the signature was made. `Err` is the reason it
/// can't.
pub fn check_key(key: &SignedPublicKey, signature: &Signature, issuer: &Issuer) -> Result<CheckedKey, String> {
    key.verify_bindings()
        .map_err(|e| format!("the key's self-signatures don't verify: {e}"))?;
    if is_revoked(key) {
        return Err("the key is revoked".to_owned());
    }
    let signed_at = signature.created().map(pgp::types::Timestamp::as_secs);
    let primary_expiration = key
        .details
        .users
        .iter()
        .flat_map(|u| u.signatures.iter())
        .chain(key.details.direct_signatures.iter())
        .find_map(Signature::key_expiration_time)
        .map(std::time::Duration::from);
    let signer = if matches(issuer, &key.primary_key) {
        Signer::Primary(key.primary_key.clone())
    } else {
        let sub = key
            .public_subkeys
            .iter()
            .find(|s| matches(issuer, &s.key))
            .ok_or_else(|| "the key has no (sub)key matching the signature's issuer".to_owned())?;
        if sub
            .signatures
            .iter()
            .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation))
        {
            return Err("the signing subkey is revoked".to_owned());
        }
        let sub_expiration = sub
            .signatures
            .iter()
            .find_map(Signature::key_expiration_time)
            .map(std::time::Duration::from);
        if expired(sub.key.created_at().as_secs(), sub_expiration, signed_at) {
            return Err("the signing subkey had expired when it signed".to_owned());
        }
        Signer::Subkey(sub.key.clone())
    };
    if expired(key.primary_key.created_at().as_secs(), primary_expiration, signed_at) {
        return Err("the key had expired when it signed".to_owned());
    }
    let user_ids = key
        .details
        .users
        .iter()
        .take(MAX_USER_IDS)
        .map(|u| {
            String::from_utf8_lossy(u.id.id())
                .chars()
                .take(MAX_USER_ID_CHARS)
                .collect()
        })
        .collect();
    Ok(CheckedKey {
        signer,
        fingerprint: primary_fingerprint(key),
        user_ids,
    })
}

/// Verify `signature` over `data` with `signer`. Blocking: `data` is read to its end.
pub fn verify(signature: &Signature, signer: &Signer, data: impl Read) -> Result<(), String> {
    let result = match signer {
        Signer::Primary(k) => signature.verify(k, data),
        Signer::Subkey(k) => signature.verify(k, data),
    };
    result.map_err(|e| format!("the signature does not match: {e}"))
}

/// A keyserver speaking the VKS API (`/vks/v1/by-fingerprint/…`, `/vks/v1/by-keyid/…`).
#[derive(Clone)]
pub struct Keyserver {
    base: Url,
    client: reqwest::Client,
}

impl Keyserver {
    /// The keyserver at `base`.
    #[must_use]
    pub fn new(base: Url, client: reqwest::Client) -> Self {
        Self { base, client }
    }

    /// The armored key `issuer` names; `Ok(None)` when the keyserver doesn't have it (or it is over
    /// [`MAX_KEY_BYTES`]).
    pub async fn fetch(&self, issuer: &Issuer) -> Result<Option<Vec<u8>>, FetchError> {
        let path = match issuer {
            Issuer::Fingerprint(fp) => format!("vks/v1/by-fingerprint/{fp}"),
            Issuer::KeyId(id) => format!("vks/v1/by-keyid/{id}"),
        };
        let url = self
            .base
            .join(&path)
            .map_err(|e| FetchError(format!("{path}: {e}")))?
            .to_string();
        let resp = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| FetchError(format!("{url}: {e}")))?;
        match resp.status() {
            StatusCode::OK => read_bounded(resp, &url, MAX_KEY_BYTES).await,
            StatusCode::NOT_FOUND | StatusCode::GONE => Ok(None),
            s => Err(FetchError(format!("{url}: HTTP {s}"))),
        }
    }
}

/// A file's detached signature from the repository; `Ok(None)` when there is no `.asc`.
pub async fn fetch_signature(
    client: &reqwest::Client,
    auth: Option<&RepoAuth>,
    file_url: &str,
) -> Result<Option<Vec<u8>>, FetchError> {
    let url = format!("{file_url}.asc");
    let resp = authorize(auth, client.get(&url), &url)
        .send()
        .await
        .map_err(|e| FetchError(format!("{url}: {e}")))?;
    match resp.status() {
        StatusCode::OK => read_bounded(resp, &url, MAX_SIGNATURE_BYTES).await,
        s if s.is_client_error() && s != StatusCode::TOO_MANY_REQUESTS => Ok(None),
        s => Err(FetchError(format!("{url}: HTTP {s}"))),
    }
}

/// What streaming a file through the verifier found.
#[derive(Debug)]
pub enum Streamed {
    /// It was read to the end: the verifier's verdict.
    Done(Result<(), String>),
    /// It is over `max` bytes; not checked.
    TooLarge,
    /// The repository doesn't have it.
    Missing,
}

/// Download `url` and verify `signature` over it, streaming the body through the verifier on the
/// blocking pool: never in memory whole, never on disk. At most `max` bytes.
pub async fn verify_download(
    client: &reqwest::Client,
    auth: Option<&RepoAuth>,
    url: &str,
    max: u64,
    signature: Signature,
    signer: Signer,
) -> Result<Streamed, FetchError> {
    let resp = authorize(auth, client.get(url), url)
        .send()
        .await
        .map_err(|e| FetchError(format!("{url}: {e}")))?;
    match resp.status() {
        StatusCode::OK => {}
        StatusCode::NOT_FOUND | StatusCode::GONE => return Ok(Streamed::Missing),
        s => return Err(FetchError(format!("{url}: HTTP {s}"))),
    }
    if resp.content_length().is_some_and(|n| n > max) {
        return Ok(Streamed::TooLarge);
    }
    let (tx, rx) = tokio::sync::mpsc::channel::<io::Result<Bytes>>(4);
    let verifier = tokio::task::spawn_blocking(move || {
        verify(
            &signature,
            &signer,
            ChannelReader {
                rx,
                chunk: Bytes::new(),
            },
        )
    });
    let mut resp = resp;
    let mut total = 0u64;
    let mut outcome = None;
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                total += chunk.len() as u64;
                if total > max {
                    outcome = Some(Streamed::TooLarge);
                    let _ = tx.send(Err(io::Error::other("too large"))).await;
                    break;
                }
                if tx.send(Ok(chunk)).await.is_err() {
                    // The verifier stopped early (a malformed signature): its verdict follows.
                    break;
                }
            }
            Ok(None) => break,
            Err(e) => {
                let _ = tx.send(Err(io::Error::other(e.to_string()))).await;
                drop(tx);
                let _ = verifier.await;
                return Err(FetchError(format!("{url}: {e}")));
            }
        }
    }
    drop(tx);
    let verdict = verifier
        .await
        .map_err(|e| FetchError(format!("verifying {url}: {e}")))?;
    Ok(outcome.unwrap_or(Streamed::Done(verdict)))
}

/// Reads the chunks an async task sends, from a blocking thread.
struct ChannelReader {
    rx: tokio::sync::mpsc::Receiver<io::Result<Bytes>>,
    chunk: Bytes,
}

impl Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.chunk.is_empty() {
            match self.rx.blocking_recv() {
                Some(Ok(chunk)) => self.chunk = chunk,
                Some(Err(e)) => return Err(e),
                None => return Ok(0),
            }
        }
        let n = buf.len().min(self.chunk.len());
        buf[..n].copy_from_slice(&self.chunk.split_to(n));
        Ok(n)
    }
}

/// Download a small file whole (a `.pom`), at most `max` bytes; `Ok(None)` if missing or larger.
pub async fn fetch_small(
    client: &reqwest::Client,
    auth: Option<&RepoAuth>,
    url: &str,
    max: u64,
) -> Result<Option<Vec<u8>>, FetchError> {
    let resp = authorize(auth, client.get(url), url)
        .send()
        .await
        .map_err(|e| FetchError(format!("{url}: {e}")))?;
    match resp.status() {
        StatusCode::OK => read_bounded(resp, url, max).await,
        s if s.is_client_error() && s != StatusCode::TOO_MANY_REQUESTS => Ok(None),
        s => Err(FetchError(format!("{url}: HTTP {s}"))),
    }
}

/// The URL of a jar's `.pom`: the same directory, `<artifactId>-<version>.pom`.
#[must_use]
pub fn pom_url(coords: &crate::purl::MavenCoordinates, jar_url: &str) -> Option<String> {
    sibling_url(coords, jar_url, ".pom")
}

/// The URL of a file published beside the archive at `jar_url`: its stem (without classifier and
/// extension, so a snapshot build keeps its timestamp) plus `suffix`.
#[must_use]
pub fn sibling_url(coords: &crate::purl::MavenCoordinates, jar_url: &str, suffix: &str) -> Option<String> {
    let classifier = coords.classifier.as_ref().map(|c| format!("-{c}")).unwrap_or_default();
    let stem = jar_url.strip_suffix(&format!("{classifier}.{}", coords.packaging))?;
    Some(format!("{stem}{suffix}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry() {
        let day = std::time::Duration::from_secs(86_400);
        assert!(!expired(100, None, Some(1_000_000)));
        assert!(!expired(100, Some(day), Some(100 + 86_400)));
        assert!(expired(100, Some(day), Some(100 + 86_401)));
        assert!(!expired(100, Some(std::time::Duration::ZERO), Some(u32::MAX)));
        assert!(!expired(100, Some(day), None));
    }

    #[test]
    fn trusted_keys() {
        let keys = TrustedKeys::parse(
            r#"
[[group]]
prefix = "org.example"
fingerprints = ["aaaa aaaa aaaa aaaa aaaa  aaaa aaaa aaaa aaaa aaaa"]
[[group]]
prefix = "org.example.special"
fingerprints = ["BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"]
"#,
        )
        .unwrap();
        let a = "A".repeat(40);
        let b = "B".repeat(40);
        assert_eq!(keys.trust("org.example", &a), Some(Trust::Trusted));
        assert_eq!(keys.trust("org.example.app", &a), Some(Trust::Trusted));
        assert_eq!(keys.trust("org.example.app", &b), Some(Trust::Untrusted));
        // The most specific prefix decides.
        assert_eq!(keys.trust("org.example.special.x", &b), Some(Trust::Trusted));
        assert_eq!(keys.trust("org.example.special", &a), Some(Trust::Untrusted));
        assert_eq!(keys.trust("org.examples", &a), None);
        assert_eq!(keys.trust("com.other", &a), None);
        assert!(TrustedKeys::parse("[[group]]\nprefix = \"x\"\nfingerprints = [\"zz\"]").is_err());
        assert!(TrustedKeys::parse("[[group]]\nprefix = \"a..b\"\nfingerprints = []").is_err());
        assert!(TrustedKeys::default().is_empty());
    }

    #[test]
    fn sibling_urls() {
        let c = crate::purl::MavenCoordinates::parse("pkg:maven/g/a@1.0-SNAPSHOT").unwrap();
        let url = "https://r.example.com/g/a/1.0-SNAPSHOT/a-1.0-20260101.000000-2.jar";
        assert_eq!(
            pom_url(&c, url).as_deref(),
            Some("https://r.example.com/g/a/1.0-SNAPSHOT/a-1.0-20260101.000000-2.pom")
        );
        assert_eq!(
            sibling_url(&c, url, "-sources.jar").as_deref(),
            Some("https://r.example.com/g/a/1.0-SNAPSHOT/a-1.0-20260101.000000-2-sources.jar")
        );
        let exec = crate::purl::MavenCoordinates::parse("pkg:maven/g/a@1.0?classifier=exec").unwrap();
        assert_eq!(
            pom_url(&exec, "https://r.example.com/g/a/1.0/a-1.0-exec.jar").as_deref(),
            Some("https://r.example.com/g/a/1.0/a-1.0.pom")
        );
    }

    #[test]
    fn statuses_serialise_flat() {
        let record = SignatureRecord {
            jar: SignatureStatus::Verified {
                fingerprint: "AB".into(),
                user_ids: vec!["Dev <dev@example.com>".into()],
                signed_at: Some(5),
            },
            pom: Some("verified".into()),
            files: std::collections::BTreeMap::new(),
            trust: None,
            checked_at: 9,
        };
        let json = serde_json::to_value(&record).unwrap();
        assert_eq!(json["status"], "verified");
        assert_eq!(json["fingerprint"], "AB");
        assert_eq!(serde_json::from_value::<SignatureRecord>(json).unwrap(), record);
        assert_eq!(
            serde_json::to_value(SignatureStatus::NotAvailable).unwrap(),
            serde_json::json!({"status": "not_available"})
        );
    }

    #[test]
    fn pom_urls() {
        let c = crate::purl::MavenCoordinates::parse("pkg:maven/g/demo@1.0?classifier=exec").unwrap();
        assert_eq!(
            pom_url(&c, "https://r/maven2/g/demo/1.0/demo-1.0-exec.jar").as_deref(),
            Some("https://r/maven2/g/demo/1.0/demo-1.0.pom")
        );
    }

    #[test]
    fn garbage_is_not_a_signature() {
        assert!(parse_signature(b"not a signature").is_err());
        assert!(parse_key(b"not a key").is_err());
    }
}
