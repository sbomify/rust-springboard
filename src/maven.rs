//! Read Spring Boot archives from a Maven repository.
//!
//! The first request is a suffix range (`Range: bytes=-65536`): its `206` carries the file size and,
//! for most jars, the whole central directory. The manifest and SBOM members are then read with one
//! range request each, so a 50 MB jar costs a few KB. A repository that ignores `Range` answers the
//! first request with the whole file, which is streamed to a scratch file on disk (never held in
//! memory) up to [`Settings::max_archive_bytes`](crate::config::Settings::max_archive_bytes).

use std::io::SeekFrom;

use libtea_core::ChecksumAlgorithm;
use reqwest::StatusCode;
use reqwest::header::{CONTENT_RANGE, LAST_MODIFIED, RANGE};
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _, AsyncWriteExt as _};
use url::Url;

use crate::blobs::{BlobStore, SpillFile};
use crate::models::{Digest, Seconds};
use crate::purl::MavenCoordinates;
use crate::zip::{Archive, ByteSource, TAIL_BYTES};

/// An upstream request that failed in a way worth retrying later: a network error, an unexpected
/// status, or a misbehaving server. Never stored.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{0}")]
pub struct FetchError(pub String);

impl FetchError {
    fn http(url: &str, e: &reqwest::Error) -> Self {
        Self(format!("{url}: {e}"))
    }

    fn status(url: &str, status: StatusCode) -> Self {
        Self(format!("{url}: HTTP {status}"))
    }
}

/// Read up to `max` bytes of a response body; `None` if it is longer.
pub(crate) async fn read_bounded(resp: reqwest::Response, url: &str, max: u64) -> Result<Option<Vec<u8>>, FetchError> {
    if resp.content_length().is_some_and(|n| n > max) {
        return Ok(None);
    }
    let mut resp = resp;
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| FetchError::http(url, &e))? {
        if (body.len() + chunk.len()) as u64 > max {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}

/// Stream a response body into `sink`, at most `max` bytes. `Ok(false)` if it is longer; the body is
/// never held in memory.
pub(crate) async fn stream_bounded(
    resp: reqwest::Response,
    url: &str,
    max: u64,
    sink: &mut crate::blobs::AsyncBlobWriter,
) -> Result<bool, FetchError> {
    if resp.content_length().is_some_and(|n| n > max) {
        return Ok(false);
    }
    let mut resp = resp;
    while let Some(chunk) = resp.chunk().await.map_err(|e| FetchError::http(url, &e))? {
        match sink.write(&chunk).await {
            Ok(()) => {}
            Err(crate::blobs::BlobError::TooLarge(_)) => return Ok(false),
            Err(e) => return Err(FetchError(format!("{url}: storing the body: {e}"))),
        }
    }
    Ok(true)
}

/// A credential for a private repository (Nexus, Artifactory, ...).
#[derive(Clone, PartialEq, Eq)]
pub enum Credential {
    /// HTTP Basic: a user name and password (or an Artifactory/Nexus user token).
    Basic {
        /// User name.
        username: String,
        /// Password.
        password: String,
    },
    /// `Authorization: Bearer <token>`.
    Bearer(String),
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Basic { username, .. } => write!(f, "Basic({username}, <redacted>)"),
            Self::Bearer(_) => f.write_str("Bearer(<redacted>)"),
        }
    }
}

/// Where a credential may be sent: only URLs under the repository's base (same scheme, host and
/// port, and under its path), never a redirect target elsewhere, a keyserver or PostHog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoAuth {
    base: Url,
    credential: Credential,
}

impl RepoAuth {
    /// A credential for the repository at `base`.
    #[must_use]
    pub fn new(base: Url, credential: Credential) -> Self {
        Self { base, credential }
    }

    /// Whether `url` is under the repository base.
    #[must_use]
    pub fn covers(&self, url: &str) -> bool {
        Url::parse(url).is_ok_and(|u| {
            u.scheme() == self.base.scheme()
                && u.host_str() == self.base.host_str()
                && u.port_or_known_default() == self.base.port_or_known_default()
                && u.path().starts_with(self.base.path())
        })
    }

    /// `request` with the credential, if `url` is under the repository base.
    #[must_use]
    pub fn apply(&self, request: reqwest::RequestBuilder, url: &str) -> reqwest::RequestBuilder {
        if !self.covers(url) {
            return request;
        }
        match &self.credential {
            Credential::Basic { username, password } => request.basic_auth(username, Some(password)),
            Credential::Bearer(token) => request.bearer_auth(token),
        }
    }
}

/// `request`, with `auth`'s credential if it covers `url`.
pub(crate) fn authorize(
    auth: Option<&RepoAuth>,
    request: reqwest::RequestBuilder,
    url: &str,
) -> reqwest::RequestBuilder {
    match auth {
        Some(a) => a.apply(request, url),
        None => request,
    }
}

/// Parse an HTTP date (`Last-Modified`).
#[must_use]
pub fn parse_http_date(value: &str) -> Option<Seconds> {
    jiff::fmt::rfc2822::parse(value).ok().map(|z| z.timestamp().as_second())
}

/// The bytes of a remote archive.
pub enum RemoteSource {
    /// Read with range requests.
    Ranged {
        /// HTTP client.
        client: reqwest::Client,
        /// The repository's credential.
        auth: Option<RepoAuth>,
        /// Archive URL.
        url: String,
        /// File size.
        size: u64,
    },
    /// The repository ignored `Range` and sent the whole file, now in a scratch file on disk.
    Whole {
        /// The scratch file, read by seeking.
        file: tokio::sync::Mutex<tokio::fs::File>,
        /// File size.
        size: u64,
        /// Deletes the scratch file when the archive is dropped.
        spill: SpillFile,
    },
}

impl ByteSource for RemoteSource {
    type Error = FetchError;

    fn size(&self) -> u64 {
        match self {
            Self::Ranged { size, .. } | Self::Whole { size, .. } => *size,
        }
    }

    async fn read_at(&self, offset: u64, len: u64) -> Result<Vec<u8>, FetchError> {
        match self {
            Self::Whole { file, spill, .. } => {
                let shown = spill.path().display().to_string();
                let io = |e: std::io::Error| FetchError(format!("{shown}: {e}"));
                let mut buf = vec![0u8; usize::try_from(len).map_err(|e| FetchError(e.to_string()))?];
                let mut file = file.lock().await;
                file.seek(SeekFrom::Start(offset)).await.map_err(io)?;
                file.read_exact(&mut buf).await.map_err(io)?;
                Ok(buf)
            }
            Self::Ranged { client, url, auth, .. } => {
                if len == 0 {
                    return Ok(Vec::new());
                }
                let resp = authorize(auth.as_ref(), client.get(url), url)
                    .header(RANGE, format!("bytes={offset}-{}", offset + len - 1))
                    .send()
                    .await
                    .map_err(|e| FetchError::http(url, &e))?;
                if resp.status() != StatusCode::PARTIAL_CONTENT {
                    return Err(FetchError::status(url, resp.status()));
                }
                let body = read_bounded(resp, url, len)
                    .await?
                    .ok_or_else(|| FetchError(format!("{url}: range response longer than asked")))?;
                if body.len() as u64 != len {
                    return Err(FetchError(format!("{url}: short range read")));
                }
                Ok(body)
            }
        }
    }
}

/// An archive found in the repository.
pub struct RemoteArchive {
    /// Its URL.
    pub url: String,
    /// Size in bytes.
    pub size: u64,
    /// `Last-Modified`.
    pub last_modified: Option<Seconds>,
    /// The archive, ready to read.
    pub archive: Archive<RemoteSource>,
}

/// What a lookup in the repository found.
pub enum Lookup {
    /// The repository doesn't have the file.
    NotFound,
    /// The archive is too large to read from a repository that ignores `Range`.
    TooLarge(String),
    /// The archive.
    Found(Box<RemoteArchive>),
}

/// A Maven repository (Maven Central, Nexus, Artifactory, ...).
#[derive(Clone)]
pub struct MavenRepository {
    base: Url,
    client: reqwest::Client,
    max_archive_bytes: u64,
    auth: Option<RepoAuth>,
}

fn parse_content_range(value: &str) -> Option<(u64, u64, u64)> {
    let rest = value.trim().strip_prefix("bytes ")?;
    let (range, total) = rest.split_once('/')?;
    let (start, end) = range.split_once('-')?;
    Some((start.parse().ok()?, end.parse().ok()?, total.parse().ok()?))
}

impl MavenRepository {
    /// A repository at `base` (with a trailing slash).
    #[must_use]
    pub fn new(base: Url, client: reqwest::Client, max_archive_bytes: u64) -> Self {
        Self {
            base,
            client,
            max_archive_bytes,
            auth: None,
        }
    }

    /// The same repository, sending `credential` with every request under its base.
    #[must_use]
    pub fn with_credential(mut self, credential: Option<Credential>) -> Self {
        self.auth = credential.map(|c| RepoAuth::new(self.base.clone(), c));
        self
    }

    /// The repository's credential, for other requests to it (signatures).
    #[must_use]
    pub fn auth(&self) -> Option<&RepoAuth> {
        self.auth.as_ref()
    }

    /// A GET of `url`, with the credential if it is under the base.
    fn get(&self, url: &str) -> reqwest::RequestBuilder {
        authorize(self.auth.as_ref(), self.client.get(url), url)
    }

    /// The URL of the archive `coords` names, if it has a version. A timestamped snapshot
    /// (`1.0-20240101.120000-3`) lives in its `-SNAPSHOT` directory.
    #[must_use]
    pub fn archive_url(&self, coords: &MavenCoordinates) -> Option<Url> {
        let file = coords.file_name()?;
        let dir = version_dir(coords.version.as_ref()?);
        let path = format!("{}/{}/{dir}/{file}", coords.group.replace('.', "/"), coords.artifact);
        // Coordinates are restricted to path-safe characters, so this stays under the base.
        self.base.join(&path).ok()
    }

    /// The timestamped version of the latest build of a `-SNAPSHOT`'s archive, from the snapshot
    /// directory's `maven-metadata.xml`. `Ok(None)` when the repository has no such metadata (a
    /// repository with non-unique snapshots serves the plain `-SNAPSHOT` file name instead).
    pub async fn snapshot_build(&self, coords: &MavenCoordinates) -> Result<Option<String>, FetchError> {
        let Some(version) = coords.version.as_deref().filter(|v| v.ends_with(SNAPSHOT)) else {
            return Ok(None);
        };
        let path = format!(
            "{}/{}/{version}/maven-metadata.xml",
            coords.group.replace('.', "/"),
            coords.artifact
        );
        let url = self
            .base
            .join(&path)
            .map_err(|e| FetchError(format!("{path}: {e}")))?
            .to_string();
        let resp = self.get(&url).send().await.map_err(|e| FetchError::http(&url, &e))?;
        match resp.status() {
            StatusCode::OK => {}
            StatusCode::NOT_FOUND | StatusCode::GONE => return Ok(None),
            s => return Err(FetchError::status(&url, s)),
        }
        let body = read_bounded(resp, &url, MAX_METADATA_BYTES)
            .await?
            .ok_or_else(|| FetchError(format!("{url}: over {MAX_METADATA_BYTES} bytes")))?;
        Ok(snapshot_value(
            &String::from_utf8_lossy(&body),
            version,
            coords.classifier.as_deref(),
            &coords.packaging,
        )
        .filter(|v| coords.with_version(v).is_ok()))
    }

    /// Open the archive `coords` names. If the repository ignores `Range`, the archive is streamed to
    /// a scratch file in `spill`. A `-SNAPSHOT` opens its latest build.
    pub async fn open(&self, coords: &MavenCoordinates, spill: &BlobStore) -> Result<Lookup, FetchError> {
        let build = match self.snapshot_build(coords).await? {
            Some(v) => coords.with_version(&v).ok(),
            None => None,
        };
        let Some(url) = self.archive_url(build.as_ref().unwrap_or(coords)) else {
            return Ok(Lookup::NotFound);
        };
        let url = url.to_string();
        let resp = self
            .get(&url)
            .header(RANGE, format!("bytes=-{TAIL_BYTES}"))
            .send()
            .await
            .map_err(|e| FetchError::http(&url, &e))?;
        let last_modified = resp
            .headers()
            .get(LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_http_date);
        match resp.status() {
            StatusCode::NOT_FOUND | StatusCode::GONE => Ok(Lookup::NotFound),
            StatusCode::PARTIAL_CONTENT => {
                let (start, end, size) = resp
                    .headers()
                    .get(CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_content_range)
                    .filter(|(s, e, total)| s <= e && e < total)
                    .ok_or_else(|| FetchError(format!("{url}: 206 without a usable Content-Range")))?;
                let tail = read_bounded(resp, &url, TAIL_BYTES)
                    .await?
                    .filter(|t| t.len() as u64 == end - start + 1)
                    .ok_or_else(|| FetchError(format!("{url}: range body does not match Content-Range")))?;
                let source = RemoteSource::Ranged {
                    client: self.client.clone(),
                    auth: self.auth.clone(),
                    url: url.clone(),
                    size,
                };
                Ok(Lookup::Found(Box::new(RemoteArchive {
                    url,
                    size,
                    last_modified,
                    archive: Archive::new(source, Some((start, tail))),
                })))
            }
            StatusCode::OK => {
                let too_large = || {
                    Lookup::TooLarge(format!(
                        "the repository ignores Range and the archive is over {} bytes",
                        self.max_archive_bytes
                    ))
                };
                if resp.content_length().is_some_and(|n| n > self.max_archive_bytes) {
                    return Ok(too_large());
                }
                let spill = spill.spill_file();
                let io = |e: std::io::Error| FetchError(format!("{}: {e}", spill.path().display()));
                let mut file = tokio::fs::OpenOptions::new()
                    .create_new(true)
                    .read(true)
                    .write(true)
                    .open(spill.path())
                    .await
                    .map_err(io)?;
                let mut resp = resp;
                let mut size = 0u64;
                while let Some(chunk) = resp.chunk().await.map_err(|e| FetchError::http(&url, &e))? {
                    size += chunk.len() as u64;
                    if size > self.max_archive_bytes {
                        return Ok(too_large());
                    }
                    file.write_all(&chunk).await.map_err(io)?;
                }
                file.flush().await.map_err(io)?;
                let source = RemoteSource::Whole {
                    file: tokio::sync::Mutex::new(file),
                    size,
                    spill,
                };
                Ok(Lookup::Found(Box::new(RemoteArchive {
                    url,
                    size,
                    last_modified,
                    archive: Archive::new(source, None),
                })))
            }
            status => Err(FetchError::status(&url, status)),
        }
    }

    /// The CycloneDX SBOMs the CycloneDX Maven plugin publishes beside a main archive, with
    /// classifier `cyclonedx` (`<artifact>-<version>-cyclonedx.json` and `.xml`), staged in `blobs`.
    /// A missing file is skipped; one over [`crate::jar::MAX_MEMBER_BYTES`] is skipped with a log.
    pub async fn sidecar_sboms(
        &self,
        archive_url: &str,
        packaging: &str,
        blobs: &BlobStore,
    ) -> Result<Vec<(String, crate::blobs::StagedBlob)>, FetchError> {
        let Some(stem) = archive_url.strip_suffix(&format!(".{packaging}")) else {
            return Ok(Vec::new());
        };
        let max = crate::jar::MAX_MEMBER_BYTES;
        let mut found = Vec::new();
        for ext in ["json", "xml"] {
            let url = format!("{stem}-cyclonedx.{ext}");
            let resp = self.get(&url).send().await.map_err(|e| FetchError::http(&url, &e))?;
            match resp.status() {
                StatusCode::OK => {}
                s if s.is_client_error() && s != StatusCode::TOO_MANY_REQUESTS => continue,
                s => return Err(FetchError::status(&url, s)),
            }
            let storing = |e| FetchError(format!("{url}: storing the SBOM: {e}"));
            let mut writer = crate::blobs::AsyncBlobWriter::new(blobs, max).await.map_err(storing)?;
            if !stream_bounded(resp, &url, max, &mut writer).await? {
                tracing::info!(%url, "sidecar SBOM over the size limit; skipped");
                continue;
            }
            let name = url.rsplit('/').next().unwrap_or(&url).to_owned();
            found.push((name, writer.finish().await.map_err(storing)?));
        }
        Ok(found)
    }

    /// The checksums the repository publishes beside an archive (`.sha256`, `.sha512`, `.sha1`). A
    /// missing or malformed checksum file is skipped.
    pub async fn checksums(&self, archive_url: &str) -> Result<Vec<Digest>, FetchError> {
        let mut digests = Vec::new();
        for (ext, alg, hex_len) in [
            ("sha256", ChecksumAlgorithm::Sha256, 64),
            ("sha512", ChecksumAlgorithm::Sha512, 128),
            ("sha1", ChecksumAlgorithm::Sha1, 40),
        ] {
            let url = format!("{archive_url}.{ext}");
            let resp = self.get(&url).send().await.map_err(|e| FetchError::http(&url, &e))?;
            match resp.status() {
                StatusCode::OK => {}
                s if s.is_client_error() && s != StatusCode::TOO_MANY_REQUESTS => continue,
                s => return Err(FetchError::status(&url, s)),
            }
            let Some(body) = read_bounded(resp, &url, 1024).await? else {
                continue;
            };
            // Usually just the digest; some tools append "  <file name>".
            let value = String::from_utf8_lossy(&body)
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase();
            if value.len() == hex_len && value.bytes().all(|b| b.is_ascii_hexdigit()) {
                digests.push(Digest::new(&alg, value));
            }
        }
        Ok(digests)
    }

    /// The release versions the repository lists for `coords`' artifact in its `maven-metadata.xml`,
    /// oldest first; `Ok(None)` when it has no such artifact. Snapshot versions are left out, and so is
    /// any version that is not a valid coordinate.
    pub async fn versions(&self, coords: &MavenCoordinates) -> Result<Option<Vec<String>>, FetchError> {
        let path = format!(
            "{}/{}/maven-metadata.xml",
            coords.group.replace('.', "/"),
            coords.artifact
        );
        // Coordinates are restricted to path-safe characters, so this stays under the base.
        let url = self
            .base
            .join(&path)
            .map_err(|e| FetchError(format!("{path}: {e}")))?
            .to_string();
        let resp = self.get(&url).send().await.map_err(|e| FetchError::http(&url, &e))?;
        match resp.status() {
            StatusCode::OK => {}
            StatusCode::NOT_FOUND | StatusCode::GONE => return Ok(None),
            s => return Err(FetchError::status(&url, s)),
        }
        let body = read_bounded(resp, &url, MAX_METADATA_BYTES)
            .await?
            .ok_or_else(|| FetchError(format!("{url}: over {MAX_METADATA_BYTES} bytes")))?;
        let text = String::from_utf8_lossy(&body);
        Ok(Some(
            metadata_versions(&text)
                .into_iter()
                .filter(|v| !v.ends_with("-SNAPSHOT") && coords.with_version(v).is_ok())
                .collect(),
        ))
    }
}

/// The suffix of a snapshot version.
pub const SNAPSHOT: &str = "-SNAPSHOT";

/// Whether `version` is a timestamped snapshot build, `<base>-<yyyyMMdd.HHmmss>-<build>`; its
/// `-SNAPSHOT` version if so.
#[must_use]
pub fn timestamped_snapshot(version: &str) -> Option<String> {
    let (rest, build) = version.rsplit_once('-')?;
    let (base, stamp) = rest.rsplit_once('-')?;
    let (date, time) = stamp.split_once('.')?;
    let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    (digits(date, 8)
        && digits(time, 6)
        && !build.is_empty()
        && build.bytes().all(|b| b.is_ascii_digit())
        && !base.is_empty())
    .then(|| format!("{base}{SNAPSHOT}"))
}

/// The repository directory of `version`: its own, or a timestamped build's `-SNAPSHOT` directory.
#[must_use]
pub fn version_dir(version: &str) -> String {
    timestamped_snapshot(version).unwrap_or_else(|| version.to_owned())
}

/// The text of the first `<tag>…</tag>` in `xml`, trimmed.
fn element<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&format!("</{tag}>"))? + start;
    Some(xml[start..end].trim())
}

/// From a snapshot directory's `maven-metadata.xml`, the timestamped version of the file with this
/// classifier and extension: a `<snapshotVersion>` entry (Maven 3), or else the `<snapshot>`
/// timestamp and build number (Maven 2).
#[must_use]
pub fn snapshot_value(xml: &str, version: &str, classifier: Option<&str>, extension: &str) -> Option<String> {
    let base = version.strip_suffix(SNAPSHOT)?;
    if let Some(list) = element(xml, "snapshotVersions") {
        for entry in list.split("<snapshotVersion>").skip(1) {
            let entry = entry.split("</snapshotVersion>").next().unwrap_or_default();
            let c = element(entry, "classifier").filter(|c| !c.is_empty());
            if c == classifier && element(entry, "extension") == Some(extension) {
                return element(entry, "value").map(str::to_owned);
            }
        }
    }
    let snapshot = element(xml, "snapshot")?;
    let stamp = element(snapshot, "timestamp")?;
    let build = element(snapshot, "buildNumber")?;
    Some(format!("{base}-{stamp}-{build}"))
}

/// Largest `maven-metadata.xml` read. Spring Boot itself, with hundreds of releases, lists under 20 KB.
pub const MAX_METADATA_BYTES: u64 = 4 * 1024 * 1024;

/// The `<version>` entries of a `maven-metadata.xml`'s `<versioning><versions>` list, in order,
/// without duplicates. Not a general XML parser: the file is a fixed, flat shape, and anything that
/// isn't a plain `<version>text</version>` inside `<versions>` is skipped.
#[must_use]
pub fn metadata_versions(xml: &str) -> Vec<String> {
    let Some(start) = xml.find("<versions>") else {
        return Vec::new();
    };
    let list = &xml[start + "<versions>".len()..];
    let list = &list[..list.find("</versions>").unwrap_or(list.len())];
    let mut seen = std::collections::HashSet::new();
    list.split("<version>")
        .skip(1)
        .filter_map(|rest| rest.split_once("</version>").map(|(v, _)| v.trim()))
        .filter(|v| !v.is_empty() && !v.contains(['<', '&']))
        .filter(|v| seen.insert(*v))
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_range() {
        assert_eq!(parse_content_range("bytes 100-199/200"), Some((100, 199, 200)));
        assert_eq!(parse_content_range("bytes */200"), None);
        assert_eq!(parse_content_range("items 1-2/3"), None);
    }

    #[test]
    fn http_date() {
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784_111_777));
        assert_eq!(parse_http_date("yesterday"), None);
    }

    #[test]
    fn metadata() {
        let xml = r"<?xml version='1.0' encoding='UTF-8'?>
<metadata>
  <groupId>com.example</groupId>
  <artifactId>demo</artifactId>
  <version>2.0</version>
  <versioning>
    <latest>2.1-SNAPSHOT</latest>
    <release>2.0</release>
    <versions>
      <version>1.0</version>
      <version> 1.1 </version>
      <version>1.1</version>
      <version><![CDATA[x]]></version>
      <version>2.0</version>
      <version>2.1-SNAPSHOT</version>
    </versions>
  </versioning>
</metadata>";
        assert_eq!(metadata_versions(xml), ["1.0", "1.1", "2.0", "2.1-SNAPSHOT"]);
        assert_eq!(metadata_versions("<metadata/>"), Vec::<String>::new());
    }

    #[test]
    fn snapshots() {
        assert_eq!(
            timestamped_snapshot("1.0-20240101.120000-3").as_deref(),
            Some("1.0-SNAPSHOT")
        );
        assert_eq!(timestamped_snapshot("1.0-SNAPSHOT"), None);
        assert_eq!(timestamped_snapshot("1.0-20240101-3"), None);
        assert_eq!(timestamped_snapshot("2024.1-1"), None);
        assert_eq!(version_dir("2.1.0-20261201.083000-12"), "2.1.0-SNAPSHOT");
        assert_eq!(version_dir("2.1.0"), "2.1.0");
        let xml = "<metadata><versioning><snapshot><timestamp>20261201.083000</timestamp>\
            <buildNumber>12</buildNumber></snapshot><snapshotVersions>\
            <snapshotVersion><extension>pom</extension><value>2.1.0-20261201.083000-12</value></snapshotVersion>\
            <snapshotVersion><classifier>exec</classifier><extension>jar</extension><value>2.1.0-20261201.083000-11</value></snapshotVersion>\
            <snapshotVersion><extension>jar</extension><value>2.1.0-20261201.083000-12</value></snapshotVersion>\
            </snapshotVersions></versioning></metadata>";
        assert_eq!(
            snapshot_value(xml, "2.1.0-SNAPSHOT", None, "jar").as_deref(),
            Some("2.1.0-20261201.083000-12")
        );
        assert_eq!(
            snapshot_value(xml, "2.1.0-SNAPSHOT", Some("exec"), "jar").as_deref(),
            Some("2.1.0-20261201.083000-11")
        );
        // Maven 2 metadata: only <snapshot>.
        let old = "<metadata><versioning><snapshot><timestamp>20200101.000000</timestamp>\
            <buildNumber>1</buildNumber></snapshot></versioning></metadata>";
        assert_eq!(
            snapshot_value(old, "1.0-SNAPSHOT", None, "war").as_deref(),
            Some("1.0-20200101.000000-1")
        );
        assert_eq!(snapshot_value(xml, "2.1.0", None, "jar"), None);
    }

    #[test]
    fn credentials_stay_under_the_base() {
        let auth = RepoAuth::new(
            Url::parse("https://nexus.example.com/repository/maven/").unwrap(),
            Credential::Bearer("t".into()),
        );
        assert!(auth.covers("https://nexus.example.com/repository/maven/g/a/1/a-1.jar"));
        assert!(auth.covers("https://nexus.example.com:443/repository/maven/x.asc"));
        assert!(!auth.covers("https://nexus.example.com/repository/other/x"));
        assert!(!auth.covers("http://nexus.example.com/repository/maven/x"));
        assert!(!auth.covers("https://nexus.example.com:8443/repository/maven/x"));
        assert!(!auth.covers("https://keys.openpgp.org/vks/v1/by-fingerprint/AB"));
        assert!(!format!("{:?}", Credential::Bearer("secret".into())).contains("secret"));
        assert!(
            !format!(
                "{:?}",
                Credential::Basic {
                    username: "u".into(),
                    password: "secret".into()
                }
            )
            .contains("secret")
        );
    }

    #[test]
    fn archive_urls() {
        let repo = MavenRepository::new(
            Url::parse("https://repo.example.com/maven2/").unwrap(),
            reqwest::Client::new(),
            1,
        );
        let c = MavenCoordinates::parse("pkg:maven/org.example.app/demo@1.0?classifier=exec").unwrap();
        assert_eq!(
            repo.archive_url(&c).unwrap().as_str(),
            "https://repo.example.com/maven2/org/example/app/demo/1.0/demo-1.0-exec.jar"
        );
        assert!(
            repo.archive_url(&MavenCoordinates::parse("pkg:maven/g/a").unwrap())
                .is_none()
        );
    }
}
