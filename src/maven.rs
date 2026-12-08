//! Read Spring Boot archives from a Maven repository.
//!
//! The first request is a suffix range (`Range: bytes=-65536`): its `206` carries the file size and,
//! for most jars, the whole central directory. The manifest and SBOM members are then read with one
//! range request each, so a 50 MB jar costs a few KB. A repository that ignores `Range` answers the
//! first request with the whole file, which is read into memory up to
//! [`Settings::max_archive_bytes`](crate::config::Settings::max_archive_bytes).

use libtea_core::ChecksumAlgorithm;
use reqwest::StatusCode;
use reqwest::header::{CONTENT_RANGE, LAST_MODIFIED, RANGE};
use url::Url;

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
        /// Archive URL.
        url: String,
        /// File size.
        size: u64,
    },
    /// The repository ignored `Range` and sent the whole file.
    Whole(Vec<u8>),
}

impl ByteSource for RemoteSource {
    type Error = FetchError;

    fn size(&self) -> u64 {
        match self {
            Self::Ranged { size, .. } => *size,
            Self::Whole(bytes) => bytes.len() as u64,
        }
    }

    async fn read_at(&self, offset: u64, len: u64) -> Result<Vec<u8>, FetchError> {
        match self {
            Self::Whole(bytes) => Ok(bytes.read_at(offset, len).await.unwrap_or_else(|never| match never {})),
            Self::Ranged { client, url, .. } => {
                if len == 0 {
                    return Ok(Vec::new());
                }
                let resp = client
                    .get(url)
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
        }
    }

    /// The URL of the archive `coords` names, if it has a version.
    #[must_use]
    pub fn archive_url(&self, coords: &MavenCoordinates) -> Option<Url> {
        let file = coords.file_name()?;
        let version = coords.version.as_ref()?;
        let path = format!(
            "{}/{}/{version}/{file}",
            coords.group.replace('.', "/"),
            coords.artifact
        );
        // Coordinates are restricted to path-safe characters, so this stays under the base.
        self.base.join(&path).ok()
    }

    /// Open the archive `coords` names.
    pub async fn open(&self, coords: &MavenCoordinates) -> Result<Lookup, FetchError> {
        let Some(url) = self.archive_url(coords) else {
            return Ok(Lookup::NotFound);
        };
        let url = url.to_string();
        let resp = self
            .client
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
                let Some(body) = read_bounded(resp, &url, self.max_archive_bytes).await? else {
                    return Ok(Lookup::TooLarge(format!(
                        "the repository ignores Range and the archive is over {} bytes",
                        self.max_archive_bytes
                    )));
                };
                Ok(Lookup::Found(Box::new(RemoteArchive {
                    url,
                    size: body.len() as u64,
                    last_modified,
                    archive: Archive::new(RemoteSource::Whole(body), None),
                })))
            }
            status => Err(FetchError::status(&url, status)),
        }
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
            let resp = self
                .client
                .get(&url)
                .send()
                .await
                .map_err(|e| FetchError::http(&url, &e))?;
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
