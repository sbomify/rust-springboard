//! Read SBOMs from a running Spring Boot application's actuator.
//!
//! `GET <actuator>/sbom` lists the SBOM ids (`{"ids":["application"]}`), and
//! `GET <actuator>/sbom/<id>` returns each one as it is.

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::Deserialize;
use url::Url;

use crate::blobs::{AsyncBlobWriter, BlobStore, StagedBlob};
use crate::config::ActuatorTarget;
use crate::jar::{MAX_SBOMS, inspect_staged};
use crate::maven::{FetchError, read_bounded, stream_bounded};
use crate::sbom_format::Inspection;

/// Largest SBOM stored from an actuator. SBOMs are streamed to disk, never held in memory, so this
/// bounds disk use per SBOM, not memory.
pub const MAX_SBOM_BYTES: u64 = 32 * 1024 * 1024;

/// An SBOM served by an actuator, staged on disk.
#[derive(Debug)]
pub struct ActuatorSbom {
    /// The SBOM id (`application`, or an additional SBOM's name).
    pub id: String,
    /// Detected format and subject.
    pub inspection: Inspection,
    /// The content, staged in the blob store.
    pub staged: StagedBlob,
}

#[derive(Deserialize)]
struct SbomIds {
    ids: Vec<String>,
}

/// Endpoint URL `<actuator>/<segments...>`, each segment percent-encoded.
fn endpoint(base: &Url, segments: &[&str]) -> Result<Url, FetchError> {
    let mut url = base.clone();
    url.path_segments_mut()
        .map_err(|()| FetchError(format!("{base}: not a base URL")))?
        .pop_if_empty()
        .extend(segments);
    Ok(url)
}

fn headers(target: &ActuatorTarget) -> Result<HeaderMap, FetchError> {
    let mut map = HeaderMap::new();
    for (name, value) in &target.headers {
        let bad = || FetchError(format!("target {}: invalid header {name}", target.name));
        map.insert(
            HeaderName::from_bytes(name.as_bytes()).map_err(|_| bad())?,
            HeaderValue::from_str(value).map_err(|_| bad())?,
        );
    }
    Ok(map)
}

/// Fetch every SBOM a target serves, streaming each into `blobs`. Ids whose content is not a
/// CycloneDX or SPDX document are skipped. An SBOM over [`MAX_SBOM_BYTES`] fails the poll.
pub async fn fetch(
    client: &reqwest::Client,
    target: &ActuatorTarget,
    blobs: &BlobStore,
) -> Result<Vec<ActuatorSbom>, FetchError> {
    let headers = headers(target)?;
    let get = async |url: Url| -> Result<(String, reqwest::Response), FetchError> {
        let shown = url.to_string();
        let resp = client
            .get(url)
            .headers(headers.clone())
            .send()
            .await
            .map_err(|e| FetchError(format!("{shown}: {e}")))?;
        if !resp.status().is_success() {
            return Err(FetchError(format!("{shown}: HTTP {}", resp.status())));
        }
        Ok((shown, resp))
    };

    let (shown, resp) = get(endpoint(&target.url, &["sbom"])?).await?;
    let list = read_bounded(resp, &shown, 64 * 1024)
        .await?
        .ok_or_else(|| FetchError(format!("{shown}: response over 64 KiB")))?;
    let SbomIds { ids } = serde_json::from_slice(&list)
        .map_err(|e| FetchError(format!("target {}: /sbom is not an SBOM id list: {e}", target.name)))?;
    let mut sboms = Vec::new();
    for id in ids.into_iter().take(MAX_SBOMS) {
        let (shown, resp) = get(endpoint(&target.url, &["sbom", &id])?).await?;
        let storing = |e| FetchError(format!("{shown}: storing the SBOM: {e}"));
        let mut writer = AsyncBlobWriter::new(blobs, MAX_SBOM_BYTES).await.map_err(storing)?;
        if !stream_bounded(resp, &shown, MAX_SBOM_BYTES, &mut writer).await? {
            return Err(FetchError(format!("{shown}: SBOM over {MAX_SBOM_BYTES} bytes")));
        }
        let staged = writer.finish().await.map_err(storing)?;
        if let Some((inspection, staged)) = inspect_staged(staged).await.map_err(storing)? {
            sboms.push(ActuatorSbom { id, inspection, staged });
        } else {
            tracing::warn!(target = %target.name, %id, "actuator SBOM is not CycloneDX or SPDX; skipped");
        }
    }
    Ok(sboms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints() {
        let base = Url::parse("https://app.example.com/actuator/").unwrap();
        assert_eq!(
            endpoint(&base, &["sbom"]).unwrap().as_str(),
            "https://app.example.com/actuator/sbom"
        );
        let base = Url::parse("https://app.example.com/manage").unwrap();
        assert_eq!(
            endpoint(&base, &["sbom", "a/b c"]).unwrap().as_str(),
            "https://app.example.com/manage/sbom/a%2Fb%20c"
        );
    }
}
