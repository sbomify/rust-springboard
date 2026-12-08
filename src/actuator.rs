//! Read SBOMs from a running Spring Boot application's actuator.
//!
//! `GET <actuator>/sbom` lists the SBOM ids (`{"ids":["application"]}`), and
//! `GET <actuator>/sbom/<id>` returns each one as it is.

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::Deserialize;
use url::Url;

use crate::config::ActuatorTarget;
use crate::jar::MAX_SBOMS;
use crate::maven::{FetchError, read_bounded};
use crate::sbom_format::{self, Detected};

/// Largest SBOM read from an actuator.
pub const MAX_SBOM_BYTES: u64 = 32 * 1024 * 1024;

/// An SBOM served by an actuator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActuatorSbom {
    /// The SBOM id (`application`, or an additional SBOM's name).
    pub id: String,
    /// Detected format.
    pub detected: Detected,
    /// The content.
    pub content: Vec<u8>,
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

/// Fetch every SBOM a target serves. Ids whose content is not a CycloneDX or SPDX document are skipped.
pub async fn fetch(client: &reqwest::Client, target: &ActuatorTarget) -> Result<Vec<ActuatorSbom>, FetchError> {
    let headers = headers(target)?;
    let get = async |url: Url, max: u64| -> Result<Vec<u8>, FetchError> {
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
        read_bounded(resp, &shown, max)
            .await?
            .ok_or_else(|| FetchError(format!("{shown}: response over {max} bytes")))
    };

    let list = get(endpoint(&target.url, &["sbom"])?, 64 * 1024).await?;
    let SbomIds { ids } = serde_json::from_slice(&list)
        .map_err(|e| FetchError(format!("target {}: /sbom is not an SBOM id list: {e}", target.name)))?;
    let mut sboms = Vec::new();
    for id in ids.into_iter().take(MAX_SBOMS) {
        let content = get(endpoint(&target.url, &["sbom", &id])?, MAX_SBOM_BYTES).await?;
        if let Some(detected) = sbom_format::detect(&content) {
            sboms.push(ActuatorSbom { id, detected, content });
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
