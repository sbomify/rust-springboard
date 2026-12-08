//! Resolve one archive or actuator target into records ready to store. Upstream I/O only; the
//! [`resolver`](crate::resolver) stores the result.

use serde_json::Value;
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::actuator;
use crate::config::ActuatorTarget;
use crate::jar;
use crate::maven::{FetchError, Lookup, MavenRepository};
use crate::models::{ComponentRecord, SbomRecord, Source};
use crate::purl::{self, MavenCoordinates};
use crate::store::now;
use crate::uuids;
use crate::zip::ZipError;

/// A component resolved, with what to store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// The product's unversioned PURL.
    pub product_purl: String,
    /// The product's display name.
    pub product_name: String,
    /// The component.
    pub component: ComponentRecord,
    /// SBOM content by artifact UUID.
    pub contents: Vec<(Uuid, Vec<u8>)>,
}

/// Why a resolution failed.
#[derive(Debug, Clone, thiserror::Error)]
pub enum IngestError {
    /// Upstream failed; try again later.
    #[error(transparent)]
    Fetch(#[from] FetchError),
    /// The source can't be turned into a release (an actuator SBOM without a name or version).
    #[error("{0}")]
    Unusable(String),
}

fn sbom_record(key: &str, path: &str, format: &str, media_type: &str, content: &[u8]) -> SbomRecord {
    SbomRecord {
        uuid: uuids::artifact(key, path),
        path: path.to_owned(),
        format: format.to_owned(),
        media_type: media_type.to_owned(),
        sha256: hex::encode(Sha256::digest(content)),
        size: content.len() as u64,
    }
}

/// Read the archive `coords` names from the repository. `Ok(None)` when the repository doesn't have it.
///
/// An archive that exists but can't be read (corrupt, or too large without `Range` support) is
/// resolved with [`ComponentRecord::error`] set and no SBOMs: the file won't change, so there is no
/// point reading it again.
pub async fn maven(repo: &MavenRepository, coords: &MavenCoordinates) -> Result<Option<Resolved>, IngestError> {
    let key = coords.component_key();
    let (Some(version), Some(file_name)) = (coords.version.clone(), coords.file_name()) else {
        return Ok(None);
    };
    let mut component = ComponentRecord {
        key: key.clone(),
        source: Source::Maven,
        name: file_name,
        purl: coords.archive_purl(),
        version,
        url: repo.archive_url(coords).map(String::from),
        size: None,
        digests: Vec::new(),
        release_date: None,
        first_seen: now(),
        spring_boot_version: None,
        error: None,
        sboms: Vec::new(),
    };
    let mut contents = Vec::new();
    match repo.open(coords).await? {
        Lookup::NotFound => return Ok(None),
        Lookup::TooLarge(reason) => component.error = Some(reason),
        Lookup::Found(mut remote) => {
            component.url = Some(remote.url.clone());
            component.size = Some(remote.size);
            component.release_date = remote.last_modified;
            match jar::scan(&mut remote.archive).await {
                Ok(scan) => {
                    component.spring_boot_version = scan.spring_boot_version().map(str::to_owned);
                    for (path, reason) in &scan.skipped {
                        tracing::info!(archive = %component.purl, %path, %reason, "skipped SBOM candidate");
                    }
                    for found in scan.sboms {
                        let record = sbom_record(
                            &key,
                            &found.path,
                            &found.detected.format,
                            found.detected.media_type,
                            &found.content,
                        );
                        contents.push((record.uuid, found.content));
                        component.sboms.push(record);
                    }
                }
                Err(ZipError::Corrupt(reason)) => component.error = Some(reason),
                Err(ZipError::Source(e)) => return Err(e.into()),
            }
            component.digests = repo.checksums(&remote.url).await?;
        }
    }
    Ok(Some(Resolved {
        product_purl: coords.product_purl(),
        product_name: coords.product_name(),
        component,
        contents,
    }))
}

/// `metadata.component` of a CycloneDX JSON SBOM: `(name, version, purl)`.
fn cyclonedx_subject(content: &[u8]) -> Option<(Option<String>, Option<String>, Option<String>)> {
    let doc: Value = serde_json::from_slice(content).ok()?;
    let component = doc.get("metadata")?.get("component")?;
    let field = |k: &str| component.get(k).and_then(Value::as_str).map(str::to_owned);
    Some((field("name"), field("version"), field("purl")))
}

/// Read every SBOM a running application serves.
///
/// The release is identified from the `application` SBOM (or the first, if there is none of that
/// name): the product is the target's configured `purl`, or the PURL of the SBOM's
/// `metadata.component`; the version is that PURL's version, or `metadata.component.version`.
pub async fn actuator(client: &reqwest::Client, target: &ActuatorTarget) -> Result<Resolved, IngestError> {
    let sboms = actuator::fetch(client, target).await?;
    let primary = sboms
        .iter()
        .find(|s| s.id == "application")
        .or_else(|| sboms.first())
        .ok_or_else(|| IngestError::Unusable(format!("target {} serves no SBOM", target.name)))?;
    let (name, version, subject_purl) = cyclonedx_subject(&primary.content).unwrap_or_default();
    let unusable = |what: &str| {
        IngestError::Unusable(format!(
            "target {}: the {} SBOM has no {what}; set `purl` for the target",
            target.name, primary.id
        ))
    };
    let product_purl = target
        .purl
        .clone()
        .or_else(|| subject_purl.as_deref().map(|p| purl::unversioned(p).to_owned()))
        .ok_or_else(|| unusable("metadata.component.purl"))?;
    let version = subject_purl
        .as_deref()
        .and_then(purl::version_of)
        .or(version)
        .ok_or_else(|| unusable("metadata.component.version"))?;
    // A Maven product is named and keyed the same way whichever source finds it.
    let (product_purl, product_name) = match MavenCoordinates::parse(&product_purl) {
        Ok(coords) => (coords.product_purl(), coords.product_name()),
        Err(_) => (product_purl, name.unwrap_or_else(|| target.name.clone())),
    };

    let key = format!("actuator:{}:{version}", target.name);
    let mut contents = Vec::new();
    let mut records = Vec::new();
    for sbom in sboms {
        let record = sbom_record(
            &key,
            &sbom.id,
            &sbom.detected.format,
            sbom.detected.media_type,
            &sbom.content,
        );
        contents.push((record.uuid, sbom.content));
        records.push(record);
    }
    let component = ComponentRecord {
        key,
        source: Source::Actuator,
        name: format!("{} (actuator)", target.name),
        purl: format!("{product_purl}@{version}"),
        version,
        url: None,
        size: None,
        digests: Vec::new(),
        release_date: None,
        first_seen: now(),
        spring_boot_version: None,
        error: None,
        sboms: records,
    };
    Ok(Resolved {
        product_purl,
        product_name,
        component,
        contents,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subject() {
        let sbom = br#"{"bomFormat":"CycloneDX","metadata":{"component":{"name":"demo","version":"1.0","purl":"pkg:maven/com.example/demo@1.0?type=jar"}}}"#;
        assert_eq!(
            cyclonedx_subject(sbom),
            Some((
                Some("demo".into()),
                Some("1.0".into()),
                Some("pkg:maven/com.example/demo@1.0?type=jar".into())
            ))
        );
        assert_eq!(cyclonedx_subject(br#"{"bomFormat":"CycloneDX"}"#), None);
    }
}
