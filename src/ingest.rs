//! Resolve one archive or actuator target into records ready to store. Upstream I/O only; the
//! [`resolver`](crate::resolver) stores the result.

use uuid::Uuid;

use crate::actuator;
use crate::blobs::{BlobStore, StagedBlob};
use crate::config::ActuatorTarget;
use crate::jar;
use crate::maven::{FetchError, Lookup, MavenRepository};
use crate::models::{ComponentRecord, SbomRecord, Source};
use crate::purl::{self, MavenCoordinates};
use crate::sbom_format::Inspection;
use crate::store::now;
use crate::uuids;
use crate::zip::ZipError;

/// A component resolved, with what to store.
#[derive(Debug)]
pub struct Resolved {
    /// The product's unversioned PURL.
    pub product_purl: String,
    /// The product's display name.
    pub product_name: String,
    /// The component.
    pub component: ComponentRecord,
    /// SBOM content by artifact UUID, staged on disk.
    pub contents: Vec<(Uuid, StagedBlob)>,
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

fn sbom_record(key: &str, path: &str, inspection: &Inspection, staged: &StagedBlob) -> SbomRecord {
    SbomRecord {
        uuid: uuids::artifact(key, path),
        path: path.to_owned(),
        format: inspection.detected.format.clone(),
        media_type: inspection.detected.media_type.to_owned(),
        sha256: staged.sha256.clone(),
        size: staged.size,
        valid: inspection.validation.as_flag(),
        validation_error: inspection.validation.error().map(str::to_owned),
        version: 1,
        created: None,
        kind: crate::models::ArtifactKind::Bom,
    }
}

/// Read the archive `coords` names from the repository. `Ok(None)` when the repository doesn't have it.
///
/// An archive that exists but can't be read (corrupt, or too large without `Range` support) is
/// resolved with [`ComponentRecord::error`] set and no SBOMs: the file won't change, so there is no
/// point reading it again.
///
/// SBOM content is streamed into `blobs` (staged, not yet stored).
pub async fn maven(
    repo: &MavenRepository,
    coords: &MavenCoordinates,
    blobs: &BlobStore,
) -> Result<Option<Resolved>, IngestError> {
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
        signature: None,
        collection: crate::models::CollectionRevision::initial(),
    };
    let mut contents = Vec::new();
    match repo.open(coords, blobs).await? {
        Lookup::NotFound => return Ok(None),
        Lookup::TooLarge(reason) => component.error = Some(reason),
        Lookup::Found(mut remote) => {
            // A snapshot's file is its latest timestamped build.
            if let Some(file) = remote.url.rsplit('/').next().filter(|f| !f.is_empty()) {
                file.clone_into(&mut component.name);
            }
            component.url = Some(remote.url.clone());
            component.size = Some(remote.size);
            component.release_date = remote.last_modified;
            match jar::scan(&mut remote.archive, blobs).await {
                Ok(scan) => {
                    component.spring_boot_version = scan.spring_boot_version().map(str::to_owned);
                    for (path, reason) in &scan.skipped {
                        tracing::info!(archive = %component.purl, %path, %reason, "skipped SBOM candidate");
                    }
                    for found in scan.sboms {
                        let record = sbom_record(&key, &found.path, &found.inspection, &found.staged);
                        contents.push((record.uuid, found.staged));
                        component.sboms.push(record);
                    }
                }
                Err(ZipError::Corrupt(reason)) => component.error = Some(reason),
                Err(ZipError::Source(e)) => return Err(e.into()),
                // The disk, not the archive, failed: try again later.
                Err(ZipError::Store(e)) => return Err(FetchError(format!("storing SBOMs: {e}")).into()),
            }
            // The CycloneDX Maven plugin publishes the SBOM beside the main archive instead.
            if coords.classifier.is_none() {
                for (name, staged) in repo.sidecar_sboms(&remote.url, &coords.packaging, blobs).await? {
                    let inspected = crate::jar::inspect_staged(staged)
                        .await
                        .map_err(|e| FetchError(format!("{name}: {e}")))?;
                    match inspected {
                        Some((inspection, staged)) => {
                            let record = sbom_record(&key, &name, &inspection, &staged);
                            contents.push((record.uuid, staged));
                            component.sboms.push(record);
                        }
                        None => {
                            tracing::info!(archive = %component.purl, file = %name, "sidecar is not an SBOM; skipped");
                        }
                    }
                }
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

/// Read every SBOM a running application serves.
///
/// The release is identified from the `application` SBOM (or the first, if there is none of that
/// name): the product is the target's configured `purl`, or the PURL of the SBOM's
/// `metadata.component`; the version is that PURL's version, or `metadata.component.version`.
///
/// SBOM content is streamed into `blobs` (staged, not yet stored).
pub async fn actuator(
    client: &reqwest::Client,
    target: &ActuatorTarget,
    blobs: &BlobStore,
) -> Result<Resolved, IngestError> {
    let sboms = actuator::fetch(client, target, blobs).await?;
    let primary = sboms
        .iter()
        .find(|s| s.id == "application")
        .or_else(|| sboms.first())
        .ok_or_else(|| IngestError::Unusable(format!("target {} serves no SBOM", target.name)))?;
    let subject = primary.inspection.subject.clone();
    let (name, version, subject_purl) = (subject.name, subject.version, subject.purl);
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
        let record = sbom_record(&key, &sbom.id, &sbom.inspection, &sbom.staged);
        contents.push((record.uuid, sbom.staged));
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
        signature: None,
        collection: crate::models::CollectionRevision::initial(),
    };
    Ok(Resolved {
        product_purl,
        product_name,
        component,
        contents,
    })
}
