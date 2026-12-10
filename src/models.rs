//! Stored records: what the resolver writes and the TEA builders read.

use libtea_core::ChecksumAlgorithm;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Unix seconds.
pub type Seconds = i64;

/// Where a component came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// An archive in a Maven repository.
    Maven,
    /// A running application's `/actuator/sbom`.
    Actuator,
}

/// A product release: one version of one product, and the components found for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseRecord {
    /// The product's unversioned PURL.
    pub product_purl: String,
    /// The product's display name.
    pub product_name: String,
    /// Version.
    pub version: String,
    /// When this server first stored the release (TEA `createdDate`).
    pub first_seen: Seconds,
    /// Its components, in the order they were stored.
    pub components: Vec<ComponentRecord>,
    /// Its collection's revision: 1, then one more each time the set of SBOMs, or one's content,
    /// changes.
    pub collection: CollectionRevision,
}

/// A collection's revision: which, when it was made, and why.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CollectionRevision {
    /// Version, from 1.
    #[serde(default = "one")]
    pub version: u64,
    /// When it was made; `None` for version 1 (the release's `first_seen`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub date: Option<Seconds>,
    /// TEA update reason (`ARTIFACT_UPDATED`, `ARTIFACT_ADDED`, `ARTIFACT_REMOVED`); `None` for
    /// version 1 (`INITIAL_RELEASE`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl CollectionRevision {
    /// The first revision.
    #[must_use]
    pub fn initial() -> Self {
        Self {
            version: 1,
            date: None,
            reason: None,
        }
    }

    /// The revision after this one.
    #[must_use]
    pub fn next(&self, at: Seconds, reason: &str) -> Self {
        Self {
            version: self.version + 1,
            date: Some(at),
            reason: Some(reason.to_owned()),
        }
    }
}

pub(crate) fn one() -> u64 {
    1
}

/// A product release's collection as it was before a change: kept to serve older versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseSnapshot {
    /// Its revision.
    pub collection: CollectionRevision,
    /// The components it had.
    pub components: Vec<ComponentRecord>,
}

impl ReleaseRecord {
    /// TEA `releaseDate`: when the earliest component was published, if known.
    #[must_use]
    pub fn release_date(&self) -> Option<Seconds> {
        self.components.iter().filter_map(|c| c.release_date).min()
    }
}

/// A checksum of a component's download.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Digest {
    /// TEA algorithm name (`SHA-256`, ...).
    pub algorithm: String,
    /// Lowercase hex.
    pub value: String,
}

impl Digest {
    /// A digest by algorithm.
    #[must_use]
    pub fn new(algorithm: &ChecksumAlgorithm, value: impl Into<String>) -> Self {
        Self {
            algorithm: algorithm.as_str().to_owned(),
            value: value.into(),
        }
    }
}

/// A component: one archive, or one actuator target at one version. It has exactly one release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentRecord {
    /// Stable identity; every UUID of the component, its release, distribution and artifacts derives
    /// from it.
    pub key: String,
    /// Where it came from.
    pub source: Source,
    /// Display name: the archive's file name, or `<target> (actuator)`.
    pub name: String,
    /// Its PURL.
    pub purl: String,
    /// Version.
    pub version: String,
    /// Download URL of the archive (Maven only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Archive size in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Checksums of the archive the repository publishes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub digests: Vec<Digest>,
    /// When it was published (the repository's `Last-Modified`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_date: Option<Seconds>,
    /// When this server stored it.
    pub first_seen: Seconds,
    /// `Spring-Boot-Version` from the manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spring_boot_version: Option<String>,
    /// Why the archive couldn't be read, if it couldn't.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// SBOMs found in it.
    #[serde(default)]
    pub sboms: Vec<SbomRecord>,
    /// The archive's OpenPGP signature check (Maven only); `None` until it has run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<crate::signatures::SignatureRecord>,
    /// Its collection's revision (see [`CollectionRevision`]); set by the store.
    #[serde(default = "CollectionRevision::initial")]
    pub collection: CollectionRevision,
}

/// One SBOM of a component. Its content is stored separately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomRecord {
    /// Artifact UUID.
    pub uuid: Uuid,
    /// Member path in the archive, or the actuator SBOM id.
    pub path: String,
    /// Format and version, `CycloneDX/1.6`.
    pub format: String,
    /// Media type.
    pub media_type: String,
    /// SHA-256 of the content, lowercase hex.
    pub sha256: String,
    /// Content size in bytes.
    pub size: u64,
    /// Whether it conforms to its format's schema; `None` when its format isn't checked (XML,
    /// tag-value, SPDX 3). See [`crate::validate`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid: Option<bool>,
    /// The first schema error, when it doesn't.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation_error: Option<String>,
    /// Artifact version: 1, then one more each time its content changes. Set by the store.
    #[serde(default = "one")]
    pub version: u64,
    /// When this version was stored; `None` for one stored with its component (`first_seen`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<Seconds>,
    /// What the artifact is: an SBOM found upstream, or the vulnerability report this server makes
    /// from scanning them.
    #[serde(default, skip_serializing_if = "ArtifactKind::is_bom")]
    pub kind: ArtifactKind,
}

/// What an artifact is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    /// An SBOM, as found in a jar, beside it, or served by an actuator.
    #[default]
    Bom,
    /// A CycloneDX vulnerability report (VDR) of the component's SBOMs, made by this server from its
    /// OSV scans (TEA artifact type `VULNERABILITIES`).
    Vulnerabilities,
}

impl ArtifactKind {
    /// Whether it is an SBOM.
    #[must_use]
    pub fn is_bom(&self) -> bool {
        *self == Self::Bom
    }

    /// Stored spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bom => "bom",
            Self::Vulnerabilities => "vulnerabilities",
        }
    }
}

impl ComponentRecord {
    /// Its SBOMs, without the vulnerability report.
    pub fn boms(&self) -> impl Iterator<Item = &SbomRecord> {
        self.sboms.iter().filter(|s| s.kind.is_bom())
    }
}

impl SbomRecord {
    /// The artifact's display name: the last path segment.
    #[must_use]
    pub fn name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }
}

/// What a UUID names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntityKind {
    /// A product.
    Product,
    /// A product release.
    ProductRelease,
    /// A component.
    Component,
    /// A component release.
    ComponentRelease,
    /// An artifact.
    Artifact,
}

impl EntityKind {
    /// Stored spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Product => "product",
            Self::ProductRelease => "product_release",
            Self::Component => "component",
            Self::ComponentRelease => "component_release",
            Self::Artifact => "artifact",
        }
    }
}

/// A row of the entity index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entity {
    /// Kind.
    pub kind: EntityKind,
    /// The product it belongs to.
    pub product_purl: String,
    /// The release it belongs to (all but products).
    pub version: Option<String>,
    /// The component it belongs to (components, component releases, artifacts).
    pub component_key: Option<String>,
}
