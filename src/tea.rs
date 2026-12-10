//! Pure builders from stored records to TEA 1.0.0 [`libtea_core`] models. No I/O.

use libtea_core::discovery::DiscoveryServer;
use libtea_core::enums::{ArtifactType, CollectionOwner, CollectionUpdateReasonType, IdentifierType};
use libtea_core::model::{CollectionUpdateReason, ReleaseDistribution};
use libtea_core::{
    ApiVersion, Artifact, ArtifactFormat, ArtifactId, Checksum, ChecksumAlgorithm, Collection, CollectionId, Component,
    ComponentId, ComponentRef, ComponentRelease, ComponentReleaseId, ComponentReleaseWithCollection, DiscoveryInfo,
    DistributionId, Identifier, Product, ProductId, ProductRelease, ProductReleaseId, ProductReleaseWithCollection,
    TeaTimestamp,
};

use crate::models::{ComponentRecord, ReleaseRecord, SbomRecord, Seconds};
use crate::{TEA_VERSION, uuids};

/// A TEA timestamp: RFC 3339 UTC with a `Z`, as jiff prints it.
fn timestamp(seconds: Seconds) -> TeaTimestamp {
    let ts = jiff::Timestamp::from_second(seconds).unwrap_or(jiff::Timestamp::UNIX_EPOCH);
    TeaTimestamp::parse(&ts.to_string()).expect("jiff prints RFC 3339 UTC with a Z designator")
}

fn purl_id(value: impl Into<String>) -> Identifier {
    Identifier::new(IdentifierType::Purl, value)
}

/// A checksum this server computed or read from a repository. Values that are not lowercase hex of a
/// plausible length are dropped rather than published.
fn checksum(algorithm: &str, value: &str) -> Option<Checksum> {
    Checksum::new(ChecksumAlgorithm::from_wire(algorithm), value).ok()
}

/// A product.
#[must_use]
pub fn product(purl: &str, name: &str) -> Product {
    Product::new(ProductId::from_uuid(uuids::product(purl)), name, vec![purl_id(purl)])
}

/// An SBOM. The server hosts the content, so its one format has no `url`: clients download it from
/// `/artifact/{uuid}/{version}/download`. Each SBOM has one revision, version 1.
#[must_use]
pub fn artifact(component: &ComponentRecord, sbom: &SbomRecord) -> Artifact {
    let mut format = ArtifactFormat::new(sbom.media_type.clone());
    format.checksums = checksum(ChecksumAlgorithm::Sha256.as_str(), &sbom.sha256).map(|c| vec![c]);
    format.description = validation_note(sbom);
    let kind = match sbom.kind {
        crate::models::ArtifactKind::Bom => ArtifactType::Bom,
        crate::models::ArtifactKind::Vulnerabilities => ArtifactType::Vulnerabilities,
    };
    let mut artifact = Artifact::new(
        ArtifactId::from_uuid(sbom.uuid),
        sbom.version,
        kind,
        timestamp(sbom.created.unwrap_or(component.first_seen)),
        vec![format],
    );
    artifact.name = Some(sbom.name().to_owned());
    if component.url.is_some() {
        artifact.distribution_ids = Some(vec![DistributionId::from_uuid(uuids::distribution(&component.key))]);
    }
    artifact
}

/// The schema validation of an SBOM, in words, for its artifact format's `description`; `None` when
/// its format isn't checked.
#[must_use]
pub fn validation_note(sbom: &SbomRecord) -> Option<String> {
    let schema = format!("the {} JSON schema", sbom.format.replace('/', " "));
    if sbom.valid? {
        return Some(format!("Conforms to {schema}"));
    }
    Some(match &sbom.validation_error {
        Some(error) => format!("Does not conform to {schema}: {error}"),
        None => format!("Does not conform to {schema}"),
    })
}

/// A component: one archive, or one actuator target at one version.
#[must_use]
pub fn component(component: &ComponentRecord) -> Component {
    Component::new(
        ComponentId::from_uuid(uuids::component(&component.key)),
        component.name.clone(),
        vec![purl_id(&component.purl)],
    )
}

/// The one release of a component. A Maven archive has one distribution, its download.
#[must_use]
pub fn component_release(component: &ComponentRecord) -> ComponentRelease {
    let mut release = ComponentRelease::new(
        ComponentReleaseId::from_uuid(uuids::component_release(&component.key)),
        ComponentId::from_uuid(uuids::component(&component.key)),
        component.version.clone(),
        timestamp(component.first_seen),
    );
    release.component_name = Some(component.name.clone());
    release.release_date = component.release_date.map(timestamp);
    release.identifiers = Some(vec![purl_id(&component.purl)]);
    if let Some(url) = &component.url {
        let mut distribution = ReleaseDistribution::new(DistributionId::from_uuid(uuids::distribution(&component.key)));
        distribution.description = Some(component.name.clone());
        distribution.identifiers = Some(vec![purl_id(&component.purl)]);
        distribution.url = Some(url.clone());
        // Point at the `.asc` once it is known to exist.
        if component.signature.as_ref().is_some_and(|s| {
            !matches!(
                s.jar,
                crate::signatures::SignatureStatus::NotAvailable | crate::signatures::SignatureStatus::Disabled
            )
        }) {
            distribution.signature_url = Some(format!("{url}.asc"));
        }
        let checksums: Vec<_> = component
            .digests
            .iter()
            .filter_map(|d| checksum(&d.algorithm, &d.value))
            .collect();
        distribution.checksums = (!checksums.is_empty()).then_some(checksums);
        release.distributions = Some(vec![distribution]);
    }
    release
}

fn collection(
    uuid: uuid::Uuid,
    first_seen: Seconds,
    revision: &crate::models::CollectionRevision,
    belongs_to: CollectionOwner,
    artifacts: Vec<Artifact>,
) -> Collection {
    let reason = match revision.reason.as_deref() {
        None => CollectionUpdateReasonType::InitialRelease,
        Some("ARTIFACT_ADDED") => CollectionUpdateReasonType::ArtifactAdded,
        Some("ARTIFACT_REMOVED") => CollectionUpdateReasonType::ArtifactRemoved,
        Some("VEX_UPDATED") => CollectionUpdateReasonType::VexUpdated,
        Some(_) => CollectionUpdateReasonType::ArtifactUpdated,
    };
    Collection::new(
        CollectionId::from_uuid(uuid),
        revision.version,
        timestamp(revision.date.unwrap_or(first_seen)),
        belongs_to,
        CollectionUpdateReason::new(reason),
        artifacts,
    )
}

/// A component release's collection: its SBOMs.
#[must_use]
pub fn component_collection(c: &ComponentRecord) -> Collection {
    collection(
        uuids::component_release(&c.key),
        c.first_seen,
        &c.collection,
        CollectionOwner::ComponentRelease,
        c.sboms.iter().map(|s| artifact(c, s)).collect(),
    )
}

/// A component release with its latest collection.
#[must_use]
pub fn component_release_with_collection(c: &ComponentRecord) -> ComponentReleaseWithCollection {
    ComponentReleaseWithCollection::new(component_release(c), component_collection(c))
}

/// A product release's collection: the SBOMs of all its components.
#[must_use]
pub fn product_collection(release: &ReleaseRecord) -> Collection {
    collection(
        uuids::product_release(&release.product_purl, &release.version),
        release.first_seen,
        &release.collection,
        CollectionOwner::ProductRelease,
        release
            .components
            .iter()
            .flat_map(|c| c.sboms.iter().map(move |s| artifact(c, s)))
            .collect(),
    )
}

/// A product release.
#[must_use]
pub fn product_release(release: &ReleaseRecord) -> ProductRelease {
    let mut out = ProductRelease::new(
        ProductReleaseId::from_uuid(uuids::product_release(&release.product_purl, &release.version)),
        ProductId::from_uuid(uuids::product(&release.product_purl)),
        release.version.clone(),
        timestamp(release.first_seen),
        release
            .components
            .iter()
            .map(|c| {
                ComponentRef::new(
                    ComponentId::from_uuid(uuids::component(&c.key)),
                    Some(ComponentReleaseId::from_uuid(uuids::component_release(&c.key))),
                )
            })
            .collect(),
    );
    out.product_name = Some(release.product_name.clone());
    out.release_date = release.release_date().map(timestamp);
    out.identifiers = Some(vec![purl_id(format!("{}@{}", release.product_purl, release.version))]);
    out
}

/// A product release with its latest collection.
#[must_use]
pub fn product_release_with_collection(release: &ReleaseRecord) -> ProductReleaseWithCollection {
    ProductReleaseWithCollection::new(product_release(release), product_collection(release))
}

/// The `/discovery` answer for a release hosted here.
///
/// # Panics
///
/// If `root_url` is not an API root, which the configuration rejects at startup.
#[must_use]
pub fn discovery_info(release: &ReleaseRecord, root_url: &str) -> Vec<DiscoveryInfo> {
    let version = ApiVersion::parse(TEA_VERSION).expect("TEA_VERSION is SemVer");
    let server = DiscoveryServer::new(root_url, vec![version]).expect("server root URL is validated at startup");
    vec![
        DiscoveryInfo::new(
            ProductReleaseId::from_uuid(uuids::product_release(&release.product_purl, &release.version)),
            vec![server],
        )
        .expect("one server"),
    ]
}
