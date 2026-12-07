//! Pure builders from stored records to TEA 1.0.0 [`libtea`] models. No I/O.

use libtea::{
    Artifact, ArtifactFormat, ArtifactType, Checksum, ChecksumAlgorithm, Collection, CollectionBelongsTo,
    CollectionUpdateReason, CollectionUpdateReasonType, Component, ComponentRef, ComponentRelease,
    ComponentReleaseWithCollection, DiscoveryInfo, Identifier, IdentifierType, Product, ProductRelease,
    ProductReleaseWithCollection, ReleaseDistribution, TeaServerInfo, Timestamp,
};

use crate::models::{ComponentRecord, ReleaseRecord, SbomRecord, Seconds};
use crate::{TEA_VERSION, uuids};

fn timestamp(seconds: Seconds) -> Timestamp {
    Timestamp::from_second(seconds).unwrap_or(Timestamp::UNIX_EPOCH)
}

fn purl_id(value: impl Into<String>) -> Identifier {
    Identifier {
        id_type: IdentifierType::Purl,
        id_value: value.into(),
    }
}

/// A product.
#[must_use]
pub fn product(purl: &str, name: &str) -> Product {
    Product {
        uuid: uuids::product(purl),
        name: name.to_owned(),
        identifiers: vec![purl_id(purl)],
    }
}

/// An SBOM. The server hosts the content, so its one format has no `url`: clients download it from
/// `/artifact/{uuid}/{version}/download`. Each SBOM has one revision, version 1.
#[must_use]
pub fn artifact(component: &ComponentRecord, sbom: &SbomRecord) -> Artifact {
    Artifact {
        uuid: sbom.uuid,
        version: 1,
        name: Some(sbom.name().to_owned()),
        artifact_type: ArtifactType::Bom,
        created_date: timestamp(component.first_seen),
        distribution_ids: if component.url.is_some() {
            vec![uuids::distribution(&component.key)]
        } else {
            Vec::new()
        },
        formats: vec![ArtifactFormat {
            media_type: sbom.media_type.clone(),
            url: None,
            signature_url: None,
            checksums: vec![Checksum {
                algorithm: ChecksumAlgorithm::Sha256,
                value: sbom.sha256.clone(),
            }],
        }],
    }
}

/// A component: one archive, or one actuator target at one version.
#[must_use]
pub fn component(component: &ComponentRecord) -> Component {
    Component {
        uuid: uuids::component(&component.key),
        name: component.name.clone(),
        identifiers: vec![purl_id(&component.purl)],
    }
}

/// The one release of a component. A Maven archive has one distribution, its download.
#[must_use]
pub fn component_release(component: &ComponentRecord) -> ComponentRelease {
    let distributions = component
        .url
        .as_ref()
        .map(|url| ReleaseDistribution {
            distribution_id: Some(uuids::distribution(&component.key)),
            description: Some(component.name.clone()),
            identifiers: vec![purl_id(&component.purl)],
            url: Some(url.clone()),
            signature_url: None,
            checksums: component
                .digests
                .iter()
                .map(|d| Checksum {
                    algorithm: ChecksumAlgorithm::normalized(&d.algorithm),
                    value: d.value.clone(),
                })
                .collect(),
        })
        .into_iter()
        .collect();
    ComponentRelease {
        uuid: uuids::component_release(&component.key),
        component: uuids::component(&component.key),
        component_name: Some(component.name.clone()),
        version: component.version.clone(),
        created_date: timestamp(component.first_seen),
        release_date: component.release_date.map(timestamp),
        pre_release: None,
        identifiers: vec![purl_id(&component.purl)],
        distributions,
    }
}

fn collection(
    uuid: uuid::Uuid,
    created: Seconds,
    belongs_to: CollectionBelongsTo,
    artifacts: Vec<Artifact>,
) -> Collection {
    // No collection history is kept, so every collection is version 1.
    Collection {
        uuid,
        version: 1,
        created_date: timestamp(created),
        belongs_to,
        update_reason: CollectionUpdateReason {
            reason_type: CollectionUpdateReasonType::InitialRelease,
            comment: None,
        },
        artifacts,
    }
}

/// A component release's collection: its SBOMs.
#[must_use]
pub fn component_collection(c: &ComponentRecord) -> Collection {
    collection(
        uuids::component_release(&c.key),
        c.first_seen,
        CollectionBelongsTo::ComponentRelease,
        c.sboms.iter().map(|s| artifact(c, s)).collect(),
    )
}

/// A component release with its latest collection.
#[must_use]
pub fn component_release_with_collection(c: &ComponentRecord) -> ComponentReleaseWithCollection {
    ComponentReleaseWithCollection {
        release: component_release(c),
        latest_collection: component_collection(c),
    }
}

/// A product release's collection: the SBOMs of all its components.
#[must_use]
pub fn product_collection(release: &ReleaseRecord) -> Collection {
    collection(
        uuids::product_release(&release.product_purl, &release.version),
        release.first_seen,
        CollectionBelongsTo::ProductRelease,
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
    ProductRelease {
        uuid: uuids::product_release(&release.product_purl, &release.version),
        product: uuids::product(&release.product_purl),
        product_name: Some(release.product_name.clone()),
        version: release.version.clone(),
        created_date: timestamp(release.first_seen),
        release_date: release.release_date().map(timestamp),
        pre_release: None,
        identifiers: vec![purl_id(format!("{}@{}", release.product_purl, release.version))],
        components: release
            .components
            .iter()
            .map(|c| ComponentRef {
                uuid: uuids::component(&c.key),
                release: Some(uuids::component_release(&c.key)),
            })
            .collect(),
    }
}

/// A product release with its latest collection.
#[must_use]
pub fn product_release_with_collection(release: &ReleaseRecord) -> ProductReleaseWithCollection {
    ProductReleaseWithCollection {
        release: product_release(release),
        latest_collection: product_collection(release),
    }
}

/// The `/discovery` answer for a release hosted here.
#[must_use]
pub fn discovery_info(release: &ReleaseRecord, root_url: &str) -> Vec<DiscoveryInfo> {
    vec![DiscoveryInfo {
        product_release_uuid: uuids::product_release(&release.product_purl, &release.version),
        servers: vec![TeaServerInfo {
            root_url: root_url.to_owned(),
            versions: vec![TEA_VERSION.to_owned()],
            priority: None,
        }],
    }]
}
