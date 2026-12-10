//! Find the SBOMs in a Spring Boot archive.
//!
//! Spring Boot (3.3+) puts the build's SBOM at `META-INF/sbom/application.cdx.json` and names it in
//! the manifest:
//!
//! ```text
//! Sbom-Location: META-INF/sbom/application.cdx.json
//! Sbom-Format: CycloneDX
//! ```
//!
//! An archive's SBOMs are the member `Sbom-Location` names, wherever it is, plus every member under
//! `META-INF/sbom/` whose content is an SBOM.

use std::collections::BTreeMap;

use crate::blobs::{AsyncBlobWriter, BlobError, BlobStore, StagedBlob};
use crate::sbom_format::{self, Inspection};
use crate::zip::{Archive, ByteSource, Entry, ZipError};

/// Where Spring Boot puts SBOMs.
pub const SBOM_DIR: &str = "META-INF/sbom/";
/// The manifest member.
pub const MANIFEST: &str = "META-INF/MANIFEST.MF";
/// Largest SBOM stored. SBOMs are streamed to disk, never held in memory, so this bounds disk use
/// per SBOM, not memory.
pub const MAX_MEMBER_BYTES: u64 = 32 * 1024 * 1024;
/// Largest manifest read. The manifest is the one member parsed in memory.
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
/// Most SBOM candidates read from one archive.
pub const MAX_SBOMS: usize = 32;
/// Where Spring Boot nests the application's libraries (a jar, and a war).
pub const NESTED_DIRS: [&str; 2] = ["BOOT-INF/lib/", "WEB-INF/lib/"];
/// Most nested jars read from one archive.
pub const MAX_NESTED_JARS: usize = 512;
/// Nested jars read at a time.
pub const NESTED_CONCURRENCY: usize = 8;

/// The main attributes of a JAR manifest. Names compare case-insensitively, as the JAR spec says, and
/// are stored lowercased.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Manifest(BTreeMap<String, String>);

impl Manifest {
    /// Parse the main section of a manifest: `Name: value` lines, continued by lines starting with
    /// one space, up to the first blank line.
    #[must_use]
    pub fn parse(content: &[u8]) -> Self {
        let text = String::from_utf8_lossy(content);
        let mut attrs = BTreeMap::new();
        let mut current: Option<(String, String)> = None;
        for line in text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)) {
            if let Some(cont) = line.strip_prefix(' ') {
                if let Some((_, value)) = current.as_mut() {
                    value.push_str(cont);
                }
                continue;
            }
            if let Some((name, value)) = current.take() {
                attrs.entry(name).or_insert(value);
            }
            if line.is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                current = Some((name.trim().to_ascii_lowercase(), value.trim_start().to_owned()));
            }
        }
        if let Some((name, value)) = current {
            attrs.entry(name).or_insert(value);
        }
        Self(attrs)
    }

    /// An attribute's value.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.get(&name.to_ascii_lowercase()).map(String::as_str)
    }

    /// The members `Sbom-Location` names. Spring Boot writes one; a comma-separated list is accepted.
    #[must_use]
    pub fn sbom_locations(&self) -> Vec<String> {
        self.get("Sbom-Location")
            .map(|v| {
                v.split(',')
                    .map(|p| p.trim().trim_start_matches('/').to_owned())
                    .filter(|p| !p.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// An SBOM read from an archive, staged on disk.
#[derive(Debug)]
pub struct FoundSbom {
    /// Member path.
    pub path: String,
    /// Detected format and subject.
    pub inspection: Inspection,
    /// The content, staged in the blob store.
    pub staged: StagedBlob,
}

/// Inspect staged content on the blocking pool: format from its prefix, and for JSON one streaming
/// pass over the staged file; then validate it against its schema in a second streaming pass (see
/// [`crate::validate`]). `None` if it is not an SBOM.
pub async fn inspect_staged(staged: StagedBlob) -> Result<Option<(Inspection, StagedBlob)>, BlobError> {
    tokio::task::spawn_blocking(move || {
        let mut inspection = sbom_format::inspect(staged.prefix(), || staged.reader().ok())?;
        let detected = &inspection.detected;
        inspection.validation = match staged.reader() {
            Ok(reader) => crate::validate::validate(&detected.format, detected.media_type, reader),
            Err(e) => {
                tracing::warn!(error = %e, "could not reread a staged SBOM to validate it");
                crate::validate::Validation::NotChecked
            }
        };
        Some((inspection, staged))
    })
    .await
    .map_err(|e| BlobError::Task(e.to_string()))
}

/// What an archive holds.
#[derive(Debug, Default)]
pub struct Scan {
    /// The manifest, if there is one.
    pub manifest: Manifest,
    /// SBOMs found, by path.
    pub sboms: Vec<FoundSbom>,
    /// Members that looked like SBOMs but were not read, and why.
    pub skipped: Vec<(String, String)>,
}

impl Scan {
    /// The Spring Boot version that built the archive (`Spring-Boot-Version`).
    #[must_use]
    pub fn spring_boot_version(&self) -> Option<&str> {
        self.manifest.get("Spring-Boot-Version")
    }
}

/// Read the manifest and SBOMs of an archive, and of the jars nested in it.
///
/// A member that is too large or isn't an SBOM is noted in [`Scan::skipped`]; an archive that can't
/// be read at all is an error.
/// SBOM content is streamed into `blobs` as it is inflated; see [`Archive::copy_entry`].
///
/// The libraries a Spring Boot archive nests (`BOOT-INF/lib/*.jar`, or `WEB-INF/lib/*.jar` in a
/// war) are stored uncompressed, so each is read in place as an archive of its own, by range, and
/// its SBOMs are found the same way. They are named `<nested jar>!/<member>`. At most
/// [`MAX_NESTED_JARS`] are read, [`NESTED_CONCURRENCY`] at a time; one that is compressed or
/// corrupt is noted in [`Scan::skipped`].
pub async fn scan<S: ByteSource + Sync>(archive: &mut Archive<S>, blobs: &BlobStore) -> Result<Scan, ZipError<S::Error>>
where
    S::Error: Send,
{
    use futures_util::StreamExt as _;
    let entries = archive.entries().await?;
    let mut scan = scan_members(archive, &entries, blobs).await?;
    let nested: Vec<&Entry> = entries
        .iter()
        .filter(|e| {
            NESTED_DIRS.iter().any(|d| e.name.starts_with(d))
                && std::path::Path::new(&e.name)
                    .extension()
                    .is_some_and(|x| x.eq_ignore_ascii_case("jar"))
        })
        .collect();
    if nested.len() > MAX_NESTED_JARS {
        scan.skipped.push((
            NESTED_DIRS[0].to_owned(),
            format!(
                "{} nested jars; only the first {MAX_NESTED_JARS} are read",
                nested.len()
            ),
        ));
    }
    let archive = &*archive;
    // Owned entries: a closure over `&Entry` trips the higher-ranked lifetime check once the future
    // has to be `Send`.
    let nested: Vec<Entry> = nested.into_iter().take(MAX_NESTED_JARS).cloned().collect();
    let mut results = futures_util::stream::iter(nested)
        .map(|entry: Entry| async move {
            let Some(slice) = archive.stored_member(&entry).await? else {
                return Ok::<_, ZipError<S::Error>>((entry.name.clone(), None));
            };
            let mut inner = Archive::new(slice, None);
            let found = match inner.entries().await {
                Ok(e) => scan_members(&mut inner, &e, blobs).await,
                Err(e) => Err(e),
            };
            match found {
                Ok(found) => Ok((entry.name.clone(), Some(found))),
                // A broken library doesn't make the application unreadable.
                Err(ZipError::Corrupt(reason)) => {
                    let mut s = Scan::default();
                    s.skipped.push((entry.name.clone(), reason));
                    Ok((entry.name.clone(), Some(s)))
                }
                Err(e) => Err(e),
            }
        })
        .buffered(NESTED_CONCURRENCY);
    while let Some(result) = results.next().await {
        let (jar, found) = result?;
        let Some(found) = found else {
            scan.skipped.push((jar, "nested jar is compressed".to_owned()));
            continue;
        };
        for (path, reason) in found.skipped {
            let path = if path == jar { path } else { format!("{jar}!/{path}") };
            scan.skipped.push((path, reason));
        }
        for sbom in found.sboms {
            if scan.sboms.len() >= MAX_SBOMS {
                scan.skipped
                    .push((format!("{jar}!/{}", sbom.path), format!("more than {MAX_SBOMS} SBOMs")));
                continue;
            }
            scan.sboms.push(FoundSbom {
                path: format!("{jar}!/{}", sbom.path),
                ..sbom
            });
        }
    }
    Ok(scan)
}

/// The manifest and SBOMs of one archive, not looking inside nested jars.
///
/// A member that is too large or isn't an SBOM is noted in [`Scan::skipped`]; an archive that can't
/// be read at all is an error.
/// SBOM content is streamed into `blobs` as it is inflated; see [`Archive::copy_entry`].
async fn scan_members<S: ByteSource + Sync>(
    archive: &mut Archive<S>,
    entries: &[Entry],
    blobs: &BlobStore,
) -> Result<Scan, ZipError<S::Error>> {
    let by_name: BTreeMap<&str, &Entry> = entries.iter().map(|e| (e.name.as_str(), e)).collect();
    let mut scan = Scan::default();
    if let Some(entry) = by_name.get(MANIFEST) {
        scan.manifest = Manifest::parse(&archive.read_entry(entry, MAX_MANIFEST_BYTES).await?);
    }

    let mut wanted: Vec<&Entry> = Vec::new();
    for location in scan.manifest.sbom_locations() {
        match by_name.get(location.as_str()) {
            Some(entry) => wanted.push(entry),
            None => scan
                .skipped
                .push((location, "named by Sbom-Location but not in the archive".to_owned())),
        }
    }
    wanted.extend(entries.iter().filter(|e| e.name.starts_with(SBOM_DIR) && !e.is_dir()));
    wanted.sort_by(|a, b| a.name.cmp(&b.name));
    wanted.dedup_by(|a, b| a.name == b.name);

    for entry in wanted {
        if scan.sboms.len() >= MAX_SBOMS {
            scan.skipped
                .push((entry.name.clone(), format!("more than {MAX_SBOMS} SBOMs")));
            continue;
        }
        if entry.size > MAX_MEMBER_BYTES {
            scan.skipped
                .push((entry.name.clone(), format!("{} bytes is over the limit", entry.size)));
            continue;
        }
        let mut writer = AsyncBlobWriter::new(blobs, MAX_MEMBER_BYTES)
            .await
            .map_err(ZipError::Store)?;
        archive.copy_entry(entry, MAX_MEMBER_BYTES, &mut writer).await?;
        let staged = writer.finish().await.map_err(ZipError::Store)?;
        match inspect_staged(staged).await.map_err(ZipError::Store)? {
            Some((inspection, staged)) => scan.sboms.push(FoundSbom {
                path: entry.name.clone(),
                inspection,
                staged,
            }),
            None => scan
                .skipped
                .push((entry.name.clone(), "not a CycloneDX or SPDX document".to_owned())),
        }
    }
    Ok(scan)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest() {
        let m = Manifest::parse(
            b"Manifest-Version: 1.0\r\nMain-Class: org.springframework.boot.loader.launch.JarLauncher\r\n\
Sbom-Location: META-INF/sbom/appli\r\n cation.cdx.json\r\nSbom-Format: CycloneDX\r\nSpring-Boot-Version: 3.3.0\r\n\
\r\nName: BOOT-INF/x\r\nSbom-Location: ignored\r\n",
        );
        assert_eq!(m.get("sbom-format"), Some("CycloneDX"));
        assert_eq!(m.sbom_locations(), vec!["META-INF/sbom/application.cdx.json"]);
        assert_eq!(m.get("Spring-Boot-Version"), Some("3.3.0"));
        assert_eq!(
            Manifest::parse(b"Sbom-Location: /a.json, b.json").sbom_locations(),
            vec!["a.json", "b.json"]
        );
        assert_eq!(Manifest::parse(b"").sbom_locations(), Vec::<String>::new());
    }
}
