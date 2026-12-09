//! SBOM content on disk, addressed by SHA-256.
//!
//! Each distinct SBOM is one gzip file, `<root>/<aa>/<bb>/<sha256>.gz`, where `aa` and `bb` are
//! the first two byte pairs of the hex digest, so no directory grows past 65 536 entries. The name
//! is the digest of the uncompressed content: identical SBOMs (the same jar published twice, or
//! two components that embed the same document) share one file, and every read is checked against
//! its name. A file is written to a temporary name in its final directory, flushed, then renamed
//! into place, so a crash never leaves a partial blob under a real name.
//!
//! SQLite keeps only which artifact points at which digest; see [`crate::store`].

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

/// Makes temporary file names unique within the process.
static SEQ: AtomicU64 = AtomicU64::new(0);

/// A blob store failure.
#[derive(Debug, thiserror::Error)]
pub enum BlobError {
    /// Reading or writing the file failed.
    #[error("{path}: {source}")]
    Io {
        /// The file or directory.
        path: PathBuf,
        /// The I/O error.
        source: io::Error,
    },
    /// A digest is not 64 lowercase hex characters.
    #[error("not a SHA-256 digest: {0:?}")]
    BadDigest(String),
    /// A stored file does not hash to its name.
    #[error("{0}: content does not match its SHA-256")]
    Corrupt(PathBuf),
}

/// Content-addressed SBOM files under one directory. Cheap to clone.
#[derive(Debug, Clone)]
pub struct BlobStore {
    root: PathBuf,
}

/// An SBOM compressed and hashed, ready to write. Built off the database lock.
#[derive(Debug, Clone)]
pub struct PreparedBlob {
    /// SHA-256 of the uncompressed content, lowercase hex.
    pub sha256: String,
    gzip: Vec<u8>,
}

/// SHA-256 of `content`, lowercase hex.
#[must_use]
pub fn digest(content: &[u8]) -> String {
    hex::encode(Sha256::digest(content))
}

fn valid_digest(sha256: &str) -> bool {
    sha256.len() == 64 && sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Compress and hash `content`.
///
/// # Panics
///
/// Never: compressing into a `Vec` cannot fail.
#[must_use]
pub fn prepare(content: &[u8]) -> PreparedBlob {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(content).expect("writing to a Vec cannot fail");
    PreparedBlob {
        sha256: digest(content),
        gzip: enc.finish().expect("writing to a Vec cannot fail"),
    }
}

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> BlobError + '_ {
    move |source| BlobError::Io {
        path: path.to_owned(),
        source,
    }
}

impl BlobStore {
    /// Use (and create) the directory `root`.
    pub fn open(root: &Path) -> Result<Self, BlobError> {
        fs::create_dir_all(root).map_err(io_err(root))?;
        Ok(Self { root: root.to_owned() })
    }

    /// The directory blobs live under.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn path(&self, sha256: &str) -> Result<PathBuf, BlobError> {
        if !valid_digest(sha256) {
            return Err(BlobError::BadDigest(sha256.to_owned()));
        }
        Ok(self
            .root
            .join(&sha256[..2])
            .join(&sha256[2..4])
            .join(format!("{sha256}.gz")))
    }

    /// Whether the blob `sha256` is stored.
    pub fn contains(&self, sha256: &str) -> Result<bool, BlobError> {
        Ok(self.path(sha256)?.is_file())
    }

    /// Store `blob` unless a file with its digest is already there.
    pub fn write(&self, blob: &PreparedBlob) -> Result<(), BlobError> {
        let path = self.path(&blob.sha256)?;
        if path.is_file() {
            return Ok(());
        }
        let Some(dir) = path.parent() else {
            return Err(BlobError::BadDigest(blob.sha256.clone()));
        };
        fs::create_dir_all(dir).map_err(io_err(dir))?;
        let tmp = dir.join(format!(
            ".{}.{}.{}.tmp",
            blob.sha256,
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let result = (|| {
            let mut file = File::create(&tmp).map_err(io_err(&tmp))?;
            file.write_all(&blob.gzip).map_err(io_err(&tmp))?;
            file.sync_all().map_err(io_err(&tmp))?;
            fs::rename(&tmp, &path).map_err(io_err(&path))
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }

    /// The content of blob `sha256`, checked against its digest; `None` if it is not stored.
    pub fn read(&self, sha256: &str) -> Result<Option<Vec<u8>>, BlobError> {
        let path = self.path(sha256)?;
        let file = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io_err(&path)(e)),
        };
        let mut content = Vec::new();
        flate2::read::GzDecoder::new(file)
            .read_to_end(&mut content)
            .map_err(|_| BlobError::Corrupt(path.clone()))?;
        if digest(&content) != sha256 {
            return Err(BlobError::Corrupt(path));
        }
        Ok(Some(content))
    }

    /// Delete blob `sha256`; a blob that is already gone is not an error.
    pub fn remove(&self, sha256: &str) -> Result<(), BlobError> {
        let path = self.path(sha256)?;
        match fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(io_err(&path)(e)),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_read_dedupe_remove() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = BlobStore::open(&dir.path().join("sboms")).unwrap();
        let blob = prepare(b"{\"bomFormat\":\"CycloneDX\"}");
        assert!(!blobs.contains(&blob.sha256).unwrap());
        assert_eq!(blobs.read(&blob.sha256).unwrap(), None);

        blobs.write(&blob).unwrap();
        blobs.write(&blob).unwrap(); // a second write of the same content is a no-op
        let path = blobs.path(&blob.sha256).unwrap();
        assert!(
            path.starts_with(
                dir.path()
                    .join("sboms")
                    .join(&blob.sha256[..2])
                    .join(&blob.sha256[2..4])
            )
        );
        assert_eq!(
            blobs.read(&blob.sha256).unwrap().unwrap(),
            b"{\"bomFormat\":\"CycloneDX\"}"
        );
        // No temporary files are left behind.
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);

        blobs.remove(&blob.sha256).unwrap();
        blobs.remove(&blob.sha256).unwrap();
        assert_eq!(blobs.read(&blob.sha256).unwrap(), None);
    }

    #[test]
    fn rejects_corrupt_and_bad_digests() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = BlobStore::open(dir.path()).unwrap();
        let blob = prepare(b"one");
        blobs.write(&blob).unwrap();
        // Swap in another document under the first one's name.
        fs::write(blobs.path(&blob.sha256).unwrap(), &prepare(b"two").gzip).unwrap();
        assert!(matches!(blobs.read(&blob.sha256), Err(BlobError::Corrupt(_))));

        for bad in ["", "../../etc/passwd", &"A".repeat(64), &"0".repeat(63)] {
            assert!(matches!(blobs.read(bad), Err(BlobError::BadDigest(_))));
        }
    }
}
