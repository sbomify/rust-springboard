//! SBOM content on disk, addressed by SHA-256. SBOM content never has to fit in memory.
//!
//! An SBOM is untrusted input of any size, so nothing here holds a whole one: content is written
//! in chunks by a [`BlobWriter`] (hashed, gzip-compressed and counted against a hard byte limit as it
//! goes) to a staging file, and read back as a stream by a [`VerifiedReader`]. Only the first
//! [`PREFIX_BYTES`] are kept in memory, for format detection.
//!
//! Each distinct SBOM is one gzip file, `<root>/<aa>/<bb>/<sha256>.gz`, where `aa` and `bb` are
//! the first two byte pairs of the hex digest, so no directory grows past 65 536 entries. The name
//! is the digest of the uncompressed content: identical SBOMs share one file, and every read is
//! checked against its name. Content is staged under `<root>/.incoming/` and renamed into place
//! only by [`BlobStore::persist`], so a crash never leaves a partial blob under a real name.
//!
//! The database keeps only which artifact points at which digest; see [`crate::store`].

use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};

/// Bytes of the start of an SBOM kept in memory, for format detection.
pub const PREFIX_BYTES: usize = 64 * 1024;

/// Bytes buffered by an [`AsyncBlobWriter`] before they are written on the blocking pool.
const ASYNC_BUFFER_BYTES: usize = 256 * 1024;

/// Makes staging file names unique within the process.
static SEQ: AtomicU64 = AtomicU64::new(0);

/// A blob store failure.
#[derive(Debug, thiserror::Error)]
pub enum BlobError {
    /// Reading or writing a file failed.
    #[error("{path}: {source}")]
    Io {
        /// The file or directory.
        path: PathBuf,
        /// The I/O error.
        source: io::Error,
    },
    /// Content is over the limit the writer was created with.
    #[error("content is over the {0}-byte limit")]
    TooLarge(u64),
    /// A digest is not 64 lowercase hex characters.
    #[error("not a SHA-256 digest: {0:?}")]
    BadDigest(String),
    /// The blocking task writing the content panicked or was cancelled.
    #[error("blob task: {0}")]
    Task(String),
}

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> BlobError + '_ {
    move |source| BlobError::Io {
        path: path.to_owned(),
        source,
    }
}

/// SHA-256 of `content`, lowercase hex.
#[must_use]
pub fn digest(content: &[u8]) -> String {
    hex::encode(Sha256::digest(content))
}

fn valid_digest(sha256: &str) -> bool {
    sha256.len() == 64 && sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A file deleted when dropped, unless it was renamed away with [`TempFile::persist`].
#[derive(Debug)]
struct TempFile(Option<PathBuf>);

impl TempFile {
    fn path(&self) -> &Path {
        self.0.as_deref().expect("a live temp file has a path")
    }

    /// Rename to `dest`. If `dest` already exists (the same content, stored before), the
    /// temporary file is simply deleted.
    fn persist(mut self, dest: &Path) -> Result<(), BlobError> {
        let path = self.0.take().expect("a live temp file has a path");
        if dest.is_file() {
            let _ = fs::remove_file(&path);
            return Ok(());
        }
        let dir = dest
            .parent()
            .ok_or_else(|| BlobError::BadDigest(dest.display().to_string()))?;
        fs::create_dir_all(dir).map_err(io_err(dir))?;
        fs::rename(&path, dest).map_err(|source| {
            let _ = fs::remove_file(&path);
            BlobError::Io {
                path: dest.to_owned(),
                source,
            }
        })
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}

/// Content-addressed SBOM files under one directory. Cheap to clone.
#[derive(Debug, Clone)]
pub struct BlobStore {
    root: PathBuf,
}

impl BlobStore {
    /// Use (and create) the directory `root`. Staging files left by a previous run are deleted.
    pub fn open(root: &Path) -> Result<Self, BlobError> {
        let incoming = root.join(".incoming");
        if incoming.is_dir() {
            fs::remove_dir_all(&incoming).map_err(io_err(&incoming))?;
        }
        fs::create_dir_all(&incoming).map_err(io_err(&incoming))?;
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

    /// Start staging content of at most `max_bytes` (uncompressed).
    pub fn writer(&self, max_bytes: u64) -> Result<BlobWriter, BlobError> {
        let path = self.root.join(".incoming").join(format!(
            "{}.{}.tmp",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let file = File::create(&path).map_err(io_err(&path))?;
        Ok(BlobWriter {
            temp: TempFile(Some(path)),
            gzip: GzEncoder::new(file, flate2::Compression::default()),
            hasher: Sha256::new(),
            size: 0,
            max_bytes,
            prefix: Vec::new(),
        })
    }

    /// Stage content already in memory. For small, trusted content and tests.
    pub fn stage(&self, content: &[u8]) -> Result<StagedBlob, BlobError> {
        let mut writer = self.writer(content.len() as u64)?;
        writer.write(content)?;
        writer.finish()
    }

    /// Move a staged blob into place, unless a blob with its digest is already stored.
    pub fn persist(&self, staged: StagedBlob) -> Result<(), BlobError> {
        let dest = self.path(&staged.sha256)?;
        staged.temp.persist(&dest)
    }

    /// Whether the blob `sha256` is stored.
    pub fn contains(&self, sha256: &str) -> Result<bool, BlobError> {
        Ok(self.path(sha256)?.is_file())
    }

    /// A reader of blob `sha256`; `None` if it is not stored. The content is checked against the
    /// digest as it is read: see [`VerifiedReader`].
    pub fn open_verified(&self, sha256: &str) -> Result<Option<VerifiedReader>, BlobError> {
        let path = self.path(sha256)?;
        let file = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io_err(&path)(e)),
        };
        Ok(Some(VerifiedReader {
            inner: GzDecoder::new(BufReader::new(file)),
            hasher: Sha256::new(),
            expected: sha256.to_owned(),
            checked: false,
        }))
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

/// A scratch file under `.incoming`, deleted when dropped: somewhere to put upstream data that must
/// not be held in memory (an archive from a repository that ignores `Range`).
#[derive(Debug)]
pub struct SpillFile(TempFile);

impl SpillFile {
    /// The file's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.0.path()
    }
}

/// A scratch directory under `.incoming`, deleted with its contents when dropped.
#[derive(Debug)]
pub struct ScratchDir(PathBuf);

impl ScratchDir {
    /// The directory's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl BlobStore {
    /// A new, empty scratch directory (for files a subprocess reads).
    pub fn scratch_dir(&self) -> Result<ScratchDir, BlobError> {
        let path = self.root.join(".incoming").join(format!(
            "{}.{}.dir",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).map_err(io_err(&path))?;
        Ok(ScratchDir(path))
    }

    /// A new, not yet created, scratch file path.
    #[must_use]
    pub fn spill_file(&self) -> SpillFile {
        SpillFile(TempFile(Some(self.root.join(".incoming").join(format!(
            "{}.{}.spill",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        )))))
    }
}

/// Writes content to a staging file in chunks: hashed, compressed and counted as it goes. Blocking
/// I/O; from async code use [`AsyncBlobWriter`].
#[derive(Debug)]
pub struct BlobWriter {
    temp: TempFile,
    gzip: GzEncoder<File>,
    hasher: Sha256,
    size: u64,
    max_bytes: u64,
    prefix: Vec<u8>,
}

impl BlobWriter {
    /// Append `data`. Fails, and the staged file is discarded, once the content passes the limit.
    pub fn write(&mut self, data: &[u8]) -> Result<(), BlobError> {
        let size = self.size.saturating_add(data.len() as u64);
        if size > self.max_bytes {
            return Err(BlobError::TooLarge(self.max_bytes));
        }
        self.size = size;
        if self.prefix.len() < PREFIX_BYTES {
            let take = (PREFIX_BYTES - self.prefix.len()).min(data.len());
            self.prefix.extend_from_slice(&data[..take]);
        }
        self.hasher.update(data);
        let path = self.temp.path().to_owned();
        self.gzip.write_all(data).map_err(io_err(&path))
    }

    /// Finish the file and flush it to disk.
    pub fn finish(self) -> Result<StagedBlob, BlobError> {
        let path = self.temp.path().to_owned();
        let file = self.gzip.finish().map_err(io_err(&path))?;
        file.sync_all().map_err(io_err(&path))?;
        Ok(StagedBlob {
            sha256: hex::encode(self.hasher.finalize()),
            size: self.size,
            prefix: self.prefix,
            temp: self.temp,
        })
    }
}

/// A [`BlobWriter`] for async code: small writes are buffered (up to 256 KiB) and the file I/O
/// runs on the blocking pool.
#[derive(Debug)]
pub struct AsyncBlobWriter {
    writer: Option<BlobWriter>,
    buffer: Vec<u8>,
    max_bytes: u64,
    seen: u64,
}

impl AsyncBlobWriter {
    /// Start staging content of at most `max_bytes` in `store`.
    pub async fn new(store: &BlobStore, max_bytes: u64) -> Result<Self, BlobError> {
        let store = store.clone();
        let writer = tokio::task::spawn_blocking(move || store.writer(max_bytes))
            .await
            .map_err(|e| BlobError::Task(e.to_string()))??;
        Ok(Self {
            writer: Some(writer),
            buffer: Vec::with_capacity(ASYNC_BUFFER_BYTES),
            max_bytes,
            seen: 0,
        })
    }

    async fn flush(&mut self) -> Result<(), BlobError> {
        let mut writer = self
            .writer
            .take()
            .ok_or_else(|| BlobError::Task("writer failed earlier".into()))?;
        let data = std::mem::replace(&mut self.buffer, Vec::with_capacity(ASYNC_BUFFER_BYTES));
        let (writer, result) = tokio::task::spawn_blocking(move || {
            let result = writer.write(&data);
            (writer, result)
        })
        .await
        .map_err(|e| BlobError::Task(e.to_string()))?;
        result?;
        self.writer = Some(writer);
        Ok(())
    }

    /// Append `data`. The limit is checked before anything is buffered.
    pub async fn write(&mut self, data: &[u8]) -> Result<(), BlobError> {
        self.seen = self.seen.saturating_add(data.len() as u64);
        if self.seen > self.max_bytes {
            return Err(BlobError::TooLarge(self.max_bytes));
        }
        let mut data = data;
        while !data.is_empty() {
            let take = (ASYNC_BUFFER_BYTES - self.buffer.len()).min(data.len());
            self.buffer.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buffer.len() >= ASYNC_BUFFER_BYTES {
                self.flush().await?;
            }
        }
        Ok(())
    }

    /// Write what is buffered and finish the file.
    pub async fn finish(mut self) -> Result<StagedBlob, BlobError> {
        if !self.buffer.is_empty() {
            self.flush().await?;
        }
        let writer = self
            .writer
            .take()
            .ok_or_else(|| BlobError::Task("writer failed earlier".into()))?;
        tokio::task::spawn_blocking(move || writer.finish())
            .await
            .map_err(|e| BlobError::Task(e.to_string()))?
    }
}

/// Content written to a staging file, not yet stored. Dropping it deletes the file.
#[derive(Debug)]
pub struct StagedBlob {
    /// SHA-256 of the content, lowercase hex.
    pub sha256: String,
    /// Content size in bytes.
    pub size: u64,
    prefix: Vec<u8>,
    temp: TempFile,
}

impl StagedBlob {
    /// The first [`PREFIX_BYTES`] of the content (all of it, if it is shorter).
    #[must_use]
    pub fn prefix(&self) -> &[u8] {
        &self.prefix
    }

    /// Whether [`StagedBlob::prefix`] is the whole content.
    #[must_use]
    pub fn prefix_is_complete(&self) -> bool {
        self.prefix.len() as u64 == self.size
    }

    /// A stream of the whole content, read back from the staging file.
    pub fn reader(&self) -> Result<impl Read + use<>, BlobError> {
        let file = File::open(self.temp.path()).map_err(io_err(self.temp.path()))?;
        Ok(BufReader::new(GzDecoder::new(BufReader::new(file))))
    }
}

/// Streams a stored blob, hashing as it goes. When the content ends, a digest that does not match
/// the file name is an [`io::ErrorKind::InvalidData`] error instead of the end of the stream, so a
/// consumer that reads to the end never accepts tampered content as complete.
pub struct VerifiedReader {
    inner: GzDecoder<BufReader<File>>,
    hasher: Sha256,
    expected: String,
    checked: bool,
}

impl Read for VerifiedReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = self
            .inner
            .read(buf)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
        } else if !self.checked {
            self.checked = true;
            let actual = hex::encode(std::mem::take(&mut self.hasher).finalize());
            if actual != self.expected {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("blob {} does not match its SHA-256", self.expected),
                ));
            }
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_all(blobs: &BlobStore, sha256: &str) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        blobs.open_verified(sha256).unwrap().unwrap().read_to_end(&mut out)?;
        Ok(out)
    }

    #[test]
    fn stream_persist_read_dedupe_remove() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = BlobStore::open(&dir.path().join("sboms")).unwrap();
        let mut w = blobs.writer(1 << 20).unwrap();
        w.write(b"{\"bomFormat\":").unwrap();
        w.write(b"\"CycloneDX\"}").unwrap();
        let staged = w.finish().unwrap();
        assert_eq!(staged.sha256, digest(b"{\"bomFormat\":\"CycloneDX\"}"));
        assert_eq!(staged.size, 25);
        assert!(staged.prefix_is_complete());
        let mut back = Vec::new();
        staged.reader().unwrap().read_to_end(&mut back).unwrap();
        assert_eq!(back, b"{\"bomFormat\":\"CycloneDX\"}");

        let sha = staged.sha256.clone();
        assert!(!blobs.contains(&sha).unwrap());
        blobs.persist(staged).unwrap();
        // The same content again: the staged copy is discarded.
        blobs
            .persist(blobs.stage(b"{\"bomFormat\":\"CycloneDX\"}").unwrap())
            .unwrap();
        assert_eq!(read_all(&blobs, &sha).unwrap(), b"{\"bomFormat\":\"CycloneDX\"}");
        let path = blobs.path(&sha).unwrap();
        assert!(path.starts_with(dir.path().join("sboms").join(&sha[..2]).join(&sha[2..4])));
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
        assert_eq!(fs::read_dir(blobs.root().join(".incoming")).unwrap().count(), 0);

        blobs.remove(&sha).unwrap();
        blobs.remove(&sha).unwrap();
        assert!(blobs.open_verified(&sha).unwrap().is_none());
    }

    #[test]
    fn limit_prefix_and_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = BlobStore::open(dir.path()).unwrap();
        let mut w = blobs.writer(10).unwrap();
        w.write(b"12345").unwrap();
        assert!(matches!(w.write(b"678901"), Err(BlobError::TooLarge(10))));
        drop(w);
        assert_eq!(fs::read_dir(blobs.root().join(".incoming")).unwrap().count(), 0);

        let big = vec![b'x'; PREFIX_BYTES + 10];
        let staged = blobs.stage(&big).unwrap();
        assert_eq!(staged.prefix().len(), PREFIX_BYTES);
        assert!(!staged.prefix_is_complete());
        drop(staged);
        assert_eq!(fs::read_dir(blobs.root().join(".incoming")).unwrap().count(), 0);
    }

    #[test]
    fn rejects_tampered_and_bad_digests() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = BlobStore::open(dir.path()).unwrap();
        let staged = blobs.stage(b"one").unwrap();
        let sha = staged.sha256.clone();
        blobs.persist(staged).unwrap();
        // Swap in another document under the first one's name.
        let mut gz = GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"two").unwrap();
        fs::write(blobs.path(&sha).unwrap(), gz.finish().unwrap()).unwrap();
        assert_eq!(read_all(&blobs, &sha).unwrap_err().kind(), io::ErrorKind::InvalidData);

        for bad in ["", "../../etc/passwd", &"A".repeat(64), &"0".repeat(63)] {
            assert!(matches!(blobs.open_verified(bad), Err(BlobError::BadDigest(_))));
        }
    }

    #[tokio::test]
    async fn async_writer_buffers_and_limits() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = BlobStore::open(dir.path()).unwrap();
        let mut w = AsyncBlobWriter::new(&blobs, 600_000).await.unwrap();
        let chunk = vec![7u8; 100_000];
        for _ in 0..6 {
            w.write(&chunk).await.unwrap();
        }
        assert!(matches!(w.write(b"x").await, Err(BlobError::TooLarge(600_000))));
        let mut w = AsyncBlobWriter::new(&blobs, 600_000).await.unwrap();
        for _ in 0..6 {
            w.write(&chunk).await.unwrap();
        }
        let staged = w.finish().await.unwrap();
        assert_eq!(staged.size, 600_000);
        assert_eq!(staged.sha256, digest(&vec![7u8; 600_000]));
    }
}
