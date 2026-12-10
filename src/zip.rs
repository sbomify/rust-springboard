//! A ZIP reader over byte ranges, so only the central directory and the members asked for cross the
//! wire.
//!
//! The parser is written against [`ByteSource`]: a remote file read with HTTP range requests
//! ([`crate::maven`]), or a scratch file on disk when the repository ignores `Range`. It handles
//! ZIP64, stored and deflated members, and checks each member's CRC-32. SBOM members are streamed
//! with [`Archive::copy_entry`], never read whole.

use std::future::Future;
use std::io::Read;

use flate2::{Decompress, FlushDecompress, Status};

use crate::blobs::{AsyncBlobWriter, BlobError};

/// Compressed bytes fetched per request when a member is streamed.
pub const STREAM_CHUNK_BYTES: u64 = 1024 * 1024;
/// Uncompressed bytes inflated at a time when a member is streamed.
const INFLATE_BUFFER_BYTES: usize = 64 * 1024;

/// Bytes of a file, by range.
pub trait ByteSource {
    /// Error of a failed read.
    type Error;

    /// Total size of the file.
    fn size(&self) -> u64;

    /// Read `len` bytes at `offset`. The range is within the file.
    fn read_at(&self, offset: u64, len: u64) -> impl Future<Output = Result<Vec<u8>, Self::Error>> + Send;
}

/// The whole file in memory.
impl ByteSource for Vec<u8> {
    type Error = std::convert::Infallible;

    fn size(&self) -> u64 {
        self.len() as u64
    }

    fn read_at(&self, offset: u64, len: u64) -> impl Future<Output = Result<Vec<u8>, Self::Error>> + Send {
        let start = usize::try_from(offset).unwrap_or(usize::MAX).min(self.len());
        let end = usize::try_from(offset.saturating_add(len))
            .unwrap_or(usize::MAX)
            .min(self.len());
        std::future::ready(Ok(self[start..end].to_vec()))
    }
}

/// A byte range of another source: a member stored uncompressed, such as a jar nested in a Spring
/// Boot archive (`BOOT-INF/lib/*.jar` are always stored), read as a file of its own.
pub struct Slice<'a, S> {
    source: &'a S,
    offset: u64,
    len: u64,
}

impl<S: ByteSource + Sync> ByteSource for Slice<'_, S>
where
    S::Error: Send,
{
    type Error = S::Error;

    fn size(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, len: u64) -> impl Future<Output = Result<Vec<u8>, Self::Error>> + Send {
        self.source.read_at(self.offset + offset, len)
    }
}

/// Why a ZIP could not be read.
#[derive(Debug, thiserror::Error)]
pub enum ZipError<E> {
    /// Reading the file failed.
    #[error(transparent)]
    Source(E),
    /// The file is not a ZIP this reader can use; reading it again will not help.
    #[error("{0}")]
    Corrupt(String),
    /// Writing a streamed member to the blob store failed.
    #[error(transparent)]
    Store(BlobError),
}

fn corrupt<E>(message: impl Into<String>) -> ZipError<E> {
    ZipError::Corrupt(message.into())
}

/// Largest central directory read (a jar of ~100k entries is ~10 MiB).
pub const MAX_CENTRAL_DIRECTORY_BYTES: u64 = 64 * 1024 * 1024;
/// How much of the end of the file to read first: the end-of-central-directory record with the
/// longest comment, and usually the whole central directory.
pub const TAIL_BYTES: u64 = 64 * 1024;

const EOCD_SIG: u32 = 0x0605_4b50;
const ZIP64_LOCATOR_SIG: u32 = 0x0706_4b50;
const ZIP64_EOCD_SIG: u32 = 0x0606_4b50;
const CENTRAL_SIG: u32 = 0x0201_4b50;
const LOCAL_SIG: u32 = 0x0403_4b50;
const EOCD_LEN: usize = 22;

/// One member of the archive, from its central directory record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Member name (path inside the archive).
    pub name: String,
    /// Uncompressed size.
    pub size: u64,
    method: u16,
    flags: u16,
    crc32: u32,
    compressed_size: u64,
    header_offset: u64,
    central_extra_len: u64,
}

impl Entry {
    /// Whether the member is a directory.
    #[must_use]
    pub fn is_dir(&self) -> bool {
        self.name.ends_with('/')
    }
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn to_usize<E>(n: u64) -> Result<usize, ZipError<E>> {
    usize::try_from(n).map_err(|_| corrupt("size does not fit in memory"))
}

/// A ZIP archive over a [`ByteSource`].
pub struct Archive<S> {
    source: S,
    /// Bytes already read, by offset: the tail, then anything else fetched.
    chunks: Vec<(u64, Vec<u8>)>,
}

impl<S: ByteSource + Sync> Archive<S> {
    /// An archive over `source`. `tail` is the end of the file if the caller already has it, as
    /// `(offset, bytes)`.
    pub fn new(source: S, tail: Option<(u64, Vec<u8>)>) -> Self {
        Self {
            source,
            chunks: tail.into_iter().collect(),
        }
    }

    /// The member `entry`, stored without compression, as a source of its own (a nested jar). `Ok(None)`
    /// when it is compressed: then it can't be read in place, and a Spring Boot loader would refuse it
    /// too.
    pub async fn stored_member(&self, entry: &Entry) -> Result<Option<Slice<'_, S>>, ZipError<S::Error>> {
        if entry.method != 0 || entry.flags & 1 != 0 || entry.compressed_size != entry.size {
            return Ok(None);
        }
        let head = self.read_uncached(entry.header_offset, 30).await?;
        if u32_at(&head, 0) != Some(LOCAL_SIG) {
            return Err(corrupt(format!("{}: bad local header", entry.name)));
        }
        let name_len = u64::from(u16_at(&head, 26).unwrap_or_default());
        let extra_len = u64::from(u16_at(&head, 28).unwrap_or_default());
        let offset = entry
            .header_offset
            .checked_add(30 + name_len + extra_len)
            .ok_or_else(|| corrupt("offset overflow"))?;
        if offset
            .checked_add(entry.size)
            .is_none_or(|end| end > self.source.size())
        {
            return Err(corrupt(format!("{}: data is past the end of the file", entry.name)));
        }
        Ok(Some(Slice {
            source: &self.source,
            offset,
            len: entry.size,
        }))
    }

    async fn read(&mut self, offset: u64, len: u64) -> Result<Vec<u8>, ZipError<S::Error>> {
        let end = offset.checked_add(len).ok_or_else(|| corrupt("offset overflow"))?;
        if end > self.source.size() {
            return Err(corrupt(format!(
                "range {offset}..{end} is past the end of the file ({} bytes)",
                self.source.size()
            )));
        }
        for (start, data) in &self.chunks {
            if *start <= offset && end <= start + data.len() as u64 {
                let from = to_usize(offset - start)?;
                return Ok(data[from..from + to_usize(len)?].to_vec());
            }
        }
        let data = self.source.read_at(offset, len).await.map_err(ZipError::Source)?;
        if data.len() as u64 != len {
            return Err(corrupt(format!("short read: wanted {len} bytes, got {}", data.len())));
        }
        self.chunks.push((offset, data.clone()));
        Ok(data)
    }

    /// `len` bytes at `offset`, from what is already held if it covers them, otherwise from the
    /// source. Unlike [`Archive::read`], nothing fetched here is kept.
    async fn read_uncached(&self, offset: u64, len: u64) -> Result<Vec<u8>, ZipError<S::Error>> {
        let end = offset.checked_add(len).ok_or_else(|| corrupt("offset overflow"))?;
        if end > self.source.size() {
            return Err(corrupt(format!(
                "range {offset}..{end} is past the end of the file ({} bytes)",
                self.source.size()
            )));
        }
        for (start, data) in &self.chunks {
            if *start <= offset && end <= start + data.len() as u64 {
                let from = to_usize(offset - start)?;
                return Ok(data[from..from + to_usize(len)?].to_vec());
            }
        }
        let data = self.source.read_at(offset, len).await.map_err(ZipError::Source)?;
        if data.len() as u64 != len {
            return Err(corrupt(format!("short read: wanted {len} bytes, got {}", data.len())));
        }
        Ok(data)
    }

    /// Check `entry` can be read with at most `max_bytes` of output. Returns the offset of its data and
    /// the start of that data (up to [`STREAM_CHUNK_BYTES`]), fetched in the same request as the
    /// local header when the header is the length the central directory suggests.
    async fn locate(&mut self, entry: &Entry, max_bytes: u64) -> Result<(u64, Vec<u8>), ZipError<S::Error>> {
        if entry.size > max_bytes {
            return Err(corrupt(format!(
                "{} is {} bytes, over the {max_bytes} limit",
                entry.name, entry.size
            )));
        }
        if entry.flags & 1 != 0 {
            return Err(corrupt(format!("{} is encrypted", entry.name)));
        }
        // A forged central directory can claim a tiny output but gigabytes of compressed input.
        // Allow DEFLATE framing overhead for incompressible members.
        let max_compressed = max_bytes.saturating_add(max_bytes / 1000).saturating_add(65_536);
        if entry.compressed_size > max_compressed {
            return Err(corrupt(format!(
                "{}: compressed member exceeds the size limit",
                entry.name
            )));
        }
        if !matches!(entry.method, 0 | 8) {
            return Err(corrupt(format!(
                "{}: compression method {} is not supported",
                entry.name, entry.method
            )));
        }
        let remaining = self.source.size().saturating_sub(entry.header_offset);
        if remaining < 30 {
            return Err(corrupt(format!(
                "{}: local header is past the end of the file",
                entry.name
            )));
        }
        let prefetch = entry.compressed_size.min(STREAM_CHUNK_BYTES);
        let guess = 30u64
            .saturating_add(entry.name.len() as u64)
            .saturating_add(entry.central_extra_len)
            .saturating_add(prefetch)
            .min(remaining);
        let head = self.read_uncached(entry.header_offset, guess).await?;
        if u32_at(&head, 0) != Some(LOCAL_SIG) {
            return Err(corrupt(format!("{}: bad local header", entry.name)));
        }
        let name_len = u64::from(u16_at(&head, 26).unwrap_or_default());
        let extra_len = u64::from(u16_at(&head, 28).unwrap_or_default());
        let data_offset = entry
            .header_offset
            .checked_add(30 + name_len + extra_len)
            .ok_or_else(|| corrupt("offset overflow"))?;
        let data_end = data_offset
            .checked_add(entry.compressed_size)
            .ok_or_else(|| corrupt("offset overflow"))?;
        if data_end > self.source.size() {
            return Err(corrupt(format!("{}: data is past the end of the file", entry.name)));
        }
        let header_len = to_usize(data_offset - entry.header_offset)?;
        let prefetch = to_usize(prefetch)?;
        let first = head
            .get(header_len..)
            .filter(|rest| rest.len() >= prefetch)
            .map(|rest| rest[..prefetch].to_vec())
            .unwrap_or_default();
        Ok((data_offset, first))
    }

    /// Stream the uncompressed content of `entry` into `sink`, refused when larger than
    /// `max_bytes`. The member is fetched [`STREAM_CHUNK_BYTES`] at a time and inflated as it
    /// arrives, so neither its compressed nor its uncompressed content is held in memory; the size
    /// and CRC-32 are checked as it goes, and a member that disagrees with its directory record is
    /// [`ZipError::Corrupt`].
    pub async fn copy_entry(
        &mut self,
        entry: &Entry,
        max_bytes: u64,
        sink: &mut AsyncBlobWriter,
    ) -> Result<(), ZipError<S::Error>> {
        let (data_offset, mut first) = self.locate(entry, max_bytes).await?;
        let data_end = data_offset + entry.compressed_size;
        let limit = entry.size.min(max_bytes);
        let mut crc = crc32fast::Hasher::new();
        let mut written = 0u64;
        let mut inflater = Decompress::new(false);
        let mut out = vec![0u8; INFLATE_BUFFER_BYTES];
        let mut offset = data_offset;
        let mut finished = entry.method == 0;

        loop {
            let input = if first.is_empty() {
                let len = STREAM_CHUNK_BYTES.min(data_end - offset);
                if len == 0 {
                    Vec::new()
                } else {
                    self.read_uncached(offset, len).await?
                }
            } else {
                std::mem::take(&mut first)
            };
            offset += input.len() as u64;
            let at_end = offset == data_end;

            if entry.method == 0 {
                written += input.len() as u64;
                if written > limit {
                    return Err(corrupt(format!("{}: longer than its directory record", entry.name)));
                }
                crc.update(&input);
                sink.write(&input).await.map_err(ZipError::Store)?;
            } else {
                let mut rest = input.as_slice();
                loop {
                    let (before_in, before_out) = (inflater.total_in(), inflater.total_out());
                    let status = inflater
                        .decompress(rest, &mut out, FlushDecompress::None)
                        .map_err(|e| corrupt(format!("{}: {e}", entry.name)))?;
                    let consumed = usize::try_from(inflater.total_in() - before_in).unwrap_or(usize::MAX);
                    let produced = usize::try_from(inflater.total_out() - before_out).unwrap_or(usize::MAX);
                    rest = &rest[consumed.min(rest.len())..];
                    written += produced as u64;
                    if written > limit {
                        return Err(corrupt(format!("{}: inflates past its directory record", entry.name)));
                    }
                    crc.update(&out[..produced]);
                    sink.write(&out[..produced]).await.map_err(ZipError::Store)?;
                    if status == Status::StreamEnd {
                        finished = true;
                        break;
                    }
                    // More output may be pending only when the buffer came back full.
                    if produced < out.len() && (rest.is_empty() || consumed == 0) {
                        if consumed == 0 && produced == 0 && !rest.is_empty() {
                            return Err(corrupt(format!("{}: deflate stream does not progress", entry.name)));
                        }
                        break;
                    }
                }
            }
            // A deflated member ends at its end-of-stream marker; a stored one at the end of its data.
            if at_end || (entry.method == 8 && finished) {
                break;
            }
        }
        if !finished {
            return Err(corrupt(format!("{}: deflate stream is truncated", entry.name)));
        }
        if written != entry.size {
            return Err(corrupt(format!(
                "{}: expected {} bytes, got {written}",
                entry.name, entry.size
            )));
        }
        if crc.finalize() != entry.crc32 {
            return Err(corrupt(format!("{}: CRC-32 mismatch", entry.name)));
        }
        Ok(())
    }

    /// Every member, from the central directory.
    pub async fn entries(&mut self) -> Result<Vec<Entry>, ZipError<S::Error>> {
        let size = self.source.size();
        if size < EOCD_LEN as u64 {
            return Err(corrupt("too small to be a ZIP"));
        }
        let tail_start = size.saturating_sub(TAIL_BYTES);
        let tail = self.read(tail_start, size - tail_start).await?;
        let eocd = (0..=tail.len() - EOCD_LEN)
            .rev()
            .find(|&i| u32_at(&tail, i) == Some(EOCD_SIG))
            .ok_or_else(|| corrupt("no end of central directory record"))?;
        let field16 = |at| u16_at(&tail, eocd + at).ok_or_else(|| corrupt("truncated end record"));
        let field32 = |at| u32_at(&tail, eocd + at).ok_or_else(|| corrupt("truncated end record"));
        let mut count = u64::from(field16(10)?);
        let mut cd_size = u64::from(field32(12)?);
        let mut cd_offset = u64::from(field32(16)?);

        if count == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
            let eocd_offset = tail_start + eocd as u64;
            let locator_offset = eocd_offset
                .checked_sub(20)
                .ok_or_else(|| corrupt("ZIP64 locator missing"))?;
            let locator = self.read(locator_offset, 20).await?;
            if u32_at(&locator, 0) != Some(ZIP64_LOCATOR_SIG) {
                return Err(corrupt("ZIP64 locator missing"));
            }
            let z64_offset = u64_at(&locator, 8).ok_or_else(|| corrupt("bad ZIP64 locator"))?;
            let z64 = self.read(z64_offset, 56).await?;
            if u32_at(&z64, 0) != Some(ZIP64_EOCD_SIG) {
                return Err(corrupt("bad ZIP64 end record"));
            }
            count = u64_at(&z64, 32).ok_or_else(|| corrupt("bad ZIP64 end record"))?;
            cd_size = u64_at(&z64, 40).ok_or_else(|| corrupt("bad ZIP64 end record"))?;
            cd_offset = u64_at(&z64, 48).ok_or_else(|| corrupt("bad ZIP64 end record"))?;
        }
        if cd_size > MAX_CENTRAL_DIRECTORY_BYTES {
            return Err(corrupt(format!("central directory of {cd_size} bytes is too large")));
        }
        let cd = self.read(cd_offset, cd_size).await?;
        parse_central_directory(&cd, count)
    }

    /// The uncompressed content of `entry` in memory, refused when larger than `max_bytes`. Only for
    /// small members such as the manifest; stream anything else with [`Archive::copy_entry`].
    pub async fn read_entry(&mut self, entry: &Entry, max_bytes: u64) -> Result<Vec<u8>, ZipError<S::Error>> {
        let (data_offset, first) = self.locate(entry, max_bytes).await?;
        let data = if first.len() as u64 == entry.compressed_size {
            first
        } else {
            self.read_uncached(data_offset, entry.compressed_size).await?
        };
        let content = match entry.method {
            0 => data,
            8 => {
                let mut out = Vec::with_capacity(to_usize(entry.size.min(max_bytes))?);
                flate2::read::DeflateDecoder::new(data.as_slice())
                    .take(max_bytes.saturating_add(1))
                    .read_to_end(&mut out)
                    .map_err(|e| corrupt(format!("{}: {e}", entry.name)))?;
                out
            }
            m => {
                return Err(corrupt(format!(
                    "{}: compression method {m} is not supported",
                    entry.name
                )));
            }
        };
        if content.len() as u64 != entry.size {
            return Err(corrupt(format!(
                "{}: expected {} bytes, got {}",
                entry.name,
                entry.size,
                content.len()
            )));
        }
        if crc32fast::hash(&content) != entry.crc32 {
            return Err(corrupt(format!("{}: CRC-32 mismatch", entry.name)));
        }
        Ok(content)
    }
}

fn parse_central_directory<E>(cd: &[u8], count: u64) -> Result<Vec<Entry>, ZipError<E>> {
    let mut entries = Vec::with_capacity(to_usize(count.min(65_536))?);
    let mut at = 0usize;
    while at < cd.len() {
        if u32_at(cd, at) != Some(CENTRAL_SIG) {
            break; // digital signature record or padding
        }
        let field16 = |o| u16_at(cd, at + o).ok_or_else(|| corrupt("truncated central directory"));
        let field32 = |o| u32_at(cd, at + o).ok_or_else(|| corrupt("truncated central directory"));
        let flags = field16(8)?;
        let method = field16(10)?;
        let crc32 = field32(16)?;
        let mut compressed_size = u64::from(field32(20)?);
        let mut size = u64::from(field32(24)?);
        let name_len = usize::from(field16(28)?);
        let extra_len = usize::from(field16(30)?);
        let comment_len = usize::from(field16(32)?);
        let mut header_offset = u64::from(field32(42)?);
        let name_start = at + 46;
        let extra_start = name_start + name_len;
        let next = extra_start + extra_len + comment_len;
        let name_bytes = cd
            .get(name_start..extra_start)
            .ok_or_else(|| corrupt("truncated central directory"))?;
        let extra = cd
            .get(extra_start..extra_start + extra_len)
            .ok_or_else(|| corrupt("truncated central directory"))?;
        // Bit 11: the name is UTF-8. Jars always set it or use ASCII; CP437 names are read lossily.
        let name = String::from_utf8_lossy(name_bytes).into_owned();

        // ZIP64 extended information: only the fields whose 32-bit value is saturated, in this order.
        let mut e = 0usize;
        while e + 4 <= extra.len() {
            let id = u16_at(extra, e).unwrap_or_default();
            let len = usize::from(u16_at(extra, e + 2).unwrap_or_default());
            let body = extra.get(e + 4..e + 4 + len).unwrap_or_default();
            if id == 0x0001 {
                let mut f = 0usize;
                let mut take = |value: &mut u64| {
                    if *value == 0xFFFF_FFFF
                        && let Some(v) = u64_at(body, f)
                    {
                        *value = v;
                        f += 8;
                    }
                };
                take(&mut size);
                take(&mut compressed_size);
                take(&mut header_offset);
            }
            e += 4 + len;
        }
        entries.push(Entry {
            name,
            size,
            method,
            flags,
            crc32,
            compressed_size,
            header_offset,
            central_extra_len: extra_len as u64,
        });
        at = next;
    }
    if entries.len() as u64 != count {
        return Err(corrupt(format!(
            "central directory lists {} entries, end record says {count}",
            entries.len()
        )));
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use ::zip::write::SimpleFileOptions;
    use ::zip::{CompressionMethod, ZipWriter};

    use super::*;

    fn build(members: &[(&str, &[u8], CompressionMethod)], zip64: bool) -> Vec<u8> {
        let mut w = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data, method) in members {
            let opts = SimpleFileOptions::default()
                .compression_method(*method)
                .large_file(zip64);
            w.start_file(*name, opts).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    async fn read_all(bytes: Vec<u8>) -> Vec<(String, Vec<u8>)> {
        let mut archive = Archive::new(bytes, None);
        let entries = archive.entries().await.unwrap();
        let mut out = Vec::new();
        for e in entries.iter().filter(|e| !e.is_dir()) {
            out.push((e.name.clone(), archive.read_entry(e, 1 << 20).await.unwrap()));
        }
        out
    }

    #[tokio::test]
    async fn stored_and_deflated() {
        let big = vec![b'x'; 100_000];
        let bytes = build(
            &[
                (
                    "META-INF/MANIFEST.MF",
                    b"Manifest-Version: 1.0\r\n",
                    CompressionMethod::Stored,
                ),
                ("META-INF/sbom/application.cdx.json", &big, CompressionMethod::Deflated),
            ],
            false,
        );
        let got = read_all(bytes).await;
        assert_eq!(
            got[0],
            ("META-INF/MANIFEST.MF".to_owned(), b"Manifest-Version: 1.0\r\n".to_vec())
        );
        assert_eq!(got[1].1, big);
    }

    #[tokio::test]
    async fn zip64() {
        let got = read_all(build(&[("a.txt", b"hello", CompressionMethod::Deflated)], true)).await;
        assert_eq!(got, vec![("a.txt".to_owned(), b"hello".to_vec())]);
    }

    #[tokio::test]
    async fn many_entries_beyond_the_tail() {
        let names: Vec<String> = (0..3000)
            .map(|i| format!("BOOT-INF/classes/com/example/Class{i:05}.class"))
            .collect();
        let members: Vec<(&str, &[u8], CompressionMethod)> = names
            .iter()
            .map(|n| (n.as_str(), &b"x"[..], CompressionMethod::Stored))
            .collect();
        let bytes = build(&members, false);
        let mut archive = Archive::new(bytes, None);
        assert_eq!(archive.entries().await.unwrap().len(), 3000);
    }

    #[tokio::test]
    async fn limits_and_corruption() {
        let bytes = build(&[("a.txt", &[7u8; 2048], CompressionMethod::Deflated)], false);
        let mut archive = Archive::new(bytes.clone(), None);
        let entries = archive.entries().await.unwrap();
        assert!(matches!(
            archive.read_entry(&entries[0], 1024).await,
            Err(ZipError::Corrupt(_))
        ));

        assert!(matches!(
            Archive::new(b"not a zip at all, sorry!".to_vec(), None).entries().await,
            Err(ZipError::Corrupt(_))
        ));

        // Flip a byte of the stored content: the CRC check catches it.
        let mut bytes = build(&[("a.txt", b"hello world", CompressionMethod::Stored)], false);
        let at = bytes.windows(5).position(|w| w == b"hello").unwrap();
        bytes[at] = b'j';
        let mut archive = Archive::new(bytes, None);
        let entries = archive.entries().await.unwrap();
        assert!(matches!(archive.read_entry(&entries[0], 1024).await, Err(ZipError::Corrupt(m)) if m.contains("CRC")));
    }

    /// Pseudo-random bytes: deflate barely shrinks them, so a member spans several fetch chunks.
    fn noise(len: usize) -> Vec<u8> {
        let mut x: u32 = 0x9e37_79b9;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x.to_le_bytes()[0]
            })
            .collect()
    }

    #[tokio::test]
    async fn streams_members_across_fetch_chunks() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = crate::blobs::BlobStore::open(dir.path()).unwrap();
        let big = noise(usize::try_from(3 * STREAM_CHUNK_BYTES).unwrap() + 12_345);
        let bytes = build(
            &[
                ("deflated.bin", &big, CompressionMethod::Deflated),
                ("stored.bin", &big, CompressionMethod::Stored),
                ("small.json", b"{}", CompressionMethod::Deflated),
            ],
            false,
        );
        let mut archive = Archive::new(bytes, None);
        let entries = archive.entries().await.unwrap();
        for e in &entries {
            let mut w = AsyncBlobWriter::new(&blobs, 8 << 20).await.unwrap();
            archive.copy_entry(e, 8 << 20, &mut w).await.unwrap();
            let staged = w.finish().await.unwrap();
            let want: &[u8] = if e.name == "small.json" { b"{}" } else { &big };
            assert_eq!(staged.sha256, crate::blobs::digest(want), "{}", e.name);
        }
        // Over the limit: refused from the directory record, before reading the member.
        let mut w = AsyncBlobWriter::new(&blobs, 1 << 20).await.unwrap();
        assert!(matches!(
            archive.copy_entry(&entries[0], 1 << 20, &mut w).await,
            Err(ZipError::Corrupt(_))
        ));
    }

    #[tokio::test]
    async fn streamed_members_are_checked() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = crate::blobs::BlobStore::open(dir.path()).unwrap();
        let mut bytes = build(&[("a.txt", b"hello world", CompressionMethod::Stored)], false);
        let at = bytes.windows(5).position(|w| w == b"hello").unwrap();
        bytes[at] = b'j';
        let mut archive = Archive::new(bytes, None);
        let entries = archive.entries().await.unwrap();
        let mut w = AsyncBlobWriter::new(&blobs, 1024).await.unwrap();
        assert!(
            matches!(archive.copy_entry(&entries[0], 1024, &mut w).await, Err(ZipError::Corrupt(m)) if m.contains("CRC"))
        );
    }

    #[tokio::test]
    async fn compressed_size_is_bounded_before_reading_the_source() {
        struct NoReads;
        impl ByteSource for NoReads {
            type Error = std::convert::Infallible;
            fn size(&self) -> u64 {
                u64::MAX
            }
            #[allow(clippy::unused_async_trait_impl)] // Any I/O is a test failure.
            async fn read_at(&self, _: u64, _: u64) -> Result<Vec<u8>, Self::Error> {
                panic!("an oversized compressed member must be rejected before I/O")
            }
        }
        for compressed_size in [1 << 30, u64::MAX] {
            let entry = Entry {
                name: "META-INF/sbom/application.cdx.json".into(),
                size: 1,
                method: 8,
                flags: 0,
                crc32: 0,
                compressed_size,
                header_offset: 0,
                central_extra_len: 0,
            };
            let error = Archive::new(NoReads, None).read_entry(&entry, 32 * 1024 * 1024).await;
            assert!(matches!(error, Err(ZipError::Corrupt(message)) if message.contains("compressed member")));
        }
    }
}
