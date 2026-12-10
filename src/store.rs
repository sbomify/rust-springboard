//! DuckDB storage of records and metadata. All SQL lives here. SBOM content is not in the database:
//! it lives on disk in a [`BlobStore`], and `sboms` keeps only each artifact's digest.
//!
//! | Table | Contents |
//! |---|---|
//! | `products` | One row per product PURL, with its display name and UUID |
//! | `releases` | One row per product release; `pos` is the catalog's `createdDate` order |
//! | `components` | One row per component, its record as JSON; `pos` orders the component release catalog |
//! | `sboms` | Each artifact's media type, format, schema validation, and the SHA-256 of its content in the [`BlobStore`] |
//! | `entities` | Every TEA UUID served, and what it names |
//! | `missing` | Archives the repository doesn't have, and when that was last checked |
//! | `jobs` | The work queue (see [`crate::jobs`]): one row per key, with priority, lease and retry state |
//! | `counters`, `daily_counters` | Running totals behind `/stats`, kept in each save's transaction |
//! | `usage_counts`, `usage_daily`, `usage_recent` | Query and endpoint usage, flushed from memory |
//! | `meta` | Small server state, such as when the last scheduled refresh ran |
//! | `pgp_keys` | Signing keys fetched from the keyserver, by the issuer they were looked up by (or that it has none) |
//! | `osv_scans` | The latest osv-scanner result per SBOM, by its SHA-256: when, which scanner, an error, and the findings (gzip JSON) |
//! | `component_signers` | Which key signed each verified archive, so a revocation reaches it |
//!
//! Every list is read in index order with keyset cursors, never `OFFSET`.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

use duckdb::{Connection, OptionalExt, params};
use uuid::Uuid;

use crate::blobs::{BlobError, BlobStore, StagedBlob};
use crate::jobs::{self, Job, NewJob, PriorityDepth, QueueStatus};
use crate::models::{
    CollectionRevision, ComponentRecord, Entity, EntityKind, ReleaseRecord, ReleaseSnapshot, SbomRecord, Seconds,
};
use crate::uuids;

/// A storage failure.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// DuckDB failed.
    #[error("database: {0}")]
    Database(#[from] duckdb::Error),
    /// The SBOM blob store failed.
    #[error("SBOM store: {0}")]
    Blob(#[from] BlobError),
    /// A stored record could not be decoded.
    #[error("stored record: {0}")]
    Decode(String),
    /// The blocking task running the query panicked or was cancelled.
    #[error("database task: {0}")]
    Task(String),
}

/// Result of a store operation.
pub type Result<T> = std::result::Result<T, StoreError>;

const SCHEMA: &str = r"
CREATE SEQUENCE IF NOT EXISTS releases_pos START 1;
CREATE SEQUENCE IF NOT EXISTS components_pos START 1;
CREATE TABLE IF NOT EXISTS products (
    purl VARCHAR PRIMARY KEY,
    name VARCHAR NOT NULL,
    uuid VARCHAR NOT NULL
);
CREATE INDEX IF NOT EXISTS products_by_name ON products (name, uuid);
CREATE TABLE IF NOT EXISTS releases (
    pos BIGINT PRIMARY KEY DEFAULT nextval('releases_pos'),
    product_purl VARCHAR NOT NULL,
    version VARCHAR NOT NULL,
    first_seen BIGINT NOT NULL,
    UNIQUE (product_purl, version)
);
CREATE TABLE IF NOT EXISTS components (
    pos BIGINT PRIMARY KEY DEFAULT nextval('components_pos'),
    key VARCHAR NOT NULL UNIQUE,
    release_pos BIGINT NOT NULL,
    name VARCHAR NOT NULL,
    uuid VARCHAR NOT NULL,
    record VARCHAR NOT NULL
);
CREATE INDEX IF NOT EXISTS components_by_name ON components (name, uuid);
CREATE INDEX IF NOT EXISTS components_by_release ON components (release_pos, pos);
CREATE TABLE IF NOT EXISTS sboms (
    uuid VARCHAR PRIMARY KEY,
    component_key VARCHAR NOT NULL,
    media_type VARCHAR NOT NULL,
    blob VARCHAR NOT NULL,
    path VARCHAR NOT NULL,
    format VARCHAR NOT NULL,
    -- Schema validation (crate::validate): NULL when the format isn't checked.
    valid BOOLEAN,
    validation_error VARCHAR
);
CREATE INDEX IF NOT EXISTS sboms_by_component ON sboms (component_key);
-- 'bom' or 'vulnerabilities' (models::ArtifactKind); only SBOMs are scanned, listed and counted.
ALTER TABLE sboms ADD COLUMN IF NOT EXISTS kind VARCHAR DEFAULT 'bom';
CREATE INDEX IF NOT EXISTS sboms_by_blob ON sboms (blob);
CREATE TABLE IF NOT EXISTS entities (
    uuid VARCHAR PRIMARY KEY,
    kind VARCHAR NOT NULL,
    product_purl VARCHAR NOT NULL,
    version VARCHAR,
    component_key VARCHAR
);
CREATE INDEX IF NOT EXISTS entities_by_component ON entities (component_key);
CREATE TABLE IF NOT EXISTS missing (
    key VARCHAR PRIMARY KEY,
    checked_at BIGINT NOT NULL
);
CREATE SEQUENCE IF NOT EXISTS jobs_seq START 1;
-- Only the key is indexed: DuckDB rewrites an indexed column's row on update, and a claim updates the
-- lease columns of one row per job. The queue is scanned in (priority, seq) order to claim.
CREATE TABLE IF NOT EXISTS jobs (
    key VARCHAR PRIMARY KEY,
    kind VARCHAR NOT NULL,
    purl VARCHAR NOT NULL,
    priority BIGINT NOT NULL,
    seq BIGINT NOT NULL DEFAULT nextval('jobs_seq'),
    enqueued_at BIGINT NOT NULL,
    not_before BIGINT NOT NULL DEFAULT 0,
    claimed_until BIGINT NOT NULL DEFAULT 0,
    attempts BIGINT NOT NULL DEFAULT 0,
    last_error VARCHAR
);
CREATE TABLE IF NOT EXISTS pgp_keys (
    lookup VARCHAR PRIMARY KEY,
    armored VARCHAR,
    fetched_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS component_signers (
    component_key VARCHAR PRIMARY KEY,
    lookup VARCHAR NOT NULL,
    fingerprint VARCHAR NOT NULL
);
CREATE INDEX IF NOT EXISTS component_signers_by_lookup ON component_signers (lookup);
CREATE TABLE IF NOT EXISTS osv_scans (
    sha256 VARCHAR PRIMARY KEY,
    scanned_at BIGINT NOT NULL,
    scanner VARCHAR NOT NULL,
    error VARCHAR,
    finding_count BIGINT NOT NULL,
    findings BLOB NOT NULL
);
-- The package listing, materialised so any page of it is a range read: pos is dense from 1 within
-- each family ('' = every release with an SBOM, then one per format family), by name.
CREATE TABLE IF NOT EXISTS listing (
    family VARCHAR NOT NULL,
    pos BIGINT NOT NULL,
    product_purl VARCHAR NOT NULL,
    version VARCHAR NOT NULL,
    name VARCHAR NOT NULL,
    formats VARCHAR NOT NULL,
    PRIMARY KEY (family, pos)
);
-- Sitemap entries: a page keeps the shard it was first given; lastmod moves only when the digest of
-- what the page shows changes.
CREATE TABLE IF NOT EXISTS sitemap (
    product_purl VARCHAR NOT NULL,
    version VARCHAR NOT NULL,
    shard BIGINT NOT NULL,
    digest VARCHAR NOT NULL,
    lastmod BIGINT NOT NULL,
    PRIMARY KEY (product_purl, version)
);
-- Running totals behind /stats, kept in the same transaction as each stored release, so stats cost
-- O(1) however large the catalog. Daily counters back the 30-day timeseries (by first_seen day).
CREATE TABLE IF NOT EXISTS counters (
    kind VARCHAR NOT NULL,
    key VARCHAR NOT NULL,
    n BIGINT NOT NULL,
    PRIMARY KEY (kind, key)
);
CREATE TABLE IF NOT EXISTS daily_counters (
    day BIGINT NOT NULL,
    kind VARCHAR NOT NULL,
    key VARCHAR NOT NULL,
    n BIGINT NOT NULL,
    PRIMARY KEY (day, kind, key)
);
-- Usage, flushed from memory every few seconds (crate::stats::Usage).
CREATE TABLE IF NOT EXISTS usage_counts (
    kind VARCHAR NOT NULL,
    key VARCHAR NOT NULL,
    count BIGINT NOT NULL,
    PRIMARY KEY (kind, key)
);
CREATE TABLE IF NOT EXISTS usage_daily (
    day BIGINT PRIMARY KEY,
    queries BIGINT NOT NULL
);
CREATE SEQUENCE IF NOT EXISTS usage_recent_id START 1;
CREATE TABLE IF NOT EXISTS usage_recent (
    id BIGINT PRIMARY KEY DEFAULT nextval('usage_recent_id'),
    entry VARCHAR NOT NULL
);
-- Collection history: a collection as it was before each change, by owner (the product or
-- component release UUID) and version; and the release-level revision of product collections.
CREATE TABLE IF NOT EXISTS collection_history (
    owner VARCHAR NOT NULL,
    version BIGINT NOT NULL,
    record VARCHAR NOT NULL,
    PRIMARY KEY (owner, version)
);
CREATE TABLE IF NOT EXISTS release_collections (
    release_uuid VARCHAR PRIMARY KEY,
    record VARCHAR NOT NULL
);
-- Earlier versions of artifacts whose content changed (or that were removed): their SBOM files stay
-- on disk while a row here names them.
CREATE TABLE IF NOT EXISTS artifact_history (
    uuid VARCHAR NOT NULL,
    version BIGINT NOT NULL,
    component_key VARCHAR NOT NULL,
    blob VARCHAR NOT NULL,
    record VARCHAR NOT NULL,
    PRIMARY KEY (uuid, version)
);
CREATE INDEX IF NOT EXISTS artifact_history_by_blob ON artifact_history (blob);
CREATE TABLE IF NOT EXISTS meta (
    key VARCHAR PRIMARY KEY,
    value VARCHAR NOT NULL
);
";

/// The database and the SBOM blob store. Cheap to clone. Writes go through one connection, serialised
/// by a mutex; reads through a few more connections to the same database ([`READERS`]), so they
/// don't wait for a write. Use
/// [`Store::call`] from async code.
#[derive(Clone)]
pub struct Store {
    /// The one connection that writes.
    conn: Arc<Mutex<Connection>>,
    /// Connections that only read, to the same database: reads go ahead while a write runs.
    readers: Arc<Vec<Mutex<Connection>>>,
    /// Where the next read starts looking for a free reader.
    next_reader: Arc<std::sync::atomic::AtomicUsize>,
    blobs: BlobStore,
    /// Bumped by every write that changes what a page shows, so the listing and sitemap know to
    /// catch up (see [`Store::changes`]).
    changes: Arc<std::sync::atomic::AtomicU64>,
}

/// Reader connections, besides the writer.
pub const READERS: usize = 4;

/// Unix seconds now.
#[must_use]
pub fn now() -> Seconds {
    jiff::Timestamp::now().as_second()
}

fn decode_record(json: &str) -> Result<ComponentRecord> {
    serde_json::from_str(json).map_err(|e| StoreError::Decode(e.to_string()))
}

fn sql_limit(limit: usize) -> i64 {
    i64::try_from(limit).unwrap_or(i64::MAX)
}

/// Keyset cursor of a list ordered by `(name, uuid)`.
pub type NameCursor = (String, String);

/// `component` as it is to be stored: if it was stored before (a re-poll, a re-resolve), with the time
/// it was first seen then, like its release, so its `createdDate` doesn't move, and its last
/// signature check unless it brings one.
fn previous_component(c: &Connection, key: &str) -> Result<Option<ComponentRecord>> {
    let previous: Option<String> = c
        .query_row("SELECT record FROM components WHERE key = $1", params![key], |r| {
            r.get(0)
        })
        .optional()?;
    previous.map(|p| decode_record(&p)).transpose()
}

/// Artifact UUID to content digest.
fn artifact_map(sboms: &[SbomRecord]) -> HashMap<Uuid, &str> {
    sboms.iter().map(|s| (s.uuid, s.sha256.as_str())).collect()
}

/// `reason`, or `VEX_UPDATED` when the only artifacts that changed are vulnerability reports.
fn vex_or(reason: &'static str, before: &[SbomRecord], after: &[SbomRecord]) -> &'static str {
    let changed = |a: &[SbomRecord], b: &[SbomRecord]| {
        a.iter()
            .filter(|s| !b.iter().any(|t| t.uuid == s.uuid && t.sha256 == s.sha256))
            .all(|s| !s.kind.is_bom())
    };
    if changed(before, after) && changed(after, before) {
        "VEX_UPDATED"
    } else {
        reason
    }
}

/// Why a set of artifacts became another, as a TEA update reason; `None` if it didn't change.
fn change_reason(before: &HashMap<Uuid, &str>, after: &HashMap<Uuid, &str>) -> Option<&'static str> {
    if before == after {
        return None;
    }
    let (old, new): (HashSet<_>, HashSet<_>) = (before.keys().collect(), after.keys().collect());
    Some(if old == new {
        "ARTIFACT_UPDATED"
    } else if old.is_subset(&new) && old.iter().all(|u| before[*u] == after[*u]) {
        "ARTIFACT_ADDED"
    } else if new.is_subset(&old) && new.iter().all(|u| before[*u] == after[*u]) {
        "ARTIFACT_REMOVED"
    } else {
        "ARTIFACT_UPDATED"
    })
}

/// `component` as it is to be stored: if it was stored before (a re-poll, a re-resolve), with the time
/// it was first seen then, like its release, so its `createdDate` doesn't move, and its last
/// signature check unless it brings one. When its SBOMs changed, its collection gets a new version
/// (the old one kept in `collection_history`), and each SBOM whose content changed, or that is gone,
/// keeps its earlier version in `artifact_history`, so older collections stay complete.
fn carry_over(c: &Connection, component: &ComponentRecord, at: Seconds) -> Result<ComponentRecord> {
    let mut component = component.clone();
    let Some(previous) = previous_component(c, &component.key)? else {
        return Ok(component);
    };
    // The vulnerability report is derived: a re-read of the archive keeps it until the next scan.
    if component.sboms.iter().all(|s| s.kind.is_bom()) {
        component
            .sboms
            .extend(previous.sboms.iter().filter(|s| !s.kind.is_bom()).cloned());
    }
    component.first_seen = previous.first_seen;
    // The signature of the same file still holds until it is checked again.
    if component.signature.is_none() {
        component.signature.clone_from(&previous.signature);
    }
    let before = artifact_map(&previous.sboms);
    let after = artifact_map(&component.sboms);
    let Some(reason) = change_reason(&before, &after).map(|r| vex_or(r, &previous.sboms, &component.sboms)) else {
        // Unchanged: same versions.
        component.collection = previous.collection.clone();
        for s in &mut component.sboms {
            if let Some(p) = previous.sboms.iter().find(|p| p.uuid == s.uuid) {
                s.version = p.version;
                s.created = p.created;
            }
        }
        return Ok(component);
    };
    let owner = uuids::component_release(&component.key).to_string();
    let json = serde_json::to_string(&previous).map_err(|e| StoreError::Decode(e.to_string()))?;
    c.execute(
        "INSERT INTO collection_history (owner, version, record) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        params![
            owner,
            i64::try_from(previous.collection.version).unwrap_or(i64::MAX),
            json
        ],
    )?;
    component.collection = previous.collection.next(at, reason);
    for p in &previous.sboms {
        let kept = after.get(&p.uuid).is_some_and(|sha| *sha == p.sha256);
        if !kept {
            let json = serde_json::to_string(p).map_err(|e| StoreError::Decode(e.to_string()))?;
            c.execute(
                "INSERT INTO artifact_history (uuid, version, component_key, blob, record) VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT DO NOTHING",
                params![
                    p.uuid.to_string(),
                    i64::try_from(p.version).unwrap_or(i64::MAX),
                    component.key,
                    p.sha256,
                    json
                ],
            )?;
        }
    }
    for s in &mut component.sboms {
        let last: Option<i64> = c.query_row(
            "SELECT max(version) FROM artifact_history WHERE uuid = $1",
            params![s.uuid.to_string()],
            |r| r.get(0),
        )?;
        match previous.sboms.iter().find(|p| p.uuid == s.uuid) {
            Some(p) if p.sha256 == s.sha256 => {
                s.version = p.version;
                s.created = p.created;
            }
            _ => {
                s.version = last.map_or(1, |v| u64::try_from(v).unwrap_or(0) + 1);
                s.created = (s.version > 1).then_some(at);
            }
        }
    }
    Ok(component)
}

/// The release-level collection revision of the release at `uuid`.
fn release_collection(c: &Connection, release_uuid: &str) -> Result<CollectionRevision> {
    let json: Option<String> = c
        .query_row(
            "SELECT record FROM release_collections WHERE release_uuid = $1",
            params![release_uuid],
            |r| r.get(0),
        )
        .optional()?;
    match json {
        Some(j) => serde_json::from_str(&j).map_err(|e| StoreError::Decode(e.to_string())),
        None => Ok(CollectionRevision::initial()),
    }
}

/// One release in the package listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListingRow {
    /// The product's PURL.
    pub product_purl: String,
    /// The release version.
    pub version: String,
    /// The product's display name.
    pub name: String,
    /// Its SBOM format families (`CycloneDX`, `SPDX`).
    pub formats: Vec<String>,
}

/// A stored SBOM that fails its schema.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct InvalidSbom {
    /// The product's PURL.
    pub product_purl: String,
    /// The release version.
    pub version: String,
    /// The component (jar or actuator target) it belongs to.
    pub component: String,
    /// Its path in the jar, or actuator id.
    pub path: String,
    /// Format and version.
    pub format: String,
    /// The first schema error.
    pub error: Option<String>,
    /// Its artifact UUID.
    pub artifact: String,
}

/// What queueing an interactive lookup did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enqueued {
    /// The component is stored already; nothing was queued.
    Stored,
    /// The archive is known to be missing; nothing was queued.
    Missing,
    /// Queued, or already queued and now at interactive priority.
    Queued,
    /// Too many interactive jobs are queued; nothing was queued.
    Overloaded,
}

// Queueing a key that is queued already raises its priority, and a raise drops any retry delay.
const UPSERT_JOB: &str = "INSERT INTO jobs (key, kind, purl, priority, enqueued_at) VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (key) DO UPDATE SET
         not_before = CASE WHEN excluded.priority < jobs.priority THEN 0 ELSE jobs.not_before END,
         priority = least(jobs.priority, excluded.priority)";

fn upsert_job(c: &Connection, job: &NewJob, priority: i64, at: Seconds) -> Result<()> {
    c.prepare_cached(UPSERT_JOB)?
        .execute(params![job.key, job.kind.as_str(), job.subject.stored(), priority, at])?;
    Ok(())
}

fn exists(c: &Connection, sql: &str, key: &str) -> Result<bool> {
    Ok(c.prepare_cached(sql)?
        .query_row(params![key], |_| Ok(()))
        .optional()?
        .is_some())
}

/// Whether the archive `key` is stored, or was found missing at or after `missing_since`.
fn known(c: &Connection, key: &str, missing_since: Seconds) -> Result<bool> {
    if exists(c, "SELECT 1 FROM components WHERE key = $1", key)? {
        return Ok(true);
    }
    Ok(
        c.prepare_cached("SELECT 1 FROM missing WHERE key = $1 AND checked_at >= $2")?
            .query_row(params![key, missing_since], |_| Ok(()))
            .optional()?
            .is_some(),
    )
}

/// One day, in seconds.
pub const DAY: Seconds = 86_400;

/// Totals by `(kind, key)` and daily counts by `(day, kind, key)`.
type Totals = HashMap<(String, String), i64>;
type Daily = HashMap<(Seconds, String, String), i64>;

/// What one release adds to `counters` and `daily_counters`: index reads only.
fn contribution(c: &Connection, product_purl: &str, version: &str) -> Result<(Totals, Daily)> {
    let mut totals = Totals::new();
    let mut daily = Daily::new();
    let row: Option<(i64, Seconds)> = c
        .prepare_cached("SELECT pos, first_seen FROM releases WHERE product_purl = $1 AND version = $2")?
        .query_row(params![product_purl, version], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let Some((pos, first_seen)) = row else {
        return Ok((totals, daily));
    };
    let day = first_seen.div_euclid(DAY) * DAY;
    let records: Vec<String> = c
        .prepare_cached("SELECT record FROM components WHERE release_pos = $1")?
        .query_map(params![pos], |r| r.get(0))?
        .collect::<duckdb::Result<_>>()?;
    let mut add = |kind: &str, key: &str| *totals.entry((kind.to_owned(), key.to_owned())).or_default() += 1;
    let mut has_sbom = false;
    let mut day_formats: Vec<String> = Vec::new();
    for json in records {
        let component = decode_record(&json)?;
        add(
            "components",
            if component.boms().next().is_none() {
                "without_sbom"
            } else {
                "with_sbom"
            },
        );
        if let Some(sig) = &component.signature {
            add("signature", sig.jar.name());
        }
        for s in component.boms() {
            has_sbom = true;
            add("sbom_format", &s.format);
            add(
                "sbom_validation",
                match s.valid {
                    Some(true) => "valid",
                    Some(false) => "invalid",
                    None => "unchecked",
                },
            );
            add("sbom_encoding", &s.media_type);
            day_formats.push(s.format.clone());
        }
    }
    add("releases", "total");
    if has_sbom {
        add("releases", "with_sbom");
    }
    *daily.entry((day, "explored".into(), String::new())).or_default() += 1;
    if has_sbom {
        *daily.entry((day, "with_sbom".into(), String::new())).or_default() += 1;
    }
    for f in day_formats {
        *daily.entry((day, "format".into(), f)).or_default() += 1;
    }
    Ok((totals, daily))
}

/// Add `new - old` to the counters.
fn apply_counts(c: &Connection, old: (Totals, Daily), new: (Totals, Daily)) -> Result<()> {
    let (mut totals, mut daily) = new;
    for (k, n) in old.0 {
        *totals.entry(k).or_default() -= n;
    }
    for (k, n) in old.1 {
        *daily.entry(k).or_default() -= n;
    }
    let mut t = c.prepare_cached(
        "INSERT INTO counters (kind, key, n) VALUES ($1, $2, $3)
         ON CONFLICT (kind, key) DO UPDATE SET n = counters.n + excluded.n",
    )?;
    for ((kind, key), n) in totals.into_iter().filter(|(_, n)| *n != 0) {
        t.execute(params![kind, key, n])?;
    }
    let mut d = c.prepare_cached(
        "INSERT INTO daily_counters (day, kind, key, n) VALUES ($1, $2, $3, $4)
         ON CONFLICT (day, kind, key) DO UPDATE SET n = daily_counters.n + excluded.n",
    )?;
    for ((day, kind, key), n) in daily.into_iter().filter(|(_, n)| *n != 0) {
        d.execute(params![day, kind, key, n])?;
    }
    Ok(())
}

fn count(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

impl Store {
    /// Open (or create) the database at `path`, with SBOM content under `sbom_dir`.
    pub fn open(path: &Path, sbom_dir: &Path) -> Result<Self> {
        Self::init(Connection::open(path)?, BlobStore::open(sbom_dir)?)
    }

    /// A private in-memory database, for tests; SBOM content still goes to `sbom_dir`.
    pub fn in_memory(sbom_dir: &Path) -> Result<Self> {
        Self::init(Connection::open_in_memory()?, BlobStore::open(sbom_dir)?)
    }

    fn init(conn: Connection, blobs: BlobStore) -> Result<Self> {
        conn.execute_batch(SCHEMA)?;
        let readers = (0..READERS)
            .map(|_| conn.try_clone().map(Mutex::new))
            .collect::<duckdb::Result<Vec<_>>>()?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            readers: Arc::new(readers),
            next_reader: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            blobs,
            // Not zero: whatever is stored when the server starts counts as a change.
            changes: Arc::new(std::sync::atomic::AtomicU64::new(1)),
        })
    }

    /// The SBOM blob store.
    #[must_use]
    pub fn blobs(&self) -> &BlobStore {
        &self.blobs
    }

    fn with<T>(&self, f: impl FnOnce(&mut Connection) -> Result<T>) -> Result<T> {
        // A panic while holding the lock leaves the connection usable: every write is one transaction.
        let mut conn = self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut conn)
    }

    /// Run a read on one of the reader connections: a free one if there is, else wait for the next.
    /// Reads never wait for the writer: each sees the last committed state.
    fn read<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let n = self.readers.len();
        let start = self.next_reader.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        for i in 0..n {
            if let Ok(conn) = self.readers[(start + i) % n].try_lock() {
                return f(&conn);
            }
        }
        let conn = self.readers[start % n]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&conn)
    }

    /// Run `f` against the store on the blocking thread pool.
    pub async fn call<T: Send + 'static>(&self, f: impl FnOnce(&Self) -> Result<T> + Send + 'static) -> Result<T> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || f(&store))
            .await
            .map_err(|e| StoreError::Task(e.to_string()))?
    }

    /// Whether the database answers.
    pub fn healthy(&self) -> Result<()> {
        self.read(|c| Ok(c.query_row("SELECT 1", [], |_| Ok(()))?))
    }

    /// Store one component of a release, with the content of its SBOMs (by artifact UUID), in one
    /// transaction. A component stored again under the same key replaces the old one, and SBOM
    /// files no artifact points at any more are deleted.
    ///
    /// The SBOMs arrive staged on disk (see [`crate::blobs`]). They are moved into place under the
    /// database lock, before the commit, so a concurrent replacement can never delete a file a new
    /// row is about to point at; staged SBOMs no record names are discarded.
    // One transaction, read top to bottom; splitting it would only hide the order of its steps.
    #[allow(clippy::too_many_lines)]
    pub fn save_component(
        &self,
        product_purl: &str,
        product_name: &str,
        component: &ComponentRecord,
        contents: Vec<(Uuid, StagedBlob)>,
    ) -> Result<()> {
        let version = &component.version;
        let product_uuid = uuids::product(product_purl);
        let release_uuid = uuids::product_release(product_purl, version);
        let mut staged: HashMap<Uuid, StagedBlob> = contents.into_iter().collect();
        let blob_store = &self.blobs;
        self.with(|c| {
            let tx = c.transaction()?;
            let before = contribution(&tx, product_purl, version)?;
            tx.execute(
                "INSERT INTO products (purl, name, uuid) VALUES ($1, $2, $3) ON CONFLICT (purl) DO NOTHING",
                params![product_purl, product_name, product_uuid.to_string()],
            )?;
            tx.execute(
                "INSERT INTO releases (product_purl, version, first_seen) VALUES ($1, $2, $3)
                 ON CONFLICT (product_purl, version) DO NOTHING",
                params![product_purl, version, component.first_seen],
            )?;
            let release_pos: i64 = tx.query_row(
                "SELECT pos FROM releases WHERE product_purl = $1 AND version = $2",
                params![product_purl, version],
                |r| r.get(0),
            )?;
            let at = now();
            // The release's artifacts before this save, to tell whether its collection changes.
            let release_components: Vec<ComponentRecord> = tx
                .prepare("SELECT record FROM components WHERE release_pos = $1 ORDER BY pos")?
                .query_map(params![release_pos], |r| r.get::<_, String>(0))?
                .map(|json| decode_record(&json?))
                .collect::<Result<_>>()?;
            let component = &carry_over(&tx, component, at)?;
            let release_before: HashMap<Uuid, &str> = release_components
                .iter()
                .flat_map(|c| c.sboms.iter().map(|s| (s.uuid, s.sha256.as_str())))
                .collect();
            let release_after: HashMap<Uuid, &str> = release_components
                .iter()
                .filter(|c| c.key != component.key)
                .flat_map(|c| c.sboms.iter())
                .chain(component.sboms.iter())
                .map(|s| (s.uuid, s.sha256.as_str()))
                .collect();
            let all_before: Vec<SbomRecord> = release_components.iter().flat_map(|c| c.sboms.clone()).collect();
            let all_after: Vec<SbomRecord> = release_components
                .iter()
                .filter(|c| c.key != component.key)
                .flat_map(|c| c.sboms.clone())
                .chain(component.sboms.iter().cloned())
                .collect();
            if !release_components.is_empty()
                && let Some(reason) =
                    change_reason(&release_before, &release_after).map(|r| vex_or(r, &all_before, &all_after))
            {
                let owner = release_uuid.to_string();
                let current = release_collection(&tx, &owner)?;
                let snapshot = ReleaseSnapshot {
                    collection: current.clone(),
                    components: release_components.clone(),
                };
                let json = serde_json::to_string(&snapshot).map_err(|e| StoreError::Decode(e.to_string()))?;
                tx.execute(
                    "INSERT INTO collection_history (owner, version, record) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                    params![owner, i64::try_from(current.version).unwrap_or(i64::MAX), json],
                )?;
                let next = serde_json::to_string(&current.next(at, reason))
                    .map_err(|e| StoreError::Decode(e.to_string()))?;
                tx.execute(
                    "INSERT INTO release_collections (release_uuid, record) VALUES ($1, $2)
                     ON CONFLICT (release_uuid) DO UPDATE SET record = excluded.record",
                    params![owner, next],
                )?;
            }
            let record = serde_json::to_string(component).map_err(|e| StoreError::Decode(e.to_string()))?;
            tx.execute(
                "INSERT INTO components (key, release_pos, name, uuid, record) VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (key) DO UPDATE SET name = excluded.name, record = excluded.record",
                params![
                    component.key,
                    release_pos,
                    component.name,
                    uuids::component(&component.key).to_string(),
                    record
                ],
            )?;
            let old_blobs: Vec<String> = tx
                .prepare("SELECT blob FROM sboms WHERE component_key = $1")?
                .query_map(params![component.key], |r| r.get(0))?
                .collect::<duckdb::Result<_>>()?;
            tx.execute("DELETE FROM sboms WHERE component_key = $1", params![component.key])?;
            tx.execute(
                "DELETE FROM entities WHERE component_key = $1 AND kind = 'artifact'",
                params![component.key],
            )?;
            {
                let mut entity = tx.prepare(
                    "INSERT INTO entities (uuid, kind, product_purl, version, component_key) VALUES ($1, $2, $3, $4, $5)
                     ON CONFLICT (uuid) DO NOTHING",
                )?;
                entity.execute(params![
                    product_uuid.to_string(),
                    EntityKind::Product.as_str(),
                    product_purl,
                    None::<String>,
                    None::<String>
                ])?;
                entity.execute(params![
                    release_uuid.to_string(),
                    EntityKind::ProductRelease.as_str(),
                    product_purl,
                    version,
                    None::<String>
                ])?;
                for (kind, uuid) in [
                    (EntityKind::Component, uuids::component(&component.key)),
                    (EntityKind::ComponentRelease, uuids::component_release(&component.key)),
                ] {
                    entity.execute(params![
                        uuid.to_string(),
                        kind.as_str(),
                        product_purl,
                        version,
                        component.key
                    ])?;
                }
                let mut sbom = tx.prepare(
                    "INSERT INTO sboms (uuid, component_key, media_type, blob, path, format, valid, validation_error, kind)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                )?;
                for s in &component.sboms {
                    let uuid = s.uuid.to_string();
                    // Content arrives staged, unless it is stored already (a vulnerability report
                    // carried over from the last save).
                    let sha256 = match staged.remove(&s.uuid) {
                        Some(blob) => {
                            let sha256 = blob.sha256.clone();
                            blob_store.persist(blob)?;
                            sha256
                        }
                        None if blob_store.contains(&s.sha256)? => s.sha256.clone(),
                        None => return Err(StoreError::Decode(format!("no content for SBOM {}", s.path))),
                    };
                    sbom.execute(params![
                        uuid,
                        component.key,
                        s.media_type,
                        sha256,
                        s.path,
                        s.format,
                        s.valid,
                        s.validation_error,
                        s.kind.as_str()
                    ])?;
                    entity.execute(params![
                        uuid,
                        EntityKind::Artifact.as_str(),
                        product_purl,
                        version,
                        component.key
                    ])?;
                }
            }
            tx.execute("DELETE FROM missing WHERE key = $1", params![component.key])?;
            let after = contribution(&tx, product_purl, version)?;
            apply_counts(&tx, before, after)?;
            tx.commit()?;
            remove_unreferenced(c, blob_store, old_blobs);
            self.changed();
            Ok(())
        })
    }

    /// Remember that the repository doesn't have the archive `key`.
    pub fn mark_missing(&self, key: &str, at: Seconds) -> Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO missing (key, checked_at) VALUES ($1, $2)
                 ON CONFLICT (key) DO UPDATE SET checked_at = excluded.checked_at",
                params![key, at],
            )?;
            Ok(())
        })
    }

    /// Whether `key` was found missing at or after `since`.
    pub fn missing_since(&self, key: &str, since: Seconds) -> Result<bool> {
        self.read(|c| {
            Ok(c.query_row(
                "SELECT 1 FROM missing WHERE key = $1 AND checked_at >= $2",
                params![key, since],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
        })
    }

    /// What a UUID names.
    pub fn entity(&self, uuid: &Uuid) -> Result<Option<Entity>> {
        self.read(|c| {
            Ok(c.query_row(
                "SELECT kind, product_purl, version, component_key FROM entities WHERE uuid = $1",
                params![uuid.to_string()],
                |r| {
                    let kind = match r.get::<_, String>(0)?.as_str() {
                        "product" => EntityKind::Product,
                        "product_release" => EntityKind::ProductRelease,
                        "component" => EntityKind::Component,
                        "component_release" => EntityKind::ComponentRelease,
                        _ => EntityKind::Artifact,
                    };
                    Ok(Entity {
                        kind,
                        product_purl: r.get(1)?,
                        version: r.get(2)?,
                        component_key: r.get(3)?,
                    })
                },
            )
            .optional()?)
        })
    }

    /// The product's display name, if it is stored.
    pub fn product_name(&self, purl: &str) -> Result<Option<String>> {
        self.read(|c| {
            Ok(
                c.query_row("SELECT name FROM products WHERE purl = $1", params![purl], |r| r.get(0))
                    .optional()?,
            )
        })
    }

    fn release_at(c: &Connection, pos: i64) -> Result<Option<ReleaseRecord>> {
        let head = c
            .query_row(
                "SELECT r.product_purl, p.name, r.version, r.first_seen FROM releases r
                 JOIN products p ON p.purl = r.product_purl WHERE r.pos = $1",
                params![pos],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((product_purl, product_name, version, first_seen)): Option<(String, String, String, Seconds)> = head
        else {
            return Ok(None);
        };
        let mut stmt = c.prepare_cached("SELECT record FROM components WHERE release_pos = $1 ORDER BY pos")?;
        let components = stmt
            .query_map(params![pos], |r| r.get::<_, String>(0))?
            .map(|json| decode_record(&json?))
            .collect::<Result<Vec<_>>>()?;
        let collection = release_collection(c, &uuids::product_release(&product_purl, &version).to_string())?;
        Ok(Some(ReleaseRecord {
            product_purl,
            product_name,
            version,
            first_seen,
            components,
            collection,
        }))
    }

    /// A stored release.
    pub fn release(&self, product_purl: &str, version: &str) -> Result<Option<ReleaseRecord>> {
        self.read(|c| {
            let pos: Option<i64> = c
                .query_row(
                    "SELECT pos FROM releases WHERE product_purl = $1 AND version = $2",
                    params![product_purl, version],
                    |r| r.get(0),
                )
                .optional()?;
            match pos {
                Some(pos) => Self::release_at(c, pos),
                None => Ok(None),
            }
        })
    }

    /// The release a component belongs to, by component key.
    pub fn release_of_component(&self, key: &str) -> Result<Option<ReleaseRecord>> {
        self.read(|c| {
            let pos: Option<i64> = c
                .query_row("SELECT release_pos FROM components WHERE key = $1", params![key], |r| {
                    r.get(0)
                })
                .optional()?;
            match pos {
                Some(pos) => Self::release_at(c, pos),
                None => Ok(None),
            }
        })
    }

    /// Every release of a product, in the order they were stored.
    pub fn releases_of(&self, product_purl: &str) -> Result<Vec<ReleaseRecord>> {
        self.read(|c| {
            let positions: Vec<i64> = c
                .prepare_cached("SELECT pos FROM releases WHERE product_purl = $1 ORDER BY pos")?
                .query_map(params![product_purl], |r| r.get(0))?
                .collect::<duckdb::Result<_>>()?;
            positions
                .into_iter()
                .filter_map(|pos| Self::release_at(c, pos).transpose())
                .collect()
        })
    }

    /// A page of products by `(name, uuid)`: `(purl, name)` pairs after `after`.
    pub fn products_page(&self, after: Option<&NameCursor>, limit: usize, desc: bool) -> Result<Vec<(String, String)>> {
        let sql = if desc {
            "SELECT purl, name, uuid FROM products WHERE $1 IS NULL OR (name, uuid) < ($1, $2)
             ORDER BY name DESC, uuid DESC LIMIT $3"
        } else {
            "SELECT purl, name, uuid FROM products WHERE $1 IS NULL OR (name, uuid) > ($1, $2)
             ORDER BY name, uuid LIMIT $3"
        };
        self.read(|c| {
            let (name, uuid) = after.map_or((None, None), |(n, u)| (Some(n.as_str()), Some(u.as_str())));
            Ok(c.prepare_cached(sql)?
                .query_map(params![name, uuid, sql_limit(limit)], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<duckdb::Result<_>>()?)
        })
    }

    /// A page of releases in catalog (`createdDate`) order: `(pos, release)` after position `after`.
    pub fn releases_page(&self, after: Option<i64>, limit: usize, desc: bool) -> Result<Vec<(i64, ReleaseRecord)>> {
        let sql = if desc {
            "SELECT pos FROM releases WHERE $1 IS NULL OR pos < $1 ORDER BY pos DESC LIMIT $2"
        } else {
            "SELECT pos FROM releases WHERE $1 IS NULL OR pos > $1 ORDER BY pos LIMIT $2"
        };
        self.read(|c| {
            let positions: Vec<i64> = c
                .prepare_cached(sql)?
                .query_map(params![after, sql_limit(limit)], |r| r.get(0))?
                .collect::<duckdb::Result<_>>()?;
            positions
                .into_iter()
                .filter_map(|pos| Self::release_at(c, pos).map(|r| r.map(|r| (pos, r))).transpose())
                .collect()
        })
    }

    fn components_query(&self, sql: &str, args: impl duckdb::Params) -> Result<Vec<(i64, ComponentRecord)>> {
        self.with(|c| {
            c.prepare_cached(sql)?
                .query_map(args, |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?
                .map(|row| {
                    let (pos, json) = row?;
                    Ok((pos, decode_record(&json)?))
                })
                .collect()
        })
    }

    /// A page of components by `(name, uuid)`.
    pub fn components_page(
        &self,
        after: Option<&NameCursor>,
        limit: usize,
        desc: bool,
    ) -> Result<Vec<ComponentRecord>> {
        let sql = if desc {
            "SELECT pos, record FROM components WHERE $1 IS NULL OR (name, uuid) < ($1, $2)
             ORDER BY name DESC, uuid DESC LIMIT $3"
        } else {
            "SELECT pos, record FROM components WHERE $1 IS NULL OR (name, uuid) > ($1, $2)
             ORDER BY name, uuid LIMIT $3"
        };
        let (name, uuid) = after.map_or((None, None), |(n, u)| (Some(n.clone()), Some(u.clone())));
        Ok(self
            .components_query(sql, params![name, uuid, sql_limit(limit)])?
            .into_iter()
            .map(|(_, c)| c)
            .collect())
    }

    /// A page of components in the order they were stored (the component release catalog).
    pub fn components_by_pos(
        &self,
        after: Option<i64>,
        limit: usize,
        desc: bool,
    ) -> Result<Vec<(i64, ComponentRecord)>> {
        let sql = if desc {
            "SELECT pos, record FROM components WHERE $1 IS NULL OR pos < $1 ORDER BY pos DESC LIMIT $2"
        } else {
            "SELECT pos, record FROM components WHERE $1 IS NULL OR pos > $1 ORDER BY pos LIMIT $2"
        };
        self.components_query(sql, params![after, sql_limit(limit)])
    }

    // --- the work queue (see crate::jobs) ---

    /// Queue an interactive lookup of the archive `job` names, unless it is stored, missing since
    /// `missing_since`, or `max_pending` interactive jobs are queued already (a job already queued
    /// for this key is always joined).
    pub fn enqueue_lookup(&self, job: &NewJob, max_pending: usize, missing_since: Seconds) -> Result<Enqueued> {
        self.with(|c| {
            if exists(c, "SELECT 1 FROM components WHERE key = $1", &job.key)? {
                return Ok(Enqueued::Stored);
            }
            if known(c, &job.key, missing_since)? {
                return Ok(Enqueued::Missing);
            }
            let queued = exists(
                c,
                &format!(
                    "SELECT 1 FROM jobs WHERE key = $1 AND priority = {}",
                    jobs::PRIORITY_INTERACTIVE
                ),
                &job.key,
            )?;
            if !queued {
                let pending: i64 = c
                    .prepare_cached("SELECT count(*) FROM jobs WHERE priority = $1")?
                    .query_row(params![jobs::PRIORITY_INTERACTIVE], |r| r.get(0))?;
                if count(pending) >= max_pending as u64 {
                    return Ok(Enqueued::Overloaded);
                }
            }
            upsert_job(c, job, jobs::PRIORITY_INTERACTIVE, now())?;
            Ok(Enqueued::Queued)
        })
    }

    /// Queue `jobs` at `priority`, in one transaction, and return how many were queued (or had their
    /// priority raised). With `skip_known_since`, an archive that is stored, or was found missing at
    /// or after that time, is skipped.
    pub fn enqueue(&self, jobs: &[NewJob], priority: i64, skip_known_since: Option<Seconds>) -> Result<u64> {
        self.with(|c| {
            let tx = c.transaction()?;
            let at = now();
            let mut queued = 0;
            for job in jobs {
                if let Some(since) = skip_known_since
                    && job.kind == jobs::JobKind::Archive
                    && known(&tx, &job.key, since)?
                {
                    continue;
                }
                upsert_job(&tx, job, priority, at)?;
                queued += 1;
            }
            tx.commit()?;
            Ok(queued)
        })
    }

    /// Release every lease, so that work resumes. Only call this at startup: with one writing process,
    /// a lease that exists then belongs to a process that is gone. Returns how many were released.
    pub fn release_leases(&self) -> Result<usize> {
        self.with(|c| Ok(c.execute("UPDATE jobs SET claimed_until = 0 WHERE claimed_until > 0", [])?))
    }

    /// Claim the next job that is due at `at`: lowest priority first, then first queued. It is leased
    /// for `lease` and its attempt counted. A row that can't be a job is dropped.
    pub fn claim(&self, at: Seconds, lease: std::time::Duration) -> Result<Option<Job>> {
        let until = at.saturating_add(i64::try_from(lease.as_secs()).unwrap_or(i64::MAX));
        self.with(|c| {
            loop {
                let row: Option<(String, String, String, i64, i64)> = c
                    .prepare_cached(
                        "UPDATE jobs SET claimed_until = $1, attempts = attempts + 1
                         WHERE key = (
                             SELECT key FROM jobs WHERE not_before <= $2 AND claimed_until <= $2
                             ORDER BY priority, seq LIMIT 1
                         )
                         RETURNING key, kind, purl, priority, attempts",
                    )?
                    .query_row(params![until, at], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                    })
                    .optional()?;
                let Some((key, kind, purl, priority, attempts)) = row else {
                    return Ok(None);
                };
                if let Some(job) = Job::from_row(key.clone(), &kind, &purl, priority, attempts) {
                    return Ok(Some(job));
                }
                tracing::warn!(%key, %kind, %purl, "dropping a queued job that can't be read");
                c.execute("DELETE FROM jobs WHERE key = $1", params![key])?;
            }
        })
    }

    /// The job `key` is done.
    pub fn complete_job(&self, key: &str) -> Result<()> {
        self.with(|c| {
            c.execute("DELETE FROM jobs WHERE key = $1", params![key])?;
            Ok(())
        })
    }

    /// The job failed: release it to run again after [`jobs::backoff`], or, once it has had
    /// [`jobs::MAX_ATTEMPTS`], drop it. Returns whether it was kept.
    pub fn retry_job(&self, job: &Job, error: &str, at: Seconds) -> Result<bool> {
        self.with(|c| {
            if job.attempts >= jobs::MAX_ATTEMPTS {
                c.execute("DELETE FROM jobs WHERE key = $1", params![job.key])?;
                return Ok(false);
            }
            let delay = i64::try_from(jobs::backoff(job.attempts).as_secs()).unwrap_or(i64::MAX);
            let error: String = error.chars().take(500).collect();
            c.execute(
                "UPDATE jobs SET claimed_until = 0, not_before = $1, last_error = $2 WHERE key = $3",
                params![at.saturating_add(delay), error, job.key],
            )?;
            Ok(true)
        })
    }

    /// Queue depth at `at`.
    pub fn queue_status(&self, at: Seconds) -> Result<QueueStatus> {
        self.read(|c| {
            let priorities: Vec<PriorityDepth> = c
                .prepare_cached("SELECT priority, count(*) FROM jobs GROUP BY priority ORDER BY priority")?
                .query_map([], |r| {
                    Ok(PriorityDepth {
                        priority: r.get(0)?,
                        jobs: count(r.get(1)?),
                    })
                })?
                .collect::<duckdb::Result<_>>()?;
            let (running, retrying): (i64, i64) = c.query_row(
                "SELECT count(*) FILTER (WHERE claimed_until > $1),
                        count(*) FILTER (WHERE claimed_until <= $1 AND not_before > $1)
                 FROM jobs",
                params![at],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            Ok(QueueStatus {
                total: priorities.iter().map(|p| p.jobs).sum(),
                priorities,
                running: count(running),
                retrying: count(retrying),
            })
        })
    }

    /// The archive kinds stored for each Maven product: one unversioned component key
    /// (`maven:<g>:<a>::<classifier>:<type>`) per product and classifier/type, in order, at most
    /// `limit` (all with `None`).
    pub fn maven_archive_kinds(&self, limit: Option<usize>) -> Result<Vec<String>> {
        self.read(|c| {
            Ok(c.prepare_cached(
                "SELECT DISTINCT concat_ws(':', s[1], s[2], s[3], '', s[5], s[6]) AS k FROM (
                     SELECT string_split(key, ':') AS s FROM components WHERE key LIKE 'maven:%'
                 ) WHERE len(s) = 6 ORDER BY k LIMIT $1",
            )?
            .query_map(params![limit.map_or(i64::MAX, sql_limit)], |r| r.get(0))?
            .collect::<duckdb::Result<_>>()?)
        })
    }

    /// The component keys of every stored Maven archive, in order.
    pub fn maven_component_keys(&self) -> Result<Vec<String>> {
        self.read(|c| {
            Ok(
                c.prepare_cached("SELECT key FROM components WHERE key LIKE 'maven:%' ORDER BY key")?
                    .query_map([], |r| r.get(0))?
                    .collect::<duckdb::Result<_>>()?,
            )
        })
    }

    // --- OpenPGP signatures (see crate::signatures) ---

    /// A stored component, by key.
    pub fn component(&self, key: &str) -> Result<Option<ComponentRecord>> {
        self.read(|c| {
            let record: Option<String> = c
                .query_row("SELECT record FROM components WHERE key = $1", params![key], |r| {
                    r.get(0)
                })
                .optional()?;
            record.map(|r| decode_record(&r)).transpose()
        })
    }

    /// Record the signature check of the stored component `key`, and which key signed it (`(lookup,
    /// fingerprint)`, for a verified one). `false` if the component isn't stored.
    pub fn set_signature(
        &self,
        key: &str,
        record: &crate::signatures::SignatureRecord,
        signer: Option<(&str, &str)>,
    ) -> Result<bool> {
        self.with(|c| {
            let tx = c.transaction()?;
            let stored: Option<String> = tx
                .query_row("SELECT record FROM components WHERE key = $1", params![key], |r| {
                    r.get(0)
                })
                .optional()?;
            let Some(stored) = stored else {
                return Ok(false);
            };
            let release: Option<(String, String)> = tx
                .query_row(
                    "SELECT r.product_purl, r.version FROM components c JOIN releases r ON r.pos = c.release_pos
                     WHERE c.key = $1",
                    params![key],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let before = match &release {
                Some((p, v)) => contribution(&tx, p, v)?,
                None => Default::default(),
            };
            let mut component = decode_record(&stored)?;
            component.signature = Some(record.clone());
            let json = serde_json::to_string(&component).map_err(|e| StoreError::Decode(e.to_string()))?;
            tx.execute("UPDATE components SET record = $1 WHERE key = $2", params![json, key])?;
            if let Some((p, v)) = &release {
                let after = contribution(&tx, p, v)?;
                apply_counts(&tx, before, after)?;
            }
            tx.execute("DELETE FROM component_signers WHERE component_key = $1", params![key])?;
            self.changed();
            if let Some((lookup, fingerprint)) = signer {
                tx.execute(
                    "INSERT INTO component_signers (component_key, lookup, fingerprint) VALUES ($1, $2, $3)",
                    params![key, lookup, fingerprint],
                )?;
            }
            tx.commit()?;
            Ok(true)
        })
    }

    /// A cached key, by the issuer it was looked up by: the armored key (`None`: the keyserver didn't
    /// have it) and when it was fetched.
    pub fn cached_key(&self, lookup: &str) -> Result<Option<(Option<String>, Seconds)>> {
        self.read(|c| {
            Ok(c.query_row(
                "SELECT armored, fetched_at FROM pgp_keys WHERE lookup = $1",
                params![lookup],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
        })
    }

    /// Cache a key fetched (or found missing) at `at`.
    pub fn put_key(&self, lookup: &str, armored: Option<&str>, at: Seconds) -> Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO pgp_keys (lookup, armored, fetched_at) VALUES ($1, $2, $3)
                 ON CONFLICT (lookup) DO UPDATE SET armored = excluded.armored, fetched_at = excluded.fetched_at",
                params![lookup, armored, at],
            )?;
            Ok(())
        })
    }

    /// Cached keys fetched at or before `before` that some verified component was signed with.
    pub fn stale_signing_keys(&self, before: Seconds) -> Result<Vec<String>> {
        self.read(|c| {
            Ok(c.prepare_cached(
                "SELECT k.lookup FROM pgp_keys k WHERE k.fetched_at <= $1
                 AND EXISTS (SELECT 1 FROM component_signers s WHERE s.lookup = k.lookup) ORDER BY k.lookup",
            )?
            .query_map(params![before], |r| r.get(0))?
            .collect::<duckdb::Result<_>>()?)
        })
    }

    /// The components verified as signed by the key looked up as `lookup`: `(component key,
    /// fingerprint)`.
    pub fn components_signed_by(&self, lookup: &str) -> Result<Vec<(String, String)>> {
        self.read(|c| {
            Ok(c.prepare_cached(
                "SELECT component_key, fingerprint FROM component_signers WHERE lookup = $1 ORDER BY component_key",
            )?
            .query_map(params![lookup], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<duckdb::Result<_>>()?)
        })
    }

    // --- vulnerability scans (see crate::osv) ---

    /// Stored SBOMs never scanned, or last scanned before `cutoff`: `(sha256, media type)`, at most
    /// `limit`, never scanned first.
    pub fn sboms_due_for_scan(&self, cutoff: Seconds, limit: Option<usize>) -> Result<Vec<(String, String)>> {
        self.read(|c| {
            Ok(c.prepare_cached(
                "SELECT s.blob, any_value(s.media_type) FROM sboms s LEFT JOIN osv_scans o ON o.sha256 = s.blob
                 WHERE s.kind = 'bom' AND (o.sha256 IS NULL OR o.scanned_at < $1)
                 GROUP BY s.blob ORDER BY min(coalesce(o.scanned_at, 0)), s.blob LIMIT $2",
            )?
            .query_map(params![cutoff, limit.map_or(i64::MAX, sql_limit)], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?
            .collect::<duckdb::Result<_>>()?)
        })
    }

    /// Record scans by `scanner` at `at`, in one transaction.
    pub fn save_osv_scans(
        &self,
        scanner: &str,
        at: Seconds,
        results: &[(String, crate::osv::ScanResult)],
    ) -> Result<()> {
        use std::io::Write as _;
        self.with(|c| {
            let tx = c.transaction()?;
            {
                let mut insert = tx.prepare(
                    "INSERT INTO osv_scans (sha256, scanned_at, scanner, error, finding_count, findings)
                     VALUES ($1, $2, $3, $4, $5, $6)
                     ON CONFLICT (sha256) DO UPDATE SET scanned_at = excluded.scanned_at, scanner = excluded.scanner,
                         error = excluded.error, finding_count = excluded.finding_count, findings = excluded.findings",
                )?;
                for (sha256, result) in results {
                    let json = serde_json::to_vec(&result.findings).map_err(|e| StoreError::Decode(e.to_string()))?;
                    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                    gz.write_all(&json)
                        .and_then(|()| gz.try_finish())
                        .map_err(|e| StoreError::Decode(e.to_string()))?;
                    let compressed = gz.finish().map_err(|e| StoreError::Decode(e.to_string()))?;
                    insert.execute(params![
                        sha256,
                        at,
                        scanner,
                        result.error,
                        i64::try_from(result.findings.len()).unwrap_or(i64::MAX),
                        compressed
                    ])?;
                }
            }
            tx.commit()?;
            self.changed();
            Ok(())
        })
    }

    /// The components (keys) with an SBOM whose content is one of `sha256s`.
    pub fn components_with_sboms(&self, sha256s: &[String]) -> Result<Vec<String>> {
        self.read(|c| {
            let mut stmt =
                c.prepare_cached("SELECT DISTINCT component_key FROM sboms WHERE blob = $1 AND kind = 'bom'")?;
            let mut keys = std::collections::BTreeSet::new();
            for sha in sha256s {
                for key in stmt.query_map(params![sha], |r| r.get::<_, String>(0))? {
                    keys.insert(key?);
                }
            }
            Ok(keys.into_iter().collect())
        })
    }

    /// Drop the scans of SBOMs no longer stored. Returns how many.
    pub fn prune_osv_scans(&self) -> Result<usize> {
        self.with(|c| Ok(c.execute("DELETE FROM osv_scans WHERE sha256 NOT IN (SELECT blob FROM sboms)", [])?))
    }

    /// The latest scans of these SBOMs, by SHA-256. An SBOM never scanned has no entry.
    pub fn osv_scans(&self, sha256s: &[String]) -> Result<HashMap<String, crate::osv::StoredScan>> {
        use std::io::Read as _;
        self.read(|c| {
            let mut stmt =
                c.prepare_cached("SELECT scanned_at, scanner, error, findings FROM osv_scans WHERE sha256 = $1")?;
            let mut out = HashMap::new();
            for sha in sha256s {
                let row: Option<(Seconds, String, Option<String>, Vec<u8>)> = stmt
                    .query_row(params![sha], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                    .optional()?;
                let Some((scanned_at, scanner, error, compressed)) = row else {
                    continue;
                };
                let mut json = Vec::new();
                flate2::read::GzDecoder::new(compressed.as_slice())
                    .read_to_end(&mut json)
                    .map_err(|e| StoreError::Decode(e.to_string()))?;
                let findings = serde_json::from_slice(&json).map_err(|e| StoreError::Decode(e.to_string()))?;
                out.insert(
                    sha.clone(),
                    crate::osv::StoredScan {
                        scanned_at,
                        scanner,
                        error,
                        findings,
                    },
                );
            }
            Ok(out)
        })
    }

    // --- pages: listing and sitemap (see crate::pages) ---

    fn changed(&self) {
        self.changes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// A counter that moves whenever stored content a page shows changes.
    #[must_use]
    pub fn changes(&self) -> u64 {
        self.changes.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Rebuild the package listing from the catalog: Maven releases with at least one SBOM, by name
    /// then release order, numbered densely per family. Returns how many releases it lists.
    pub fn rebuild_listing(&self) -> Result<u64> {
        self.with(|c| {
            let tx = c.transaction()?;
            tx.execute("DELETE FROM listing", [])?;
            tx.execute(
                "INSERT INTO listing (family, pos, product_purl, version, name, formats)
                 WITH rel AS (
                     SELECT r.pos AS rpos, r.product_purl, r.version, p.name,
                            list_sort(list_distinct(list(split_part(s.format, '/', 1)))) AS fams
                     FROM releases r
                     JOIN products p ON p.purl = r.product_purl
                     JOIN components c ON c.release_pos = r.pos
                     JOIN sboms s ON s.component_key = c.key AND s.kind = 'bom'
                     GROUP BY r.pos, r.product_purl, r.version, p.name
                 )
                 SELECT '', row_number() OVER (ORDER BY name, rpos), product_purl, version, name,
                        array_to_string(fams, ',')
                 FROM rel
                 UNION ALL
                 SELECT f, row_number() OVER (PARTITION BY f ORDER BY name, rpos), product_purl, version, name,
                        array_to_string(fams, ',')
                 FROM rel, unnest(fams) AS t(f)",
                [],
            )?;
            let n: i64 = tx.query_row("SELECT count(*) FROM listing WHERE family = ''", [], |r| r.get(0))?;
            tx.commit()?;
            Ok(count(n))
        })
    }

    /// How many releases the listing of `family` (`""`: all) has.
    pub fn listing_count(&self, family: &str) -> Result<u64> {
        self.read(|c| {
            let n: i64 = c
                .prepare_cached("SELECT count(*) FROM listing WHERE family = $1")?
                .query_row(params![family], |r| r.get(0))?;
            Ok(count(n))
        })
    }

    /// The listing's families with at least one release, besides `""`.
    pub fn listing_families(&self) -> Result<Vec<String>> {
        self.read(|c| {
            Ok(
                c.prepare_cached("SELECT DISTINCT family FROM listing WHERE family <> '' ORDER BY family")?
                    .query_map([], |r| r.get(0))?
                    .collect::<duckdb::Result<_>>()?,
            )
        })
    }

    /// Positions `first..=last` of the listing of `family`: `(product purl, version, name, formats)`.
    pub fn listing_range(&self, family: &str, first: u64, last: u64) -> Result<Vec<ListingRow>> {
        let (first, last) = (
            i64::try_from(first).unwrap_or(i64::MAX),
            i64::try_from(last).unwrap_or(i64::MAX),
        );
        self.read(|c| {
            Ok(c.prepare_cached(
                "SELECT product_purl, version, name, formats FROM listing
                 WHERE family = $1 AND pos BETWEEN $2 AND $3 ORDER BY pos",
            )?
            .query_map(params![family, first, last], |r| {
                let formats: String = r.get(3)?;
                Ok(ListingRow {
                    product_purl: r.get(0)?,
                    version: r.get(1)?,
                    name: r.get(2)?,
                    formats: formats
                        .split(',')
                        .filter(|f| !f.is_empty())
                        .map(str::to_owned)
                        .collect(),
                })
            })?
            .collect::<duckdb::Result<_>>()?)
        })
    }

    /// Bring the sitemap up to date at `at`: a new page goes in the last shard (a new shard once that
    /// holds `shard_size`), a page whose content digest changed gets `lastmod = at`, and a page gone
    /// is dropped. Every page keeps its shard. Returns `(added, changed, removed)`.
    pub fn update_sitemap(&self, at: Seconds, shard_size: u64) -> Result<(u64, u64, u64)> {
        let shard_size = i64::try_from(shard_size.max(1)).unwrap_or(i64::MAX);
        self.with(|c| {
            let tx = c.transaction()?;
            // What each page shows: its components (records, with SBOM validation and signatures),
            // and the vulnerability scans of their SBOMs.
            tx.execute_batch(
                "CREATE OR REPLACE TEMP TABLE sitemap_now AS
                 WITH rec AS (
                     SELECT r.pos AS rpos, r.product_purl, r.version,
                            string_agg(c.record, '|' ORDER BY c.pos) AS records
                     FROM releases r JOIN components c ON c.release_pos = r.pos
                     GROUP BY r.pos, r.product_purl, r.version
                 ), scans AS (
                     SELECT c.release_pos AS rpos,
                            count(*) AS sboms,
                            string_agg(coalesce(o.error, '') || ':' || coalesce(md5(o.findings), '-'), '|'
                                       ORDER BY s.uuid) AS found
                     FROM components c JOIN sboms s ON s.component_key = c.key AND s.kind = 'bom'
                     LEFT JOIN osv_scans o ON o.sha256 = s.blob
                     GROUP BY c.release_pos
                 )
                 SELECT rec.rpos, rec.product_purl, rec.version, md5(rec.records || '#' || scans.found) AS digest
                 FROM rec JOIN scans ON scans.rpos = rec.rpos",
            )?;
            let changed = tx.execute(
                "UPDATE sitemap SET digest = n.digest, lastmod = $1 FROM sitemap_now n
                 WHERE sitemap.product_purl = n.product_purl AND sitemap.version = n.version
                   AND sitemap.digest <> n.digest",
                params![at],
            )?;
            let removed = tx.execute(
                "DELETE FROM sitemap WHERE NOT EXISTS (
                     SELECT 1 FROM sitemap_now n WHERE n.product_purl = sitemap.product_purl AND n.version = sitemap.version)",
                [],
            )?;
            let (last_shard, last_count): (i64, i64) = tx.query_row(
                "SELECT coalesce(max(shard), 1),
                        coalesce((SELECT count(*) FROM sitemap WHERE shard = (SELECT max(shard) FROM sitemap)), 0)
                 FROM sitemap",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let added = tx.execute(
                "INSERT INTO sitemap (product_purl, version, shard, digest, lastmod)
                 SELECT product_purl, version,
                        $1 + ($2 + row_number() OVER (ORDER BY rpos) - 1) // $3,
                        digest, $4
                 FROM sitemap_now n
                 WHERE NOT EXISTS (SELECT 1 FROM sitemap s WHERE s.product_purl = n.product_purl AND s.version = n.version)",
                params![last_shard, last_count, shard_size, at],
            )?;
            tx.execute("DROP TABLE sitemap_now", [])?;
            tx.commit()?;
            Ok((added as u64, changed as u64, removed as u64))
        })
    }

    /// The sitemap's shards and the newest `lastmod` in each.
    pub fn sitemap_shards(&self) -> Result<Vec<(i64, Seconds)>> {
        self.read(|c| {
            Ok(
                c.prepare_cached("SELECT shard, max(lastmod) FROM sitemap GROUP BY shard ORDER BY shard")?
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<duckdb::Result<_>>()?,
            )
        })
    }

    /// The pages of one sitemap shard: `(product purl, version, lastmod)`, in a stable order.
    pub fn sitemap_shard(&self, shard: i64) -> Result<Vec<(String, String, Seconds)>> {
        self.read(|c| {
            Ok(c.prepare_cached(
                "SELECT product_purl, version, lastmod FROM sitemap WHERE shard = $1 ORDER BY product_purl, version",
            )?
            .query_map(params![shard], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<duckdb::Result<_>>()?)
        })
    }

    /// Whether a job with this key is queued.
    pub fn is_queued(&self, key: &str) -> Result<bool> {
        self.read(|c| exists(c, "SELECT 1 FROM jobs WHERE key = $1", key))
    }

    // --- stats (see crate::stats) ---

    /// Every non-zero running total: `(kind, key, n)`.
    pub fn counters(&self) -> Result<Vec<(String, String, i64)>> {
        self.read(|c| {
            Ok(
                c.prepare_cached("SELECT kind, key, n FROM counters WHERE n <> 0 ORDER BY kind, key")?
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<duckdb::Result<_>>()?,
            )
        })
    }

    /// Daily counts from `since` on: `(day, kind, key, n)`.
    pub fn daily_counters(&self, since: Seconds) -> Result<Vec<(Seconds, String, String, i64)>> {
        self.read(|c| {
            Ok(c.prepare_cached(
                "SELECT day, kind, key, n FROM daily_counters WHERE day >= $1 AND n <> 0 ORDER BY day, kind, key",
            )?
            .query_map(params![since], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<duckdb::Result<_>>()?)
        })
    }

    /// Recompute every counter from the catalog, in one transaction. O(catalog): for repairs and tests;
    /// in normal operation the counters are kept up to date by each save.
    pub fn rebuild_counters(&self) -> Result<()> {
        self.with(|c| {
            let tx = c.transaction()?;
            tx.execute("DELETE FROM counters", [])?;
            tx.execute("DELETE FROM daily_counters", [])?;
            let releases: Vec<(String, String)> = tx
                .prepare("SELECT product_purl, version FROM releases ORDER BY pos")?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<duckdb::Result<_>>()?;
            for (p, v) in releases {
                let new = contribution(&tx, &p, &v)?;
                apply_counts(&tx, Default::default(), new)?;
            }
            tx.commit()?;
            Ok(())
        })
    }

    /// Add buffered usage, in one transaction: counts by `(kind, key)`, queries by day, and recent
    /// queries (JSON), of which the newest `keep_recent` are kept.
    pub fn add_usage(
        &self,
        counts: &[((String, String), i64)],
        daily: &[(Seconds, i64)],
        recent: &[String],
        keep_recent: usize,
    ) -> Result<()> {
        self.with(|c| {
            let tx = c.transaction()?;
            {
                let mut add = tx.prepare(
                    "INSERT INTO usage_counts (kind, key, count) VALUES ($1, $2, $3)
                     ON CONFLICT (kind, key) DO UPDATE SET count = usage_counts.count + excluded.count",
                )?;
                for ((kind, key), n) in counts {
                    add.execute(params![kind, key, n])?;
                }
                let mut day = tx.prepare(
                    "INSERT INTO usage_daily (day, queries) VALUES ($1, $2)
                     ON CONFLICT (day) DO UPDATE SET queries = usage_daily.queries + excluded.queries",
                )?;
                for (d, n) in daily {
                    day.execute(params![d, n])?;
                }
                let mut entry = tx.prepare("INSERT INTO usage_recent (entry) VALUES ($1)")?;
                for e in recent {
                    entry.execute(params![e])?;
                }
            }
            tx.execute(
                "DELETE FROM usage_recent WHERE id <= (SELECT coalesce(max(id), 0) FROM usage_recent) - $1",
                params![sql_limit(keep_recent)],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    /// The `limit` largest usage counts of `kind`: `(key, count)`.
    pub fn usage_top(&self, kind: &str, limit: usize) -> Result<Vec<(String, i64)>> {
        self.read(|c| {
            Ok(c.prepare_cached(
                "SELECT key, count FROM usage_counts WHERE kind = $1 ORDER BY count DESC, key LIMIT $2",
            )?
            .query_map(params![kind, sql_limit(limit)], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<duckdb::Result<_>>()?)
        })
    }

    /// The sum of the usage counts of `kind`.
    pub fn usage_total(&self, kind: &str) -> Result<i64> {
        self.read(|c| {
            Ok(
                c.prepare_cached("SELECT coalesce(sum(count), 0) FROM usage_counts WHERE kind = $1")?
                    .query_row(params![kind], |r| r.get(0))?,
            )
        })
    }

    /// Queries per day from `since` on.
    pub fn usage_daily(&self, since: Seconds) -> Result<Vec<(Seconds, i64)>> {
        self.read(|c| {
            Ok(
                c.prepare_cached("SELECT day, queries FROM usage_daily WHERE day >= $1 ORDER BY day")?
                    .query_map(params![since], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<duckdb::Result<_>>()?,
            )
        })
    }

    /// The newest recent queries (JSON), newest first.
    pub fn usage_recent(&self, limit: usize) -> Result<Vec<String>> {
        self.read(|c| {
            Ok(
                c.prepare_cached("SELECT entry FROM usage_recent ORDER BY id DESC LIMIT $1")?
                    .query_map(params![sql_limit(limit)], |r| r.get(0))?
                    .collect::<duckdb::Result<_>>()?,
            )
        })
    }

    // --- collection and artifact history ---

    /// Earlier collections of the product or component release `owner` (its UUID), oldest first:
    /// `(version, record JSON)`.
    pub fn collection_history(&self, owner: &Uuid) -> Result<Vec<(u64, String)>> {
        self.read(|c| {
            Ok(
                c.prepare_cached("SELECT version, record FROM collection_history WHERE owner = $1 ORDER BY version")?
                    .query_map(params![owner.to_string()], |r| {
                        Ok((u64::try_from(r.get::<_, i64>(0)?).unwrap_or(0), r.get(1)?))
                    })?
                    .collect::<duckdb::Result<_>>()?,
            )
        })
    }

    /// An earlier version of an artifact: its component key and SBOM record.
    pub fn artifact_revision(&self, uuid: &Uuid, version: u64) -> Result<Option<(String, SbomRecord)>> {
        self.read(|c| {
            let row: Option<(String, String)> = c
                .query_row(
                    "SELECT component_key, record FROM artifact_history WHERE uuid = $1 AND version = $2",
                    params![uuid.to_string(), i64::try_from(version).unwrap_or(i64::MAX)],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            row.map(|(key, json)| {
                serde_json::from_str(&json)
                    .map(|s| (key, s))
                    .map_err(|e| StoreError::Decode(e.to_string()))
            })
            .transpose()
        })
    }

    /// A value from `meta`.
    pub fn meta(&self, key: &str) -> Result<Option<String>> {
        self.read(|c| {
            Ok(
                c.query_row("SELECT value FROM meta WHERE key = $1", params![key], |r| r.get(0))
                    .optional()?,
            )
        })
    }

    /// Set a value in `meta`.
    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO meta (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )?;
            Ok(())
        })
    }

    /// Stored SBOMs that fail their schema, by product, version and path, at most `limit`.
    pub fn invalid_sboms(&self, limit: usize) -> Result<Vec<InvalidSbom>> {
        self.read(|c| {
            Ok(c.prepare_cached(
                "SELECT r.product_purl, r.version, c.name, s.path, s.format, s.validation_error, s.uuid
                 FROM sboms s JOIN components c ON c.key = s.component_key JOIN releases r ON r.pos = c.release_pos
                 WHERE s.valid = false
                 ORDER BY r.product_purl, r.version, c.name, s.path LIMIT $1",
            )?
            .query_map(params![sql_limit(limit)], |r| {
                Ok(InvalidSbom {
                    product_purl: r.get(0)?,
                    version: r.get(1)?,
                    component: r.get(2)?,
                    path: r.get(3)?,
                    format: r.get(4)?,
                    error: r.get(5)?,
                    artifact: r.get(6)?,
                })
            })?
            .collect::<duckdb::Result<_>>()?)
        })
    }

    /// Where an SBOM's content is: its digest in [`Store::blobs`], and its media type. The content
    /// itself is never read through the database; stream it with
    /// [`BlobStore::open_verified`](crate::blobs::BlobStore::open_verified).
    pub fn sbom_blob(&self, uuid: &Uuid) -> Result<Option<(String, String)>> {
        self.read(|c| {
            Ok(c.query_row(
                "SELECT blob, media_type FROM sboms WHERE uuid = $1",
                params![uuid.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
        })
    }
}

/// Delete the files of `candidates` that no `sboms` row points at any more. Called under the
/// database lock, after the commit. A failure only leaves an orphaned file behind, so it is logged,
/// not returned.
fn remove_unreferenced(c: &Connection, blobs: &BlobStore, candidates: Vec<String>) {
    let unique: HashSet<String> = candidates.into_iter().collect();
    for sha256 in unique {
        let referenced = c
            .query_row(
                "SELECT 1 FROM sboms WHERE blob = $1 UNION ALL SELECT 1 FROM artifact_history WHERE blob = $1 LIMIT 1",
                params![sha256],
                |_| Ok(()),
            )
            .optional();
        match referenced {
            Ok(Some(())) => {}
            Ok(None) => {
                if let Err(e) = blobs.remove(&sha256) {
                    tracing::warn!(blob = %sha256, error = %e, "could not delete an unreferenced SBOM file");
                }
            }
            Err(e) => tracing::warn!(blob = %sha256, error = %e, "could not check whether an SBOM file is in use"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use super::*;
    use crate::blobs::digest;
    use crate::models::Source;

    fn stage(store: &Store, contents: &[(Uuid, Vec<u8>)]) -> Vec<(Uuid, StagedBlob)> {
        contents
            .iter()
            .map(|(uuid, content)| (*uuid, store.blobs().stage(content).unwrap()))
            .collect()
    }

    fn read(store: &Store, uuid: &Uuid) -> Option<(Vec<u8>, String)> {
        let (sha256, media_type) = store.sbom_blob(uuid).unwrap()?;
        let mut content = Vec::new();
        store
            .blobs()
            .open_verified(&sha256)
            .unwrap()
            .expect("a referenced blob is stored")
            .read_to_end(&mut content)
            .unwrap();
        Some((content, media_type))
    }

    pub(crate) fn component(
        key: &str,
        name: &str,
        version: &str,
        sboms: usize,
    ) -> (ComponentRecord, Vec<(Uuid, Vec<u8>)>) {
        let mut contents = Vec::new();
        let sboms = (0..sboms)
            .map(|i| {
                let path = format!("META-INF/sbom/{i}.cdx.json");
                let uuid = uuids::artifact(key, &path);
                contents.push((uuid, format!("{{\"bomFormat\":\"CycloneDX\",\"n\":{i}}}").into_bytes()));
                SbomRecord {
                    uuid,
                    path,
                    format: "CycloneDX/1.6".into(),
                    media_type: "application/vnd.cyclonedx+json".into(),
                    sha256: "00".into(),
                    size: 1,
                    valid: Some(i % 2 == 0),
                    validation_error: (i % 2 == 1).then(|| "/: required property \"x\" is missing".to_owned()),
                    version: 1,
                    created: None,
                    kind: crate::models::ArtifactKind::Bom,
                }
            })
            .collect();
        let record = ComponentRecord {
            key: key.into(),
            source: Source::Maven,
            name: name.into(),
            purl: format!("pkg:maven/g/{name}@{version}"),
            version: version.into(),
            url: None,
            size: None,
            digests: vec![],
            release_date: Some(100),
            first_seen: 200,
            spring_boot_version: None,
            error: None,
            sboms,
            signature: None,
            collection: crate::models::CollectionRevision::initial(),
        };
        (record, contents)
    }

    #[test]
    fn reads_go_ahead_while_the_writer_is_busy() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("db.duckdb"), &dir.path().join("sboms")).unwrap();
        let (record, contents) = component("maven:g:a:1::jar", "a", "1", 1);
        let staged = stage(&store, &contents);
        store.save_component("pkg:maven/g/a", "g:a", &record, staged).unwrap();
        // Hold the writer, mid-transaction, and read from another thread meanwhile.
        store
            .with(|c| {
                let tx = c.transaction()?;
                tx.execute("UPDATE meta SET value = value WHERE key = 'x'", [])?;
                let reader = store.clone();
                let (done, rx) = std::sync::mpsc::channel();
                std::thread::spawn(move || {
                    let _ = done.send(reader.release("pkg:maven/g/a", "1").map(|r| r.is_some()));
                });
                let read = rx
                    .recv_timeout(std::time::Duration::from_secs(10))
                    .expect("a read waited for the writer");
                assert!(read.unwrap());
                tx.commit()?;
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn save_and_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::in_memory(dir.path()).unwrap();
        let (c, contents) = component("k1", "app-1.0.jar", "1.0", 2);
        store
            .save_component("pkg:maven/g/app", "g:app", &c, stage(&store, &contents))
            .unwrap();

        let release = store.release("pkg:maven/g/app", "1.0").unwrap().unwrap();
        assert_eq!(release.product_name, "g:app");
        assert_eq!(release.components, vec![c.clone()]);
        assert_eq!(store.release_of_component("k1").unwrap().unwrap(), release);

        let entity = store
            .entity(&uuids::artifact("k1", "META-INF/sbom/1.cdx.json"))
            .unwrap()
            .unwrap();
        assert_eq!(entity.kind, EntityKind::Artifact);
        assert_eq!(entity.component_key.as_deref(), Some("k1"));
        let (content, media_type) = read(&store, &c.sboms[1].uuid).unwrap();
        assert_eq!(content, contents[1].1);
        assert_eq!(media_type, "application/vnd.cyclonedx+json");
        let invalid = store.invalid_sboms(10).unwrap();
        assert_eq!(
            invalid.iter().map(|s| s.path.as_str()).collect::<Vec<_>>(),
            ["META-INF/sbom/1.cdx.json"]
        );
        assert!(invalid[0].error.as_deref().unwrap().contains("\"x\""));

        // Saved again with fewer SBOMs: the dropped one is gone.
        let (c2, contents2) = component("k1", "app-1.0.jar", "1.0", 1);
        store
            .save_component("pkg:maven/g/app", "g:app", &c2, stage(&store, &contents2))
            .unwrap();
        assert!(read(&store, &c.sboms[1].uuid).is_none());
        assert!(store.entity(&c.sboms[1].uuid).unwrap().is_none());
        // Its file is deleted; the one still referenced stays.
        assert!(!store.blobs.contains(&digest(&contents[1].1)).unwrap());
        assert!(store.blobs.contains(&digest(&contents2[0].1)).unwrap());
        // Stored again later: still first seen when it was first stored.
        let mut c3 = c2.clone();
        c3.first_seen = 999;
        let (_, contents3) = component("k1", "app-1.0.jar", "1.0", 1);
        store
            .save_component("pkg:maven/g/app", "g:app", &c3, stage(&store, &contents3))
            .unwrap();
        assert_eq!(
            store.release_of_component("k1").unwrap().unwrap().components[0].first_seen,
            200
        );
        assert_eq!(
            store
                .release("pkg:maven/g/app", "1.0")
                .unwrap()
                .unwrap()
                .components
                .len(),
            1
        );
    }

    #[test]
    fn identical_sboms_share_one_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::in_memory(dir.path()).unwrap();
        // Two components embedding the same document.
        let (a, contents_a) = component("ka", "a-1.0.jar", "1.0", 1);
        let (b, contents_b) = component("kb", "b-1.0.jar", "1.0", 1);
        assert_eq!(contents_a[0].1, contents_b[0].1);
        store
            .save_component("pkg:maven/g/a", "g:a", &a, stage(&store, &contents_a))
            .unwrap();
        store
            .save_component("pkg:maven/g/b", "g:b", &b, stage(&store, &contents_b))
            .unwrap();
        let sha = digest(&contents_a[0].1);

        // Replacing one with no SBOMs keeps the file, which the other still uses.
        let (a_empty, a_none) = component("ka", "a-1.0.jar", "1.0", 0);
        store
            .save_component("pkg:maven/g/a", "g:a", &a_empty, stage(&store, &a_none))
            .unwrap();
        assert!(store.blobs.contains(&sha).unwrap());
        assert_eq!(read(&store, &b.sboms[0].uuid).unwrap().0, contents_b[0].1);

        // Once nothing points at it, it goes.
        let (b2, contents_b2) = component("kb", "b-1.0.jar", "1.0", 0);
        store
            .save_component("pkg:maven/g/b", "g:b", &b2, stage(&store, &contents_b2))
            .unwrap();
        assert!(!store.blobs.contains(&sha).unwrap());
    }

    #[test]
    fn pages_and_missing() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::in_memory(dir.path()).unwrap();
        for (i, name) in ["b", "a", "c"].iter().enumerate() {
            let (c, contents) = component(&format!("k{i}"), &format!("{name}.jar"), "1.0", 0);
            store
                .save_component(
                    &format!("pkg:maven/g/{name}"),
                    &format!("g:{name}"),
                    &c,
                    stage(&store, &contents),
                )
                .unwrap();
        }
        let names = |rows: Vec<(String, String)>| rows.into_iter().map(|(_, n)| n).collect::<Vec<_>>();
        assert_eq!(names(store.products_page(None, 2, false).unwrap()), ["g:a", "g:b"]);
        let after = ("g:b".to_owned(), uuids::product("pkg:maven/g/b").to_string());
        assert_eq!(names(store.products_page(Some(&after), 2, false).unwrap()), ["g:c"]);
        assert_eq!(
            names(store.products_page(None, 5, true).unwrap()),
            ["g:c", "g:b", "g:a"]
        );

        let releases = store.releases_page(None, 10, false).unwrap();
        assert_eq!(
            releases
                .iter()
                .map(|(_, r)| r.product_name.as_str())
                .collect::<Vec<_>>(),
            ["g:b", "g:a", "g:c"]
        );
        let desc = store.releases_page(Some(releases[2].0), 10, true).unwrap();
        assert_eq!(desc.len(), 2);

        assert_eq!(store.components_page(None, 1, true).unwrap()[0].name, "c.jar");
        assert_eq!(store.components_by_pos(None, 10, false).unwrap().len(), 3);

        assert!(!store.missing_since("x", 0).unwrap());
        store.mark_missing("x", 50).unwrap();
        assert!(store.missing_since("x", 40).unwrap());
        assert!(!store.missing_since("x", 60).unwrap());
        store.healthy().unwrap();
    }

    fn job(purl: &str) -> NewJob {
        NewJob::for_coords(crate::purl::MavenCoordinates::parse(purl).unwrap())
    }

    fn claim_keys(store: &Store, at: Seconds) -> Vec<String> {
        std::iter::from_fn(|| store.claim(at, jobs::LEASE).unwrap().map(|j| j.key)).collect()
    }

    #[test]
    fn jobs_are_claimed_by_priority_then_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::in_memory(dir.path()).unwrap();
        let refresh = job("pkg:maven/g/refresh@1");
        let backfill = [job("pkg:maven/g/b1@1"), job("pkg:maven/g/b2@1")];
        store
            .enqueue(std::slice::from_ref(&refresh), jobs::PRIORITY_REFRESH, None)
            .unwrap();
        store.enqueue(&backfill, jobs::PRIORITY_BACKFILL, None).unwrap();
        let lookup = job("pkg:maven/g/lookup@1");
        assert_eq!(store.enqueue_lookup(&lookup, 10, 0).unwrap(), Enqueued::Queued);
        // Queued again at a lower priority: no change, and no duplicate.
        assert_eq!(
            store
                .enqueue(std::slice::from_ref(&lookup), jobs::PRIORITY_REFRESH, None)
                .unwrap(),
            1
        );

        let status = store.queue_status(now()).unwrap();
        assert_eq!(status.total, 4);
        assert_eq!(
            status
                .priorities
                .iter()
                .map(|p| (p.priority, p.jobs))
                .collect::<Vec<_>>(),
            [(0, 1), (5, 2), (9, 1)]
        );

        let first = store.claim(now(), jobs::LEASE).unwrap().unwrap();
        assert_eq!(first.key, lookup.key);
        assert_eq!(first.attempts, 1);
        assert_eq!(store.queue_status(now()).unwrap().running, 1);
        // A leased job is not claimed again.
        assert_eq!(
            claim_keys(&store, now()),
            [backfill[0].key.clone(), backfill[1].key.clone(), refresh.key.clone()]
        );
        store.complete_job(&lookup.key).unwrap();
        assert_eq!(store.queue_status(now()).unwrap().total, 3);

        // Every lease released (a restart): the jobs are claimable again, in the same order.
        assert_eq!(store.release_leases().unwrap(), 3);
        assert_eq!(
            claim_keys(&store, now()),
            [backfill[0].key.clone(), backfill[1].key.clone(), refresh.key.clone()]
        );
    }

    #[test]
    fn failed_jobs_back_off_and_are_dropped_after_the_last_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::in_memory(dir.path()).unwrap();
        let j = job("pkg:maven/g/a@1");
        store
            .enqueue(std::slice::from_ref(&j), jobs::PRIORITY_REFRESH, None)
            .unwrap();
        let t = 1_000_000;
        let claimed = store.claim(t, jobs::LEASE).unwrap().unwrap();
        assert!(store.retry_job(&claimed, "HTTP 503", t).unwrap());
        assert_eq!(store.queue_status(t).unwrap().retrying, 1);
        assert!(
            store.claim(t + 29, jobs::LEASE).unwrap().is_none(),
            "not before the backoff"
        );

        // A lookup raises its priority, which drops the delay.
        assert_eq!(store.enqueue_lookup(&j, 10, 0).unwrap(), Enqueued::Queued);
        let mut claimed = store.claim(t + 1, jobs::LEASE).unwrap().unwrap();
        assert_eq!((claimed.priority, claimed.attempts), (0, 2));
        while store.retry_job(&claimed, "HTTP 503", t).unwrap() {
            claimed = store.claim(t + 10_000, jobs::LEASE).unwrap().unwrap();
        }
        assert_eq!(claimed.attempts, jobs::MAX_ATTEMPTS);
        assert_eq!(store.queue_status(t).unwrap().total, 0);
    }

    #[test]
    fn lookups_skip_known_archives_and_shed_past_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::in_memory(dir.path()).unwrap();
        let (c, contents) = component("maven:g:app:1.0::jar", "app-1.0.jar", "1.0", 0);
        store
            .save_component("pkg:maven/g/app", "g:app", &c, stage(&store, &contents))
            .unwrap();
        assert_eq!(
            store.enqueue_lookup(&job("pkg:maven/g/app@1.0"), 1, 0).unwrap(),
            Enqueued::Stored
        );
        store.mark_missing("maven:g:gone:1::jar", 100).unwrap();
        assert_eq!(
            store.enqueue_lookup(&job("pkg:maven/g/gone@1"), 1, 50).unwrap(),
            Enqueued::Missing
        );
        assert_eq!(
            store.enqueue_lookup(&job("pkg:maven/g/gone@1"), 1, 150).unwrap(),
            Enqueued::Queued
        );
        assert_eq!(
            store.enqueue_lookup(&job("pkg:maven/g/other@1"), 1, 0).unwrap(),
            Enqueued::Overloaded
        );
        // The one already queued is still joined.
        assert_eq!(
            store.enqueue_lookup(&job("pkg:maven/g/gone@1"), 1, 150).unwrap(),
            Enqueued::Queued
        );
        // Bulk queueing skips what is stored or missing.
        let bulk = [
            job("pkg:maven/g/app@1.0"),
            job("pkg:maven/g/new@1"),
            job("pkg:maven/g/app"),
        ];
        assert_eq!(store.enqueue(&bulk, jobs::PRIORITY_BACKFILL, Some(0)).unwrap(), 2);

        assert_eq!(store.maven_archive_kinds(None).unwrap(), ["maven:g:app:::jar"]);
        assert_eq!(store.maven_component_keys().unwrap(), ["maven:g:app:1.0::jar"]);
        assert_eq!(store.meta("x").unwrap(), None);
        store.set_meta("x", "1").unwrap();
        store.set_meta("x", "2").unwrap();
        assert_eq!(store.meta("x").unwrap().as_deref(), Some("2"));
    }
}
