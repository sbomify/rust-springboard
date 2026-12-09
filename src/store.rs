//! SQLite storage of records and metadata. All SQL lives here. SBOM content is not in SQLite: it
//! lives on disk in a [`BlobStore`], and `sboms` keeps only each artifact's digest.
//!
//! | Table | Contents |
//! |---|---|
//! | `products` | One row per product PURL, with its display name and UUID |
//! | `releases` | One row per product release; `pos` is the catalog's `createdDate` order |
//! | `components` | One row per component, its record as JSON; `pos` orders the component release catalog |
//! | `sboms` | Each artifact's media type and the SHA-256 of its content in the [`BlobStore`] |
//! | `entities` | Every TEA UUID served, and what it names |
//! | `missing` | Archives the repository doesn't have, and when that was last checked |
//!
//! Every list is read in index order with keyset cursors, never `OFFSET`.

use std::collections::HashSet;
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension, params};
use uuid::Uuid;

use crate::blobs::{self, BlobError, BlobStore, PreparedBlob};
use crate::models::{ComponentRecord, Entity, EntityKind, ReleaseRecord, Seconds};
use crate::uuids;

/// A storage failure.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// SQLite failed.
    #[error("database: {0}")]
    Sqlite(#[from] rusqlite::Error),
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
CREATE TABLE IF NOT EXISTS products (
    purl TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    uuid TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS products_by_name ON products (name, uuid);
CREATE TABLE IF NOT EXISTS releases (
    pos INTEGER PRIMARY KEY AUTOINCREMENT,
    product_purl TEXT NOT NULL REFERENCES products (purl),
    version TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    UNIQUE (product_purl, version)
);
CREATE TABLE IF NOT EXISTS components (
    pos INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT NOT NULL UNIQUE,
    release_pos INTEGER NOT NULL REFERENCES releases (pos),
    name TEXT NOT NULL,
    uuid TEXT NOT NULL,
    record TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS components_by_name ON components (name, uuid);
CREATE INDEX IF NOT EXISTS components_by_release ON components (release_pos, pos);
CREATE TABLE IF NOT EXISTS sboms (
    uuid TEXT PRIMARY KEY,
    component_key TEXT NOT NULL,
    media_type TEXT NOT NULL,
    blob TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS sboms_by_component ON sboms (component_key);
CREATE TABLE IF NOT EXISTS entities (
    uuid TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    product_purl TEXT NOT NULL,
    version TEXT,
    component_key TEXT
);
CREATE INDEX IF NOT EXISTS entities_by_component ON entities (component_key);
CREATE TABLE IF NOT EXISTS missing (
    key TEXT PRIMARY KEY,
    checked_at INTEGER NOT NULL
);
";

/// Created after any migration, because a database from before the blob store has no `blob` column.
const BLOB_INDEX: &str = "CREATE INDEX IF NOT EXISTS sboms_by_blob ON sboms (blob);";

/// The database and the SBOM blob store. Cheap to clone; one connection, serialised by a mutex. Use
/// [`Store::call`] from async code.
#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    blobs: BlobStore,
}

/// Unix seconds now.
#[must_use]
pub fn now() -> Seconds {
    jiff::Timestamp::now().as_second()
}

fn decode_record(json: &str) -> Result<ComponentRecord> {
    serde_json::from_str(json).map_err(|e| StoreError::Decode(e.to_string()))
}

/// Inflate an SBOM stored inline by a version before the blob store (zlib).
fn decompress(content: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::ZlibDecoder::new(content)
        .read_to_end(&mut out)
        .map_err(|e| StoreError::Decode(e.to_string()))?;
    Ok(out)
}

fn sql_limit(limit: usize) -> i64 {
    i64::try_from(limit).unwrap_or(i64::MAX)
}

/// Keyset cursor of a list ordered by `(name, uuid)`.
pub type NameCursor = (String, String);

impl Store {
    /// Open (or create) the database at `path`, with SBOM content under `sbom_dir`. A database
    /// that still holds SBOM content inline is migrated to `sbom_dir` first.
    pub fn open(path: &Path, sbom_dir: &Path) -> Result<Self> {
        Self::init(Connection::open(path)?, BlobStore::open(sbom_dir)?)
    }

    /// A private in-memory database, for tests; SBOM content still goes to `sbom_dir`.
    pub fn in_memory(sbom_dir: &Path) -> Result<Self> {
        Self::init(Connection::open_in_memory()?, BlobStore::open(sbom_dir)?)
    }

    fn init(mut conn: Connection, blobs: BlobStore) -> Result<Self> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(SCHEMA)?;
        migrate_inline_sboms(&mut conn, &blobs)?;
        conn.execute_batch(BLOB_INDEX)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            blobs,
        })
    }

    fn with<T>(&self, f: impl FnOnce(&mut Connection) -> Result<T>) -> Result<T> {
        // A panic while holding the lock leaves the connection usable: every write is one transaction.
        let mut conn = self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut conn)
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
        self.with(|c| Ok(c.query_row("SELECT 1", [], |_| Ok(()))?))
    }

    /// Store one component of a release, with the content of its SBOMs (by artifact UUID), in one
    /// transaction. A component stored again under the same key replaces the old one, and SBOM
    /// files no artifact points at any more are deleted.
    ///
    /// SBOMs are compressed and hashed before the database lock is taken. Their files are written
    /// under the lock, before the commit, so a concurrent replacement can never delete a file a new
    /// row is about to point at.
    pub fn save_component(
        &self,
        product_purl: &str,
        product_name: &str,
        component: &ComponentRecord,
        contents: &[(Uuid, Vec<u8>)],
    ) -> Result<()> {
        let record = serde_json::to_string(component).map_err(|e| StoreError::Decode(e.to_string()))?;
        let version = &component.version;
        let product_uuid = uuids::product(product_purl);
        let release_uuid = uuids::product_release(product_purl, version);
        let prepared: Vec<(String, PreparedBlob)> = contents
            .iter()
            .map(|(uuid, content)| (uuid.to_string(), blobs::prepare(content)))
            .collect();
        let blob_store = &self.blobs;
        self.with(|c| {
            let tx = c.transaction()?;
            tx.execute(
                "INSERT INTO products (purl, name, uuid) VALUES (?1, ?2, ?3) ON CONFLICT (purl) DO NOTHING",
                params![product_purl, product_name, product_uuid.to_string()],
            )?;
            tx.execute(
                "INSERT INTO releases (product_purl, version, first_seen) VALUES (?1, ?2, ?3)
                 ON CONFLICT (product_purl, version) DO NOTHING",
                params![product_purl, version, component.first_seen],
            )?;
            let release_pos: i64 = tx.query_row(
                "SELECT pos FROM releases WHERE product_purl = ?1 AND version = ?2",
                params![product_purl, version],
                |r| r.get(0),
            )?;
            tx.execute(
                "INSERT INTO components (key, release_pos, name, uuid, record) VALUES (?1, ?2, ?3, ?4, ?5)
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
                .prepare("SELECT blob FROM sboms WHERE component_key = ?1")?
                .query_map(params![component.key], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            tx.execute("DELETE FROM sboms WHERE component_key = ?1", params![component.key])?;
            tx.execute(
                "DELETE FROM entities WHERE component_key = ?1 AND kind = 'artifact'",
                params![component.key],
            )?;
            {
                let mut entity = tx.prepare(
                    "INSERT INTO entities (uuid, kind, product_purl, version, component_key) VALUES (?1, ?2, ?3, ?4, ?5)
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
                let mut sbom =
                    tx.prepare("INSERT INTO sboms (uuid, component_key, media_type, blob) VALUES (?1, ?2, ?3, ?4)")?;
                for s in &component.sboms {
                    let uuid = s.uuid.to_string();
                    let Some((_, blob)) = prepared.iter().find(|(u, _)| *u == uuid) else {
                        return Err(StoreError::Decode(format!("no content for SBOM {}", s.path)));
                    };
                    blob_store.write(blob)?;
                    sbom.execute(params![uuid, component.key, s.media_type, blob.sha256])?;
                    entity.execute(params![
                        uuid,
                        EntityKind::Artifact.as_str(),
                        product_purl,
                        version,
                        component.key
                    ])?;
                }
            }
            tx.execute("DELETE FROM missing WHERE key = ?1", params![component.key])?;
            tx.commit()?;
            remove_unreferenced(c, blob_store, old_blobs);
            Ok(())
        })
    }

    /// Remember that the repository doesn't have the archive `key`.
    pub fn mark_missing(&self, key: &str, at: Seconds) -> Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO missing (key, checked_at) VALUES (?1, ?2)
                 ON CONFLICT (key) DO UPDATE SET checked_at = excluded.checked_at",
                params![key, at],
            )?;
            Ok(())
        })
    }

    /// Whether `key` was found missing at or after `since`.
    pub fn missing_since(&self, key: &str, since: Seconds) -> Result<bool> {
        self.with(|c| {
            Ok(c.query_row(
                "SELECT 1 FROM missing WHERE key = ?1 AND checked_at >= ?2",
                params![key, since],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
        })
    }

    /// What a UUID names.
    pub fn entity(&self, uuid: &Uuid) -> Result<Option<Entity>> {
        self.with(|c| {
            Ok(c.query_row(
                "SELECT kind, product_purl, version, component_key FROM entities WHERE uuid = ?1",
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
        self.with(|c| {
            Ok(
                c.query_row("SELECT name FROM products WHERE purl = ?1", params![purl], |r| r.get(0))
                    .optional()?,
            )
        })
    }

    fn release_at(c: &Connection, pos: i64) -> Result<Option<ReleaseRecord>> {
        let head = c
            .query_row(
                "SELECT r.product_purl, p.name, r.version, r.first_seen FROM releases r
                 JOIN products p ON p.purl = r.product_purl WHERE r.pos = ?1",
                params![pos],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((product_purl, product_name, version, first_seen)) = head else {
            return Ok(None);
        };
        let mut stmt = c.prepare_cached("SELECT record FROM components WHERE release_pos = ?1 ORDER BY pos")?;
        let components = stmt
            .query_map(params![pos], |r| r.get::<_, String>(0))?
            .map(|json| decode_record(&json?))
            .collect::<Result<Vec<_>>>()?;
        Ok(Some(ReleaseRecord {
            product_purl,
            product_name,
            version,
            first_seen,
            components,
        }))
    }

    /// A stored release.
    pub fn release(&self, product_purl: &str, version: &str) -> Result<Option<ReleaseRecord>> {
        self.with(|c| {
            let pos: Option<i64> = c
                .query_row(
                    "SELECT pos FROM releases WHERE product_purl = ?1 AND version = ?2",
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
        self.with(|c| {
            let pos: Option<i64> = c
                .query_row("SELECT release_pos FROM components WHERE key = ?1", params![key], |r| {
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
        self.with(|c| {
            let positions: Vec<i64> = c
                .prepare_cached("SELECT pos FROM releases WHERE product_purl = ?1 ORDER BY pos")?
                .query_map(params![product_purl], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            positions
                .into_iter()
                .filter_map(|pos| Self::release_at(c, pos).transpose())
                .collect()
        })
    }

    /// A page of products by `(name, uuid)`: `(purl, name)` pairs after `after`.
    pub fn products_page(&self, after: Option<&NameCursor>, limit: usize, desc: bool) -> Result<Vec<(String, String)>> {
        let sql = if desc {
            "SELECT purl, name, uuid FROM products WHERE ?1 IS NULL OR (name, uuid) < (?1, ?2)
             ORDER BY name DESC, uuid DESC LIMIT ?3"
        } else {
            "SELECT purl, name, uuid FROM products WHERE ?1 IS NULL OR (name, uuid) > (?1, ?2)
             ORDER BY name, uuid LIMIT ?3"
        };
        self.with(|c| {
            let (name, uuid) = after.map_or((None, None), |(n, u)| (Some(n.as_str()), Some(u.as_str())));
            Ok(c.prepare_cached(sql)?
                .query_map(params![name, uuid, sql_limit(limit)], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?)
        })
    }

    /// A page of releases in catalog (`createdDate`) order: `(pos, release)` after position `after`.
    pub fn releases_page(&self, after: Option<i64>, limit: usize, desc: bool) -> Result<Vec<(i64, ReleaseRecord)>> {
        let sql = if desc {
            "SELECT pos FROM releases WHERE ?1 IS NULL OR pos < ?1 ORDER BY pos DESC LIMIT ?2"
        } else {
            "SELECT pos FROM releases WHERE ?1 IS NULL OR pos > ?1 ORDER BY pos LIMIT ?2"
        };
        self.with(|c| {
            let positions: Vec<i64> = c
                .prepare_cached(sql)?
                .query_map(params![after, sql_limit(limit)], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            positions
                .into_iter()
                .filter_map(|pos| Self::release_at(c, pos).map(|r| r.map(|r| (pos, r))).transpose())
                .collect()
        })
    }

    fn components_query(&self, sql: &str, args: impl rusqlite::Params) -> Result<Vec<(i64, ComponentRecord)>> {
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
            "SELECT pos, record FROM components WHERE ?1 IS NULL OR (name, uuid) < (?1, ?2)
             ORDER BY name DESC, uuid DESC LIMIT ?3"
        } else {
            "SELECT pos, record FROM components WHERE ?1 IS NULL OR (name, uuid) > (?1, ?2)
             ORDER BY name, uuid LIMIT ?3"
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
            "SELECT pos, record FROM components WHERE ?1 IS NULL OR pos < ?1 ORDER BY pos DESC LIMIT ?2"
        } else {
            "SELECT pos, record FROM components WHERE ?1 IS NULL OR pos > ?1 ORDER BY pos LIMIT ?2"
        };
        self.components_query(sql, params![after, sql_limit(limit)])
    }

    /// An SBOM's content and media type. The file is read after the database lock is released.
    pub fn sbom_content(&self, uuid: &Uuid) -> Result<Option<(Vec<u8>, String)>> {
        let row: Option<(String, String)> = self.with(|c| {
            Ok(c.query_row(
                "SELECT blob, media_type FROM sboms WHERE uuid = ?1",
                params![uuid.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
        })?;
        let Some((sha256, media_type)) = row else {
            return Ok(None);
        };
        let content = self.blobs.read(&sha256)?.ok_or_else(|| {
            StoreError::Decode(format!(
                "SBOM {uuid}: blob {sha256} is missing from {}",
                self.blobs.root().display()
            ))
        })?;
        Ok(Some((content, media_type)))
    }
}

/// Delete the files of `candidates` that no `sboms` row points at any more. Called under the
/// database lock, after the commit. A failure only leaves an orphaned file behind, so it is logged,
/// not returned.
fn remove_unreferenced(c: &Connection, blobs: &BlobStore, candidates: Vec<String>) {
    let unique: HashSet<String> = candidates.into_iter().collect();
    for sha256 in unique {
        let referenced = c
            .query_row("SELECT 1 FROM sboms WHERE blob = ?1 LIMIT 1", params![sha256], |_| {
                Ok(())
            })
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

/// Move SBOM content stored inline by earlier versions (a zlib `content` column) into `blobs`, in
/// one transaction, then reclaim the space. Does nothing on a database without that column.
fn migrate_inline_sboms(conn: &mut Connection, blobs: &BlobStore) -> Result<()> {
    let inline = conn
        .prepare("SELECT 1 FROM pragma_table_info('sboms') WHERE name = 'content'")?
        .exists([])?;
    if !inline {
        return Ok(());
    }
    let tx = conn.transaction()?;
    tx.execute_batch(
        "CREATE TABLE sboms_migrated (
            uuid TEXT PRIMARY KEY,
            component_key TEXT NOT NULL,
            media_type TEXT NOT NULL,
            blob TEXT NOT NULL
        );",
    )?;
    let mut moved = 0_u64;
    {
        let mut read = tx.prepare("SELECT uuid, component_key, media_type, content FROM sboms")?;
        let mut insert =
            tx.prepare("INSERT INTO sboms_migrated (uuid, component_key, media_type, blob) VALUES (?1, ?2, ?3, ?4)")?;
        let mut rows = read.query([])?;
        while let Some(r) = rows.next()? {
            let compressed: Vec<u8> = r.get(3)?;
            let blob = blobs::prepare(&decompress(&compressed)?);
            blobs.write(&blob)?;
            insert.execute(params![
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                blob.sha256
            ])?;
            moved += 1;
        }
    }
    tx.execute_batch(
        "DROP TABLE sboms;
         ALTER TABLE sboms_migrated RENAME TO sboms;
         CREATE INDEX IF NOT EXISTS sboms_by_component ON sboms (component_key);",
    )?;
    tx.commit()?;
    // Give the space the inline content used back to the file system.
    conn.execute_batch("VACUUM")?;
    tracing::info!(sboms = moved, dir = %blobs.root().display(), "moved SBOM content out of the database");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{SbomRecord, Source};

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
        };
        (record, contents)
    }

    #[test]
    fn save_and_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::in_memory(dir.path()).unwrap();
        let (c, contents) = component("k1", "app-1.0.jar", "1.0", 2);
        store.save_component("pkg:maven/g/app", "g:app", &c, &contents).unwrap();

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
        let (content, media_type) = store.sbom_content(&c.sboms[1].uuid).unwrap().unwrap();
        assert_eq!(content, contents[1].1);
        assert_eq!(media_type, "application/vnd.cyclonedx+json");

        // Saved again with fewer SBOMs: the dropped one is gone.
        let (c2, contents2) = component("k1", "app-1.0.jar", "1.0", 1);
        store
            .save_component("pkg:maven/g/app", "g:app", &c2, &contents2)
            .unwrap();
        assert!(store.sbom_content(&c.sboms[1].uuid).unwrap().is_none());
        assert!(store.entity(&c.sboms[1].uuid).unwrap().is_none());
        // Its file is deleted; the one still referenced stays.
        assert!(!store.blobs.contains(&blobs::digest(&contents[1].1)).unwrap());
        assert!(store.blobs.contains(&blobs::digest(&contents2[0].1)).unwrap());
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
        store.save_component("pkg:maven/g/a", "g:a", &a, &contents_a).unwrap();
        store.save_component("pkg:maven/g/b", "g:b", &b, &contents_b).unwrap();
        let sha = blobs::digest(&contents_a[0].1);

        // Replacing one with no SBOMs keeps the file, which the other still uses.
        let (a_empty, a_none) = component("ka", "a-1.0.jar", "1.0", 0);
        store.save_component("pkg:maven/g/a", "g:a", &a_empty, &a_none).unwrap();
        assert!(store.blobs.contains(&sha).unwrap());
        assert_eq!(
            store.sbom_content(&b.sboms[0].uuid).unwrap().unwrap().0,
            contents_b[0].1
        );

        // Once nothing points at it, it goes.
        let (b2, contents_b2) = component("kb", "b-1.0.jar", "1.0", 0);
        store.save_component("pkg:maven/g/b", "g:b", &b2, &contents_b2).unwrap();
        assert!(!store.blobs.contains(&sha).unwrap());
    }

    #[test]
    fn migrates_inline_content_to_disk() {
        use std::io::Write as _;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db");
        let content = br#"{"bomFormat":"CycloneDX","old":true}"#;
        {
            // The sboms table as earlier versions created it.
            let c = Connection::open(&db).unwrap();
            c.execute_batch(
                "CREATE TABLE sboms (uuid TEXT PRIMARY KEY, component_key TEXT NOT NULL,
                 media_type TEXT NOT NULL, content BLOB NOT NULL);
                 CREATE INDEX sboms_by_component ON sboms (component_key);",
            )
            .unwrap();
            let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            z.write_all(content).unwrap();
            c.execute(
                "INSERT INTO sboms VALUES (?1, 'k', 'application/vnd.cyclonedx+json', ?2)",
                params![Uuid::nil().to_string(), z.finish().unwrap()],
            )
            .unwrap();
        }
        let sbom_dir = dir.path().join("sboms");
        let store = Store::open(&db, &sbom_dir).unwrap();
        let (read, media_type) = store.sbom_content(&Uuid::nil()).unwrap().unwrap();
        assert_eq!(read, content);
        assert_eq!(media_type, "application/vnd.cyclonedx+json");
        assert!(store.blobs.contains(&blobs::digest(content)).unwrap());
        let inline: bool = store
            .with(|c| {
                Ok(
                    c.prepare("SELECT 1 FROM pragma_table_info('sboms') WHERE name = 'content'")?
                        .exists([])?,
                )
            })
            .unwrap();
        assert!(!inline);
        drop(store);
        // Opening again is a no-op.
        assert!(
            Store::open(&db, &sbom_dir)
                .unwrap()
                .sbom_content(&Uuid::nil())
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn pages_and_missing() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::in_memory(dir.path()).unwrap();
        for (i, name) in ["b", "a", "c"].iter().enumerate() {
            let (c, contents) = component(&format!("k{i}"), &format!("{name}.jar"), "1.0", 0);
            store
                .save_component(&format!("pkg:maven/g/{name}"), &format!("g:{name}"), &c, &contents)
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
}
