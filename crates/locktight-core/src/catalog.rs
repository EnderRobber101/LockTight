//! The SQLite catalog: directory tree, file extents, blob inventory and snapshot history.
//!
//! The local copy (on the trusted Mac) is plaintext SQLite for instant browsing. Every commit is
//! mirrored to Drive as an encrypted, signed, size-padded snapshot (see `snapshot.rs`).

use crate::error::{Error, Result};
use rusqlite::{Connection, OptionalExtension, Row, params};
use std::path::Path;

pub const ROOT_ID: i64 = 1;
const SCHEMA_VERSION: i64 = 1;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS snapshots (
    version          INTEGER PRIMARY KEY,
    created_at       INTEGER NOT NULL,
    parent_version   INTEGER,
    signature_pqc    BLOB NOT NULL DEFAULT x'',   -- ML-DSA-87 + Ed25519, filled in after signing
    drive_file_id    TEXT
);
CREATE TABLE IF NOT EXISTS blobs (
    blob_id          BLOB PRIMARY KEY,            -- 16-byte UUIDv4
    drive_file_id    TEXT NOT NULL,
    state            TEXT NOT NULL,               -- ACTIVE_TAIL | SEALED | PENDING_GC
    seq              INTEGER NOT NULL,            -- creation order
    total_bytes      INTEGER NOT NULL,            -- blob size on Drive (268435456 in production)
    live_bytes       INTEGER NOT NULL DEFAULT 0,  -- bytes referenced by live files
    dead_bytes       INTEGER NOT NULL DEFAULT 0,  -- written bytes not referenced by live files
    padding_bytes    INTEGER NOT NULL,            -- never-written capacity
    created_at       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS blobs_state ON blobs(state);
CREATE TABLE IF NOT EXISTS nodes (
    node_id          INTEGER PRIMARY KEY,
    parent_id        INTEGER,                     -- NULL for root
    name             TEXT NOT NULL,
    node_type        TEXT NOT NULL,               -- FILE | DIR | SYMLINK
    size_bytes       INTEGER NOT NULL DEFAULT 0,  -- uncompressed size
    mtime            INTEGER NOT NULL,
    mode             INTEGER NOT NULL,
    sha512           BLOB,                        -- plaintext SHA-512
    deleted_at       INTEGER,                     -- NULL if live; unix time if soft-deleted
    pinned_offline   INTEGER NOT NULL DEFAULT 0,
    symlink_target   TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS nodes_live_name ON nodes(parent_id, name) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS nodes_parent ON nodes(parent_id);
CREATE TABLE IF NOT EXISTS extents (
    node_id          INTEGER NOT NULL,
    extent_index     INTEGER NOT NULL,
    blob_id          BLOB NOT NULL,
    blob_offset      INTEGER NOT NULL,            -- offset in the blob's plaintext stream
    compressed_len   INTEGER NOT NULL,            -- bytes stored in this blob
    uncompressed_len INTEGER NOT NULL,            -- bytes produced (0 for ZSTD_CONT pieces)
    compression      TEXT NOT NULL,               -- NONE | ZSTD | ZSTD_CONT
    file_offset      INTEGER NOT NULL,            -- offset in the file where the output goes
    PRIMARY KEY (node_id, extent_index)
);
CREATE INDEX IF NOT EXISTS extents_blob ON extents(blob_id, blob_offset);
"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeType {
    File,
    Dir,
    Symlink,
}

impl NodeType {
    pub fn as_str(&self) -> &'static str {
        match self {
            NodeType::File => "FILE",
            NodeType::Dir => "DIR",
            NodeType::Symlink => "SYMLINK",
        }
    }
    fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "FILE" => NodeType::File,
            "DIR" => NodeType::Dir,
            "SYMLINK" => NodeType::Symlink,
            o => return Err(Error::Integrity(format!("unknown node type {o}"))),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compression {
    None,
    Zstd,
    /// Continuation of a zstd chunk that was split across a blob boundary.
    ZstdCont,
}

impl Compression {
    pub fn as_str(&self) -> &'static str {
        match self {
            Compression::None => "NONE",
            Compression::Zstd => "ZSTD",
            Compression::ZstdCont => "ZSTD_CONT",
        }
    }
    fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "NONE" => Compression::None,
            "ZSTD" => Compression::Zstd,
            "ZSTD_CONT" => Compression::ZstdCont,
            o => return Err(Error::Integrity(format!("unknown compression {o}"))),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlobState {
    ActiveTail,
    Sealed,
    PendingGc,
}

impl BlobState {
    pub fn as_str(&self) -> &'static str {
        match self {
            BlobState::ActiveTail => "ACTIVE_TAIL",
            BlobState::Sealed => "SEALED",
            BlobState::PendingGc => "PENDING_GC",
        }
    }
    fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "ACTIVE_TAIL" => BlobState::ActiveTail,
            "SEALED" => BlobState::Sealed,
            "PENDING_GC" => BlobState::PendingGc,
            o => return Err(Error::Integrity(format!("unknown blob state {o}"))),
        })
    }
}

#[derive(Clone, Debug)]
pub struct NodeRow {
    pub node_id: i64,
    pub parent_id: Option<i64>,
    pub name: String,
    pub node_type: NodeType,
    pub size_bytes: u64,
    pub mtime: i64,
    pub mode: u32,
    pub sha512: Option<Vec<u8>>,
    pub deleted_at: Option<i64>,
    pub pinned_offline: bool,
    pub symlink_target: Option<String>,
}

impl NodeRow {
    fn from_row(r: &Row) -> rusqlite::Result<Self> {
        Ok(NodeRow {
            node_id: r.get(0)?,
            parent_id: r.get(1)?,
            name: r.get(2)?,
            node_type: NodeType::parse(&r.get::<_, String>(3)?).unwrap_or(NodeType::File),
            size_bytes: r.get::<_, i64>(4)? as u64,
            mtime: r.get(5)?,
            mode: r.get::<_, i64>(6)? as u32,
            sha512: r.get(7)?,
            deleted_at: r.get(8)?,
            pinned_offline: r.get::<_, i64>(9)? != 0,
            symlink_target: r.get(10)?,
        })
    }
    pub fn is_dir(&self) -> bool {
        self.node_type == NodeType::Dir
    }
}

const NODE_COLS: &str =
    "node_id, parent_id, name, node_type, size_bytes, mtime, mode, sha512, deleted_at, pinned_offline, symlink_target";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtentRow {
    pub node_id: i64,
    pub extent_index: u32,
    pub blob_id: [u8; 16],
    pub blob_offset: u64,
    pub compressed_len: u64,
    pub uncompressed_len: u64,
    pub compression: Compression,
    pub file_offset: u64,
}

impl ExtentRow {
    fn from_row(r: &Row) -> rusqlite::Result<Self> {
        let blob: Vec<u8> = r.get(2)?;
        Ok(ExtentRow {
            node_id: r.get(0)?,
            extent_index: r.get::<_, i64>(1)? as u32,
            blob_id: blob.as_slice().try_into().unwrap_or([0; 16]),
            blob_offset: r.get::<_, i64>(3)? as u64,
            compressed_len: r.get::<_, i64>(4)? as u64,
            uncompressed_len: r.get::<_, i64>(5)? as u64,
            compression: Compression::parse(&r.get::<_, String>(6)?).unwrap_or(Compression::None),
            file_offset: r.get::<_, i64>(7)? as u64,
        })
    }
}

const EXTENT_COLS: &str =
    "node_id, extent_index, blob_id, blob_offset, compressed_len, uncompressed_len, compression, file_offset";

#[derive(Clone, Debug)]
pub struct BlobRow {
    pub blob_id: [u8; 16],
    pub drive_file_id: String,
    pub state: BlobState,
    pub seq: i64,
    pub total_bytes: u64,
    pub live_bytes: u64,
    pub dead_bytes: u64,
    pub padding_bytes: u64,
    pub created_at: i64,
}

impl BlobRow {
    fn from_row(r: &Row) -> rusqlite::Result<Self> {
        let blob: Vec<u8> = r.get(0)?;
        Ok(BlobRow {
            blob_id: blob.as_slice().try_into().unwrap_or([0; 16]),
            drive_file_id: r.get(1)?,
            state: BlobState::parse(&r.get::<_, String>(2)?).unwrap_or(BlobState::Sealed),
            seq: r.get(3)?,
            total_bytes: r.get::<_, i64>(4)? as u64,
            live_bytes: r.get::<_, i64>(5)? as u64,
            dead_bytes: r.get::<_, i64>(6)? as u64,
            padding_bytes: r.get::<_, i64>(7)? as u64,
            created_at: r.get(8)?,
        })
    }
}

const BLOB_COLS: &str =
    "blob_id, drive_file_id, state, seq, total_bytes, live_bytes, dead_bytes, padding_bytes, created_at";

pub struct Catalog {
    conn: Connection,
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Split "/a/b/c" into ["a", "b", "c"], rejecting "." / ".." / empty components.
pub fn split_path(path: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for c in path.split('/') {
        if c.is_empty() {
            continue;
        }
        if c == "." || c == ".." {
            return Err(Error::Invalid(format!("path components '.' and '..' are not allowed: {path}")));
        }
        out.push(c.to_string());
    }
    Ok(out)
}

pub fn join_path(parent: &str, name: &str) -> String {
    if parent == "/" || parent.is_empty() { format!("/{name}") } else { format!("{parent}/{name}") }
}

impl Catalog {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=OFF;")?;
        conn.execute_batch(SCHEMA)?;
        let c = Catalog { conn };
        if c.meta_get("schema_version")?.is_none() {
            c.meta_set("schema_version", &SCHEMA_VERSION.to_string())?;
        }
        let has_root: bool = c
            .conn
            .query_row("SELECT COUNT(*) FROM nodes WHERE node_id = ?1", [ROOT_ID], |r| r.get::<_, i64>(0))?
            > 0;
        if !has_root {
            c.conn.execute(
                "INSERT INTO nodes (node_id, parent_id, name, node_type, size_bytes, mtime, mode) VALUES (?1, NULL, '', 'DIR', 0, ?2, ?3)",
                params![ROOT_ID, now_unix(), 0o755],
            )?;
        }
        Ok(c)
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Serialize the whole database to bytes (for snapshot upload).
    pub fn serialize(&mut self) -> Result<Vec<u8>> {
        self.conn.execute_batch("PRAGMA wal_checkpoint(FULL);")?;
        let data = self.conn.serialize(rusqlite::MAIN_DB)?;
        Ok(data.to_vec())
    }

    pub fn begin(&self) -> Result<rusqlite::Transaction<'_>> {
        Ok(self.conn.unchecked_transaction()?)
    }

    // ---------------------------------------------------------------- meta

    pub fn meta_get(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    pub fn meta_set(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn meta_del(&self, key: &str) -> Result<()> {
        self.conn.execute("DELETE FROM meta WHERE key = ?1", [key])?;
        Ok(())
    }

    pub fn meta_u64(&self, key: &str) -> Result<u64> {
        Ok(self.meta_get(key)?.and_then(|v| v.parse().ok()).unwrap_or(0))
    }

    /// Read one meta value from a serialized catalog without touching the live database.
    pub fn meta_from_bytes(sqlite: &[u8], key: &str) -> Result<Option<String>> {
        if sqlite.len() < 100 {
            return Err(Error::Integrity("serialized catalog is truncated".into()));
        }
        let mut data = sqlite.to_vec();
        // The live catalog runs in WAL mode; the in-memory VFS cannot, so mark the copy as a
        // rollback-journal database (header bytes 18/19) before loading it.
        data[18] = 1;
        data[19] = 1;
        let mut conn = Connection::open_in_memory()?;
        let len = data.len();
        conn.deserialize_read_exact(rusqlite::MAIN_DB, &data[..], len, true)?;
        Ok(conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0)).optional()?)
    }

    // ---------------------------------------------------------------- nodes

    pub fn node(&self, node_id: i64) -> Result<Option<NodeRow>> {
        Ok(self
            .conn
            .query_row(&format!("SELECT {NODE_COLS} FROM nodes WHERE node_id = ?1"), [node_id], NodeRow::from_row)
            .optional()?)
    }

    pub fn child(&self, parent: i64, name: &str) -> Result<Option<NodeRow>> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {NODE_COLS} FROM nodes WHERE parent_id = ?1 AND name = ?2 AND deleted_at IS NULL"),
                params![parent, name],
                NodeRow::from_row,
            )
            .optional()?)
    }

    /// Resolve a live path. "/" is the root.
    pub fn resolve(&self, path: &str) -> Result<Option<NodeRow>> {
        let mut cur = self.node(ROOT_ID)?.ok_or_else(|| Error::Integrity("catalog has no root".into()))?;
        for comp in split_path(path)? {
            if !cur.is_dir() {
                return Ok(None);
            }
            match self.child(cur.node_id, &comp)? {
                Some(n) => cur = n,
                None => return Ok(None),
            }
        }
        Ok(Some(cur))
    }

    pub fn resolve_required(&self, path: &str) -> Result<NodeRow> {
        self.resolve(path)?.ok_or_else(|| Error::NotFound(path.to_string()))
    }

    pub fn children(&self, parent: i64, include_deleted: bool) -> Result<Vec<NodeRow>> {
        let sql = if include_deleted {
            format!("SELECT {NODE_COLS} FROM nodes WHERE parent_id = ?1 ORDER BY name, deleted_at")
        } else {
            format!("SELECT {NODE_COLS} FROM nodes WHERE parent_id = ?1 AND deleted_at IS NULL ORDER BY name")
        };
        let mut st = self.conn.prepare_cached(&sql)?;
        let rows = st.query_map([parent], NodeRow::from_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn path_of(&self, node_id: i64) -> Result<String> {
        let mut parts = Vec::new();
        let mut cur = node_id;
        loop {
            let n = self.node(cur)?.ok_or_else(|| Error::Integrity(format!("dangling node {cur}")))?;
            match n.parent_id {
                None => break,
                Some(p) => {
                    parts.push(n.name);
                    cur = p;
                }
            }
        }
        parts.reverse();
        Ok(format!("/{}", parts.join("/")))
    }

    /// All nodes under (and including) `node_id`, depth-first, with their vault paths.
    pub fn subtree(&self, node_id: i64, include_deleted: bool) -> Result<Vec<(String, NodeRow)>> {
        let root = self.node(node_id)?.ok_or_else(|| Error::NotFound(format!("node {node_id}")))?;
        let root_path = self.path_of(node_id)?;
        let mut out = Vec::new();
        let mut stack = vec![(root_path, root)];
        while let Some((p, n)) = stack.pop() {
            if n.is_dir() {
                let mut kids = self.children(n.node_id, include_deleted)?;
                kids.reverse();
                for k in kids {
                    stack.push((join_path(&p, &k.name), k));
                }
            }
            out.push((p, n));
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert_node(
        &self,
        parent: i64,
        name: &str,
        node_type: NodeType,
        size: u64,
        mtime: i64,
        mode: u32,
        sha512: Option<&[u8]>,
        symlink_target: Option<&str>,
    ) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO nodes (parent_id, name, node_type, size_bytes, mtime, mode, sha512, symlink_target) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![parent, name, node_type.as_str(), size as i64, mtime, mode as i64, sha512, symlink_target],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Create missing directories along `path`, returning the final directory's node id.
    pub fn mkdirs(&self, path: &str, mtime: i64) -> Result<i64> {
        let mut cur = ROOT_ID;
        for comp in split_path(path)? {
            cur = match self.child(cur, &comp)? {
                Some(n) if n.is_dir() => n.node_id,
                Some(_) => return Err(Error::Exists(format!("{path}: a file is in the way at '{comp}'"))),
                None => self.insert_node(cur, &comp, NodeType::Dir, 0, mtime, 0o755, None, None)?,
            };
        }
        Ok(cur)
    }

    pub fn soft_delete(&self, node_id: i64, ts: i64) -> Result<()> {
        self.conn
            .execute("UPDATE nodes SET deleted_at = ?2 WHERE node_id = ?1 AND deleted_at IS NULL", params![node_id, ts])?;
        Ok(())
    }

    /// A deletion timestamp unique to this batch. Deletions made in the same second still get
    /// distinct stamps, so `undelete` restores exactly the items removed together.
    pub fn next_deletion_stamp(&self) -> Result<i64> {
        let max: Option<i64> = self.conn.query_row("SELECT MAX(deleted_at) FROM nodes", [], |r| r.get(0))?;
        Ok(now_unix().max(max.map_or(i64::MIN, |m| m + 1)))
    }

    pub fn undelete(&self, node_id: i64) -> Result<()> {
        self.conn.execute("UPDATE nodes SET deleted_at = NULL WHERE node_id = ?1", [node_id])?;
        Ok(())
    }

    pub fn rename(&self, node_id: i64, new_parent: i64, new_name: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE nodes SET parent_id = ?2, name = ?3 WHERE node_id = ?1",
            params![node_id, new_parent, new_name],
        )?;
        Ok(())
    }

    /// Permanently remove a node row and its extents.
    pub fn purge_node(&self, node_id: i64) -> Result<()> {
        self.conn.execute("DELETE FROM extents WHERE node_id = ?1", [node_id])?;
        self.conn.execute("DELETE FROM nodes WHERE node_id = ?1", [node_id])?;
        Ok(())
    }

    /// Soft-deleted nodes whose deletion happened at or before `cutoff`.
    pub fn soft_deleted_before(&self, cutoff: i64) -> Result<Vec<NodeRow>> {
        let mut st = self.conn.prepare(&format!(
            "SELECT {NODE_COLS} FROM nodes WHERE deleted_at IS NOT NULL AND deleted_at <= ?1 ORDER BY node_id"
        ))?;
        let rows = st.query_map([cutoff], NodeRow::from_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn live_file_count(&self) -> Result<(u64, u64)> {
        Ok(self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM nodes WHERE node_type = 'FILE' AND deleted_at IS NULL",
            [],
            |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)),
        )?)
    }

    pub fn soft_deleted_count(&self) -> Result<(u64, u64)> {
        Ok(self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM nodes WHERE node_type = 'FILE' AND deleted_at IS NOT NULL",
            [],
            |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)),
        )?)
    }

    /// Whether `node_id` or any ancestor is soft-deleted.
    pub fn is_effectively_deleted(&self, node_id: i64) -> Result<bool> {
        let mut cur = Some(node_id);
        while let Some(id) = cur {
            let n = self.node(id)?.ok_or_else(|| Error::Integrity(format!("dangling node {id}")))?;
            if n.deleted_at.is_some() {
                return Ok(true);
            }
            cur = n.parent_id;
        }
        Ok(false)
    }

    // ---------------------------------------------------------------- extents

    pub fn extents_of(&self, node_id: i64) -> Result<Vec<ExtentRow>> {
        let mut st = self
            .conn
            .prepare_cached(&format!("SELECT {EXTENT_COLS} FROM extents WHERE node_id = ?1 ORDER BY extent_index"))?;
        let rows = st.query_map([node_id], ExtentRow::from_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn extents_in_blob(&self, blob_id: &[u8; 16]) -> Result<Vec<ExtentRow>> {
        let mut st = self
            .conn
            .prepare_cached(&format!("SELECT {EXTENT_COLS} FROM extents WHERE blob_id = ?1 ORDER BY blob_offset"))?;
        let rows = st.query_map([&blob_id[..]], ExtentRow::from_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn insert_extent(&self, e: &ExtentRow) -> Result<()> {
        let mut st = self.conn.prepare_cached(&format!(
            "INSERT INTO extents ({EXTENT_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"
        ))?;
        st.execute(params![
            e.node_id,
            e.extent_index as i64,
            &e.blob_id[..],
            e.blob_offset as i64,
            e.compressed_len as i64,
            e.uncompressed_len as i64,
            e.compression.as_str(),
            e.file_offset as i64
        ])?;
        Ok(())
    }

    pub fn delete_extents_of(&self, node_id: i64) -> Result<()> {
        self.conn.execute("DELETE FROM extents WHERE node_id = ?1", [node_id])?;
        Ok(())
    }

    // ---------------------------------------------------------------- blobs

    pub fn next_blob_seq(&self) -> Result<i64> {
        Ok(self.conn.query_row("SELECT COALESCE(MAX(seq), 0) + 1 FROM blobs", [], |r| r.get(0))?)
    }

    pub fn insert_blob(&self, b: &BlobRow) -> Result<()> {
        self.conn.execute(
            &format!("INSERT INTO blobs ({BLOB_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"),
            params![
                &b.blob_id[..],
                b.drive_file_id,
                b.state.as_str(),
                b.seq,
                b.total_bytes as i64,
                b.live_bytes as i64,
                b.dead_bytes as i64,
                b.padding_bytes as i64,
                b.created_at
            ],
        )?;
        Ok(())
    }

    pub fn blob(&self, blob_id: &[u8; 16]) -> Result<Option<BlobRow>> {
        Ok(self
            .conn
            .query_row(&format!("SELECT {BLOB_COLS} FROM blobs WHERE blob_id = ?1"), [&blob_id[..]], BlobRow::from_row)
            .optional()?)
    }

    pub fn blobs(&self) -> Result<Vec<BlobRow>> {
        let mut st = self.conn.prepare(&format!("SELECT {BLOB_COLS} FROM blobs ORDER BY seq"))?;
        let rows = st.query_map([], BlobRow::from_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn blobs_in_state(&self, state: BlobState) -> Result<Vec<BlobRow>> {
        let mut st = self.conn.prepare(&format!("SELECT {BLOB_COLS} FROM blobs WHERE state = ?1 ORDER BY seq"))?;
        let rows = st.query_map([state.as_str()], BlobRow::from_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn active_tail(&self) -> Result<Option<BlobRow>> {
        Ok(self.blobs_in_state(BlobState::ActiveTail)?.into_iter().next())
    }

    pub fn set_blob_state(&self, blob_id: &[u8; 16], state: BlobState) -> Result<()> {
        self.conn
            .execute("UPDATE blobs SET state = ?2 WHERE blob_id = ?1", params![&blob_id[..], state.as_str()])?;
        Ok(())
    }

    pub fn delete_blob_row(&self, blob_id: &[u8; 16]) -> Result<()> {
        self.conn.execute("DELETE FROM blobs WHERE blob_id = ?1", [&blob_id[..]])?;
        Ok(())
    }

    /// Recompute live/dead byte counters for every blob from the extent table.
    pub fn recompute_blob_stats(&self, capacity: u64) -> Result<()> {
        self.conn.execute_batch(&format!(
            "UPDATE blobs SET live_bytes = COALESCE((
                 SELECT SUM(e.compressed_len) FROM extents e JOIN nodes n ON n.node_id = e.node_id
                 WHERE e.blob_id = blobs.blob_id AND n.deleted_at IS NULL), 0);
             UPDATE blobs SET dead_bytes = MAX(0, {capacity} - padding_bytes - live_bytes);"
        ))?;
        Ok(())
    }

    /// Bytes in a blob referenced by any node (live or soft-deleted).
    pub fn referenced_bytes(&self, blob_id: &[u8; 16]) -> Result<u64> {
        Ok(self.conn.query_row(
            "SELECT COALESCE(SUM(compressed_len), 0) FROM extents WHERE blob_id = ?1",
            [&blob_id[..]],
            |r| r.get::<_, i64>(0),
        )? as u64)
    }

    /// Sealed/tail blobs with no extents pointing at them.
    pub fn unreferenced_blobs(&self) -> Result<Vec<BlobRow>> {
        let mut st = self.conn.prepare(&format!(
            "SELECT {BLOB_COLS} FROM blobs b WHERE state != 'PENDING_GC'
             AND NOT EXISTS (SELECT 1 FROM extents e WHERE e.blob_id = b.blob_id) ORDER BY seq"
        ))?;
        let rows = st.query_map([], BlobRow::from_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    // ---------------------------------------------------------------- snapshots

    pub fn insert_snapshot(&self, version: u64, parent: Option<u64>, created_at: i64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO snapshots (version, created_at, parent_version) VALUES (?1, ?2, ?3)",
            params![version as i64, created_at, parent.map(|p| p as i64)],
        )?;
        Ok(())
    }

    pub fn set_snapshot_uploaded(&self, version: u64, signature: &[u8], drive_file_id: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE snapshots SET signature_pqc = ?2, drive_file_id = ?3 WHERE version = ?1",
            params![version as i64, signature, drive_file_id],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_ops() {
        let c = Catalog::open_in_memory().unwrap();
        let d = c.mkdirs("/a/b", 1).unwrap();
        let f = c.insert_node(d, "f.txt", NodeType::File, 3, 1, 0o644, None, None).unwrap();
        assert_eq!(c.path_of(f).unwrap(), "/a/b/f.txt");
        assert_eq!(c.resolve("/a/b/f.txt").unwrap().unwrap().node_id, f);
        assert!(c.insert_node(d, "f.txt", NodeType::File, 3, 1, 0o644, None, None).is_err());
        c.soft_delete(f, 5).unwrap();
        assert!(c.resolve("/a/b/f.txt").unwrap().is_none());
        // A new live node with the same name is allowed once the old one is soft-deleted.
        c.insert_node(d, "f.txt", NodeType::File, 4, 1, 0o644, None, None).unwrap();
        assert_eq!(c.subtree(ROOT_ID, true).unwrap().len(), 5);
        assert!(split_path("/a/../b").is_err());
    }
}
