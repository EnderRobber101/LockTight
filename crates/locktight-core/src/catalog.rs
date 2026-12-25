//! The SQLite catalog: directory tree, file extents, blob inventory and snapshot history.
//!
//! The local copy (on the trusted Mac) is plaintext SQLite for instant browsing. Every commit is
//! mirrored to Drive as an encrypted, signed, size-padded snapshot (see `snapshot.rs`).

use crate::attrs::Attrs;
use crate::error::{Error, Result};
use crate::spelling::{fold, is_odd, usual_forms};
use rusqlite::{Connection, OptionalExtension, Row, params};
use std::cell::RefCell;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::path::Path;

pub const ROOT_ID: i64 = 1;

/// One catalog-only change for [`Catalog::apply_ops`] / `Vault::apply_catalog_ops`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CatalogOp {
    /// Create a folder with these permission bits, and any missing parents.
    Mkdir { path: String, mode: u32, mtime: i64 },
    /// Park a node under a temporary name at the root (so later steps can reuse its name).
    Detach { node: i64 },
    /// Soft-delete a node and everything below it (recoverable with `undelete` until `gc`).
    Delete { node: i64 },
    /// Move a node to `parent_path/name` (missing parent folders are created).
    Move {
        node: i64,
        parent_path: String,
        name: String,
    },
    /// Replace the extended attributes (Finder tags and so on) of the item at `path`.
    SetAttrs { path: String, attrs: Attrs },
    /// Change a node's permission bits and/or modification time.
    SetMeta {
        node: i64,
        mode: Option<u32>,
        mtime: Option<i64>,
    },
}
const SCHEMA_VERSION: i64 = 1;

/// The version up to which every item has an identity that can be trusted. Written with each
/// commit; versions of LockTight that keep no identities leave it as it was.
pub(crate) const UIDS_THROUGH: &str = "uids_through";

/// Folders within folders. Far more than any path can have, so more than this means a loop.
const MAX_DEPTH: usize = 10_000;

fn too_deep(node_id: i64) -> Error {
    Error::Integrity(format!(
        "the catalog's folders form a loop at node {node_id}"
    ))
}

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
-- Extended attributes (Finder tags, comments, icons) of the items that have any, as JSON. Added
-- without a new schema version: a build that does not know the table ignores it.
CREATE TABLE IF NOT EXISTS node_attrs (
    node_id          INTEGER PRIMARY KEY,
    data             BLOB NOT NULL
);
-- A random number per item that is never used again. SQLite gives the node_id of a purged item to
-- a new one, so node_id alone does not say that an item is still the same. Items from before this
-- table get theirs when the catalog is opened (`complete_uids`). Added without a new schema
-- version, like node_attrs.
CREATE TABLE IF NOT EXISTS node_uid (
    node_id          INTEGER PRIMARY KEY,
    uid              INTEGER NOT NULL
);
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
CREATE TABLE IF NOT EXISTS stripes (
    stripe_id        INTEGER PRIMARY KEY,
    k                INTEGER NOT NULL,            -- width: data positions 0..k
    m                INTEGER NOT NULL,            -- parity objects (1 = P, 2 = P and Q)
    open             INTEGER NOT NULL,            -- 1 while new sealed blobs may join
    created_at       INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS stripe_members (
    blob_id          BLOB PRIMARY KEY,            -- a SEALED blob covered by the stripe's parity
    stripe_id        INTEGER NOT NULL,
    pos              INTEGER NOT NULL,
    UNIQUE (stripe_id, pos)
);
CREATE TABLE IF NOT EXISTS parity (
    stripe_id        INTEGER NOT NULL,
    idx              INTEGER NOT NULL,            -- 0 = P, 1 = Q
    object_id        BLOB NOT NULL,               -- 16-byte keyed name (fresh on every upload)
    drive_file_id    TEXT NOT NULL,
    sha512           BLOB NOT NULL,               -- of the stored (masked) bytes
    PRIMARY KEY (stripe_id, idx)
);
CREATE TABLE IF NOT EXISTS pending_deletes (
    drive_file_id    TEXT PRIMARY KEY,            -- deleted once the snapshot dropping it is up
    reason           TEXT NOT NULL
);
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

const NODE_COLS: &str = "node_id, parent_id, name, node_type, size_bytes, mtime, mode, sha512, deleted_at, pinned_offline, symlink_target";

/// Everything that a file list says, in an order that two copies of one version share: columns,
/// table and order. What a Mac notes in its own copy after a version was signed is left out: the
/// signature, the file's id on storage, and removals that are done.
const CONTENTS: [(&str, &str); 11] = [
    // What the tables and indexes are: every Mac gets them with the list.
    (
        "type, name, tbl_name, rootpage > 0, sql",
        "sqlite_master ORDER BY type, name",
    ),
    ("key, value", "meta ORDER BY key"),
    (
        "version, created_at, parent_version",
        "snapshots ORDER BY version",
    ),
    (
        BLOB_COLS,
        "blobs WHERE state != 'PENDING_GC' ORDER BY blob_id",
    ),
    (NODE_COLS, "nodes ORDER BY node_id"),
    ("node_id, data", "node_attrs ORDER BY node_id"),
    ("node_id, uid", "node_uid ORDER BY node_id"),
    (EXTENT_COLS, "extents ORDER BY node_id, extent_index"),
    (
        "stripe_id, k, m, open, created_at",
        "stripes ORDER BY stripe_id",
    ),
    ("blob_id, stripe_id, pos", "stripe_members ORDER BY blob_id"),
    (
        "stripe_id, idx, object_id, drive_file_id, sha512",
        "parity ORDER BY stripe_id, idx",
    ),
];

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

const EXTENT_COLS: &str = "node_id, extent_index, blob_id, blob_offset, compressed_len, uncompressed_len, compression, file_offset";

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

const BLOB_COLS: &str = "blob_id, drive_file_id, state, seq, total_bytes, live_bytes, dead_bytes, padding_bytes, created_at";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StripeRow {
    pub stripe_id: i64,
    pub k: usize,
    pub m: usize,
    pub open: bool,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParityRow {
    pub stripe_id: i64,
    pub idx: crate::parity::ParityIdx,
    pub object_id: [u8; 16],
    pub drive_file_id: String,
    pub sha512: [u8; 64],
}

impl ParityRow {
    fn from_row(r: &Row) -> rusqlite::Result<Self> {
        let oid: Vec<u8> = r.get(2)?;
        let sha: Vec<u8> = r.get(4)?;
        Ok(ParityRow {
            stripe_id: r.get(0)?,
            idx: crate::parity::ParityIdx::from_index(r.get(1)?)
                .unwrap_or(crate::parity::ParityIdx::P),
            object_id: oid.as_slice().try_into().unwrap_or([0; 16]),
            drive_file_id: r.get(3)?,
            sha512: sha.as_slice().try_into().unwrap_or([0; 64]),
        })
    }
}

pub struct Catalog {
    conn: Connection,
    odd: RefCell<OddNames>,
}

/// For each folder that was searched for another spelling of a name: the names in there that are
/// in neither of the two usual forms, folded and as stored. An item may be gone by now.
#[derive(Default)]
struct OddNames {
    /// Changes when another program or connection has changed the file.
    data_version: i64,
    in_folder: HashMap<i64, Vec<(String, String)>>,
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
            return Err(Error::Invalid(format!(
                "path components '.' and '..' are not allowed: {path}"
            )));
        }
        out.push(c.to_string());
    }
    Ok(out)
}

pub fn join_path(parent: &str, name: &str) -> String {
    if parent == "/" || parent.is_empty() {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    }
}

impl Catalog {
    pub fn open(path: &Path) -> Result<Self> {
        let open = || Self::init(Connection::open(path)?);
        crate::checked_db::opened(path, open())
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        // Another program can be trying out a clean-up of many files in it.
        conn.busy_timeout(std::time::Duration::from_secs(30))?;
        conn.execute_batch(
            // On a Mac only a full flush reaches the disk itself. At a checkpoint it keeps a power
            // cut from damaging the file; without it at each commit the last changes can be lost.
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA checkpoint_fullfsync=1; PRAGMA foreign_keys=OFF;",
        )?;
        Self::check_schema(&conn)?;
        crate::checked_db::check_writable(&conn)?;
        conn.execute_batch(SCHEMA)?;
        let odd = Default::default();
        let c = Catalog { conn, odd };
        if c.meta_get("schema_version")?.is_none() {
            c.meta_set("schema_version", &SCHEMA_VERSION.to_string())?;
        }
        let has_root: bool = c.conn.query_row(
            "SELECT COUNT(*) FROM nodes WHERE node_id = ?1",
            [ROOT_ID],
            |r| r.get::<_, i64>(0),
        )? > 0;
        if !has_root {
            c.conn.execute(
                "INSERT INTO nodes (node_id, parent_id, name, node_type, size_bytes, mtime, mode) VALUES (?1, NULL, '', 'DIR', 0, ?2, ?3)",
                params![ROOT_ID, now_unix(), 0o755],
            )?;
        }
        c.complete_uids()?;
        Ok(c)
    }

    /// Give every item from an older version its lasting identity, all in one step.
    ///
    /// The identities are worked out from the catalog's commit, so each copy of the same version
    /// (this Mac's, another Mac's, the signed one) gets the same ones. An older version that
    /// changed the catalog in between may have given a removed item's number to a new item and
    /// left the old identity in place. It does not know [`UIDS_THROUGH`], which tells: then no
    /// identity counts any more, and all are made again.
    pub(crate) fn complete_uids(&self) -> Result<()> {
        let version = self.meta_get("snapshot_version")?.unwrap_or("0".into());
        let through = self.meta_get(UIDS_THROUGH)?;
        if through.as_ref() == Some(&version) {
            return Ok(());
        }
        let tx = self.begin()?;
        if through.is_some() {
            tx.execute("DELETE FROM node_uid", [])?;
        } else {
            tx.execute(
                "DELETE FROM node_uid WHERE node_id NOT IN (SELECT node_id FROM nodes)",
                [],
            )?;
        }
        let vault = self.meta_get("vault_id")?.unwrap_or_default();
        let commit = self.meta_get("commit_id")?.unwrap_or_default();
        let without: Vec<i64> = {
            let mut st = tx.prepare(
                "SELECT node_id FROM nodes WHERE node_id NOT IN (SELECT node_id FROM node_uid)",
            )?;
            st.query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?
        };
        {
            let mut add = tx.prepare("INSERT INTO node_uid (node_id, uid) VALUES (?1, ?2)")?;
            for id in without {
                let of = format!("locktight/node-uid/v1|{vault}|{commit}|{version}|{id}");
                let h = crate::crypto::sha512(of.as_bytes());
                let uid = i64::from_le_bytes(h[..8].try_into().unwrap());
                add.execute(params![id, uid])?;
            }
        }
        self.meta_set(UIDS_THROUGH, &version)?;
        tx.commit()?;
        Ok(())
    }

    /// Refuse a catalog written by a newer version, before touching it.
    fn check_schema(conn: &Connection) -> Result<()> {
        let has_meta: bool = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'meta'",
            [],
            |r| r.get::<_, i64>(0),
        )? > 0;
        if !has_meta {
            return Ok(());
        }
        let v: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if v.and_then(|v| v.parse::<i64>().ok()).unwrap_or(1) > SCHEMA_VERSION {
            return Err(Error::NewerVersion("this vault's file list".into()));
        }
        Ok(())
    }

    /// Every node that has extended attributes.
    pub fn all_attrs(&self) -> Result<HashMap<i64, Attrs>> {
        let mut st = self.conn.prepare("SELECT node_id, data FROM node_attrs")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut out = HashMap::new();
        for r in rows {
            let (id, data) = r?;
            out.insert(id, serde_json::from_slice(&data)?);
        }
        Ok(out)
    }

    /// The extended attributes of a node (none for most).
    pub fn attrs_of(&self, node_id: i64) -> Result<Attrs> {
        let raw: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT data FROM node_attrs WHERE node_id = ?1",
                [node_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(match raw {
            Some(b) => serde_json::from_slice(&b)?,
            None => Attrs::default(),
        })
    }

    pub fn set_attrs(&self, node_id: i64, attrs: &Attrs) -> Result<()> {
        if attrs.is_empty() {
            self.conn
                .execute("DELETE FROM node_attrs WHERE node_id = ?1", [node_id])?;
        } else {
            self.conn.execute(
                "INSERT OR REPLACE INTO node_attrs (node_id, data) VALUES (?1, ?2)",
                params![node_id, serde_json::to_vec(attrs)?],
            )?;
        }
        Ok(())
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Serialize the whole database to bytes (for snapshot upload). SQLite reads what is still in
    /// its journal from there, so this works on a full disk, where emptying the journal does not.
    pub fn serialize(&mut self) -> Result<Vec<u8>> {
        // Not FULL, which waits for everybody who is reading.
        let emptied = self.conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        if let Err(e) = emptied {
            tracing::debug!("the file list's journal stays for now: {e}");
        }
        let data = self.conn.serialize(rusqlite::MAIN_DB)?;
        Ok(data.to_vec())
    }

    pub fn begin(&self) -> Result<rusqlite::Transaction<'_>> {
        Ok(self.conn.unchecked_transaction()?)
    }

    /// For as long as the answer lives, everything that is read comes from one state of the list,
    /// whatever another program changes in it meanwhile. Only for reading: changes would be undone.
    pub fn one_moment(&self) -> Result<Option<rusqlite::Transaction<'_>>> {
        Ok(match self.conn.is_autocommit() {
            true => Some(self.begin()?),
            false => None, // in a transaction already
        })
    }

    /// The files in storage that the list knows.
    pub(crate) fn in_use(&self) -> Result<crate::backend::InUse> {
        let _one_moment = self.one_moment()?;
        let mut out = crate::backend::InUse::default();
        for b in self.blobs()? {
            match b.state {
                BlobState::PendingGc => out.queued.insert(b.drive_file_id),
                _ => out.used.insert(b.drive_file_id),
            };
        }
        let parity = self.all_parity()?.into_iter().map(|p| p.drive_file_id);
        out.used.extend(parity);
        out.queued.extend(self.pending_deletes()?);
        Ok(out)
    }

    /// Try changes out and look at the result. They are undone when the answer is dropped.
    pub fn trial(&self) -> Result<rusqlite::Transaction<'_>> {
        // The lock for writing first. If another program changed the list after something was read
        // here, no change would be possible any more.
        let now = rusqlite::TransactionBehavior::Immediate;
        Ok(rusqlite::Transaction::new_unchecked(&self.conn, now)?)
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
        self.conn
            .execute("DELETE FROM meta WHERE key = ?1", [key])?;
        Ok(())
    }

    pub fn meta_u64(&self, key: &str) -> Result<u64> {
        Ok(self
            .meta_get(key)?
            .and_then(|v| v.parse().ok())
            .unwrap_or(0))
    }

    /// Load a serialized catalog into a private in-memory database (a read-only working copy,
    /// e.g. for the Finder mount's metadata lookups).
    pub fn from_serialized(sqlite: &[u8]) -> Result<Catalog> {
        let conn = Self::load(sqlite, false)?;
        Self::check_schema(&conn)?;
        conn.execute_batch(SCHEMA)?; // tables an older version did not have
        let odd = Default::default();
        Ok(Catalog { conn, odd })
    }

    fn load(sqlite: &[u8], read_only: bool) -> Result<Connection> {
        if sqlite.len() < 100 {
            return Err(Error::Integrity("serialized catalog is truncated".into()));
        }
        // The live catalog runs in WAL mode; the in-memory VFS cannot, so the copy is marked as a
        // rollback-journal database (header bytes 18/19).
        let data = std::io::Read::chain(&sqlite[..18], &[1u8, 1][..]);
        let data = std::io::Read::chain(data, &sqlite[20..]);
        let mut conn = Connection::open_in_memory()?;
        conn.deserialize_read_exact(rusqlite::MAIN_DB, data, sqlite.len(), read_only)?;
        Ok(conn)
    }

    /// Read one meta value from a serialized catalog without touching the live database.
    pub fn meta_from_bytes(sqlite: &[u8], key: &str) -> Result<Option<String>> {
        let conn = Self::load(sqlite, true)?;
        Ok(conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    /// Refuse a serialized catalog this version of LockTight cannot read.
    pub fn check_bytes(sqlite: &[u8]) -> Result<()> {
        let v = Self::meta_from_bytes(sqlite, "schema_version")?;
        if v.and_then(|v| v.parse::<i64>().ok()).unwrap_or(1) > SCHEMA_VERSION {
            return Err(Error::NewerVersion("this vault's file list".into()));
        }
        Ok(())
    }

    /// Whether `other` says the same as this file list, row for row.
    pub fn same_contents(&self, other: &Catalog) -> Result<bool> {
        for (columns, rest) in CONTENTS {
            let sql = format!("SELECT {columns} FROM {rest}");
            let (mut a, mut b) = (self.conn.prepare(&sql)?, other.conn.prepare(&sql)?);
            let width = a.column_count();
            let (mut a, mut b) = (a.query([])?, b.query([])?);
            loop {
                match (a.next()?, b.next()?) {
                    (None, None) => break,
                    (Some(x), Some(y)) => {
                        for i in 0..width {
                            if x.get_ref(i)? != y.get_ref(i)? {
                                return Ok(false);
                            }
                        }
                    }
                    _ => return Ok(false),
                }
            }
        }
        Ok(true)
    }

    /// What is wrong with this file list in itself, if anything. It finds broken pages, indexes
    /// that do not fit their tables, and a version number that no commit made. It cannot see that
    /// a name or a number says something else than it did. An error is not about the list: the disk
    /// is full, say, or it is in use.
    pub fn damage(&self) -> Result<Option<String>> {
        let found = || -> Result<Option<String>> {
            let says: String = self
                .conn
                .query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
            if says != "ok" {
                return Ok(Some(says));
            }
            let version = self.meta_u64("snapshot_version")?;
            Ok((self.newest_commit()? != version)
                .then(|| format!("no commit made version {version}")))
        };
        crate::checked_db::or_damage(found())
    }

    // ---------------------------------------------------------------- nodes

    pub fn node(&self, node_id: i64) -> Result<Option<NodeRow>> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {NODE_COLS} FROM nodes WHERE node_id = ?1"),
                [node_id],
                NodeRow::from_row,
            )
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

    /// The live item `name` in a folder, however its name is spelled. One with exactly this name
    /// comes first.
    pub fn child_alike(&self, parent: i64, name: &str) -> Result<Option<NodeRow>> {
        match self.child(parent, name)? {
            None if !name.is_ascii() => Ok(self.alike(parent, name)?.into_iter().next()),
            found => Ok(found),
        }
    }

    /// Every live item in a folder that has some spelling of `name`, one with exactly this name
    /// first. A vault can have two that a Mac's disk could not have side by side.
    pub fn alike(&self, parent: i64, name: &str) -> Result<Vec<NodeRow>> {
        let mut out = Vec::from_iter(self.child(parent, name)?);
        if name.is_ascii() {
            return Ok(out);
        }
        for other in usual_forms(name) {
            out.extend(self.child(parent, &other)?);
        }
        for stored in self.odd_names(parent, &fold(name))? {
            if stored != name {
                out.extend(self.child(parent, &stored)?);
            }
        }
        Ok(out)
    }

    /// The names in a folder that are spellings of the folded name `folded` in neither of the two
    /// usual forms. Each folder is searched once.
    fn odd_names(&self, parent: i64, folded: &str) -> Result<Vec<String>> {
        let version = "PRAGMA data_version";
        let version: i64 = self
            .conn
            .prepare_cached(version)?
            .query_row([], |r| r.get(0))?;
        let mut odd = self.odd.borrow_mut();
        if odd.data_version != version {
            odd.in_folder.clear();
            odd.data_version = version;
        }
        if let Entry::Vacant(e) = odd.in_folder.entry(parent) {
            let mut st = self.conn.prepare_cached(
                "SELECT name FROM nodes WHERE parent_id = ?1 AND deleted_at IS NULL",
            )?;
            let mut rows = st.query([parent])?;
            let mut found = Vec::new();
            while let Some(r) = rows.next()? {
                let name = r.get_ref(0)?.as_str().unwrap_or_default();
                if is_odd(name) {
                    found.push((fold(name), name.to_string()));
                }
            }
            e.insert(found);
        }
        let all = odd.in_folder[&parent].iter();
        Ok(all
            .filter(|(f, _)| f == folded)
            .map(|(_, stored)| stored.clone())
            .collect())
    }

    /// An item gets this name in folder `parent`.
    fn note_name(&self, parent: i64, name: &str) {
        if is_odd(name) {
            self.odd.borrow_mut().in_folder.remove(&parent);
        }
    }

    /// `path` as the vault spells it, as far as it has it.
    pub fn spelled(&self, path: &str) -> Result<String> {
        let mut at = self.node(ROOT_ID)?;
        let mut out = String::new();
        for name in split_path(path)? {
            at = match at.filter(NodeRow::is_dir) {
                Some(d) => self.child_alike(d.node_id, &name)?,
                None => None,
            };
            out.push('/');
            out.push_str(at.as_ref().map_or(&name, |n| &n.name));
        }
        if out.is_empty() {
            out.push('/');
        }
        Ok(out)
    }

    /// Resolve a live path, however its names are spelled. "/" is the root.
    pub fn resolve(&self, path: &str) -> Result<Option<NodeRow>> {
        let mut cur = self
            .node(ROOT_ID)?
            .ok_or_else(|| Error::Integrity("catalog has no root".into()))?;
        for comp in split_path(path)? {
            if !cur.is_dir() {
                return Ok(None);
            }
            match self.child_alike(cur.node_id, &comp)? {
                Some(n) => cur = n,
                None => return Ok(None),
            }
        }
        Ok(Some(cur))
    }

    pub fn resolve_required(&self, path: &str) -> Result<NodeRow> {
        self.resolve(path)?
            .ok_or_else(|| Error::NotFound(path.to_string()))
    }

    pub fn children(&self, parent: i64, include_deleted: bool) -> Result<Vec<NodeRow>> {
        let sql = if include_deleted {
            format!("SELECT {NODE_COLS} FROM nodes WHERE parent_id = ?1 ORDER BY name, deleted_at")
        } else {
            format!(
                "SELECT {NODE_COLS} FROM nodes WHERE parent_id = ?1 AND deleted_at IS NULL ORDER BY name"
            )
        };
        let mut st = self.conn.prepare_cached(&sql)?;
        let rows = st.query_map([parent], NodeRow::from_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn path_of(&self, node_id: i64) -> Result<String> {
        let mut parts = Vec::new();
        let mut cur = node_id;
        loop {
            if parts.len() > MAX_DEPTH {
                return Err(too_deep(node_id));
            }
            let n = self
                .node(cur)?
                .ok_or_else(|| Error::Integrity(format!("dangling node {cur}")))?;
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
        let root = self
            .node(node_id)?
            .ok_or_else(|| Error::NotFound(format!("node {node_id}")))?;
        let root_path = self.path_of(node_id)?;
        let mut out = Vec::new();
        let mut stack = vec![(root_path, root)];
        let mut seen = std::collections::HashSet::new();
        while let Some((p, n)) = stack.pop() {
            if !seen.insert(n.node_id) {
                return Err(too_deep(node_id));
            }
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
        let id = self.conn.last_insert_rowid();
        self.note_name(parent, name);
        // An older version that removed a node with this number left its attributes behind.
        self.set_attrs(id, &Attrs::default())?;
        let uid = i64::from_le_bytes(crate::crypto::random_array::<8>());
        self.conn.execute(
            "INSERT OR REPLACE INTO node_uid (node_id, uid) VALUES (?1, ?2)",
            params![id, uid],
        )?;
        Ok(id)
    }

    /// The item's lasting identity (none if there is no such item).
    pub fn uid_of(&self, node_id: i64) -> Result<Option<i64>> {
        Ok(self
            .conn
            .query_row(
                "SELECT uid FROM node_uid WHERE node_id = ?1",
                [node_id],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// The highest number that an item has. New ones get higher numbers, so if this one is
    /// removed for good, its number is given out again.
    pub fn last_number(&self) -> Result<i64> {
        let last = "SELECT coalesce(max(node_id), 0) FROM nodes";
        Ok(self.conn.query_row(last, [], |r| r.get(0))?)
    }

    /// The item with this lasting identity, deleted or not.
    pub fn node_by_uid(&self, uid: i64) -> Result<Option<NodeRow>> {
        let id: Option<i64> = self
            .conn
            .query_row("SELECT node_id FROM node_uid WHERE uid = ?1", [uid], |r| {
                r.get(0)
            })
            .optional()?;
        id.map_or(Ok(None), |id| self.node(id))
    }

    /// The outermost deleted folder that an item lies in. Nothing inside it can come back to its
    /// place before that folder does.
    pub fn deleted_folder_above(&self, node_id: i64) -> Result<Option<NodeRow>> {
        let mut found = None;
        let mut cur = self.node(node_id)?.and_then(|n| n.parent_id);
        let mut steps = 0;
        while let Some(id) = cur {
            steps += 1;
            if steps > MAX_DEPTH {
                return Err(too_deep(node_id));
            }
            let n = self.node(id)?;
            cur = n.as_ref().and_then(|n| n.parent_id);
            found = n.filter(|n| n.deleted_at.is_some()).or(found);
        }
        Ok(found)
    }

    /// Create missing directories along `path`, returning the final directory's node id.
    pub fn mkdirs(&self, path: &str, mtime: i64) -> Result<i64> {
        let mut cur = ROOT_ID;
        for comp in split_path(path)? {
            cur = match self.child_alike(cur, &comp)? {
                Some(n) if n.is_dir() => n.node_id,
                Some(_) => {
                    return Err(Error::Exists(format!(
                        "{path}: a file is in the way at '{comp}'"
                    )));
                }
                None => self.insert_node(cur, &comp, NodeType::Dir, 0, mtime, 0o755, None, None)?,
            };
        }
        Ok(cur)
    }

    /// Apply catalog-only operations in order (see [`CatalogOp`]). A `Delete` of a node that is
    /// already deleted (for example inside a folder deleted earlier in the batch) is a no-op.
    pub fn apply_ops(&self, ops: &[CatalogOp]) -> Result<()> {
        let now = now_unix();
        let stamp = self.next_deletion_stamp()?;
        let live = |id: i64| -> Result<NodeRow> {
            self.node(id)?
                .filter(|n| n.deleted_at.is_none())
                .ok_or_else(|| Error::NotFound(format!("node {id}")))
        };
        for op in ops {
            match op {
                CatalogOp::Mkdir { path, mode, mtime } => {
                    let is_new = self.resolve(path)?.is_none();
                    let node = self.mkdirs(path, *mtime)?;
                    if is_new {
                        self.set_meta(node, Some(*mode), None)?;
                    }
                }
                CatalogOp::Detach { node } => {
                    let n = live(*node)?;
                    if n.parent_id.is_none() {
                        return Err(Error::Invalid("cannot move the root".into()));
                    }
                    self.rename(*node, ROOT_ID, &format!(".locktight-moving-{node}"))?;
                }
                CatalogOp::Delete { node } => {
                    let Some(n) = self.node(*node)? else {
                        continue;
                    };
                    if n.deleted_at.is_some() {
                        continue;
                    }
                    if n.parent_id.is_none() {
                        return Err(Error::Invalid("refusing to delete the vault root".into()));
                    }
                    for (_, d) in self.subtree(*node, false)? {
                        self.soft_delete(d.node_id, stamp)?;
                    }
                }
                CatalogOp::Move {
                    node,
                    parent_path,
                    name,
                } => {
                    let n = live(*node)?;
                    if n.parent_id.is_none() {
                        return Err(Error::Invalid("cannot move the root".into()));
                    }
                    let p = self.mkdirs(parent_path, now)?;
                    if n.parent_id == Some(p) && n.name == *name {
                        continue;
                    }
                    if self.child(p, name)?.is_some() {
                        let shown = if parent_path == "/" {
                            format!("/{name}")
                        } else {
                            format!("{parent_path}/{name}")
                        };
                        return Err(Error::Exists(format!("{shown} already exists")));
                    }
                    self.rename(*node, p, name)?;
                }
                CatalogOp::SetAttrs { path, attrs } => {
                    let n = self.resolve_required(path)?;
                    self.set_attrs(n.node_id, attrs)?;
                }
                CatalogOp::SetMeta { node, mode, mtime } => {
                    live(*node)?;
                    self.set_meta(*node, *mode, *mtime)?;
                }
            }
        }
        Ok(())
    }

    /// Give an item other permission bits and/or another modification time.
    pub fn set_meta(&self, node_id: i64, mode: Option<u32>, mtime: Option<i64>) -> Result<()> {
        self.conn.execute(
            "UPDATE nodes SET mode = COALESCE(?2, mode), mtime = COALESCE(?3, mtime)
             WHERE node_id = ?1",
            params![node_id, mode.map(i64::from), mtime],
        )?;
        Ok(())
    }

    pub fn soft_delete(&self, node_id: i64, ts: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE nodes SET deleted_at = ?2 WHERE node_id = ?1 AND deleted_at IS NULL",
            params![node_id, ts],
        )?;
        Ok(())
    }

    /// A deletion timestamp unique to this batch: the first second from now on that no other one
    /// has. Deletions made in the same second still get distinct stamps, so `undelete` restores
    /// exactly the items removed together.
    ///
    /// Not simply the one after the newest. If this Mac's clock was years ahead once, all later
    /// deletions would count as made then, and would never be old enough for Clean Up.
    pub fn next_deletion_stamp(&self) -> Result<i64> {
        let mut stamp = now_unix();
        let mut st = self.conn.prepare(
            "SELECT DISTINCT deleted_at FROM nodes WHERE deleted_at >= ?1 ORDER BY deleted_at",
        )?;
        for taken in st.query_map([stamp], |r| r.get::<_, i64>(0))? {
            if taken? != stamp {
                break;
            }
            stamp += 1;
        }
        Ok(stamp)
    }

    pub fn undelete(&self, node_id: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE nodes SET deleted_at = NULL WHERE node_id = ?1",
            [node_id],
        )?;
        if let Some(n) = self.node(node_id)? {
            self.note_name(n.parent_id.unwrap_or(ROOT_ID), &n.name);
        }
        Ok(())
    }

    /// Whether `node_id` is `ancestor` or somewhere below it.
    pub fn is_within(&self, node_id: i64, ancestor: i64) -> Result<bool> {
        let mut cur = Some(node_id);
        let mut steps = 0;
        while let Some(id) = cur {
            if id == ancestor {
                return Ok(true);
            }
            steps += 1;
            if steps > MAX_DEPTH {
                return Err(too_deep(node_id));
            }
            cur = self.node(id)?.and_then(|x| x.parent_id);
        }
        Ok(false)
    }

    /// Give an item another folder or name. Refuses to move a folder into itself, so whatever a
    /// caller checked earlier, the catalog never gets a loop.
    pub fn rename(&self, node_id: i64, new_parent: i64, new_name: &str) -> Result<()> {
        if self.is_within(new_parent, node_id)? {
            return Err(Error::Invalid("cannot move a folder into itself".into()));
        }
        self.conn.execute(
            "UPDATE nodes SET parent_id = ?2, name = ?3 WHERE node_id = ?1",
            params![node_id, new_parent, new_name],
        )?;
        self.note_name(new_parent, new_name);
        Ok(())
    }

    /// Permanently remove a node row and its extents.
    pub fn purge_node(&self, node_id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM extents WHERE node_id = ?1", [node_id])?;
        self.conn
            .execute("DELETE FROM node_attrs WHERE node_id = ?1", [node_id])?;
        self.conn
            .execute("DELETE FROM node_uid WHERE node_id = ?1", [node_id])?;
        self.conn
            .execute("DELETE FROM nodes WHERE node_id = ?1", [node_id])?;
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
        let mut steps = 0;
        while let Some(id) = cur {
            let n = self
                .node(id)?
                .ok_or_else(|| Error::Integrity(format!("dangling node {id}")))?;
            if n.deleted_at.is_some() {
                return Ok(true);
            }
            steps += 1;
            if steps > MAX_DEPTH {
                return Err(too_deep(node_id));
            }
            cur = n.parent_id;
        }
        Ok(false)
    }

    // ---------------------------------------------------------------- extents

    pub fn extents_of(&self, node_id: i64) -> Result<Vec<ExtentRow>> {
        let mut st = self.conn.prepare_cached(&format!(
            "SELECT {EXTENT_COLS} FROM extents WHERE node_id = ?1 ORDER BY extent_index"
        ))?;
        let rows = st.query_map([node_id], ExtentRow::from_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn extents_in_blob(&self, blob_id: &[u8; 16]) -> Result<Vec<ExtentRow>> {
        let mut st = self.conn.prepare_cached(&format!(
            "SELECT {EXTENT_COLS} FROM extents WHERE blob_id = ?1 ORDER BY blob_offset"
        ))?;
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
        self.conn
            .execute("DELETE FROM extents WHERE node_id = ?1", [node_id])?;
        Ok(())
    }

    // ---------------------------------------------------------------- blobs

    pub fn next_blob_seq(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT COALESCE(MAX(seq), 0) + 1 FROM blobs", [], |r| {
                r.get(0)
            })?)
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
            .query_row(
                &format!("SELECT {BLOB_COLS} FROM blobs WHERE blob_id = ?1"),
                [&blob_id[..]],
                BlobRow::from_row,
            )
            .optional()?)
    }

    pub fn blobs(&self) -> Result<Vec<BlobRow>> {
        let mut st = self
            .conn
            .prepare(&format!("SELECT {BLOB_COLS} FROM blobs ORDER BY seq"))?;
        let rows = st.query_map([], BlobRow::from_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn blobs_in_state(&self, state: BlobState) -> Result<Vec<BlobRow>> {
        let mut st = self.conn.prepare(&format!(
            "SELECT {BLOB_COLS} FROM blobs WHERE state = ?1 ORDER BY seq"
        ))?;
        let rows = st.query_map([state.as_str()], BlobRow::from_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn active_tail(&self) -> Result<Option<BlobRow>> {
        Ok(self
            .blobs_in_state(BlobState::ActiveTail)?
            .into_iter()
            .next())
    }

    pub fn set_blob_state(&self, blob_id: &[u8; 16], state: BlobState) -> Result<()> {
        self.conn.execute(
            "UPDATE blobs SET state = ?2 WHERE blob_id = ?1",
            params![&blob_id[..], state.as_str()],
        )?;
        Ok(())
    }

    pub fn set_blob_drive_file_id(&self, blob_id: &[u8; 16], drive_file_id: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE blobs SET drive_file_id = ?2 WHERE blob_id = ?1",
            params![&blob_id[..], drive_file_id],
        )?;
        Ok(())
    }

    pub fn delete_blob_row(&self, blob_id: &[u8; 16]) -> Result<()> {
        self.conn
            .execute("DELETE FROM blobs WHERE blob_id = ?1", [&blob_id[..]])?;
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

    // ---------------------------------------------------------------- stripes & parity

    /// Parity settings for new stripes: `(k, m)`; `m = 0` means parity is off.
    pub fn parity_params(&self) -> Result<(usize, usize)> {
        let k = self
            .meta_get("parity_k")?
            .and_then(|v| v.parse().ok())
            .unwrap_or(crate::parity::DEFAULT_K);
        let m = self
            .meta_get("parity_m")?
            .and_then(|v| v.parse().ok())
            .unwrap_or(crate::parity::DEFAULT_M);
        Ok((k, m))
    }

    pub fn set_parity_params(&self, k: usize, m: usize) -> Result<()> {
        if m > 2 || (m > 0 && !(1..=crate::parity::MAX_STRIPE_WIDTH).contains(&k)) {
            return Err(Error::Invalid(format!(
                "parity {k}+{m} is not supported (width 1..={}, parity count 0, 1 or 2)",
                crate::parity::MAX_STRIPE_WIDTH
            )));
        }
        self.meta_set("parity_k", &k.to_string())?;
        self.meta_set("parity_m", &m.to_string())
    }

    fn stripe_from_row(r: &Row) -> rusqlite::Result<StripeRow> {
        Ok(StripeRow {
            stripe_id: r.get(0)?,
            k: r.get::<_, i64>(1)? as usize,
            m: r.get::<_, i64>(2)? as usize,
            open: r.get::<_, i64>(3)? != 0,
            created_at: r.get(4)?,
        })
    }

    pub fn stripes(&self) -> Result<Vec<StripeRow>> {
        let mut st = self
            .conn
            .prepare("SELECT stripe_id, k, m, open, created_at FROM stripes ORDER BY stripe_id")?;
        let rows = st.query_map([], Self::stripe_from_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn stripe(&self, stripe_id: i64) -> Result<Option<StripeRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT stripe_id, k, m, open, created_at FROM stripes WHERE stripe_id = ?1",
                [stripe_id],
                Self::stripe_from_row,
            )
            .optional()?)
    }

    /// The stripe new sealed blobs join, if any.
    pub fn open_stripe(&self) -> Result<Option<StripeRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT stripe_id, k, m, open, created_at FROM stripes WHERE open = 1 ORDER BY stripe_id DESC LIMIT 1",
                [],
                Self::stripe_from_row,
            )
            .optional()?)
    }

    pub fn insert_stripe(&self, k: usize, m: usize, open: bool) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO stripes (k, m, open, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![k as i64, m as i64, open as i64, now_unix()],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn set_stripe_open(&self, stripe_id: i64, open: bool) -> Result<()> {
        self.conn.execute(
            "UPDATE stripes SET open = ?2 WHERE stripe_id = ?1",
            params![stripe_id, open as i64],
        )?;
        Ok(())
    }

    pub fn delete_stripe(&self, stripe_id: i64) -> Result<()> {
        self.conn.execute(
            "DELETE FROM stripe_members WHERE stripe_id = ?1",
            [stripe_id],
        )?;
        self.conn
            .execute("DELETE FROM parity WHERE stripe_id = ?1", [stripe_id])?;
        self.conn
            .execute("DELETE FROM stripes WHERE stripe_id = ?1", [stripe_id])?;
        Ok(())
    }

    /// `(position, blob_id)` of every member, by position.
    pub fn stripe_members(&self, stripe_id: i64) -> Result<Vec<(usize, [u8; 16])>> {
        let mut st = self.conn.prepare_cached(
            "SELECT pos, blob_id FROM stripe_members WHERE stripe_id = ?1 ORDER BY pos",
        )?;
        let rows = st.query_map([stripe_id], |r| {
            let b: Vec<u8> = r.get(1)?;
            Ok((
                r.get::<_, i64>(0)? as usize,
                b.as_slice().try_into().unwrap_or([0; 16]),
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// The stripe and position of a blob, if its bytes are covered by parity.
    pub fn member_of(&self, blob_id: &[u8; 16]) -> Result<Option<(i64, usize)>> {
        Ok(self
            .conn
            .query_row(
                "SELECT stripe_id, pos FROM stripe_members WHERE blob_id = ?1",
                [&blob_id[..]],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)? as usize)),
            )
            .optional()?)
    }

    pub fn add_member(&self, blob_id: &[u8; 16], stripe_id: i64, pos: usize) -> Result<()> {
        self.conn.execute(
            "INSERT INTO stripe_members (blob_id, stripe_id, pos) VALUES (?1, ?2, ?3)",
            params![&blob_id[..], stripe_id, pos as i64],
        )?;
        Ok(())
    }

    pub fn remove_member(&self, blob_id: &[u8; 16]) -> Result<()> {
        self.conn.execute(
            "DELETE FROM stripe_members WHERE blob_id = ?1",
            [&blob_id[..]],
        )?;
        Ok(())
    }

    pub fn parity_of(&self, stripe_id: i64) -> Result<Vec<ParityRow>> {
        let mut st = self.conn.prepare_cached(
            "SELECT stripe_id, idx, object_id, drive_file_id, sha512 FROM parity WHERE stripe_id = ?1 ORDER BY idx",
        )?;
        let rows = st.query_map([stripe_id], ParityRow::from_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn all_parity(&self) -> Result<Vec<ParityRow>> {
        let mut st = self.conn.prepare(
            "SELECT stripe_id, idx, object_id, drive_file_id, sha512 FROM parity ORDER BY stripe_id, idx",
        )?;
        let rows = st.query_map([], ParityRow::from_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn parity_by_object(&self, object_id: &[u8; 16]) -> Result<Option<ParityRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT stripe_id, idx, object_id, drive_file_id, sha512 FROM parity WHERE object_id = ?1",
                [&object_id[..]],
                ParityRow::from_row,
            )
            .optional()?)
    }

    pub fn set_parity(&self, row: &ParityRow) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO parity (stripe_id, idx, object_id, drive_file_id, sha512) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                row.stripe_id,
                row.idx as i64,
                &row.object_id[..],
                row.drive_file_id,
                &row.sha512[..]
            ],
        )?;
        Ok(())
    }

    pub fn delete_parity(&self, stripe_id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM parity WHERE stripe_id = ?1", [stripe_id])?;
        Ok(())
    }

    /// Queue a stored object for deletion once the snapshot that no longer needs it is uploaded.
    pub fn queue_delete(&self, drive_file_id: &str, reason: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO pending_deletes (drive_file_id, reason) VALUES (?1, ?2)",
            params![drive_file_id, reason],
        )?;
        Ok(())
    }

    pub fn pending_deletes(&self) -> Result<Vec<String>> {
        let mut st = self
            .conn
            .prepare("SELECT drive_file_id FROM pending_deletes ORDER BY drive_file_id")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn clear_pending_delete(&self, drive_file_id: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM pending_deletes WHERE drive_file_id = ?1",
            [drive_file_id],
        )?;
        Ok(())
    }

    /// Sealed blobs that no stripe covers.
    pub fn unprotected_sealed(&self) -> Result<Vec<BlobRow>> {
        let mut st = self.conn.prepare(&format!(
            "SELECT {BLOB_COLS} FROM blobs WHERE state = 'SEALED' AND blob_id NOT IN (SELECT blob_id FROM stripe_members) ORDER BY seq"
        ))?;
        let rows = st.query_map([], BlobRow::from_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    // ---------------------------------------------------------------- snapshots

    pub fn insert_snapshot(
        &self,
        version: u64,
        parent: Option<u64>,
        created_at: i64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO snapshots (version, created_at, parent_version) VALUES (?1, ?2, ?3)",
            params![version as i64, created_at, parent.map(|p| p as i64)],
        )?;
        Ok(())
    }

    /// The newest version that a commit made.
    pub(crate) fn newest_commit(&self) -> Result<u64> {
        let v: Option<i64> =
            self.conn
                .query_row("SELECT MAX(version) FROM snapshots", [], |r| r.get(0))?;
        Ok(v.unwrap_or(0) as u64)
    }

    /// When catalog `version` was committed (Unix seconds), if this catalog records it.
    pub fn snapshot_created_at(&self, version: u64) -> Result<Option<i64>> {
        Ok(self
            .conn
            .query_row(
                "SELECT created_at FROM snapshots WHERE version = ?1",
                [version as i64],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn set_snapshot_uploaded(
        &self,
        version: u64,
        signature: &[u8],
        drive_file_id: &str,
    ) -> Result<()> {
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
    fn every_spelling_finds_the_item() {
        use unicode_normalization::UnicodeNormalization;
        let c = Catalog::open_in_memory().unwrap();
        // Composed, decomposed, one of each in one name, and a letter that both forms replace.
        let names = [
            "caf\u{e9}",
            "cafe\u{301} 2",
            "\u{d55c} e\u{301}",
            "\u{f90a}\u{d55c}",
        ];
        let kids = |c: &Catalog| c.children(ROOT_ID, false).unwrap().len();
        for (i, n) in names.iter().enumerate() {
            assert!(c.child_alike(ROOT_ID, n).unwrap().is_none());
            let id = c.mkdirs(&format!("/{n}/in"), 1).unwrap();
            // Macs write some letters as they are, and take the others apart.
            let mac = n.replace('\u{d55c}', "\u{1112}\u{1161}\u{11ab}");
            for ask in [n.to_string(), n.nfc().collect(), n.nfd().collect(), mac] {
                let got = c.child_alike(ROOT_ID, &ask).unwrap().unwrap();
                assert_eq!(got.name, *n, "{ask:?}");
                assert_eq!(c.alike(ROOT_ID, &ask).unwrap().len(), 1);
                let there = c.resolve(&format!("/{ask}/in")).unwrap().unwrap();
                assert_eq!(there.node_id, id);
                let spelled = c.spelled(&format!("/{ask}/in/{ask}")).unwrap();
                assert_eq!(spelled, format!("/{n}/in/{ask}"));
                // Nothing is made a second time.
                assert_eq!(c.mkdirs(&format!("/{ask}/in"), 1).unwrap(), id);
                assert_eq!(kids(&c), i + 1);
            }
        }
        assert_eq!(c.spelled("/").unwrap(), "/");
        assert!(c.child_alike(ROOT_ID, "caf\u{e8}").unwrap().is_none());
        // Moved, deleted and brought back.
        let odd = c.child(ROOT_ID, names[2]).unwrap().unwrap().node_id;
        let whole: String = names[2].nfc().collect();
        let to = c.mkdirs("/to", 1).unwrap();
        assert!(c.child_alike(to, &whole).unwrap().is_none());
        c.rename(odd, to, names[2]).unwrap();
        assert!(c.child_alike(ROOT_ID, &whole).unwrap().is_none());
        assert_eq!(c.child_alike(to, &whole).unwrap().unwrap().node_id, odd);
        c.soft_delete(odd, 5).unwrap();
        assert!(c.child_alike(to, &whole).unwrap().is_none());
        c.undelete(odd).unwrap();
        assert_eq!(c.child_alike(to, &whole).unwrap().unwrap().node_id, odd);
        // Two that the vault has side by side stay two, and each is found by its own name.
        let dir = |n: &str| {
            c.insert_node(ROOT_ID, n, NodeType::Dir, 0, 1, 0o755, None, None)
                .unwrap()
        };
        let (a, b) = (dir("x\u{e9}"), dir("xe\u{301}"));
        let found = |n: &str| c.child_alike(ROOT_ID, n).unwrap().unwrap().node_id;
        assert_eq!((found("x\u{e9}"), found("xe\u{301}")), (a, b));
        assert_eq!(c.alike(ROOT_ID, "xe\u{301}").unwrap().len(), 2);
    }

    #[test]
    fn names_that_another_program_adds_are_seen() {
        let d = tempfile::tempdir().unwrap();
        let (one, two) = (d.path().join("c.db"), d.path().join("c.db"));
        let (one, two) = (Catalog::open(&one).unwrap(), Catalog::open(&two).unwrap());
        let odd = "\u{e9}e\u{301}";
        let ask = "\u{e9}\u{e9}";
        assert!(one.child_alike(ROOT_ID, ask).unwrap().is_none());
        two.mkdirs(&format!("/{odd}"), 1).unwrap();
        assert_eq!(one.child_alike(ROOT_ID, ask).unwrap().unwrap().name, odd);
    }

    /// Looking for names that are not there must not read the folder each time.
    #[test]
    fn many_new_names_in_one_folder() {
        let c = Catalog::open_in_memory().unwrap();
        let t = std::time::Instant::now();
        for i in 0..20_000 {
            c.mkdirs(&format!("/\u{d55c}{i}"), 1).unwrap();
        }
        assert!(t.elapsed().as_secs() < 20, "{:?}", t.elapsed());
    }

    #[test]
    fn tree_ops() {
        let c = Catalog::open_in_memory().unwrap();
        let d = c.mkdirs("/a/b", 1).unwrap();
        let f = c
            .insert_node(d, "f.txt", NodeType::File, 3, 1, 0o644, None, None)
            .unwrap();
        assert_eq!(c.path_of(f).unwrap(), "/a/b/f.txt");
        assert_eq!(c.resolve("/a/b/f.txt").unwrap().unwrap().node_id, f);
        assert!(
            c.insert_node(d, "f.txt", NodeType::File, 3, 1, 0o644, None, None)
                .is_err()
        );
        c.soft_delete(f, 5).unwrap();
        assert!(c.resolve("/a/b/f.txt").unwrap().is_none());
        // A new live node with the same name is allowed once the old one is soft-deleted.
        c.insert_node(d, "f.txt", NodeType::File, 4, 1, 0o644, None, None)
            .unwrap();
        assert_eq!(c.subtree(ROOT_ID, true).unwrap().len(), 5);
        assert!(split_path("/a/../b").is_err());
    }

    /// A wrong bit anywhere in this Mac's working copy. Either it is noticed, or everything goes on
    /// as before, and the next version is right.
    #[test]
    fn a_wrong_bit_anywhere_is_noticed_or_harmless() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("catalog.db");
        let blob = BlobRow {
            blob_id: [7; 16],
            drive_file_id: "one".into(),
            state: BlobState::Sealed,
            seq: 1,
            total_bytes: 1000,
            live_bytes: 900,
            dead_bytes: 0,
            padding_bytes: 100,
            created_at: 1,
        };
        {
            let c = Catalog::open(&p).unwrap();
            c.meta_set("snapshot_version", "0").unwrap();
            let d = c.mkdirs("/a/b", 1).unwrap();
            c.insert_blob(&blob).unwrap();
            c.insert_node(d, "f.txt", NodeType::File, 3, 1, 0o644, None, None)
                .unwrap();
            c.queue_delete("old", "replaced parity").unwrap();
            c.conn
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
                .unwrap();
        }
        let file = std::fs::read(&p).unwrap();
        let signed = Catalog::open(&p).unwrap().serialize().unwrap();
        let signed = Catalog::from_serialized(&signed).unwrap();

        let names = |c: &Catalog| -> Result<Vec<String>> {
            let mut l = c.subtree(ROOT_ID, true)?;
            l.sort_by_key(|(_, n)| n.node_id);
            Ok(l.into_iter().map(|(_, n)| n.name).collect())
        };
        // What an upload and Clean Up do to it, and then it is signed and goes to the other Macs.
        let goes_on = |mut c: Catalog| -> Result<()> {
            c.conn.execute_batch("PRAGMA synchronous=OFF")?;
            let tx = c.begin()?;
            let d = c.mkdirs("/a/new", 5)?;
            c.insert_node(d, "g.txt", NodeType::File, 3, 1, 0o644, None, None)?;
            let f = c.resolve("/a/b/f.txt")?.unwrap().node_id;
            c.soft_delete(f, 6)?;
            c.set_blob_state(&blob.blob_id, BlobState::PendingGc)?;
            c.insert_blob(&BlobRow {
                blob_id: [8; 16],
                ..blob.clone()
            })?;
            c.queue_delete("new", "replaced parity")?;
            tx.commit()?;
            c.delete_blob_row(&blob.blob_id)?;
            c.clear_pending_delete("old")?;
            let other = Catalog::from_serialized(&c.serialize()?)?;
            for c in [&c, &other] {
                assert_eq!(names(c)?, ["", "a", "b", "f.txt", "new", "g.txt"]);
                assert_eq!(c.pending_deletes()?, ["new"]);
                assert_eq!(c.blobs()?.len(), 1);
                assert_eq!(c.damage()?, None);
            }
            Ok(())
        };
        let (mut bad, mut noticed, mut fine) = (Vec::new(), 0, 0);
        for (at, bit) in crate::checked_db::tests::flips(&file) {
            let mut b = file.clone();
            b[at] ^= bit;
            crate::checked_db::remove(&p);
            std::fs::write(&p, b).unwrap();
            let looked = || -> Result<Option<Catalog>> {
                let c = Catalog::open(&p)?;
                Ok((c.same_contents(&signed)? && c.damage()?.is_none()).then_some(c))
            };
            match looked() {
                Ok(None) => noticed += 1,
                Err(e) if e.is_catalog_damage() || matches!(e, Error::NewerVersion(_)) => {
                    noticed += 1
                }
                Err(e) => bad.push(format!("byte {at} ^ {bit}: {e}")),
                Ok(Some(c)) => match goes_on(c) {
                    Ok(()) => fine += 1,
                    Err(e) => bad.push(format!("byte {at} ^ {bit}, later: {e}")),
                },
            }
        }
        println!("{noticed} noticed, {fine} fine, {} bad", bad.len());
        assert!(bad.is_empty(), "{:#?}", &bad[..bad.len().min(40)]);
    }

    /// Version `version` of a file list with three items, as a LockTight without identities left it.
    fn older(path: &Path, version: &str) -> Vec<i64> {
        let c = Catalog::open(path).unwrap();
        c.meta_set("vault_id", "ab").unwrap();
        c.meta_set("commit_id", "c1").unwrap();
        c.meta_set("snapshot_version", version).unwrap();
        c.mkdirs("/a/b", 1).unwrap();
        c.mkdirs("/c", 1).unwrap();
        c.conn.execute("DELETE FROM node_uid", []).unwrap();
        c.conn
            .execute("DELETE FROM meta WHERE key = ?1", [UIDS_THROUGH])
            .unwrap();
        let mut st = c.conn.prepare("SELECT node_id FROM nodes").unwrap();
        let ids = st.query_map([], |r| r.get(0)).unwrap();
        ids.collect::<rusqlite::Result<_>>().unwrap()
    }

    fn uids(path: &Path, ids: &[i64]) -> Vec<i64> {
        let c = Catalog::open(path).unwrap();
        ids.iter()
            .map(|id| c.uid_of(*id).unwrap().unwrap())
            .collect()
    }

    #[test]
    fn an_older_file_list_gets_the_same_identities_everywhere() {
        let tmp = tempfile::tempdir().unwrap();
        let (one, two) = (tmp.path().join("1.db"), tmp.path().join("2.db"));
        let ids = older(&one, "7");
        std::fs::copy(&one, &two).unwrap();
        let first = uids(&one, &ids);
        let mut different = first.clone();
        different.sort();
        different.dedup();
        assert_eq!(different.len(), ids.len(), "two items share an identity");
        assert_eq!(uids(&one, &ids), first, "opening it again changed them");
        assert_eq!(uids(&two, &ids), first, "another copy got others");
    }

    #[test]
    fn identities_do_not_outlive_a_change_by_an_older_version() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("1.db");
        let ids = older(&db, "7");
        let first = uids(&db, &ids);
        // It publishes another version, and leaves the identities and the mark as they were.
        let c = Connection::open(&db).unwrap();
        for (k, v) in [("snapshot_version", "8"), ("commit_id", "c2")] {
            c.execute("UPDATE meta SET value = ?2 WHERE key = ?1", params![k, v])
                .unwrap();
        }
        drop(c);
        let then = uids(&db, &ids);
        assert!(first.iter().all(|u| !then.contains(u)));
        assert_eq!(uids(&db, &ids), then);
    }
}
