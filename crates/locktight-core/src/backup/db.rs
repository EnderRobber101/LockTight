//! The Mac's index of what each backup version holds (`index.db`). It lets a run upload only new
//! or changed files and find which blobs are still needed, without ever downloading or opening
//! a backup. It holds paths, sizes and SHA-512s, but no key that can decrypt anything.

use crate::attrs::Attrs;
use crate::error::Result;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

/// One entry of a version: a file, a symlink or a folder.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileRec {
    #[serde(rename = "p")]
    pub path: String,
    /// "f" file, "l" symlink, "d" folder.
    #[serde(rename = "k")]
    pub kind: String,
    #[serde(rename = "s")]
    pub size: u64,
    #[serde(rename = "t")]
    pub mtime_ns: i64,
    #[serde(rename = "m")]
    pub mode: u32,
    /// Hex SHA-512 of the content ("" for folders and symlinks).
    #[serde(rename = "h", default)]
    pub sha512: String,
    #[serde(rename = "l", default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
    /// (piece, offset in the piece's uncompressed bytes, length), in file order.
    #[serde(rename = "x", default)]
    pub ext: Vec<(i64, u64, u64)>,
    /// Finder tags and other extended attributes (left out when there are none, so older
    /// backups and older versions of LockTight read the same records).
    #[serde(rename = "a", default, skip_serializing_if = "Attrs::is_empty")]
    pub attrs: Attrs,
}

/// A compression unit: up to 64 MiB of file data (one big file's slice, or small files packed
/// together), compressed or stored as is, laid out across one or more blobs.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PieceRec {
    pub id: i64,
    pub run: u64,
    pub raw_len: u64,
    pub zstd: bool,
    /// (blob name, offset in the blob's plaintext, length) of the stored bytes, in order.
    pub segs: Vec<(String, u64, u64)>,
    /// Hex SHA-512 of the uncompressed bytes: lets one piece of a big file be written again
    /// from this Mac (to free a mostly empty blob) without reading the whole file.
    #[serde(default)]
    pub raw_sha: String,
}

#[derive(Clone, Debug)]
pub struct BlobRec {
    pub name: String,
    pub run: u64,
    pub object_id: String,
    /// Hex SHA-512 of the whole blob as uploaded (for the keyless spot check).
    pub sha512: String,
    pub used: u64,
    pub damaged: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct VersionRow {
    pub version: u64,
    pub created_at: i64,
    pub files: u64,
    pub bytes: u64,
    pub pinned: bool,
    pub object_name: String,
}

pub struct IndexDb {
    conn: Connection,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS runs (run INTEGER PRIMARY KEY, envelope BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS blobs (name TEXT PRIMARY KEY, run INTEGER NOT NULL, object_id TEXT NOT NULL,
    sha512 TEXT NOT NULL, used INTEGER NOT NULL, damaged INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS pieces (id INTEGER PRIMARY KEY, run INTEGER NOT NULL, raw_len INTEGER NOT NULL,
    zstd INTEGER NOT NULL, segs TEXT NOT NULL, raw_sha TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS versions (version INTEGER PRIMARY KEY, created_at INTEGER NOT NULL,
    files INTEGER NOT NULL, bytes INTEGER NOT NULL, object_name TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS files (version INTEGER NOT NULL, path TEXT NOT NULL, rec TEXT NOT NULL,
    PRIMARY KEY (version, path));
";

/// Everything one successful run adds, committed in one transaction.
pub struct RunCommit {
    pub run: u64,
    pub envelope: Vec<u8>,
    pub blobs: Vec<BlobRec>,
    pub pieces: Vec<PieceRec>,
    pub version: VersionRow,
    pub files: Vec<FileRec>,
    pub damaged: Vec<String>,
}

impl IndexDb {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")?;
        conn.execute_batch(SCHEMA)?;
        Ok(IndexDb { conn })
    }

    pub fn versions(&self) -> Result<Vec<VersionRow>> {
        let mut st = self.conn.prepare(
            "SELECT version, created_at, files, bytes, object_name FROM versions ORDER BY version",
        )?;
        let rows = st.query_map([], |r| {
            Ok(VersionRow {
                version: r.get::<_, i64>(0)? as u64,
                created_at: r.get(1)?,
                files: r.get::<_, i64>(2)? as u64,
                bytes: r.get::<_, i64>(3)? as u64,
                pinned: false,
                object_name: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn files(&self, version: u64) -> Result<Vec<FileRec>> {
        let mut st = self
            .conn
            .prepare("SELECT rec FROM files WHERE version = ?1 ORDER BY path")?;
        let rows = st.query_map([version as i64], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    pub fn pieces(&self) -> Result<HashMap<i64, PieceRec>> {
        let mut st = self
            .conn
            .prepare("SELECT id, run, raw_len, zstd, segs, raw_sha FROM pieces")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, bool>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
            ))
        })?;
        let mut out = HashMap::new();
        for r in rows {
            let (id, run, raw, z, segs, raw_sha) = r?;
            out.insert(
                id,
                PieceRec {
                    id,
                    run: run as u64,
                    raw_len: raw as u64,
                    zstd: z,
                    segs: serde_json::from_str(&segs)?,
                    raw_sha,
                },
            );
        }
        Ok(out)
    }

    pub fn blobs(&self) -> Result<HashMap<String, BlobRec>> {
        let mut st = self
            .conn
            .prepare("SELECT name, run, object_id, sha512, used, damaged FROM blobs")?;
        let rows = st.query_map([], |r| {
            Ok(BlobRec {
                name: r.get(0)?,
                run: r.get::<_, i64>(1)? as u64,
                object_id: r.get(2)?,
                sha512: r.get(3)?,
                used: r.get::<_, i64>(4)? as u64,
                damaged: r.get(5)?,
            })
        })?;
        let mut out = HashMap::new();
        for b in rows {
            let b = b?;
            out.insert(b.name.clone(), b);
        }
        Ok(out)
    }

    pub fn run_envelopes(&self) -> Result<HashMap<u64, Vec<u8>>> {
        let mut st = self.conn.prepare("SELECT run, envelope FROM runs")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn next_piece_id(&self) -> Result<i64> {
        let m: Option<i64> = self
            .conn
            .query_row("SELECT MAX(id) FROM pieces", [], |r| r.get(0))
            .optional()?
            .flatten();
        Ok(m.unwrap_or(0) + 1)
    }

    pub fn commit_run(&mut self, c: &RunCommit) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO runs (run, envelope) VALUES (?1, ?2)",
            params![c.run as i64, c.envelope],
        )?;
        for b in &c.blobs {
            tx.execute(
                "INSERT OR REPLACE INTO blobs (name, run, object_id, sha512, used, damaged) VALUES (?1, ?2, ?3, ?4, ?5, 0)",
                params![b.name, b.run as i64, b.object_id, b.sha512, b.used as i64],
            )?;
        }
        for d in &c.damaged {
            tx.execute("UPDATE blobs SET damaged = 1 WHERE name = ?1", [d])?;
        }
        for p in &c.pieces {
            tx.execute(
                "INSERT INTO pieces (id, run, raw_len, zstd, segs, raw_sha) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    p.id,
                    p.run as i64,
                    p.raw_len as i64,
                    p.zstd,
                    serde_json::to_string(&p.segs)?,
                    p.raw_sha
                ],
            )?;
        }
        let v = &c.version;
        tx.execute(
            "INSERT INTO versions (version, created_at, files, bytes, object_name) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![v.version as i64, v.created_at, v.files as i64, v.bytes as i64, v.object_name],
        )?;
        {
            let mut st =
                tx.prepare("INSERT INTO files (version, path, rec) VALUES (?1, ?2, ?3)")?;
            for f in &c.files {
                st.execute(params![v.version as i64, f.path, serde_json::to_string(f)?])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn drop_version(&mut self, version: u64) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM files WHERE version = ?1", [version as i64])?;
        tx.execute("DELETE FROM versions WHERE version = ?1", [version as i64])?;
        tx.commit()?;
        Ok(())
    }

    pub fn delete_pieces(&mut self, ids: &[i64]) -> Result<()> {
        let tx = self.conn.transaction()?;
        for id in ids {
            tx.execute("DELETE FROM pieces WHERE id = ?1", [id])?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn delete_blob(&self, name: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM blobs WHERE name = ?1", [name])?;
        Ok(())
    }

    /// Forget runs that no longer have any blob.
    pub fn prune_runs(&self) -> Result<()> {
        self.conn.execute(
            "DELETE FROM runs WHERE run NOT IN (SELECT DISTINCT run FROM blobs)",
            [],
        )?;
        Ok(())
    }

    pub fn mark_damaged(&self, name: &str) -> Result<()> {
        self.conn
            .execute("UPDATE blobs SET damaged = 1 WHERE name = ?1", [name])?;
        Ok(())
    }

    /// Start over (a new backup key): everything recorded belongs to the old key.
    pub fn reset(&mut self) -> Result<()> {
        self.conn.execute_batch(
            "DELETE FROM files; DELETE FROM versions; DELETE FROM pieces; DELETE FROM blobs; DELETE FROM runs;",
        )?;
        Ok(())
    }
}
