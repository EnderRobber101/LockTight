//! The Mac's index of what each backup version holds (`index.db`). It lets a run upload only new
//! or changed files and find which blobs are still needed, without ever downloading or opening
//! a backup. It holds paths, sizes and SHA-512s, but no key that can decrypt anything.
//!
//! Each version goes on from this record, and the Mac cannot open a version to compare. So the
//! record has a checksum and a second copy (see [`checked_db`]).

use crate::attrs::Attrs;
use crate::checked_db;
use crate::error::Result;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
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

/// Which file on this Mac was read for the newest version, and when anything about it last changed.
/// No program can set the change time, so a file that still has all three has the contents it had.
/// Kept on this Mac only: it means nothing anywhere else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    pub dev: u64,
    pub ino: u64,
    pub ctime_ns: i64,
}

impl Seen {
    pub fn of(m: &std::fs::Metadata) -> Seen {
        use std::os::unix::fs::MetadataExt;
        Seen {
            dev: m.dev(),
            ino: m.ino(),
            ctime_ns: m.ctime() * 1_000_000_000 + m.ctime_nsec(),
        }
    }

    /// Whether a later change must show in the change time. Some disks keep whole seconds only,
    /// so what was changed just now can change again without a trace.
    pub fn is_telling(&self, now_ns: i64) -> bool {
        self.ctime_ns % 1_000_000 != 0 || now_ns - self.ctime_ns > 3_000_000_000
    }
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
CREATE TABLE IF NOT EXISTS about (version INTEGER PRIMARY KEY, roots TEXT NOT NULL, unread TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS seen (path TEXT PRIMARY KEY, version INTEGER NOT NULL, dev INTEGER NOT NULL,
    ino INTEGER NOT NULL, ctime_ns INTEGER NOT NULL);
";

const TABLES: &checked_db::Tables = &[
    ("runs", "run"),
    ("blobs", "name"),
    ("pieces", "id"),
    ("versions", "version"),
    ("files", "version, path"),
    ("about", "version"),
    ("seen", "path"),
    ("meta", "key"),
];

/// Where a version's files came from, and what could not be read for it. A version made by an older
/// LockTight has no such record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct About {
    /// Top-level name in the backup → the folder on this Mac.
    pub roots: BTreeMap<String, String>,
    pub unread: Vec<super::coverage::Unread>,
}

/// Everything one successful run adds, committed in one transaction.
pub struct RunCommit {
    pub run: u64,
    pub envelope: Vec<u8>,
    pub blobs: Vec<BlobRec>,
    pub pieces: Vec<PieceRec>,
    pub version: VersionRow,
    pub files: Vec<FileRec>,
    /// By path; only for files whose recorded contents were read from exactly that state.
    pub seen: Vec<(String, Seen)>,
    pub damaged: Vec<String>,
    pub about: About,
}

impl IndexDb {
    pub fn open(path: &Path) -> Result<Self> {
        let open = || {
            let conn = Connection::open(path)?;
            // A new version is on the disk for certain before anything older is deleted from the
            // backup, also if the power fails in between.
            conn.execute_batch(
                "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA fullfsync=1; PRAGMA checkpoint_fullfsync=1;",
            )?;
            checked_db::prepare(&conn, SCHEMA, TABLES)?;
            Ok(IndexDb { conn })
        };
        checked_db::opened(path, open())
    }

    /// One that is not kept.
    pub fn in_memory() -> Result<Self> {
        IndexDb::open(Path::new(":memory:"))
    }

    fn meta(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    /// Whether this record is about the backup `id`, and can be read as far as the status shows it.
    pub fn serves(&self, id: &str) -> bool {
        let shown = || -> Result<()> {
            if let Some(v) = self.versions()?.last() {
                self.about(v.version)?;
            }
            self.blobs()?;
            Ok(())
        };
        self.meta("backup_id")
            .is_ok_and(|of| of.as_deref() == Some(id))
            && shown().is_ok()
    }

    /// Make sure that this record is about the backup `id`. It is not if the power failed right
    /// after a new key was saved: then the record is still the earlier key's.
    pub fn belongs_to(&mut self, id: &str) -> Result<()> {
        match self.meta("backup_id")? {
            Some(of) if of == id => Ok(()),
            Some(_) => self.begin(id),
            None => self.name_it(id), // new, or made by an older LockTight
        }
    }

    // ------------------------------------------------------------------------------- checksum

    /// What is wrong with this record, if anything is. One without a checksum was cut off in the
    /// middle of a run, or is from an older LockTight: then all of it must be readable at least.
    pub fn damage(&self) -> Result<Option<String>> {
        let read = || -> Result<Option<String>> {
            if !checked_db::is_settled(&self.conn)? {
                for v in self.versions()? {
                    self.files(v.version)?;
                    self.about(v.version)?;
                }
                self.pieces()?;
                self.blobs()?;
                self.run_envelopes()?;
            }
            Ok(None)
        };
        match checked_db::damage(&self.conn, TABLES)? {
            None => checked_db::or_damage(read()),
            found => Ok(found),
        }
    }

    /// Is this record an earlier state than the one `copy` was made from?
    pub fn is_behind(&self, copy: &Path) -> Result<bool> {
        checked_db::is_behind(&self.conn, copy, TABLES)
    }

    /// Note that everything in it is as it should be, and keep a second copy in the file `copy`.
    pub fn settle(&self, copy: &Path) -> Result<()> {
        checked_db::settle(&self.conn, TABLES, copy)
    }

    /// The second copy at `path`, if all of it is as [`IndexDb::settle`] left it.
    pub fn second_copy(path: &Path) -> Result<Option<Self>> {
        Ok(checked_db::second_copy(path, TABLES)?.map(|conn| IndexDb { conn }))
    }

    /// Start over for the backup `id` (a new backup key, or an empty place): nothing recorded is
    /// there.
    pub fn begin(&mut self, id: &str) -> Result<()> {
        self.conn.execute_batch(
            "BEGIN; DELETE FROM files; DELETE FROM versions; DELETE FROM pieces; DELETE FROM blobs; DELETE FROM runs; DELETE FROM seen; DELETE FROM about; COMMIT;",
        )?;
        self.name_it(id)
    }

    fn name_it(&self, id: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('backup_id', ?1)",
            [id],
        )?;
        Ok(())
    }

    /// A copy of the whole record in a new file.
    pub fn copy_to(&self, path: &Path) -> Result<()> {
        checked_db::copy_to(&self.conn, path)
    }

    pub fn about(&self, version: u64) -> Result<Option<About>> {
        let row: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT roots, unread FROM about WHERE version = ?1",
                [version as i64],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        row.map(|(roots, unread)| {
            Ok(About {
                roots: serde_json::from_str(&roots)?,
                unread: serde_json::from_str(&unread)?,
            })
        })
        .transpose()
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

    /// What was noted about the files of `version`. Empty for a version made by an older LockTight.
    pub fn seen(&self, version: u64) -> Result<HashMap<String, Seen>> {
        let mut st = self
            .conn
            .prepare("SELECT path, dev, ino, ctime_ns FROM seen WHERE version = ?1")?;
        let rows = st.query_map([version as i64], |r| {
            Ok((
                r.get(0)?,
                Seen {
                    dev: r.get::<_, i64>(1)? as u64,
                    ino: r.get::<_, i64>(2)? as u64,
                    ctime_ns: r.get(3)?,
                },
            ))
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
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
        tx.execute(
            "INSERT INTO about (version, roots, unread) VALUES (?1, ?2, ?3)",
            params![
                v.version as i64,
                serde_json::to_string(&c.about.roots)?,
                serde_json::to_string(&c.about.unread)?
            ],
        )?;
        {
            let mut st =
                tx.prepare("INSERT INTO files (version, path, rec) VALUES (?1, ?2, ?3)")?;
            for f in &c.files {
                st.execute(params![v.version as i64, f.path, serde_json::to_string(f)?])?;
            }
            // Only the newest version is compared with this Mac.
            tx.execute("DELETE FROM seen", [])?;
            let mut st = tx.prepare(
                "INSERT INTO seen (path, version, dev, ino, ctime_ns) VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for (path, s) in &c.seen {
                st.execute(params![
                    path,
                    v.version as i64,
                    s.dev as i64,
                    s.ino as i64,
                    s.ctime_ns
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn drop_version(&mut self, version: u64) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM files WHERE version = ?1", [version as i64])?;
        tx.execute("DELETE FROM versions WHERE version = ?1", [version as i64])?;
        tx.execute("DELETE FROM about WHERE version = ?1", [version as i64])?;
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

    /// The objects' ids in the place where the backup is now.
    pub fn set_object_ids(&mut self, ids: &HashMap<&str, &str>) -> Result<()> {
        let tx = self.conn.transaction()?;
        for (name, id) in ids {
            tx.execute(
                "UPDATE blobs SET object_id = ?2 WHERE name = ?1",
                [name, id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
}
