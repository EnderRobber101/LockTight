//! The staging overlay: changes made through the mount that are not committed yet.
//!
//! The mount shows the vault's catalog with these rows laid over it. A row either stands for a
//! catalog node (its key is the node id: the node was renamed, moved, deleted, re-dated or had
//! its contents replaced) or for an item created on the mount (key from `OVERLAY_BASE` up).
//! Staged file contents live in `data/<key>` on the SSD. Every change is written to `stage.db`
//! before the NFS reply goes out, so staged work survives a crash or restart.
//!
//! macOS clutter (`.DS_Store` and the like) is kept as local-only rows: Finder can read back what
//! it wrote, but it is never uploaded. So are the `._name` companion files in which macOS keeps
//! Finder tags and other extended attributes on network disks, but what they say about `name` is
//! saved with it (see `State::tag_changes`).

use crate::ino::OVERLAY_BASE;
use locktight_core::attrs::Attrs;
use locktight_core::{Error, Result};
use rusqlite::{Connection, params};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
}

impl Kind {
    fn code(self) -> i64 {
        match self {
            Kind::File => 1,
            Kind::Dir => 2,
            Kind::Symlink => 3,
        }
    }
    fn from_code(c: i64) -> Kind {
        match c {
            2 => Kind::Dir,
            3 => Kind::Symlink,
            _ => Kind::File,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    /// Catalog node id (< `OVERLAY_BASE`) or an id for an item created on the mount.
    pub key: u64,
    /// Key of the parent folder.
    pub parent: u64,
    pub name: String,
    pub kind: Kind,
    pub size: u64,
    pub mode: u32,
    /// Modification time (seconds, nanoseconds).
    pub mtime: (i64, u32),
    pub target: Option<String>,
    /// File contents are in `data/<key>` (otherwise they are the catalog node's).
    pub staged: bool,
    pub deleted: bool,
    /// macOS clutter: shown on the mount, never committed.
    pub local_only: bool,
    /// Bumped on every change (a commit clears only rows it saw unchanged).
    pub version: u64,
}

impl Row {
    pub fn is_base(&self) -> bool {
        self.key < OVERLAY_BASE
    }
}

pub struct Overlay {
    dir: PathBuf,
    db: Connection,
    rows: HashMap<u64, Row>,
    by_name: HashMap<(u64, String), u64>,
    kids: HashMap<u64, BTreeSet<u64>>,
    next: u64,
    clock: u64,
    dirty: std::collections::HashSet<u64>,
    /// Catalog items whose tags were all removed on the mount.
    cleared: BTreeSet<u64>,
    /// For each companion file, what the vault said about its item when the two were last
    /// compared. A companion that still says this was not changed on this Mac.
    tag_base: HashMap<u64, Attrs>,
    /// Bumped on every change to any of this.
    generation: u64,
}

impl Overlay {
    pub fn open(dir: &Path) -> Result<Overlay> {
        std::fs::create_dir_all(dir.join("data"))?;
        let db = Connection::open(dir.join("stage.db"))?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS rows (
                 key INTEGER PRIMARY KEY, parent INTEGER NOT NULL, name TEXT NOT NULL,
                 kind INTEGER NOT NULL, size INTEGER NOT NULL, mode INTEGER NOT NULL,
                 mtime_s INTEGER NOT NULL, mtime_ns INTEGER NOT NULL, target TEXT,
                 staged INTEGER NOT NULL, deleted INTEGER NOT NULL, local_only INTEGER NOT NULL,
                 version INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS cleared (key INTEGER PRIMARY KEY);
             CREATE TABLE IF NOT EXISTS tag_base (key INTEGER PRIMARY KEY, attrs TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL);",
        )?;
        let mut ov = Overlay {
            dir: dir.to_path_buf(),
            db,
            rows: HashMap::new(),
            by_name: HashMap::new(),
            kids: HashMap::new(),
            next: OVERLAY_BASE + 1,
            clock: 0,
            dirty: Default::default(),
            cleared: BTreeSet::new(),
            tag_base: HashMap::new(),
            generation: 0,
        };
        ov.cleared = {
            let mut st = ov.db.prepare("SELECT key FROM cleared")?;
            st.query_map([], |r| Ok(r.get::<_, i64>(0)? as u64))?
                .collect::<rusqlite::Result<_>>()?
        };
        ov.tag_base = {
            let mut st = ov.db.prepare("SELECT key, attrs FROM tag_base")?;
            let rows = st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
            let mut out = HashMap::new();
            for r in rows {
                let (k, a) = r?;
                out.insert(k as u64, serde_json::from_str(&a)?);
            }
            out
        };
        let loaded: Vec<Row> = {
            let mut st = ov.db.prepare(
                "SELECT key, parent, name, kind, size, mode, mtime_s, mtime_ns, target, staged,
                        deleted, local_only, version FROM rows",
            )?;
            st.query_map([], |r| {
                Ok(Row {
                    key: r.get::<_, i64>(0)? as u64,
                    parent: r.get::<_, i64>(1)? as u64,
                    name: r.get(2)?,
                    kind: Kind::from_code(r.get(3)?),
                    size: r.get::<_, i64>(4)? as u64,
                    mode: r.get::<_, i64>(5)? as u32,
                    mtime: (r.get(6)?, r.get::<_, i64>(7)? as u32),
                    target: r.get(8)?,
                    staged: r.get::<_, i64>(9)? != 0,
                    deleted: r.get::<_, i64>(10)? != 0,
                    local_only: r.get::<_, i64>(11)? != 0,
                    version: r.get::<_, i64>(12)? as u64,
                })
            })?
            .collect::<rusqlite::Result<_>>()?
        };
        let meta = |k: &str| -> Result<u64> {
            Ok(ov
                .db
                .query_row("SELECT v FROM meta WHERE k = ?1", [k], |r| {
                    r.get::<_, i64>(0)
                })
                .map(|v| v as u64)
                .unwrap_or(0))
        };
        ov.next = meta("next")?.max(OVERLAY_BASE + 1);
        ov.clock = meta("clock")?;
        for mut r in loaded {
            if r.staged {
                // Sizes are persisted lazily (see `touch`): the data file is the truth.
                match std::fs::metadata(ov.data_path(r.key)) {
                    Ok(m) => r.size = m.len(),
                    Err(_) => {
                        std::fs::File::create(ov.data_path(r.key))?;
                        r.size = 0;
                    }
                }
            }
            ov.next = ov.next.max(r.key + 1);
            ov.clock = ov.clock.max(r.version);
            ov.index(&r);
            ov.rows.insert(r.key, r);
        }
        Ok(ov)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn data_path(&self, key: u64) -> PathBuf {
        self.dir.join("data").join(key.to_string())
    }

    pub fn get(&self, key: u64) -> Option<&Row> {
        self.rows.get(&key)
    }

    /// The live row named `name` in folder `parent`.
    pub fn live(&self, parent: u64, name: &str) -> Option<&Row> {
        self.by_name
            .get(&(parent, name.to_string()))
            .and_then(|k| self.rows.get(k))
    }

    /// Live rows in folder `parent`.
    pub fn kids(&self, parent: u64) -> Vec<&Row> {
        self.kids
            .get(&parent)
            .map(|s| s.iter().filter_map(|k| self.rows.get(k)).collect())
            .unwrap_or_default()
    }

    pub fn rows(&self) -> impl Iterator<Item = &Row> {
        self.rows.values()
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Changes whenever anything staged does.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Catalog items whose tags were all removed on the mount.
    pub fn cleared(&self) -> &BTreeSet<u64> {
        &self.cleared
    }

    pub fn set_cleared(&mut self, key: u64, on: bool) -> Result<()> {
        if on == self.cleared.contains(&key) {
            return Ok(());
        }
        self.generation += 1;
        if on {
            self.db.execute(
                "INSERT OR REPLACE INTO cleared (key) VALUES (?1)",
                [key as i64],
            )?;
            self.cleared.insert(key);
        } else {
            self.db
                .execute("DELETE FROM cleared WHERE key = ?1", [key as i64])?;
            self.cleared.remove(&key);
        }
        Ok(())
    }

    /// What the vault said about a companion file's item when the two were last compared.
    pub fn tag_base(&self, key: u64) -> Attrs {
        self.tag_base.get(&key).cloned().unwrap_or_default()
    }

    pub fn set_tag_base(&mut self, key: u64, attrs: &Attrs) -> Result<()> {
        if self.tag_base(key) == *attrs {
            return Ok(());
        }
        if attrs.is_empty() {
            self.db
                .execute("DELETE FROM tag_base WHERE key = ?1", [key as i64])?;
            self.tag_base.remove(&key);
        } else {
            self.db.execute(
                "INSERT OR REPLACE INTO tag_base (key, attrs) VALUES (?1, ?2)",
                params![key as i64, serde_json::to_string(attrs)?],
            )?;
            self.tag_base.insert(key, attrs.clone());
        }
        Ok(())
    }

    /// A fresh key for an item created on the mount.
    pub fn new_key(&mut self) -> Result<u64> {
        let k = self.next;
        self.next += 1;
        self.db.execute(
            "INSERT OR REPLACE INTO meta (k, v) VALUES ('next', ?1)",
            [self.next as i64],
        )?;
        Ok(k)
    }

    fn index(&mut self, r: &Row) {
        if !r.deleted {
            self.by_name.insert((r.parent, r.name.clone()), r.key);
            self.kids.entry(r.parent).or_default().insert(r.key);
        }
    }

    fn unindex(&mut self, r: &Row) {
        if !r.deleted {
            if self.by_name.get(&(r.parent, r.name.clone())) == Some(&r.key) {
                self.by_name.remove(&(r.parent, r.name.clone()));
            }
            if let Some(s) = self.kids.get_mut(&r.parent) {
                s.remove(&r.key);
                if s.is_empty() {
                    self.kids.remove(&r.parent);
                }
            }
        }
    }

    /// Insert or replace a row (bumping its version) and persist it.
    pub fn put(&mut self, row: Row) -> Result<u64> {
        self.store(row, true)
    }

    /// Like `put`, but `bump = false` keeps the version (bookkeeping after a commit, which must
    /// not look like a user's change).
    fn store(&mut self, mut row: Row, bump: bool) -> Result<u64> {
        if !row.deleted
            && let Some(&other) = self.by_name.get(&(row.parent, row.name.clone()))
            && other != row.key
        {
            return Err(Error::Exists(row.name.clone()));
        }
        if bump {
            self.clock += 1;
            row.version = self.clock;
        }
        self.persist(&row)?;
        self.generation += 1;
        self.dirty.remove(&row.key);
        if let Some(old) = self.rows.remove(&row.key) {
            self.unindex(&old);
        }
        self.index(&row);
        let v = row.version;
        self.rows.insert(row.key, row);
        Ok(v)
    }

    /// Record a write: new size and time, in memory only (persisted by `flush`; after a crash
    /// the data file's length is used). Bumps the version so a running commit keeps the row.
    pub fn touch(&mut self, key: u64, size: u64, mtime: (i64, u32)) {
        if let Some(r) = self.rows.get_mut(&key) {
            self.clock += 1;
            self.generation += 1;
            r.size = size;
            r.mtime = mtime;
            r.version = self.clock;
            self.dirty.insert(key);
        }
    }

    /// Persist rows changed by `touch`.
    pub fn flush(&mut self) -> Result<()> {
        let keys: Vec<u64> = self.dirty.drain().collect();
        for k in keys {
            if let Some(r) = self.rows.get(&k).cloned() {
                self.persist(&r)?;
            }
        }
        Ok(())
    }

    fn persist(&self, row: &Row) -> Result<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO rows (key, parent, name, kind, size, mode, mtime_s, mtime_ns,
                 target, staged, deleted, local_only, version)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                row.key as i64,
                row.parent as i64,
                row.name,
                row.kind.code(),
                row.size as i64,
                row.mode as i64,
                row.mtime.0,
                row.mtime.1 as i64,
                row.target,
                row.staged as i64,
                row.deleted as i64,
                row.local_only as i64,
                row.version as i64
            ],
        )?;
        self.db.execute(
            "INSERT OR REPLACE INTO meta (k, v) VALUES ('clock', ?1)",
            [self.clock as i64],
        )?;
        Ok(())
    }

    /// Drop a row (and its staged data, unless `keep_data`).
    pub fn remove(&mut self, key: u64, keep_data: bool) -> Result<Option<Row>> {
        self.db
            .execute("DELETE FROM rows WHERE key = ?1", [key as i64])?;
        self.set_tag_base(key, &Attrs::default())?;
        self.generation += 1;
        let old = self.rows.remove(&key);
        self.dirty.remove(&key);
        if let Some(r) = &old {
            self.unindex(r);
            if r.staged && !keep_data {
                let _ = std::fs::remove_file(self.data_path(key));
            }
        }
        Ok(old)
    }

    /// Give a row a new key (after a commit turned it into catalog node `new`).
    pub fn rekey(&mut self, old: u64, new: u64) -> Result<()> {
        if old == new {
            return Ok(());
        }
        let Some(mut r) = self.remove(old, true)? else {
            return Ok(());
        };
        if r.staged {
            std::fs::rename(self.data_path(old), self.data_path(new))?;
        }
        r.key = new;
        self.store(r, false)?;
        self.reparent(old, new)
    }

    /// Point rows whose parent is `old` at `new`.
    pub fn reparent(&mut self, old: u64, new: u64) -> Result<()> {
        let keys: Vec<u64> = self
            .rows
            .values()
            .filter(|r| r.parent == old)
            .map(|r| r.key)
            .collect();
        for k in keys {
            let mut r = self.rows[&k].clone();
            r.parent = new;
            self.store(r, false)?;
        }
        Ok(())
    }

    /// Bytes of staged file data.
    pub fn staged_bytes(&self) -> u64 {
        self.rows
            .values()
            .filter(|r| r.staged && !r.deleted)
            .map(|r| r.size)
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(key: u64, parent: u64, name: &str) -> Row {
        Row {
            key,
            parent,
            name: name.into(),
            kind: Kind::File,
            size: 0,
            mode: 0o644,
            mtime: (1, 2),
            target: None,
            staged: false,
            deleted: false,
            local_only: false,
            version: 0,
        }
    }

    #[test]
    fn rows_persist_and_names_stay_unique() {
        let d = tempfile::tempdir().unwrap();
        let mut ov = Overlay::open(d.path()).unwrap();
        let k = ov.new_key().unwrap();
        ov.put(row(k, 1, "a")).unwrap();
        assert!(ov.put(row(7, 1, "a")).is_err(), "name taken");
        let mut del = row(7, 1, "a");
        del.deleted = true;
        ov.put(del).unwrap(); // a deleted row does not take the name
        assert_eq!(ov.live(1, "a").unwrap().key, k);
        assert_eq!(ov.kids(1).len(), 1);
        drop(ov);
        let mut ov = Overlay::open(d.path()).unwrap();
        assert_eq!(ov.len(), 2);
        assert!(ov.new_key().unwrap() > k);
        ov.rekey(k, 42).unwrap();
        assert_eq!(ov.live(1, "a").unwrap().key, 42);
        ov.remove(42, false).unwrap();
        assert!(ov.live(1, "a").is_none());
    }
}
