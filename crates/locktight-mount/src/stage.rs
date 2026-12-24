//! The staging overlay: changes made through the mount that are not committed yet.
//!
//! The mount shows the vault's catalog with these rows laid over it. A row either stands for a
//! catalog node (its key is the node id: the node was renamed, moved, deleted, re-dated or had
//! its contents replaced) or for an item created on the mount (key from `OVERLAY_BASE` up).
//! Staged file contents live in `data/<key>` on the SSD. Every change is written to `stage.db`
//! before the NFS reply goes out, so staged work survives a crash or restart of LockTight.
//!
//! A crash of the whole Mac can still lose what was not on the disk for good. So a row whose
//! contents changed is marked first (`unsynced`), and the mark goes away once the contents and the
//! row are on the disk ([`Overlay::settled`]). When the overlay is opened, a marked row from before
//! the last start of the Mac, and any row whose contents are missing or too short, is *incomplete*:
//! it is shown as such, cannot be read, and is never uploaded, until the person keeps what is
//! there, discards the edit, or saves the file again. Only creating or truncating a file makes it
//! empty; missing contents never do.
//!
//! macOS clutter (`.DS_Store` and the like) is kept as local-only rows: Finder can read back what
//! it wrote, but it is never uploaded. So are the `._name` companion files in which macOS keeps
//! Finder tags and other extended attributes on network disks, but what they say about `name` is
//! saved with it (see `State::tag_changes`).

use crate::ino::OVERLAY_BASE;
use locktight_core::attrs::Attrs;
use locktight_core::{Error, Result};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::{BTreeMap, BTreeSet, HashMap};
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
    /// Files whose newest contents may not be on the disk for good yet.
    unsynced: BTreeSet<u64>,
    /// Files whose contents went missing, and why. Never uploaded.
    incomplete: BTreeMap<u64, String>,
    /// The lasting identity of the catalog items that rows stand for or sit in. An item's number
    /// alone can be given to another one after a purge.
    base_uid: HashMap<u64, i64>,
    /// Bumped on every change to any of this.
    generation: u64,
}

/// Why a file is incomplete, in words for the person.
pub const LOST_MISSING: &str = "its contents are no longer on this Mac";
pub const LOST_SHORT: &str = "part of its contents is no longer on this Mac";
pub const LOST_CRASH: &str = "the Mac stopped before the newest changes were safely on its disk";

/// Changes with every start of the Mac, but not when only LockTight restarts.
fn boot_id() -> String {
    #[cfg(target_os = "macos")]
    {
        let mut buf = [0u8; 64];
        let mut len = buf.len();
        // SAFETY: a NUL-terminated name, and a buffer with its length.
        let ok = unsafe {
            libc::sysctlbyname(
                c"kern.bootsessionuuid".as_ptr(),
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        } == 0;
        if ok {
            let s = &buf[..len.min(buf.len())];
            return String::from_utf8_lossy(s)
                .trim_end_matches('\0')
                .to_string();
        }
    }
    String::new()
}

impl Overlay {
    pub fn open(dir: &Path) -> Result<Overlay> {
        Self::open_since(dir, &boot_id())
    }

    /// [`Overlay::open`], with the identity of the Mac's current start (tests pretend a restart).
    #[doc(hidden)]
    pub fn open_since(dir: &Path, boot: &str) -> Result<Overlay> {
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
             CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS unsynced (key INTEGER PRIMARY KEY);
             CREATE TABLE IF NOT EXISTS incomplete (key INTEGER PRIMARY KEY, why TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS base_uid (key INTEGER PRIMARY KEY, uid INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS boot (id TEXT NOT NULL);",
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
            unsynced: BTreeSet::new(),
            incomplete: BTreeMap::new(),
            base_uid: HashMap::new(),
            generation: 0,
        };
        {
            let mut st = ov.db.prepare("SELECT key FROM unsynced")?;
            ov.unsynced = st
                .query_map([], |r| Ok(r.get::<_, i64>(0)? as u64))?
                .collect::<rusqlite::Result<_>>()?;
            let mut st = ov.db.prepare("SELECT key, why FROM incomplete")?;
            ov.incomplete = st
                .query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let mut st = ov.db.prepare("SELECT key, uid FROM base_uid")?;
            ov.base_uid = st
                .query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
        }
        // Without a recorded start, the folder comes from a version that did not keep track.
        let last_boot: Option<String> = ov
            .db
            .query_row("SELECT id FROM boot", [], |r| r.get(0))
            .optional()?;
        let restarted = last_boot.as_deref().is_some_and(|b| b != boot);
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
        let mut lost = Vec::new();
        for mut r in loaded {
            if r.staged && !r.deleted && !ov.incomplete.contains_key(&r.key) {
                // Only the size is taken from the disk, and only for a file that was being written
                // when LockTight ended (sizes are recorded a little later, see `touch`).
                let unsynced = ov.unsynced.contains(&r.key);
                match std::fs::symlink_metadata(ov.data_path(r.key)) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        lost.push((r.key, LOST_MISSING.to_string()));
                    }
                    Err(e) => lost.push((r.key, format!("its contents cannot be read ({e})"))),
                    Ok(_) if unsynced && restarted => lost.push((r.key, LOST_CRASH.into())),
                    Ok(m) if m.len() < r.size && !unsynced => {
                        lost.push((r.key, LOST_SHORT.into()));
                    }
                    Ok(m) => r.size = m.len(),
                }
            }
            ov.next = ov.next.max(r.key + 1);
            ov.clock = ov.clock.max(r.version);
            ov.index(&r);
            ov.rows.insert(r.key, r);
        }
        for (key, why) in lost {
            if ov.rows[&key].local_only {
                // Finder's own files (and tags, which are made again from the vault).
                ov.remove(key, false)?;
            } else {
                tracing::warn!("a staged file is incomplete: {why}");
                ov.set_incomplete(key, why)?;
            }
        }
        if last_boot.as_deref() != Some(boot) {
            ov.db.execute_batch("BEGIN; DELETE FROM boot;")?;
            ov.db.execute("INSERT INTO boot (id) VALUES (?1)", [boot])?;
            ov.db.execute_batch("COMMIT")?;
        }
        Ok(ov)
    }

    /// Files whose contents went missing, and why.
    pub fn incomplete(&self) -> &BTreeMap<u64, String> {
        &self.incomplete
    }

    pub fn set_incomplete(&mut self, key: u64, why: String) -> Result<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO incomplete (key, why) VALUES (?1, ?2)",
            params![key as i64, why],
        )?;
        self.incomplete.insert(key, why);
        self.generation += 1;
        Ok(())
    }

    /// The file's contents were replaced as a whole, or the person keeps what is there.
    pub fn clear_incomplete(&mut self, key: u64) -> Result<()> {
        if self.incomplete.remove(&key).is_some() {
            self.db
                .execute("DELETE FROM incomplete WHERE key = ?1", [key as i64])?;
            self.generation += 1;
        }
        Ok(())
    }

    /// Look at every staged file on the disk, and mark those whose contents went missing while
    /// LockTight was running. Don't call it while a write is under way.
    pub fn check_contents(&mut self) -> Result<()> {
        let mut lost = Vec::new();
        for r in self.rows.values() {
            if !r.staged || r.deleted || self.incomplete.contains_key(&r.key) {
                continue;
            }
            match std::fs::symlink_metadata(self.data_path(r.key)) {
                Ok(m) if m.len() >= r.size => {}
                Ok(_) => lost.push((r.key, r.local_only, LOST_SHORT.to_string())),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    lost.push((r.key, r.local_only, LOST_MISSING.to_string()))
                }
                Err(e) => lost.push((
                    r.key,
                    r.local_only,
                    format!("its contents cannot be read ({e})"),
                )),
            }
        }
        for (key, local_only, why) in lost {
            if local_only {
                self.remove(key, false)?;
            } else {
                self.set_incomplete(key, why)?;
            }
        }
        Ok(())
    }

    /// Call it before a file's contents change: until they are on the disk for good, a crash of
    /// the Mac makes the file incomplete.
    pub fn will_change(&mut self, key: u64) -> Result<()> {
        if self.unsynced.insert(key)
            && let Err(e) = self.db.execute(
                "INSERT OR IGNORE INTO unsynced (key) VALUES (?1)",
                [key as i64],
            )
        {
            self.unsynced.remove(&key);
            return Err(e.into());
        }
        Ok(())
    }

    /// Files with contents that are not known to be on the disk for good.
    pub fn unsynced(&self) -> &BTreeSet<u64> {
        &self.unsynced
    }

    /// The contents of these files, as of the given versions, are on their way to the disk
    /// (`fsync`): record that together with the rows, and wait until all of it is there for good.
    /// A file that changed again keeps its mark.
    pub fn settled(&mut self, files: &[(u64, u64)]) -> Result<()> {
        // Off again below: only here must a reply wait for the disk.
        self.db
            .execute_batch("PRAGMA synchronous=FULL; PRAGMA fullfsync=1; BEGIN IMMEDIATE")?;
        let r = (|| -> Result<Vec<u64>> {
            let mut done = Vec::new();
            for (key, version) in files {
                let Some(row) = self.rows.get(key) else {
                    self.db
                        .execute("DELETE FROM unsynced WHERE key = ?1", [*key as i64])?;
                    done.push(*key);
                    continue;
                };
                self.persist(row)?;
                if row.version == *version {
                    self.db
                        .execute("DELETE FROM unsynced WHERE key = ?1", [*key as i64])?;
                    done.push(*key);
                }
            }
            // At least one row is written, so that the commit reaches the disk.
            self.db.execute(
                "INSERT OR REPLACE INTO meta (k, v) VALUES ('settled', ?1)",
                [self.clock as i64],
            )?;
            Ok(done)
        })();
        let end = if r.is_ok() { "COMMIT" } else { "ROLLBACK" };
        let committed = self.db.execute_batch(end);
        self.db
            .execute_batch("PRAGMA synchronous=NORMAL; PRAGMA fullfsync=0")?;
        let done = r?;
        committed?;
        for k in done {
            self.unsynced.remove(&k);
            self.dirty.remove(&k);
        }
        Ok(())
    }

    /// The lasting identity of catalog item `key` when a row last referred to it, if known.
    pub fn base_uid(&self, key: u64) -> Option<i64> {
        self.base_uid.get(&key).copied()
    }

    /// Catalog items that a row stands for, sits in, or removes the tags of.
    pub fn referenced(&self) -> BTreeSet<u64> {
        let rows = self.rows.values().flat_map(|r| [r.key, r.parent]);
        rows.chain(self.cleared.iter().copied())
            .filter(|k| *k < OVERLAY_BASE)
            .collect()
    }

    /// Forget identities that nothing refers to any more.
    pub fn prune_base_uids(&mut self) -> Result<()> {
        let used = self.referenced();
        let old: Vec<u64> = self
            .base_uid
            .keys()
            .copied()
            .filter(|k| !used.contains(k))
            .collect();
        for k in old {
            self.set_base_uid(k, None)?;
        }
        Ok(())
    }

    pub fn set_base_uid(&mut self, key: u64, uid: Option<i64>) -> Result<()> {
        if self.base_uid(key) == uid {
            return Ok(());
        }
        match uid {
            Some(u) => {
                self.db.execute(
                    "INSERT OR REPLACE INTO base_uid (key, uid) VALUES (?1, ?2)",
                    params![key as i64, u],
                )?;
                self.base_uid.insert(key, u);
            }
            None => {
                self.db
                    .execute("DELETE FROM base_uid WHERE key = ?1", [key as i64])?;
                self.base_uid.remove(&key);
            }
        }
        Ok(())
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
        self.clear_incomplete(key)?;
        if self.unsynced.remove(&key) {
            self.db
                .execute("DELETE FROM unsynced WHERE key = ?1", [key as i64])?;
        }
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
        let why = self.incomplete.get(&old).cloned();
        let Some(mut r) = self.remove(old, true)? else {
            return Ok(());
        };
        if r.staged {
            self.will_change(new)?;
            match std::fs::rename(self.data_path(old), self.data_path(new)) {
                Ok(()) => {}
                // An incomplete file may have nothing left to rename.
                Err(e) if why.is_some() && e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        r.key = new;
        self.store(r, false)?;
        if let Some(why) = why {
            self.set_incomplete(new, why)?;
        }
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

    /// A staged file with contents, as the mount makes it.
    fn staged(ov: &mut Overlay, name: &str, data: &[u8]) -> u64 {
        let k = ov.new_key().unwrap();
        ov.will_change(k).unwrap();
        std::fs::write(ov.data_path(k), data).unwrap();
        let mut r = row(k, 1, name);
        r.staged = true;
        r.size = data.len() as u64;
        ov.put(r).unwrap();
        k
    }

    fn settle(ov: &mut Overlay, k: u64) {
        let v = ov.get(k).unwrap().version;
        ov.settled(&[(k, v)]).unwrap();
    }

    #[test]
    fn missing_contents_never_become_an_empty_file() {
        let d = tempfile::tempdir().unwrap();
        let mut ov = Overlay::open_since(d.path(), "a").unwrap();
        let gone = staged(&mut ov, "gone", b"seven b");
        let short = staged(&mut ov, "short", b"seven b");
        let empty = staged(&mut ov, "empty", b"");
        let fine = staged(&mut ov, "fine", b"fine");
        let clutter = staged(&mut ov, ".DS_Store", b"x");
        let mut r = ov.get(clutter).unwrap().clone();
        r.local_only = true;
        ov.put(r).unwrap();
        for k in [gone, short, empty, fine, clutter] {
            settle(&mut ov, k);
        }
        assert!(ov.unsynced().is_empty());
        let files = [gone, short, clutter].map(|k| ov.data_path(k));
        drop(ov);
        std::fs::remove_file(&files[0]).unwrap();
        std::fs::write(&files[1], b"sev").unwrap();
        std::fs::remove_file(&files[2]).unwrap();
        // The same after another restart: the state is remembered.
        for _ in 0..2 {
            let ov = Overlay::open_since(d.path(), "a").unwrap();
            assert_eq!(ov.incomplete().get(&gone).unwrap(), LOST_MISSING);
            assert_eq!(ov.incomplete().get(&short).unwrap(), LOST_SHORT);
            assert_eq!(ov.incomplete().len(), 2);
            assert!(!files[0].exists(), "nothing is made up");
            assert_eq!(ov.get(gone).unwrap().size, 7, "its size is still known");
            assert_eq!(ov.get(empty).unwrap().size, 0);
            assert!(
                ov.get(clutter).is_none(),
                "Finder's own files do not matter"
            );
        }
    }

    #[test]
    fn a_crash_of_the_mac_is_told_from_a_crash_of_locktight() {
        let d = tempfile::tempdir().unwrap();
        let mut ov = Overlay::open_since(d.path(), "a").unwrap();
        let safe = staged(&mut ov, "safe", b"on disk");
        settle(&mut ov, safe);
        let fresh = staged(&mut ov, "fresh", b"written");
        // Written further, and the size not recorded yet.
        std::fs::write(ov.data_path(fresh), b"written more").unwrap();
        drop(ov);
        // LockTight alone ended: the disk has everything.
        let ov = Overlay::open_since(d.path(), "a").unwrap();
        assert!(ov.incomplete().is_empty());
        assert_eq!(ov.get(fresh).unwrap().size, 12);
        drop(ov);
        // The Mac went down before the contents were safe.
        let ov = Overlay::open_since(d.path(), "b").unwrap();
        assert_eq!(ov.incomplete().get(&fresh).unwrap(), LOST_CRASH);
        assert!(!ov.incomplete().contains_key(&safe));
    }

    #[test]
    fn a_change_during_the_sync_keeps_the_mark() {
        let d = tempfile::tempdir().unwrap();
        let mut ov = Overlay::open_since(d.path(), "a").unwrap();
        let k = staged(&mut ov, "f", b"one");
        let before = ov.get(k).unwrap().version;
        std::fs::write(ov.data_path(k), b"one two").unwrap();
        ov.touch(k, 7, (5, 5));
        ov.settled(&[(k, before)]).unwrap();
        assert!(ov.unsynced().contains(&k));
        settle(&mut ov, k);
        assert!(ov.unsynced().is_empty());
        // Keys and the state move together.
        ov.set_incomplete(k, "why".into()).unwrap();
        ov.rekey(k, 9).unwrap();
        assert_eq!(ov.incomplete().get(&9).unwrap(), "why");
        ov.remove(9, false).unwrap();
        assert!(ov.incomplete().is_empty());
    }
}
