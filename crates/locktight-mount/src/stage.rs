//! The staging overlay: changes made through the mount that are not committed yet.
//!
//! The mount shows the vault's catalog with these rows laid over it. A row either stands for a
//! catalog node (its key is the node id: the node was renamed, moved, deleted, re-dated or had
//! its contents replaced) or for an item created on the mount (key from `OVERLAY_BASE` up).
//! Staged file contents live in `data/<key>` on the SSD. Every change is written to `stage.db`
//! before the NFS reply goes out, so staged work survives a crash or restart of LockTight.
//!
//! A crash can still lose what was not on the disk for good. So a row whose contents changed is
//! marked first (`unsynced`), and the mark goes away once the contents and the row are on the disk
//! ([`Overlay::settled`]). A row without the mark therefore says exactly how long its contents are.
//! When the overlay is opened, whatever does not agree with that is *held*: a row that still has
//! the mark (LockTight or the Mac stopped in the middle), and one whose contents are missing or
//! have another length. It is shown as incomplete, cannot be read, and is never uploaded, until
//! the person keeps what is there, discards the edit, or saves the file again. An empty file is
//! one that was emptied and settled; missing contents never make one.
//!
//! Rows made by a version that kept no identities are held too ([`HELD_UPGRADE`], see
//! `State::hold_unproven`). Their contents are fine and can be read. What is in a held folder is
//! held with it.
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
use std::time::{Duration, Instant};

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
    /// Those of them that were safe, and have the mark only because they got another number.
    renumbered: BTreeSet<u64>,
    /// How much had been written to `stage.db` when all of it was last on the disk for good.
    durable: u64,
    /// Files that were written to and that LockTight has not seen closed since (see `writers`).
    /// Being on the disk for good, also because the app asked for that, says nothing about it.
    unsaved: BTreeSet<u64>,
    /// When a file's contents last changed on the mount, and a number that goes up each time.
    wrote: HashMap<u64, (u64, Instant)>,
    writes: u64,
    /// What the file in `data` looked like when its contents were settled. Nothing else than the
    /// mount may change it.
    seals: HashMap<u64, Seal>,
    /// The vault's item that is where a row wants to be and that the row was not made to replace,
    /// by its lasting identity, and whether the person said to replace it.
    conflicts: HashMap<u64, (i64, bool)>,
    /// Items that are held back, and why. Never uploaded.
    incomplete: BTreeMap<u64, String>,
    /// What happened to staged changes that the person did not do, until they have seen it.
    notes: Vec<String>,
    /// The lasting identity of the catalog items that rows stand for or sit in. An item's number
    /// alone can be given to another one after a purge.
    base_uid: HashMap<u64, i64>,
    /// Rows that stand for items of a version of the vault that storage does not have yet.
    attached: HashMap<u64, Attached>,
    /// Bumped on every change to any of this.
    generation: u64,
}

/// An upload was cut off after this Mac had made the new version of the vault, and before it was
/// in storage. Its rows stay, because they may have the only copies. Each now stands for the item
/// that it became, so that another edit, a move or a deletion is one of that item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attached {
    /// What the row stood for before, and that item's lasting identity (none: it was new). It does
    /// again if that version is dropped.
    pub was: u64,
    pub uid: Option<i64>,
    /// The row as it was uploaded. If it still is, nothing is left to do once storage has it.
    pub version: u64,
}

/// Length and modification time (seconds, nanoseconds) of a settled file.
pub type Seal = (u64, i64, i64);

/// Tables that say something about one row.
const PER_KEY: [&str; 7] = [
    "rows",
    "tag_base",
    "incomplete",
    "unsynced",
    "unsaved",
    "seals",
    "conflicts",
];

fn seal_of(m: &std::fs::Metadata) -> Seal {
    use std::os::unix::fs::MetadataExt;
    (m.len(), m.mtime(), m.mtime_nsec())
}

/// Something that gives way in [`Overlay::replace`].
pub struct Gone {
    pub key: u64,
    /// For an item in the vault: its row, marked as deleted.
    pub deleted: Option<Row>,
    /// With a companion file goes what it said: this item has no tags any more.
    pub untagged: Option<u64>,
}

/// Why a file is incomplete, in words for the person.
pub const LOST_MISSING: &str = "its contents are no longer on this Mac";
pub const LOST_SHORT: &str = "part of its contents is no longer on this Mac";
pub const LOST_CRASH: &str = "the Mac stopped before the newest changes were safely on its disk";
pub const LOST_STOPPED: &str = "LockTight stopped before the newest changes were safely saved";
/// Not incomplete: only what it belongs to is in doubt. The app knows it by "older version".
pub const HELD_UPGRADE: &str = "it was edited with an older version of LockTight, which did not \
                                record exactly which item in the vault it belongs to";
/// Nor are these. The app knows them by "different version" and "something other than".
pub const HELD_CONFLICT: &str = "the vault has a different version of it than the one this was \
                                 made from, and uploading yours would replace that one";
pub const HELD_PLACE: &str = "the vault has a different version of what is in its new place, which \
                              it would replace";
pub const HELD_CHANGED: &str = "its contents were changed on this Mac by something other than \
                                LockTight";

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
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA checkpoint_fullfsync=1;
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
             CREATE TABLE IF NOT EXISTS unsaved (key INTEGER PRIMARY KEY);
             CREATE TABLE IF NOT EXISTS seals (key INTEGER PRIMARY KEY, size INTEGER NOT NULL,
                 mtime_s INTEGER NOT NULL, mtime_ns INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS conflicts (key INTEGER PRIMARY KEY, uid INTEGER NOT NULL,
                 accepted INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS incomplete (key INTEGER PRIMARY KEY, why TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS base_uid (key INTEGER PRIMARY KEY, uid INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS attached (key INTEGER PRIMARY KEY, was INTEGER NOT NULL,
                 uid INTEGER, version INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS notes (n INTEGER PRIMARY KEY, text TEXT NOT NULL);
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
            renumbered: BTreeSet::new(),
            durable: 0,
            unsaved: BTreeSet::new(),
            wrote: HashMap::new(),
            writes: 0,
            seals: HashMap::new(),
            conflicts: HashMap::new(),
            incomplete: BTreeMap::new(),
            notes: Vec::new(),
            base_uid: HashMap::new(),
            attached: HashMap::new(),
            generation: 0,
        };
        {
            let mut st = ov.db.prepare("SELECT key FROM unsynced")?;
            ov.unsynced = st
                .query_map([], |r| Ok(r.get::<_, i64>(0)? as u64))?
                .collect::<rusqlite::Result<_>>()?;
            let mut st = ov.db.prepare("SELECT key FROM unsaved")?;
            ov.unsaved = st
                .query_map([], |r| Ok(r.get::<_, i64>(0)? as u64))?
                .collect::<rusqlite::Result<_>>()?;
            let mut st = ov
                .db
                .prepare("SELECT key, size, mtime_s, mtime_ns FROM seals")?;
            ov.seals = st
                .query_map([], |r| {
                    let seal = (r.get::<_, i64>(1)? as u64, r.get(2)?, r.get(3)?);
                    Ok((r.get::<_, i64>(0)? as u64, seal))
                })?
                .collect::<rusqlite::Result<_>>()?;
            let mut st = ov.db.prepare("SELECT key, uid, accepted FROM conflicts")?;
            ov.conflicts = st
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        (r.get(1)?, r.get::<_, i64>(2)? != 0),
                    ))
                })?
                .collect::<rusqlite::Result<_>>()?;
            let mut st = ov.db.prepare("SELECT key, why FROM incomplete")?;
            ov.incomplete = st
                .query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let mut st = ov.db.prepare("SELECT text FROM notes ORDER BY n")?;
            ov.notes = st
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            let mut st = ov.db.prepare("SELECT key, uid FROM base_uid")?;
            ov.base_uid = st
                .query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let mut st = ov
                .db
                .prepare("SELECT key, was, uid, version FROM attached")?;
            ov.attached = st
                .query_map([], |r| {
                    let a = Attached {
                        was: r.get::<_, i64>(1)? as u64,
                        uid: r.get(2)?,
                        version: r.get::<_, i64>(3)? as u64,
                    };
                    Ok((r.get::<_, i64>(0)? as u64, a))
                })?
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
            if r.staged && !r.deleted && ov.unreadable(r.key).is_none() {
                let unsynced = ov.unsynced.contains(&r.key);
                match std::fs::symlink_metadata(ov.data_path(r.key)) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        lost.push((r.key, LOST_MISSING.to_string()));
                    }
                    Err(e) => lost.push((r.key, format!("its contents cannot be read ({e})"))),
                    // Finder's own files: nothing is lost with them, and they are never uploaded.
                    Ok(m) if r.local_only && (unsynced || m.len() >= r.size) => r.size = m.len(),
                    Ok(m) if m.len() < r.size => lost.push((r.key, LOST_SHORT.into())),
                    Ok(_) if unsynced && restarted => lost.push((r.key, LOST_CRASH.into())),
                    Ok(m) if unsynced || m.len() > r.size => {
                        lost.push((r.key, LOST_STOPPED.into()));
                    }
                    Ok(m)
                        if !ov.incomplete.contains_key(&r.key) && ov.changed_outside(r.key, &m) =>
                    {
                        lost.push((r.key, HELD_CHANGED.into()));
                    }
                    Ok(_) => {}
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
        ov.remove_spare_names()?;
        if last_boot.as_deref() != Some(boot) {
            ov.db.execute_batch("BEGIN; DELETE FROM boot;")?;
            ov.db.execute("INSERT INTO boot (id) VALUES (?1)", [boot])?;
            ov.db.execute_batch("COMMIT")?;
        }
        Ok(ov)
    }

    /// [`Overlay::rekey`] gives contents a second name for a moment. When it was cut off, one of
    /// the two has no row.
    fn remove_spare_names(&self) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        for f in std::fs::read_dir(self.dir.join("data"))? {
            let f = f?;
            let key = f.file_name().to_str().and_then(|n| n.parse::<u64>().ok());
            let used = key.is_some_and(|k| self.rows.get(&k).is_some_and(|r| r.staged));
            if !used && f.metadata().is_ok_and(|m| m.is_file() && m.nlink() > 1) {
                std::fs::remove_file(f.path())?;
            }
        }
        Ok(())
    }

    /// Items that are held back, and why.
    pub fn incomplete(&self) -> &BTreeMap<u64, String> {
        &self.incomplete
    }

    /// Why the contents of `key` cannot be used, if so. (Not every held file is broken.)
    pub fn unreadable(&self, key: u64) -> Option<&str> {
        let why = self.incomplete.get(&key)?.as_str();
        let whole = [HELD_UPGRADE, HELD_CONFLICT, HELD_PLACE, HELD_CHANGED];
        (!whole.contains(&why)).then_some(why)
    }

    /// Is the settled file `key` not as it was left? (Files that were settled by a version that
    /// kept no seals cannot be told.) Not while it has the `unsynced` mark.
    fn changed_outside(&self, key: u64, m: &std::fs::Metadata) -> bool {
        self.seals.get(&key).is_some_and(|s| *s != seal_of(m))
    }

    fn set_seal(&mut self, key: u64, seal: Option<Seal>) -> Result<()> {
        if self.seals.get(&key) == seal.as_ref() {
            return Ok(());
        }
        match seal {
            Some(s) => {
                self.db.execute(
                    "INSERT OR REPLACE INTO seals (key, size, mtime_s, mtime_ns)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![key as i64, s.0 as i64, s.1, s.2],
                )?;
                self.seals.insert(key, s);
            }
            None => {
                self.db
                    .execute("DELETE FROM seals WHERE key = ?1", [key as i64])?;
                self.seals.remove(&key);
            }
        }
        Ok(())
    }

    /// The person wants the file as it is now, whatever changed it.
    pub fn accept_contents(&mut self, key: u64) -> Result<()> {
        let seal = std::fs::symlink_metadata(self.data_path(key))
            .ok()
            .map(|m| seal_of(&m));
        self.set_seal(key, seal)?;
        self.finished(key, self.write_no(key))
    }

    /// The vault's item in the way of `key` (its lasting identity), and whether the person said
    /// to replace it.
    pub fn conflict(&self, key: u64) -> Option<(i64, bool)> {
        self.conflicts.get(&key).copied()
    }

    pub fn set_conflict(&mut self, key: u64, c: Option<(i64, bool)>) -> Result<()> {
        if self.conflict(key) == c {
            return Ok(());
        }
        match c {
            Some((uid, accepted)) => {
                self.db.execute(
                    "INSERT OR REPLACE INTO conflicts (key, uid, accepted) VALUES (?1, ?2, ?3)",
                    params![key as i64, uid, accepted as i64],
                )?;
                self.conflicts.insert(key, (uid, accepted));
            }
            None => {
                self.db
                    .execute("DELETE FROM conflicts WHERE key = ?1", [key as i64])?;
                self.conflicts.remove(&key);
            }
        }
        self.generation += 1;
        Ok(())
    }

    /// Goes up with every change to the file's contents.
    pub fn write_no(&self, key: u64) -> u64 {
        self.wrote.get(&key).map_or(0, |w| w.0)
    }

    fn note_write(&mut self, key: u64) {
        self.renumbered.remove(&key);
        self.writes += 1;
        self.wrote.insert(key, (self.writes, Instant::now()));
    }

    /// All of the file is there, as of write `no`: nothing had it open for writing after that, or
    /// the person said so.
    pub fn finished(&mut self, key: u64, no: u64) -> Result<()> {
        if self.write_no(key) == no && self.unsaved.contains(&key) {
            self.db
                .execute("DELETE FROM unsaved WHERE key = ?1", [key as i64])?;
            self.unsaved.remove(&key);
        }
        Ok(())
    }

    /// Did the contents change in the last `quiet`, or are they not on the disk for good?
    pub fn being_saved(&self, key: u64, quiet: Duration) -> bool {
        self.unsynced.contains(&key) || self.wrote.get(&key).is_some_and(|w| w.1.elapsed() < quiet)
    }

    /// May the app that writes the file not be done with it?
    pub fn unfinished(&self, key: u64) -> bool {
        self.unsaved.contains(&key)
    }

    /// The unfinished files that were written to since the overlay was opened, and the number of
    /// the last write. (Nobody saw what became of the others, so only the person can tell.)
    pub fn unfinished_here(&self) -> Vec<(u64, u64)> {
        let keys = self.unsaved.iter();
        keys.filter_map(|k| Some((*k, self.wrote.get(k)?.0)))
            .collect()
    }

    /// For tests: nothing was written lately.
    #[doc(hidden)]
    pub fn pretend_quiet(&mut self) {
        let long_ago = Instant::now().checked_sub(Duration::from_secs(3600));
        for w in self.wrote.values_mut() {
            w.1 = long_ago.unwrap_or(w.1);
        }
    }

    /// What happened to staged changes that the person did not do.
    pub fn notes(&self) -> &[String] {
        &self.notes
    }

    pub fn add_note(&mut self, text: String) -> Result<()> {
        self.db
            .execute("INSERT INTO notes (text) VALUES (?1)", [&text])?;
        self.notes.push(text);
        Ok(())
    }

    /// The person has seen them.
    pub fn clear_notes(&mut self) -> Result<()> {
        self.db.execute("DELETE FROM notes", [])?;
        self.notes.clear();
        Ok(())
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

    /// The file's contents were replaced as a whole, or the person keeps it as it is.
    pub fn clear_incomplete(&mut self, key: u64) -> Result<()> {
        if self.incomplete.remove(&key).is_some() {
            self.db
                .execute("DELETE FROM incomplete WHERE key = ?1", [key as i64])?;
            self.generation += 1;
        }
        Ok(())
    }

    /// Look at every staged file on the disk, and mark those whose contents went missing, or were
    /// changed by something else, while LockTight was running. Don't call it while a write is under
    /// way.
    pub fn check_contents(&mut self) -> Result<()> {
        let mut lost = Vec::new();
        for r in self.rows.values() {
            if !r.staged || r.deleted || self.unreadable(r.key).is_some() {
                continue;
            }
            match std::fs::symlink_metadata(self.data_path(r.key)) {
                Ok(m)
                    if m.len() >= r.size
                        && !r.local_only
                        && !self.unsynced.contains(&r.key)
                        && !self.incomplete.contains_key(&r.key)
                        && self.changed_outside(r.key, &m) =>
                {
                    lost.push((r.key, false, HELD_CHANGED.to_string()))
                }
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

    /// Call it before a file's contents change: until they are on the disk for good, a crash
    /// makes the file incomplete.
    pub fn will_change(&mut self, key: u64) -> Result<()> {
        self.note_write(key);
        if !self.unsaved.contains(&key) {
            self.db.execute(
                "INSERT OR IGNORE INTO unsaved (key) VALUES (?1)",
                [key as i64],
            )?;
            self.unsaved.insert(key);
        }
        if self.unsynced.contains(&key) {
            return Ok(());
        }
        // Contents that were safe must not change on the disk before the mark is there for good.
        // For a new file its row comes after the mark, and the two reach the disk in that order.
        let safe = self
            .rows
            .get(&key)
            .is_some_and(|r| r.staged && !r.local_only);
        if safe {
            self.db
                .execute_batch("PRAGMA synchronous=FULL; PRAGMA fullfsync=1")?;
        }
        let marked = self.db.execute(
            "INSERT OR IGNORE INTO unsynced (key) VALUES (?1)",
            [key as i64],
        );
        if safe {
            self.db
                .execute_batch("PRAGMA synchronous=NORMAL; PRAGMA fullfsync=0")?;
        }
        marked?;
        self.unsynced.insert(key);
        Ok(())
    }

    /// Files with contents that are not known to be on the disk for good.
    pub fn unsynced(&self) -> &BTreeSet<u64> {
        &self.unsynced
    }

    /// Those that nobody wrote to since they were safe. They only got another number.
    pub fn renumbered(&self) -> &BTreeSet<u64> {
        &self.renumbered
    }

    /// The contents of these files, as of the given versions, are on their way to the disk
    /// (`fsync`): record that together with the rows, and wait until all of it is there for good.
    /// A file that changed again keeps its mark. Don't call it while a write is under way: that
    /// one has not said yet that it changed the file.
    pub fn settled(&mut self, files: &[(u64, u64)]) -> Result<()> {
        // Off again below: only here must a reply wait for the disk.
        self.db
            .execute_batch("PRAGMA synchronous=FULL; PRAGMA fullfsync=1; BEGIN IMMEDIATE")?;
        let r = (|| -> Result<Vec<u64>> {
            let mut done = Vec::new();
            for (key, version) in files {
                let Some(row) = self.rows.get(key).cloned() else {
                    self.db
                        .execute("DELETE FROM unsynced WHERE key = ?1", [*key as i64])?;
                    done.push(*key);
                    continue;
                };
                self.persist(&row)?;
                if row.version == *version {
                    // Written before the contents were called safe, so this is what they are.
                    if let Ok(m) = std::fs::symlink_metadata(self.data_path(*key)) {
                        self.set_seal(*key, Some(seal_of(&m)))?;
                    }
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
        self.durable = self.db.total_changes();
        for k in done {
            self.unsynced.remove(&k);
            self.renumbered.remove(&k);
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

    pub fn attached(&self, key: u64) -> Option<Attached> {
        self.attached.get(&key).copied()
    }

    pub fn set_attached(&mut self, key: u64, a: Attached) -> Result<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO attached (key, was, uid, version) VALUES (?1, ?2, ?3, ?4)",
            params![key as i64, a.was as i64, a.uid, a.version as i64],
        )?;
        self.attached.insert(key, a);
        Ok(())
    }

    /// Storage has the newest version of the vault: what rows stood for before does not matter
    /// any more.
    pub fn clear_attached(&mut self) -> Result<()> {
        if !self.attached.is_empty() {
            self.db.execute("DELETE FROM attached", [])?;
            self.attached.clear();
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

    /// Record a write: new size and time, in memory only (persisted by `flush`; until the file is
    /// settled, `unsynced` says that the row may be behind). Bumps the version so a running commit
    /// keeps the row.
    pub fn touch(&mut self, key: u64, size: u64, mtime: (i64, u32)) {
        if let Some(r) = self.rows.get_mut(&key) {
            self.clock += 1;
            self.generation += 1;
            r.size = size;
            r.mtime = mtime;
            r.version = self.clock;
            self.dirty.insert(key);
            self.note_write(key);
        }
    }

    /// New names, moves and deletions are in `stage.db` at once, but macOS may write them to the
    /// disk much later. After this, a power cut cannot undo them.
    pub fn make_durable(&mut self) -> Result<()> {
        if self.db.total_changes() != self.durable {
            self.settled(&[])?;
        }
        Ok(())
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
        self.set_conflict(key, None)?;
        self.set_seal(key, None)?;
        self.renumbered.remove(&key);
        if self.unsynced.remove(&key) {
            self.db
                .execute("DELETE FROM unsynced WHERE key = ?1", [key as i64])?;
        }
        if self.attached.remove(&key).is_some() {
            self.db
                .execute("DELETE FROM attached WHERE key = ?1", [key as i64])?;
        }
        self.finished(key, self.write_no(key))?;
        self.wrote.remove(&key);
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

    /// In one step: `gone` gives way, and `row` (if any) is where it says. Either all of it is
    /// written down or, with an error, nothing has changed, here and on the disk. The staged
    /// contents of what gave way are removed last, when the rest is on the disk for good. `uids`
    /// are the lasting identities of the catalog items that the rows refer to.
    pub fn replace(
        &mut self,
        gone: Option<Gone>,
        row: Option<Row>,
        uids: &[(u64, Option<i64>)],
    ) -> Result<()> {
        if let Some(r) = &row
            && !r.deleted
            && let Some(&other) = self.by_name.get(&(r.parent, r.name.clone()))
            && other != r.key
            && Some(other) != gone.as_ref().map(|g| g.key)
        {
            return Err(Error::Exists(r.name.clone()));
        }
        let had_data = gone
            .as_ref()
            .and_then(|g| self.rows.get(&g.key))
            .is_some_and(|r| r.staged);
        let clock = self.clock;
        let mut new: Vec<Row> = Vec::new();
        new.extend(gone.as_ref().and_then(|g| g.deleted.clone()));
        new.extend(row);
        for r in &mut new {
            self.clock += 1;
            r.version = self.clock;
        }
        if had_data {
            self.db
                .execute_batch("PRAGMA synchronous=FULL; PRAGMA fullfsync=1")?;
        }
        let written = (|| -> Result<()> {
            self.db.execute_batch("BEGIN IMMEDIATE")?;
            if let Some(g) = &gone {
                for table in PER_KEY {
                    self.db.execute(
                        &format!("DELETE FROM {table} WHERE key = ?1"),
                        [g.key as i64],
                    )?;
                }
                if let Some(x) = g.untagged {
                    self.db.execute(
                        "INSERT OR REPLACE INTO cleared (key) VALUES (?1)",
                        [x as i64],
                    )?;
                }
            }
            for r in &new {
                self.persist(r)?;
            }
            for (key, uid) in uids {
                match uid {
                    Some(u) => self.db.execute(
                        "INSERT OR REPLACE INTO base_uid (key, uid) VALUES (?1, ?2)",
                        params![*key as i64, u],
                    )?,
                    None => self
                        .db
                        .execute("DELETE FROM base_uid WHERE key = ?1", [*key as i64])?,
                };
            }
            self.db.execute_batch("COMMIT")?;
            Ok(())
        })();
        if written.is_err() {
            let _ = self.db.execute_batch("ROLLBACK");
        }
        if had_data {
            let _ = self
                .db
                .execute_batch("PRAGMA synchronous=NORMAL; PRAGMA fullfsync=0");
        }
        if let Err(e) = written {
            self.clock = clock;
            return Err(e);
        }
        // From here on nothing can fail.
        self.generation += 1;
        if let Some(g) = gone {
            if let Some(old) = self.rows.remove(&g.key) {
                self.unindex(&old);
            }
            self.dirty.remove(&g.key);
            self.unsynced.remove(&g.key);
            self.renumbered.remove(&g.key);
            self.unsaved.remove(&g.key);
            self.wrote.remove(&g.key);
            self.seals.remove(&g.key);
            self.conflicts.remove(&g.key);
            self.incomplete.remove(&g.key);
            self.tag_base.remove(&g.key);
            self.cleared.extend(g.untagged);
            if had_data {
                let _ = std::fs::remove_file(self.data_path(g.key));
            }
        }
        for r in new {
            if let Some(old) = self.rows.remove(&r.key) {
                self.unindex(&old);
            }
            self.dirty.remove(&r.key);
            self.index(&r);
            self.rows.insert(r.key, r);
        }
        for (key, uid) in uids {
            match uid {
                Some(u) => self.base_uid.insert(*key, *u),
                None => self.base_uid.remove(key),
            };
        }
        Ok(())
    }

    /// Give a row a new key (after a commit turned it into catalog node `new`), and its contents
    /// the name that goes with it. Wherever this is cut off, one of the two keys has everything.
    /// Don't call it while a write is under way.
    pub fn rekey(&mut self, old: u64, new: u64) -> Result<()> {
        if old == new {
            return Ok(());
        }
        let Some(row) = self.rows.get(&old).cloned() else {
            return Ok(());
        };
        let why = self.incomplete.get(&old).cloned();
        let (from, to) = (self.data_path(old), self.data_path(new));
        if row.staged {
            let _ = std::fs::remove_file(&to);
            match std::fs::hard_link(&from, &to) {
                Ok(()) => {}
                // An incomplete file may have nothing left.
                Err(e) if why.is_some() && e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        let mut moved = row.clone();
        moved.key = new;
        self.db.execute_batch("BEGIN IMMEDIATE")?;
        let done = (|| -> Result<()> {
            for table in ["unsaved", "seals", "conflicts", "attached"] {
                self.db.execute(
                    &format!("UPDATE OR REPLACE {table} SET key = ?2 WHERE key = ?1"),
                    [old as i64, new as i64],
                )?;
            }
            for table in ["rows", "tag_base", "incomplete", "unsynced"] {
                self.db
                    .execute(&format!("DELETE FROM {table} WHERE key = ?1"), [old as i64])?;
            }
            self.persist(&moved)?;
            if row.staged {
                // The new name is not on the disk for good yet.
                self.db.execute(
                    "INSERT OR IGNORE INTO unsynced (key) VALUES (?1)",
                    [new as i64],
                )?;
            }
            if let Some(why) = &why {
                self.db.execute(
                    "INSERT OR REPLACE INTO incomplete (key, why) VALUES (?1, ?2)",
                    params![new as i64, why],
                )?;
            }
            self.db.execute(
                "UPDATE rows SET parent = ?2 WHERE parent = ?1",
                [old as i64, new as i64],
            )?;
            Ok(())
        })();
        let done = done.and_then(|()| Ok(self.db.execute_batch("COMMIT")?));
        if let Err(e) = done {
            let _ = self.db.execute_batch("ROLLBACK");
            if row.staged {
                let _ = std::fs::remove_file(&to);
            }
            return Err(e);
        }
        let was_safe = self.renumbered.remove(&old) || !self.unsynced.contains(&old);
        if row.staged {
            let _ = std::fs::remove_file(&from);
            if was_safe {
                self.renumbered.insert(new);
            }
            self.unsynced.insert(new);
        }
        self.unsynced.remove(&old);
        if self.unsaved.remove(&old) {
            self.unsaved.insert(new);
        }
        if let Some(w) = self.wrote.remove(&old) {
            self.wrote.insert(new, w);
        }
        if let Some(s) = self.seals.remove(&old) {
            self.seals.insert(new, s);
        }
        if let Some(c) = self.conflicts.remove(&old) {
            self.conflicts.insert(new, c);
        }
        if let Some(a) = self.attached.remove(&old) {
            self.attached.insert(new, a);
        }
        self.dirty.remove(&old);
        self.tag_base.remove(&old);
        self.incomplete.remove(&old);
        if let Some(why) = why {
            self.incomplete.insert(new, why);
        }
        self.rows.remove(&old);
        self.unindex(&row);
        self.index(&moved);
        self.rows.insert(new, moved);
        let inside: Vec<u64> = self.children_of(old);
        for k in inside {
            let mut r = self.rows[&k].clone();
            self.unindex(&r);
            r.parent = new;
            self.index(&r);
            self.rows.insert(k, r);
        }
        self.generation += 1;
        Ok(())
    }

    fn children_of(&self, parent: u64) -> Vec<u64> {
        let inside = self.rows.values().filter(|r| r.parent == parent);
        inside.map(|r| r.key).collect()
    }

    /// Point rows whose parent is `old` at `new`.
    pub fn reparent(&mut self, old: u64, new: u64) -> Result<()> {
        for k in self.children_of(old) {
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

    /// Whatever became of the contents of an edit that was cut off, it is held, and the vault's
    /// version is not replaced by what is left.
    #[test]
    fn an_edit_that_was_cut_off_is_held_after_every_restart() {
        for (boot, why) in [("a", LOST_STOPPED), ("b", LOST_CRASH)] {
            let d = tempfile::tempdir().unwrap();
            let mut ov = Overlay::open_since(d.path(), "a").unwrap();
            let safe = staged(&mut ov, "safe", b"on disk");
            let empty = staged(&mut ov, "empty", b"");
            let longer = staged(&mut ov, "longer", b"on disk");
            for k in [safe, empty, longer] {
                settle(&mut ov, k);
            }
            let whole = staged(&mut ov, "whole", b"written");
            let more = staged(&mut ov, "more", b"written");
            let short = staged(&mut ov, "short", b"written");
            let zero = staged(&mut ov, "zero", b"written");
            let gone = staged(&mut ov, "gone", b"written");
            // Emptied by an app that did not get to write the new contents.
            let emptied = staged(&mut ov, "emptied", b"");
            // Written further, and the size not recorded yet.
            for k in [more, longer] {
                std::fs::write(ov.data_path(k), b"written more").unwrap();
            }
            std::fs::write(ov.data_path(short), b"wri").unwrap();
            std::fs::write(ov.data_path(zero), b"").unwrap();
            std::fs::remove_file(ov.data_path(gone)).unwrap();
            drop(ov);
            for _ in 0..2 {
                let ov = Overlay::open_since(d.path(), boot).unwrap();
                let held = |k| ov.incomplete().get(&k).map(String::as_str);
                assert_eq!((held(safe), held(empty)), (None, None));
                assert_eq!(ov.get(empty).unwrap().size, 0);
                assert_eq!(held(longer), Some(LOST_STOPPED));
                for k in [whole, more, emptied] {
                    assert_eq!(held(k), Some(why));
                }
                assert_eq!(
                    (held(short), held(zero)),
                    (Some(LOST_SHORT), Some(LOST_SHORT))
                );
                assert_eq!(held(gone), Some(LOST_MISSING));
                assert_eq!(ov.get(zero).unwrap().size, 7, "its size is still known");
                assert_eq!(std::fs::read(ov.data_path(more)).unwrap(), b"written more");
            }
        }
    }

    /// Cut off between any two steps, a new key never costs the contents.
    #[test]
    fn a_new_key_keeps_the_contents_wherever_it_is_cut_off() {
        let d = tempfile::tempdir().unwrap();
        let mut ov = Overlay::open_since(d.path(), "a").unwrap();
        let k = staged(&mut ov, "f", b"contents");
        settle(&mut ov, k);
        // After the second name was made, before the rows changed.
        std::fs::hard_link(ov.data_path(k), ov.data_path(12)).unwrap();
        drop(ov);
        let mut ov = Overlay::open_since(d.path(), "a").unwrap();
        assert!(!ov.data_path(12).exists());
        assert_eq!(std::fs::read(ov.data_path(k)).unwrap(), b"contents");
        assert!(ov.incomplete().is_empty());
        // After the rows changed, before the first name was removed.
        ov.rekey(k, 12).unwrap();
        assert!(!ov.data_path(k).exists());
        settle(&mut ov, 12);
        std::fs::hard_link(ov.data_path(12), ov.data_path(k)).unwrap();
        // Contents without a row that nothing else has are never removed.
        std::fs::write(ov.data_path(77), b"only copy").unwrap();
        drop(ov);
        let ov = Overlay::open_since(d.path(), "a").unwrap();
        assert!(!ov.data_path(k).exists());
        assert_eq!(std::fs::read(ov.data_path(12)).unwrap(), b"contents");
        assert_eq!(std::fs::read(ov.data_path(77)).unwrap(), b"only copy");
        assert!(ov.incomplete().is_empty());
        // What is inside a folder goes with it.
        let mut ov = ov;
        let mut dir = row(20, 1, "dir");
        dir.kind = Kind::Dir;
        ov.put(dir).unwrap();
        ov.put(row(21, 20, "in")).unwrap();
        ov.rekey(20, 30).unwrap();
        assert_eq!(ov.live(30, "in").unwrap().parent, 30);
        assert_eq!(ov.kids(30).len(), 1);
        assert!(ov.kids(20).is_empty());
        drop(ov);
        let ov = Overlay::open_since(d.path(), "a").unwrap();
        assert_eq!(ov.live(30, "in").unwrap().key, 21);
    }

    #[test]
    fn notes_stay_until_they_were_seen() {
        let d = tempfile::tempdir().unwrap();
        let mut ov = Overlay::open(d.path()).unwrap();
        ov.add_note("one".into()).unwrap();
        ov.add_note("two".into()).unwrap();
        drop(ov);
        let mut ov = Overlay::open(d.path()).unwrap();
        assert_eq!(ov.notes(), ["one", "two"]);
        ov.clear_notes().unwrap();
        drop(ov);
        assert!(Overlay::open(d.path()).unwrap().notes().is_empty());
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
