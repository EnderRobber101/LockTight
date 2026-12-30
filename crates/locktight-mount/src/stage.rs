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
//! The list has a checksum and a second copy (see [`checked_db`]). If it is damaged or gone, the
//! copy takes its place, or else an empty list. Contents without an entry are never passed over:
//! unless the list says that they were given up, they go into a folder of their own, which is held
//! because their names are lost ([`HELD_FOUND`]).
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
use locktight_core::catalog::{Catalog, ROOT_ID};
use locktight_core::crypto::sha512_file_path;
use locktight_core::spelling::folded;
use locktight_core::{Error, Result, checked_db};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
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
    m: Mem,
    /// A change of many things that is being made.
    step: Option<Step>,
    /// How much had been written to `stage.db` when all of it was last on the disk for good.
    durable: u64,
    /// The same when the list was last copied, if this process did that, and when it may be copied
    /// again.
    copied: (Option<u64>, Instant),
    /// Bumped on every change to any of this.
    generation: u64,
}

/// What `stage.db` says, and what is only known while LockTight runs.
#[derive(Clone, Default)]
struct Mem {
    rows: HashMap<u64, Row>,
    by_name: HashMap<(u64, String), u64>,
    /// Live rows whose names can be spelled in several ways: by folder, and by the form that all
    /// spellings share.
    alike: HashMap<u64, HashMap<String, BTreeSet<u64>>>,
    kids: HashMap<u64, BTreeSet<u64>>,
    next: u64,
    clock: u64,
    dirty: BTreeSet<u64>,
    /// Catalog items whose tags were all removed on the mount.
    cleared: BTreeSet<u64>,
    /// The number of the last such removal.
    cleared_no: u64,
    /// For each companion file, what the vault said about its item when the two were last
    /// compared. A companion that still says this was not changed on this Mac.
    tag_base: HashMap<u64, Attrs>,
    /// Files whose newest contents may not be on the disk for good yet.
    unsynced: BTreeSet<u64>,
    /// Those of them that were safe, and have the mark only because they got another number.
    renumbered: BTreeSet<u64>,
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
    /// Contents were deleted, and the list still says so in case that did not reach the disk.
    given_up: bool,
    /// What happened to staged changes that the person did not do, until they have seen it.
    notes: Vec<String>,
    /// The lasting identity of the catalog items that rows stand for or sit in. An item's number
    /// alone can be given to another one after a purge.
    base_uid: HashMap<u64, i64>,
    /// Rows that stand for items of a version of the vault that storage does not have yet.
    attached: HashMap<u64, Attached>,
}

impl Mem {
    fn index(&mut self, r: &Row) {
        if !r.deleted {
            self.by_name.insert((r.parent, r.name.clone()), r.key);
            if let Some(f) = folded(&r.name) {
                let names = self.alike.entry(r.parent).or_default();
                names.entry(f).or_default().insert(r.key);
            }
            self.kids.entry(r.parent).or_default().insert(r.key);
        }
    }

    fn unindex(&mut self, r: &Row) {
        if !r.deleted {
            if self.by_name.get(&(r.parent, r.name.clone())) == Some(&r.key) {
                self.by_name.remove(&(r.parent, r.name.clone()));
            }
            if let Some(f) = folded(&r.name)
                && let Some(names) = self.alike.get_mut(&r.parent)
            {
                if let Some(keys) = names.get_mut(&f) {
                    keys.remove(&r.key);
                    if keys.is_empty() {
                        names.remove(&f);
                    }
                }
                if names.is_empty() {
                    self.alike.remove(&r.parent);
                }
            }
            if let Some(s) = self.kids.get_mut(&r.parent) {
                s.remove(&r.key);
                if s.is_empty() {
                    self.kids.remove(&r.parent);
                }
            }
        }
    }

    /// The row takes the place of the one with its key.
    fn set(&mut self, r: Row) {
        self.dirty.remove(&r.key);
        if let Some(old) = self.rows.remove(&r.key) {
            self.unindex(&old);
        }
        self.index(&r);
        self.rows.insert(r.key, r);
    }

    /// Forget the row and everything that is only about it.
    fn drop_row(&mut self, key: u64) -> Option<Row> {
        self.dirty.remove(&key);
        self.unsynced.remove(&key);
        self.renumbered.remove(&key);
        self.unsaved.remove(&key);
        self.wrote.remove(&key);
        self.seals.remove(&key);
        self.conflicts.remove(&key);
        self.incomplete.remove(&key);
        self.tag_base.remove(&key);
        let old = self.rows.remove(&key)?;
        self.unindex(&old);
        Some(old)
    }
}

/// What is needed to take a step back (see [`Overlay::begin_step`]).
struct Step {
    before: Mem,
    /// Contents that go when all the rest is written down.
    later: Vec<PathBuf>,
    /// Names that contents got in it.
    made: Vec<PathBuf>,
    /// Contents that had to give way to others: where they are, and where they were.
    aside: Vec<(PathBuf, PathBuf)>,
    /// Finder's own files whose contents were changed in it.
    rewritten: Vec<u64>,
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

/// Of a folder. The app knows it by "without their names".
pub const HELD_FOUND: &str = "LockTight found these files on this Mac without their names. Open \
                              them, name them, and move them to where they belong. What stays in \
                              here is uploaded only if you keep it";

/// The list, its second copy, the one that is being made, and a damaged one that was replaced.
pub(crate) const LIST: &str = "stage.db";
pub(crate) const COPY: &str = "stage.copy";
const NEW: &str = "stage.new";
const DAMAGED: &str = "stage.damaged";

const TABLES: &checked_db::Tables = &[
    ("rows", "key"),
    ("cleared", "key"),
    ("tag_base", "key"),
    ("meta", "k"),
    ("unsynced", "key"),
    ("unsaved", "key"),
    ("seals", "key"),
    ("conflicts", "key"),
    ("incomplete", "key"),
    ("base_uid", "key"),
    ("attached", "key"),
    ("notes", "n"),
    ("boot", "id"),
    ("given_up", "key"),
];

const SCHEMA: &str = "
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
CREATE TABLE IF NOT EXISTS boot (id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS given_up (key INTEGER PRIMARY KEY, size INTEGER NOT NULL,
    mtime_s INTEGER NOT NULL, mtime_ns INTEGER NOT NULL);
";

fn list_at(path: &Path) -> Result<Connection> {
    let open = || {
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA checkpoint_fullfsync=1;",
        )?;
        checked_db::prepare(&db, SCHEMA, TABLES)?;
        Ok(db)
    };
    checked_db::opened(path, open())
}

/// Contents in the staging area, by key.
fn contents_at(dir: &Path) -> Result<BTreeSet<u64>> {
    let l = match std::fs::read_dir(dir.join("data")) {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(e) => return Err(e.into()),
    };
    let names = l.map(|f| Ok(f?.file_name().to_str().and_then(|n| n.parse().ok())));
    Ok(names
        .collect::<Result<Vec<Option<u64>>>>()?
        .into_iter()
        .flatten()
        .collect())
}

/// Why the list `db` in `dir` cannot be used, if so.
fn problem(db: &Connection, dir: &Path) -> Result<Option<String>> {
    if let Some(why) = checked_db::damage(db, TABLES)? {
        return Ok(Some(why));
    }
    if checked_db::is_behind(db, &dir.join(COPY), TABLES)? {
        return Ok(Some("it is an earlier state".into()));
    }
    // Contents get their entry before anything else happens to them.
    let begun: i64 = db.query_row(
        "SELECT (SELECT count(*) FROM rows) + (SELECT count(*) FROM meta) + (SELECT count(*) FROM boot)",
        [],
        |r| r.get(0),
    )?;
    let gone = begun == 0 && !contents_at(dir)?.is_empty();
    Ok(gone.then(|| "it is gone".into()))
}

/// Is the list in `dir` damaged? For a list that nobody has open; nothing is changed.
pub(crate) fn damage_at(dir: &Path) -> Result<Option<String>> {
    if !dir.join(LIST).exists() {
        let copy = checked_db::second_copy(&dir.join(COPY), TABLES)?;
        return Ok(copy.map(|_| "it is gone".into()));
    }
    let look = || -> Result<Option<String>> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let db = Connection::open_with_flags(dir.join(LIST), flags)?;
        db.busy_timeout(Duration::from_secs(5))?;
        if let Some(why) = checked_db::damage(&db, TABLES)? {
            return Ok(Some(why));
        }
        let behind = checked_db::is_behind(&db, &dir.join(COPY), TABLES)?;
        Ok(behind.then(|| "it is an earlier state".into()))
    };
    checked_db::or_damage(look())
}

/// Finder's own files, and empty ones: nothing is lost with them.
fn is_clutter(contents: &Path) -> bool {
    use std::io::Read;
    let mut head = Vec::new();
    let read = std::fs::File::open(contents).and_then(|f| f.take(8).read_to_end(&mut head));
    read.is_ok()
        && (head.is_empty() || head.starts_with(&[0, 5, 0x16, 7]) || head == b"\0\0\0\x01Bud1")
}

/// A file of the vault, by its number.
pub struct InVault {
    pub name: String,
    pub size: u64,
    pub sha512: Option<Vec<u8>>,
}

pub type Lookup<'a> = &'a dyn Fn(u64) -> Option<InVault>;

/// What this file list has.
pub(crate) fn in_list(cat: &Catalog) -> impl Fn(u64) -> Option<InVault> {
    |key| {
        let n = cat.node(key as i64).ok().flatten()?;
        Some(InVault {
            name: n.name,
            size: n.size_bytes,
            sha512: n.sha512,
        })
    }
}

/// Are these contents what the vault has?
fn is_same(contents: &Path, v: &InVault) -> Result<bool> {
    if std::fs::metadata(contents)?.len() != v.size {
        return Ok(false);
    }
    Ok(v.sha512.as_deref() == Some(&sha512_file_path(contents)?[..]))
}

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
    /// All that `f` writes to the list, or nothing of it: a full disk can end it anywhere. What is
    /// in memory may change only after this.
    fn whole<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        let (begin, good, bad) = match self.db.is_autocommit() {
            true => ("BEGIN IMMEDIATE", "COMMIT", "ROLLBACK"),
            false => (
                "SAVEPOINT whole",
                "RELEASE whole",
                "ROLLBACK TO whole; RELEASE whole",
            ),
        };
        self.db.execute_batch(begin)?;
        let done = f().and_then(|v| {
            self.db.execute_batch(good)?;
            Ok(v)
        });
        if done.is_err() {
            // SQLite may have done it already.
            let _ = self.db.execute_batch(bad);
        }
        done
    }

    /// Whether a change counts only when it is on the disk for good, with the disk's own cache
    /// emptied. In a step it does anyway.
    fn wait_for_disk(&self, on: bool) -> Result<()> {
        if self.step.is_none() {
            self.db.execute_batch(match on {
                true => "PRAGMA synchronous=FULL; PRAGMA fullfsync=1",
                false => "PRAGMA synchronous=NORMAL; PRAGMA fullfsync=0",
            })?;
        }
        Ok(())
    }

    /// From here to [`Overlay::end_step`] all changes belong together: they are all made, or none
    /// is, here and on the disk. It takes a copy of everything, so it is not for single files.
    pub(crate) fn begin_step(&mut self) -> Result<()> {
        assert!(self.step.is_none(), "one step at a time");
        self.wait_for_disk(true)?;
        if let Err(e) = self.db.execute_batch("BEGIN IMMEDIATE") {
            let _ = self.wait_for_disk(false);
            return Err(e.into());
        }
        self.step = Some(Step {
            before: self.m.clone(),
            later: Vec::new(),
            made: Vec::new(),
            aside: Vec::new(),
            rewritten: Vec::new(),
        });
        Ok(())
    }

    /// The step is over. If it did not go well, or if that cannot be written down, everything is
    /// as it was before.
    pub(crate) fn end_step(&mut self, well: bool) -> Result<()> {
        let end = match well {
            true => self.db.execute_batch("COMMIT"),
            false => Ok(()),
        };
        let done = well && end.is_ok();
        if !done {
            let _ = self.db.execute_batch("ROLLBACK");
        }
        let Some(step) = self.step.take() else {
            return Ok(end?);
        };
        let _ = self.wait_for_disk(false);
        self.generation += 1;
        if done {
            for p in step.later {
                let _ = std::fs::remove_file(p);
            }
            return Ok(());
        }
        for p in step.made.iter().rev() {
            let _ = std::fs::remove_file(p);
        }
        for (now, was) in step.aside.iter().rev() {
            let _ = std::fs::rename(now, was);
        }
        self.m = step.before;
        for key in step.rewritten {
            if let Ok(m) = std::fs::symlink_metadata(self.data_path(key)) {
                self.touch(key, m.len(), crate::fs::now());
            }
        }
        Ok(end?)
    }

    pub(crate) fn in_step(&self) -> bool {
        self.step.is_some()
    }

    /// Contents that nothing needs any more. In a step they go at its end.
    fn delete(&mut self, path: PathBuf) {
        match &mut self.step {
            Some(s) => s.later.push(path),
            None => drop(std::fs::remove_file(path)),
        }
    }

    /// Contents are about to get this name. What still has it was left behind, or its row is gone.
    fn free_path(&mut self, path: &Path) -> Result<()> {
        if let Some(step) = &mut self.step {
            step.made.push(path.to_path_buf());
            if let Some(i) = step.later.iter().position(|p| p == path) {
                // Needed again if the step fails. If LockTight ends before that, it is a find.
                let aside = self.dir.join("data").join(self.m.next.to_string());
                self.m.next += 1;
                std::fs::rename(path, &aside)?;
                step.later[i] = aside.clone();
                step.aside.push((aside, path.to_path_buf()));
                return Ok(());
            }
        }
        let _ = std::fs::remove_file(path);
        Ok(())
    }

    pub fn open(dir: &Path) -> Result<Overlay> {
        Self::open_with(dir, &boot_id(), &|_| None)
    }

    /// [`Overlay::open`], with what the vault has. Contents whose own names are lost get its names.
    pub fn open_for(dir: &Path, vault: Lookup) -> Result<Overlay> {
        Self::open_with(dir, &boot_id(), vault)
    }

    /// [`Overlay::open`], with the identity of the Mac's current start (tests pretend a restart).
    #[doc(hidden)]
    pub fn open_since(dir: &Path, boot: &str) -> Result<Overlay> {
        Self::open_with(dir, boot, &|_| None)
    }

    fn open_with(dir: &Path, boot: &str, vault: Lookup) -> Result<Overlay> {
        std::fs::create_dir_all(dir.join("data"))?;
        let list = dir.join(LIST);
        let opened = list_at(&list).and_then(|db| match problem(&db, dir)? {
            None => Self::load(dir, db, boot),
            Some(why) => Err(Error::Integrity(why)),
        });
        let mut ov = match opened {
            Err(e) if checked_db::is_damage(&e) => {
                tracing::warn!("the list of Finder changes on this Mac is damaged: {e}");
                Self::mend(dir, boot, vault)?;
                Self::load(dir, list_at(&list)?, boot)?
            }
            r => r?,
        };
        if let Some(found) = ov.take_in_found(vault)? {
            ov.add_note(format!(
                "LockTight was stopped before it had noted all of your last Finder changes. {found}"
            ))?;
        }
        Ok(ov)
    }

    /// The list cannot be used: put another in its place.
    fn mend(dir: &Path, boot: &str, vault: Lookup) -> Result<()> {
        // It is complete before it takes the place of the other, and until then all starts over.
        let (list, new) = (dir.join(LIST), dir.join(NEW));
        checked_db::remove(&new);
        let copy = checked_db::second_copy(&dir.join(COPY), TABLES)?;
        if let Some(c) = &copy {
            checked_db::copy_to(c, &new)?;
        }
        let mut ov = Self::load(dir, list_at(&new)?, boot)?;
        let mut note = String::from(match copy {
            Some(_) => {
                "LockTight's list of your Finder changes on this Mac was damaged, and it goes on \
                 with its second copy. The last changes before that may be missing. Look through \
                 your Finder changes before you upload."
            }
            None => {
                "LockTight's list of your Finder changes on this Mac was damaged, and there was no \
                 second copy. New names, moves, deletions and new folders that were not uploaded \
                 are undone."
            }
        });
        if let Some(found) = ov.take_in_found(vault)? {
            note += &format!(" {found}");
        }
        ov.add_note(note)?;
        // All of it in the one file.
        ov.db.execute_batch("PRAGMA journal_mode=DELETE")?;
        drop(ov);
        std::fs::File::open(&new)?.sync_all()?;
        // For someone who wants to look into it. One that was only just begun has nothing.
        let aside = dir.join(DAMAGED);
        if std::fs::metadata(&list).is_ok_and(|m| m.len() > 0) {
            checked_db::remove(&aside);
            let old = checked_db::with_journal(&list);
            for (from, to) in old.iter().zip(checked_db::with_journal(&aside)) {
                let _ = std::fs::rename(from, to);
            }
        }
        // A journal that stays behind would be taken for one of the new list.
        checked_db::remove(&list);
        std::fs::rename(&new, &list)?;
        locktight_core::home::keep_names(dir);
        Ok(())
    }

    /// Contents that the list does not know: give them entries in a new folder, and hold that back.
    /// Returns what to tell the person.
    fn take_in_found(&mut self, vault: Lookup) -> Result<Option<String>> {
        let all = contents_at(&self.dir)?;
        self.m.next = self.m.next.max(all.last().map_or(0, |k| k + 1));
        let mut found = Vec::new();
        for key in all {
            if self.m.rows.get(&key).is_some_and(|r| r.staged) {
                continue;
            }
            let path = self.data_path(key);
            let item = (key < OVERLAY_BASE).then(|| vault(key)).flatten();
            // It was cut off after it got a file ready to be changed, and before that was.
            let unchanged = item.as_ref().map_or(Ok(false), |i| is_same(&path, i))?;
            match unchanged || is_clutter(&path) {
                true => std::fs::remove_file(path)?,
                false => found.push((key, item.map(|i| i.name))),
            }
        }
        if found.is_empty() {
            return Ok(None);
        }
        self.begin_step()?;
        let done = self.file_found(found);
        let end = self.end_step(done.is_ok());
        let text = done?;
        end?;
        self.remove_spare_names()?;
        Ok(Some(text))
    }

    fn file_found(&mut self, found: Vec<(u64, Option<String>)>) -> Result<String> {
        let row = |key, parent, name: &str, contents: Option<Seal>| Row {
            key,
            parent,
            name: name.into(),
            kind: contents.map_or(Kind::Dir, |_| Kind::File),
            size: contents.map_or(0, |s| s.0),
            mode: contents.map_or(0o755, |_| 0o644),
            mtime: contents.map_or_else(crate::fs::now, |s| (s.1, s.2 as u32)),
            target: None,
            staged: contents.is_some(),
            deleted: false,
            local_only: false,
            version: 0,
        };
        // Finder does not take a colon in a name.
        let now = locktight_core::home::local_time(crate::fs::now().0).replace(':', ".");
        let folder = self.free_name(ROOT_ID as u64, &format!("Recovered Files {now}"));
        let dir = self.new_key()?;
        self.put(row(dir, ROOT_ID as u64, &folder, None))?;
        self.set_incomplete(dir, HELD_FOUND.into())?;
        for (i, (old, name)) in found.iter().enumerate() {
            // An edit of an item in the vault. It becomes an item of its own, because the number
            // alone may mean another one now.
            let mut key = *old;
            if key < OVERLAY_BASE {
                key = self.new_key()?;
                let new = self.data_path(key);
                self.free_path(&new)?;
                std::fs::hard_link(self.data_path(*old), new)?;
            }
            let name = name.clone().unwrap_or_else(|| format!("File {}", i + 1));
            let free = self.free_name(dir, &name);
            let seal = seal_of(&std::fs::symlink_metadata(self.data_path(key))?);
            self.put(row(key, dir, &free, Some(seal)))?;
            self.set_seal(key, Some(seal))?;
        }
        let files = match found.len() {
            1 => "One file whose name was lost is".into(),
            n => format!("{n} files whose names were lost are"),
        };
        Ok(format!("{files} in the folder {folder}."))
    }

    /// `name`, or the same with a number, if a new item has it already.
    fn free_name(&self, parent: u64, name: &str) -> String {
        let names = std::iter::once(name.to_string()).chain((2..).map(|n| format!("{n} {name}")));
        let mut free = names.skip_while(|n| self.named(parent, n).is_some());
        free.next().unwrap_or_default()
    }

    /// The contents of `key` are about to be deleted. If that is cut off, they are no find.
    fn give_up(&self, key: u64) -> Result<()> {
        if let Ok(m) = std::fs::symlink_metadata(self.data_path(key)) {
            let s = seal_of(&m);
            self.db.execute(
                "INSERT OR REPLACE INTO given_up (key, size, mtime_s, mtime_ns)
                 VALUES (?1, ?2, ?3, ?4)",
                params![key as i64, s.0 as i64, s.1, s.2],
            )?;
        }
        Ok(())
    }

    /// Delete what was given up and is still there.
    fn finish_giving_up(&mut self) -> Result<()> {
        let l: Vec<(u64, Seal)> = {
            let mut st = self
                .db
                .prepare("SELECT key, size, mtime_s, mtime_ns FROM given_up")?;
            st.query_map([], |r| {
                let seal = (r.get::<_, i64>(1)? as u64, r.get(2)?, r.get(3)?);
                Ok((r.get::<_, i64>(0)? as u64, seal))
            })?
            .collect::<rusqlite::Result<_>>()?
        };
        self.m.given_up = !l.is_empty();
        for (key, seal) in l {
            let path = self.data_path(key);
            let used = self.m.rows.get(&key).is_some_and(|r| r.staged);
            if !used && std::fs::symlink_metadata(&path).is_ok_and(|m| seal_of(&m) == seal) {
                std::fs::remove_file(path)?;
            }
        }
        Ok(())
    }

    /// Keep a second copy of the list, if it has changed. The folder waits for a moment while a
    /// long one is copied, so that is done less often, or `now`.
    pub fn keep_copy(&mut self, now: bool) -> Result<()> {
        let begun = Instant::now();
        // After a start nobody knows yet: the last changes before it may have no copy.
        if self.copied.0 == Some(self.db.total_changes()) || !now && begun < self.copied.1 {
            return Ok(());
        }
        self.wait_for_disk(true)?;
        let done = checked_db::settle(&self.db, TABLES, &self.dir.join(COPY));
        self.wait_for_disk(false)?;
        if done.is_err() {
            // A full disk, for example.
            self.copied.1 = Instant::now() + Duration::from_secs(60);
            return done;
        }
        // This one included, all that was written is on the disk for good.
        self.durable = self.db.total_changes();
        self.copied = (Some(self.durable), Instant::now() + begun.elapsed() * 20);
        Ok(())
    }

    fn load(dir: &Path, db: Connection, boot: &str) -> Result<Overlay> {
        let mut ov = Overlay {
            dir: dir.to_path_buf(),
            db,
            m: Mem {
                next: OVERLAY_BASE + 1,
                ..Default::default()
            },
            step: None,
            durable: 0,
            copied: (None, Instant::now()),
            generation: 0,
        };
        {
            let mut st = ov.db.prepare("SELECT key FROM unsynced")?;
            ov.m.unsynced = st
                .query_map([], |r| Ok(r.get::<_, i64>(0)? as u64))?
                .collect::<rusqlite::Result<_>>()?;
            let mut st = ov.db.prepare("SELECT key FROM unsaved")?;
            ov.m.unsaved = st
                .query_map([], |r| Ok(r.get::<_, i64>(0)? as u64))?
                .collect::<rusqlite::Result<_>>()?;
            let mut st = ov
                .db
                .prepare("SELECT key, size, mtime_s, mtime_ns FROM seals")?;
            ov.m.seals = st
                .query_map([], |r| {
                    let seal = (r.get::<_, i64>(1)? as u64, r.get(2)?, r.get(3)?);
                    Ok((r.get::<_, i64>(0)? as u64, seal))
                })?
                .collect::<rusqlite::Result<_>>()?;
            let mut st = ov.db.prepare("SELECT key, uid, accepted FROM conflicts")?;
            ov.m.conflicts = st
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        (r.get(1)?, r.get::<_, i64>(2)? != 0),
                    ))
                })?
                .collect::<rusqlite::Result<_>>()?;
            let mut st = ov.db.prepare("SELECT key, why FROM incomplete")?;
            ov.m.incomplete = st
                .query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let mut st = ov.db.prepare("SELECT text FROM notes ORDER BY n")?;
            ov.m.notes = st
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            let mut st = ov.db.prepare("SELECT key, uid FROM base_uid")?;
            ov.m.base_uid = st
                .query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let mut st = ov
                .db
                .prepare("SELECT key, was, uid, version FROM attached")?;
            ov.m.attached = st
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
        ov.m.cleared = {
            let mut st = ov.db.prepare("SELECT key FROM cleared")?;
            st.query_map([], |r| Ok(r.get::<_, i64>(0)? as u64))?
                .collect::<rusqlite::Result<_>>()?
        };
        ov.m.tag_base = {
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
        ov.m.next = meta("next")?.max(OVERLAY_BASE + 1);
        ov.m.clock = meta("clock")?;
        let mut lost = Vec::new();
        for mut r in loaded {
            if r.staged && !r.deleted && ov.unreadable(r.key).is_none() {
                let unsynced = ov.m.unsynced.contains(&r.key);
                let seal = ov.m.seals.get(&r.key).copied();
                match std::fs::symlink_metadata(ov.data_path(r.key)) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        lost.push((r.key, LOST_MISSING.to_string()));
                    }
                    Err(e) => lost.push((r.key, format!("its contents cannot be read ({e})"))),
                    // Finder's own files: nothing is lost with them, and they are never uploaded.
                    Ok(m) if r.local_only && (unsynced || m.len() >= r.size) => r.size = m.len(),
                    // Marked, and then nothing was done: the change was refused, or another number
                    // was all of it. The row may already say what was meant to be.
                    Ok(m) if unsynced && !restarted && seal == Some(seal_of(&m)) => {
                        if r.size != m.len() {
                            r.size = m.len();
                            ov.m.dirty.insert(r.key);
                        }
                    }
                    Ok(m) if m.len() < r.size => lost.push((r.key, LOST_SHORT.into())),
                    Ok(_) if unsynced && restarted => lost.push((r.key, LOST_CRASH.into())),
                    Ok(m) if unsynced || m.len() > r.size => {
                        lost.push((r.key, LOST_STOPPED.into()));
                    }
                    Ok(m)
                        if !ov.m.incomplete.contains_key(&r.key)
                            && ov.changed_outside(r.key, &m) =>
                    {
                        lost.push((r.key, HELD_CHANGED.into()));
                    }
                    Ok(_) => {}
                }
            }
            ov.m.next = ov.m.next.max(r.key + 1);
            ov.m.clock = ov.m.clock.max(r.version);
            ov.m.index(&r);
            ov.m.rows.insert(r.key, r);
        }
        if !ov.m.cleared.is_empty() {
            // Nothing says when that was: not later than now.
            ov.m.clock += 1;
            ov.m.cleared_no = ov.m.clock;
        }
        for (key, why) in lost {
            if ov.m.rows[&key].local_only {
                // Finder's own files (and tags, which are made again from the vault).
                ov.remove(key, false)?;
            } else {
                tracing::warn!("a staged file is incomplete: {why}");
                ov.set_incomplete(key, why)?;
            }
        }
        ov.remove_spare_names()?;
        ov.finish_giving_up()?;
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
            let used = key.is_some_and(|k| self.m.rows.get(&k).is_some_and(|r| r.staged));
            if !used && f.metadata().is_ok_and(|m| m.is_file() && m.nlink() > 1) {
                std::fs::remove_file(f.path())?;
            }
        }
        Ok(())
    }

    /// Items that are held back, and why.
    pub fn incomplete(&self) -> &BTreeMap<u64, String> {
        &self.m.incomplete
    }

    /// Why the contents of `key` cannot be used, if so. (Not every held file is broken.)
    pub fn unreadable(&self, key: u64) -> Option<&str> {
        let why = self.m.incomplete.get(&key)?.as_str();
        let whole = [
            HELD_UPGRADE,
            HELD_CONFLICT,
            HELD_PLACE,
            HELD_CHANGED,
            HELD_FOUND,
        ];
        (!whole.contains(&why)).then_some(why)
    }

    /// Is the settled file `key` not as it was left? (Files that were settled by a version that
    /// kept no seals cannot be told.) Not while it has the `unsynced` mark.
    fn changed_outside(&self, key: u64, m: &std::fs::Metadata) -> bool {
        self.m.seals.get(&key).is_some_and(|s| *s != seal_of(m))
    }

    fn set_seal(&mut self, key: u64, seal: Option<Seal>) -> Result<()> {
        if self.m.seals.get(&key) == seal.as_ref() {
            return Ok(());
        }
        match seal {
            Some(s) => {
                self.write_seal(key, s)?;
                self.m.seals.insert(key, s);
            }
            None => {
                self.db
                    .execute("DELETE FROM seals WHERE key = ?1", [key as i64])?;
                self.m.seals.remove(&key);
            }
        }
        Ok(())
    }

    fn write_seal(&self, key: u64, s: Seal) -> Result<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO seals (key, size, mtime_s, mtime_ns) VALUES (?1, ?2, ?3, ?4)",
            params![key as i64, s.0 as i64, s.1, s.2],
        )?;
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
        self.m.conflicts.get(&key).copied()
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
                self.m.conflicts.insert(key, (uid, accepted));
            }
            None => {
                self.db
                    .execute("DELETE FROM conflicts WHERE key = ?1", [key as i64])?;
                self.m.conflicts.remove(&key);
            }
        }
        self.generation += 1;
        Ok(())
    }

    /// Goes up with every change to the file's contents.
    pub fn write_no(&self, key: u64) -> u64 {
        self.m.wrote.get(&key).map_or(0, |w| w.0)
    }

    fn note_write(&mut self, key: u64) {
        self.m.renumbered.remove(&key);
        self.m.writes += 1;
        self.m.wrote.insert(key, (self.m.writes, Instant::now()));
    }

    /// All of the file is there, as of write `no`: nothing had it open for writing after that, or
    /// the person said so.
    pub fn finished(&mut self, key: u64, no: u64) -> Result<()> {
        if self.write_no(key) == no && self.m.unsaved.contains(&key) {
            self.db
                .execute("DELETE FROM unsaved WHERE key = ?1", [key as i64])?;
            self.m.unsaved.remove(&key);
        }
        Ok(())
    }

    /// Did the contents change in the last `quiet`, or are they not on the disk for good?
    pub fn being_saved(&self, key: u64, quiet: Duration) -> bool {
        self.m.unsynced.contains(&key)
            || self
                .m
                .wrote
                .get(&key)
                .is_some_and(|w| w.1.elapsed() < quiet)
    }

    /// May the app that writes the file not be done with it?
    pub fn unfinished(&self, key: u64) -> bool {
        self.m.unsaved.contains(&key)
    }

    /// The unfinished files that were written to since the overlay was opened, and the number of
    /// the last write. (Nobody saw what became of the others, so only the person can tell.)
    pub fn unfinished_here(&self) -> Vec<(u64, u64)> {
        let keys = self.m.unsaved.iter();
        keys.filter_map(|k| Some((*k, self.m.wrote.get(k)?.0)))
            .collect()
    }

    /// For tests: nothing was written lately.
    #[doc(hidden)]
    pub fn pretend_quiet(&mut self) {
        let long_ago = Instant::now().checked_sub(Duration::from_secs(3600));
        for w in self.m.wrote.values_mut() {
            w.1 = long_ago.unwrap_or(w.1);
        }
    }

    /// What happened to staged changes that the person did not do.
    pub fn notes(&self) -> &[String] {
        &self.m.notes
    }

    pub fn add_note(&mut self, text: String) -> Result<()> {
        // What is wrong with the vault is said at each unlock until it is put right.
        if self.m.notes.contains(&text) {
            return Ok(());
        }
        self.db
            .execute("INSERT INTO notes (text) VALUES (?1)", [&text])?;
        self.m.notes.push(text);
        Ok(())
    }

    /// The person has seen them.
    pub fn clear_notes(&mut self) -> Result<()> {
        self.db.execute("DELETE FROM notes", [])?;
        self.m.notes.clear();
        // The person knows about the damaged list, if there was one. It has names of files.
        checked_db::remove(&self.dir.join(DAMAGED));
        Ok(())
    }

    pub fn set_incomplete(&mut self, key: u64, why: String) -> Result<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO incomplete (key, why) VALUES (?1, ?2)",
            params![key as i64, why],
        )?;
        self.m.incomplete.insert(key, why);
        self.generation += 1;
        Ok(())
    }

    /// The file's contents were replaced as a whole, or the person keeps it as it is.
    pub fn clear_incomplete(&mut self, key: u64) -> Result<()> {
        if self.m.incomplete.contains_key(&key) {
            self.db
                .execute("DELETE FROM incomplete WHERE key = ?1", [key as i64])?;
            self.m.incomplete.remove(&key);
            self.generation += 1;
        }
        Ok(())
    }

    /// Look at every staged file on the disk, and mark those whose contents went missing, or were
    /// changed by something else, while LockTight was running. Don't call it while a write is under
    /// way.
    pub fn check_contents(&mut self) -> Result<()> {
        let mut lost = Vec::new();
        for r in self.m.rows.values() {
            if !r.staged || r.deleted || self.unreadable(r.key).is_some() {
                continue;
            }
            match std::fs::symlink_metadata(self.data_path(r.key)) {
                Ok(m)
                    if m.len() >= r.size
                        && !r.local_only
                        && !self.m.unsynced.contains(&r.key)
                        && !self.m.incomplete.contains_key(&r.key)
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
        if let Some(step) = &mut self.step {
            step.rewritten.push(key);
        }
        let unsaved = self.m.unsaved.contains(&key);
        let unsynced = self.m.unsynced.contains(&key);
        if unsaved && unsynced {
            return Ok(());
        }
        // Contents that were safe must not change on the disk before the mark is there for good.
        // For a new file its row comes after the mark, and the two reach the disk in that order.
        let row = self.m.rows.get(&key);
        let safe = !unsynced && row.is_some_and(|r| r.staged && !r.local_only);
        debug_assert!(!safe || self.step.is_none());
        if safe {
            self.wait_for_disk(true)?;
        }
        let marked = self.whole(|| {
            for table in ["unsaved", "unsynced"] {
                self.db.execute(
                    &format!("INSERT OR IGNORE INTO {table} (key) VALUES (?1)"),
                    [key as i64],
                )?;
            }
            Ok(())
        });
        if safe {
            self.wait_for_disk(false)?;
        }
        marked?;
        self.m.unsaved.insert(key);
        self.m.unsynced.insert(key);
        Ok(())
    }

    /// Files with contents that are not known to be on the disk for good.
    pub fn unsynced(&self) -> &BTreeSet<u64> {
        &self.m.unsynced
    }

    /// Those that nobody wrote to since they were safe. They only got another number.
    pub fn renumbered(&self) -> &BTreeSet<u64> {
        &self.m.renumbered
    }

    /// The contents of these files, as of the given versions, are on their way to the disk
    /// (`fsync`): record that together with the rows, and wait until all of it is there for good.
    /// A file that changed again keeps its mark. Don't call it while a write is under way: that
    /// one has not said yet that it changed the file.
    pub fn settled(&mut self, files: &[(u64, u64)]) -> Result<()> {
        // Off again below: only here must a reply wait for the disk.
        self.wait_for_disk(true)?;
        let r = self.whole(|| {
            let mut done = Vec::new();
            for (key, version) in files {
                let mut seal = None;
                if let Some(row) = self.m.rows.get(key) {
                    self.persist(row)?;
                    if row.version != *version {
                        continue;
                    }
                    // Written before the contents were called safe, so this is what they are.
                    let m = std::fs::symlink_metadata(self.data_path(*key));
                    seal = m.ok().map(|m| seal_of(&m));
                    if let Some(s) = seal {
                        self.write_seal(*key, s)?;
                    }
                }
                self.db
                    .execute("DELETE FROM unsynced WHERE key = ?1", [*key as i64])?;
                done.push((*key, seal));
            }
            // At least one row is written, so that the commit reaches the disk.
            self.db.execute(
                "INSERT OR REPLACE INTO meta (k, v) VALUES ('settled', ?1)",
                [self.m.clock as i64],
            )?;
            Ok(done)
        });
        self.wait_for_disk(false)?;
        let done = r?;
        self.durable = self.db.total_changes();
        for (k, seal) in done {
            self.m.unsynced.remove(&k);
            self.m.renumbered.remove(&k);
            self.m.dirty.remove(&k);
            if let Some(s) = seal {
                self.m.seals.insert(k, s);
            }
        }
        Ok(())
    }

    /// The lasting identity of catalog item `key` when a row last referred to it, if known.
    pub fn base_uid(&self, key: u64) -> Option<i64> {
        self.m.base_uid.get(&key).copied()
    }

    /// Catalog items that a row stands for, sits in, or removes the tags of.
    pub fn referenced(&self) -> BTreeSet<u64> {
        let rows = self.m.rows.values().flat_map(|r| [r.key, r.parent]);
        rows.chain(self.m.cleared.iter().copied())
            .filter(|k| *k < OVERLAY_BASE)
            .collect()
    }

    /// Forget identities that nothing refers to any more.
    pub fn prune_base_uids(&mut self) -> Result<()> {
        let used = self.referenced();
        let old: Vec<u64> = self
            .m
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
        self.write_base_uid(key, uid)?;
        match uid {
            Some(u) => self.m.base_uid.insert(key, u),
            None => self.m.base_uid.remove(&key),
        };
        Ok(())
    }

    fn write_base_uid(&self, key: u64, uid: Option<i64>) -> Result<()> {
        if self.base_uid(key) == uid {
            return Ok(());
        }
        match uid {
            Some(u) => self.db.execute(
                "INSERT OR REPLACE INTO base_uid (key, uid) VALUES (?1, ?2)",
                params![key as i64, u],
            )?,
            None => self
                .db
                .execute("DELETE FROM base_uid WHERE key = ?1", [key as i64])?,
        };
        Ok(())
    }

    pub fn attached(&self, key: u64) -> Option<Attached> {
        self.m.attached.get(&key).copied()
    }

    pub fn set_attached(&mut self, key: u64, a: Attached) -> Result<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO attached (key, was, uid, version) VALUES (?1, ?2, ?3, ?4)",
            params![key as i64, a.was as i64, a.uid, a.version as i64],
        )?;
        self.m.attached.insert(key, a);
        Ok(())
    }

    /// Storage has the newest version of the vault: what rows stood for before does not matter
    /// any more.
    pub fn clear_attached(&mut self) -> Result<()> {
        if !self.m.attached.is_empty() {
            self.db.execute("DELETE FROM attached", [])?;
            self.m.attached.clear();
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
        self.m.rows.get(&key)
    }

    /// The live row named `name` in folder `parent`.
    pub fn live(&self, parent: u64, name: &str) -> Option<&Row> {
        self.m
            .by_name
            .get(&(parent, name.to_string()))
            .and_then(|k| self.m.rows.get(k))
    }

    /// The live rows in folder `parent` with some spelling of the name `name`, if it has several.
    pub fn alike(&self, parent: u64, name: &str) -> Vec<&Row> {
        let rows = self.m.alike.get(&parent).zip(folded(name));
        let keys = rows.and_then(|(names, f)| names.get(&f));
        let keys = keys.into_iter().flatten();
        keys.filter_map(|k| self.m.rows.get(k)).collect()
    }

    /// The live row named `name` in folder `parent`, however that is spelled.
    pub fn named(&self, parent: u64, name: &str) -> Option<&Row> {
        self.live(parent, name)
            .or_else(|| self.alike(parent, name).first().copied())
    }

    /// Live rows in folder `parent`.
    pub fn kids(&self, parent: u64) -> Vec<&Row> {
        self.m
            .kids
            .get(&parent)
            .map(|s| s.iter().filter_map(|k| self.m.rows.get(k)).collect())
            .unwrap_or_default()
    }

    pub fn rows(&self) -> impl Iterator<Item = &Row> {
        self.m.rows.values()
    }

    pub fn len(&self) -> usize {
        self.m.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.m.rows.is_empty()
    }

    /// Changes whenever anything staged does.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Catalog items whose tags were all removed on the mount.
    pub fn cleared(&self) -> &BTreeSet<u64> {
        &self.m.cleared
    }

    /// When the last of them was, in the numbers that rows have as their version.
    pub fn cleared_no(&self) -> u64 {
        self.m.cleared_no
    }

    pub fn set_cleared(&mut self, key: u64, on: bool) -> Result<()> {
        if on == self.m.cleared.contains(&key) {
            return Ok(());
        }
        self.generation += 1;
        if on {
            self.db.execute(
                "INSERT OR REPLACE INTO cleared (key) VALUES (?1)",
                [key as i64],
            )?;
            self.m.cleared.insert(key);
        } else {
            self.db
                .execute("DELETE FROM cleared WHERE key = ?1", [key as i64])?;
            self.m.cleared.remove(&key);
        }
        Ok(())
    }

    /// What the vault said about a companion file's item when the two were last compared.
    pub fn tag_base(&self, key: u64) -> Attrs {
        self.m.tag_base.get(&key).cloned().unwrap_or_default()
    }

    pub fn set_tag_base(&mut self, key: u64, attrs: &Attrs) -> Result<()> {
        if self.tag_base(key) == *attrs {
            return Ok(());
        }
        if attrs.is_empty() {
            self.db
                .execute("DELETE FROM tag_base WHERE key = ?1", [key as i64])?;
            self.m.tag_base.remove(&key);
        } else {
            self.db.execute(
                "INSERT OR REPLACE INTO tag_base (key, attrs) VALUES (?1, ?2)",
                params![key as i64, serde_json::to_string(attrs)?],
            )?;
            self.m.tag_base.insert(key, attrs.clone());
        }
        Ok(())
    }

    /// A fresh key for an item created on the mount.
    pub fn new_key(&mut self) -> Result<u64> {
        let k = self.m.next;
        self.m.next += 1;
        self.db.execute(
            "INSERT OR REPLACE INTO meta (k, v) VALUES ('next', ?1)",
            [self.m.next as i64],
        )?;
        Ok(k)
    }

    /// Insert or replace a row (bumping its version) and persist it.
    pub fn put(&mut self, row: Row) -> Result<u64> {
        self.store(row, true)
    }

    /// Like `put`, but `bump = false` keeps the version (bookkeeping after a commit, which must
    /// not look like a user's change).
    fn store(&mut self, mut row: Row, bump: bool) -> Result<u64> {
        if !row.deleted
            && let Some(&other) = self.m.by_name.get(&(row.parent, row.name.clone()))
            && other != row.key
        {
            return Err(Error::Exists(row.name.clone()));
        }
        if bump {
            self.m.clock += 1;
            row.version = self.m.clock;
        }
        self.persist(&row)?;
        self.generation += 1;
        let v = row.version;
        self.m.set(row);
        Ok(v)
    }

    /// Record a write: new size and time, in memory only (persisted by `flush`; until the file is
    /// settled, `unsynced` says that the row may be behind). Bumps the version so a running commit
    /// keeps the row.
    pub fn touch(&mut self, key: u64, size: u64, mtime: (i64, u32)) {
        if let Some(r) = self.m.rows.get_mut(&key) {
            self.m.clock += 1;
            self.generation += 1;
            r.size = size;
            r.mtime = mtime;
            r.version = self.m.clock;
            self.m.dirty.insert(key);
            self.note_write(key);
        }
    }

    /// New names, moves and deletions are in `stage.db` at once, but macOS may write them to the
    /// disk much later. After this, a power cut cannot undo them.
    pub fn make_durable(&mut self) -> Result<()> {
        if self.m.given_up {
            // What was deleted stays deleted, so nothing has to say that any more.
            std::fs::File::open(self.dir.join("data"))?.sync_all()?;
            self.db.execute("DELETE FROM given_up", [])?;
            self.m.given_up = false;
        }
        if self.db.total_changes() != self.durable {
            self.settled(&[])?;
        }
        Ok(())
    }

    /// Persist rows changed by `touch`.
    pub fn flush(&mut self) -> Result<()> {
        if self.m.dirty.is_empty() {
            return Ok(());
        }
        self.whole(|| {
            for k in &self.m.dirty {
                self.write_row(*k)?;
            }
            Ok(())
        })?;
        self.m.dirty.clear();
        Ok(())
    }

    /// Write down what is known about row `key`, also that it is gone.
    fn write_row(&self, key: u64) -> Result<()> {
        match self.m.rows.get(&key) {
            Some(r) => self.persist(r),
            None => {
                self.db
                    .execute("DELETE FROM rows WHERE key = ?1", [key as i64])?;
                Ok(())
            }
        }
    }

    /// A change of one file could not be made. Its row is as it was, and so is why it was held
    /// back. On a full disk not even that may be written down now: [`Overlay::flush`] does it as
    /// soon as it can.
    pub fn put_back(&mut self, key: u64, row: Option<Row>, held: Option<String>) {
        self.generation += 1;
        if let Some(old) = self.m.rows.remove(&key) {
            self.m.unindex(&old);
        }
        if let Some(mut r) = row {
            self.m.clock += 1;
            r.version = self.m.clock;
            self.m.set(r);
        }
        self.m.dirty.insert(key);
        if self.write_row(key).is_ok() {
            self.m.dirty.remove(&key);
        }
        if let Some(why) = held
            && self.m.incomplete.get(&key) != Some(&why)
            && self.set_incomplete(key, why.clone()).is_err()
        {
            // After a crash its other mark says so.
            self.m.incomplete.insert(key, why);
        }
    }

    fn persist(&self, row: &Row) -> Result<()> {
        self.whole(|| {
            self.db.execute(
                "INSERT OR REPLACE INTO rows (key, parent, name, kind, size, mode, mtime_s,
                     mtime_ns, target, staged, deleted, local_only, version)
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
                [self.m.clock as i64],
            )?;
            Ok(())
        })
    }

    /// Drop a row (and its staged data, unless `keep_data`).
    pub fn remove(&mut self, key: u64, keep_data: bool) -> Result<Option<Row>> {
        let data = !keep_data && self.m.rows.get(&key).is_some_and(|r| r.staged);
        self.whole(|| {
            if data {
                self.give_up(key)?;
            }
            for table in PER_KEY.iter().chain(&["attached"]) {
                self.db
                    .execute(&format!("DELETE FROM {table} WHERE key = ?1"), [key as i64])?;
            }
            Ok(())
        })?;
        self.generation += 1;
        self.m.attached.remove(&key);
        let old = self.m.drop_row(key);
        if data {
            self.m.given_up = true;
            self.delete(self.data_path(key));
        }
        Ok(old)
    }

    /// A new file could not be made. Nothing of it stays.
    pub fn take_back(&mut self, key: u64) {
        let _ = std::fs::remove_file(self.data_path(key));
        // Without a row, marks that stay on a full disk do no harm.
        if self.remove(key, true).is_err() {
            self.m.drop_row(key);
        }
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
            && let Some(&other) = self.m.by_name.get(&(r.parent, r.name.clone()))
            && other != r.key
            && Some(other) != gone.as_ref().map(|g| g.key)
        {
            return Err(Error::Exists(r.name.clone()));
        }
        let had_data = gone
            .as_ref()
            .and_then(|g| self.m.rows.get(&g.key))
            .is_some_and(|r| r.staged);
        let clock = self.m.clock;
        let mut new: Vec<Row> = Vec::new();
        new.extend(gone.as_ref().and_then(|g| g.deleted.clone()));
        new.extend(row);
        for r in &mut new {
            self.m.clock += 1;
            r.version = self.m.clock;
        }
        if had_data {
            self.wait_for_disk(true)?;
        }
        let written = self.whole(|| {
            if let Some(g) = &gone {
                if had_data {
                    self.give_up(g.key)?;
                }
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
                self.write_base_uid(*key, *uid)?;
            }
            Ok(())
        });
        if had_data {
            let _ = self.wait_for_disk(false);
        }
        if let Err(e) = written {
            self.m.clock = clock;
            return Err(e);
        }
        // From here on nothing can fail.
        self.generation += 1;
        if let Some(g) = gone {
            self.m.drop_row(g.key);
            if g.untagged.is_some() {
                self.m.clock += 1;
                self.m.cleared_no = self.m.clock;
            }
            self.m.cleared.extend(g.untagged);
            if had_data {
                self.m.given_up = true;
                self.delete(self.data_path(g.key));
            }
        }
        for r in new {
            self.m.set(r);
        }
        for (key, uid) in uids {
            match uid {
                Some(u) => self.m.base_uid.insert(*key, *u),
                None => self.m.base_uid.remove(key),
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
        let Some(row) = self.m.rows.get(&old).cloned() else {
            return Ok(());
        };
        let why = self.m.incomplete.get(&old).cloned();
        let (from, to) = (self.data_path(old), self.data_path(new));
        if row.staged {
            self.free_path(&to)?;
            match std::fs::hard_link(&from, &to) {
                Ok(()) => {}
                // An incomplete file may have nothing left.
                Err(e) if why.is_some() && e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        let mut moved = row.clone();
        moved.key = new;
        let done = self.whole(|| {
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
        });
        if let Err(e) = done {
            // In a step this is done at its end.
            if row.staged && self.step.is_none() {
                let _ = std::fs::remove_file(&to);
            }
            return Err(e);
        }
        let was_safe = self.m.renumbered.remove(&old) || !self.m.unsynced.contains(&old);
        if row.staged {
            self.delete(from);
            if was_safe {
                self.m.renumbered.insert(new);
            }
            self.m.unsynced.insert(new);
        }
        self.m.unsynced.remove(&old);
        if self.m.unsaved.remove(&old) {
            self.m.unsaved.insert(new);
        }
        if let Some(w) = self.m.wrote.remove(&old) {
            self.m.wrote.insert(new, w);
        }
        if let Some(s) = self.m.seals.remove(&old) {
            self.m.seals.insert(new, s);
        }
        if let Some(c) = self.m.conflicts.remove(&old) {
            self.m.conflicts.insert(new, c);
        }
        if let Some(a) = self.m.attached.remove(&old) {
            self.m.attached.insert(new, a);
        }
        self.m.dirty.remove(&old);
        self.m.tag_base.remove(&old);
        self.m.incomplete.remove(&old);
        if let Some(why) = why {
            self.m.incomplete.insert(new, why);
        }
        self.m.rows.remove(&old);
        self.m.unindex(&row);
        self.m.set(moved);
        for k in self.children_of(old) {
            let mut r = self.m.rows[&k].clone();
            let unwritten = self.m.dirty.contains(&k);
            r.parent = new;
            self.m.set(r);
            if unwritten {
                self.m.dirty.insert(k);
            }
        }
        self.generation += 1;
        Ok(())
    }

    fn children_of(&self, parent: u64) -> Vec<u64> {
        let inside = self.m.rows.values().filter(|r| r.parent == parent);
        inside.map(|r| r.key).collect()
    }

    /// Point rows whose parent is `old` at `new`.
    pub fn reparent(&mut self, old: u64, new: u64) -> Result<()> {
        for k in self.children_of(old) {
            let mut r = self.m.rows[&k].clone();
            r.parent = new;
            self.store(r, false)?;
        }
        Ok(())
    }

    /// Bytes of staged file data.
    pub fn staged_bytes(&self) -> u64 {
        self.m
            .rows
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
        let held: Vec<_> = ov.incomplete().iter().collect();
        assert!(held.len() == 1 && held[0].1 == HELD_FOUND, "{held:?}");
        let found = ov.live(*held[0].0, "File 1").unwrap();
        assert_eq!(
            std::fs::read(ov.data_path(found.key)).unwrap(),
            b"only copy"
        );
        assert!(!ov.data_path(77).exists());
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

    /// The program ended before it copied its last changes. The next one does that, also when
    /// nothing else happens there.
    #[test]
    fn a_new_start_copies_what_the_last_one_did_not() {
        let d = tempfile::tempdir().unwrap();
        let mut ov = Overlay::open_since(d.path(), "a").unwrap();
        ov.keep_copy(true).unwrap();
        let k = staged(&mut ov, "f", b"contents");
        settle(&mut ov, k);
        drop(ov);
        let mut ov = Overlay::open_since(d.path(), "a").unwrap();
        ov.keep_copy(false).unwrap();
        drop(ov);
        std::fs::write(d.path().join(LIST), b"").unwrap();
        let ov = Overlay::open_since(d.path(), "a").unwrap();
        assert_eq!(ov.live(1, "f").map(|r| r.key), Some(k));
        assert!(ov.incomplete().is_empty(), "{:?}", ov.incomplete());
    }

    /// What the person deleted does not come back when the program ends before its contents are
    /// gone. The same number with other contents is another matter.
    #[test]
    fn contents_that_were_given_up_are_no_find() {
        let d = tempfile::tempdir().unwrap();
        let mut ov = Overlay::open_since(d.path(), "a").unwrap();
        let (removed, replaced, other) = (
            staged(&mut ov, "removed", b"one"),
            staged(&mut ov, "replaced", b"two"),
            staged(&mut ov, "other", b"three"),
        );
        for k in [removed, replaced, other] {
            settle(&mut ov, k);
            let kept = d.path().join(k.to_string());
            let done = std::process::Command::new("/bin/cp")
                .arg("-p")
                .args([ov.data_path(k), kept])
                .status();
            assert!(done.unwrap().success());
        }
        ov.remove(removed, false).unwrap();
        ov.remove(other, false).unwrap();
        let gone = Gone {
            key: replaced,
            deleted: None,
            untagged: None,
        };
        ov.replace(Some(gone), None, &[]).unwrap();
        // As if none of them had been deleted yet.
        for k in [removed, replaced, other] {
            assert!(!ov.data_path(k).exists());
            std::fs::rename(d.path().join(k.to_string()), ov.data_path(k)).unwrap();
        }
        std::fs::write(ov.data_path(other), b"something else").unwrap();
        drop(ov);
        let mut ov = Overlay::open_since(d.path(), "a").unwrap();
        assert!(!ov.data_path(removed).exists() && !ov.data_path(replaced).exists());
        assert_eq!(ov.incomplete().len(), 1);
        assert_eq!(ov.notes().len(), 1);
        assert_eq!(
            std::fs::read(ov.data_path(other)).unwrap(),
            b"something else"
        );
        // Once all of it is on the disk for good, there is nothing to remember.
        ov.make_durable().unwrap();
        let n: i64 = ov
            .db
            .query_row("SELECT count(*) FROM given_up", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn notes_stay_until_they_were_seen() {
        let d = tempfile::tempdir().unwrap();
        let mut ov = Overlay::open(d.path()).unwrap();
        ov.add_note("one".into()).unwrap();
        ov.add_note("two".into()).unwrap();
        ov.add_note("one".into()).unwrap(); // the same again is nothing new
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
