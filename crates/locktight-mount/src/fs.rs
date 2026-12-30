//! The filesystem the NFS server exports: the vault's catalog with the staging overlay laid over
//! it, plus read-only virtual folders for `.zip` files.
//!
//! Keys vs. file ids: internally every object has a *key* (a catalog node id, or an overlay id
//! for an item created on the mount). The NFS client sees *file ids*; they equal keys except
//! after a commit turned a staged item into a new catalog node, when the client keeps seeing the
//! id it already knows (a per-session alias), so open files and Finder windows stay valid.

use crate::cache::Kept;
use crate::data::{PageId, Store};
use crate::ino::{Ino, OVERLAY_BASE, ZIP_BASE};
use crate::stage::{Gone, HELD_CONFLICT, HELD_PLACE, HELD_UPGRADE, Kind, LOST_SHORT, Overlay, Row};
use crate::writers::Probe;
use crate::zip::{self, Directory, Inflater, ZipIndex};
use locktight_core::attrs::Attrs;
use locktight_core::catalog::{Catalog, NodeRow, NodeType, ROOT_ID};
use locktight_core::consts::is_macos_clutter;
use locktight_core::crypto::{ct_eq, hmac_sha512, random_array};
use locktight_core::reader::{ChunkRef, chunks_of};
use locktight_core::spelling::{MAX_NAME, fold, same, with_tail};
use locktight_core::{Error, Result};
use nfsserve::nfs::{
    self, fattr3, fileid3, filename3, fsinfo3, ftype3, nfs_fh3, nfspath3, nfsstat3, nfstime3,
    sattr3, set_mode3, set_mtime, set_size3, specdata3,
};
use nfsserve::vfs::{DirEntry, NFSFileSystem, ReadDirResult, VFSCapabilities};
use sha2::{Digest, Sha512};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};

fn normalize(p: &str) -> String {
    let parts: Vec<&str> = p
        .split('/')
        .filter(|x| !x.is_empty() && *x != ".")
        .collect();
    format!("/{}", parts.join("/"))
}
mod shared;
pub use shared::VaultShare;
use std::fs::File;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Suffix of the virtual folder shown next to each `.zip` file.
pub const ZIP_SUFFIX: &str = ".contents";
/// Folder prefetch: after a file is read to the end, fetch up to this much of the next files.
const FOLDER_PREFETCH_BYTES: u64 = 64 * 1024 * 1024;
const FOLDER_PREFETCH_FILES: usize = 64;
const ROOT: u64 = ROOT_ID as u64;
/// Names reserved for the commit's temporary renames.
const RESERVED_PREFIX: &str = ".locktight-moving-";

pub fn now() -> (i64, u32) {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (d.as_secs() as i64, d.subsec_nanos())
}

/// The time that a file gets when it changes. The vault keeps whole seconds, so that is what the
/// mount shows from the start: with more, an upload would change the time of a file that a program
/// has open, and the program would think that somebody else had changed it.
fn file_now() -> (i64, u32) {
    (now().0, 0)
}

/// The time for contents that another device sends for a file that had the time `old`. macOS shows
/// what it has read of a file until the file gets another time. So contents that come twice within
/// a second get different ones, a second apart.
fn time_after(old: (i64, u32)) -> (i64, u32) {
    let now = file_now();
    // A date that is far ahead was wrong, and does not have to stay.
    let near = now.0..now.0 + 3600;
    if near.contains(&old.0) {
        return (old.0 + 1, 0);
    }
    now
}

fn nfs_err(e: &Error) -> nfsstat3 {
    match e {
        Error::NotFound(_) => nfsstat3::NFS3ERR_NOENT,
        Error::Exists(_) => nfsstat3::NFS3ERR_EXIST,
        Error::Invalid(_) => nfsstat3::NFS3ERR_INVAL,
        Error::Io(e) => disk_status(e),
        e if e.is_disk_full() => nfsstat3::NFS3ERR_NOSPC,
        _ => nfsstat3::NFS3ERR_IO,
    }
}

/// "The disk is full" is passed on as such: programs then say so, and not that a file is damaged.
fn disk_status(e: &std::io::Error) -> nfsstat3 {
    match e.raw_os_error() {
        Some(libc::ENOSPC) | Some(libc::EDQUOT) => nfsstat3::NFS3ERR_NOSPC,
        Some(libc::EFBIG) => nfsstat3::NFS3ERR_FBIG,
        _ => nfsstat3::NFS3ERR_IO,
    }
}

/// Write a file or a folder to the disk. The disk may still have it in its own cache: recording it
/// ([`Overlay::settled`]) empties that once for all of them.
fn to_disk(f: &File) -> std::io::Result<()> {
    // SAFETY: an open file.
    match unsafe { libc::fsync(std::os::fd::AsRawFd::as_raw_fd(f)) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

fn disk_err(what: &'static str, e: std::io::Error) -> nfsstat3 {
    let n = e.raw_os_error().unwrap_or(0);
    tracing::warn!(kind = %format!("{what}: io {n}"), "{what}: {e}");
    disk_status(&e)
}

/// Folders within folders that can be made here. No path on macOS can have that many: it takes at
/// most 1,024 bytes.
const MAX_LEVELS: usize = 1000;
/// More levels than this are a loop. A folder that is moved into another one can get deeper than
/// [`MAX_LEVELS`].
const LOOP: usize = 100_000;

/// Free space on this Mac that copies into the mount never use. Changes wait here until they
/// are uploaded, and the upload itself needs room to work. A Mac without free space also stops
/// working properly.
pub const STAGE_RESERVE: u64 = crate::data::PIN_RESERVE;
/// Files up to this size can still be saved below the reserve, down to [`STAGE_FLOOR`]: a nearly
/// full disk must not keep someone from saving a document.
pub const SMALL_FILE: u64 = 16 * 1024 * 1024;
pub const STAGE_FLOOR: u64 = 1024 * 1024 * 1024;

/// Bytes a file of `size` bytes may still take when `free` bytes are free.
fn room(free: u64, size: u64) -> u64 {
    let large = free.saturating_sub(STAGE_RESERVE);
    if size <= SMALL_FILE {
        large.max(free.saturating_sub(STAGE_FLOOR).min(SMALL_FILE))
    } else {
        large
    }
}

/// Room on this Mac for changes that are not uploaded yet.
#[derive(Clone, Debug, serde::Serialize)]
pub struct DiskRoom {
    pub free: u64,
    /// Free space copies into the mount never use.
    pub reserve: u64,
    /// `ok`; `low`: changes wait and little room is left for more; `full`: large files are refused.
    pub level: &'static str,
    /// When a file was last refused for lack of room, until there is room again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused_at: Option<i64>,
}

/// Removes a half-written file unless it was kept.
struct PartFile(Option<std::path::PathBuf>);

impl Drop for PartFile {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn io_err(what: &'static str, e: impl std::fmt::Display) -> nfsstat3 {
    tracing::warn!(kind = what, "{what}: {e}");
    nfsstat3::NFS3ERR_IO
}

/// One object of the merged view.
#[derive(Clone, Debug)]
pub enum View {
    Row(Row),
    Base(NodeRow),
}

impl View {
    pub fn key(&self) -> u64 {
        match self {
            View::Row(r) => r.key,
            View::Base(n) => n.node_id as u64,
        }
    }
    pub fn name(&self) -> &str {
        match self {
            View::Row(r) => &r.name,
            View::Base(n) => &n.name,
        }
    }
    pub fn parent(&self) -> Option<u64> {
        match self {
            View::Row(r) => Some(r.parent),
            View::Base(n) => n.parent_id.map(|p| p as u64),
        }
    }
    pub fn kind(&self) -> Kind {
        match self {
            View::Row(r) => r.kind,
            View::Base(n) => match n.node_type {
                NodeType::File => Kind::File,
                NodeType::Dir => Kind::Dir,
                NodeType::Symlink => Kind::Symlink,
            },
        }
    }
    pub fn size(&self) -> u64 {
        match self {
            View::Row(r) => r.size,
            View::Base(n) => n.size_bytes,
        }
    }
    pub fn mode(&self) -> u32 {
        let m = match self {
            View::Row(r) => r.mode,
            View::Base(n) => n.mode,
        } & 0o7777;
        if m != 0 {
            m
        } else if self.kind() == Kind::Dir {
            0o755
        } else {
            0o644
        }
    }
    pub fn mtime(&self) -> (i64, u32) {
        match self {
            View::Row(r) => r.mtime,
            View::Base(n) => (n.mtime, 0),
        }
    }
    pub fn target(&self) -> Option<String> {
        match self {
            View::Row(r) => r.target.clone(),
            View::Base(n) => n.symlink_target.clone(),
        }
    }
    /// The catalog node whose data backs this file (None if the contents are staged).
    pub fn base_data(&self) -> Option<i64> {
        match self {
            View::Row(r) if r.staged || !r.is_base() => None,
            View::Row(r) => Some(r.key as i64),
            View::Base(n) => Some(n.node_id),
        }
    }
}

/// What became of rows whose item the vault does not have any more ([`State::leave_gone`]).
#[derive(Default)]
pub struct Left {
    /// Old key -> new key.
    pub now: HashMap<u64, u64>,
    /// Changed files that are new items now: key and name.
    changed: Vec<(u64, String)>,
    /// Those that moved to the top folder: key and old name.
    moved: Vec<(u64, String)>,
}

/// Catalog copy + overlay + aliases, behind one lock.
pub struct State {
    pub cat: Catalog,
    /// Goes up when `cat` is replaced: what was looked up before may be somewhere else now.
    generation: u64,
    pub ov: Overlay,
    /// node id -> file id the client knows it by (after a commit re-created it).
    n2i: HashMap<i64, u64>,
    /// File id -> what it stands for. A file id never becomes another item's, because an app may
    /// still have the file open.
    i2n: HashMap<u64, i64>,
    /// The file ids of items whose number is another one's now, until `leave_gone` is through.
    was_known: HashMap<u64, u64>,
    /// The highest number that any catalog here had. See [`State::renumber`].
    highest: i64,
    chunks: HashMap<i64, Arc<Vec<ChunkRef>>>,
    /// When folders last changed, so the client's directory caches are refreshed.
    dir_touched: HashMap<u64, (i64, u32)>,
    epoch: (i64, u32),
    tags: RefCell<TagCache>,
    /// Files that were open for writing when macOS was last asked, and in which app.
    pub open_in: HashMap<u64, String>,
    /// Staged files with other contents than the vault's file in their place: the versions that
    /// were compared, so that a large file is read only once for it.
    differs: HashMap<u64, (u64, i64)>,
    /// An upload that could not be noted when it ended.
    pub unnoted: Option<Unnoted>,
    /// What clients of Local Sharing were told about staged files.
    told: shared::Told,
    /// In a step: what it changes, as it was before.
    before: Option<Before>,
}

/// What an upload did, and the version of the vault that it made.
pub struct Unnoted {
    pub covered: Vec<crate::commit::Covered>,
    pub cat: Catalog,
    pub published: bool,
}

impl Unnoted {
    pub fn new(covered: Vec<crate::commit::Covered>, cat: Catalog, published: bool) -> Unnoted {
        Unnoted {
            covered,
            cat,
            published,
        }
    }
}

/// See [`State::step`].
struct Before {
    /// Set when another one takes its place.
    cat: Option<Catalog>,
    n2i: HashMap<i64, u64>,
    i2n: HashMap<u64, i64>,
    was_known: HashMap<u64, u64>,
    highest: i64,
    dir_touched: HashMap<u64, (i64, u32)>,
    epoch: (i64, u32),
    differs: HashMap<u64, (u64, i64)>,
}

/// Something staged, and what the vault has in its place, which may be the very same thing.
pub struct Twin {
    key: u64,
    version: u64,
    uid: i64,
    path: String,
    data: std::path::PathBuf,
    /// Of the vault's file. Folders and links have been compared.
    sha: Option<Vec<u8>>,
}

impl Twin {
    /// Do they have the same contents?
    pub fn is_same(&self) -> bool {
        use sha2::{Digest, Sha512};
        let Some(sha) = &self.sha else {
            return true;
        };
        let read = || -> std::io::Result<Vec<u8>> {
            let mut f = File::open(&self.data)?;
            let mut h = Sha512::new();
            let mut buf = vec![0u8; 1 << 20];
            loop {
                match std::io::Read::read(&mut f, &mut buf)? {
                    0 => return Ok(h.finalize().to_vec()),
                    n => h.update(&buf[..n]),
                }
            }
        };
        read().is_ok_and(|h| h == *sha)
    }

    pub fn covered(&self) -> crate::commit::Covered {
        crate::commit::Covered {
            key: self.key,
            version: self.version,
            write_no: None,
            path: Some(self.path.clone()),
        }
    }
}

/// What is staged, in numbers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Waiting {
    /// Items that differ from the vault.
    pub items: usize,
    /// Files that stay on this Mac, such as those that macOS makes for itself.
    pub local: usize,
    /// The number of the newest change of these items (0: there is none). Every later change has a
    /// higher one. What macOS does for itself has none.
    pub last_change: u64,
}

/// An item whose tags (or other extended attributes) on the mount differ from the vault's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagChange {
    pub key: u64,
    /// What it has now (none: they were removed).
    pub attrs: Attrs,
}

/// What reading companion files and the catalog's attributes found, so that a status poll or a
/// folder listing does not read them again. A status poll does not count what is staged again
/// either.
#[derive(Default)]
struct TagCache {
    /// The catalog's attributes, loaded on first use.
    vault: Option<Arc<HashMap<i64, Attrs>>>,
    /// Companion files as parsed, by row key and version.
    rows: HashMap<u64, (u64, Option<Attrs>)>,
    /// The differences, for one state of the overlay.
    changes: Option<(u64, Arc<Vec<TagChange>>)>,
    waiting: Option<(u64, Waiting)>,
}

/// How the row of a vault item differs from the vault, apart from its contents and its tags.
pub struct Differs {
    /// It has another name, or is in another folder.
    pub moved: bool,
    /// Its permissions and its date, if they are others.
    pub mode: Option<u32>,
    pub mtime: Option<i64>,
}

pub fn differs(r: &Row, n: &NodeRow) -> Differs {
    Differs {
        moved: Some(r.parent as i64) != n.parent_id || r.name != n.name,
        mode: (r.mode & 0o7777 != n.mode & 0o7777).then_some(r.mode & 0o7777),
        mtime: (r.mtime.0 != n.mtime).then_some(r.mtime.0),
    }
}

/// The item a `._name` companion file belongs to.
fn companion_of(name: &str) -> Option<&str> {
    name.strip_prefix("._").filter(|n| !n.is_empty())
}

/// Why a staged change was not carried out, for the person.
const OLD_VERSION: &str = "It was done with an older version of LockTight, which did not record \
                           exactly which item it meant";

impl State {
    pub fn new(cat: Catalog, ov: Overlay) -> State {
        State {
            highest: cat.last_number().unwrap_or(i64::MAX),
            cat,
            generation: 0,
            ov,
            n2i: HashMap::new(),
            i2n: HashMap::new(),
            was_known: HashMap::new(),
            chunks: HashMap::new(),
            dir_touched: HashMap::new(),
            epoch: (0, 0),
            tags: RefCell::new(TagCache::default()),
            open_in: HashMap::new(),
            differs: HashMap::new(),
            unnoted: None,
            told: shared::Told::default(),
            before: None,
        }
    }

    /// All that `f` changes, or nothing of it, here and on this Mac's disk. A full disk can end it
    /// anywhere, and half of it would show items twice or not at all. It is for changes of many
    /// things: everything is copied first.
    pub fn step<T>(&mut self, f: impl FnOnce(&mut State) -> Result<T>) -> Result<T> {
        self.try_step(f).map_err(|(e, _)| e)
    }

    /// The same. If it fails and had put another catalog in place, that one comes back too.
    pub fn try_step<T>(
        &mut self,
        f: impl FnOnce(&mut State) -> Result<T>,
    ) -> std::result::Result<T, (Error, Option<Box<Catalog>>)> {
        if self.ov.in_step() {
            return f(self).map_err(|e| (e, None));
        }
        self.ov.begin_step().map_err(|e| (e, None))?;
        self.before = Some(Before {
            cat: None,
            n2i: self.n2i.clone(),
            i2n: self.i2n.clone(),
            was_known: self.was_known.clone(),
            highest: self.highest,
            dir_touched: self.dir_touched.clone(),
            epoch: self.epoch,
            differs: self.differs.clone(),
        });
        let done = f(self);
        let end = self.ov.end_step(done.is_ok());
        let before = self.before.take();
        let done = done.and_then(|v| end.map(|()| v));
        let mut undone = None;
        if done.is_err()
            && let Some(b) = before
        {
            undone = (b.cat).map(|cat| Box::new(std::mem::replace(&mut self.cat, cat)));
            (self.n2i, self.i2n, self.was_known) = (b.n2i, b.i2n, b.was_known);
            (self.highest, self.dir_touched, self.epoch) = (b.highest, b.dir_touched, b.epoch);
            self.differs = b.differs;
            self.generation += 1;
            self.chunks.clear();
            self.tags = RefCell::default();
        }
        done.map_err(|e| (e, undone))
    }

    /// Store a row, with the identity of the catalog items it refers to.
    pub fn put(&mut self, r: Row) -> Result<u64> {
        let (key, parent) = (r.key, r.parent);
        let known = [key, parent].into_iter().filter(|k| *k < OVERLAY_BASE);
        let uids = known
            .map(|k| Ok((k, self.cat.uid_of(k as i64)?)))
            .collect::<Result<Vec<_>>>()?;
        self.ov.replace(None, Some(r), &uids)?;
        Ok(self.ov.get(key).map_or(0, |r| r.version))
    }

    /// Remember which item number `key` means now. Rows are brought in line with the catalog
    /// whenever it changes (`reconcile`), so what the catalog says is right for them.
    pub fn note_uid(&mut self, key: u64) -> Result<()> {
        if key < OVERLAY_BASE {
            let uid = self.cat.uid_of(key as i64)?;
            self.ov.set_base_uid(key, uid)?;
        }
        Ok(())
    }

    /// Is number `key` still the live item that a row meant by it?
    fn same_item(&self, key: u64) -> Result<bool> {
        if key == ROOT {
            return Ok(true); // the top folder is never removed
        }
        let live = self
            .cat
            .node(key as i64)?
            .is_some_and(|n| n.deleted_at.is_none());
        // Without a recorded identity nothing says that it is.
        let was = self.ov.base_uid(key);
        Ok(live && was.is_some() && self.cat.uid_of(key as i64)? == was)
    }

    /// Staged files whose place in the vault has another file of the same size, and new folders
    /// and links that the vault has as well.
    ///
    /// An upload first changes the vault, and then notes here that it did. When LockTight is cut
    /// off in between (the power fails, or its process is ended), the vault's files are the ones
    /// that wait here, and must not be taken for someone else's newer versions.
    pub fn twins(&self, cat: &Catalog) -> Result<Vec<Twin>> {
        let mut found = Vec::new();
        for r in self.ov.rows() {
            let attached = self.ov.attached(r.key);
            if r.deleted
                || (r.is_base() && !r.staged && attached.is_none())
                || self.local_only(r.key)
            {
                continue;
            }
            let Some(path) = self.path_of(r.key) else {
                continue;
            };
            let Some(n) = cat.resolve(&path)? else {
                continue;
            };
            if !self.same_folder(r.parent, n.parent_id, cat)? {
                continue;
            }
            // Uploaded as it is, by an upload that was cut off before storage had all of it.
            if r.key == n.node_id as u64
                && attached.is_some_and(|a| a.version == r.version)
                && self.ov.base_uid(r.key) == cat.uid_of(n.node_id)?
            {
                // Later writes are only in the file, not in the row, if LockTight was ended then.
                let sure = !self.ov.unsynced().contains(&r.key)
                    && !self.ov.incomplete().contains_key(&r.key);
                let sha = match r.kind {
                    Kind::File if r.staged && !sure => match n.sha512 {
                        Some(sha) => Some(sha),
                        None => continue,
                    },
                    _ => None,
                };
                found.push(Twin {
                    key: r.key,
                    version: r.version,
                    uid: n.node_id,
                    path,
                    data: self.ov.data_path(r.key),
                    sha,
                });
                continue;
            }
            if r.is_base() && !r.staged {
                continue;
            }
            let id = n.node_id as u64;
            let uid = cat.uid_of(n.node_id)?.unwrap_or(n.node_id);
            // An edit of that very item, or one whose place is taken here by something else.
            let known = r.key == id && self.ov.base_uid(id) == Some(uid);
            if known
                || (r.key != id && self.ov.get(id).is_some())
                || self.differs.get(&r.key) == Some(&(r.version, uid))
            {
                continue;
            }
            let sha = match r.kind {
                Kind::Dir if n.is_dir() => None,
                Kind::Symlink if n.symlink_target.is_some() && n.symlink_target == r.target => None,
                Kind::File if n.size_bytes == r.size && n.sha512.is_some() => n.sha512,
                _ => continue,
            };
            found.push(Twin {
                key: r.key,
                version: r.version,
                uid,
                path,
                data: self.ov.data_path(r.key),
                sha,
            });
        }
        Ok(found)
    }

    /// Is folder `here` the vault's folder `there`, or a new one that became it? The same path is
    /// not enough: a folder may have been moved away, and another one to its place.
    fn same_folder(&self, here: u64, there: Option<i64>, cat: &Catalog) -> Result<bool> {
        let (mut here, mut there) = (here, there);
        while let Some(t) = there {
            if here < OVERLAY_BASE {
                return Ok(here == t as u64);
            }
            // One that has a place of its own here is not it.
            if self.ov.get(t as u64).is_some_and(|x| !x.deleted) {
                return Ok(false);
            }
            let (Some(r), Some(n)) = (self.ov.get(here), cat.node(t)?) else {
                return Ok(false);
            };
            (here, there) = (r.parent, n.parent_id);
        }
        Ok(false)
    }

    /// These are not the same after all.
    pub fn note_differs(&mut self, l: &[Twin]) {
        self.differs.retain(|k, _| self.ov.get(*k).is_some());
        self.differs
            .extend(l.iter().map(|t| (t.key, (t.version, t.uid))));
    }

    // ---- Finder tags and other extended attributes ------------------------------------------
    //
    // On a network disk macOS keeps them in a `._name` file next to `name`. Here such a file is
    // a local-only row; the vault stores what it says with the item itself, and a companion
    // file is made from that when macOS asks for one.

    /// The vault's attributes of a catalog item (none for an item created on the mount).
    pub fn vault_tags(&self, key: u64) -> Attrs {
        if key >= OVERLAY_BASE {
            return Attrs::default();
        }
        let mut c = self.tags.borrow_mut();
        let all = c.vault.get_or_insert_with(|| {
            Arc::new(self.cat.all_attrs().unwrap_or_else(|e| {
                tracing::warn!("read the vault's tags: {e}");
                HashMap::new()
            }))
        });
        all.get(&(key as i64)).cloned().unwrap_or_default()
    }

    /// The file or folder that this companion row describes, if it is there and is uploaded.
    pub fn described_by(&self, r: &Row) -> Option<u64> {
        if r.deleted || r.kind != Kind::File {
            return None;
        }
        let x = self.lookup(r.parent, companion_of(&r.name)?)?;
        let real = self.view(x)?.kind() != Kind::Symlink && !self.local_only(x);
        real.then_some(x)
    }

    /// What a companion row says (`None` while macOS is still writing it).
    fn companion_tags(&self, r: &Row) -> Option<Attrs> {
        if let Some((v, a)) = self.tags.borrow().rows.get(&r.key)
            && *v == r.version
        {
            return a.clone();
        }
        let a = std::fs::read(self.ov.data_path(r.key))
            .ok()
            .and_then(|d| Attrs::from_apple_double(&d));
        self.tags
            .borrow_mut()
            .rows
            .insert(r.key, (r.version, a.clone()));
        a
    }

    /// Items whose tags on the mount differ from the vault's, in key order.
    pub fn tag_changes(&self) -> Arc<Vec<TagChange>> {
        let generation = self.ov.generation();
        if let Some((g, c)) = &self.tags.borrow().changes
            && *g == generation
        {
            return c.clone();
        }
        let mut now: std::collections::BTreeMap<u64, Attrs> = self
            .ov
            .cleared()
            .iter()
            .filter(|k| self.view(**k).is_some() && !self.local_only(**k))
            .map(|k| (*k, Attrs::default()))
            .collect();
        for r in self.ov.rows() {
            if companion_of(&r.name).is_some()
                && let Some(x) = self.described_by(r)
                && let Some(a) = self.companion_tags(r)
            {
                now.insert(x, a);
            }
        }
        let out: Vec<TagChange> = now
            .into_iter()
            .filter(|(k, a)| *a != self.vault_tags(*k))
            .map(|(key, attrs)| TagChange { key, attrs })
            .collect();
        let out = Arc::new(out);
        let mut c = self.tags.borrow_mut();
        c.rows.retain(|k, _| self.ov.get(*k).is_some());
        c.changes = Some((generation, out.clone()));
        out
    }

    /// The row of a vault item says nothing that the vault does not say as well: the item was moved
    /// away and back, for example.
    fn says_the_same(&self, r: &Row) -> bool {
        r.is_base()
            && !r.staged
            && !r.deleted
            && (self.cat.node(r.key as i64).ok().flatten())
                .filter(|n| n.deleted_at.is_none())
                .map(|n| differs(r, &n))
                .is_some_and(|d| !d.moved && d.mode.is_none() && d.mtime.is_none())
    }

    /// What is staged, in numbers.
    pub fn waiting(&self) -> Waiting {
        let generation = self.ov.generation();
        if let Some((g, w)) = self.tags.borrow().waiting
            && g == generation
        {
            return w;
        }
        let mut w = Waiting::default();
        let tags = self.tag_changes();
        // Items with changed tags that nothing else is said of.
        let mut tags_only: HashSet<u64> = tags.iter().map(|c| c.key).collect();
        for r in self.ov.rows() {
            if !r.deleted && self.local_only(r.key) {
                match self.described_by(r) {
                    None => w.local += 1,
                    // What a companion file says counts if the vault says something else.
                    Some(x) if tags.binary_search_by_key(&x, |c| c.key).is_ok() => {
                        w.last_change = w.last_change.max(r.version);
                    }
                    Some(_) => {}
                }
            } else if (r.is_base() || !r.deleted) && !self.says_the_same(r) {
                w.items += 1;
                w.last_change = w.last_change.max(r.version);
                tags_only.remove(&r.key);
            }
        }
        w.items += tags_only.len();
        if tags.iter().any(|c| self.ov.cleared().contains(&c.key)) {
            w.last_change = w.last_change.max(self.ov.cleared_no());
        }
        self.tags.borrow_mut().waiting = Some((generation, w));
        w
    }

    /// macOS asks for the companion file of an item that has tags in the vault: make it.
    fn make_companion(&mut self, dir: u64, name: &str) -> Result<Option<u64>> {
        let Some(x) = companion_of(name).and_then(|n| self.lookup(dir, n)) else {
            return Ok(None);
        };
        if self.ov.cleared().contains(&x) {
            return Ok(None);
        }
        let attrs = self.vault_tags(x);
        let Some(v) = self.view(x).filter(|_| !attrs.is_empty()) else {
            return Ok(None);
        };
        let key = self.write_companion(dir, name, &attrs, v.mtime())?;
        self.ov.set_tag_base(key, &attrs)?;
        Ok(Some(key))
    }

    fn write_companion(
        &mut self,
        dir: u64,
        name: &str,
        attrs: &Attrs,
        mtime: (i64, u32),
    ) -> Result<u64> {
        let mut r = MountFs::new_row(self, dir, name, Kind::File, 0o644)?;
        let data = attrs.to_apple_double();
        r.size = data.len() as u64;
        r.mtime = mtime;
        let key = r.key;
        self.put_file(r, &data)?;
        Ok(key)
    }

    /// Store the row of a new file with these contents. If that fails, nothing of it stays.
    fn put_file(&mut self, r: Row, data: &[u8]) -> Result<()> {
        let key = r.key;
        let done = (|| {
            self.ov.will_change(key)?;
            std::fs::write(self.ov.data_path(key), data)?;
            self.put(r)
        })();
        if done.is_err() {
            self.ov.take_back(key);
        }
        done.map(drop)
    }

    /// Switch to the vault's current catalog, and let companion files follow it. Next comes
    /// [`State::reconcile`].
    pub fn follow_vault(
        &mut self,
        cat: Catalog,
        changed_remotely: bool,
        published: bool,
    ) -> Result<Left> {
        self.set_catalog(cat, changed_remotely)?;
        let left = self.leave_gone(published)?;
        self.follow_tags(true)?;
        Ok(left)
    }

    /// Compare companion files with the vault. With `update`, those not changed on this Mac now
    /// say what the vault says (another Mac may have changed it, also while this one was
    /// locked); those changed here keep the change.
    pub fn follow_tags(&mut self, update: bool) -> Result<()> {
        let companions: Vec<Row> = self
            .ov
            .rows()
            .filter(|r| !r.deleted && companion_of(&r.name).is_some())
            .cloned()
            .collect();
        for r in companions {
            let item = self.described_by(&r);
            let vault = item.map(|x| self.vault_tags(x)).unwrap_or_default();
            let base = self.ov.tag_base(r.key);
            if vault == base {
                continue;
            }
            if update && self.companion_tags(&r).as_ref() == Some(&base) {
                if vault.is_empty() {
                    self.ov.remove(r.key, false)?;
                    continue;
                }
                let data = vault.to_apple_double();
                self.ov.will_change(r.key)?;
                std::fs::write(self.ov.data_path(r.key), &data)?;
                self.ov.touch(r.key, data.len() as u64, now());
            }
            if item.is_some() {
                self.ov.set_tag_base(r.key, &vault)?;
            }
        }
        self.tidy_tags()
    }

    /// Forget removals of tags that the vault no longer has.
    fn tidy_tags(&mut self) -> Result<()> {
        let done: Vec<u64> = self
            .ov
            .cleared()
            .iter()
            .copied()
            .filter(|k| self.vault_tags(*k).is_empty())
            .collect();
        for k in done {
            self.ov.set_cleared(k, false)?;
        }
        Ok(())
    }

    pub fn present(&self, key: u64) -> u64 {
        if key < OVERLAY_BASE {
            self.n2i.get(&(key as i64)).copied().unwrap_or(key)
        } else {
            key
        }
    }

    pub fn canon(&self, ino: u64) -> u64 {
        let mut at = ino;
        while let Some(&n) = self.i2n.get(&at) {
            at = n as u64;
            // Only keys of the overlay are never given out again, so only those are file ids too.
            if at < OVERLAY_BASE {
                break;
            }
        }
        at
    }

    /// The same, for something that will be changed. An item gets another key when its upload
    /// ends, so a key is good only while the state stays locked: after the lock was let go, ask
    /// again.
    fn key(&self, ino: u64) -> std::result::Result<u64, nfsstat3> {
        if ino >= ZIP_BASE {
            return Err(nfsstat3::NFS3ERR_ROFS);
        }
        Ok(self.canon(ino))
    }

    /// Remember that item `key` is what the client knows as `ino`.
    pub fn alias(&mut self, key: u64, ino: u64) -> Result<()> {
        let old = match key == ino {
            true => self.i2n.remove(&ino),
            false => self.i2n.insert(ino, key as i64),
        };
        if let Some(old) = old
            && self.n2i.get(&old) == Some(&ino)
        {
            self.n2i.remove(&old);
        }
        if key == ino {
            self.n2i.remove(&(key as i64));
            return Ok(());
        }
        if key < OVERLAY_BASE {
            self.n2i.insert(key as i64, ino);
        }
        // The item with that number, if it is there or comes back, needs another file id.
        if ino < OVERLAY_BASE && !self.n2i.contains_key(&(ino as i64)) {
            let own = self.ov.new_key()?;
            self.n2i.insert(ino as i64, own);
            self.i2n.insert(own, ino as i64);
        }
        Ok(())
    }

    /// Nobody has seen any file id yet.
    pub fn forget_file_ids(&mut self) {
        self.n2i.clear();
        self.i2n.clear();
    }

    /// The catalog was `old`. A number in the new one may be another item's now: that of an item
    /// that was removed for good, or of one in an unfinished version that was dropped for another
    /// Mac's. The client may know that number, so such items get new file ids.
    ///
    /// A new item gets a number above all others. So below the highest one that is still the same
    /// item, no number was given out again.
    fn renumber(&mut self, old: &Catalog) -> Result<()> {
        let last = self.cat.last_number()?;
        let mut same = last.min(old.last_number()?);
        while same > 0 {
            let uid = self.cat.uid_of(same)?;
            if uid.is_some() && uid == old.uid_of(same)? {
                break;
            }
            same -= 1;
        }
        for x in same + 1..=last.min(self.highest) {
            if self.cat.node(x)?.is_none() {
                continue;
            }
            let ino = self.n2i.remove(&x).unwrap_or(x as u64);
            self.was_known.insert(x as u64, ino);
            self.i2n.insert(ino, OVERLAY_BASE as i64); // no item ever has that key
            let own = self.ov.new_key()?;
            self.alias(x as u64, own)?;
        }
        self.highest = self.highest.max(last);
        Ok(())
    }

    /// What was `old` before the catalog changed is `new` now. Files that are open stay open.
    fn follow(&mut self, old: u64, new: u64) -> Result<()> {
        let there = (self.cat.node(old as i64)?).is_some_and(|n| n.deleted_at.is_none());
        let ino = match self.was_known.remove(&old) {
            Some(ino) => ino,
            None if there => return Ok(()),
            None => self.present(old),
        };
        self.alias(new, ino)
    }

    pub fn view(&self, key: u64) -> Option<View> {
        if let Some(r) = self.ov.get(key) {
            return (!r.deleted).then(|| View::Row(r.clone()));
        }
        if key >= OVERLAY_BASE {
            return None;
        }
        self.cat
            .node(key as i64)
            .ok()
            .flatten()
            .filter(|n| n.deleted_at.is_none())
            .map(View::Base)
    }

    fn base_dir_of(&self, dir: u64) -> Option<i64> {
        if dir >= OVERLAY_BASE {
            return None;
        }
        match self.ov.get(dir) {
            Some(r) if r.deleted => None,
            _ => Some(dir as i64),
        }
    }

    /// The item `name` in folder `dir`. Programs may ask with another spelling than the one that a
    /// folder shows: macOS takes the letters of a path apart (`é` as `e` and an accent). An item
    /// with exactly this name comes first.
    pub fn lookup(&self, dir: u64, name: &str) -> Option<u64> {
        if let Some(r) = self.ov.live(dir, name) {
            return Some(r.key);
        }
        let d = self.base_dir_of(dir);
        if let Some(d) = d
            && let Some(n) = self.cat.child(d, name).ok().flatten()
            && self.shows(&n)
        {
            return Some(n.node_id as u64);
        }
        if name.is_ascii() {
            return None;
        }
        if let Some(r) = self.ov.alike(dir, name).first() {
            return Some(r.key);
        }
        let mut found = self.cat.alike(d?, name).ok()?.into_iter();
        Some(found.find(|n| self.shows(n))?.node_id as u64)
    }

    /// Is the vault's item `n` to be seen at its place? Not if it was moved, renamed or deleted on
    /// the mount, or if something new is there.
    fn shows(&self, n: &NodeRow) -> bool {
        self.ov.get(n.node_id as u64).is_none() && self.successor(n).is_none()
    }

    /// What is now, on the mount, in the place that item `n` has in the vault.
    fn successor(&self, n: &NodeRow) -> Option<&Row> {
        let dir = n.parent_id? as u64;
        let other = |r: &&Row| r.key != n.node_id as u64;
        if let Some(r) = self.ov.live(dir, &n.name) {
            return Some(r).filter(other);
        }
        // With another spelling it is in the place of the one item that its name stands for.
        let mut alike = self.ov.alike(dir, &n.name).into_iter().filter(other);
        alike.find(|r| {
            let there = self.cat.child_alike(dir as i64, &r.name).ok().flatten();
            there.is_some_and(|t| t.node_id == n.node_id)
        })
    }

    /// The name for something new in folder `dir`: spelled like what it takes the place of here or
    /// in the vault, if that differs. Otherwise the vault would get two that look the same.
    fn spelled(&self, dir: u64, name: String) -> String {
        if name.is_ascii() {
            return name;
        }
        if let Some(v) = self.lookup(dir, &name).and_then(|k| self.view(k)) {
            return v.name().to_string();
        }
        let there = self
            .vault_dir_of(dir)
            .and_then(|d| self.cat.child_alike(d, &name).ok().flatten());
        there.map_or(name, |n| n.name)
    }

    /// The item at a path.
    pub fn find(&self, path: &str) -> Option<u64> {
        let mut names = path.split('/').filter(|p| !p.is_empty());
        names.try_fold(ROOT, |dir, name| self.lookup(dir, name))
    }

    /// Where something that is kept offline is now. The path comes first, because many programs
    /// save a file by putting a new one in its place. An item that is not there was renamed.
    fn find_kept(&self, path: &str, k: &Kept) -> Option<u64> {
        if let Some(key) = self.find(path) {
            return Some(key);
        }
        let node = |uid| Some(self.cat.node_by_uid(uid).ok()??.node_id as u64);
        let new = k.new.map(|id| self.canon(id));
        let found = [new, k.uid.and_then(node)];
        (found.into_iter().flatten()).find(|key| self.path_of(*key).is_some())
    }

    /// What says which item `key` is when it gets another name. For one that is not in the vault
    /// yet, that is also what it replaced, which is there again when the change is discarded.
    fn kept(&self, key: u64) -> Kept {
        let uid = |key: u64| self.cat.uid_of(key as i64).ok().flatten();
        if key < OVERLAY_BASE {
            return Kept {
                uid: uid(key),
                new: None,
            };
        }
        let replaced = self.ov.get(key).and_then(|r| {
            let here = |o: &&Row| o.deleted && o.parent == r.parent && same(&o.name, &r.name);
            let gone = self.ov.rows().filter(|o| o.is_base()).find(here);
            let there = || (self.cat.child_alike(self.base_dir_of(r.parent)?, &r.name)).ok()?;
            gone.map(|o| o.key)
                .or_else(|| Some(there()?.node_id as u64))
        });
        Kept {
            uid: replaced.and_then(uid),
            new: Some(self.present(key)),
        }
    }

    /// The files at and below `key` that have their contents in the vault.
    fn files_below(&self, key: u64) -> Vec<i64> {
        let mut out = Vec::new();
        let mut stack = vec![key];
        while let Some(k) = stack.pop() {
            let Some(v) = self.view(k) else { continue };
            match v.kind() {
                Kind::Dir => stack.extend(self.children(k).iter().map(|c| c.key())),
                Kind::File => out.extend(v.base_data()),
                Kind::Symlink => {}
            }
        }
        out
    }

    pub fn children(&self, dir: u64) -> Vec<View> {
        let mut out: Vec<View> = self
            .ov
            .kids(dir)
            .into_iter()
            .map(|r| View::Row(r.clone()))
            .collect();
        if let Some(d) = self.base_dir_of(dir) {
            for n in self.cat.children(d, false).unwrap_or_default() {
                if self.shows(&n) {
                    out.push(View::Base(n));
                }
            }
        }
        out
    }

    /// Path in the merged view (`None` if the object or a parent is gone).
    pub fn path_of(&self, key: u64) -> Option<String> {
        let mut parts = Vec::new();
        let mut k = key;
        for _ in 0..LOOP {
            if k == ROOT {
                parts.reverse();
                return Some(format!("/{}", parts.join("/")));
            }
            let v = self.view(k)?;
            parts.push(v.name().to_string());
            k = v.parent()?;
        }
        None
    }

    /// How many folders there are around the items in folder `dir`.
    fn depth(&self, dir: u64) -> usize {
        let up = |k: &u64| self.view(*k).and_then(|v| v.parent());
        std::iter::successors(Some(dir), up).take(LOOP).count()
    }

    /// Whether item `k` is `key`, or somewhere in that folder.
    fn is_in(&self, k: u64, key: u64) -> bool {
        let up = |k: &u64| self.view(*k).and_then(|v| v.parent());
        std::iter::successors(Some(k), up)
            .take(LOOP)
            .any(|k| k == key)
    }

    /// True if `key` or one of its parents has a macOS clutter name (never committed).
    pub fn local_only(&self, key: u64) -> bool {
        let mut k = key;
        for _ in 0..LOOP {
            if k == ROOT {
                return false;
            }
            let Some(v) = self.view(k) else { return false };
            if is_macos_clutter(v.name()) {
                return true;
            }
            let Some(p) = v.parent() else { return false };
            k = p;
        }
        false
    }

    /// Has something else taken the place that item `n` has in the vault?
    pub fn place_is_taken(&self, n: &NodeRow) -> bool {
        self.successor(n).is_some()
    }

    /// Is `anc` the same as, or a parent of, `key`?
    fn is_within(&self, key: u64, anc: u64) -> bool {
        let mut k = key;
        for _ in 0..LOOP {
            if k == anc {
                return true;
            }
            match self.view(k).and_then(|v| v.parent()) {
                Some(p) => k = p,
                None => return false,
            }
        }
        false
    }

    /// Is `key` an item in the vault, or a new folder that has some in it?
    fn has_vault_items(&self, key: u64) -> bool {
        key < OVERLAY_BASE
            || self
                .ov
                .rows()
                .any(|r| r.is_base() && !r.deleted && self.is_within(r.key, key))
    }

    /// The row for `key`, created from its catalog node if needed (not yet stored).
    pub fn row_of(&self, key: u64) -> Option<Row> {
        match self.view(key)? {
            View::Row(r) => Some(r),
            View::Base(n) => Some(Row {
                key,
                parent: n.parent_id.unwrap_or(ROOT_ID) as u64,
                name: n.name.clone(),
                kind: View::Base(n.clone()).kind(),
                size: n.size_bytes,
                mode: n.mode,
                mtime: (n.mtime, 0),
                target: n.symlink_target.clone(),
                staged: false,
                deleted: false,
                local_only: false,
                version: 0,
            }),
        }
    }

    pub fn chunks(&mut self, node: i64) -> Result<Arc<Vec<ChunkRef>>> {
        if let Some(c) = self.chunks.get(&node) {
            return Ok(c.clone());
        }
        let c = Arc::new(chunks_of(&self.cat.extents_of(node)?)?);
        if self.chunks.len() > 4096 {
            self.chunks.clear();
        }
        self.chunks.insert(node, c.clone());
        Ok(c)
    }

    fn touch_dir(&mut self, dir: u64) {
        let t = now();
        self.dir_touched.insert(dir, t);
    }

    /// Replace the catalog copy (after a commit or sync). `changed_remotely` refreshes every
    /// folder's time so the client re-reads listings.
    pub fn set_catalog(&mut self, cat: Catalog, changed_remotely: bool) -> Result<()> {
        let old = std::mem::replace(&mut self.cat, cat);
        let done = self.renumber(&old);
        if let Some(b) = &mut self.before {
            b.cat.get_or_insert(old);
        }
        done?;
        self.generation += 1;
        self.chunks.clear();
        let mut c = self.tags.borrow_mut();
        c.vault = None;
        c.changes = None;
        c.waiting = None;
        drop(c);
        if changed_remotely {
            self.epoch = now();
        }
        Ok(())
    }

    /// Make every folder look changed, so the client re-reads listings.
    pub fn bump_epoch(&mut self) {
        self.epoch = now();
    }

    fn dir_mtime(&self, key: u64, own: (i64, u32)) -> (i64, u32) {
        let t = self.dir_touched.get(&key).copied().unwrap_or((0, 0));
        own.max(t).max(self.epoch)
    }

    /// The first step after the catalog changed underneath (another Mac's commit): fix rows whose
    /// catalog node is gone. Staged contents and folders become new items, deletes and moves are
    /// dropped, and rows left without a parent move to the top folder.
    ///
    /// `published`: storage has this version. If not, another Mac's may still take its place, so
    /// what was deleted with it stays noted.
    pub fn leave_gone(&mut self, published: bool) -> Result<Left> {
        let mut left = Left::default();
        let gone: Vec<u64> = self
            .ov
            .referenced()
            .into_iter()
            .map(|k| Ok((k, self.same_item(k)?)))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .filter_map(|(k, same)| (!same).then_some(k))
            .collect();
        // A removed item's number may already be another item's: nothing here may touch that one.
        for k in &gone {
            self.ov.set_cleared(*k, false)?;
        }
        let base: Vec<Row> = self
            .ov
            .rows()
            .filter(|r| gone.contains(&r.key))
            .cloned()
            .collect();
        for r in base {
            if r.deleted
                && !published
                && self.ov.base_uid(r.key).is_some()
                && self.cat.uid_of(r.key as i64)? == self.ov.base_uid(r.key)
            {
                continue;
            }
            if let Some(a) = self.ov.attached(r.key) {
                // The version that it was uploaded with never got to storage, and another Mac's
                // took its place. So it is what it was before that.
                let there = a.uid.is_some()
                    && (a.was == r.key || self.ov.get(a.was).is_none())
                    && self.cat.uid_of(a.was as i64)? == a.uid
                    && (self.cat.node(a.was as i64)?).is_some_and(|n| n.deleted_at.is_none());
                if r.deleted {
                    self.ov.remove(r.key, false)?;
                    if there && let Some(mut d) = self.row_of(a.was) {
                        d.deleted = true;
                        self.put(d)?;
                    }
                    continue;
                }
                if !there && !r.staged && r.kind == Kind::File {
                    // Its contents were only in the vault, and the other Mac removed them there.
                    self.ov.remove(r.key, false)?;
                    continue;
                }
                let free = a.was >= OVERLAY_BASE && self.ov.get(a.was).is_none();
                let k = if there || free {
                    a.was
                } else {
                    self.ov.new_key()?
                };
                self.ov.rekey(r.key, k)?;
                self.note_uid(k)?;
                self.follow(r.key, k)?;
                left.now.insert(r.key, k);
                continue;
            }
            if r.deleted || (!r.staged && r.kind != Kind::Dir) {
                self.ov.remove(r.key, false)?;
            } else {
                let k = self.ov.new_key()?;
                self.ov.rekey(r.key, k)?;
                self.follow(r.key, k)?;
                left.now.insert(r.key, k);
                if r.kind != Kind::Dir {
                    left.changed.push((k, r.name));
                }
            }
        }
        self.was_known.clear();
        // A folder changed here got a new number above, and what is in it went along. For the rest,
        // the folder is gone.
        let orphans: Vec<Row> = self
            .ov
            .rows()
            .filter(|r| !r.deleted && (self.view(r.parent).is_none() || gone.contains(&r.parent)))
            .cloned()
            .collect();
        for mut r in orphans {
            if r.local_only {
                self.ov.remove(r.key, false)?;
                continue;
            }
            r.parent = ROOT;
            let name = self.free_name(&r.name);
            left.moved.push((r.key, r.name));
            r.name = name;
            self.put(r)?;
        }
        Ok(left)
    }

    /// The last step after the catalog changed underneath. Whatever would now replace something
    /// that it was not made from is held back. Returns what to tell the person.
    pub fn reconcile(&mut self, left: Left) -> Result<Vec<String>> {
        let mut notes = Vec::new();
        for (key, was) in left.moved {
            if let Some(r) = self.ov.get(key) {
                notes.push(format!(
                    "{was}: its folder is gone; moved to the top as {}",
                    r.name
                ));
            }
        }
        self.note_uids()?;
        self.hold_conflicts()?;
        for (key, name) in left.changed {
            if self.ov.get(key).is_none() {
                continue; // the vault has the very same
            }
            notes.push(if self.ov.conflict(key).is_some() {
                format!(
                    "The vault got another version of {name} after you changed it. Yours is held \
                     back until you decide"
                )
            } else {
                format!(
                    "{name} was removed from the vault after you changed it. Your version is kept \
                     as a new item"
                )
            });
        }
        Ok(notes)
    }

    /// The folder in the vault that things in folder `dir` go into. A new folder with the name of
    /// one that is there becomes one with it.
    fn vault_dir_of(&self, dir: u64) -> Option<i64> {
        let mut names = Vec::new();
        let mut d = dir;
        let mut at = loop {
            if let Some(b) = self.base_dir_of(d) {
                break b;
            }
            let r = self.ov.get(d).filter(|r| !r.deleted)?;
            names.push(r.name.clone());
            d = r.parent;
        };
        for name in names.iter().rev() {
            let n = self.cat.child_alike(at, name).ok().flatten()?;
            if !n.is_dir() || self.ov.get(n.node_id as u64).is_some() {
                return None;
            }
            at = n.node_id;
        }
        Some(at)
    }

    /// The live item that the vault has where row `r` goes, other than `r` itself.
    pub fn vault_item_at(&self, r: &Row) -> Result<Option<NodeRow>> {
        if r.is_base() {
            // Where it is in the vault nothing else can be.
            let n = self.cat.node(r.key as i64)?;
            if n.is_some_and(|n| n.parent_id == Some(r.parent as i64) && n.name == r.name) {
                return Ok(None);
            }
        }
        let Some(d) = self.vault_dir_of(r.parent) else {
            return Ok(None);
        };
        let n = self.cat.child_alike(d, &r.name)?;
        Ok(n.filter(|n| n.node_id as u64 != r.key))
    }

    /// The item in the vault that `r` would replace although nobody said so: it came there after
    /// `r` was made. (One that Finder replaced has a row that says so.) With its lasting identity.
    fn in_the_way(&self, r: &Row) -> Result<Option<(NodeRow, i64)>> {
        if r.deleted || self.local_only(r.key) {
            return Ok(None);
        }
        let Some(n) = self.vault_item_at(r)? else {
            return Ok(None);
        };
        // Two folders become one.
        let both = !r.is_base() && r.kind == Kind::Dir && n.is_dir();
        if both || self.ov.get(n.node_id as u64).is_some() {
            return Ok(None);
        }
        let mut uid = self.cat.uid_of(n.node_id)?.unwrap_or(n.node_id);
        if n.is_dir() {
            // What the person says about a folder is about everything in it.
            let mut all = Vec::new();
            for (_, x) in self.cat.subtree(n.node_id, false)? {
                all.push(self.cat.uid_of(x.node_id)?.unwrap_or(x.node_id));
            }
            all.sort_unstable();
            let all: Vec<u8> = all.iter().flat_map(|u| u.to_le_bytes()).collect();
            let h = locktight_core::crypto::sha512(&all);
            uid = i64::from_le_bytes(h[..8].try_into().unwrap());
        }
        Ok(Some((n, uid)))
    }

    /// [`State::in_the_way`], unless the person chose to replace exactly that one.
    pub fn conflicts_with(&self, r: &Row) -> Result<Option<NodeRow>> {
        Ok(self
            .in_the_way(r)?
            .filter(|(_, uid)| self.ov.conflict(r.key) != Some((*uid, true)))
            .map(|(n, _)| n))
    }

    /// Hold row `key` back if it would replace something it was not made from, and let it go
    /// when it does not any more.
    fn check_conflict(&mut self, key: u64) -> Result<()> {
        let Some(r) = self.ov.get(key).cloned() else {
            return Ok(());
        };
        let why = if r.is_base() && !r.staged {
            HELD_PLACE
        } else {
            HELD_CONFLICT
        };
        let held = self.ov.incomplete().get(&key).cloned();
        let ours = held
            .as_deref()
            .is_some_and(|h| h == HELD_PLACE || h == HELD_CONFLICT);
        match self.in_the_way(&r)? {
            None => {
                self.ov.set_conflict(key, None)?;
                if ours {
                    self.ov.clear_incomplete(key)?;
                }
            }
            Some((_, uid)) if self.ov.conflict(key) == Some((uid, true)) => {}
            Some((_, uid)) => {
                self.ov.set_conflict(key, Some((uid, false)))?;
                if held.is_none() || (ours && held.as_deref() != Some(why)) {
                    self.ov.set_incomplete(key, why.into())?;
                }
            }
        }
        Ok(())
    }

    /// What the vault has in folder `dir`, which was deleted on the mount, that nobody deleted.
    /// Only an empty folder can be deleted there. So everything that was in it has a row of its
    /// own, which says that it was deleted or moved away, and what has none came later.
    fn unseen_in(&self, dir: i64, found: &mut Vec<String>) -> Result<()> {
        for n in self.cat.children(dir, false)? {
            match self.ov.get(n.node_id as u64) {
                Some(r) if r.deleted && n.is_dir() => self.unseen_in(n.node_id, found)?,
                Some(r) if r.deleted || r.parent != dir as u64 => {}
                _ => found.push(self.cat.path_of(n.node_id)?),
            }
        }
        Ok(())
    }

    /// Folders that were deleted on the mount, and that got something new in the vault since, are
    /// not deleted: they are back, with what is new. The rest of them stays deleted.
    fn keep_new_items(&mut self) -> Result<()> {
        let folders: Vec<u64> = (self.ov.rows())
            .filter(|r| r.deleted && r.is_base() && r.kind == Kind::Dir)
            .map(|r| r.key)
            .collect();
        let mut back = Vec::new();
        for key in folders {
            let mut new = Vec::new();
            self.unseen_in(key as i64, &mut new)?;
            if !new.is_empty() {
                back.push((self.cat.path_of(key as i64)?, key, new));
            }
        }
        back.sort();
        for (i, (path, key, new)) in back.iter().enumerate() {
            self.ov.remove(*key, false)?;
            // The folder around it says it.
            if back[..i]
                .iter()
                .any(|b| path.starts_with(&format!("{}/", b.0)))
            {
                continue;
            }
            self.ov.add_note(format!(
                "The folder {path} was not deleted, because the vault got something new in it after \
                 you deleted it: {}{}. Delete the folder again if you do not want that either.",
                new[..new.len().min(3)].join(", "),
                match new.len() {
                    n if n > 3 => format!(" and {} more", n - 3),
                    _ => String::new(),
                }
            ))?;
        }
        if !back.is_empty() {
            self.bump_epoch();
        }
        Ok(())
    }

    /// [`State::check_conflict`] for everything that is staged, and the same for what a deleted
    /// folder would take along.
    pub fn hold_conflicts(&mut self) -> Result<()> {
        self.keep_new_items()?;
        let keys: Vec<u64> = self
            .ov
            .rows()
            .filter(|r| !r.deleted)
            .map(|r| r.key)
            .collect();
        for k in keys {
            self.check_conflict(k)?;
        }
        Ok(())
    }

    fn note_uids(&mut self) -> Result<()> {
        for k in self.ov.referenced() {
            self.note_uid(k)?;
        }
        self.ov.prune_base_uids()
    }

    /// A name for something that moves to the top folder.
    fn free_name(&self, name: &str) -> String {
        let mut free = name.to_string();
        let mut n = 1;
        while self.lookup(ROOT, &free).is_some() {
            n += 1;
            free = with_tail(name, &format!(" (conflict {n})"));
        }
        free
    }

    /// Is a folder that `key` is in held back?
    pub fn in_held_folder(&self, key: u64) -> bool {
        if self.ov.incomplete().is_empty() {
            return false;
        }
        let mut k = key;
        for _ in 0..LOOP {
            match self.view(k).and_then(|v| v.parent()) {
                Some(p) if self.ov.incomplete().contains_key(&p) => return true,
                Some(p) => k = p,
                None => return false,
            }
        }
        false
    }

    fn is_held(&self, key: u64) -> bool {
        self.ov.incomplete().contains_key(&key) || self.in_held_folder(key)
    }

    /// Staged changes made by a version that kept no identities name an item in the vault by its
    /// number alone, and that number may be another item's by now. So nothing in the vault is
    /// changed on the strength of one:
    ///
    /// - New contents become items of their own, with every byte, and are held back until the
    ///   person says that they belong there. So does whatever was made in a folder that was only
    ///   known by its number, and a new file that took the place of such an item.
    /// - A deletion, a new name or place, and a new date are not carried out. The person is told.
    ///
    /// Call it before anything else looks at the rows of an overlay that was just opened.
    pub fn hold_unproven(&mut self) -> Result<()> {
        let unproven: HashSet<u64> = self
            .ov
            .referenced()
            .into_iter()
            .filter(|k| *k != ROOT && self.ov.base_uid(*k).is_none())
            .collect();
        if unproven.is_empty() {
            return Ok(());
        }
        let mut notes = Vec::new();
        for k in &unproven {
            if self.ov.cleared().contains(k) {
                self.ov.set_cleared(*k, false)?;
                if let Some(v) = self.view(*k) {
                    notes.push(format!(
                        "The Finder tags of {} are back. {OLD_VERSION}. Remove them again if you \
                         still want that.",
                        v.name()
                    ));
                }
            }
        }
        let mut rows: Vec<Row> = self
            .ov
            .rows()
            .filter(|r| unproven.contains(&r.key) || unproven.contains(&r.parent))
            .cloned()
            .collect();
        rows.sort_by_key(|r| r.key);
        // First everything that is not carried out.
        let (keep, drop): (Vec<Row>, Vec<Row>) = rows.into_iter().partition(|r| {
            let here = unproven.contains(&r.key) || (r.is_base() && !r.deleted);
            !(r.local_only || (here && (r.deleted || !r.staged)))
        });
        for r in drop {
            self.ov.remove(r.key, false)?;
            notes.extend(self.not_done(&r));
        }
        let mut taken_from = Vec::new();
        for r in keep.into_iter().filter(|r| !r.deleted) {
            let (was, key) = (r.key, self.hold(&r)?);
            let folder = self.view(r.parent).map(|v| v.kind());
            if folder != Some(Kind::Dir) {
                let mut r = self.ov.get(key).cloned().unwrap_or(r);
                r.name = self.free_name(&r.name);
                r.parent = ROOT;
                self.put(r)?;
            } else if key != was {
                taken_from.push((key, was));
            }
        }
        // What those rows had put aside is there again, and something new may be in its place.
        let covering: Vec<Row> = self
            .ov
            .rows()
            .filter(|r| !r.is_base() && !r.deleted && !r.local_only && !self.is_held(r.key))
            .filter(|r| self.covered_item(r).is_some())
            .cloned()
            .collect();
        for r in covering {
            self.hold(&r)?;
        }
        // An item of the vault does not go into a folder that may never be made.
        let inside: Vec<Row> = self
            .ov
            .rows()
            .filter(|r| r.is_base() && !r.deleted && self.in_held_folder(r.key))
            .cloned()
            .collect();
        for r in inside {
            if r.staged {
                self.hold(&r)?;
            } else {
                self.ov.remove(r.key, false)?;
                notes.extend(self.not_done(&r));
            }
        }
        for (key, was) in taken_from {
            self.copy_tags(key, was)?;
        }
        for text in notes {
            self.ov.add_note(text)?;
        }
        self.note_uids()
    }

    /// The live item in the vault that a new item has taken the place of.
    fn covered_item(&self, r: &Row) -> Option<u64> {
        let d = self.base_dir_of(r.parent)?;
        let n = self.cat.child_alike(d, &r.name).ok().flatten()?;
        let key = n.node_id as u64;
        self.ov.get(key).is_none().then_some(key)
    }

    /// Hold a row back. One that stands for an item in the vault becomes an item of its own.
    /// Returns its key.
    fn hold(&mut self, r: &Row) -> Result<u64> {
        if !self.ov.incomplete().contains_key(&r.key) {
            self.ov.set_incomplete(r.key, HELD_UPGRADE.into())?;
        }
        if !r.is_base() {
            return Ok(r.key);
        }
        let key = self.ov.new_key()?;
        self.ov.rekey(r.key, key)?;
        Ok(key)
    }

    /// What to tell the person about a change of an older version that is not carried out.
    fn not_done(&self, r: &Row) -> Option<String> {
        if r.local_only {
            return None;
        }
        if r.deleted {
            // Something new in its place is shown by itself.
            let replaced = self.ov.named(r.parent, &r.name).is_some();
            return (!replaced).then(|| {
                format!(
                    "{} was not deleted from the vault. {OLD_VERSION}. Delete it again if you want it gone.",
                    r.name
                )
            });
        }
        let n = self.cat.node(r.key as i64).ok().flatten()?;
        let moved = n.name != r.name || n.parent_id != Some(r.parent as i64);
        moved.then(|| {
            format!(
                "The move or new name of {} was not carried out. {OLD_VERSION}. Do it again if you still \
                 want it.",
                r.name
            )
        })
    }

    /// The Finder tags of the item that held contents `key` were an edit of, as far as the vault
    /// has them in the same place: they stay with the contents.
    fn copy_tags(&mut self, key: u64, was: u64) -> Result<()> {
        let Some(r) = self.ov.get(key).cloned() else {
            return Ok(());
        };
        let name = format!("._{}", r.name);
        let companion = self.ov.named(r.parent, &name).map(|c| c.key);
        if let Some(c) = companion {
            return self.ov.set_tag_base(c, &Attrs::default());
        }
        let attrs = self.vault_tags(was);
        if self.covered_item(&r) == Some(was) && !attrs.is_empty() {
            self.write_companion(r.parent, &name, &attrs, r.mtime)?;
        }
        Ok(())
    }
}

struct ZipEntryPos {
    data: u64,
}

/// Data that the shown file list names is gone from storage. Another Mac may have moved it since
/// the last sync, so a newer list is looked for.
#[derive(Default)]
struct NewerList {
    /// Whether anyone does that.
    served: AtomicBool,
    wanted: tokio::sync::Notify,
    state: Mutex<Looking>,
}

#[derive(Default)]
struct Looking {
    /// It is looked for now, because of this list (its `generation`).
    now: Option<u64>,
    /// There was none newer than this one, and when that was found.
    in_vain: Option<(u64, Instant)>,
}

/// How long the answer that there is no newer file list holds. A client waits up to 30 seconds
/// before it asks again, and data that is lost must be an error then.
const NO_NEWER_LIST: Duration = Duration::from_secs(60);

/// Do something that waits for macOS or for the disk. On a thread that also answers Finder it could
/// keep the whole folder waiting: tokio may have left every connection to that very thread. So
/// another one takes them over first.
fn aside<T>(f: impl FnOnce() -> T) -> T {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current().map(|h| h.runtime_flavor()) {
        Ok(RuntimeFlavor::MultiThread) => tokio::task::block_in_place(f),
        _ => f(), // the vault's own thread, or no runtime at all
    }
}

pub struct MountFs {
    pub st: Mutex<State>,
    pub store: Arc<Store>,
    uid: u32,
    gid: u32,
    fsid: u64,
    session_key: [u8; 32],
    mount_window: AtomicBool,
    pub zip_folders: AtomicBool,
    zips: Mutex<HashMap<i64, Arc<ZipIndex>>>,
    zip_pos: Mutex<HashMap<(i64, u32), ZipEntryPos>>,
    inflaters: Mutex<HashMap<(i64, u32), Inflater>>,
    locks: Mutex<HashMap<u64, Arc<tokio::sync::Mutex<()>>>>,
    fds: Mutex<HashMap<u64, Arc<File>>>,
    /// Where staged contents are (known without the state's lock).
    data_dir: std::path::PathBuf,
    /// Held shared while a write changes a staged file and its row, and alone while a file is
    /// resized or the changes are captured for an upload: so a write is in the captured version
    /// as a whole or not at all, and never lands in a file that was just uploaded and removed.
    /// Taken before the state's lock, and never held across a wait.
    writes: RwLock<()>,
    prefetched: Mutex<(HashSet<i64>, HashSet<i64>)>,
    newer: NewerList,
    /// When a file was last refused for lack of room (0: not since there was room).
    refused_at: AtomicI64,
    /// Tests pretend this much is free (`u64::MAX`: ask the disk).
    pretend_free: AtomicU64,
    /// Milliseconds in which a file must not have changed before a scheduled upload takes it.
    quiet_ms: AtomicU64,
    /// Which files are open for writing, if anything can say.
    writers: Mutex<Option<Probe>>,
    /// Held by whoever asks that. Taken before every other lock. It has the last answer that was
    /// asked for another device.
    asking: Mutex<Option<(Instant, Vec<u64>)>>,
    /// Bringing the offline files up to date: the number of the newest call, and who does it now.
    offline_calls: AtomicU64,
    offline: tokio::sync::Mutex<()>,
    /// Why they are not all on this Mac.
    offline_problem: Mutex<Option<String>>,
}

impl MountFs {
    pub fn new(st: State, store: Arc<Store>, uid: u32, gid: u32) -> MountFs {
        let session_key: [u8; 32] = random_array();
        let data_dir = st.ov.dir().join("data");
        MountFs {
            data_dir,
            writers: Mutex::new(None),
            asking: Mutex::new(None),
            writes: RwLock::new(()),
            st: Mutex::new(st),
            store,
            uid,
            gid,
            fsid: u64::from_le_bytes(session_key[..8].try_into().unwrap()) | 1,
            session_key,
            mount_window: AtomicBool::new(false),
            zip_folders: AtomicBool::new(true),
            zips: Mutex::new(HashMap::new()),
            zip_pos: Mutex::new(HashMap::new()),
            inflaters: Mutex::new(HashMap::new()),
            locks: Mutex::new(HashMap::new()),
            fds: Mutex::new(HashMap::new()),
            prefetched: Mutex::new((HashSet::new(), HashSet::new())),
            newer: NewerList::default(),
            refused_at: AtomicI64::new(0),
            pretend_free: AtomicU64::new(u64::MAX),
            quiet_ms: AtomicU64::new(crate::commit::QUIET.as_millis() as u64),
            offline_calls: AtomicU64::new(0),
            offline: tokio::sync::Mutex::new(()),
            offline_problem: Mutex::new(None),
        }
    }

    /// A file that changed less than this ago may still be being saved.
    pub fn quiet(&self) -> Duration {
        Duration::from_millis(self.quiet_ms.load(Ordering::Relaxed))
    }

    /// For tests, which cannot wait that long.
    #[doc(hidden)]
    pub fn pretend_quiet_after(&self, d: Duration) {
        let ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        self.quiet_ms.store(ms, Ordering::Relaxed);
    }

    /// For tests: act as if this many bytes were free on this Mac.
    #[doc(hidden)]
    pub fn pretend_free(&self, free: Option<u64>) {
        self.pretend_free
            .store(free.unwrap_or(u64::MAX), Ordering::Relaxed);
    }

    /// (total, free) bytes of the disk that holds the staged changes.
    fn disk(&self) -> Option<(u64, u64)> {
        let (total, free) = {
            let st = self.st.lock().unwrap();
            locktight_core::safe_write::disk_space(st.ov.dir())?
        };
        match self.pretend_free.load(Ordering::Relaxed) {
            u64::MAX => Some((total, free)),
            f => Some((total, f)),
        }
    }

    /// What programs are told is free: what a copy can really use.
    pub fn space(&self) -> (u64, u64) {
        match self.disk() {
            Some((total, free)) => (total, room(free, 0)),
            None => (1 << 40, 1 << 40),
        }
    }

    pub fn disk_room(&self) -> Option<DiskRoom> {
        let (_, free) = self.disk()?;
        if free >= 2 * STAGE_RESERVE {
            self.refused_at.store(0, Ordering::Relaxed);
        }
        let refused = self.refused_at.load(Ordering::Relaxed);
        let waiting = self.st.lock().unwrap().ov.staged_bytes();
        let level = if refused != 0 || free < STAGE_RESERVE {
            "full"
        } else if free < 2 * STAGE_RESERVE && waiting >= SMALL_FILE {
            "low"
        } else {
            "ok"
        };
        Some(DiskRoom {
            free,
            reserve: STAGE_RESERVE,
            level,
            refused_at: (refused != 0).then_some(refused),
        })
    }

    /// Refuse to stage `need` more bytes for a file that will have `size`, unless the Mac keeps
    /// its reserve. The download cache makes room first. Don't call it with `st` locked.
    fn check_room(&self, need: u64, size: u64) -> std::result::Result<(), nfsstat3> {
        let fits = || self.disk().is_none_or(|(_, free)| need <= room(free, size));
        if fits() {
            return Ok(());
        }
        if self.store.pages.cached_bytes() > 0 {
            self.store.pages.clear_unpinned();
            if fits() {
                return Ok(());
            }
        }
        tracing::warn!("refused {need} more bytes: this Mac's disk is nearly full");
        self.refused_at.store(now().0, Ordering::Relaxed);
        Err(nfsstat3::NFS3ERR_NOSPC)
    }

    /// Allow one MNT request (from our own `mount_nfs`); closed again after mounting.
    pub fn open_mount_window(&self, open: bool) {
        self.mount_window.store(open, Ordering::SeqCst);
    }

    /// Whether something failed while it changed what is in memory (see [`crate::mount::Mount::broken`]).
    pub fn has_failed(&self) -> bool {
        self.st.is_poisoned()
            || self.zips.is_poisoned()
            || self.zip_pos.is_poisoned()
            || self.inflaters.is_poisoned()
            || self.locks.is_poisoned()
            || self.fds.is_poisoned()
            || self.prefetched.is_poisoned()
            || self.writers.is_poisoned()
            || self.newer.state.is_poisoned()
            || self.store.has_failed()
    }

    fn lock_for(&self, k: u64) -> Arc<tokio::sync::Mutex<()>> {
        let mut l = self.locks.lock().unwrap();
        if l.len() > 4096 {
            l.retain(|_, v| Arc::strong_count(v) > 1);
        }
        l.entry(k).or_default().clone()
    }

    pub fn drop_fd(&self, key: u64) {
        self.fds.lock().unwrap().remove(&key);
    }

    pub fn drop_all_fds(&self) {
        self.fds.lock().unwrap().clear();
    }

    /// Stop changes to staged files while they are captured for an upload.
    pub fn hold_writes(&self) -> std::sync::RwLockWriteGuard<'_, ()> {
        self.writes.write().unwrap()
    }

    /// The open staged file. It must exist: a missing one is an error, never an empty file. Takes
    /// no other lock, so it can be used with the state locked.
    fn fd(&self, key: u64) -> std::result::Result<Arc<File>, nfsstat3> {
        if let Some(f) = self.fds.lock().unwrap().get(&key) {
            return Ok(f.clone());
        }
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.data_dir.join(key.to_string()))
            .map_err(|e| disk_err("open staged file", e))?;
        let f = Arc::new(f);
        let mut fds = self.fds.lock().unwrap();
        if fds.len() >= 128 {
            fds.clear();
        }
        fds.insert(key, f.clone());
        Ok(f)
    }

    fn name_of(f: &filename3) -> std::result::Result<String, nfsstat3> {
        let s = std::str::from_utf8(&f.0).map_err(|_| nfsstat3::NFS3ERR_INVAL)?;
        if s.is_empty() || s == "." || s == ".." || s.contains('/') || s.contains('\0') {
            return Err(nfsstat3::NFS3ERR_INVAL);
        }
        if s.starts_with(RESERVED_PREFIX) {
            return Err(nfsstat3::NFS3ERR_ACCES);
        }
        Ok(s.to_string())
    }

    /// The name for something new in folder `dir`. It can be as long as on a Mac's disk, and that
    /// of a companion file a little longer, so that every file can have one.
    fn new_name(st: &State, dir: u64, f: &filename3) -> std::result::Result<String, nfsstat3> {
        if st.depth(dir) >= MAX_LEVELS {
            return Err(nfsstat3::NFS3ERR_NAMETOOLONG);
        }
        let name = st.spelled(dir, Self::name_of(f)?);
        let of = companion_of(&name).unwrap_or(&name);
        if of.len() > MAX_NAME && of.encode_utf16().count() > MAX_NAME {
            return Err(nfsstat3::NFS3ERR_NAMETOOLONG);
        }
        Ok(name)
    }

    fn time(t: (i64, u32)) -> nfstime3 {
        nfstime3 {
            seconds: t.0.clamp(0, u32::MAX as i64) as u32,
            nseconds: t.1,
        }
    }

    fn attr(&self, st: &State, v: &View) -> fattr3 {
        let kind = v.kind();
        let size = match kind {
            Kind::Symlink => v.target().map(|t| t.len() as u64).unwrap_or(0),
            Kind::Dir => 4096,
            Kind::File => v.size(),
        };
        let mtime = if kind == Kind::Dir {
            st.dir_mtime(v.key(), v.mtime())
        } else {
            (v.mtime().0, 0)
        };
        fattr3 {
            ftype: match kind {
                Kind::File => ftype3::NF3REG,
                Kind::Dir => ftype3::NF3DIR,
                Kind::Symlink => ftype3::NF3LNK,
            },
            // The mount root is private to this user (other local users are refused anyway).
            mode: if v.key() == ROOT { 0o700 } else { v.mode() },
            nlink: if kind == Kind::Dir { 2 } else { 1 },
            uid: self.uid,
            gid: self.gid,
            size,
            used: size,
            rdev: specdata3::default(),
            fsid: self.fsid,
            fileid: st.present(v.key()),
            atime: Self::time(mtime),
            mtime: Self::time(mtime),
            ctime: Self::time(mtime),
        }
    }

    fn zip_attr(&self, node: i64, e: u32, idx: &ZipIndex) -> fattr3 {
        let n = &idx.nodes[e as usize];
        let id = Ino::zip(node, e);
        if n.dir {
            return self.zip_dir_attr(id, n.mtime);
        }
        fattr3 {
            ftype: ftype3::NF3REG,
            mode: 0o444,
            nlink: 1,
            size: n.size,
            used: n.csize,
            ..self.zip_dir_attr(id, n.mtime)
        }
    }

    fn zip_dir_attr(&self, id: fileid3, mtime: i64) -> fattr3 {
        let t = Self::time((mtime, 0));
        fattr3 {
            ftype: ftype3::NF3DIR,
            mode: 0o555,
            nlink: 2,
            uid: self.uid,
            gid: self.gid,
            size: 4096,
            used: 0,
            rdev: specdata3::default(),
            fsid: self.fsid,
            fileid: id,
            atime: t,
            mtime: t,
            ctime: t,
        }
    }

    // ------------------------------------------------------------------- base file reads

    /// Why a catalog file could not be read, for the client. If its data may be somewhere else,
    /// the client asks again later.
    fn read_err(&self, what: &'static str, e: Error) -> nfsstat3 {
        if matches!(e, Error::NotFound(_)) && self.may_have_moved() {
            tracing::info!("{what}: {e}; looking for where it is now");
            return nfsstat3::NFS3ERR_JUKEBOX;
        }
        tracing::warn!(kind = %format!("{what}: {}", e.kind()), "{what}: {e}");
        nfsstat3::NFS3ERR_IO
    }

    /// Data is gone from storage. Whether that may be because another Mac has moved it since the
    /// last sync. (What this Mac moves is shown at its new place before the old one goes.)
    fn may_have_moved(&self) -> bool {
        if !self.newer.served.load(Ordering::SeqCst) {
            return false;
        }
        let shown = self.st.lock().unwrap().generation;
        let mut l = self.newer.state.lock().unwrap();
        if let Some((list, at)) = l.in_vain
            && list == shown
            && at.elapsed() < NO_NEWER_LIST
        {
            return false;
        }
        if l.now.is_none() {
            l.now = Some(shown);
            self.newer.wanted.notify_one();
        }
        true
    }

    /// From now on someone waits at [`Self::newer_list_wanted`].
    pub fn newer_lists_are_looked_for(&self) {
        self.newer.served.store(true, Ordering::SeqCst);
    }

    /// Wait until a newer file list is wanted. Whoever does this looks for it, shows it, and then
    /// calls [`Self::looked_for_newer_list`].
    pub async fn newer_list_wanted(&self) {
        self.newer.wanted.notified().await;
    }

    pub fn looked_for_newer_list(&self) {
        let shown = self.st.lock().unwrap().generation;
        let mut l = self.newer.state.lock().unwrap();
        let before = l.now.take();
        l.in_vain = (before == Some(shown)).then(|| (shown, Instant::now()));
    }

    /// Read a catalog file's bytes.
    async fn read_node(
        &self,
        node: i64,
        file_key: u64,
        off: u64,
        len: u32,
    ) -> Result<(Vec<u8>, bool)> {
        loop {
            let (chunks, size, generation) = {
                let mut st = self.st.lock().unwrap();
                let n = st
                    .cat
                    .node(node)?
                    .ok_or_else(|| Error::NotFound(format!("node {node}")))?;
                (st.chunks(node)?, n.size_bytes, st.generation)
            };
            let r = self.store.read(file_key, &chunks, size, off, len).await;
            // The vault changed while it was read: its data may be somewhere else now.
            if r.is_err() && self.st.lock().unwrap().generation != generation {
                continue;
            }
            return r;
        }
    }

    /// After a file was read to its end, fetch the next files of its folder in the background.
    fn folder_prefetch(&self, node: i64) {
        if self.store.is_slow() {
            return;
        }
        {
            let p = self.prefetched.lock().unwrap();
            if p.0.contains(&node) && !p.1.contains(&node) {
                return; // already fetched as part of a batch, and not its last file
            }
        }
        let pages: Vec<PageId> = {
            let mut st = self.st.lock().unwrap();
            let Some(View::Base(n)) = st.view(node as u64) else {
                return;
            };
            let Some(parent) = n.parent_id else { return };
            let mut sibs: Vec<NodeRow> = st
                .cat
                .children(parent, false)
                .unwrap_or_default()
                .into_iter()
                .filter(|s| s.node_type == NodeType::File && s.name > n.name)
                .collect();
            sibs.sort_by(|a, b| a.name.cmp(&b.name));
            let mut budget = FOLDER_PREFETCH_BYTES;
            let mut batch = Vec::new();
            let mut pages = Vec::new();
            for s in sibs.into_iter().take(FOLDER_PREFETCH_FILES) {
                if st.ov.get(s.node_id as u64).is_some() || s.size_bytes > budget {
                    break;
                }
                budget -= s.size_bytes;
                if let Ok(c) = st.chunks(s.node_id) {
                    pages.extend(self.store.pages_of_file(&c));
                }
                batch.push(s.node_id);
            }
            let mut p = self.prefetched.lock().unwrap();
            if p.0.len() > 100_000 {
                p.0.clear();
                p.1.clear();
            }
            if let Some(&last) = batch.last() {
                p.1.insert(last);
            }
            p.0.extend(batch);
            pages
        };
        self.store.spawn_prefetch(pages);
    }

    /// Download a catalog file into the staging area so it can be modified (copy-on-write).
    async fn materialize(&self, id: fileid3) -> std::result::Result<(), nfsstat3> {
        let key = self.st.lock().unwrap().key(id)?;
        let lock = self.lock_for(key);
        let _g = lock.lock().await;
        let (node, sha, size, chunks, path, generation) = {
            let mut st = self.st.lock().unwrap();
            if st.key(id)? != key {
                return Ok(()); // an upload ended while waiting: the caller looks again
            }
            let v = st.view(key).ok_or(nfsstat3::NFS3ERR_STALE)?;
            let Some(node) = v.base_data() else {
                return Ok(()); // already staged
            };
            let n = st
                .cat
                .node(node)
                .map_err(|e| nfs_err(&e))?
                .ok_or(nfsstat3::NFS3ERR_NOENT)?;
            let chunks = st.chunks(node).map_err(|e| nfs_err(&e))?;
            (
                node,
                n.sha512.clone(),
                n.size_bytes,
                chunks,
                st.ov.data_path(key),
                st.generation,
            )
        };
        self.check_room(size, size)?;
        let tmp = path.with_extension("part");
        let mut part = PartFile(Some(tmp.clone()));
        let mut f = File::create(&tmp).map_err(|e| disk_err("staging", e))?;
        let mut h = Sha512::new();
        let mut off = 0u64;
        while off < size {
            let r = self
                .store
                .read(key, &chunks, size, off, 4 * 1024 * 1024)
                .await;
            let buf = match r {
                Ok((buf, _)) => buf,
                // The vault changed meanwhile: the caller looks again.
                Err(_) if self.st.lock().unwrap().generation != generation => return Ok(()),
                Err(e) => return Err(self.read_err("download for editing", e)),
            };
            if buf.is_empty() {
                return Err(io_err("download for editing", "unexpected end of file"));
            }
            h.update(&buf);
            std::io::Write::write_all(&mut f, &buf).map_err(|e| disk_err("staging", e))?;
            off += buf.len() as u64;
        }
        let got: [u8; 64] = h.finalize().into();
        if let Some(want) = sha
            && want.as_slice() != got.as_slice()
        {
            return Err(io_err(
                "download for editing",
                format!("SHA-512 mismatch for node {node}"),
            ));
        }
        drop(f);
        let mut st = self.st.lock().unwrap();
        if st.key(id)? != key || st.view(key).and_then(|v| v.base_data()) != Some(node) {
            return Ok(()); // it changed during the download: the caller looks again
        }
        st.ov.will_change(key).map_err(|e| nfs_err(&e))?;
        let mut r = st.row_of(key).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        std::fs::rename(&tmp, &path).map_err(|e| disk_err("staging", e))?;
        r.staged = true;
        r.size = size;
        // Without its row it goes again.
        part.0 = Some(path);
        st.put(r).map_err(|e| nfs_err(&e))?;
        part.0 = None;
        Ok(())
    }

    // ------------------------------------------------------------------- zip folders

    /// The zip file `node` as long as it is in the vault.
    fn zip_file(&self, node: i64) -> std::result::Result<NodeRow, nfsstat3> {
        let st = self.st.lock().unwrap();
        let n = st.cat.node(node).map_err(|e| nfs_err(&e))?;
        n.ok_or(nfsstat3::NFS3ERR_STALE)
    }

    async fn zip_index(&self, node: i64) -> std::result::Result<Arc<ZipIndex>, nfsstat3> {
        if let Some(z) = self.zips.lock().unwrap().get(&node) {
            return Ok(z.clone());
        }
        let lock = self.lock_for(Ino::zip(node, 0));
        let _g = lock.lock().await;
        if let Some(z) = self.zips.lock().unwrap().get(&node) {
            return Ok(z.clone());
        }
        let NodeRow {
            size_bytes, mtime, ..
        } = self.zip_file(node)?;
        let idx = match self.load_zip(node, size_bytes, mtime).await {
            Ok(i) => i,
            Err(Error::Invalid(e)) => {
                tracing::info!("zip node {node} is not browsable: {e}");
                ZipIndex::empty(mtime)
            }
            // It could not be read. That says nothing about what is in it.
            Err(e) => return Err(self.read_err("open zip", e)),
        };
        let idx = Arc::new(idx);
        let mut z = self.zips.lock().unwrap();
        if z.len() > 256 {
            z.clear();
        }
        z.insert(node, idx.clone());
        Ok(idx)
    }

    async fn read_exact_node(&self, node: i64, off: u64, len: u64) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(len as usize);
        while (out.len() as u64) < len {
            let want = (len - out.len() as u64).min(64 * 1024 * 1024) as u32;
            let (b, eof) = self
                .read_node(node, node as u64, off + out.len() as u64, want)
                .await?;
            out.extend_from_slice(&b);
            if eof && (out.len() as u64) < len {
                return Err(Error::Invalid("unexpected end of zip file".into()));
            }
        }
        Ok(out)
    }

    async fn load_zip(&self, node: i64, size: u64, mtime: i64) -> Result<ZipIndex> {
        let tl = size.min(zip::TAIL_LEN);
        let tail = self.read_exact_node(node, size - tl, tl).await?;
        let dir = match zip::find_directory(&tail, size)? {
            Directory::Zip64At(at) if at < size => {
                let rec = self.read_exact_node(node, at, 56).await?;
                zip::parse_eocd64(&rec)?
            }
            d => d,
        };
        let Directory::Found {
            offset,
            size: cds,
            entries,
        } = dir
        else {
            return Err(Error::Invalid("zip directory not found".into()));
        };
        if cds > zip::MAX_CD || offset.checked_add(cds).is_none_or(|end| end > size) {
            return Err(Error::Invalid(
                "zip directory too large or out of range".into(),
            ));
        }
        let cd = self.read_exact_node(node, offset, cds).await?;
        zip::parse_directory(&cd, entries, size, mtime)
    }

    /// Is `key` a catalog `.zip` file that can get a virtual folder?
    fn zip_candidate(st: &State, v: &View) -> Option<i64> {
        if v.kind() != Kind::File || !v.name().to_ascii_lowercase().ends_with(".zip") {
            return None;
        }
        match v {
            View::Base(n) if n.size_bytes >= 22 && st.ov.get(n.node_id as u64).is_none() => {
                Some(n.node_id)
            }
            _ => None,
        }
    }

    async fn zip_read(
        &self,
        node: i64,
        e: u32,
        off: u64,
        count: u32,
    ) -> std::result::Result<(Vec<u8>, bool), nfsstat3> {
        let idx = self.zip_index(node).await?;
        let n = idx
            .nodes
            .get(e as usize)
            .ok_or(nfsstat3::NFS3ERR_STALE)?
            .clone();
        if n.dir {
            return Err(nfsstat3::NFS3ERR_ISDIR);
        }
        self.store.activity.read(&n.name);
        if n.encrypted || (n.method != 0 && n.method != 8) {
            tracing::info!(
                "zip entry {} is encrypted or uses an unsupported method",
                n.name
            );
            return Err(nfsstat3::NFS3ERR_ACCES);
        }
        if off >= n.size {
            return Ok((Vec::new(), true));
        }
        let end = off.saturating_add(count as u64).min(n.size);
        let data = self.zip_pos.lock().unwrap().get(&(node, e)).map(|p| p.data);
        let data = match data {
            Some(d) => d,
            None => {
                let lfh = self
                    .read_exact_node(node, n.header_offset, 30)
                    .await
                    .map_err(|e| self.read_err("zip", e))?;
                let d = n.header_offset + zip::data_offset(&lfh).map_err(|e| io_err("zip", e))?;
                let mut zp = self.zip_pos.lock().unwrap();
                if zp.len() > 4096 {
                    zp.clear();
                }
                zp.insert((node, e), ZipEntryPos { data: d });
                d
            }
        };
        if n.method == 0 {
            let b = self
                .read_exact_node(node, data + off, end - off)
                .await
                .map_err(|e| self.read_err("zip", e))?;
            return Ok((b, end >= n.size));
        }
        // Deflate: 1 MiB decoded pages, cached in RAM; decoding continues where it left off.
        const PS: u64 = 1024 * 1024;
        let mut out = Vec::with_capacity((end - off) as usize);
        let lock = self.lock_for(Ino::zip(node, e));
        let _g = lock.lock().await;
        let mut p = off / PS;
        while p * PS < end {
            let key = crate::cache::RamKey::ZipPage(node, e, p);
            let page = match self.store.ram.get(&key) {
                Some(pg) => pg,
                None => self
                    .inflate_to(node, e, &n, data, p)
                    .await
                    .map_err(|e| self.read_err("zip", e))?,
            };
            let ps = p * PS;
            let s = off.max(ps) - ps;
            let t = (end.min(ps + page.len() as u64)).saturating_sub(ps);
            if s >= t {
                break;
            }
            out.extend_from_slice(&page[s as usize..t as usize]);
            p += 1;
        }
        Ok((out, end >= n.size))
    }

    async fn inflate_to(
        &self,
        node: i64,
        e: u32,
        n: &zip::ZNode,
        data: u64,
        want: u64,
    ) -> Result<Arc<Vec<u8>>> {
        const PS: u64 = 1024 * 1024;
        let mut inf = self
            .inflaters
            .lock()
            .unwrap()
            .remove(&(node, e))
            .filter(|i| i.out_pos <= want * PS)
            .unwrap_or_default();
        let mut result = None;
        while result.is_none() {
            let page_no = inf.out_pos / PS;
            let mut page = Vec::with_capacity(PS as usize);
            while (page.len() as u64) < PS && !inf.done {
                if inf.in_pos >= n.csize {
                    return Err(Error::Integrity("deflate stream ended early".into()));
                }
                let take = (n.csize - inf.in_pos).min(PS);
                let input = self.read_exact_node(node, data + inf.in_pos, take).await?;
                let room = PS as usize - page.len();
                inf.step(&input, &mut page, room)?;
            }
            if page.is_empty() {
                return Err(Error::Integrity("deflate stream ended early".into()));
            }
            let page = Arc::new(page);
            self.store.ram.put(
                crate::cache::RamKey::ZipPage(node, e, page_no),
                page.clone(),
            );
            if page_no == want {
                result = Some(page);
            } else if inf.done {
                return Err(Error::Integrity("deflate stream ended early".into()));
            }
        }
        if !inf.done {
            let mut m = self.inflaters.lock().unwrap();
            if m.len() > 16 {
                m.clear();
            }
            m.insert((node, e), inf);
        }
        Ok(result.unwrap())
    }

    // ------------------------------------------------------------------- mutations

    fn new_row(st: &mut State, parent: u64, name: &str, kind: Kind, mode: u32) -> Result<Row> {
        Ok(Row {
            key: st.ov.new_key()?,
            parent,
            name: name.to_string(),
            kind,
            size: 0,
            mode,
            mtime: match kind {
                Kind::Dir => now(),
                _ => file_now(),
            },
            target: None,
            staged: kind == Kind::File,
            deleted: false,
            local_only: is_macos_clutter(name),
            version: 0,
        })
    }

    fn check_dir(st: &State, dir: u64) -> std::result::Result<(), nfsstat3> {
        match st.view(dir) {
            Some(v) if v.kind() == Kind::Dir => Ok(()),
            Some(_) => Err(nfsstat3::NFS3ERR_NOTDIR),
            None => Err(nfsstat3::NFS3ERR_NOENT),
        }
    }

    /// What happens when `key` is removed from the merged view (folders must be empty). Changes
    /// nothing yet.
    fn giving_way(st: &State, key: u64) -> std::result::Result<Gone, nfsstat3> {
        let v = st.view(key).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        if v.kind() == Kind::Dir && !st.children(key).is_empty() {
            return Err(nfsstat3::NFS3ERR_NOTEMPTY);
        }
        if key >= OVERLAY_BASE {
            // macOS deletes the companion file when the last tag is removed.
            let untagged = st
                .ov
                .get(key)
                .and_then(|r| st.described_by(r))
                .filter(|x| !st.vault_tags(*x).is_empty());
            return Ok(Gone {
                key,
                deleted: None,
                untagged,
            });
        }
        let mut r = st.row_of(key).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        r.staged = false;
        r.deleted = true;
        Ok(Gone {
            key,
            deleted: Some(r),
            untagged: None,
        })
    }

    /// Remove `gone` (if any) and put `row` (if any) where it says, as one step.
    fn change_place(&self, st: &mut State, gone: Option<Gone>, row: Option<Row>) -> Result<()> {
        let mut keys = Vec::new();
        for r in gone.iter().filter_map(|g| g.deleted.as_ref()).chain(&row) {
            keys.extend([r.key, r.parent]);
        }
        keys.extend(gone.as_ref().and_then(|g| g.untagged));
        keys.retain(|k| *k < OVERLAY_BASE);
        let uids = keys
            .into_iter()
            .map(|k| Ok((k, st.cat.uid_of(k as i64)?)))
            .collect::<Result<Vec<_>>>()?;
        let removed = gone.as_ref().map(|g| g.key);
        let from = removed.and_then(|k| st.view(k)).and_then(|v| v.parent());
        st.ov.replace(gone, row, &uids)?;
        if let Some(k) = removed {
            self.drop_fd(k);
        }
        if let Some(p) = from {
            st.touch_dir(p);
        }
        Ok(())
    }

    /// Remove `key` from the merged view (folders must be empty).
    fn remove_key(&self, st: &mut State, key: u64) -> std::result::Result<(), nfsstat3> {
        let gone = Self::giving_way(st, key)?;
        self.change_place(st, Some(gone), None)
            .map_err(|e| nfs_err(&e))
    }

    /// Store row `r` with another size, and make its contents that long. On a full disk neither may
    /// be possible, and then everything is as it was. Called with writes held and the state locked.
    fn set_size(&self, st: &mut State, mut r: Row, size: u64) -> std::result::Result<(), nfsstat3> {
        let key = r.key;
        let broken = st.ov.unreadable(key).is_some();
        if broken && size != 0 {
            return Err(io_err("resize", "the staged file is incomplete"));
        }
        // Emptied on purpose, usually by an app that writes the whole file again.
        let new = !r.staged;
        if new && size != 0 {
            return Err(io_err("resize", "its contents are not staged"));
        }
        let path = st.ov.data_path(key);
        let file = match new || broken {
            true => None,
            false => Some(self.fd(key)?),
        };
        st.ov.will_change(key).map_err(|e| nfs_err(&e))?;
        let row = st.ov.get(key).cloned();
        let held = st.ov.incomplete().get(&key).cloned();
        let empty = || {
            self.drop_fd(key);
            File::create(&path)
        };
        (r.size, r.staged) = (size, true);
        let done = (|| -> Result<()> {
            if new {
                empty()?;
            }
            // Said first, so that what is cut off here is not taken for a loss.
            st.put(r)?;
            if size == 0 {
                // The app saves the whole file again, here and now. That says what is in it, but
                // not that it may replace something in the vault.
                st.ov.clear_incomplete(key)?;
                st.check_conflict(key)?;
            }
            if broken {
                empty()?;
            }
            if let Some(f) = file {
                f.set_len(size)?;
            }
            Ok(())
        })();
        if let Err(e) = done {
            tracing::warn!("resize a staged file: {e}");
            if new {
                self.drop_fd(key);
                let _ = std::fs::remove_file(&path);
            }
            st.ov.put_back(key, row, held);
            return Err(nfs_err(&e));
        }
        Ok(())
    }

    // ------------------------------------------------------------------- NFS operations

    pub async fn op_lookup(
        &self,
        dirid: fileid3,
        filename: &filename3,
    ) -> std::result::Result<fileid3, nfsstat3> {
        let name = std::str::from_utf8(&filename.0).map_err(|_| nfsstat3::NFS3ERR_NOENT)?;
        if let Ino::Zip { node, entry } = Ino::from_u64(dirid) {
            if name == "." {
                return Ok(dirid);
            }
            if name == ".." && entry == 0 {
                let st = self.st.lock().unwrap();
                let p = st
                    .view(node as u64)
                    .and_then(|v| v.parent())
                    .unwrap_or(ROOT);
                return Ok(st.present(p));
            }
            let idx = self.zip_index(node).await?;
            if name == ".." {
                let p = idx
                    .nodes
                    .get(entry as usize)
                    .ok_or(nfsstat3::NFS3ERR_STALE)?
                    .parent;
                return Ok(Ino::zip(node, p));
            }
            let d = idx
                .nodes
                .get(entry as usize)
                .ok_or(nfsstat3::NFS3ERR_STALE)?;
            if !d.dir {
                return Err(nfsstat3::NFS3ERR_NOTDIR);
            }
            return idx
                .child(entry, name)
                .map(|c| Ino::zip(node, c))
                .ok_or(nfsstat3::NFS3ERR_NOENT);
        }
        let mut st = self.st.lock().unwrap();
        let dir = st.canon(dirid);
        Self::check_dir(&st, dir)?;
        if name == "." {
            return Ok(dirid);
        }
        if name == ".." {
            let p = st.view(dir).and_then(|v| v.parent()).unwrap_or(ROOT);
            return Ok(st.present(p));
        }
        if let Some(k) = st.lookup(dir, name) {
            return Ok(st.present(k));
        }
        if self.zip_folders.load(Ordering::Relaxed)
            && let Some(zname) = name.strip_suffix(ZIP_SUFFIX)
            && let Some(zk) = st.lookup(dir, zname)
            && let Some(v) = st.view(zk)
            && let Some(node) = Self::zip_candidate(&st, &v)
        {
            return Ok(Ino::zip(node, 0));
        }
        if let Some(k) = st.make_companion(dir, name).map_err(|e| nfs_err(&e))? {
            return Ok(st.present(k));
        }
        Err(nfsstat3::NFS3ERR_NOENT)
    }

    pub async fn op_getattr(&self, id: fileid3) -> std::result::Result<fattr3, nfsstat3> {
        if let Ino::Zip { node, entry } = Ino::from_u64(id) {
            // This is asked for every zip file in a folder that is listed: nothing is downloaded.
            if entry == 0 {
                return Ok(self.zip_dir_attr(id, self.zip_file(node)?.mtime));
            }
            let idx = self.zip_index(node).await?;
            if entry as usize >= idx.nodes.len() {
                return Err(nfsstat3::NFS3ERR_STALE);
            }
            return Ok(self.zip_attr(node, entry, &idx));
        }
        let st = self.st.lock().unwrap();
        let v = st.view(st.canon(id)).ok_or(nfsstat3::NFS3ERR_STALE)?;
        Ok(self.attr(&st, &v))
    }

    pub async fn op_readdir(
        &self,
        dirid: fileid3,
        start_after: fileid3,
        max: usize,
    ) -> std::result::Result<ReadDirResult, nfsstat3> {
        let max = max.max(1);
        if let Ino::Zip { node, entry } = Ino::from_u64(dirid) {
            let idx = self.zip_index(node).await?;
            let d = idx
                .nodes
                .get(entry as usize)
                .ok_or(nfsstat3::NFS3ERR_STALE)?;
            if !d.dir {
                return Err(nfsstat3::NFS3ERR_NOTDIR);
            }
            let mut all: Vec<DirEntry> = d
                .children
                .iter()
                .map(|&c| DirEntry {
                    fileid: Ino::zip(node, c),
                    name: idx.nodes[c as usize].name.as_bytes().to_vec().into(),
                    attr: self.zip_attr(node, c, &idx),
                })
                .filter(|e| e.fileid > start_after)
                .collect();
            all.sort_by_key(|e| e.fileid);
            let end = all.len() <= max;
            all.truncate(max);
            return Ok(ReadDirResult { entries: all, end });
        }
        let st = self.st.lock().unwrap();
        let dir = st.canon(dirid);
        Self::check_dir(&st, dir)?;
        let kids = st.children(dir);
        let names: HashSet<String> = kids.iter().map(|v| v.name().to_string()).collect();
        let mut all: Vec<DirEntry> = Vec::with_capacity(kids.len());
        let zips = self.zip_folders.load(Ordering::Relaxed);
        for v in &kids {
            let a = self.attr(&st, v);
            if zips && let Some(node) = Self::zip_candidate(&st, v) {
                let vname = format!("{}{ZIP_SUFFIX}", v.name());
                if !names.contains(&vname) {
                    let id = Ino::zip(node, 0);
                    all.push(DirEntry {
                        fileid: id,
                        name: vname.into_bytes().into(),
                        attr: self.zip_dir_attr(id, v.mtime().0),
                    });
                }
            }
            all.push(DirEntry {
                fileid: a.fileid,
                name: v.name().as_bytes().to_vec().into(),
                attr: a,
            });
        }
        all.retain(|e| e.fileid > start_after);
        all.sort_by_key(|e| e.fileid);
        let end = all.len() <= max;
        all.truncate(max);
        Ok(ReadDirResult { entries: all, end })
    }

    pub async fn op_read(
        &self,
        id: fileid3,
        offset: u64,
        count: u32,
    ) -> std::result::Result<(Vec<u8>, bool), nfsstat3> {
        if let Ino::Zip { node, entry } = Ino::from_u64(id) {
            return self.zip_read(node, entry, offset, count).await;
        }
        loop {
            let (key, v) = {
                let st = self.st.lock().unwrap();
                let key = st.canon(id);
                if let Some(why) = st.ov.unreadable(key) {
                    return Err(io_err("read staged file", why));
                }
                (key, st.view(key).ok_or(nfsstat3::NFS3ERR_STALE)?)
            };
            match v.kind() {
                Kind::Dir => return Err(nfsstat3::NFS3ERR_ISDIR),
                Kind::Symlink => return Err(nfsstat3::NFS3ERR_INVAL),
                Kind::File => {}
            }
            self.store.activity.read(v.name());
            let r = self.read_view(id, key, &v, offset, count).await;
            if r.is_err() {
                // When its upload ended meanwhile, the contents are somewhere else now.
                let st = self.st.lock().unwrap();
                let now = st.canon(id);
                let base = st.view(now).and_then(|v| v.base_data());
                if now != key || base != v.base_data() {
                    continue;
                }
            }
            return r;
        }
    }

    /// Read a file from where `v` says that its contents are.
    async fn read_view(
        &self,
        id: fileid3,
        key: u64,
        v: &View,
        offset: u64,
        count: u32,
    ) -> std::result::Result<(Vec<u8>, bool), nfsstat3> {
        match v.base_data() {
            Some(node) => {
                let r = self
                    .read_node(node, id, offset, count)
                    .await
                    .map_err(|e| self.read_err("read", e))?;
                if r.1 {
                    self.folder_prefetch(node);
                }
                Ok(r)
            }
            None => {
                let size = v.size();
                if offset >= size {
                    return Ok((Vec::new(), true));
                }
                let n = (size - offset).min(count as u64) as usize;
                let mut buf = vec![0u8; n];
                let f = self.fd(key)?;
                let mut got = 0;
                while got < n {
                    let k = f
                        .read_at(&mut buf[got..], offset + got as u64)
                        .map_err(|e| io_err("read staged file", e))?;
                    if k == 0 {
                        // Shorter than recorded: truncated in this very moment, or damaged.
                        let now = self.st.lock().unwrap().view(key).map_or(0, |v| v.size());
                        if now == size {
                            return Err(io_err("read staged file", LOST_SHORT));
                        }
                        buf.truncate(got);
                        return Ok((buf, true));
                    }
                    got += k;
                }
                Ok((buf, offset + n as u64 >= size))
            }
        }
    }

    pub async fn op_write(
        &self,
        id: fileid3,
        offset: u64,
        data: &[u8],
    ) -> std::result::Result<fattr3, nfsstat3> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(nfsstat3::NFS3ERR_FBIG)?;
        loop {
            {
                let _shared = self.writes.read().unwrap();
                let (key, staged) = {
                    let mut st = self.st.lock().unwrap();
                    let key = st.key(id)?;
                    let v = st.view(key).ok_or(nfsstat3::NFS3ERR_STALE)?;
                    if v.kind() != Kind::File {
                        return Err(nfsstat3::NFS3ERR_ISDIR);
                    }
                    if let Some(why) = st.ov.unreadable(key) {
                        return Err(io_err("write staged file", why));
                    }
                    self.store.activity.written(v.name());
                    let staged = v.base_data().is_none();
                    if staged {
                        st.ov.will_change(key).map_err(|e| nfs_err(&e))?;
                    }
                    (key, staged)
                };
                if staged {
                    // It stays staged, under this key, until the lock is released.
                    let f = self.fd(key)?;
                    let m = f.metadata().map_err(|e| disk_err("staged file", e))?;
                    // Writing over what is already on disk takes no more room.
                    let in_place = end <= m.len() && m.blocks() * 512 >= m.len();
                    if !in_place {
                        self.check_room(data.len() as u64, m.len().max(end))?;
                    }
                    let done = f.write_all_at(data, offset);
                    let mut st = self.st.lock().unwrap();
                    let was = st.ov.get(key).map_or(0, |r| r.size);
                    if let Err(e) = done {
                        // A part of it may be there. As on any disk, that is in the file then.
                        let len = f.metadata().map_or(was, |m| m.len());
                        st.ov.touch(key, was.max(len.min(end)), file_now());
                        return Err(disk_err("write staged file", e));
                    }
                    st.ov.touch(key, was.max(end), file_now());
                    let v = st.view(key).ok_or(nfsstat3::NFS3ERR_STALE)?;
                    return Ok(self.attr(&st, &v));
                }
            }
            self.materialize(id).await?;
        }
    }

    /// Put a file's staged contents and its row on the disk for good (NFS `COMMIT`, and writes
    /// that ask for it). Only after this does the mount call them stable. It does not mean that
    /// the app is done with the file: see `writers`.
    pub async fn op_commit(&self, id: fileid3) -> std::result::Result<fattr3, nfsstat3> {
        loop {
            let key = {
                let st = self.st.lock().unwrap();
                st.key(id)?
            };
            self.settle(&[key]).map_err(|e| match e {
                Error::Io(e) => disk_err("save staged file", e),
                e => nfs_err(&e),
            })?;
            let same = self.st.lock().unwrap().key(id)? == key;
            // When an upload ended meanwhile, what was written since is under another key.
            if same {
                return self.op_getattr(id).await;
            }
        }
    }

    /// A file is about to get longer without a write. If the disk has no room for that, macOS can
    /// never write what is not on it by then: every `fsync` of the file fails from there on.
    fn before_growth(&self, id: fileid3) -> std::result::Result<(), nfsstat3> {
        let at = {
            let st = self.st.lock().unwrap();
            let key = st.key(id)?;
            if !st.ov.unsynced().contains(&key) {
                return Ok(());
            }
            st.ov.data_path(key)
        };
        match File::open(at).and_then(|f| to_disk(&f)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(disk_err("write a staged file", e))
            }
            // Or its upload ended in this very moment, and it is somewhere else now.
            _ => Ok(()),
        }
    }

    /// Put the contents of these staged files, and their rows, on the disk for good.
    pub fn settle(&self, keys: &[u64]) -> Result<()> {
        let versions: Vec<(u64, u64)> = {
            let st = self.st.lock().unwrap();
            keys.iter()
                .filter(|k| st.ov.unsynced().contains(k))
                .filter(|k| st.ov.unreadable(**k).is_none())
                .map(|k| (*k, st.ov.get(*k).map_or(0, |r| r.version)))
                .collect()
        };
        if versions.is_empty() {
            return Ok(());
        }
        aside(|| self.settle_versions(versions))
    }

    fn settle_versions(&self, versions: Vec<(u64, u64)>) -> Result<()> {
        let mut done = Vec::with_capacity(versions.len());
        let mut failed = None;
        for (key, version) in versions {
            let at = self.data_dir.join(key.to_string());
            match File::open(at).and_then(|f| to_disk(&f)) {
                Ok(()) => done.push((key, version)),
                // Removed or uploaded in this very moment. A file that is really missing keeps
                // its mark, and is found before the next upload.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if self.st.lock().unwrap().ov.get(key).is_none() {
                        done.push((key, version));
                    }
                }
                // It keeps its mark too, and the others get there.
                Err(e) => {
                    tracing::warn!("a file from Finder cannot be written to the disk: {e}");
                    failed.get_or_insert(e);
                }
            }
        }
        to_disk(&File::open(&self.data_dir)?)?;
        // A write that is half-way has changed the file and not said so yet.
        let _still = self.hold_writes();
        self.st.lock().unwrap().ov.settled(&done)?;
        failed.map_or(Ok(()), |e| Err(e.into()))
    }

    /// Settle files nobody has written to since the last call (`last`: their versions then), so
    /// that little is at risk even when an app never asks for it.
    pub fn settle_idle(&self, last: &mut HashMap<u64, u64>) -> Result<()> {
        let now: HashMap<u64, u64> = {
            let st = self.st.lock().unwrap();
            let marked = st.ov.unsynced().iter();
            marked
                .map(|k| (*k, st.ov.get(*k).map_or(0, |r| r.version)))
                .collect()
        };
        let idle: Vec<u64> = now
            .iter()
            .filter(|(k, v)| last.get(k) == Some(v))
            .map(|(k, _)| *k)
            .take(2000)
            .collect();
        *last = now;
        self.settle(&idle)
    }

    /// How to find out which files are open (once the volume is mounted).
    pub fn ask_about_writers(&self, p: Probe) {
        *self.writers.lock().unwrap() = Some(p);
    }

    /// Settle files that nothing has open for writing any more, and note that they are finished.
    /// When macOS cannot say, or the volume is not there, everything stays as it is.
    pub fn note_closed(&self) -> Result<()> {
        aside(|| {
            // The regular check and a preview can come at the same time. One waits for the other,
            // and then asks for itself: the other answer may be from before a file was opened.
            let _one = self.asking.lock().unwrap_or_else(|e| e.into_inner());
            self.ask_what_is_open()
        })
    }

    fn ask_what_is_open(&self) -> Result<()> {
        let written = self.st.lock().unwrap().ov.unfinished_here();
        let probe = self.writers.lock().unwrap().clone();
        let Some(probe) = probe.filter(|_| !written.is_empty()) else {
            return Ok(());
        };
        // Without any lock: macOS may ask this very server about the files.
        let open = match probe() {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!("macOS did not say which files are open: {e}");
                self.st.lock().unwrap().open_in.clear();
                return Ok(());
            }
        };
        let closed: Vec<(u64, u64)> = {
            let mut st = self.st.lock().unwrap();
            st.open_in = open
                .into_iter()
                .map(|(i, app)| (st.canon(i), app))
                .collect();
            let done = written.into_iter();
            done.filter(|(k, _)| !st.open_in.contains_key(k)).collect()
        };
        self.finished(&closed)
    }

    /// Nothing on the volume is open any more.
    pub fn all_closed(&self) -> Result<()> {
        let written = self.st.lock().unwrap().ov.unfinished_here();
        self.finished(&written)
    }

    /// These files are complete as of the given write. One that was written to again is not.
    fn finished(&self, files: &[(u64, u64)]) -> Result<()> {
        let keys: Vec<u64> = files.iter().map(|f| f.0).collect();
        self.settle(&keys)?;
        // A write that is half-way has not been counted yet.
        let _still = self.hold_writes();
        let mut st = self.st.lock().unwrap();
        for (k, no) in files {
            if !st.ov.unsynced().contains(k) {
                st.ov.finished(*k, *no)?;
            }
        }
        Ok(())
    }

    /// See [`Overlay::keep_copy`]. Without a new copy, everything else goes on.
    pub fn keep_copy(&self, now: bool) {
        if let Err(e) = self.st.lock().unwrap().ov.keep_copy(now) {
            tracing::warn!("no second copy of the list of Finder changes: {e}");
        }
    }

    /// Settle everything (before the mount ends).
    pub fn settle_all(&self) -> Result<()> {
        self.settle_these(|ov| ov.unsynced())
    }

    /// Settle the files that were settled before they got another number.
    pub fn settle_renumbered(&self) -> Result<()> {
        self.settle_these(|ov| ov.renumbered())
    }

    fn settle_these(&self, which: impl Fn(&Overlay) -> &BTreeSet<u64>) -> Result<()> {
        let keys: Vec<u64> = {
            let mut st = self.st.lock().unwrap();
            st.ov.flush()?;
            which(&st.ov).iter().copied().collect()
        };
        self.settle(&keys)
    }

    /// Whether a new size needs the contents that are only in the vault.
    fn resized_from_vault(st: &State, id: u64, size: u64) -> std::result::Result<bool, nfsstat3> {
        let v = st.view(st.key(id)?).ok_or(nfsstat3::NFS3ERR_STALE)?;
        Ok(v.base_data().is_some() && size != 0 && size != v.size())
    }

    /// Get a file ready for another size: room on the disk, and its contents in the staging area.
    async fn before_resize(&self, id: fileid3, size: u64) -> std::result::Result<(), nfsstat3> {
        let (need, was) = {
            let st = self.st.lock().unwrap();
            let v = st.view(st.key(id)?).ok_or(nfsstat3::NFS3ERR_STALE)?;
            match v.kind() {
                Kind::Dir => return Err(nfsstat3::NFS3ERR_ISDIR),
                Kind::Symlink => return Err(nfsstat3::NFS3ERR_INVAL),
                Kind::File => {}
            }
            (Self::resized_from_vault(&st, id, size)?, v.size())
        };
        if size > was {
            self.check_room(size - was, size)?;
        } else if size == 0 && was > 0 {
            // Most apps that empty a file are about to write it again. Without room for that its
            // contents would be lost.
            self.check_room(1, 1)?;
        }
        if need {
            self.materialize(id).await?;
        }
        if size > was {
            self.before_growth(id)?;
        }
        Ok(())
    }

    pub async fn op_setattr(
        &self,
        id: fileid3,
        sa: sattr3,
    ) -> std::result::Result<fattr3, nfsstat3> {
        let (_alone, mut st) = loop {
            let set_size3::size(sz) = sa.size else {
                break (None, self.st.lock().unwrap());
            };
            self.before_resize(id, sz).await?;
            let alone = self.hold_writes();
            let st = self.st.lock().unwrap();
            // Unless an upload has ended meanwhile, and its contents are in the vault again.
            if !Self::resized_from_vault(&st, id, sz)? {
                break (Some(alone), st);
            }
        };
        let key = st.key(id)?;
        let v = st.view(key).ok_or(nfsstat3::NFS3ERR_STALE)?;
        let mut r = st.row_of(key).ok_or(nfsstat3::NFS3ERR_STALE)?;
        let mut changed = false;
        let mut resize = None;
        if let set_mode3::mode(m) = sa.mode
            && m & 0o7777 != v.mode()
        {
            r.mode = m & 0o7777;
            changed = true;
        }
        if let set_size3::size(sz) = sa.size
            && (sz != r.size || st.ov.incomplete().contains_key(&key))
        {
            r.mtime = file_now();
            resize = Some(sz);
        }
        match sa.mtime {
            set_mtime::SET_TO_CLIENT_TIME(t) => {
                let t = match v.kind() {
                    Kind::Dir => (t.seconds as i64, t.nseconds),
                    _ => (t.seconds as i64, 0),
                };
                if t != r.mtime {
                    r.mtime = t;
                    changed = true;
                }
            }
            set_mtime::SET_TO_SERVER_TIME => {
                r.mtime = match v.kind() {
                    Kind::Dir => now(),
                    _ => file_now(),
                };
                changed = true;
            }
            set_mtime::DONT_CHANGE => {}
        }
        match resize {
            Some(sz) => self.set_size(&mut st, r, sz)?,
            None if changed => drop(st.put(r).map_err(|e| nfs_err(&e))?),
            None => {}
        }
        let v = st.view(key).ok_or(nfsstat3::NFS3ERR_STALE)?;
        Ok(self.attr(&st, &v))
    }

    pub async fn op_create(
        &self,
        dirid: fileid3,
        filename: &filename3,
        sa: Option<sattr3>,
    ) -> std::result::Result<(fileid3, fattr3), nfsstat3> {
        let ino = {
            let mut st = self.st.lock().unwrap();
            let dir = st.key(dirid)?;
            Self::check_dir(&st, dir)?;
            let name = Self::new_name(&st, dir, filename)?;
            match st.lookup(dir, &name) {
                Some(_) if sa.is_none() => return Err(nfsstat3::NFS3ERR_EXIST),
                Some(k) if st.view(k).map(|v| v.kind()) != Some(Kind::File) => {
                    return Err(nfsstat3::NFS3ERR_EXIST);
                }
                Some(k) => st.present(k),
                None => {
                    let mode = match sa.map(|s| s.mode) {
                        Some(set_mode3::mode(m)) => m & 0o7777,
                        _ => 0o644,
                    };
                    let r = Self::new_row(&mut st, dir, &name, Kind::File, mode)
                        .map_err(|e| nfs_err(&e))?;
                    let k = r.key;
                    st.put_file(r, &[]).map_err(|e| nfs_err(&e))?;
                    self.store.activity.written(&name);
                    st.touch_dir(dir);
                    let v = st.view(k).ok_or(nfsstat3::NFS3ERR_IO)?;
                    let a = self.attr(&st, &v);
                    return Ok((a.fileid, a));
                }
            }
        };
        // UNCHECKED create of an existing file: apply the attributes (usually truncation).
        let a = self.op_setattr(ino, sa.unwrap()).await?;
        Ok((ino, a))
    }

    pub async fn op_mkdir(
        &self,
        dirid: fileid3,
        dirname: &filename3,
    ) -> std::result::Result<(fileid3, fattr3), nfsstat3> {
        self.op_mkdir_with(dirid, dirname, 0o755).await
    }

    pub async fn op_mkdir_with(
        &self,
        dirid: fileid3,
        dirname: &filename3,
        mode: u32,
    ) -> std::result::Result<(fileid3, fattr3), nfsstat3> {
        let mut st = self.st.lock().unwrap();
        let dir = st.key(dirid)?;
        let k = self.add_dir(&mut st, dir, dirname, mode)?;
        let v = st.view(k).ok_or(nfsstat3::NFS3ERR_IO)?;
        let a = self.attr(&st, &v);
        Ok((a.fileid, a))
    }

    /// A new folder in folder `dir`. Tells its key.
    fn add_dir(
        &self,
        st: &mut State,
        dir: u64,
        name: &filename3,
        mode: u32,
    ) -> std::result::Result<u64, nfsstat3> {
        Self::check_dir(st, dir)?;
        let name = Self::new_name(st, dir, name)?;
        if st.lookup(dir, &name).is_some() {
            return Err(nfsstat3::NFS3ERR_EXIST);
        }
        let r = Self::new_row(st, dir, &name, Kind::Dir, mode).map_err(|e| nfs_err(&e))?;
        let k = r.key;
        st.put(r).map_err(|e| nfs_err(&e))?;
        self.store.activity.written(&name);
        st.touch_dir(dir);
        Ok(k)
    }

    pub async fn op_symlink(
        &self,
        dirid: fileid3,
        linkname: &filename3,
        target: &nfspath3,
    ) -> std::result::Result<(fileid3, fattr3), nfsstat3> {
        let target = String::from_utf8(target.0.clone()).map_err(|_| nfsstat3::NFS3ERR_INVAL)?;
        let mut st = self.st.lock().unwrap();
        let dir = st.key(dirid)?;
        Self::check_dir(&st, dir)?;
        let name = Self::new_name(&st, dir, linkname)?;
        if st.lookup(dir, &name).is_some() {
            return Err(nfsstat3::NFS3ERR_EXIST);
        }
        let mut r =
            Self::new_row(&mut st, dir, &name, Kind::Symlink, 0o755).map_err(|e| nfs_err(&e))?;
        r.size = target.len() as u64;
        r.target = Some(target);
        let k = r.key;
        st.put(r).map_err(|e| nfs_err(&e))?;
        st.touch_dir(dir);
        let v = st.view(k).ok_or(nfsstat3::NFS3ERR_IO)?;
        let a = self.attr(&st, &v);
        Ok((a.fileid, a))
    }

    pub async fn op_readlink(&self, id: fileid3) -> std::result::Result<nfspath3, nfsstat3> {
        if id >= ZIP_BASE {
            return Err(nfsstat3::NFS3ERR_INVAL);
        }
        let st = self.st.lock().unwrap();
        let v = st.view(st.canon(id)).ok_or(nfsstat3::NFS3ERR_STALE)?;
        v.target()
            .map(|t| t.into_bytes().into())
            .ok_or(nfsstat3::NFS3ERR_INVAL)
    }

    pub async fn op_remove(
        &self,
        dirid: fileid3,
        filename: &filename3,
    ) -> std::result::Result<(), nfsstat3> {
        let name = std::str::from_utf8(&filename.0).map_err(|_| nfsstat3::NFS3ERR_NOENT)?;
        let mut st = self.st.lock().unwrap();
        let dir = st.key(dirid)?;
        let k = match st.lookup(dir, name) {
            Some(k) => k,
            None if name.ends_with(ZIP_SUFFIX) => return Err(nfsstat3::NFS3ERR_ROFS),
            None => return Err(nfsstat3::NFS3ERR_NOENT),
        };
        self.store.activity.written(name);
        self.remove_key(&mut st, k)
    }

    pub async fn op_rename(
        &self,
        from_dirid: fileid3,
        from: &filename3,
        to_dirid: fileid3,
        to: &filename3,
    ) -> std::result::Result<(), nfsstat3> {
        let from = std::str::from_utf8(&from.0).map_err(|_| nfsstat3::NFS3ERR_NOENT)?;
        let mut st = self.st.lock().unwrap();
        let fd = st.key(from_dirid)?;
        let td = st.key(to_dirid)?;
        self.move_item(&mut st, fd, from, td, to)
    }

    /// The item `from` in folder `fd` is `to` in folder `td` from now on, in place of what is
    /// there. A folder can only take the place of an empty one.
    fn move_item(
        &self,
        st: &mut State,
        fd: u64,
        from: &str,
        td: u64,
        to: &filename3,
    ) -> std::result::Result<(), nfsstat3> {
        Self::check_dir(st, td)?;
        let to_name = Self::new_name(st, td, to)?;
        let src = st.lookup(fd, from).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        let sv = st.view(src).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        if sv.kind() == Kind::Dir && st.is_within(td, src) {
            return Err(nfsstat3::NFS3ERR_INVAL);
        }
        self.store.activity.written(&to_name);
        let mut gone = None;
        let mut kept = Vec::new();
        if let Some(dst) = st.lookup(td, &to_name) {
            if dst == src {
                return Ok(());
            }
            let dv = st.view(dst).ok_or(nfsstat3::NFS3ERR_NOENT)?;
            match (sv.kind() == Kind::Dir, dv.kind() == Kind::Dir) {
                (true, false) => return Err(nfsstat3::NFS3ERR_NOTDIR),
                (false, true) => return Err(nfsstat3::NFS3ERR_ISDIR),
                _ => {}
            }
            gone = Some(Self::giving_way(st, dst)?);
            kept = self.store.pages.pins().into_iter().collect();
            kept.retain(|(p, k)| st.find_kept(p, k) == Some(dst));
        }
        // A held folder is not in the vault, so nothing that is can go into it.
        if st.is_held(td) && st.has_vault_items(src) {
            return Err(nfsstat3::NFS3ERR_ACCES);
        }
        let mut r = st.row_of(src).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        r.parent = td;
        r.name = to_name.clone();
        r.local_only = is_macos_clutter(&to_name);
        // All of it was checked above: from here on it happens as a whole, or not at all.
        self.change_place(st, gone, Some(r))
            .map_err(|e| nfs_err(&e))?;
        st.touch_dir(fd);
        st.touch_dir(td);
        if !kept.is_empty() {
            self.keep_instead(st, src, kept);
        }
        // It is done. What it may replace is looked at again before every upload.
        if let Err(e) = st.check_conflict(src) {
            tracing::warn!("looking for a conflict after a move: {e}");
        }
        Ok(())
    }

    // ------------------------------------------------------------------- staging & pins

    /// Throw away staged changes (everything, or `path` and everything below it).
    pub fn discard(&self, path: Option<&str>) -> Result<usize> {
        let _alone = self.hold_writes();
        let mut st = self.st.lock().unwrap();
        let n = st.step(|st| Self::discard_from(st, path))?;
        drop(st);
        self.drop_all_fds();
        Ok(n)
    }

    fn discard_from(st: &mut State, path: Option<&str>) -> Result<usize> {
        let below = |at: &str, p: &str| p == "/" || at == p || at.starts_with(&format!("{p}/"));
        // Where an item is, or where it was in the vault if it is deleted.
        let place = |st: &State, key: u64| {
            let in_vault = || (key < OVERLAY_BASE).then(|| st.cat.path_of(key as i64).ok());
            st.path_of(key).or_else(|| in_vault().flatten())
        };
        let cleared: Vec<u64> = st
            .ov
            .cleared()
            .iter()
            .copied()
            .filter(|k| match path {
                None => true,
                Some(p) => place(st, *k).is_some_and(|at| below(&at, &normalize(p))),
            })
            .collect();
        for k in &cleared {
            st.ov.set_cleared(*k, false)?;
        }
        let keys: Vec<u64> = match path {
            None => st.ov.rows().map(|r| r.key).collect(),
            Some(p) => {
                let p = p.trim_end_matches('/');
                let p = if p.is_empty() { "/" } else { p };
                let mut keys = Vec::new();
                for r in st.ov.rows() {
                    let at = place(st, r.key).unwrap_or_default();
                    // The tags of an item go with it.
                    let of = st.described_by(r).and_then(|x| st.path_of(x));
                    if below(&at, p) || of.is_some_and(|at| below(&at, p)) {
                        keys.push(r.key);
                    }
                }
                keys
            }
        };
        // What a discarded item had replaced comes back with it.
        let places: HashSet<(u64, String)> = keys
            .iter()
            .filter_map(|k| st.ov.get(*k))
            .filter(|r| !r.deleted)
            .map(|r| (r.parent, fold(&r.name)))
            .collect();
        let replaced: Vec<u64> = st
            .ov
            .rows()
            .filter(|r| r.deleted && places.contains(&(r.parent, fold(&r.name))))
            .map(|r| r.key)
            .filter(|k| !keys.contains(k))
            .collect();
        for k in keys.iter().chain(&replaced) {
            st.ov.remove(*k, false)?;
        }
        // Drop rows left without a visible parent (inside a discarded new folder).
        loop {
            let orphans: Vec<u64> = st
                .ov
                .rows()
                .filter(|r| !r.deleted && st.view(r.parent).is_none())
                .map(|r| r.key)
                .collect();
            if orphans.is_empty() {
                break;
            }
            for k in orphans {
                st.ov.remove(k, false)?;
            }
        }
        // Something else may have come to where an item goes back to.
        st.hold_conflicts()?;
        st.bump_epoch();
        // A deleted item whose tags had been removed before is one change.
        let only_tags = cleared.iter().filter(|k| !keys.contains(k)).count();
        Ok(keys.len() + only_tags)
    }

    /// The person looked at a held item and wants it as it is: what is left of an incomplete
    /// file, or all of one that was only in doubt. Returns its size.
    pub fn keep_incomplete(&self, path: &str) -> Result<u64> {
        let path = normalize(path);
        let _alone = self.hold_writes();
        let mut st = self.st.lock().unwrap();
        let (key, size) = st.step(|st| Self::keep_from(st, &path))?;
        drop(st);
        self.drop_fd(key);
        drop(_alone);
        // The choice, and what it is about, survive whatever happens next.
        self.settle(&[key])?;
        Ok(size)
    }

    fn keep_from(st: &mut State, path: &str) -> Result<(u64, u64)> {
        let key = st
            .ov
            .incomplete()
            .keys()
            .copied()
            .find(|k| st.path_of(*k).as_deref() == Some(path))
            .ok_or_else(|| Error::NotFound(format!("{path} is not held back")))?;
        let mut r = st
            .row_of(key)
            .ok_or_else(|| Error::NotFound(path.to_string()))?;
        if r.staged && r.kind == Kind::File {
            r.size = std::fs::symlink_metadata(st.ov.data_path(key))
                .map_err(|_| {
                    Error::NotFound(format!(
                        "nothing is left of {path} on this Mac; discard the edit or save the \
                         file again"
                    ))
                })?
                .len();
        }
        let size = r.size;
        let why = st.ov.incomplete().get(&key).cloned();
        if why.as_deref().is_some_and(|w| w == HELD_UPGRADE) {
            st.check_conflict(key)?;
        }
        // The choice is for what the person was told about: another version is asked about again,
        // and so is one that a broken file would replace.
        if let Some((uid, false)) = st.ov.conflict(key)
            && why.is_some_and(|w| [HELD_UPGRADE, HELD_CONFLICT, HELD_PLACE].contains(&w.as_str()))
        {
            st.ov.set_conflict(key, Some((uid, true)))?;
        }
        st.ov.clear_incomplete(key)?;
        let staged = r.staged;
        st.put(r)?;
        if staged {
            st.ov.accept_contents(key)?;
        }
        st.check_conflict(key)?;
        st.bump_epoch();
        Ok((key, size))
    }

    /// Every catalog file at or below `path` in the mount's view.
    pub fn files_under(&self, path: &str) -> Result<Vec<i64>> {
        let st = self.st.lock().unwrap();
        let key = st
            .find(path)
            .ok_or_else(|| Error::NotFound(path.to_string()))?;
        Ok(st.files_below(key))
    }

    /// The pages that hold these files. Small files share them, and each is given once.
    pub fn pages_of(&self, nodes: &[i64]) -> Result<Vec<PageId>> {
        let (mut pages, mut seen) = (Vec::new(), HashSet::new());
        // A big folder takes a while. Finder can go on in between.
        for some in nodes.chunks(256) {
            let mut st = self.st.lock().unwrap();
            for &n in some {
                let c = st.chunks(n)?;
                let of_file = self.store.pages_of_file(&c).into_iter();
                pages.extend(of_file.filter(|p| seen.insert(*p)));
            }
        }
        Ok(pages)
    }

    /// Keep `path` (a file or folder) on this Mac for offline use; downloads what is missing.
    pub async fn pin(self: &Arc<Self>, path: &str) -> Result<serde_json::Value> {
        let path = normalize(path);
        let nodes = self.files_under(&path)?;
        let pages = self.pages_of(&nodes)?;
        // Kept-offline data has no cap of its own (it is separate from the SSD cache), so
        // check the Mac's free space first.
        let missing = self.store.missing_pages(&pages).await?;
        self.store.check_room(&path, missing.len())?;
        let before = self.store.stats().bytes_downloaded;
        let r = self.store.pin_pages(&pages, || true).await;
        let downloaded = self.store.stats().bytes_downloaded - before;
        let r = r.and_then(|()| {
            let st = self.st.lock().unwrap();
            let key = st.find(&path);
            let kept = key.map(|k| st.kept(k)).unwrap_or_default();
            self.store.pages.change_pins(|pins| {
                // It may be there already, under an earlier name.
                pins.retain(|p, k| key.is_none() || st.find_kept(p, k) != key);
                pins.insert(path.clone(), kept);
            })
        });
        // Mark it all, or on a failure nothing of it.
        self.repin_background();
        r?;
        Ok(serde_json::json!({
            "path": path,
            "files": nodes.len(),
            "pages": pages.len(),
            "downloaded": downloaded,
        }))
    }

    /// Keep `path` offline from now on, and download what is missing in the background. It goes on
    /// after the vault was locked, and after a lost connection. What there is no room for is
    /// refused right away, and that includes what is still being downloaded for the others.
    pub async fn pin_soon(self: &Arc<Self>, path: &str) -> Result<serde_json::Value> {
        let path = normalize(path);
        let (me, it) = (self.clone(), path.clone());
        let (files, all, pages) = tokio::task::spawn_blocking(move || {
            let nodes = me.files_under(&it)?;
            let pages = me.pages_of(&nodes)?;
            let mut all = me.pinned_pages()?;
            all.extend(pages.iter().copied());
            Ok::<_, Error>((nodes.len(), all.into_iter().collect::<Vec<_>>(), pages))
        })
        .await
        .map_err(|e| Error::Backend(e.to_string()))??;
        let missing = self.store.missing_pages(&all).await?;
        let new: HashSet<PageId> = pages.iter().copied().collect();
        if missing.iter().any(|p| new.contains(p)) {
            self.store.check_room(&path, missing.len())?;
        }
        {
            let st = self.st.lock().unwrap();
            let key = st
                .find(&path)
                .ok_or_else(|| Error::NotFound(path.clone()))?;
            let kept = st.kept(key);
            self.store.pages.change_pins(|pins| {
                // It may be there already, under an earlier name.
                pins.retain(|p, k| st.find_kept(p, k) != Some(key));
                pins.insert(path.clone(), kept);
            })?;
        }
        self.repin_background();
        Ok(serde_json::json!({ "path": path, "files": files, "pages": pages.len() }))
    }

    pub async fn unpin(self: &Arc<Self>, path: &str) -> Result<serde_json::Value> {
        let path = normalize(path);
        let mut found = false;
        {
            let st = self.st.lock().unwrap();
            self.store.pages.change_pins(|pins| {
                pins.retain(|p, k| {
                    let now = st.find_kept(p, k).and_then(|k| st.path_of(k));
                    let it = *p == path || now.is_some_and(|now| now == path);
                    found |= it;
                    !it
                });
            })?;
        }
        if !found {
            return Err(Error::NotFound(format!("{path} is not pinned")));
        }
        let me = self.clone();
        let keep = tokio::task::spawn_blocking(move || me.pinned_pages())
            .await
            .map_err(|e| Error::Backend(e.to_string()))?;
        // If that failed, it is done in the background.
        if let Ok(keep) = keep {
            self.store.set_pinned(keep).await?;
        }
        self.repin_background();
        Ok(serde_json::json!({ "path": path }))
    }

    /// What the person keeps offline, by the names that it has now.
    pub fn pins(&self) -> Vec<String> {
        let pins = self.store.pages.pins();
        let st = self.st.lock().unwrap();
        let now: BTreeSet<String> = pins
            .into_iter()
            .map(|(p, k)| {
                let now = st.find_kept(&p, &k).and_then(|k| st.path_of(k));
                now.unwrap_or(p)
            })
            .collect();
        now.into_iter().collect()
    }

    /// The file `key` has taken the place of one that was kept offline as `kept`, as when a
    /// program saves. Now it is kept.
    fn keep_instead(&self, st: &State, key: u64, kept: Vec<(String, Kept)>) {
        let Some(at) = st.path_of(key) else { return };
        let r = self.store.pages.change_pins(|pins| {
            let mut now = st.kept(key);
            for (p, k) in kept {
                pins.remove(&p);
                now.uid = now.uid.or(k.uid);
            }
            pins.insert(at, now);
        });
        if let Err(e) = r {
            tracing::warn!("noting what is kept offline: {e}");
        }
    }

    /// Note where everything that is kept offline is now, and which items these are. Not in the
    /// middle of a save, when a file may have another name for a moment: when nothing has changed
    /// for a while, at the start of an upload and after the vault changed.
    pub fn settle_pins(&self) {
        let st = self.st.lock().unwrap();
        let r = self.store.pages.change_pins(|pins| {
            for (p, k) in std::mem::take(pins) {
                let key = st.find_kept(&p, &k);
                let mut now = key.and_then(|key| Some((st.path_of(key)?, st.kept(key))));
                if let Some((_, now)) = &mut now {
                    now.uid = now.uid.or(k.uid);
                }
                let (p, k) = now.unwrap_or((p, k));
                pins.insert(p, k);
            }
        });
        if let Err(e) = r {
            tracing::warn!("noting what is kept offline: {e}");
        }
    }

    /// Every page of what is kept offline. The vault's version of a file that was changed or
    /// deleted here belongs to it until the change is uploaded: it can still be discarded.
    fn pinned_pages(&self) -> Result<HashSet<PageId>> {
        let pins = self.store.pages.pins();
        let mut files = BTreeSet::new();
        for (p, k) in &pins {
            let st = self.st.lock().unwrap();
            if let Some(key) = st.find_kept(p, k) {
                files.extend(st.files_below(key));
            }
            if !st.ov.is_empty() {
                let by_uid = k.uid.and_then(|u| st.cat.node_by_uid(u).ok().flatten());
                let there = st.cat.resolve(p).ok().flatten().or(by_uid);
                if let Some(n) = there.filter(|n| n.deleted_at.is_none())
                    && let Ok(l) = st.cat.subtree(n.node_id, false)
                {
                    let l = l.iter().filter(|(_, n)| n.node_type == NodeType::File);
                    files.extend(l.map(|(_, n)| n.node_id));
                }
            }
        }
        let files: Vec<i64> = files.into_iter().collect();
        Ok(self.pages_of(&files)?.into_iter().collect())
    }

    /// Once after the folder was opened: the cache may not be as its index says, and what is kept
    /// offline may be missing pages. Takes a while for a big cache.
    pub fn check_cache(&self) {
        let r = self.pinned_pages();
        if let Err(e) = r.and_then(|keep| self.store.pages.compare_with_files(&keep)) {
            tracing::warn!("comparing the cache with its files: {e}");
        }
    }

    /// After the vault changed, and when the folder was opened.
    pub fn vault_changed(self: &Arc<Self>) {
        self.settle_pins();
        self.repin_background();
    }

    /// Keep exactly the data of what is kept offline, and download what is missing of it.
    pub fn repin_background(self: &Arc<Self>) {
        // The newest call takes over: the one before ends after the pages it downloads right now.
        let call = self.offline_calls.fetch_add(1, Ordering::SeqCst) + 1;
        let me = self.clone();
        tokio::spawn(async move {
            let newest = || me.offline_calls.load(Ordering::SeqCst) == call;
            let _alone = me.offline.lock().await;
            if !newest() {
                return;
            }
            let r = me.repin(newest).await;
            if let Err(e) = &r {
                tracing::warn!("updating offline files: {e}");
            }
            *me.offline_problem.lock().unwrap() = r.err().map(|e| e.to_string());
        });
    }

    async fn repin(self: &Arc<Self>, go_on: impl Fn() -> bool) -> Result<()> {
        let me = self.clone();
        // If that fails, what is kept stays as it is.
        let keep = tokio::task::spawn_blocking(move || me.pinned_pages())
            .await
            .map_err(|e| Error::Backend(e.to_string()))??;
        let missing = self.store.set_pinned(keep).await?;
        if missing.is_empty() {
            return Ok(());
        }
        self.store.check_room("all of it", missing.len())?;
        self.store.pin_pages(&missing, go_on).await
    }

    /// Why what is kept offline is not all on this Mac, if it is not.
    pub fn offline_problem(&self) -> Option<String> {
        self.offline_problem.lock().unwrap().clone()
    }

    // ------------------------------------------------------------------- handles

    pub fn handle(&self, id: fileid3) -> nfs_fh3 {
        let mut data = id.to_le_bytes().to_vec();
        data.extend_from_slice(&hmac_sha512(&self.session_key, &[&id.to_le_bytes()])[..16]);
        nfs_fh3 { data }
    }

    pub fn handle_id(&self, fh: &nfs_fh3) -> std::result::Result<fileid3, nfsstat3> {
        if fh.data.len() != 24 {
            return Err(nfsstat3::NFS3ERR_BADHANDLE);
        }
        let id = u64::from_le_bytes(fh.data[..8].try_into().unwrap());
        let mac = hmac_sha512(&self.session_key, &[&id.to_le_bytes()]);
        if !ct_eq(&mac[..16], &fh.data[8..]) {
            return Err(nfsstat3::NFS3ERR_STALE); // from an earlier session (or forged)
        }
        Ok(id)
    }
}

/// The `NFSFileSystem` the server runs (a thin wrapper so the mount can share `MountFs`).
pub struct NfsFs(pub Arc<MountFs>);

#[async_trait::async_trait]
impl NFSFileSystem for NfsFs {
    fn capabilities(&self) -> VFSCapabilities {
        VFSCapabilities::ReadWrite
    }
    fn root_dir(&self) -> fileid3 {
        ROOT
    }
    async fn lookup(
        &self,
        dirid: fileid3,
        filename: &filename3,
    ) -> std::result::Result<fileid3, nfsstat3> {
        self.0.op_lookup(dirid, filename).await
    }
    async fn getattr(&self, id: fileid3) -> std::result::Result<fattr3, nfsstat3> {
        self.0.op_getattr(id).await
    }
    async fn setattr(&self, id: fileid3, setattr: sattr3) -> std::result::Result<fattr3, nfsstat3> {
        self.0.op_setattr(id, setattr).await
    }
    async fn read(
        &self,
        id: fileid3,
        offset: u64,
        count: u32,
    ) -> std::result::Result<(Vec<u8>, bool), nfsstat3> {
        // At most what `fsinfo` offers. The buffer has the size asked for.
        self.0.op_read(id, offset, count.min(1024 * 1024)).await
    }
    fn space(&self) -> (u64, u64) {
        self.0.space()
    }
    async fn write(
        &self,
        id: fileid3,
        offset: u64,
        data: &[u8],
    ) -> std::result::Result<fattr3, nfsstat3> {
        self.0.op_write(id, offset, data).await
    }
    async fn commit(&self, id: fileid3) -> std::result::Result<fattr3, nfsstat3> {
        self.0.op_commit(id).await
    }
    async fn create(
        &self,
        dirid: fileid3,
        filename: &filename3,
        attr: sattr3,
    ) -> std::result::Result<(fileid3, fattr3), nfsstat3> {
        self.0.op_create(dirid, filename, Some(attr)).await
    }
    async fn create_exclusive(
        &self,
        dirid: fileid3,
        filename: &filename3,
    ) -> std::result::Result<fileid3, nfsstat3> {
        self.0.op_create(dirid, filename, None).await.map(|r| r.0)
    }
    async fn mkdir(
        &self,
        dirid: fileid3,
        dirname: &filename3,
        attr: &sattr3,
    ) -> std::result::Result<(fileid3, fattr3), nfsstat3> {
        let mode = match attr.mode {
            set_mode3::mode(m) => m & 0o7777,
            set_mode3::Void => 0o755,
        };
        self.0.op_mkdir_with(dirid, dirname, mode).await
    }
    async fn remove(
        &self,
        dirid: fileid3,
        filename: &filename3,
    ) -> std::result::Result<(), nfsstat3> {
        self.0.op_remove(dirid, filename).await
    }
    async fn rename(
        &self,
        from_dirid: fileid3,
        from_filename: &filename3,
        to_dirid: fileid3,
        to_filename: &filename3,
    ) -> std::result::Result<(), nfsstat3> {
        self.0
            .op_rename(from_dirid, from_filename, to_dirid, to_filename)
            .await
    }
    async fn readdir(
        &self,
        dirid: fileid3,
        start_after: fileid3,
        max_entries: usize,
    ) -> std::result::Result<ReadDirResult, nfsstat3> {
        self.0.op_readdir(dirid, start_after, max_entries).await
    }
    async fn symlink(
        &self,
        dirid: fileid3,
        linkname: &filename3,
        symlink: &nfspath3,
        _attr: &sattr3,
    ) -> std::result::Result<(fileid3, fattr3), nfsstat3> {
        self.0.op_symlink(dirid, linkname, symlink).await
    }
    async fn readlink(&self, id: fileid3) -> std::result::Result<nfspath3, nfsstat3> {
        self.0.op_readlink(id).await
    }
    async fn fsinfo(&self, root_fileid: fileid3) -> std::result::Result<fsinfo3, nfsstat3> {
        let attr = match self.0.op_getattr(root_fileid).await {
            Ok(a) => nfs::post_op_attr::attributes(a),
            Err(_) => nfs::post_op_attr::Void,
        };
        Ok(fsinfo3 {
            obj_attributes: attr,
            rtmax: 1024 * 1024,
            rtpref: 1024 * 1024,
            rtmult: 4096,
            wtmax: 1024 * 1024,
            wtpref: 1024 * 1024,
            wtmult: 4096,
            dtpref: 64 * 1024,
            maxfilesize: 1 << 50,
            time_delta: nfstime3 {
                seconds: 1,
                nseconds: 0,
            },
            properties: nfs::FSF_SYMLINK | nfs::FSF_HOMOGENEOUS | nfs::FSF_CANSETTIME,
        })
    }
    fn id_to_fh(&self, id: fileid3) -> nfs_fh3 {
        self.0.handle(id)
    }
    fn fh_to_id(&self, id: &nfs_fh3) -> std::result::Result<fileid3, nfsstat3> {
        self.0.handle_id(id)
    }
    /// Only used by MNT: answer once, for our own `mount_nfs`, and only for the export root.
    async fn path_to_id(&self, path: &[u8]) -> std::result::Result<fileid3, nfsstat3> {
        if !self.0.mount_window.load(Ordering::SeqCst) {
            tracing::warn!("refused a mount request outside the mount window");
            return Err(nfsstat3::NFS3ERR_ACCES);
        }
        if path != b"/" {
            return Err(nfsstat3::NFS3ERR_NOENT);
        }
        Ok(ROOT)
    }
    fn serverid(&self) -> nfs::cookieverf3 {
        self.0.session_key[8..16].try_into().unwrap()
    }
}
