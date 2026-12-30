//! The unlocked vault as Local Sharing sees it: by paths, and every change is made in one step.
//!
//! A connection can be cut at any moment, and then nobody waits for its call any more. So a call
//! that changes something or downloads something goes on by itself until it is done.

use super::*;
use async_trait::async_trait;
use bytes::Bytes;
use locktight_share::{EntryKind, EntryMeta, ShareError, ShareFs, TransferKind};
use std::path::{Path, PathBuf};
use tokio::sync::Semaphore;

type Shared<T> = locktight_share::Result<T>;
type Nfs<T> = std::result::Result<T, nfsstat3>;

/// How long a client waits for data that another Mac has moved in this moment.
const MOVED: Duration = Duration::from_secs(40);
/// Changes at the same time. There are never that many connections.
const CHANGES: usize = 1024;
/// How old an answer of macOS about open files may be when a change is made. It is asked before
/// most changes begin, and devices often make many of them one after the other.
const STILL_OPEN: Duration = Duration::from_millis(100);
/// Staged files that [`Told`] remembers.
const TOLD: usize = 10_000;

/// What clients were told about the contents of staged files. A client that keeps a copy of a file
/// asks with that whether it has the right one, so an upload to storage must not change it.
pub(super) struct Told {
    /// Another one after every start: writes are only numbered while LockTight runs.
    session: u64,
    /// By file id: the number of the write, and the beginning of the SHA-512 once exactly these
    /// contents are in the vault.
    files: HashMap<u64, (u64, Option<[u8; 16]>)>,
}

impl Default for Told {
    fn default() -> Told {
        Told {
            session: u64::from_le_bytes(random_array()),
            files: HashMap::new(),
        }
    }
}

impl State {
    /// The beginning of the SHA-512 of a file whose contents are in the vault.
    fn sha_of(&self, node: i64) -> Result<Option<[u8; 16]>> {
        let sha = self.cat.node(node)?.and_then(|n| n.sha512);
        Ok(sha.and_then(|s| s.get(..16)?.try_into().ok()))
    }

    /// What stands for exactly the contents that `v` has now (`ETag`). It never stays the same when
    /// the contents change.
    fn etag(&mut self, v: &View) -> Result<String> {
        let (key, ino) = (v.key(), self.present(v.key()));
        if v.kind() != Kind::File {
            let (s, ns) = self.dir_mtime(key, v.mtime());
            return Ok(format!("\"d{ino:x}-{s:x}-{ns:x}\""));
        }
        let session = self.told.session;
        let staged = |no: u64| format!("\"s{session:x}-{ino:x}-{no:x}\"");
        let Some(node) = v.base_data() else {
            let no = self.ov.write_no(key);
            let files = &mut self.told.files;
            if files.len() >= TOLD && !files.contains_key(&ino) {
                files.clear();
            }
            files.insert(ino, (no, None));
            return Ok(staged(no));
        };
        let sha = match v {
            View::Base(n) => (n.sha512.as_ref()).and_then(|s| s.get(..16)?.try_into().ok()),
            View::Row(_) => self.sha_of(node)?,
        };
        Ok(match (self.told.files.get(&ino), sha) {
            (Some((no, Some(uploaded))), Some(sha)) if *uploaded == sha => staged(*no),
            (_, Some(sha)) => format!("\"v{}\"", hex::encode(sha)),
            (_, None) => format!("\"n{node:x}-{:x}-{:x}\"", v.mtime().0, v.size()),
        })
    }

    /// Item `node` of the vault has the contents now that staged file `key` has since write `no`.
    pub(crate) fn is_uploaded(&mut self, key: u64, no: u64, node: i64) -> Result<()> {
        let ino = self.present(key);
        if self.told.files.get(&ino).is_some_and(|t| t.0 == no) {
            let sha = self.sha_of(node)?;
            self.told.files.insert(ino, (no, sha));
        }
        Ok(())
    }

    fn entry(&mut self, v: &View) -> Result<EntryMeta> {
        let (kind, size) = match v.kind() {
            Kind::File => (EntryKind::File, v.size()),
            Kind::Dir => (EntryKind::Dir, 0),
            Kind::Symlink => (EntryKind::Symlink, 0),
        };
        let mtime = match kind {
            EntryKind::Dir => self.dir_mtime(v.key(), v.mtime()),
            _ => v.mtime(),
        };
        Ok(EntryMeta {
            name: match v.key() {
                ROOT => String::new(),
                _ => v.name().to_string(),
            },
            kind,
            size,
            mtime: mtime.0,
            etag: self.etag(v)?,
        })
    }

    /// Everything at and below `key`, in the order in which it can be removed: what is in a folder
    /// comes before the folder. A companion file comes after its file, or else its removal would
    /// mean that the file has no tags any more.
    fn bottom_up(&self, key: u64) -> Vec<u64> {
        let mut out = Vec::new();
        let mut stack = vec![key];
        while let Some(k) = stack.pop() {
            out.push(k);
            if self.view(k).is_some_and(|v| v.kind() == Kind::Dir) {
                let mut kids = self.children(k);
                kids.sort_by_key(|v| companion_of(v.name()).is_some());
                stack.extend(kids.iter().map(View::key));
            }
        }
        out.reverse();
        out
    }

    /// The companion file of the item `name` in folder `dir`. It is only on this Mac.
    fn companion(&self, dir: u64, name: &str) -> Option<u64> {
        let c = self.lookup(dir, &format!("._{name}"))?;
        (c >= OVERLAY_BASE).then_some(c)
    }
}

/// What a client is told.
fn told(s: nfsstat3, path: &str) -> ShareError {
    let name = || path.rsplit('/').next().unwrap_or_default().to_string();
    let why = |t: &str| t.to_string();
    match s {
        nfsstat3::NFS3ERR_NOENT | nfsstat3::NFS3ERR_STALE => ShareError::NotFound(name()),
        nfsstat3::NFS3ERR_EXIST => ShareError::Exists(name()),
        nfsstat3::NFS3ERR_NOTDIR => ShareError::Conflict(why("a file is in its place")),
        nfsstat3::NFS3ERR_ISDIR => ShareError::Conflict(why("a folder is in its place")),
        nfsstat3::NFS3ERR_NOTEMPTY => ShareError::Conflict(why("the folder is not empty")),
        nfsstat3::NFS3ERR_NOSPC | nfsstat3::NFS3ERR_FBIG => {
            ShareError::InsufficientStorage(why("the disk of this Mac is full"))
        }
        nfsstat3::NFS3ERR_ACCES | nfsstat3::NFS3ERR_ROFS => {
            ShareError::Forbidden(why("this cannot be done here"))
        }
        nfsstat3::NFS3ERR_NAMETOOLONG => ShareError::Invalid(why("the name is too long")),
        nfsstat3::NFS3ERR_INVAL => ShareError::Invalid(why("this name cannot be used")),
        nfsstat3::NFS3ERR_JUKEBOX => ShareError::Busy(why("another Mac has moved the data")),
        _ => ShareError::Io(std::io::Error::other("the vault could not do it")),
    }
}

fn no_answer(e: impl std::fmt::Display) -> ShareError {
    tracing::warn!("sharing: {e}");
    ShareError::Io(std::io::Error::other("the vault did not answer"))
}

impl MountFs {
    /// The folder that `path` is in, and its name there.
    fn place_of(st: &State, path: &str) -> Nfs<(u64, filename3)> {
        let (dir, name) = path.rsplit_once('/').ok_or(nfsstat3::NFS3ERR_INVAL)?;
        let dir = st.find(dir).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        Self::check_dir(st, dir)?;
        Ok((dir, name.as_bytes().to_vec().into()))
    }

    /// What a program on this Mac is writing is left alone: what it writes next would get mixed
    /// with the contents that another device sends, or be lost. `age`: how old an answer of macOS
    /// may be.
    fn not_written_here(&self, path: &str, age: Duration) -> Shared<()> {
        if self.is_written_here(path, age) {
            let why = "a program on the Mac has it open for writing";
            return Err(ShareError::Locked(why.into()));
        }
        Ok(())
    }

    /// Whether a program has the file at `path` open for writing, or one in the folder there.
    fn is_written_here(&self, path: &str, age: Duration) -> bool {
        let key = {
            let st = self.st.lock().unwrap();
            let Some(v) = st.find(path).and_then(|k| st.view(k)) else {
                return false;
            };
            // Some clients make an empty file first, and then send its contents.
            if v.kind() == Kind::File && v.size() == 0 && !st.ov.unfinished(v.key()) {
                return false;
            }
            v.key()
        };
        let mut last = self.asking.lock().unwrap_or_else(|e| e.into_inner());
        if last.as_ref().is_none_or(|l| l.0.elapsed() > age) {
            let Some(ask) = self.writers.lock().unwrap().clone() else {
                return false;
            };
            // Without any lock on the files: macOS may ask this very server about them.
            *last = match ask() {
                Ok(open) => Some((Instant::now(), open.into_keys().collect())),
                Err(e) => {
                    tracing::warn!("macOS did not say which files are open: {e}");
                    None
                }
            };
        }
        let st = self.st.lock().unwrap();
        let mut open = last.iter().flat_map(|l| &l.1);
        open.any(|ino| st.is_in(st.canon(*ino), key))
    }

    /// Put `temp`, a file that is complete, at `path`. Tells its key, the number of this write and
    /// whether it is new.
    fn take_in(&self, path: &str, temp: &Path, len: u64, replace: bool) -> Nfs<(u64, u64, bool)> {
        let _alone = self.hold_writes();
        let mut guard = self.st.lock().unwrap();
        let st = &mut *guard;
        let (dir, name) = Self::place_of(st, path)?;
        let name = Self::new_name(st, dir, &name)?;
        let there = st.lookup(dir, &name);
        let key = match there {
            Some(_) if !replace => return Err(nfsstat3::NFS3ERR_EXIST),
            Some(key) => {
                self.other_contents(st, key, temp, len)?;
                key
            }
            None => {
                let row = Self::new_row(st, dir, &name, Kind::File, 0o644);
                let mut r = row.map_err(|e| nfs_err(&e))?;
                r.size = len;
                let key = r.key;
                let done = (|| -> Result<()> {
                    st.ov.will_change(key)?;
                    std::fs::rename(temp, st.ov.data_path(key))?;
                    st.put(r).map(drop)
                })();
                if let Err(e) = done {
                    tracing::warn!("take in a shared file: {e}");
                    st.ov.take_back(key);
                    return Err(nfs_err(&e));
                }
                key
            }
        };
        self.store.activity.written(&name);
        st.touch_dir(dir);
        Ok((key, st.ov.write_no(key), there.is_none()))
    }

    /// File `key` gets the contents of `temp`. It stays the same item, with its tags, and it stays
    /// offline if it was. If anything fails, everything is as it was. Called with writes held and
    /// the state locked.
    fn other_contents(&self, st: &mut State, key: u64, temp: &Path, len: u64) -> Nfs<()> {
        let mut r = st.row_of(key).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        match r.kind {
            Kind::File => {}
            Kind::Dir => return Err(nfsstat3::NFS3ERR_ISDIR),
            Kind::Symlink => return Err(nfsstat3::NFS3ERR_ACCES),
        }
        let path = st.ov.data_path(key);
        // A second name for the old contents, where leftovers are cleared at the next start.
        let mut old = PartFile(None);
        if r.staged {
            let name = temp.with_extension("old");
            match std::fs::hard_link(&path, &name) {
                Ok(()) => old.0 = Some(name),
                // They are lost already, and the file is held for that.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(disk_err("keep the old contents", e)),
            }
        }
        st.ov.will_change(key).map_err(|e| nfs_err(&e))?;
        let row = st.ov.get(key).cloned();
        let held = st.ov.incomplete().get(&key).cloned();
        (r.size, r.staged, r.mtime) = (len, true, time_after(r.mtime));
        let done = (|| -> Result<()> {
            std::fs::rename(temp, &path)?;
            st.put(r)?;
            // It is whole again. That does not say that it may replace something in the vault.
            st.ov.clear_incomplete(key)?;
            st.check_conflict(key)
        })();
        self.drop_fd(key);
        if let Err(e) = done {
            tracing::warn!("replace a file with a shared one: {e}");
            let back = match old.0.take() {
                Some(o) => std::fs::rename(o, &path),
                None => std::fs::remove_file(&path),
            };
            if let Err(e) = back
                && e.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!("put the old contents back: {e}");
            }
            st.ov.put_back(key, row, held);
            return Err(nfs_err(&e));
        }
        Ok(())
    }

    /// Remove what is at `path`: a folder with everything in it, in one step.
    fn remove_path(&self, path: &str) -> Nfs<()> {
        let mut guard = self.st.lock().unwrap();
        let st = &mut *guard;
        let key = st.find(path).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        let v = st.view(key).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        let dir = v.parent().ok_or(nfsstat3::NFS3ERR_ACCES)?;
        let companion = st.companion(dir, v.name());
        self.store.activity.written(v.name());
        let all = st.bottom_up(key);
        if all.len() == 1 {
            self.remove_key(st, key)?;
        } else {
            // It takes a copy of everything, so it is not for single files.
            st.step(|st| {
                for k in all {
                    let gone = Self::giving_way(st, k)
                        .map_err(|s| Error::Invalid(format!("remove a folder: {s:?}")))?;
                    self.change_place(st, Some(gone), None)?;
                }
                Ok(())
            })
            .map_err(|e| nfs_err(&e))?;
        }
        self.leave_companion(st, companion);
        Ok(())
    }

    /// The item of this companion file is gone, and so is what it said.
    fn leave_companion(&self, st: &mut State, companion: Option<u64>) {
        let gone = companion.map(|key| Gone {
            key,
            deleted: None,
            untagged: None,
        });
        if gone.is_some()
            && let Err(e) = self.change_place(st, gone, None)
        {
            tracing::warn!("remove the tags of a shared file: {e}");
        }
    }

    /// Move or rename `from`. Tells whether nothing was replaced. A folder never takes the place of
    /// something, and nothing takes the place of a folder.
    fn move_path(&self, from: &str, to: &str, replace: bool) -> Nfs<bool> {
        let mut guard = self.st.lock().unwrap();
        let st = &mut *guard;
        let key = st.find(from).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        let v = st.view(key).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        let from_dir = v.parent().ok_or(nfsstat3::NFS3ERR_ACCES)?;
        let (to_dir, to) = Self::place_of(st, to)?;
        let to_name = Self::new_name(st, to_dir, &to)?;
        let there = st.lookup(to_dir, &to_name).filter(|k| *k != key);
        if let Some(t) = there.and_then(|k| st.view(k)) {
            if !replace {
                return Err(nfsstat3::NFS3ERR_EXIST);
            }
            if t.kind() == Kind::Dir || v.kind() == Kind::Dir {
                return Err(nfsstat3::NFS3ERR_ISDIR);
            }
        }
        // Clients know nothing of tags. So an app that saves a file by putting a new one in its
        // place would lose them without a word: they stay with the place.
        let own = st.companion(from_dir, v.name());
        let tagged =
            own.is_some() || !st.ov.cleared().contains(&key) && !st.vault_tags(key).is_empty();
        let theirs = format!("._{to_name}");
        let inherits = there.is_some() && !tagged;
        if inherits && st.companion(to_dir, &to_name).is_none() {
            (st.make_companion(to_dir, &theirs)).map_err(|e| nfs_err(&e))?;
        }
        self.move_item(st, from_dir, v.name(), to_dir, &to)?;
        // As macOS does it on the mount: the companion comes along afterwards.
        let left = st.companion(to_dir, &to_name).filter(|c| Some(*c) != own);
        let done = match (own.and_then(|c| st.row_of(c)), left) {
            (Some(mut r), left) => {
                (r.parent, r.name) = (to_dir, theirs);
                let gone = left.map(|key| Gone {
                    key,
                    deleted: None,
                    untagged: None,
                });
                self.change_place(st, gone, Some(r))
            }
            // To LockTight it is a change that was made here, so another Mac's do not undo it.
            (None, Some(c)) if inherits => st.ov.set_tag_base(c, &Attrs::default()),
            (None, left) => {
                self.leave_companion(st, left);
                Ok(())
            }
        };
        if let Err(e) = done {
            tracing::warn!("move the tags of a shared file: {e}");
        }
        Ok(there.is_none())
    }

    fn make_dir(&self, path: &str) -> Nfs<()> {
        let mut st = self.st.lock().unwrap();
        let (dir, name) = Self::place_of(&st, path)?;
        self.add_dir(&mut st, dir, &name, 0o755).map(drop)
    }

    async fn read_path(&self, path: &str, offset: u64, len: u64) -> Shared<Vec<u8>> {
        let until = Instant::now() + MOVED;
        loop {
            let id = {
                let st = self.st.lock().unwrap();
                let key = (st.find(path)).ok_or_else(|| told(nfsstat3::NFS3ERR_NOENT, path))?;
                if st.ov.unreadable(key).is_some() {
                    return Err(ShareError::Conflict(
                        "LockTight does not have all of this file; see Finder Changes on the Mac"
                            .into(),
                    ));
                }
                st.present(key)
            };
            let count = u32::try_from(len).unwrap_or(u32::MAX);
            match self.op_read(id, offset, count).await {
                Ok((data, _)) => return Ok(data),
                Err(nfsstat3::NFS3ERR_JUKEBOX) if Instant::now() < until => {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                Err(s) => return Err(told(s, path)),
            }
        }
    }
}

/// The vault for as long as sharing is on. After [`VaultShare::close`] it changes nothing more.
pub struct VaultShare {
    fs: Arc<MountFs>,
    writable: Arc<AtomicBool>,
    /// Every change has a part of it while it is made.
    changes: Arc<Semaphore>,
}

impl VaultShare {
    /// `writable`: whether this Mac writes to the vault, and its recovery words are confirmed.
    pub fn new(fs: Arc<MountFs>, writable: Arc<AtomicBool>) -> VaultShare {
        VaultShare {
            fs,
            writable,
            changes: Arc::new(Semaphore::new(CHANGES)),
        }
    }

    /// Uploads that are still coming in. It is on the disk that the staged files are on.
    pub fn incoming(fs: &MountFs) -> PathBuf {
        fs.st.lock().unwrap().ov.dir().join("incoming")
    }

    /// From here on no change begins. Tells whether those that were being made ended in this time.
    pub async fn close(&self, at_most: Duration) -> bool {
        self.changes.close();
        let until = Instant::now() + at_most;
        while self.changes.available_permits() < CHANGES {
            if Instant::now() >= until {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        true
    }

    /// Make a change on a thread of its own, where it goes on also when nobody waits for it.
    async fn change<T: Send + 'static>(
        &self,
        f: impl FnOnce(&MountFs) -> Shared<T> + Send + 'static,
    ) -> Shared<T> {
        let part = (self.changes.clone().try_acquire_owned())
            .map_err(|_| ShareError::Busy("sharing is being switched off".into()))?;
        let fs = self.fs.clone();
        let made = tokio::task::spawn_blocking(move || {
            let _part = part;
            f(&fs)
        });
        made.await.map_err(no_answer)?
    }
}

#[async_trait]
impl ShareFs for VaultShare {
    async fn stat(&self, path: &str) -> Shared<Option<EntryMeta>> {
        let mut st = self.fs.st.lock().unwrap();
        let Some(v) = st.find(path).and_then(|k| st.view(k)) else {
            // The top folder is always there, unless the list of files cannot be read.
            return match st.cat.node(ROOT_ID) {
                Ok(Some(_)) => Ok(None),
                Ok(None) => Err(no_answer("the vault has no top folder")),
                Err(e) => Err(no_answer(e)),
            };
        };
        st.entry(&v).map(Some).map_err(no_answer)
    }

    async fn list(&self, dir: &str) -> Shared<Vec<EntryMeta>> {
        let mut st = self.fs.st.lock().unwrap();
        let key = st.find(dir).ok_or(nfsstat3::NFS3ERR_NOENT);
        let key = key.and_then(|k| MountFs::check_dir(&st, k).map(|()| k));
        let kids = key.map(|k| st.children(k)).map_err(|s| told(s, dir))?;
        let all = kids.iter().map(|v| st.entry(v)).collect::<Result<_>>();
        all.map_err(no_answer)
    }

    async fn read_range(&self, path: &str, offset: u64, len: u64) -> Shared<Bytes> {
        let (fs, path) = (self.fs.clone(), path.to_string());
        let read = tokio::spawn(async move { fs.read_path(&path, offset, len).await });
        read.await.map_err(no_answer)?.map(Bytes::from)
    }

    async fn write_from_temp(
        &self,
        path: &str,
        temp: &Path,
        len: u64,
        replace: bool,
    ) -> Shared<bool> {
        let (path, temp) = (path.to_string(), temp.to_path_buf());
        self.change(move |fs| {
            // This can take a while, so it comes before the locks.
            let f = File::open(&temp)?;
            to_disk(&f)?;
            if f.metadata()?.len() != len {
                return Err(no_answer("an upload has another length than it should"));
            }
            drop(f);
            fs.not_written_here(&path, STILL_OPEN)?;
            let taken = fs.take_in(&path, &temp, len, replace);
            let (key, write, new) = taken.map_err(|s| told(s, &path))?;
            // All of it is there. The client may delete its own copy as soon as it has the answer,
            // so the file is on the disk for good before that.
            fs.finished(&[(key, write)])
                .map_err(|e| told(nfs_err(&e), &path))?;
            Ok(new)
        })
        .await
    }

    async fn may_replace(&self, path: &str) -> Shared<()> {
        let (fs, path) = (self.fs.clone(), path.to_string());
        let asked = tokio::task::spawn_blocking(move || fs.not_written_here(&path, Duration::ZERO));
        asked.await.map_err(no_answer)?
    }

    async fn mkdir(&self, path: &str) -> Shared<()> {
        let path = path.to_string();
        self.change(move |fs| fs.make_dir(&path).map_err(|s| told(s, &path)))
            .await
    }

    async fn delete(&self, path: &str) -> Shared<()> {
        let path = path.to_string();
        self.change(move |fs| {
            fs.not_written_here(&path, STILL_OPEN)?;
            fs.remove_path(&path).map_err(|s| told(s, &path))
        })
        .await
    }

    async fn rename(&self, from: &str, to: &str, replace: bool) -> Shared<bool> {
        let (from, to) = (from.to_string(), to.to_string());
        self.change(move |fs| {
            fs.not_written_here(&to, STILL_OPEN)?;
            let moved = fs.move_path(&from, &to, replace);
            moved.map_err(|s| match s {
                nfsstat3::NFS3ERR_NOENT => told(s, &from),
                s => told(s, &to),
            })
        })
        .await
    }

    fn free_disk_bytes(&self) -> Option<u64> {
        self.fs.disk().map(|(_, free)| free)
    }

    fn free_more(&self) -> bool {
        let pages = &self.fs.store.pages;
        let any = pages.cached_bytes() > 0;
        if any {
            pages.clear_unpinned();
        }
        any
    }

    fn no_room(&self) {
        self.fs.refused_at.store(now().0, Ordering::Relaxed);
    }

    fn vault_writable(&self) -> bool {
        self.writable.load(Ordering::Relaxed)
    }

    fn note_activity(&self, kind: TransferKind, name: &str) {
        let activity = &self.fs.store.activity;
        match kind {
            TransferKind::Read => activity.read(name),
            TransferKind::Write => activity.written(name),
        }
    }
}
