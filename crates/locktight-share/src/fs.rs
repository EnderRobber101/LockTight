//! Abstract virtual filesystem trait ([`ShareFs`]) and strict per-share confinement wrapper
//! ([`ScopedFs`]), plus an in-memory test implementation ([`MemoryShareFs`]).

use crate::clutter::Clutter;
use crate::config::{ShareEntry, ShareMode, validate_root_path};
use crate::{MIN_FREE_DISK_BYTES, Result, ShareError};
use async_trait::async_trait;
use bytes::Bytes;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::io::AsyncWriteExt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryMeta {
    pub name: String,
    pub kind: EntryKind,
    pub size: u64,
    /// Unix modification time (seconds).
    pub mtime: i64,
    pub etag: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferKind {
    Read,
    Write,
}

/// What sharing needs of the vault. `locktight-mount` has the real one, [`MemoryShareFs`] is for
/// tests.
///
/// A connection can be cut at any moment, and then the call that was running is dropped. So a change
/// has to be made completely or not at all, also when nobody waits for its end any more.
///
/// What a program on this Mac is writing is neither replaced nor deleted. The calls that would do
/// it end with [`ShareError::Locked`].
#[async_trait]
pub trait ShareFs: Send + Sync + 'static {
    /// `None` only if there is nothing at this path. Anything else that goes wrong has to be an
    /// error, because a share is switched off when its folder is gone.
    async fn stat(&self, vault_path: &str) -> Result<Option<EntryMeta>>;
    async fn list(&self, vault_dir: &str) -> Result<Vec<EntryMeta>>;
    async fn read_range(&self, vault_path: &str, offset: u64, len: u64) -> Result<Bytes>;
    /// Take a file that has arrived completely into the vault (into staging), in one step. Tells
    /// whether it is new. Without `replace`, a file that is there stays, and this is
    /// [`ShareError::Exists`].
    async fn write_from_temp(
        &self,
        vault_path: &str,
        temp_file: &Path,
        len: u64,
        replace: bool,
    ) -> Result<bool>;
    /// Would replacing what is at this path end with [`ShareError::Locked`]? Then this says so,
    /// before a client sends the new contents.
    async fn may_replace(&self, _vault_path: &str) -> Result<()> {
        Ok(())
    }
    async fn mkdir(&self, vault_path: &str) -> Result<()>;
    /// A file, or a folder with everything in it.
    async fn delete(&self, vault_path: &str) -> Result<()>;
    /// Tells whether nothing was replaced. A folder is never replaced.
    async fn rename(&self, src: &str, dst: &str, replace: bool) -> Result<bool>;
    /// Free bytes available on the Mac's staging disk (`None` if unknown).
    fn free_disk_bytes(&self) -> Option<u64>;
    /// An upload needs more than that. Delete what is on the disk only to make things faster, and
    /// tell whether there was any.
    fn free_more(&self) -> bool {
        false
    }
    /// An upload was refused, because that was not enough.
    fn no_room(&self) {}
    /// True only if this Mac is the vault's active writer AND recovery words are confirmed.
    fn vault_writable(&self) -> bool;
    /// Feed active WebDAV transfers into `Activity` so auto-lock waits for active transfers.
    fn note_activity(&self, kind: TransferKind, name: &str);
}

/// Files and folders that macOS makes on its own. They are not shown to clients.
pub fn is_macos_clutter(name: &str) -> bool {
    is_swallowed(name) || name == ".TemporaryItems"
}

/// The clutter that never reaches the vault. It is taken, so that copying from a Mac does not stop
/// at it, and held in memory for a while (see [`crate::clutter`]).
///
/// `.TemporaryItems` is not among it. Mac apps save a document there first and then move it to its
/// place, so what is put there has to be there. (The vault never uploads that folder.)
fn is_swallowed(name: &str) -> bool {
    name == ".DS_Store"
        || name.starts_with("._")
        || name == ".Spotlight-V100"
        || name == ".Trashes"
        || name == ".fseventsd"
        || name == "Icon\r"
}

/// Longer than any path that a program can open.
const MAX_PATH: usize = 4096;

/// Take a URL-encoded path inside a share apart (`""` or `"sub/file.txt"`).
/// Rejects `..`, NUL bytes, and encoded traversal tricks like `%2e%2e` or `%2f`.
pub fn sanitize_rel_path(raw_rel: &str) -> Result<Vec<String>> {
    let mut segments = Vec::new();
    let mut len = 0;
    for raw_seg in raw_rel.split('/') {
        if raw_seg.is_empty() {
            continue;
        }
        let decoded = percent_decode_str(raw_seg)
            .decode_utf8()
            .map_err(|_| ShareError::Forbidden("invalid UTF-8 in path".into()))?;
        // A backslash is an ordinary character in a name on a Mac, but no name needs `..\`.
        if decoded.is_empty()
            || decoded.contains('/')
            || decoded.contains('\0')
            || decoded.split('\\').any(|part| part == "." || part == "..")
        {
            return Err(ShareError::Forbidden(
                "path traversal is not allowed".into(),
            ));
        }
        len += decoded.len() + 1;
        if len > MAX_PATH {
            return Err(ShareError::Invalid("the path is too long".into()));
        }
        segments.push(decoded.into_owned());
    }
    Ok(segments)
}

/// A path inside a share that has passed [`sanitize_rel_path`]. Nothing in it is encoded any more.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rel(Vec<String>);

impl Rel {
    pub fn parse(raw_rel: &str) -> Result<Rel> {
        Ok(Rel(sanitize_rel_path(raw_rel)?))
    }

    pub fn segments(&self) -> &[String] {
        &self.0
    }

    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    pub fn name(&self) -> &str {
        self.0.last().map(|n| n.as_str()).unwrap_or("")
    }

    pub fn child(&self, name: &str) -> Rel {
        let mut all = self.0.clone();
        all.push(name.to_string());
        Rel(all)
    }

    /// `None` for the share's own folder.
    pub fn parent(&self) -> Option<Rel> {
        let (_, rest) = self.0.split_last()?;
        Some(Rel(rest.to_vec()))
    }

    /// Is `self` below `other`?
    pub fn is_below(&self, other: &Rel) -> bool {
        self.0.len() > other.0.len() && self.0.starts_with(&other.0)
    }

    /// Something that never reaches the vault, or inside of it.
    pub fn is_swallowed(&self) -> bool {
        self.0.iter().any(|n| is_swallowed(n))
    }
}

/// What a request wants to do. Not every share allows all of it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Right {
    /// Read files, and see what there is.
    Read,
    /// Add something new.
    Add,
    /// Change, move or delete what is there.
    Change,
}

/// Per-share confinement wrapper over [`ShareFs`].
///
/// Guarantees:
/// - Exact-path pinning: every operation verifies `root_path` still exists as a directory.
/// - Strict confinement: no `..`, NUL, encoded traversal, or symlink escape outside `root_path`.
/// - Effective permissions: automatically downgrades Read/Write to Read-Only and disables Drop-box
///   whenever `fs.vault_writable()` is false.
/// - Disk-space protection: refuses writes when free disk space would fall below 5 GiB.
pub struct ScopedFs {
    fs: Arc<dyn ShareFs>,
    clutter: Arc<Clutter>,
    root_path: String,
    configured_mode: ShareMode,
}

impl ScopedFs {
    pub(crate) fn new(
        fs: Arc<dyn ShareFs>,
        clutter: Arc<Clutter>,
        share: &ShareEntry,
    ) -> Result<Self> {
        let root_path = validate_root_path(&share.root_path)?;
        Ok(ScopedFs {
            fs,
            clutter,
            root_path,
            configured_mode: share.mode,
        })
    }

    pub fn root_path(&self) -> &str {
        &self.root_path
    }

    /// Effective mode considering whether this Mac can currently write to the vault.
    pub fn effective_mode(&self) -> Option<ShareMode> {
        match (self.configured_mode, self.fs.vault_writable()) {
            (ShareMode::ReadOnly, _) => Some(ShareMode::ReadOnly),
            (ShareMode::ReadWrite, true) => Some(ShareMode::ReadWrite),
            (ShareMode::ReadWrite, false) => Some(ShareMode::ReadOnly),
            (ShareMode::DropBox, true) => Some(ShareMode::DropBox),
            (ShareMode::DropBox, false) => None,
        }
    }

    fn allow(&self, right: Right) -> Result<ShareMode> {
        let no = |why: &str| Err(ShareError::Forbidden(why.into()));
        match (self.effective_mode(), right) {
            (None, _) => no("this share is off while this Mac cannot change the vault"),
            (Some(ShareMode::DropBox), Right::Read) => {
                no("Drop-box shares do not allow reading or listing files")
            }
            (Some(ShareMode::DropBox), Right::Change) => {
                no("Drop-box shares do not allow changing or deleting files")
            }
            (Some(ShareMode::ReadOnly), Right::Add | Right::Change) => {
                no("this share is read-only")
            }
            (Some(mode), _) => Ok(mode),
        }
    }

    /// Verify the pinned root folder still exists as a real directory (not moved, deleted, or
    /// symlinked).
    pub async fn verify_root_exists(&self) -> Result<()> {
        // Also ensure no intermediate ancestor is a symlink.
        let mut cur = String::new();
        for seg in self.root_path.split('/').filter(|s| !s.is_empty()) {
            cur.push('/');
            cur.push_str(seg);
            match self.fs.stat(&cur).await? {
                Some(m) if m.kind == EntryKind::Dir => {}
                Some(m) if m.kind == EntryKind::Symlink => {
                    return Err(ShareError::Forbidden(
                        "shared folder path passes through a symlink".into(),
                    ));
                }
                _ => {
                    return Err(ShareError::NotFound(format!(
                        "shared folder '{}' was moved or deleted",
                        self.root_path
                    )));
                }
            }
        }
        Ok(())
    }

    /// The vault path of something in this share.
    pub fn full_path(&self, rel: &Rel) -> String {
        let mut full = self.root_path.trim_end_matches('/').to_string();
        for seg in &rel.0 {
            full.push('/');
            full.push_str(seg);
        }
        if full.is_empty() {
            full.push('/');
        }
        full
    }

    /// Map a share-relative path onto a vault path and reject any symlink ancestor.
    async fn resolve(&self, rel: &Rel) -> Result<String> {
        self.verify_root_exists().await?;
        // Refuse traversing through any symlink inside the share.
        for depth in 1..rel.0.len() {
            let above = self.full_path(&Rel(rel.0[..depth].to_vec()));
            if let Some(m) = self.fs.stat(&above).await?
                && m.kind == EntryKind::Symlink
            {
                return Err(ShareError::Forbidden(
                    "symlinks cannot be traversed over Local Sharing".into(),
                ));
            }
        }
        Ok(self.full_path(rel))
    }

    /// What is at `full`, if clients may know of it.
    async fn look(&self, full: &str) -> Result<Option<EntryMeta>> {
        let meta = self.fs.stat(full).await?;
        if meta.as_ref().is_some_and(|m| m.kind == EntryKind::Symlink) {
            return Err(ShareError::Forbidden(
                "symlinks are not accessible over Local Sharing".into(),
            ));
        }
        Ok(meta)
    }

    /// Is there room for `incoming_len` more bytes on this Mac?
    pub fn check_disk_room(&self, incoming_len: u64) -> Result<()> {
        let fits = || {
            let left = |free: u64| free.saturating_sub(incoming_len);
            let free = self.fs.free_disk_bytes();
            free.is_none_or(|f| left(f) >= MIN_FREE_DISK_BYTES)
        };
        if fits() || self.fs.free_more() && fits() {
            return Ok(());
        }
        self.fs.no_room();
        Err(ShareError::InsufficientStorage(
            "not enough free disk space on this Mac (at least 5 GiB must remain free)".into(),
        ))
    }

    /// Bytes that clients may still upload. How much the vault has in it is no business of theirs.
    pub fn space(&self) -> u64 {
        match self.effective_mode() {
            Some(ShareMode::ReadWrite | ShareMode::DropBox) => self
                .fs
                .free_disk_bytes()
                .unwrap_or(0)
                .saturating_sub(MIN_FREE_DISK_BYTES),
            _ => 0,
        }
    }

    pub async fn stat(&self, rel: &Rel) -> Result<Option<EntryMeta>> {
        self.allow(Right::Read)?;
        if rel.is_swallowed() {
            return Ok(self.clutter.meta(&self.full_path(rel)));
        }
        let full = self.resolve(rel).await?;
        self.look(&full).await
    }

    /// What a client of a Drop-box share is told about a path, so that apps can connect, make
    /// folders and see that a name is free: the share's folder and other folders are there, but
    /// nothing is said about what they have in them. A file is not shown at all.
    pub async fn stat_for_upload(&self, rel: &Rel) -> Result<Option<EntryMeta>> {
        self.allow(Right::Add)?;
        if rel.is_swallowed() {
            return Ok(None);
        }
        let full = self.resolve(rel).await?;
        match self.look(&full).await? {
            Some(m) if m.kind != EntryKind::Dir => Err(ShareError::Forbidden(
                "Drop-box shares do not allow reading or listing files".into(),
            )),
            other => Ok(other),
        }
    }

    pub async fn list(&self, rel: &Rel) -> Result<Vec<EntryMeta>> {
        self.allow(Right::Read)?;
        let full = self.resolve(rel).await?;
        let entries = self.fs.list(&full).await?;
        // Never expose symlinks or macOS clutter over LAN sharing.
        Ok(entries
            .into_iter()
            .filter(|e| e.kind != EntryKind::Symlink && !is_macos_clutter(&e.name))
            .collect())
    }

    /// Read a part of the file that `etag` stands for. If it is another one by now, this is an
    /// error, so that nobody gets the beginning of one file and the end of another.
    pub async fn read_range(&self, rel: &Rel, etag: &str, offset: u64, len: u64) -> Result<Bytes> {
        self.allow(Right::Read)?;
        let gone = || ShareError::NotFound(rel.name().to_string());
        if rel.is_swallowed() {
            let there = self.clutter.read(&self.full_path(rel), etag, offset, len);
            return there.ok_or_else(gone);
        }
        let full = self.resolve(rel).await?;
        self.fs.note_activity(TransferKind::Read, rel.name());
        let bytes = self.fs.read_range(&full, offset, len).await?;
        let now = self.look(&full).await?.ok_or_else(gone)?;
        if now.kind != EntryKind::File || now.etag != etag {
            return Err(ShareError::Conflict(
                "the file was changed while it was being read".into(),
            ));
        }
        self.fs.note_activity(TransferKind::Read, rel.name());
        Ok(bytes)
    }

    /// Say no to an upload before its contents are sent. Returns what is there now.
    pub async fn before_upload(&self, rel: &Rel, len: Option<u64>) -> Result<Option<EntryMeta>> {
        let there = self.check_upload(rel, len).await?;
        if there.is_some() && !rel.is_swallowed() {
            self.fs.may_replace(&self.full_path(rel)).await?;
        }
        Ok(there)
    }

    async fn check_upload(&self, rel: &Rel, len: Option<u64>) -> Result<Option<EntryMeta>> {
        let mode = self.allow(Right::Add)?;
        if rel.is_root() {
            return Err(ShareError::Forbidden("cannot PUT to share root".into()));
        }
        if rel.is_swallowed() {
            // Nobody could read it in a Drop-box share, so it is not held there.
            let held = mode == ShareMode::ReadWrite;
            let path = held.then(|| self.full_path(rel));
            return Ok(path.and_then(|p| self.clutter.meta(&p)));
        }
        self.check_disk_room(len.unwrap_or(0))?;
        let full = self.resolve(rel).await?;
        self.need_parent(rel).await?;
        let existing = self.look(&full).await?;
        match &existing {
            Some(m) if m.kind == EntryKind::Dir => {
                Err(ShareError::Conflict("destination is a directory".into()))
            }
            Some(_) if mode == ShareMode::DropBox => Err(ShareError::Exists(
                "Drop-box shares cannot overwrite existing files".into(),
            )),
            _ => Ok(existing),
        }
    }

    async fn need_parent(&self, rel: &Rel) -> Result<()> {
        let parent = rel.parent().unwrap_or_default();
        match self.look(&self.full_path(&parent)).await? {
            Some(m) if m.kind == EntryKind::Dir => Ok(()),
            _ => Err(ShareError::Conflict(
                "the folder for it does not exist".into(),
            )),
        }
    }

    /// Take a file that macOS makes for itself. `None`: it is too big to be held. Returns
    /// `Ok(true)` if it is new.
    pub fn put_aside(&self, rel: &Rel, data: Option<Bytes>) -> Result<bool> {
        match self.allow(Right::Add)? {
            ShareMode::ReadWrite => Ok(self.clutter.put(&self.full_path(rel), data)),
            _ => Ok(true),
        }
    }

    /// Returns `Ok(true)` if newly created (or clutter, which does not get here), `Ok(false)` if
    /// overwritten.
    pub async fn write_from_temp(&self, rel: &Rel, temp_file: &Path, len: u64) -> Result<bool> {
        // Looked at again: the upload may have taken hours.
        self.check_upload(rel, None).await?;
        if rel.is_swallowed() {
            return Ok(true);
        }
        let replace = self.allow(Right::Add)? == ShareMode::ReadWrite;
        self.fs.note_activity(TransferKind::Write, rel.name());
        self.fs
            .write_from_temp(&self.full_path(rel), temp_file, len, replace)
            .await
    }

    pub async fn mkdir(&self, rel: &Rel) -> Result<()> {
        self.allow(Right::Add)?;
        let full = self.resolve(rel).await?;
        if rel.is_swallowed() {
            return Ok(());
        }
        if rel.is_root() || self.look(&full).await?.is_some() {
            return Err(ShareError::Exists("there is something already".into()));
        }
        self.need_parent(rel).await?;
        self.fs.note_activity(TransferKind::Write, rel.name());
        self.fs.mkdir(&full).await
    }

    pub async fn delete(&self, rel: &Rel) -> Result<()> {
        self.allow(Right::Change)?;
        let full = self.resolve(rel).await?;
        if rel.is_root() {
            return Err(ShareError::Forbidden("cannot delete share root".into()));
        }
        if rel.is_swallowed() {
            self.clutter.remove(&full);
            return Ok(());
        }
        if self.look(&full).await?.is_none() {
            return Err(ShareError::NotFound(rel.name().into()));
        }
        self.fs.note_activity(TransferKind::Write, rel.name());
        self.fs.delete(&full).await?;
        self.clutter.deleted(&full);
        Ok(())
    }

    /// The checks that moving and copying have in common. Returns what is to be moved or copied,
    /// and whether something is at the destination.
    async fn before_move(
        &self,
        src: &Rel,
        dst: &Rel,
        overwrite: bool,
        what: &str,
    ) -> Result<(EntryMeta, bool)> {
        self.allow(Right::Change)?;
        if src.is_root() || dst.is_root() {
            return Err(ShareError::Forbidden(format!("cannot {what} share root")));
        }
        // A folder cannot go into itself, and nothing may be replaced by a thing inside of it.
        if src == dst || dst.is_below(src) || src.is_below(dst) {
            return Err(ShareError::Forbidden(format!(
                "cannot {what} something onto itself or into itself"
            )));
        }
        if dst.is_swallowed() {
            return Err(ShareError::Forbidden(
                "this name is for files of macOS itself".into(),
            ));
        }
        let (from, to) = (self.resolve(src).await?, self.resolve(dst).await?);
        let item = match src.is_swallowed() {
            true => None,
            false => self.look(&from).await?,
        };
        let item = item.ok_or_else(|| ShareError::NotFound(src.name().into()))?;
        self.need_parent(dst).await?;
        let there = self.look(&to).await?;
        match &there {
            Some(_) if !overwrite => Err(ShareError::Exists("destination already exists".into())),
            // The protocol would have the whole folder deleted. Too easily done by accident.
            Some(m) if m.kind == EntryKind::Dir || item.kind == EntryKind::Dir => {
                Err(ShareError::Conflict(
                    "a folder is not replaced; delete it first or use another name".into(),
                ))
            }
            Some(_) => {
                self.fs.may_replace(&to).await?;
                Ok((item, true))
            }
            None => Ok((item, false)),
        }
    }

    /// Whether both are clutter, and then their vault paths. An error if one is in the way.
    fn both_aside(&self, src: &Rel, dst: &Rel, overwrite: bool) -> Result<Option<[String; 2]>> {
        if !src.is_swallowed() || !dst.is_swallowed() {
            return Ok(None);
        }
        self.allow(Right::Change)?;
        let paths = [self.full_path(src), self.full_path(dst)];
        if !overwrite && self.clutter.meta(&paths[1]).is_some() {
            return Err(ShareError::Exists("destination already exists".into()));
        }
        Ok(Some(paths))
    }

    /// Returns `Ok(true)` if nothing was replaced.
    pub async fn rename(&self, src: &Rel, dst: &Rel, overwrite: bool) -> Result<bool> {
        if let Some([from, to]) = self.both_aside(src, dst, overwrite)? {
            return Ok(self.clutter.rename(&from, &to));
        }
        self.before_move(src, dst, overwrite, "move").await?;
        self.fs.note_activity(TransferKind::Write, dst.name());
        let (from, to) = (self.full_path(src), self.full_path(dst));
        let new = self.fs.rename(&from, &to, overwrite).await?;
        self.clutter.moved(&from, &to);
        Ok(new)
    }

    /// Copy a file by way of `temp_file`. Returns `Ok(true)` if nothing was replaced.
    pub async fn copy_file(
        &self,
        src: &Rel,
        dst: &Rel,
        overwrite: bool,
        temp_file: &Path,
        moving: impl Fn() + Send + Sync,
    ) -> Result<bool> {
        if let Some([from, to]) = self.both_aside(src, dst, overwrite)? {
            return Ok(self.clutter.put(&to, self.clutter.data(&from)));
        }
        let (item, _) = self.before_move(src, dst, overwrite, "copy").await?;
        if item.kind != EntryKind::File {
            return Err(ShareError::Forbidden(
                "only regular files can be copied via COPY".into(),
            ));
        }
        self.check_disk_room(item.size)?;
        let mut out = TempWriter::create(temp_file).await?;
        while out.written < item.size {
            let want = (item.size - out.written).min(PIECE);
            let piece = self.read_range(src, &item.etag, out.written, want).await?;
            if piece.is_empty() {
                return Err(ShareError::Conflict("the file ended early".into()));
            }
            out.write(self, &piece).await?;
            moving();
        }
        let len = out.finish().await?;
        self.before_move(src, dst, overwrite, "copy").await?;
        self.fs.note_activity(TransferKind::Write, dst.name());
        self.fs
            .write_from_temp(&self.full_path(dst), temp_file, len, overwrite)
            .await
    }
}

/// How much of a file is held in memory at once, on the way out and when copying.
pub const PIECE: u64 = 1024 * 1024;
/// After so many bytes of an upload the free space is looked at again.
const LOOK_AGAIN: u64 = 32 * 1024 * 1024;

/// Contents on their way into the vault, in a file of their own that only this user can read.
pub(crate) struct TempWriter {
    file: tokio::fs::File,
    pub written: u64,
    looked_at: u64,
}

impl TempWriter {
    pub async fn create(path: &Path) -> Result<TempWriter> {
        let file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .await?;
        Ok(TempWriter {
            file,
            written: 0,
            looked_at: 0,
        })
    }

    /// Stops while there is still room for everything else. How long an upload will get is not
    /// always known, and several can come at once.
    pub async fn write(&mut self, scoped: &ScopedFs, bytes: &[u8]) -> Result<()> {
        if self.written - self.looked_at >= LOOK_AGAIN {
            scoped.check_disk_room(0)?;
            self.looked_at = self.written;
        }
        self.file.write_all(bytes).await?;
        self.written += bytes.len() as u64;
        Ok(())
    }

    /// How long it became. (Whoever takes the file over makes sure that it is on the disk.)
    pub async fn finish(mut self) -> Result<u64> {
        self.file.flush().await?;
        Ok(self.written)
    }
}

// ------------------------------------------------------------------------------------------------
// In-memory ShareFs implementation for unit and end-to-end tests
// ------------------------------------------------------------------------------------------------

#[derive(Clone)]
enum MemNode {
    Dir {
        mtime: i64,
    },
    File {
        data: Vec<u8>,
        mtime: i64,
        version: u64,
    },
    Symlink {
        target: String,
        mtime: i64,
    },
}

struct MemState {
    nodes: BTreeMap<String, MemNode>,
    free_bytes: Option<u64>,
    /// What could be deleted to get more.
    cache_bytes: u64,
    writable: bool,
    activity_log: Vec<(TransferKind, String)>,
    /// Counts up with every file that is written.
    version: u64,
    /// The next calls of `stat` that go wrong, as if the disk could not be read.
    broken_stats: u32,
}

/// In-memory [`ShareFs`] implementation for testing `ScopedFs` and the live WebDAV/HTTPS server.
#[derive(Clone)]
pub struct MemoryShareFs {
    state: Arc<Mutex<MemState>>,
}

impl Default for MemoryShareFs {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryShareFs {
    pub fn new() -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert(
            "/".into(),
            MemNode::Dir {
                mtime: 1_700_000_000,
            },
        );
        MemoryShareFs {
            state: Arc::new(Mutex::new(MemState {
                nodes,
                free_bytes: Some(50 * 1024 * 1024 * 1024),
                cache_bytes: 0,
                writable: true,
                activity_log: Vec::new(),
                version: 0,
                broken_stats: 0,
            })),
        }
    }

    pub fn set_writable(&self, w: bool) {
        self.state.lock().unwrap().writable = w;
    }

    pub fn set_free_bytes(&self, bytes: Option<u64>) {
        self.state.lock().unwrap().free_bytes = bytes;
    }

    /// So much can be deleted when an upload needs room.
    pub fn set_cache_bytes(&self, bytes: u64) {
        self.state.lock().unwrap().cache_bytes = bytes;
    }

    pub fn add_dir(&self, path: &str) {
        let mut g = self.state.lock().unwrap();
        let mut cur = String::new();
        for seg in path.trim_matches('/').split('/').filter(|s| !s.is_empty()) {
            cur.push('/');
            cur.push_str(seg);
            g.nodes.entry(cur.clone()).or_insert(MemNode::Dir {
                mtime: 1_700_000_000,
            });
        }
    }

    pub fn add_file(&self, path: &str, data: &[u8]) {
        if let Some((parent, _)) = path.rsplit_once('/')
            && !parent.is_empty()
        {
            self.add_dir(parent);
        }
        let mut g = self.state.lock().unwrap();
        g.version += 1;
        let version = g.version;
        g.nodes.insert(
            path.to_string(),
            MemNode::File {
                data: data.to_vec(),
                mtime: 1_700_000_000,
                version,
            },
        );
    }

    /// Let the next `n` calls of `stat` go wrong.
    pub fn break_stats(&self, n: u32) {
        self.state.lock().unwrap().broken_stats = n;
    }

    pub fn add_symlink(&self, path: &str, target: &str) {
        if let Some((parent, _)) = path.rsplit_once('/')
            && !parent.is_empty()
        {
            self.add_dir(parent);
        }
        self.state.lock().unwrap().nodes.insert(
            path.to_string(),
            MemNode::Symlink {
                target: target.to_string(),
                mtime: 1_700_000_000,
            },
        );
    }

    pub fn remove_raw(&self, path: &str) {
        let prefix = format!("{path}/");
        self.state
            .lock()
            .unwrap()
            .nodes
            .retain(|k, _| k != path && !k.starts_with(&prefix));
    }

    pub fn read_raw(&self, path: &str) -> Option<Vec<u8>> {
        match self.state.lock().unwrap().nodes.get(path) {
            Some(MemNode::File { data, .. }) => Some(data.clone()),
            _ => None,
        }
    }

    pub fn activity_events(&self) -> Vec<(TransferKind, String)> {
        self.state.lock().unwrap().activity_log.clone()
    }
}

fn entry_meta(path: &str, node: &MemNode) -> EntryMeta {
    let name = if path == "/" {
        String::new()
    } else {
        path.rsplit('/').next().unwrap_or("").to_string()
    };
    match node {
        MemNode::Dir { mtime } => EntryMeta {
            name,
            kind: EntryKind::Dir,
            size: 0,
            mtime: *mtime,
            etag: format!("\"d-{mtime}\""),
        },
        MemNode::File {
            data,
            mtime,
            version,
        } => EntryMeta {
            name,
            kind: EntryKind::File,
            size: data.len() as u64,
            mtime: *mtime,
            etag: format!("\"f-{}-{mtime}-{version}\"", data.len()),
        },
        MemNode::Symlink { target, mtime } => EntryMeta {
            name,
            kind: EntryKind::Symlink,
            size: target.len() as u64,
            mtime: *mtime,
            etag: format!("\"l-{mtime}\""),
        },
    }
}

fn parent_of(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some(("", _)) => "/",
        Some((p, _)) => p,
        None => "/",
    }
}

#[async_trait]
impl ShareFs for MemoryShareFs {
    async fn stat(&self, vault_path: &str) -> Result<Option<EntryMeta>> {
        let mut g = self.state.lock().unwrap();
        if g.broken_stats > 0 {
            g.broken_stats -= 1;
            return Err(std::io::Error::other("the disk could not be read").into());
        }
        Ok(g.nodes.get(vault_path).map(|n| entry_meta(vault_path, n)))
    }

    async fn list(&self, vault_dir: &str) -> Result<Vec<EntryMeta>> {
        let g = self.state.lock().unwrap();
        if !matches!(g.nodes.get(vault_dir), Some(MemNode::Dir { .. })) {
            return Err(ShareError::NotFound(vault_dir.into()));
        }
        let mut out = Vec::new();
        for (k, v) in &g.nodes {
            if k != "/" && parent_of(k) == vault_dir {
                out.push(entry_meta(k, v));
            }
        }
        Ok(out)
    }

    async fn read_range(&self, vault_path: &str, offset: u64, len: u64) -> Result<Bytes> {
        let g = self.state.lock().unwrap();
        match g.nodes.get(vault_path) {
            Some(MemNode::File { data, .. }) => {
                let start = (offset as usize).min(data.len());
                let end = start.saturating_add(len as usize).min(data.len());
                Ok(Bytes::copy_from_slice(&data[start..end]))
            }
            _ => Err(ShareError::NotFound(vault_path.into())),
        }
    }

    async fn write_from_temp(
        &self,
        vault_path: &str,
        temp_file: &Path,
        len: u64,
        replace: bool,
    ) -> Result<bool> {
        let data = tokio::fs::read(temp_file).await?;
        if data.len() as u64 != len {
            return Err(ShareError::Invalid("temp file length mismatch".into()));
        }
        let mut g = self.state.lock().unwrap();
        let parent = parent_of(vault_path);
        if !matches!(g.nodes.get(parent), Some(MemNode::Dir { .. })) {
            return Err(ShareError::Conflict(format!(
                "parent directory '{parent}' does not exist"
            )));
        }
        let new = !g.nodes.contains_key(vault_path);
        if !new && !replace {
            return Err(ShareError::Exists(vault_path.into()));
        }
        g.version += 1;
        let version = g.version;
        g.nodes.insert(
            vault_path.to_string(),
            MemNode::File {
                data,
                mtime: crate::tracker::unix_now(),
                version,
            },
        );
        Ok(new)
    }

    async fn mkdir(&self, vault_path: &str) -> Result<()> {
        let mut g = self.state.lock().unwrap();
        let parent = parent_of(vault_path);
        if !matches!(g.nodes.get(parent), Some(MemNode::Dir { .. })) {
            return Err(ShareError::Conflict(format!(
                "parent directory '{parent}' does not exist"
            )));
        }
        g.nodes.insert(
            vault_path.to_string(),
            MemNode::Dir {
                mtime: crate::tracker::unix_now(),
            },
        );
        Ok(())
    }

    async fn delete(&self, vault_path: &str) -> Result<()> {
        let mut g = self.state.lock().unwrap();
        if !g.nodes.contains_key(vault_path) {
            return Err(ShareError::NotFound(vault_path.into()));
        }
        let prefix = format!("{vault_path}/");
        g.nodes
            .retain(|k, _| k != vault_path && !k.starts_with(&prefix));
        Ok(())
    }

    async fn rename(&self, src: &str, dst: &str, replace: bool) -> Result<bool> {
        let mut g = self.state.lock().unwrap();
        let dst_parent = parent_of(dst);
        if !matches!(g.nodes.get(dst_parent), Some(MemNode::Dir { .. })) {
            return Err(ShareError::Conflict("destination parent missing".into()));
        }
        let new = !g.nodes.contains_key(dst);
        if !new && !replace {
            return Err(ShareError::Exists(dst.into()));
        }
        let prefix = format!("{src}/");
        let moved: Vec<(String, MemNode)> = g
            .nodes
            .iter()
            .filter(|(k, _)| k.as_str() == src || k.starts_with(&prefix))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if moved.is_empty() {
            return Err(ShareError::NotFound(src.into()));
        }
        g.nodes
            .retain(|k, _| k != src && !k.starts_with(&prefix) && k != dst);
        for (old_k, v) in moved {
            g.nodes.insert(format!("{dst}{}", &old_k[src.len()..]), v);
        }
        Ok(new)
    }

    fn free_disk_bytes(&self) -> Option<u64> {
        self.state.lock().unwrap().free_bytes
    }

    fn free_more(&self) -> bool {
        let mut g = self.state.lock().unwrap();
        let cache = std::mem::take(&mut g.cache_bytes);
        g.free_bytes = g.free_bytes.map(|f| f + cache);
        cache > 0
    }

    fn vault_writable(&self) -> bool {
        self.state.lock().unwrap().writable
    }

    fn note_activity(&self, kind: TransferKind, name: &str) {
        self.state
            .lock()
            .unwrap()
            .activity_log
            .push((kind, name.to_string()));
    }
}
