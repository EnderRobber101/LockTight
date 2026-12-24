//! Writing exported and restored files without following links or replacing what the person
//! did not choose to replace (developer handoff fix 2).
//!
//! * The destination folder the person chose is opened once. Every folder below it is opened
//!   relative to its parent with `O_NOFOLLOW`, so a symbolic link placed anywhere in the path
//!   (before or during the restore) makes the write fail instead of leading elsewhere.
//! * Each file is written to a new private temp file (`.locktight-tmp-<random>`, mode 0600,
//!   created with `O_EXCL`) in its final folder, read back and checked against its SHA-512,
//!   and only then published with one rename. With overwrite off, the rename refuses to replace
//!   anything (`RENAME_EXCL`), so a file that appears halfway through a restore stays intact.
//!   With overwrite on, only the final file or link is replaced: never a folder, and a link at
//!   the destination is replaced itself, not followed. A disk that has no such rename (some USB
//!   sticks) gets an empty file under the final name first, which fails if there is one already.
//! * A failed write removes its temp file at once. Each temp file is also listed in a small
//!   journal under the LockTight folder, so one left by a crash is removed on the next start.
//! * Folders created by this run can be given their recorded mode and time; folders that
//!   already existed keep theirs.

use crate::error::{Error, Result};
use sha2::{Digest, Sha512};
use std::collections::HashSet;
use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

pub const TEMP_PREFIX: &str = ".locktight-tmp-";

static JOURNAL: OnceLock<PathBuf> = OnceLock::new();

/// Where temp files are listed while they exist (set once per process, under the LockTight
/// folder). Without it, temp files are still removed on failure, just not after a crash.
pub fn set_journal_dir(dir: PathBuf) {
    let _ = std::fs::create_dir_all(&dir);
    let _ = JOURNAL.set(dir);
}

/// Remove temp files that a crashed export or restore left behind. Entries of processes that
/// are still running are left alone.
pub fn clean_abandoned(journal: &Path) -> usize {
    let Ok(rd) = std::fs::read_dir(journal) else {
        return 0;
    };
    let mut removed = 0;
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let Some(pid) = name.split('-').next().and_then(|p| p.parse::<i32>().ok()) else {
            continue;
        };
        if pid_alive(pid) {
            continue;
        }
        if let Ok(target) = std::fs::read(e.path()) {
            let p = PathBuf::from(OsStr::from_bytes(&target));
            let ours = p
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with(TEMP_PREFIX));
            // Only a regular file with our temp name (never a link or a folder).
            if ours
                && std::fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_file())
                && std::fs::remove_file(&p).is_ok()
            {
                removed += 1;
            }
        }
        let _ = std::fs::remove_file(e.path());
    }
    removed
}

fn pid_alive(pid: i32) -> bool {
    if pid == std::process::id() as i32 {
        return true;
    }
    // SAFETY: signal 0 only checks whether the process exists.
    let r = unsafe { libc::kill(pid, 0) };
    r == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn cstr(name: &OsStr) -> Result<CString> {
    CString::new(name.as_bytes())
        .map_err(|_| Error::Invalid("a file name contains a NUL byte".into()))
}

fn errno() -> std::io::Error {
    std::io::Error::last_os_error()
}

fn link_in_path(shown: &Path) -> Error {
    Error::Invalid(format!(
        "{}: a folder on the way is a symbolic link or not a folder; LockTight does not follow \
         links when restoring",
        shown.display()
    ))
}

/// What is at a destination path now (looked up without following links).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Existing {
    File,
    Dir,
    Link,
    Other,
}

/// Where a chosen folder really is, if a link stands somewhere in its path; `None` if the path
/// means what it says. The folder need not exist yet.
pub fn behind_link(path: &Path) -> Option<PathBuf> {
    let full = std::path::absolute(path).ok()?;
    let there = full.ancestors().find(|p| p.symlink_metadata().is_ok())?;
    let rest = full.strip_prefix(there).ok()?;
    // A link that leads nowhere: name what it points at.
    let real = there
        .canonicalize()
        .or_else(|_| std::fs::read_link(there))
        .ok()?;
    let real = if rest.as_os_str().is_empty() {
        real
    } else {
        real.join(rest)
    };
    (real != full).then_some(real)
}

/// The folder the person chose to export or restore into.
pub struct DestRoot {
    fd: OwnedFd,
    path: PathBuf,
    /// Folders this run created (relative paths): only they get recorded metadata.
    created: HashSet<PathBuf>,
}

impl DestRoot {
    /// Open the chosen folder, creating it if needed. The folder itself may be reached through
    /// a link the person picked (for example /tmp); nothing below it is.
    pub fn open(path: &Path) -> Result<DestRoot> {
        std::fs::create_dir_all(path)?;
        let c = cstr(path.as_os_str())?;
        // SAFETY: plain open(2) of a NUL-terminated path.
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(errno().into());
        }
        Ok(DestRoot {
            // SAFETY: fd was just returned by open(2) and is owned here.
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            path: path.to_path_buf(),
            created: HashSet::new(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// A second handle on the same folder, which knows what was created here so far.
    pub fn try_clone(&self) -> Result<DestRoot> {
        Ok(DestRoot {
            fd: self.fd.try_clone()?,
            path: self.path.clone(),
            created: self.created.clone(),
        })
    }

    fn check_rel(rel: &Path) -> Result<()> {
        if rel.as_os_str().is_empty()
            || rel.components().any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(Error::Invalid(format!("unsafe path {}", rel.display())));
        }
        Ok(())
    }

    fn open_dir_at(dir: RawFd, name: &OsStr) -> std::io::Result<OwnedFd> {
        let c = CString::new(name.as_bytes())
            .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        // SAFETY: openat(2) relative to a valid directory descriptor.
        let fd = unsafe {
            libc::openat(
                dir,
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(errno());
        }
        // SAFETY: fd was just returned by openat(2).
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// Open (and, with `create`, make) every folder of `rel_dir`, refusing links. Returns the
    /// last folder's descriptor, or None when a folder is missing and `create` is false.
    fn walk(&mut self, rel_dir: &Path, create: bool) -> Result<Option<OwnedFd>> {
        let mut cur = self.fd.try_clone()?;
        let mut so_far = PathBuf::new();
        for comp in rel_dir.components() {
            let Component::Normal(name) = comp else {
                return Err(Error::Invalid(format!("unsafe path {}", rel_dir.display())));
            };
            so_far.push(name);
            match Self::open_dir_at(cur.as_raw_fd(), name) {
                Ok(fd) => cur = fd,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                    if !create {
                        return Ok(None);
                    }
                    let c = cstr(name)?;
                    // Private until the run sets its recorded mode (if any).
                    // SAFETY: mkdirat(2) relative to a valid directory descriptor.
                    let r = unsafe { libc::mkdirat(cur.as_raw_fd(), c.as_ptr(), 0o700) };
                    if r == 0 {
                        self.created.insert(so_far.clone());
                    } else if errno().raw_os_error() != Some(libc::EEXIST) {
                        return Err(errno().into());
                    }
                    cur = Self::open_dir_at(cur.as_raw_fd(), name)
                        .map_err(|_| link_in_path(&self.path.join(&so_far)))?;
                }
                // ELOOP: a link (O_NOFOLLOW). ENOTDIR: a file, or a link to one.
                Err(e) if matches!(e.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) => {
                    return Err(link_in_path(&self.path.join(&so_far)));
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(Some(cur))
    }

    fn split(rel: &Path) -> Result<(&Path, &OsStr)> {
        Self::check_rel(rel)?;
        let name = rel
            .file_name()
            .ok_or_else(|| Error::Invalid(format!("unsafe path {}", rel.display())))?;
        Ok((rel.parent().unwrap_or(Path::new("")), name))
    }

    /// What is at `rel` now, without following links. Errors if a folder on the way is a link.
    pub fn existing(&mut self, rel: &Path) -> Result<Option<Existing>> {
        let (parent, name) = Self::split(rel)?;
        let Some(dir) = self.walk(parent, false)? else {
            return Ok(None);
        };
        let c = cstr(name)?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fstatat(2) with a valid descriptor and an out-pointer to a stat struct.
        let r = unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if r != 0 {
            let e = errno();
            if e.raw_os_error() == Some(libc::ENOENT) {
                return Ok(None);
            }
            return Err(e.into());
        }
        Ok(Some(match st.st_mode & libc::S_IFMT {
            libc::S_IFREG => Existing::File,
            libc::S_IFDIR => Existing::Dir,
            libc::S_IFLNK => Existing::Link,
            _ => Existing::Other,
        }))
    }

    /// Make the folder `rel` and any missing parents (never through a link). Returns whether
    /// `rel` itself was created by this call.
    pub fn mkdirs(&mut self, rel: &Path) -> Result<bool> {
        Self::check_rel(rel)?;
        let had = self.created.contains(rel);
        self.walk(rel, true)?;
        Ok(!had && self.created.contains(rel))
    }

    /// Whether this run created the folder `rel`.
    pub fn created_here(&self, rel: &Path) -> bool {
        self.created.contains(rel)
    }

    /// Give a folder this run created its recorded mode and time (others keep theirs).
    pub fn set_dir_meta(
        &mut self,
        rel: &Path,
        mode: u32,
        mtime: std::time::SystemTime,
    ) -> Result<()> {
        if !self.created.contains(rel) {
            return Ok(());
        }
        let Some(fd) = self.walk(rel, false)? else {
            return Ok(());
        };
        let f = File::from(fd);
        f.set_times(std::fs::FileTimes::new().set_modified(mtime))?;
        // SAFETY: fchmod(2) on a descriptor we own.
        if unsafe { libc::fchmod(f.as_raw_fd(), ((mode | 0o700) & PLAIN_MODE) as libc::mode_t) }
            != 0
        {
            return Err(errno().into());
        }
        Ok(())
    }

    /// Set Finder tags and other attributes on a folder this run created.
    pub fn set_dir_attrs(&mut self, rel: &Path, attrs: &crate::attrs::Attrs) -> Result<()> {
        if attrs.is_empty() || !self.created.contains(rel) {
            return Ok(());
        }
        if let Some(fd) = self.walk(rel, false)? {
            attrs.apply(fd.as_raw_fd());
        }
        Ok(())
    }

    /// Whether names that differ only in capital letters are the same name on this disk.
    pub fn ignores_case(&self) -> bool {
        const PC_CASE_SENSITIVE: libc::c_int = 11;
        if !cfg!(target_os = "macos") {
            return false;
        }
        // SAFETY: fpathconf(2) on a descriptor we own.
        unsafe { libc::fpathconf(self.fd.as_raw_fd(), PC_CASE_SENSITIVE) != 1 }
    }

    /// Start writing the file `rel`: a new private temp file in its (link-free) folder.
    pub fn create_temp(&mut self, rel: &Path) -> Result<TempFile> {
        let (parent, name) = Self::split(rel)?;
        let dir = self.walk(parent, true)?.expect("created");
        let dir_path = self.path.join(parent);
        for _ in 0..16 {
            let tmp = format!(
                "{TEMP_PREFIX}{}",
                hex::encode(crate::crypto::random_array::<12>())
            );
            let c = cstr(OsStr::new(&tmp))?;
            // SAFETY: openat(2) relative to a valid directory descriptor.
            let fd = unsafe {
                libc::openat(
                    dir.as_raw_fd(),
                    c.as_ptr(),
                    libc::O_RDWR
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600 as libc::c_uint,
                )
            };
            if fd < 0 {
                if errno().raw_os_error() == Some(libc::EEXIST) {
                    continue;
                }
                return Err(errno().into());
            }
            // SAFETY: fd was just returned by openat(2).
            let file = unsafe { File::from_raw_fd(fd) };
            let journal = journal_add(&dir_path.join(&tmp));
            return Ok(TempFile {
                dir,
                tmp: c,
                name: name.to_os_string(),
                shown: self.path.join(rel),
                file: Some(file),
                journal,
                done: false,
            });
        }
        Err(Error::Invalid("could not create a unique temp file".into()))
    }

    /// Make the link `rel` → `target`. With overwrite off an existing entry is never replaced;
    /// with it on, only a file or link is (never a folder).
    pub fn symlink(&mut self, rel: &Path, target: &OsStr, overwrite: bool) -> Result<()> {
        let (parent, name) = Self::split(rel)?;
        let dir = self.walk(parent, true)?.expect("created");
        if overwrite && self.existing(rel)? == Some(Existing::Dir) {
            return Err(Error::Exists(format!(
                "{} is a folder",
                self.path.join(rel).display()
            )));
        }
        let tmp = format!(
            "{TEMP_PREFIX}{}",
            hex::encode(crate::crypto::random_array::<12>())
        );
        let ctmp = cstr(OsStr::new(&tmp))?;
        let ctarget = cstr(target)?;
        // SAFETY: symlinkat(2) relative to a valid directory descriptor.
        if unsafe { libc::symlinkat(ctarget.as_ptr(), dir.as_raw_fd(), ctmp.as_ptr()) } != 0 {
            return Err(errno().into());
        }
        let r = publish_at(dir.as_raw_fd(), &ctmp, &cstr(name)?, overwrite);
        if r.is_err() {
            // SAFETY: unlinkat(2) of our own temp link.
            unsafe { libc::unlinkat(dir.as_raw_fd(), ctmp.as_ptr(), 0) };
        }
        r.map_err(|e| map_publish_err(e, &self.path.join(rel)))
    }
}

fn map_publish_err(e: std::io::Error, shown: &Path) -> Error {
    match e.raw_os_error() {
        Some(libc::EEXIST) => Error::Exists(shown.display().to_string()),
        Some(libc::EISDIR) | Some(libc::ENOTEMPTY) => {
            Error::Exists(format!("{} is a folder", shown.display()))
        }
        _ => e.into(),
    }
}

/// Rename `tmp` to `name` inside one folder: refusing to replace anything unless `overwrite`.
fn publish_at(dir: RawFd, tmp: &CString, name: &CString, overwrite: bool) -> std::io::Result<()> {
    let r = if overwrite {
        // SAFETY: renameat(2) within one directory descriptor.
        unsafe { libc::renameat(dir, tmp.as_ptr(), dir, name.as_ptr()) }
    } else {
        no_replace_rename(dir, tmp, name)
    };
    if r == 0 {
        return Ok(());
    }
    match errno() {
        e if !overwrite && matches!(e.raw_os_error(), Some(libc::ENOTSUP | libc::EINVAL)) => {
            rename_over_own(dir, tmp, name)
        }
        e => Err(e),
    }
}

/// Take the name with an empty file of our own, which never replaces anything, and rename `tmp`
/// over that.
fn rename_over_own(dir: RawFd, tmp: &CString, name: &CString) -> std::io::Result<()> {
    // SAFETY: openat(2) relative to our directory descriptor; the new descriptor is owned here.
    unsafe {
        let fd = libc::openat(
            dir,
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        );
        if fd < 0 {
            return Err(errno());
        }
        drop(OwnedFd::from_raw_fd(fd));
    }
    // SAFETY: renameat(2) and unlinkat(2) within one directory descriptor.
    if unsafe { libc::renameat(dir, tmp.as_ptr(), dir, name.as_ptr()) } != 0 {
        let e = errno();
        unsafe { libc::unlinkat(dir, name.as_ptr(), 0) };
        return Err(e);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn no_replace_rename(dir: RawFd, tmp: &CString, name: &CString) -> libc::c_int {
    // SAFETY: renameatx_np(2) within one directory descriptor; RENAME_EXCL fails with EEXIST.
    unsafe { libc::renameatx_np(dir, tmp.as_ptr(), dir, name.as_ptr(), libc::RENAME_EXCL) }
}

#[cfg(not(target_os = "macos"))]
fn no_replace_rename(dir: RawFd, tmp: &CString, name: &CString) -> libc::c_int {
    // link(2) never replaces; then drop the temp name.
    // SAFETY: linkat/unlinkat within one directory descriptor.
    unsafe {
        let r = libc::linkat(dir, tmp.as_ptr(), dir, name.as_ptr(), 0);
        if r == 0 {
            libc::unlinkat(dir, tmp.as_ptr(), 0);
        }
        r
    }
}

fn journal_add(temp: &Path) -> Option<PathBuf> {
    let dir = JOURNAL.get()?;
    let entry = dir.join(format!(
        "{}-{}",
        std::process::id(),
        hex::encode(crate::crypto::random_array::<8>())
    ));
    std::fs::write(&entry, temp.as_os_str().as_bytes()).ok()?;
    Some(entry)
}

/// A file being written. Dropped without `publish`, its temp file is removed.
pub struct TempFile {
    dir: OwnedFd,
    tmp: CString,
    name: OsString,
    shown: PathBuf,
    file: Option<File>,
    journal: Option<PathBuf>,
    done: bool,
}

impl TempFile {
    pub fn file(&self) -> &File {
        self.file.as_ref().expect("open until published")
    }

    /// Where the file is until it is published.
    pub fn path(&self) -> PathBuf {
        self.shown
            .with_file_name(OsStr::from_bytes(self.tmp.as_bytes()))
    }

    /// Read the temp file back and check its SHA-512 (when known), give it its mode and time,
    /// and publish it under its final name. With `overwrite` off an existing entry is never
    /// replaced (`Error::Exists`), even one that appeared during the restore.
    pub fn publish(
        mut self,
        expected_sha512: Option<&[u8]>,
        mode: u32,
        mtime: std::time::SystemTime,
        attrs: &crate::attrs::Attrs,
        overwrite: bool,
    ) -> Result<()> {
        let mut f = self.file.take().expect("open until published");
        f.sync_all()?;
        if let Some(want) = expected_sha512 {
            use std::io::Seek;
            f.seek(std::io::SeekFrom::Start(0))?;
            let mut h = Sha512::new();
            let mut buf = vec![0u8; 1 << 20];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            if h.finalize()[..] != *want {
                return Err(Error::Integrity(format!(
                    "{}: the file written to disk does not match its SHA-512",
                    self.shown.display()
                )));
            }
        }
        // Best effort: a disk that has no room for tags still gets the file.
        attrs.apply(f.as_raw_fd());
        // SAFETY: fchmod(2) on a descriptor we own.
        if unsafe { libc::fchmod(f.as_raw_fd(), (mode & PLAIN_MODE) as libc::mode_t) } != 0 {
            return Err(errno().into());
        }
        f.set_times(std::fs::FileTimes::new().set_modified(mtime))?;
        drop(f);
        if overwrite {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let c = cstr(&self.name)?;
            // SAFETY: fstatat(2) relative to our directory descriptor.
            let r = unsafe {
                libc::fstatat(
                    self.dir.as_raw_fd(),
                    c.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if r == 0 && st.st_mode & libc::S_IFMT == libc::S_IFDIR {
                return Err(Error::Exists(format!(
                    "{} is a folder",
                    self.shown.display()
                )));
            }
        }
        publish_at(
            self.dir.as_raw_fd(),
            &self.tmp,
            &cstr(&self.name)?,
            overwrite,
        )
        .map_err(|e| map_publish_err(e, &self.shown))?;
        self.done = true;
        Ok(())
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if !self.done {
            self.file.take();
            // SAFETY: unlinkat(2) of our own temp file in our directory descriptor.
            unsafe { libc::unlinkat(self.dir.as_raw_fd(), self.tmp.as_ptr(), 0) };
        }
        if let Some(j) = self.journal.take() {
            let _ = std::fs::remove_file(j);
        }
    }
}

/// Restored files never get the "run as the owner or group" bits, as other tools do it too.
const PLAIN_MODE: u32 = 0o1777;

/// Free space a restore leaves on the disk.
pub const RESTORE_RESERVE: u64 = 1 << 30;

/// Refuse to write `need` bytes below `dest` when they don't fit: better before the download
/// than in the middle of it.
pub fn check_restore_room(dest: &Path, need: u64) -> Result<()> {
    use crate::preflight::fmt_bytes;
    match disk_free(dest) {
        Some(free) if need > 0 && need.saturating_add(RESTORE_RESERVE) > free => {
            Err(Error::Invalid(format!(
                "these files need {} on this disk, but only {} is free (1 GiB must stay free). \
                 Nothing was downloaded. Make room, or choose a folder on another disk",
                fmt_bytes(need),
                fmt_bytes(free)
            )))
        }
        _ => Ok(()),
    }
}

/// Free bytes on the file system holding `path`, for an ordinary user.
pub fn disk_free(path: &Path) -> Option<u64> {
    disk_space(path).map(|s| s.1)
}

/// (total, free) bytes on the file system holding `path`, for an ordinary user.
pub fn disk_space(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    let unit = st.f_frsize as u64;
    Some((st.f_blocks as u64 * unit, st.f_bavail as u64 * unit))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attrs::Attrs;
    use std::io::Write;
    use std::time::{Duration, UNIX_EPOCH};

    fn sha(b: &[u8]) -> Vec<u8> {
        Sha512::digest(b).to_vec()
    }

    fn write(root: &mut DestRoot, rel: &str, data: &[u8], overwrite: bool) -> Result<()> {
        let t = root.create_temp(Path::new(rel))?;
        t.file().write_all(data)?;
        t.publish(
            Some(&sha(data)),
            0o644,
            UNIX_EPOCH + Duration::from_secs(1_000_000),
            &Attrs::default(),
            overwrite,
        )
    }

    fn temps(dir: &Path) -> Vec<String> {
        let mut out = Vec::new();
        for e in walkdir(dir) {
            let n = e.file_name().unwrap().to_string_lossy().to_string();
            if n.starts_with(TEMP_PREFIX) {
                out.push(n);
            }
        }
        out
    }

    fn walkdir(d: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Ok(rd) = std::fs::read_dir(d) {
            for e in rd.flatten() {
                let p = e.path();
                if e.file_type().unwrap().is_dir() {
                    out.extend(walkdir(&p));
                }
                out.push(p);
            }
        }
        out
    }

    #[test]
    fn a_link_in_the_chosen_folder_is_named() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("real")).unwrap();
        std::os::unix::fs::symlink(root.join("real"), root.join("link")).unwrap();
        std::os::unix::fs::symlink(root.join("gone"), root.join("dead")).unwrap();
        assert_eq!(behind_link(&root.join("real")), None);
        assert_eq!(behind_link(&root.join("real/new/deeper")), None);
        assert_eq!(behind_link(&root.join("link")), Some(root.join("real")));
        assert_eq!(
            behind_link(&root.join("link/new/deeper")),
            Some(root.join("real/new/deeper"))
        );
        assert_eq!(behind_link(&root.join("dead")), Some(root.join("gone")));
    }

    #[test]
    fn writes_files_and_never_replaces_without_overwrite() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        let mut root = DestRoot::open(&dest).unwrap();
        write(&mut root, "a/b/c.txt", b"new", false).unwrap();
        assert_eq!(std::fs::read(dest.join("a/b/c.txt")).unwrap(), b"new");
        assert!(root.created_here(Path::new("a")) && root.created_here(Path::new("a/b")));
        // An existing file is kept, even when it appears after the temp file was created.
        let t = root.create_temp(Path::new("a/late.txt")).unwrap();
        t.file().write_all(b"restored").unwrap();
        std::fs::write(dest.join("a/late.txt"), b"appeared meanwhile").unwrap();
        let err = t
            .publish(
                Some(&sha(b"restored")),
                0o644,
                UNIX_EPOCH,
                &Attrs::default(),
                false,
            )
            .unwrap_err();
        assert!(matches!(err, Error::Exists(_)), "{err:?}");
        assert_eq!(
            std::fs::read(dest.join("a/late.txt")).unwrap(),
            b"appeared meanwhile"
        );
        // With overwrite, the selected file is replaced.
        write(&mut root, "a/late.txt", b"restored", true).unwrap();
        assert_eq!(std::fs::read(dest.join("a/late.txt")).unwrap(), b"restored");
        assert!(temps(&dest).is_empty(), "{:?}", temps(&dest));
    }

    /// A disk without a rename that refuses to replace.
    #[test]
    fn the_other_way_to_publish_replaces_nothing_either() {
        let d = tempfile::tempdir().unwrap();
        let root = DestRoot::open(d.path()).unwrap();
        let (tmp, name) = (c"tmp".to_owned(), c"kit.txt".to_owned());
        std::fs::write(d.path().join("tmp"), "new").unwrap();
        std::fs::write(d.path().join("kit.txt"), "mine").unwrap();
        let e = rename_over_own(root.fd.as_raw_fd(), &tmp, &name).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(d.path().join("kit.txt")).unwrap(), b"mine");
        std::fs::remove_file(d.path().join("kit.txt")).unwrap();
        rename_over_own(root.fd.as_raw_fd(), &tmp, &name).unwrap();
        assert_eq!(std::fs::read(d.path().join("kit.txt")).unwrap(), b"new");
        // What cannot be put in place leaves no empty file behind.
        assert!(rename_over_own(root.fd.as_raw_fd(), &tmp, &c"other".to_owned()).is_err());
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 1);
    }

    #[test]
    fn refuses_links_on_the_way_and_replaces_a_final_link_itself() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        let elsewhere = tmp.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::create_dir_all(&dest).unwrap();
        std::os::unix::fs::symlink(&elsewhere, dest.join("docs")).unwrap();
        let mut root = DestRoot::open(&dest).unwrap();
        let err = write(&mut root, "docs/x.txt", b"data", true).unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
        assert!(
            std::fs::read_dir(&elsewhere).unwrap().next().is_none(),
            "wrote through a link"
        );
        assert!(root.mkdirs(Path::new("docs/sub")).is_err());
        // A link at the final name: with overwrite it is replaced, and its target is untouched.
        let victim = tmp.path().join("victim.txt");
        std::fs::write(&victim, b"keep me").unwrap();
        std::os::unix::fs::symlink(&victim, dest.join("f.txt")).unwrap();
        assert!(matches!(
            write(&mut root, "f.txt", b"x", false),
            Err(Error::Exists(_))
        ));
        write(&mut root, "f.txt", b"restored", true).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep me");
        assert!(
            std::fs::symlink_metadata(dest.join("f.txt"))
                .unwrap()
                .is_file()
        );
        // A folder is never replaced by a file.
        std::fs::create_dir_all(dest.join("adir")).unwrap();
        assert!(matches!(
            write(&mut root, "adir", b"x", true),
            Err(Error::Exists(_))
        ));
        assert!(dest.join("adir").is_dir());
        assert!(temps(&dest).is_empty());
    }

    #[test]
    fn a_bad_checksum_leaves_no_partial_file() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        let mut root = DestRoot::open(&dest).unwrap();
        let t = root.create_temp(Path::new("x.bin")).unwrap();
        t.file().write_all(b"almost").unwrap();
        let err = t
            .publish(
                Some(&sha(b"other")),
                0o644,
                UNIX_EPOCH,
                &Attrs::default(),
                false,
            )
            .unwrap_err();
        assert!(matches!(err, Error::Integrity(_)));
        assert!(!dest.join("x.bin").exists());
        assert!(temps(&dest).is_empty());
        // Dropped without publishing (an error while writing): also gone.
        let t = root.create_temp(Path::new("y.bin")).unwrap();
        t.file().write_all(b"half").unwrap();
        drop(t);
        assert!(temps(&dest).is_empty());
    }

    #[test]
    fn folder_metadata_only_for_folders_created_here() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(dest.join("old")).unwrap();
        let before = std::fs::metadata(dest.join("old")).unwrap();
        let mut root = DestRoot::open(&dest).unwrap();
        assert!(!root.mkdirs(Path::new("old")).unwrap());
        assert!(root.mkdirs(Path::new("new")).unwrap());
        let t = UNIX_EPOCH + Duration::from_secs(1_234_567);
        root.set_dir_meta(Path::new("old"), 0o755, t).unwrap();
        root.set_dir_meta(Path::new("new"), 0o755, t).unwrap();
        let old = std::fs::metadata(dest.join("old")).unwrap();
        assert_eq!(old.modified().unwrap(), before.modified().unwrap());
        assert_eq!(
            std::fs::metadata(dest.join("new"))
                .unwrap()
                .modified()
                .unwrap(),
            t
        );
    }

    #[test]
    fn abandoned_temp_files_of_dead_processes_are_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = tmp.path().join("journal");
        std::fs::create_dir_all(&journal).unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let left = dest.join(format!("{TEMP_PREFIX}abc"));
        std::fs::write(&left, b"plaintext").unwrap();
        // A pid that cannot be running (above the system maximum).
        std::fs::write(journal.join("99999999-1"), left.as_os_str().as_bytes()).unwrap();
        // One of this (live) process: left alone.
        let live = dest.join(format!("{TEMP_PREFIX}live"));
        std::fs::write(&live, b"in use").unwrap();
        std::fs::write(
            journal.join(format!("{}-2", std::process::id())),
            live.as_os_str().as_bytes(),
        )
        .unwrap();
        // An entry pointing at something that is not our temp file: never removed.
        let other = dest.join("important.txt");
        std::fs::write(&other, b"keep").unwrap();
        std::fs::write(journal.join("99999999-3"), other.as_os_str().as_bytes()).unwrap();
        assert_eq!(clean_abandoned(&journal), 1);
        assert!(!left.exists());
        assert!(live.exists() && other.exists());
    }

    #[test]
    fn a_restored_file_never_runs_as_its_owner() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let mut root = DestRoot::open(tmp.path()).unwrap();
        let t = root.create_temp(Path::new("tool")).unwrap();
        t.file().write_all(b"x").unwrap();
        t.publish(
            Some(&sha(b"x")),
            0o6755,
            UNIX_EPOCH,
            &Attrs::default(),
            false,
        )
        .unwrap();
        let m = std::fs::metadata(tmp.path().join("tool")).unwrap();
        assert_eq!(m.permissions().mode() & 0o7777, 0o755);
    }

    #[test]
    fn a_restore_that_does_not_fit_is_refused_first() {
        let tmp = tempfile::tempdir().unwrap();
        let (total, free) = disk_space(tmp.path()).unwrap();
        assert!(free > 0 && free <= total);
        assert!(check_restore_room(tmp.path(), 0).is_ok());
        assert!(check_restore_room(tmp.path(), total).is_err());
        let e = check_restore_room(tmp.path(), u64::MAX).unwrap_err();
        assert!(e.to_string().contains("Nothing was downloaded"), "{e}");
    }
}
