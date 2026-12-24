//! Reading a file that another app may be writing to.
//!
//! A file is read in pieces, so one that changes meanwhile would be stored as a mix of old and
//! new. The file's size and modification time are compared before and after ([`Stamp`]); if they
//! differ, it is read again from a clone: an instant copy of the file as it was at one moment,
//! which APFS makes without using space. A big file takes long to read, so it is cloned first
//! ([`CLONE_FIRST`]). A file on another disk cannot be cloned here, so it is read directly a
//! second time, and left out (and named) if it changed again.

use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Files from this size on are read from a clone right away.
pub const CLONE_FIRST: u64 = 64 << 20;

/// Which file this was, and at which moment.
#[derive(Clone, Copy, Debug)]
pub struct Stamp {
    size: u64,
    dev: u64,
    ino: u64,
    mode: u32,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl From<&std::fs::Metadata> for Stamp {
    fn from(m: &std::fs::Metadata) -> Stamp {
        Stamp {
            size: m.len(),
            dev: m.dev(),
            ino: m.ino(),
            mode: m.mode(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        }
    }
}

impl Stamp {
    pub fn of(f: &File) -> std::io::Result<Stamp> {
        Ok(Stamp::from(&f.metadata()?))
    }

    /// Whether the contents changed between two moments of one read. The "status changed" time is
    /// left out on purpose: a new Finder tag moves it too, and must not restart a long backup.
    pub fn same_contents(&self, other: &Stamp) -> bool {
        (self.size, self.ino, self.mtime) == (other.size, other.ino, other.mtime)
    }

    /// Whether this is the very same file and nothing at all happened to it. An edit that keeps
    /// the size and puts the old modification time back still moves the "status changed" time,
    /// which no program can set.
    pub fn same_revision(&self, other: &Stamp) -> bool {
        self.same_contents(other) && (self.dev, self.ctime) == (other.dev, other.ctime)
    }

    /// Modification time in seconds.
    pub fn mtime(&self) -> i64 {
        self.mtime.0
    }

    /// Modification time in nanoseconds.
    pub fn mtime_ns(&self) -> i64 {
        self.mtime.0 * 1_000_000_000 + self.mtime.1
    }

    pub fn mode(&self) -> u32 {
        self.mode
    }
}

/// The version of a file that a person was shown before they agreed to upload it. Exactly that
/// version is uploaded, or none.
#[derive(Clone, Copy, Debug)]
pub struct Reviewed {
    pub stamp: Stamp,
    /// Its contents, where they were read for the review (a file that replaces another). Then
    /// they alone decide, and a new date or tag does not matter.
    pub sha512: Option<[u8; 64]>,
}

impl Reviewed {
    /// Whether the file can still be the reviewed one. With a hash, the contents tell at the end.
    pub fn may_be(&self, now: &Stamp) -> bool {
        match self.sha512 {
            Some(_) => now.size == self.stamp.size,
            None => now.same_revision(&self.stamp),
        }
    }
}

/// A clone of a file, removed when dropped.
#[derive(Debug)]
pub struct CloneFile(PathBuf);

impl CloneFile {
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for CloneFile {
    fn drop(&mut self) {
        remove_clone(&self.0);
    }
}

/// Clone `src` into the folder `dir`. `None` if that is not possible: another disk, or one that
/// is not APFS.
#[cfg(target_os = "macos")]
pub fn clone_of(src: &Path, dir: &Path) -> Option<CloneFile> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(dir).ok()?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).ok()?;
    let dst = dir.join(format!(
        "{}.clone",
        hex::encode(crate::crypto::random_array::<12>())
    ));
    let s = CString::new(src.as_os_str().as_bytes()).ok()?;
    let d = CString::new(dst.as_os_str().as_bytes()).ok()?;
    // SAFETY: two NUL-terminated paths.
    if unsafe { libc::clonefile(s.as_ptr(), d.as_ptr(), 0) } != 0 {
        return None;
    }
    Some(CloneFile(dst))
}

#[cfg(not(target_os = "macos"))]
pub fn clone_of(_src: &Path, _dir: &Path) -> Option<CloneFile> {
    None
}

/// A clone of a locked file is locked too: unlock it first.
fn remove_clone(p: &Path) {
    use std::os::unix::ffi::OsStrExt;
    if std::fs::remove_file(p).is_err()
        && let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes())
    {
        // SAFETY: a NUL-terminated path to a file in our own folder.
        #[cfg(target_os = "macos")]
        unsafe {
            libc::chflags(c.as_ptr(), 0)
        };
        let _ = c;
        let _ = std::fs::remove_file(p);
    }
}

/// Remove clones an interrupted run left in `dir`.
pub fn clean_clones(dir: &Path) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if e.path().extension().is_some_and(|x| x == "clone") {
            remove_clone(&e.path());
        }
    }
}

/// The reason given for a file that could not be read at one moment.
pub const KEPT_CHANGING: &str = "it kept changing while it was being read";

/// The reason given for a file that is no longer the one that was reviewed.
pub const CHANGED_SINCE: &str = "it changed after you reviewed it; upload it again";

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::os::unix::fs::FileExt;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn a_clone_is_the_file_at_one_moment() {
        const PART: usize = 256 * 1024;
        const PARTS: u64 = 16;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("busy");
        std::fs::write(&p, vec![0u8; PART * PARTS as usize]).unwrap();
        let stop = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                // Pass n writes n over the file from the start, so at any moment the file is a
                // run of n followed by a run of n - 1: at most one place where it changes.
                let f = File::options().write(true).open(&p).unwrap();
                let mut n = 0u8;
                while !stop.load(Ordering::Relaxed) {
                    n = n.wrapping_add(1);
                    for i in 0..PARTS {
                        f.write_all_at(&vec![n; PART], i * PART as u64).unwrap();
                    }
                }
            });
            for _ in 0..40 {
                let c = clone_of(&p, &d.path().join("clones")).expect("APFS");
                let b = std::fs::read(c.path()).unwrap();
                let steps = b.windows(2).filter(|w| w[0] != w[1]).count();
                assert!(steps <= 1, "{steps} changes inside one clone");
            }
            stop.store(true, Ordering::Relaxed);
        });
        assert_eq!(
            std::fs::read_dir(d.path().join("clones")).unwrap().count(),
            0
        );
    }
}
