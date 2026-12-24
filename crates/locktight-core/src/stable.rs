//! Reading a file that another app may be writing to.
//!
//! What goes into a blob cannot be taken out again: other files are in it too. So [`freeze`] looks
//! at a whole file before any of it is packed, and what it hands out ([`Frozen`]) can only be the
//! contents that it looked at. A file that is left out leaves nothing behind.
//!
//! - A file is read in pieces, so one that changes meanwhile would be a mix of old and new. Its
//!   size and modification time are compared before and after ([`Stamp`]). If they differ, it is
//!   read again from a clone: an instant copy of the file as it was at one moment, which APFS makes
//!   without using space.
//! - A file below [`CLONE_FIRST`] is then in memory.
//! - A bigger one is cloned first, and read twice: once to check it, noting the hash of each piece,
//!   and once to pack it. Each piece must have its hash before it is handed out. So it does not
//!   matter that a file on another disk, which cannot be cloned here, may change in between.

use crate::crypto::sha512;
use crate::error::{Error, Result};
use crate::progress::Progress;
use sha2::{Digest, Sha512};
use std::collections::VecDeque;
use std::fs::File;
use std::os::unix::fs::{FileExt, MetadataExt};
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

/// One file at one moment, checked as a whole and not packed yet.
#[derive(Debug)]
pub struct Frozen {
    /// Its time and permissions at that moment.
    pub stamp: Stamp,
    pub size: u64,
    /// `None` only for a file of one piece, where nothing asked for it.
    pub sha512: Option<[u8; 64]>,
    next: u64,
    contents: Contents,
}

#[derive(Debug)]
enum Contents {
    Memory(VecDeque<Vec<u8>>),
    /// Read again from the same open file, piece by piece.
    File {
        file: File,
        /// For the person.
        name: PathBuf,
        piece: usize,
        sums: VecDeque<[u8; 64]>,
        _clone: Option<CloneFile>,
    },
}

/// How one reading of a file ended.
enum Reading {
    Done(Box<Frozen>),
    Changed,
    NotReviewed,
    Failed(std::io::Error),
}

impl Frozen {
    /// The next piece, exactly as it was checked, and whether it is the last one. An empty file has
    /// one empty piece.
    ///
    /// An error means that the file on another disk is no longer what was checked. Parts of it may
    /// be packed by then, so the caller must give up everything that it packed them with.
    pub fn next_piece(&mut self) -> Result<Option<(Vec<u8>, bool)>> {
        let (data, left) = match &mut self.contents {
            Contents::Memory(pieces) => match pieces.pop_front() {
                Some(p) => (p, pieces.len()),
                None => return Ok(None),
            },
            Contents::File {
                file,
                name,
                piece,
                sums,
                ..
            } => {
                let Some(sum) = sums.pop_front() else {
                    return Ok(None);
                };
                let len = (self.size - self.next).min(*piece as u64);
                let mut data = vec![0u8; len as usize];
                let again = "Nothing was added or replaced; try again when the file is not in use.";
                file.read_exact_at(&mut data, self.next).map_err(|e| {
                    Error::Io(std::io::Error::new(
                        e.kind(),
                        format!(
                            "{} could not be read to its end ({e}). {again}",
                            name.display()
                        ),
                    ))
                })?;
                if sha512(&data) != sum {
                    return Err(Error::Stale(format!(
                        "{} changed while it was being uploaded. {again}",
                        name.display()
                    )));
                }
                (data, sums.len())
            }
        };
        self.next += data.len() as u64;
        Ok(Some((data, left == 0)))
    }
}

/// Get hold of a file as it is at one moment, in pieces of `piece` bytes, before any of it is used.
/// `clones` is the folder for a clone, if one is needed; with `reviewed`, only that version of the
/// file will do. `checkpoint` is called between pieces and may end the whole job.
///
/// The inner error is the reason to leave this file out.
pub fn freeze(
    path: &Path,
    clones: Option<&Path>,
    piece: usize,
    reviewed: Option<&Reviewed>,
    checkpoint: &dyn Fn() -> Result<()>,
) -> Result<std::result::Result<Frozen, String>> {
    let left_out = |why: &str| Ok(Err(why.to_string()));
    // Looked at before it is opened: something else may have its name by now.
    let is_reviewed = || match reviewed {
        // (Opening a pipe would wait for its other end.)
        None => std::fs::metadata(path).map(|m| m.is_file()),
        Some(r) => std::fs::metadata(path).map(|m| m.is_file() && r.may_be(&(&m).into())),
    };
    match is_reviewed() {
        Ok(true) => {}
        Ok(false) if reviewed.is_none() => return left_out("it is no longer a file"),
        Ok(false) => return left_out(CHANGED_SINCE),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return left_out("it is no longer there");
        }
        Err(e) => return left_out(&e.to_string()),
    }
    // The contents alone decide where they were reviewed, wherever they were read.
    let checked = |f: Frozen| match reviewed.and_then(|r| r.sha512) {
        Some(want) if f.sha512 != Some(want) => left_out(CHANGED_SINCE),
        _ => Ok(Ok(f)),
    };
    let hash = reviewed.is_some_and(|r| r.sha512.is_some());
    let big = std::fs::metadata(path).is_ok_and(|m| m.len() >= CLONE_FIRST);
    for attempt in 0..2 {
        let clone = match clones {
            Some(dir) if big || attempt == 1 => clone_of(path, dir),
            _ => None,
        };
        if let Some(c) = clone {
            // Untouched after the clone was made, so the clone is the reviewed version.
            if !is_reviewed().unwrap_or(false) {
                return left_out(CHANGED_SINCE);
            }
            if let Reading::Done(f) = read_whole(path, Some(c), piece, None, hash, checkpoint)? {
                return checked(*f);
            }
            // Not readable as a clone: try the file itself.
        }
        match read_whole(path, None, piece, reviewed, hash, checkpoint)? {
            Reading::Done(f) => return checked(*f),
            Reading::Changed => {}
            Reading::NotReviewed => return left_out(CHANGED_SINCE),
            Reading::Failed(e) => return left_out(&e.to_string()),
        }
    }
    left_out(KEPT_CHANGING)
}

/// [`freeze`] for a running job, which can be paused and stopped, and which says so while a big
/// file is read for the first time.
pub(crate) fn freeze_for(
    rt: &tokio::runtime::Handle,
    progress: &Progress,
    path: &Path,
    clones: Option<&Path>,
    piece: usize,
    reviewed: Option<&Reviewed>,
) -> Result<std::result::Result<Frozen, String>> {
    let was = progress.phase();
    if std::fs::metadata(path).is_ok_and(|m| m.len() >= CLONE_FIRST) {
        progress.set_phase("checking a large file");
    }
    let r = freeze(path, clones, piece, reviewed, &|| {
        rt.block_on(progress.control.checkpoint())
    });
    progress.set_phase(was);
    r
}

/// Read all of a file, or of its clone: into memory, or if it is big only to note what is in it.
fn read_whole(
    path: &Path,
    clone: Option<CloneFile>,
    piece: usize,
    reviewed: Option<&Reviewed>,
    hash: bool,
    checkpoint: &dyn Fn() -> Result<()>,
) -> Result<Reading> {
    macro_rules! source {
        ($e:expr) => {
            match $e {
                Ok(v) => v,
                Err(e) => return Ok(Reading::Failed(e)),
            }
        };
    }
    let file = source!(File::open(clone.as_ref().map_or(path, |c| c.path())));
    let before = source!(Stamp::of(&file));
    if reviewed.is_some_and(|r| !r.may_be(&before)) {
        return Ok(Reading::NotReviewed);
    }
    let keep = before.size < CLONE_FIRST;
    let hash = hash || before.size > piece as u64;
    let mut h = Sha512::new();
    let (mut kept, mut sums) = (VecDeque::new(), VecDeque::new());
    let mut size = 0u64;
    loop {
        checkpoint()?;
        let data = source!(read_piece(&file, size, piece));
        size += data.len() as u64;
        if size > before.size {
            return Ok(Reading::Changed); // and maybe without an end
        }
        if keep {
            if hash {
                h.update(&data);
            }
            kept.push_back(data);
        } else {
            let (sum, ()) = rayon::join(|| sha512(&data), || h.update(&data));
            sums.push_back(sum);
        }
        if size >= before.size {
            break;
        }
        if size < piece as u64 * (kept.len() + sums.len()) as u64 {
            return Ok(Reading::Changed); // it ended early
        }
    }
    let after = source!(Stamp::of(&file));
    if reviewed.is_some_and(|r| !r.may_be(&after)) {
        return Ok(Reading::NotReviewed);
    }
    if !after.same_contents(&before) {
        return Ok(Reading::Changed);
    }
    let contents = if keep {
        Contents::Memory(kept)
    } else {
        Contents::File {
            file,
            name: path.to_path_buf(),
            piece,
            sums,
            _clone: clone,
        }
    };
    Ok(Reading::Done(Box::new(Frozen {
        stamp: before,
        size,
        sha512: hash.then(|| h.finalize().into()),
        next: 0,
        contents,
    })))
}

/// Up to `piece` bytes from `offset`; fewer only at the end of the file.
fn read_piece(f: &File, offset: u64, piece: usize) -> std::io::Result<Vec<u8>> {
    let left = f.metadata()?.len().saturating_sub(offset);
    let mut buf = vec![0u8; left.min(piece as u64) as usize];
    let mut n = 0;
    while n < buf.len() {
        match f.read_at(&mut buf[n..], offset + n as u64) {
            Ok(0) => break,
            Ok(r) => n += r,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    buf.truncate(n);
    Ok(buf)
}

/// The reason given for a file that could not be read at one moment.
pub const KEPT_CHANGING: &str = "it kept changing while it was being read";

/// The reason given for a file that is no longer the one that was reviewed.
pub const CHANGED_SINCE: &str = "it changed after you reviewed it; upload it again";

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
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

    const PIECE: usize = 4 << 20;
    const BIG: usize = CLONE_FIRST as usize + 100;

    fn get(path: &Path, clones: Option<&Path>, r: Option<&Reviewed>) -> Frozen {
        freeze(path, clones, PIECE, r, &|| Ok(())).unwrap().unwrap()
    }

    fn all(mut f: Frozen) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        while let Some((p, last)) = f.next_piece()? {
            assert_eq!(last, out.len() + p.len() == f.size as usize);
            out.extend(p);
        }
        assert_eq!(out.len() as u64, f.size);
        Ok(out)
    }

    #[test]
    fn a_frozen_file_is_handed_out_whole() {
        let d = tempfile::tempdir().unwrap();
        let (p, clones) = (d.path().join("f"), d.path().join("clones"));
        for size in [0, 1, PIECE - 1, PIECE, PIECE + 1, 2 * PIECE, BIG] {
            let data: Vec<u8> = (0..size).map(|i| (i / 7) as u8).collect();
            std::fs::write(&p, &data).unwrap();
            for clones in [Some(clones.as_path()), None] {
                let f = get(&p, clones, None);
                assert_eq!(f.sha512.is_some(), size > PIECE);
                assert!(f.sha512.is_none_or(|h| h == sha512(&data)));
                assert!(all(f).unwrap() == data, "{size}");
                let r = Reviewed {
                    stamp: Stamp::from(&std::fs::metadata(&p).unwrap()),
                    sha512: Some(sha512(&data)),
                };
                assert_eq!(get(&p, clones, Some(&r)).sha512, r.sha512);
            }
        }
        assert_eq!(std::fs::read_dir(&clones).unwrap().count(), 0);
    }

    /// Whatever is done to the file afterwards, only what was checked is handed out.
    #[test]
    fn nothing_but_the_checked_contents_is_handed_out() {
        let d = tempfile::tempdir().unwrap();
        let (p, clones) = (d.path().join("f"), d.path().join("clones"));
        for (size, cloned) in [(1000, false), (3 * PIECE, false), (BIG, true)] {
            std::fs::write(&p, vec![1u8; size]).unwrap();
            let f = get(&p, cloned.then_some(&clones), None);
            std::fs::write(&p, vec![2u8; size]).unwrap();
            assert!(all(f).unwrap() == vec![1u8; size], "{size}");
        }
        // On another disk it is read again there, and the piece that is not the same is refused.
        for (len, at) in [(BIG, 0), (BIG, BIG - 1), (BIG, 5 * PIECE), (BIG / 2, 0)] {
            std::fs::write(&p, vec![1u8; BIG]).unwrap();
            let mut f = get(&p, None, None);
            let w = File::options().write(true).open(&p).unwrap();
            w.set_len(len as u64).unwrap();
            if len == BIG {
                w.write_all_at(&[2], at as u64).unwrap();
            }
            let end = loop {
                match f.next_piece() {
                    Ok(Some((data, _))) => assert!(data.iter().all(|b| *b == 1)),
                    end => break end,
                }
            };
            assert!(end.is_err());
        }
    }

    #[test]
    fn a_job_can_be_stopped_while_a_file_is_checked() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        std::fs::write(&p, vec![1u8; BIG]).unwrap();
        let r = freeze(&p, None, PIECE, None, &|| Err(Error::Cancelled));
        assert!(matches!(r, Err(Error::Cancelled)));
    }
}
