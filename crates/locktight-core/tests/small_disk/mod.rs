//! A small disk of its own for a test. It can be filled up and pulled out, as a real one can.
#![allow(dead_code)]

use std::fs::File;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// Which disk of a random history is a small one that another program fills now and then.
#[derive(Clone, Copy, PartialEq)]
pub enum Tight {
    No,
    /// The one with LockTight's own files.
    Mac,
    /// The one with the stored files.
    Storage,
}

pub struct SmallDisk {
    image: PathBuf,
    at: PathBuf,
    /// Where it is mounted. A disk that ignores who owns what (a memory disk) takes no mounts.
    _place: tempfile::TempDir,
}

/// Room for this many bytes more that nobody writes, so it takes no time.
fn reserve(f: &File, len: u64) -> bool {
    use std::os::fd::AsRawFd;
    let mut want = libc::fstore_t {
        fst_flags: libc::F_ALLOCATEALL,
        fst_posmode: libc::F_PEOFPOSMODE,
        fst_offset: 0,
        fst_length: len as i64,
        fst_bytesalloc: 0,
    };
    // SAFETY: the call only reads and writes the struct it is given.
    unsafe { libc::fcntl(f.as_raw_fd(), libc::F_PREALLOCATE, &mut want) == 0 }
}

/// If it fails: what it says.
fn hdiutil(args: &[&str]) -> Result<String, String> {
    let out = Command::new("hdiutil").args(args).output().unwrap();
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    let why = String::from_utf8_lossy(&out.stderr);
    Err(format!("hdiutil {args:?}: {why}"))
}

impl SmallDisk {
    /// A disk of `mib` MiB, whose contents are in `dir`. Finder does not show it.
    pub fn new(dir: &Path, name: &str, mib: u32) -> SmallDisk {
        let place = tempfile::Builder::new()
            .prefix("locktight-disk-")
            .tempdir_in("/private/tmp")
            .unwrap();
        let d = SmallDisk {
            image: dir
                .canonicalize()
                .unwrap()
                .join(format!("{name}.sparseimage")),
            at: place.path().join(name),
            _place: place,
        };
        std::fs::create_dir(&d.at).unwrap();
        let (size, image) = (format!("{mib}m"), d.image.to_str().unwrap());
        hdiutil(&[
            "create", "-size", &size, "-fs", "APFS", "-volname", "LT test", "-type", "SPARSE",
            "-layout", "NONE", image,
        ])
        .unwrap();
        d.plug();
        d
    }

    pub fn path(&self) -> &Path {
        &self.at
    }

    pub fn plugged(&self) -> bool {
        let dev = |p: &Path| p.metadata().map(|m| m.dev()).ok();
        dev(&self.at) != dev(self.at.parent().unwrap())
    }

    pub fn plug(&self) {
        let (image, at) = (self.image.to_str().unwrap(), self.at.to_str().unwrap());
        // It can still be busy with letting go of it.
        for _ in 0..50 {
            if self.plugged() {
                return;
            }
            let how = [
                "attach",
                image,
                "-nobrowse",
                "-noautoopen",
                "-mountpoint",
                at,
            ];
            if let Err(e) = hdiutil(&how) {
                eprintln!("{e}");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        panic!("the test disk cannot be connected");
    }

    /// Pull it out, whatever uses it.
    pub fn unplug(&self) {
        let mut r = Ok(String::new());
        if self.plugged() {
            r = hdiutil(&["detach", self.at.to_str().unwrap(), "-force"]);
        }
        // On a busy Mac the folder can be gone while macOS still holds the image.
        let since = Instant::now();
        while let Some(disk) = self.device() {
            assert!(
                since.elapsed() < Duration::from_secs(60),
                "the test disk stays: {r:?}"
            );
            r = hdiutil(&["detach", &disk, "-force"]);
            if r.is_err() {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    /// The disk that macOS has made of the image, mounted or not.
    fn device(&self) -> Option<String> {
        let mut mine = false;
        for line in hdiutil(&["info"]).unwrap().lines() {
            if let Some(image) = line.strip_prefix("image-path") {
                mine = Path::new(image.trim_start_matches([' ', ':']).trim_end()) == self.image;
            } else if mine && line.starts_with("/dev/disk") {
                return line.split_whitespace().next().map(str::to_owned);
            }
        }
        None
    }

    fn fillers(&self) -> [PathBuf; 2] {
        ["something big", "something else"].map(|n| self.at.join(n))
    }

    /// Another program fills the disk, except for about `left` bytes.
    pub fn fill(&self, left: u64) {
        let [big, rest] = self.fillers();
        const KEEP: u64 = 16 << 20;
        let big = File::create(big).unwrap();
        let mut piece = 256 << 20;
        while piece >= KEEP {
            let more = self.room().saturating_sub(left + KEEP);
            if more < KEEP {
                break;
            }
            if !reserve(&big, more.min(piece)) {
                piece /= 2;
            }
        }
        File::create(rest).unwrap();
        self.top_up(left);
    }

    /// Fill what a full disk has given back since then. macOS does that a moment later.
    pub fn top_up(&self, left: u64) {
        let [_, rest] = self.fillers();
        let mut f = File::options().append(true).open(rest).unwrap();
        let data = vec![0x55; 1 << 20];
        let mut piece = data.len();
        while piece >= 4096 {
            let more = self.room().saturating_sub(left) as usize;
            if more < 4096 {
                return;
            }
            let mut r = f.write_all(&data[..more.min(piece)]);
            // The disk says how much is left only after that.
            if r.is_ok() && more < 16 << 20 {
                r = f.sync_all();
            }
            // The last MiB is taken in small pieces.
            if r.is_err() {
                piece /= 2;
            }
        }
    }

    /// There is room again.
    pub fn make_room(&self) {
        for f in self.fillers() {
            let gone = (0..50).any(|_| match std::fs::remove_file(&f) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    std::thread::sleep(Duration::from_millis(20));
                    false
                }
                _ => true,
            });
            assert!(gone, "a full disk does not let go of a file");
        }
    }

    /// How much room there is.
    pub fn room(&self) -> u64 {
        let c = std::ffi::CString::new(self.at.to_str().unwrap()).unwrap();
        // SAFETY: statvfs only writes into the struct it is given.
        unsafe {
            let mut st: libc::statvfs = std::mem::zeroed();
            assert_eq!(libc::statvfs(c.as_ptr(), &mut st), 0);
            st.f_bavail as u64 * st.f_frsize
        }
    }
}

impl Drop for SmallDisk {
    fn drop(&mut self) {
        self.unplug();
    }
}
