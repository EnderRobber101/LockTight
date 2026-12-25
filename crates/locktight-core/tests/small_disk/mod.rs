//! A small disk of its own for a test. It can be filled up and pulled out, as a real one can.
#![allow(dead_code)]

use std::fs::File;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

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

fn hdiutil(args: &[&str]) -> bool {
    let out = Command::new("hdiutil").args(args).output().unwrap();
    let ok = out.status.success();
    if !ok && args[0] != "detach" {
        eprintln!("hdiutil {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }
    ok
}

impl SmallDisk {
    /// A disk of `mib` MiB, whose contents are in `dir`. Finder does not show it.
    pub fn new(dir: &Path, name: &str, mib: u32) -> SmallDisk {
        let place = tempfile::Builder::new()
            .prefix("locktight-disk-")
            .tempdir_in("/private/tmp")
            .unwrap();
        let d = SmallDisk {
            image: dir.join(format!("{name}.sparseimage")),
            at: place.path().join(name),
            _place: place,
        };
        std::fs::create_dir(&d.at).unwrap();
        let (size, image) = (format!("{mib}m"), d.image.to_str().unwrap());
        assert!(hdiutil(&[
            "create", "-size", &size, "-fs", "APFS", "-volname", "LT test", "-type", "SPARSE",
            "-layout", "NONE", "-quiet", image,
        ]));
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
            if self.plugged()
                || hdiutil(&[
                    "attach",
                    image,
                    "-nobrowse",
                    "-noautoopen",
                    "-quiet",
                    "-mountpoint",
                    at,
                ])
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("the test disk cannot be connected");
    }

    /// Pull it out, whatever uses it.
    pub fn unplug(&self) {
        for _ in 0..50 {
            if !self.plugged() {
                return;
            }
            if !hdiutil(&["detach", self.at.to_str().unwrap(), "-force", "-quiet"]) {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        panic!("the test disk cannot be disconnected");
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
        let mut f = File::create(rest).unwrap();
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
