//! LockTight's own places on this Mac: its working files, the folder that a vault or a backup on a
//! disk keeps its files in, and vaults that are open in Finder.
//!
//! An upload or a backup of a folder around them, such as the home folder, passes over them. It
//! would take in every cache, and download a whole vault to store it once more.

use crate::backup::target::DirId;
use crate::consts::APP_NAME;
use std::ffi::{CStr, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

pub(crate) const WORK: &str = "LockTight keeps its own working files there";
pub(crate) const STORE: &str = "this vault's encrypted files are kept there";
pub(crate) const OPEN: &str =
    "it is a vault that is open in Finder, so its files are in a vault already";

/// An entry of the kernel's mount table.
#[derive(Clone, Debug)]
pub struct Mounted {
    /// The folder that it is at.
    pub on: PathBuf,
    /// Filesystem type, source and id.
    pub ty: String,
    pub from: String,
    pub fsid: [i32; 2],
}

/// Everything that is mounted, the newest last. Reads no file on any of them, so a dead server
/// cannot make it hang. An error means that nobody knows, not that nothing is there.
pub fn mounts() -> std::io::Result<Vec<Mounted>> {
    let mut buf: Vec<libc::statfs> = Vec::new();
    loop {
        // SAFETY: getfsstat with a null buffer returns the count; the second call fills at most
        // as many entries as the buffer has room for. MNT_NOWAIT never blocks on a filesystem.
        let n = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
        if n <= 0 {
            return Err(std::io::Error::last_os_error());
        }
        buf.reserve(n as usize + 8);
        let size = (buf.capacity() * std::mem::size_of::<libc::statfs>()) as libc::c_int;
        let got = unsafe { libc::getfsstat(buf.as_mut_ptr(), size, libc::MNT_NOWAIT) };
        if got <= 0 {
            return Err(std::io::Error::last_os_error());
        }
        if (got as usize) < buf.capacity() {
            // SAFETY: the kernel filled that many.
            unsafe { buf.set_len(got as usize) };
            break;
        }
        // Full: more may have been mounted in between.
        buf = Vec::with_capacity(buf.capacity() * 2);
    }
    // SAFETY: the kernel ends each of these with a NUL.
    let text = |s: &[libc::c_char]| unsafe { CStr::from_ptr(s.as_ptr()) }.to_bytes().to_vec();
    let string = |s: &[libc::c_char]| String::from_utf8_lossy(&text(s)).into_owned();
    Ok(buf
        .iter()
        .map(|f| Mounted {
            on: PathBuf::from(OsStr::from_bytes(&text(&f.f_mntonname))),
            ty: string(&f.f_fstypename),
            from: string(&f.f_mntfromname),
            // SAFETY: `fsid_t` is two 32-bit integers, without padding.
            fsid: unsafe { std::mem::transmute::<libc::fsid_t, [i32; 2]>(f.f_fsid) },
        })
        .collect())
}

impl Mounted {
    /// A vault that is open in Finder: NFS mounted from `LockTight:/…` (the named mount), or from
    /// 127.0.0.1 with a 64-hex-digit export (the `mount_nfs` fallback and older versions).
    pub fn is_ours(&self) -> bool {
        let named = self.from.strip_prefix(APP_NAME);
        let named = named.and_then(|r| r.strip_prefix(":/"));
        let by_number = self.from.strip_prefix("127.0.0.1:/");
        self.ty == "nfs"
            && (named.is_some_and(|v| !v.is_empty())
                || by_number
                    .is_some_and(|e| e.len() == 64 && e.bytes().all(|b| b.is_ascii_hexdigit())))
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct OwnPlaces {
    /// Its working files: file lists, caches, unfinished uploads.
    pub work: Option<DirId>,
    /// The LockTight folder of a vault or backup on a disk.
    pub store: Option<DirId>,
    /// Open vaults, by path: one whose program was ended does not answer, and even looking at it
    /// would take minutes.
    open: Vec<PathBuf>,
}

impl OwnPlaces {
    pub fn new(work: Option<&Path>, store: Option<&Path>) -> OwnPlaces {
        let all = mounts().unwrap_or_default().into_iter();
        OwnPlaces {
            work: work.and_then(DirId::of),
            store: store.and_then(DirId::of),
            open: all.filter(Mounted::is_ours).map(|m| m.on).collect(),
        }
    }

    /// The open vaults below `folder`, as a walk that starts there names them.
    pub fn open_in(&self, folder: &Path) -> Vec<PathBuf> {
        if self.open.is_empty() {
            return Vec::new();
        }
        let Ok(real) = folder.canonicalize() else {
            return Vec::new();
        };
        // The home folder has two paths.
        let real = match real.strip_prefix("/System/Volumes/Data") {
            Ok(rest) => Path::new("/").join(rest),
            Err(_) => real,
        };
        let below = |on: &PathBuf| {
            let rest = on.strip_prefix(&real).ok()?;
            (!rest.as_os_str().is_empty()).then(|| folder.join(rest))
        };
        self.open.iter().filter_map(below).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_vaults_are_found_below_a_folder() {
        let t = tempfile::tempdir().unwrap();
        let real = t.path().canonicalize().unwrap();
        for d in ["home/Vault", "home/x", "other"] {
            std::fs::create_dir_all(real.join(d)).unwrap();
        }
        std::os::unix::fs::symlink(real.join("home"), real.join("link")).unwrap();
        let own = OwnPlaces {
            open: vec![real.join("home/Vault"), real.join("other")],
            ..Default::default()
        };
        assert_eq!(own.open_in(&real).len(), 2);
        assert_eq!(own.open_in(&real.join("home")), [real.join("home/Vault")]);
        assert_eq!(own.open_in(&real.join("link")), [real.join("link/Vault")]);
        let odd = real.join("other/../home");
        assert_eq!(own.open_in(&odd), [odd.join("Vault")]);
        // Chosen itself.
        assert!(own.open_in(&real.join("home/Vault")).is_empty());
        assert!(own.open_in(&real.join("home/x")).is_empty());
        assert!(own.open_in(&real.join("home/Vau")).is_empty());
        // The other path of the same folder.
        let data = Path::new("/System/Volumes/Data").join(real.strip_prefix("/").unwrap());
        if data.is_dir() {
            assert_eq!(own.open_in(&data.join("home")), [data.join("home/Vault")]);
        }
    }

    #[test]
    fn the_mount_table() {
        let all = mounts().unwrap();
        assert!(
            all.iter()
                .any(|m| m.on == Path::new("/") && !m.ty.is_empty())
        );
        let m = |ty: &str, from: &str| Mounted {
            on: "/x".into(),
            ty: ty.into(),
            from: from.into(),
            fsid: [0, 0],
        };
        let hex = "ab".repeat(32);
        assert!(m("nfs", &format!("127.0.0.1:/{hex}")).is_ours());
        assert!(!m("smbfs", &format!("127.0.0.1:/{hex}")).is_ours());
        assert!(!m("nfs", "server.lan:/export").is_ours());
        assert!(!m("nfs", "127.0.0.1:/short").is_ours());
        assert!(m("nfs", "LockTight:/LockTight").is_ours());
        assert!(!m("smbfs", "LockTight:/LockTight").is_ours());
        assert!(!m("nfs", "LockTight:/").is_ours());
        assert!(!m("nfs", "OtherApp:/LockTight").is_ours());
    }
}
