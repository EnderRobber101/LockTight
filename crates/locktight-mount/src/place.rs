//! One LockTight mount per folder, and one per vault, at any time.
//!
//! Before anything is mounted (or a leftover mount is removed), the mount process takes an
//! exclusive `flock` for the folder, and keeps it until it has unmounted. The kernel releases it
//! when the process ends, however it ends. So a mount found at a folder whose lock is free has
//! no process behind it any more, and only then is it removed.
//!
//! The lock files are in the user's private cache folder, not in LockTight's own folder: the
//! folder is shared by every vault and every `--home`.

use locktight_core::write_gate::try_lock;
use locktight_core::{Error, Result};
use sha2::{Digest, Sha256};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

/// Held while a vault is mounted at a folder.
#[derive(Debug)]
pub(crate) struct Place {
    _folder: std::fs::File,
    _vault: std::fs::File,
}

/// `~/Library/Caches`' private sibling that macOS gives each user (`getconf
/// DARWIN_USER_CACHE_DIR`), whatever the environment says.
fn user_cache_dir() -> Result<PathBuf> {
    let mut buf = [0u8; 1024];
    // SAFETY: writes at most `buf.len()` bytes, NUL included, and returns the length it needs.
    let n = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_CACHE_DIR,
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if n == 0 || n > buf.len() {
        return Err(Error::Io(std::io::Error::last_os_error()));
    }
    Ok(PathBuf::from(
        String::from_utf8_lossy(&buf[..n - 1]).into_owned(),
    ))
}

/// Take the vault in `vault_dir` alone: nothing can mount it while the file is open.
pub(crate) fn lock_vault(vault_dir: &Path) -> Result<std::fs::File> {
    try_lock(&vault_dir.join("mount.lock"))?.ok_or_else(|| {
        Error::Invalid("this vault is already mounted, or is being mounted right now".into())
    })
}

/// Take the folder `at` (its parent already resolved) for the vault in `vault_dir`, or say what
/// has it.
pub(crate) fn take(at: &Path, vault_dir: &Path) -> Result<Place> {
    let dir = user_cache_dir()?.join("locktight-mounts");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    // Two spellings of one folder are the same folder on an ordinary Mac disk.
    let key = Sha256::digest(at.to_string_lossy().to_lowercase().as_bytes());
    let vault = lock_vault(vault_dir)?;
    let folder = try_lock(&dir.join(format!("{}.lock", hex::encode(key))))?.ok_or_else(|| {
        Error::Invalid(format!(
            "another vault is open at {}. Lock it first, or choose another folder",
            at.display()
        ))
    })?;
    Ok(Place {
        _folder: folder,
        _vault: vault,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_and_a_vault_are_taken_once() {
        let t = tempfile::tempdir().unwrap();
        let dir = |n: &str| {
            let p = t.path().join(n);
            std::fs::create_dir(&p).unwrap();
            p
        };
        let (a, b) = (dir("vault-a"), dir("vault-b"));
        let at = t.path().join("Mount");
        let held = take(&at, &a).unwrap();
        // Another vault at the same folder, spelled another way too; the same vault elsewhere.
        for (p, v) in [
            (at.clone(), &b),
            (t.path().join("MOUNT"), &b),
            (t.path().join("Other"), &a),
        ] {
            assert!(take(&p, v).is_err(), "{}", p.display());
        }
        // A refused try keeps nothing.
        let other = take(&t.path().join("Other"), &b).unwrap();
        drop(other);
        drop(held);
        take(&at, &b).unwrap();
    }

    /// A program that is just being started has a copy of the locks for a moment. The next mount
    /// waits for that.
    #[test]
    fn a_vault_can_be_mounted_right_after_it_was_unmounted() {
        let t = tempfile::tempdir().unwrap();
        let at = t.path().join("Mount");
        let copy = take(&at, t.path()).unwrap();
        let program = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(5));
            drop(copy);
        });
        take(&at, t.path()).unwrap();
        program.join().unwrap();
    }
}
