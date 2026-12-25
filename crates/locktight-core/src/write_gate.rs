//! One writer at a time on this Mac.
//!
//! Every operation that changes a vault (upload, commit of Finder changes, delete, move, Clean
//! Up, repair, resume, takeover, destroy) first takes an exclusive `flock` on
//! `vaults/<id>/write.lock`. The app, the Finder mount process and the `locktight` command all
//! go through [`crate::vault::Vault`], so they share this gate. It is taken before anything is
//! written to the storage provider (the Drive lease included), so a second operation fails
//! before it writes anything.
//!
//! The gate covers one Mac only. Between Macs, the designated writer recorded in the signed
//! catalog (see `Vault::writer_status`) and the Drive lease keep a second Mac out.

use crate::error::{Error, Result};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// Held while an operation may change the vault. Dropping it releases the lock (the kernel also
/// releases it if the process dies).
#[derive(Debug)]
pub struct WriteGate {
    _file: std::fs::File,
}

impl WriteGate {
    pub const FILE: &'static str = "write.lock";

    /// Take the gate, or fail at once with [`Error::Busy`] if another process (or another
    /// handle in this process) holds it.
    pub fn try_acquire(vault_dir: &Path) -> Result<WriteGate> {
        match try_lock(&vault_dir.join(Self::FILE))? {
            Some(file) => Ok(WriteGate { _file: file }),
            None => Err(Error::Busy(
                "the app, the Finder mount or a Terminal command".into(),
            )),
        }
    }

    /// Whether some process holds the gate right now (for status displays).
    pub fn is_held(vault_dir: &Path) -> bool {
        matches!(lock_now(&vault_dir.join(Self::FILE)), Ok(None))
    }
}

/// Lock the file `path` for as long as the result lives. `None`: somebody else has it.
///
/// A program that starts another one shares its open files with it for a moment, so a lock can
/// outlast its holder by a little. That is waited for.
pub(crate) fn try_lock(path: &Path) -> Result<Option<std::fs::File>> {
    for _ in 0..5 {
        if let Some(f) = lock_now(path)? {
            return Ok(Some(f));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    lock_now(path)
}

fn lock_now(path: &Path) -> Result<Option<std::fs::File>> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    // SAFETY: flock on a file descriptor we own.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(Some(file));
    }
    let e = std::io::Error::last_os_error();
    match e.raw_os_error() {
        Some(libc::EWOULDBLOCK) => Ok(None),
        _ => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_holder_is_refused_until_the_first_lets_go() {
        let d = tempfile::tempdir().unwrap();
        let a = WriteGate::try_acquire(d.path()).unwrap();
        assert!(matches!(
            WriteGate::try_acquire(d.path()),
            Err(Error::Busy(_))
        ));
        assert!(WriteGate::is_held(d.path()));
        drop(a);
        assert!(!WriteGate::is_held(d.path()));
        let _b = WriteGate::try_acquire(d.path()).unwrap();
    }

    #[test]
    fn refuses_a_symlinked_lock_file() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("elsewhere"), b"x").unwrap();
        std::os::unix::fs::symlink(d.path().join("elsewhere"), d.path().join(WriteGate::FILE))
            .unwrap();
        assert!(WriteGate::try_acquire(d.path()).is_err());
    }
}
