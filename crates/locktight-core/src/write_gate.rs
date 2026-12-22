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
        let path = vault_dir.join(Self::FILE);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)?;
        // SAFETY: flock on a file descriptor we own.
        let r = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if r != 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
                return Err(Error::Busy(
                    "the app, the Finder mount or a Terminal command".into(),
                ));
            }
            return Err(Error::Io(e));
        }
        Ok(WriteGate { _file: file })
    }

    /// Whether some process holds the gate right now (for status displays).
    pub fn is_held(vault_dir: &Path) -> bool {
        match Self::try_acquire(vault_dir) {
            Ok(_) => false,
            Err(Error::Busy(_)) => true,
            Err(_) => false,
        }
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
