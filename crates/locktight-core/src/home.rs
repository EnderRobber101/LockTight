//! Local application state: `~/Library/Application Support/LockTight/`.
//!
//! ```text
//! config.json                  registered vaults + default
//! install_id                   random id used as the lease holder name (no hostname leaks)
//! vaults/<vault_id>/
//!     keyfile.json             MK wrapped with Argon2id(passphrase)        (never uploaded)
//!     vault.json               cached copy of the Drive vault config
//!     catalog.db               plaintext SQLite catalog (trusted Mac, FileVault)
//!     tail.bin                 plaintext of the Active Tail blob
//!     state.json               uploaded version, rollback high-water mark, tail checksum
//!     drive_layout.json        cached Drive folder ids
//! drive/oauth_client.json      BYO OAuth client id/secret (refresh token lives in Keychain)
//! ```

use crate::backend::BackendSpec;
use crate::consts::APP_NAME;
use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct Home {
    pub root: PathBuf,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HomeConfig {
    pub default_vault: Option<String>,
    #[serde(default)]
    pub vaults: BTreeMap<String, VaultEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultEntry {
    pub backend: BackendSpec,
    pub created_at: i64,
}

impl Home {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        std::fs::create_dir_all(&root)?;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
        keep_out_of_time_machine(&root);
        Ok(Home { root })
    }

    /// `$LOCKTIGHT_HOME`, else `~/Library/Application Support/LockTight`.
    pub fn default_location() -> PathBuf {
        if let Ok(p) = std::env::var("LOCKTIGHT_HOME") {
            return PathBuf::from(p);
        }
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        Path::new(&home)
            .join("Library/Application Support")
            .join(APP_NAME)
    }

    pub fn vault_dir(&self, vault_id: &[u8; 16]) -> PathBuf {
        self.root.join("vaults").join(hex::encode(vault_id))
    }

    pub fn drive_dir(&self) -> PathBuf {
        self.root.join("drive")
    }

    pub fn load_config(&self) -> Result<HomeConfig> {
        match std::fs::read(self.root.join("config.json")) {
            Ok(b) => Ok(serde_json::from_slice(&b)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HomeConfig::default()),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save_config(&self, c: &HomeConfig) -> Result<()> {
        write_atomic(
            &self.root.join("config.json"),
            &serde_json::to_vec_pretty(c)?,
        )
    }

    pub fn register_vault(
        &self,
        vault_id: &[u8; 16],
        backend: BackendSpec,
        created_at: i64,
    ) -> Result<()> {
        let mut c = self.load_config()?;
        let id = hex::encode(vault_id);
        c.vaults.insert(
            id.clone(),
            VaultEntry {
                backend,
                created_at,
            },
        );
        if c.default_vault.is_none() {
            c.default_vault = Some(id);
        }
        self.save_config(&c)
    }

    /// Removes a vault from this Mac: its entry in `config.json` and its local state folder.
    /// If it was the default, another vault (if any) becomes the default.
    pub fn forget_vault(&self, vault_id: &[u8; 16]) -> Result<()> {
        let mut c = self.load_config()?;
        let id = hex::encode(vault_id);
        c.vaults.remove(&id);
        if c.default_vault.as_deref() == Some(id.as_str()) {
            c.default_vault = c.vaults.keys().next().cloned();
        }
        self.save_config(&c)?;
        match std::fs::remove_dir_all(self.vault_dir(vault_id)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Resolve a vault selector (full id, unique prefix, or the default).
    pub fn select_vault(&self, selector: Option<&str>) -> Result<([u8; 16], VaultEntry)> {
        let c = self.load_config()?;
        let id = match selector {
            Some(s) => {
                let matches: Vec<&String> = c.vaults.keys().filter(|k| k.starts_with(s)).collect();
                match matches.len() {
                    1 => matches[0].clone(),
                    0 => return Err(Error::NotFound(format!("no vault matching '{s}'"))),
                    _ => return Err(Error::Invalid(format!("'{s}' matches several vaults"))),
                }
            }
            None => c.default_vault.clone().ok_or_else(|| {
                Error::NotFound(
                    "no vault configured; run `locktight init` or `locktight recover`".into(),
                )
            })?,
        };
        let entry = c
            .vaults
            .get(&id)
            .cloned()
            .ok_or_else(|| Error::NotFound(format!("vault {id}")))?;
        let bytes: [u8; 16] = hex::decode(&id)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| Error::Invalid(id.clone()))?;
        Ok((bytes, entry))
    }

    pub fn install_id(&self) -> Result<String> {
        let p = self.root.join("install_id");
        if let Ok(s) = std::fs::read_to_string(&p) {
            return Ok(s.trim().to_string());
        }
        let id = hex::encode(crate::crypto::random_array::<12>());
        write_atomic(&p, id.as_bytes())?;
        Ok(id)
    }
}

/// Tell Time Machine to skip a file or folder, as `tmutil addexclusion` does. The LockTight
/// folder holds file names and Finder changes that are not uploaded yet, all readable, and a
/// Time Machine disk may not be encrypted. Everything in it can be made again from Drive with
/// the recovery kit, except changes that were never uploaded.
pub fn keep_out_of_time_machine(path: &Path) {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt;
        // The property list for the string "com.apple.backupd".
        const VALUE: &[u8] = b"bplist00_\x10\x11com.apple.backupd\x08\
            \0\0\0\0\0\0\x01\x01\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x1c";
        const NAME: &std::ffi::CStr = c"com.apple.metadata:com_apple_backup_excludeItem";
        let Ok(p) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
            return;
        };
        // SAFETY: NUL-terminated strings and a valid buffer. Best effort: a disk without
        // extended attributes is not one Time Machine copies.
        unsafe {
            libc::setxattr(
                p.as_ptr(),
                NAME.as_ptr(),
                VALUE.as_ptr().cast(),
                VALUE.len(),
                0,
                0,
            );
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = path;
}

pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension(format!(
        "{}tmp",
        path.extension()
            .map(|e| format!("{}.", e.to_string_lossy()))
            .unwrap_or_default()
    ));
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    if let Some(d) = path.parent() {
        keep_names(d);
    }
    Ok(())
}

/// Files that were just made, renamed or replaced in `dir` keep their names through a power cut.
/// Not every disk can be asked for that (a network folder cannot), and then there is no more to do.
pub fn keep_names(dir: &Path) {
    if let Err(e) = std::fs::File::open(dir).and_then(|d| d.sync_all()) {
        tracing::debug!("cannot flush the names in {}: {e}", dir.display());
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn time_machine_skips_the_locktight_folder() {
        let d = tempfile::tempdir().unwrap();
        let excluded = |p: &Path| {
            let o = std::process::Command::new("/usr/bin/tmutil")
                .arg("isexcluded")
                .arg(p)
                .output()
                .unwrap();
            String::from_utf8_lossy(&o.stdout).contains("[Excluded]")
        };
        let plain = d.path().join("plain");
        std::fs::create_dir(&plain).unwrap();
        // Temporary folders are excluded as a whole on some systems; then this says nothing.
        if excluded(&plain) {
            return;
        }
        let home = Home::new(d.path().join("home")).unwrap();
        assert!(excluded(&home.root));
    }
}
