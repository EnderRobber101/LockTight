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
        Ok(Home { root })
    }

    /// `$LOCKTIGHT_HOME`, else `~/Library/Application Support/LockTight`.
    pub fn default_location() -> PathBuf {
        if let Ok(p) = std::env::var("LOCKTIGHT_HOME") {
            return PathBuf::from(p);
        }
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        Path::new(&home).join("Library/Application Support").join(APP_NAME)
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
        write_atomic(&self.root.join("config.json"), &serde_json::to_vec_pretty(c)?)
    }

    pub fn register_vault(&self, vault_id: &[u8; 16], backend: BackendSpec, created_at: i64) -> Result<()> {
        let mut c = self.load_config()?;
        let id = hex::encode(vault_id);
        c.vaults.insert(id.clone(), VaultEntry { backend, created_at });
        if c.default_vault.is_none() {
            c.default_vault = Some(id);
        }
        self.save_config(&c)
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
                Error::NotFound("no vault configured; run `locktight init` or `locktight recover`".into())
            })?,
        };
        let entry = c.vaults.get(&id).cloned().ok_or_else(|| Error::NotFound(format!("vault {id}")))?;
        let bytes: [u8; 16] =
            hex::decode(&id).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| Error::Invalid(id.clone()))?;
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

pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension(format!(
        "{}tmp",
        path.extension().map(|e| format!("{}.", e.to_string_lossy())).unwrap_or_default()
    ));
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}
