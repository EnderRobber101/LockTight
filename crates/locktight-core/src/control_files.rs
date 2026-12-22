//! The two small files on storage that the blob and parity checks do not cover: the vault
//! config sealed to the recovery kit, and the newest catalog snapshot. A new or replacement Mac
//! needs both to recover, while this Mac works from its own copies and would never notice damage
//! to them. `verify`, `check` and `repair` use this module to look at them and, when this Mac
//! has good copies, to upload fresh ones.
//!
//! The sealed config can only be opened with the recovery words, so this Mac compares it with
//! the SHA-512 it recorded when it uploaded the config (`init`, `repair`) or downloaded and
//! opened it (`recover`). The snapshot is checked by decrypting it and verifying its signature.

use crate::backend::{ObjectKind, retry};
use crate::catalog::now_unix;
use crate::crypto::sha512;
use crate::error::{Error, Result};
use crate::names::config_name;
use crate::snapshot::{decode_snapshot, encode_snapshot};
use crate::vault::Vault;
use bytes::Bytes;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlProblem {
    ConfigMissing,
    ConfigDamaged,
    SnapshotMissing(u64),
    SnapshotDamaged(u64, String),
}

impl std::fmt::Display for ControlProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ControlProblem::ConfigMissing => write!(
                f,
                "the vault settings file (sealed to the recovery kit) is missing: a new Mac \
                 could not recover this vault"
            ),
            ControlProblem::ConfigDamaged => write!(
                f,
                "the vault settings file (sealed to the recovery kit) is damaged: a new Mac \
                 could not recover this vault"
            ),
            ControlProblem::SnapshotMissing(v) => write!(
                f,
                "catalog snapshot v{v} is missing: a new Mac could not read the newest catalog"
            ),
            ControlProblem::SnapshotDamaged(v, why) => write!(
                f,
                "catalog snapshot v{v} is damaged ({why}): a new Mac could not read the newest \
                 catalog"
            ),
        }
    }
}

impl Vault {
    /// Download and verify the sealed vault config and the newest catalog snapshot this Mac
    /// uploaded (about 2 MiB). Damage is returned, not raised.
    pub async fn check_control_files(&self) -> Result<Vec<ControlProblem>> {
        let mut out = Vec::new();
        let policy = self.settings.retry;
        let cfg_name = config_name(&self.config.recovery_public);
        let cfg = retry(&policy, "download vault config", || {
            self.backend.get_named(ObjectKind::VaultConfig, &cfg_name)
        })
        .await?;
        match (cfg, &self.state.config_sha512) {
            (None, _) => out.push(ControlProblem::ConfigMissing),
            (Some(b), Some(want)) if hex::encode(sha512(&b)) != *want => {
                out.push(ControlProblem::ConfigDamaged)
            }
            (Some(b), None) if b.len() as u64 != crate::consts::SMALL_OBJECT_SIZE => {
                out.push(ControlProblem::ConfigDamaged)
            }
            _ => {}
        }
        let v = self.state.uploaded_version;
        if v > 0 {
            let name = self.keys.names().snapshot(v);
            let data = retry(&policy, "download catalog", || {
                self.backend.get_named(ObjectKind::Catalog, &name)
            })
            .await?;
            match data {
                None => out.push(ControlProblem::SnapshotMissing(v)),
                Some(data) => {
                    let keys = self.keys.clone();
                    let decoded =
                        tokio::task::spawn_blocking(move || decode_snapshot(&keys, &data))
                            .await
                            .map_err(|e| Error::Backend(e.to_string()))?;
                    match decoded {
                        Err(e) => out.push(ControlProblem::SnapshotDamaged(v, e.to_string())),
                        Ok((info, _)) if info.version != v => {
                            out.push(ControlProblem::SnapshotDamaged(
                                v,
                                format!("it contains version {}", info.version),
                            ))
                        }
                        Ok(_) => {}
                    }
                }
            }
        }
        Ok(out)
    }

    /// Whether this Mac can upload a good copy for `p`.
    pub(crate) fn can_fix_control(&self, p: &ControlProblem) -> std::result::Result<(), String> {
        match p {
            ControlProblem::ConfigMissing | ControlProblem::ConfigDamaged => self
                .config
                .verify(&self.keys)
                .map_err(|e| format!("this Mac's own copy of the settings is not valid: {e}")),
            ControlProblem::SnapshotMissing(v) | ControlProblem::SnapshotDamaged(v, _) => {
                if self.version() == *v {
                    Ok(())
                } else {
                    Err(format!(
                        "this Mac's catalog is v{}, not v{v}; the next change uploads a new \
                         snapshot",
                        self.version()
                    ))
                }
            }
        }
    }

    /// Upload fresh copies for `problems` from this Mac (the lease must be held). Damaged copies
    /// go to the trash first so storage never holds two files with the same name.
    pub(crate) async fn fix_control_files(&mut self, problems: &[ControlProblem]) -> Result<usize> {
        let policy = self.settings.retry;
        let listing = retry(&policy, "list folder", || self.backend.list()).await?;
        let mut fixed = 0;
        for p in problems {
            if self.can_fix_control(p).is_err() {
                continue;
            }
            match p {
                ControlProblem::ConfigMissing | ControlProblem::ConfigDamaged => {
                    let name = config_name(&self.config.recovery_public);
                    for o in listing.iter().filter(|o| o.name == name) {
                        retry(&policy, "trash damaged vault config", || {
                            self.backend.trash(&o.id)
                        })
                        .await?;
                    }
                    let sealed = Bytes::from(self.config.seal_for_drive()?);
                    retry(&policy, "upload vault config", || {
                        self.backend
                            .put_named(ObjectKind::VaultConfig, &name, sealed.clone())
                    })
                    .await?;
                    self.state.config_sha512 = Some(hex::encode(sha512(&sealed)));
                    self.save_state()?;
                }
                ControlProblem::SnapshotMissing(v) | ControlProblem::SnapshotDamaged(v, _) => {
                    let v = *v;
                    let name = self.keys.names().snapshot(v);
                    for o in listing.iter().filter(|o| o.name == name) {
                        retry(&policy, "trash damaged catalog", || {
                            self.backend.trash(&o.id)
                        })
                        .await?;
                    }
                    let sqlite = self.catalog.serialize()?;
                    let keys = self.keys.clone();
                    let parent = v.checked_sub(1).filter(|&p| p > 0);
                    let level = self.settings.zstd_level;
                    let (data, sig) = tokio::task::spawn_blocking(move || {
                        encode_snapshot(&keys, v, parent, now_unix(), &sqlite, level)
                    })
                    .await
                    .map_err(|e| Error::Backend(e.to_string()))??;
                    let data = Bytes::from(data);
                    let id = retry(&policy, "upload catalog", || {
                        self.backend
                            .put_named(ObjectKind::Catalog, &name, data.clone())
                    })
                    .await?;
                    self.catalog.set_snapshot_uploaded(v, &sig, &id)?;
                }
            }
            fixed += 1;
        }
        Ok(fixed)
    }
}
