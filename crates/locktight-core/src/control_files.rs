//! The two small files on storage that the blob and parity checks do not cover: the vault
//! config sealed to the recovery kit, and the newest catalog snapshot. A new or replacement Mac
//! needs both to recover, while this Mac works from its own copies and would never notice damage
//! to them. `verify`, `check` and `repair` use this module to look at them and, when this Mac
//! has good copies, to upload fresh ones.
//!
//! The sealed config can only be opened with the recovery words, so this Mac compares it with
//! the SHA-512 it recorded when it uploaded the config (`init`, `repair`) or downloaded and
//! opened it (`recover`). The snapshot is checked by decrypting it and verifying its signature.
//!
//! A damaged file is only retired once its replacement is safe. The replacement is created next
//! to it as an object of its own (storage allows two with one name), read back by its own id, and
//! only then does the damaged one, again by its id, go to the trash. Nothing else needs to be
//! remembered: whoever reads these files tries every copy and uses one that verifies, so an
//! interruption at any point leaves the vault recoverable, and the next check sees what is left
//! to do. The sealed config cannot be verified without the words, so the SHA-512 of its
//! replacement is noted before the upload.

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
    /// A good copy is there, and so are this many damaged ones (what they are, how many).
    DamagedCopies(ControlFile, usize),
}

/// One of the two files.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlFile {
    Config,
    Snapshot(u64),
}

impl std::fmt::Display for ControlFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ControlFile::Config => {
                write!(f, "vault settings file (sealed to the recovery kit)")
            }
            ControlFile::Snapshot(v) => write!(f, "catalog snapshot v{v}"),
        }
    }
}

impl ControlProblem {
    pub fn file(&self) -> ControlFile {
        match self {
            ControlProblem::ConfigMissing | ControlProblem::ConfigDamaged => ControlFile::Config,
            ControlProblem::SnapshotMissing(v) | ControlProblem::SnapshotDamaged(v, _) => {
                ControlFile::Snapshot(*v)
            }
            ControlProblem::DamagedCopies(f, _) => *f,
        }
    }
}

/// The copies of one control file on storage, by object id.
#[derive(Default)]
pub(crate) struct Copies {
    good: Vec<String>,
    /// With what is wrong with each.
    pub(crate) bad: Vec<(String, String)>,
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
            ControlProblem::DamagedCopies(file, n) => write!(
                f,
                "the {file} is fine, but {n} damaged older cop{} of it {} still there",
                if *n == 1 { "y" } else { "ies" },
                if *n == 1 { "is" } else { "are" }
            ),
        }
    }
}

impl Vault {
    /// Download and verify the sealed vault config and the newest catalog snapshot this Mac
    /// uploaded (about 2 MiB). Damage is returned, not raised.
    pub async fn check_control_files(&self) -> Result<Vec<ControlProblem>> {
        let mut out = Vec::new();
        let c = self.config_copies().await?;
        match (c.good.is_empty(), c.bad.len()) {
            (true, 0) => out.push(ControlProblem::ConfigMissing),
            (true, _) => out.push(ControlProblem::ConfigDamaged),
            (false, 0) => {}
            (false, n) => out.push(ControlProblem::DamagedCopies(ControlFile::Config, n)),
        }
        let v = self.state.uploaded_version;
        if v > 0 {
            let c = self.snapshot_copies(v).await?;
            match (c.good.is_empty(), c.bad.first()) {
                (true, None) => out.push(ControlProblem::SnapshotMissing(v)),
                (true, Some((_, why))) => out.push(ControlProblem::SnapshotDamaged(v, why.clone())),
                (false, None) => {}
                (false, Some(_)) => out.push(ControlProblem::DamagedCopies(
                    ControlFile::Snapshot(v),
                    c.bad.len(),
                )),
            }
        }
        Ok(out)
    }

    /// Look at every copy of the sealed config. A failure to read storage is an error, never a
    /// verdict.
    async fn config_copies(&self) -> Result<Copies> {
        let name = config_name(&self.config.recovery_public);
        let found = retry(&self.settings.retry, "download vault config", || {
            self.backend.get_copies(ObjectKind::VaultConfig, &name)
        })
        .await?;
        let known = [&self.state.config_sha512, &self.state.config_replacement];
        let mut out = Copies::default();
        for (id, b) in found {
            let good = if self.state.config_sha512.is_some() {
                known.contains(&&Some(hex::encode(sha512(&b))))
            } else {
                // From before the SHA-512 was recorded: only its size can be judged.
                b.len() as u64 == crate::consts::SMALL_OBJECT_SIZE
            };
            if good {
                out.good.push(id);
            } else {
                out.bad
                    .push((id, "it is not what this Mac uploaded".into()));
            }
        }
        Ok(out)
    }

    /// Look at every copy of catalog snapshot `v`: decrypt it and verify its signature.
    pub(crate) async fn snapshot_copies(&self, v: u64) -> Result<Copies> {
        let name = self.keys.names().snapshot(v);
        let found = retry(&self.settings.retry, "download catalog", || {
            self.backend.get_copies(ObjectKind::Catalog, &name)
        })
        .await?;
        let mut out = Copies::default();
        for (id, data) in found {
            let keys = self.keys.clone();
            let decoded = tokio::task::spawn_blocking(move || decode_snapshot(&keys, &data))
                .await
                .map_err(|e| Error::Backend(e.to_string()))?;
            match decoded {
                Ok((info, _)) if info.version == v => out.good.push(id),
                Ok((info, _)) => out
                    .bad
                    .push((id, format!("it contains version {}", info.version))),
                // Not damage: this LockTight is too old to judge it.
                Err(e @ Error::NewerVersion(_)) => return Err(e),
                Err(e) => out.bad.push((id, e.to_string())),
            }
        }
        Ok(out)
    }

    /// Whether this Mac can upload a good copy for `p`.
    pub(crate) fn can_fix_control(&self, p: &ControlProblem) -> std::result::Result<(), String> {
        match p {
            ControlProblem::DamagedCopies(..) => Ok(()),
            ControlProblem::ConfigMissing | ControlProblem::ConfigDamaged => self
                .config
                .verify(&self.keys)
                .map_err(|e| format!("this Mac's own copy of the settings is not valid: {e}")),
            ControlProblem::SnapshotMissing(v) | ControlProblem::SnapshotDamaged(v, _) => {
                if self.version() == *v || self.signed_copy(*v).is_some() {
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

    /// Upload fresh copies for `problems` from this Mac (the lease must be held), then retire
    /// the damaged ones. Can be run again after an interruption at any point.
    pub(crate) async fn fix_control_files(&mut self, problems: &[ControlProblem]) -> Result<usize> {
        let mut fixed = 0;
        for p in problems {
            if self.can_fix_control(p).is_err() {
                continue;
            }
            let damaged = match p.file() {
                ControlFile::Config => {
                    let found = self.config_copies().await?;
                    if found.good.is_empty() {
                        let name = config_name(&self.config.recovery_public);
                        let sealed = Bytes::from(self.config.seal_for_drive()?);
                        // Noted first, so that the copy is recognised if this is cut off.
                        self.state.config_replacement = Some(hex::encode(sha512(&sealed)));
                        self.save_state()?;
                        self.add_copy(ObjectKind::VaultConfig, &name, sealed)
                            .await?;
                    }
                    if let Some(sha) = self.state.config_replacement.take() {
                        // The good copy may also be the one from before (nothing was uploaded).
                        if self.settle_config(&sha).await? {
                            self.state.config_sha512 = Some(sha);
                        }
                        self.save_state()?;
                    }
                    found.bad
                }
                ControlFile::Snapshot(v) => {
                    let found = self.snapshot_copies(v).await?;
                    if found.good.is_empty() {
                        let (data, sig) = match self.signed_copy(v) {
                            Some(c) => (c.data, c.signature),
                            None => self.sign_catalog(v).await?,
                        };
                        let name = self.keys.names().snapshot(v);
                        let id = self.add_copy(ObjectKind::Catalog, &name, data).await?;
                        self.catalog.set_snapshot_uploaded(v, &sig, &id)?;
                    }
                    found.bad
                }
            };
            self.retire_copies(&damaged).await?;
            fixed += 1;
        }
        Ok(fixed)
    }

    /// Whether storage holds the config with this SHA-512.
    async fn settle_config(&self, sha: &str) -> Result<bool> {
        let name = config_name(&self.config.recovery_public);
        let found = retry(&self.settings.retry, "download vault config", || {
            self.backend.get_copies(ObjectKind::VaultConfig, &name)
        })
        .await?;
        Ok(found.iter().any(|(_, b)| hex::encode(sha512(b)) == sha))
    }

    /// The current catalog as snapshot `v`: encrypted, signed.
    pub(crate) async fn sign_catalog(&mut self, v: u64) -> Result<(Bytes, Vec<u8>)> {
        let sqlite = self.catalog.serialize()?;
        let keys = self.keys.clone();
        let parent = v.checked_sub(1).filter(|&p| p > 0);
        let level = self.settings.zstd_level;
        let (data, sig) = tokio::task::spawn_blocking(move || {
            encode_snapshot(&keys, v, parent, now_unix(), &sqlite, level)
        })
        .await
        .map_err(|e| Error::Backend(e.to_string()))??;
        Ok((Bytes::from(data), sig))
    }

    /// Create an object of its own next to any with this name, and read it back by its id. One
    /// that does not read back as sent goes to the trash; what was there before stays.
    pub(crate) async fn add_copy(
        &self,
        kind: ObjectKind,
        name: &str,
        data: Bytes,
    ) -> Result<String> {
        if let Some(l) = &self.lease {
            l.confirm().await?;
        }
        let policy = self.settings.retry;
        let id = retry(&policy, "upload", || {
            self.backend.create_named(kind, name, data.clone())
        })
        .await?;
        let back = retry(&policy, "read back the upload", || {
            self.backend.read_range(&id, 0, data.len() as u64)
        })
        .await?;
        if back != data {
            let _ = self.backend.trash(&id).await;
            return Err(Error::Integrity(
                "the uploaded copy does not read back as sent; the file that was there before \
                 was not changed"
                    .into(),
            ));
        }
        Ok(id)
    }

    /// Move copies found damaged to the trash, by their ids.
    pub(crate) async fn retire_copies(&self, bad: &[(String, String)]) -> Result<()> {
        for (id, _) in bad {
            retry(
                &self.settings.retry,
                "move a damaged copy to the trash",
                || self.backend.trash(id),
            )
            .await?;
        }
        Ok(())
    }

    // ---------------------------------------------- the file list as this Mac last published it

    /// Keep the signed snapshot just published (or adopted) on this Mac, exactly as it is on
    /// storage. If storage loses its copy, this one is put back, byte for byte.
    pub(crate) fn keep_signed(&mut self, version: u64, data: &[u8]) {
        match crate::home::write_atomic(&self.dir.join(SIGNED_COPY), data) {
            Ok(()) => self.state.signed_copy = Some(version),
            // What is on storage is what counts; without this copy, recovery signs a new one.
            Err(e) => tracing::warn!("keeping a copy of the published file list: {e}"),
        }
    }

    /// The kept snapshot, if it is version `v` and verifies.
    pub(crate) fn signed_copy(&self, v: u64) -> Option<SignedCopy> {
        let data = std::fs::read(self.dir.join(SIGNED_COPY)).ok()?;
        let (info, sqlite) = decode_snapshot(&self.keys, &data).ok()?;
        if info.version != v || crate::catalog::Catalog::check_bytes(&sqlite).is_err() {
            return None;
        }
        Some(SignedCopy {
            data: data.into(),
            signature: info.signature,
            created_at: info.created_at,
            sqlite,
        })
    }
}

/// The encrypted, signed file list this Mac last published or adopted.
pub(crate) const SIGNED_COPY: &str = "snapshot.last";

pub(crate) struct SignedCopy {
    pub(crate) data: Bytes,
    pub(crate) signature: Vec<u8>,
    pub(crate) created_at: i64,
    pub(crate) sqlite: Vec<u8>,
}
