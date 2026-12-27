//! What this Mac knows of a vault without its keys, for a vault whose storage may be gone for good.
//!
//! Delete Vault begins in storage, so it cannot remove a vault whose disk was lost, whose Google
//! account does not exist any more, or that another Mac has deleted. Such a vault can only be taken
//! off this Mac. That is right as long as its files are gone or out of reach. Whoever removes one
//! that still has files needs its 24 recovery words to get back in.
//!
//! Nobody has to know the passphrase for that. What this Mac has written down about the vault is
//! enough to find its files, except those that another Mac has uploaded since ([`Found::Unsure`]).

use crate::backend::{DynBackend, ObjectInfo, RetryPolicy, list_whole};
use crate::catalog::Catalog;
use crate::control_files::{LISTED, Listed, SIGNED_COPY};
use crate::format::Geometry;
use crate::home::load;
use crate::kit::{KIT_RECORD, KitRecord};
use crate::local_blob::LocalBlob;
use crate::names::{ObjectName, config_name};
use crate::vault::{LocalState, SETTINGS_FILE, Vault};
use crate::vaultfile::VaultConfig;
use crate::{Error, Result};
use std::collections::HashSet;
use std::path::Path;

/// What [`Known::look`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    /// Files of the vault are there.
    Files,
    /// The place has no files at all.
    Nothing,
    /// There are files, and none that this Mac knows as the vault's. With the vault's keys it is
    /// certain: see [`Vault::has_files_in`].
    Unsure,
}

/// This Mac's record of a vault.
pub struct Known {
    /// The file list. `None` if it is lost or damaged; whoever has the keys can mend it
    /// ([`Vault::open_here`]).
    pub list: Option<Catalog>,
    pub geometry: Option<Geometry>,
    /// The blob whose contents are all in `tail.bin`.
    pub tail: Option<[u8; 16]>,
    /// The name of the settings file that belongs to the recovery words.
    settings: Option<String>,
    /// The names of all its settings files, and the ids of its other files.
    names: HashSet<String>,
    ids: HashSet<String>,
}

impl Known {
    /// Read what is in the vault's folder on this Mac.
    pub fn read(vault_dir: &Path) -> Result<Known> {
        let state = LocalState::load(vault_dir);
        let config: Option<VaultConfig> = load(&vault_dir.join(SETTINGS_FILE)).ok();
        let settings = config.as_ref().map(|c| config_name(&c.recovery_public));
        let mut known = Known {
            list: list_in(vault_dir, &state)?,
            geometry: config.map(|c| c.geometry),
            tail: None,
            names: state.old_configs.iter().cloned().collect(),
            ids: HashSet::new(),
            settings,
        };
        known.names.extend(known.settings.clone());
        if let Some(list) = &known.list {
            let _one_moment = list.one_moment()?;
            let of = |key: &str| list.meta_get(key).ok().flatten().unwrap_or_default();
            if let Ok(kits) = serde_json::from_str::<KitRecord>(&of(KIT_RECORD)) {
                known.names.extend(kits.names);
            }
            if let Ok(l) = serde_json::from_str::<Listed>(&of(LISTED)) {
                known.names.insert(config_name(&l.config.recovery_public));
            }
            let ids = list.in_use()?;
            known.ids.extend(ids.used.into_iter().chain(ids.queued));
            if let (Some(t), Some(g)) = (list.active_tail()?, known.geometry) {
                let used = g.capacity().saturating_sub(t.padding_bytes);
                let sum = state.tail_sum(&t.blob_id, used);
                known.tail = sum
                    .and_then(|s| LocalBlob::open(&vault_dir.join("tail.bin"), used, s))
                    .map(|_| t.blob_id);
            }
        }
        Ok(known)
    }

    /// Whether storage has files of this vault.
    pub async fn look(&self, storage: &DynBackend, retry: &RetryPolicy) -> Result<Found> {
        if let Some(n) = &self.settings {
            storage.look_for(n);
        }
        let ours = |o: &ObjectInfo| self.ids.contains(&o.id) || self.names.contains(&o.name);
        let there = list_whole(storage, retry, |l| l.iter().any(ours)).await?;
        Ok(match there.iter().any(ours) {
            true => Found::Files,
            false if there.is_empty() => Found::Nothing,
            false => Found::Unsure,
        })
    }
}

/// The list, unless it is damaged, missing, or empty although one was published.
fn list_in(vault_dir: &Path, state: &LocalState) -> Result<Option<Catalog>> {
    let path = vault_dir.join(crate::control_files::LIST);
    if !path.exists() {
        return Ok(None); // opening it would make one
    }
    let list = match Catalog::open(&path) {
        Ok(l) => l,
        // A damaged number can look like the format of a newer LockTight.
        Err(e) if e.is_catalog_damage() || matches!(e, Error::NewerVersion(_)) => {
            tracing::warn!("this Mac's file list cannot be read: {e}");
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let version = list.meta_get("snapshot_version").ok().flatten();
    let version: u64 = version.and_then(|v| v.parse().ok()).unwrap_or(0);
    let published = state.high_water > 0 || vault_dir.join(SIGNED_COPY).exists();
    Ok((version > 0 || !published).then_some(list))
}

impl Vault {
    /// Whether any file of this vault is in `storage`, whatever this Mac knew of it before.
    pub async fn has_files_in(&self, storage: &DynBackend) -> Result<bool> {
        storage.look_for(&config_name(&self.config.recovery_public));
        let ours = |l: &[ObjectInfo]| {
            any_left(&self.decode(l)) || self.kits_among(l).is_ok_and(|k| !k.is_empty())
        };
        let there = list_whole(storage, &self.settings.retry, ours).await?;
        Ok(any_left(&self.decode(&there)) || !self.kits_among(&there)?.is_empty())
    }
}

/// Whether anything of a vault is among its files. The lock is not: a Mac that wants to upload
/// makes one before it finds that everything else is gone.
pub(crate) fn any_left(files: &[(ObjectName, ObjectInfo)]) -> bool {
    files.iter().any(|(name, _)| *name != ObjectName::Lock)
}
