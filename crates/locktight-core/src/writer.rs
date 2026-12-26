//! Who may change a vault, and finishing work that an interruption left behind.
//!
//! * **One designated writer.** The signed catalog records the install id of the one Mac that
//!   may change the vault (`meta.writer`). A Mac that joins with the recovery kit starts
//!   read-only. Making it the writer ([`Vault::take_over_writer`]) needs the other Mac to have
//!   stopped (its lease must have expired, and the person confirms it), and publishes a catalog
//!   that names the new writer; the old Mac then refuses to write the next time it syncs.
//! * **Resume Upload.** Opening and syncing never write to the storage provider. A catalog this
//!   Mac committed but never published, and objects queued for deletion, wait until the person
//!   reviews them ([`Vault::plan_resume`]) and confirms ([`Vault::execute_resume`]).
//! * **Catalog recovery.** If the newest catalog snapshot is missing from storage, ordinary
//!   rollback checks stop every write. [`Vault::plan_catalog_recovery`] offers to publish this
//!   Mac's last verified copy instead, after showing its version and date and checking what
//!   storage holds.

use crate::backend::DynBackend;
use crate::catalog::{Catalog, NodeType, ROOT_ID};
use crate::crypto::{SecretKey32, sha512};
use crate::error::{Error, Result};
use crate::home::Home;
use crate::lease::current_holder;
use crate::names::ObjectName;
use crate::preflight::{ChangeSet, FileChange, Overwrite, Rename};
use crate::vault::{Settings, SyncOutcome, Vault};
use crate::write_gate::WriteGate;
use serde::Serialize;
use std::collections::HashMap;

/// Catalog meta key naming the designated writer's install id.
pub const WRITER_META: &str = "writer";

/// A short token over the parts of a preview, sent back to run exactly that preview.
pub(crate) fn token_of(parts: &[&[u8]]) -> u64 {
    let mut buf = Vec::new();
    for p in parts {
        buf.extend_from_slice(&(p.len() as u64).to_le_bytes());
        buf.extend_from_slice(p);
    }
    let h = sha512(&buf);
    u64::from_le_bytes(h[..8].try_into().unwrap())
}

#[derive(Clone, Debug, Serialize)]
pub struct WriterStatus {
    /// This Mac may change the vault.
    pub this_mac_writes: bool,
    /// The catalog names a writer (vaults made before writers were recorded have none).
    pub writer_recorded: bool,
    /// This Mac joined with the recovery kit and has not been made the writer.
    pub new_install: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct TakeoverPlan {
    pub this_mac_writes: bool,
    pub writer_recorded: bool,
    /// Another install holds the lease until this time (Unix seconds): it is working now.
    pub other_busy_until: Option<i64>,
    pub version: u64,
    pub token: u64,
}

/// Work an interruption left on this Mac, from local state only (no storage requests).
#[derive(Clone, Debug, Default, Serialize)]
pub struct PendingWork {
    /// A catalog version committed here but never published.
    pub publish_version: Option<u64>,
    /// Objects queued for deletion after a published catalog dropped them.
    pub cleanup_objects: usize,
    /// A repair was interrupted; `repair` finishes or undoes it.
    pub repair_interrupted: bool,
}

impl PendingWork {
    pub fn is_empty(&self) -> bool {
        self.publish_version.is_none() && self.cleanup_objects == 0 && !self.repair_interrupted
    }
}

/// What Resume Upload will publish and remove.
#[derive(Clone, Debug, Serialize)]
pub struct ResumePlan {
    /// The local catalog version that will be published, if one is pending.
    pub publish_version: Option<u64>,
    /// The newest version on storage now.
    pub remote_version: u64,
    /// File changes the pending catalog makes, compared with the one on storage.
    pub changes: ChangeSet,
    /// Objects that will be deleted (replaced data, parity and tails dropped by the catalog).
    pub removals: usize,
    pub removal_bytes: u64,
    pub token: u64,
}

impl ResumePlan {
    pub fn is_empty(&self) -> bool {
        self.publish_version.is_none() && self.removals == 0
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ResumeReport {
    pub published: Option<u64>,
    pub removed: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct CatalogRecoveryPlan {
    /// This Mac's catalog: version and when it was made (Unix seconds).
    pub local_version: u64,
    pub local_created: Option<i64>,
    /// Catalog versions storage holds now (newest last).
    pub remote_versions: Vec<u64>,
    /// Storage holds version `local_version` but it does not open (damaged).
    pub remote_copy_damaged: bool,
    /// The copy to publish is the signed file itself, kept when this Mac last published or
    /// adopted it. Otherwise it is this Mac's working catalog, which is signed again.
    pub signed_copy: bool,
    /// Blobs the local catalog uses that storage does not hold (repair them afterwards), the
    /// files that need them, and how many parity files are missing.
    pub missing_blobs: usize,
    pub affected_files: Vec<String>,
    pub missing_parity: usize,
    /// Whether publishing this Mac's copy is allowed, and if not, why.
    pub allowed: bool,
    pub reason: String,
    pub token: u64,
}

impl Vault {
    /// Refuse unless this Mac is the vault's designated writer. A vault from before writers were
    /// recorded is claimed by the first Mac that changes it, unless that Mac only just joined
    /// with the recovery kit.
    pub(crate) fn check_writer(&mut self) -> Result<()> {
        match self.catalog.meta_get(WRITER_META)? {
            Some(w) if w == self.holder() => Ok(()),
            Some(_) => Err(Error::ReadOnly(
                "another Mac is this vault's writer. Stop LockTight on that Mac, then make this \
                 Mac the writer (Account & Security, or `locktight writer take-over`)"
                    .into(),
            )),
            None if self.state.new_install => Err(Error::ReadOnly(
                "this Mac joined with the recovery kit and starts read-only. Stop LockTight on \
                 the other Mac, then make this Mac the writer (Account & Security, or \
                 `locktight writer take-over`)"
                    .into(),
            )),
            None => {
                self.claim_writer = true;
                Ok(())
            }
        }
    }

    /// Refuse a Mac that only reads before it asks for the lease. Having that, even for a moment,
    /// would keep the writer from its work. A newer file list may say that this Mac writes after
    /// all, so it looks before it refuses.
    pub(crate) async fn refuse_reader(&mut self) -> Result<()> {
        if matches!(self.check_writer(), Err(Error::ReadOnly(_))) {
            if let Err(e) = self.sync_down(false).await {
                tracing::debug!("who writes, by the list on this Mac: {e}");
            }
            self.check_writer()?;
        }
        Ok(())
    }

    pub fn writer_status(&self) -> Result<WriterStatus> {
        let w = self.catalog.meta_get(WRITER_META)?;
        Ok(WriterStatus {
            this_mac_writes: match &w {
                Some(w) => *w == self.holder(),
                None => !self.state.new_install,
            },
            writer_recorded: w.is_some(),
            new_install: self.state.new_install,
        })
    }

    /// Preview making this Mac the writer (reads storage, changes nothing).
    pub async fn plan_takeover(&mut self) -> Result<TakeoverPlan> {
        self.sync_down(false).await?;
        let st = self.writer_status()?;
        let (codec, s) = (self.lock_codec(), &self.settings);
        let other_busy_until = current_holder(&self.backend, &codec, s.lease_secs, &s.retry)
            .await?
            .filter(|(h, _)| *h != self.holder())
            .map(|(_, until)| until);
        let version = self.version();
        let token = self.takeover_token()?;
        Ok(TakeoverPlan {
            this_mac_writes: st.this_mac_writes && st.writer_recorded,
            writer_recorded: st.writer_recorded,
            other_busy_until,
            version,
            token,
        })
    }

    fn takeover_token(&self) -> Result<u64> {
        let cid = self.commit_id()?.unwrap_or_default();
        let w = self.catalog.meta_get(WRITER_META)?.unwrap_or_default();
        Ok(token_of(&[
            b"takeover",
            &self.version().to_le_bytes(),
            cid.as_bytes(),
            w.as_bytes(),
        ]))
    }

    /// Make this Mac the vault's writer. `other_mac_stopped` is the person's confirmation that
    /// LockTight on the previous writer has stopped; the lease must also be free (no other install
    /// working now). Publishes a catalog naming this Mac; the old writer turns read-only when it
    /// next syncs.
    pub async fn take_over_writer(&mut self, token: u64, other_mac_stopped: bool) -> Result<u64> {
        if !other_mac_stopped {
            return Err(Error::Invalid(
                "confirm that LockTight has stopped on the other Mac first".into(),
            ));
        }
        // No `--force-unlock` here: a live lease means the other Mac is still working.
        let force = std::mem::replace(&mut self.settings.force_unlock, false);
        let r = self.look_and_lock().await;
        self.settings.force_unlock = force;
        if let Err(e) = r {
            let _ = self.release().await;
            return Err(match e {
                Error::Locked(why) => {
                    Error::Locked(format!("{why}. Stop LockTight on that Mac first"))
                }
                e => e,
            });
        }
        let r = async {
            if let SyncOutcome::LocalAheadReadOnly(v) = self.sync_down(false).await? {
                return Err(self.unfinished_upload(v));
            }
            if self.takeover_token()? != token {
                return Err(Error::Stale(
                    "the vault changed since the preview; review the takeover again".into(),
                ));
            }
            if self.catalog.meta_get(WRITER_META)?.as_deref() == Some(self.holder().as_str()) {
                return Ok(self.version());
            }
            self.claim_writer = true;
            self.txn_begin()?;
            let v = self.txn_commit()?;
            self.upload_snapshot().await?;
            self.state.new_install = false;
            self.save_state()?;
            Ok(v)
        }
        .await;
        let rel = self.release().await;
        let v = r?;
        rel?;
        Ok(v)
    }

    /// Work an interruption left behind, from local state only. While another program on this Mac
    /// changes the vault, what is not finished is its work.
    pub fn pending_work(&self) -> Result<PendingWork> {
        if !self.has_gate() && WriteGate::is_held(&self.dir) {
            return Ok(PendingWork::default());
        }
        let publish_version =
            (self.version() > self.state.uploaded_version).then(|| self.version());
        // Another Mac's list is that Mac's to finish.
        let mine = self.writer_status()?.this_mac_writes;
        let cleanup_objects = if publish_version.is_some() || !mine {
            0
        } else {
            self.catalog.pending_deletes()?.len()
                + self
                    .catalog
                    .blobs_in_state(crate::catalog::BlobState::PendingGc)?
                    .len()
        };
        Ok(PendingWork {
            publish_version,
            cleanup_objects,
            repair_interrupted: crate::repair::journal_exists(&self.dir),
        })
    }

    /// Preview Resume Upload: what the unpublished catalog changes compared with storage, and
    /// what will be deleted. Reads storage; changes nothing there.
    pub async fn plan_resume(&mut self) -> Result<ResumePlan> {
        // Read-only: adopts another Mac's newer catalog if there is one (which discards ours).
        self.sync_down(false).await?;
        let remote = self.remote_versions().await?;
        let r = remote.last().copied().unwrap_or(0);
        let l = self.version();
        let publish_version = (l > self.state.uploaded_version).then_some(l);
        let mut changes = ChangeSet::new("resume an unfinished upload");
        if publish_version.is_some() {
            let old = self.list_before(l, &remote).await?;
            diff_catalogs(old.as_ref(), &self.catalog, &mut changes)?;
            let there = match r {
                0 => "storage has none".to_string(),
                _ if r == l => "what arrived of it is damaged".to_string(),
                _ => format!("storage has v{r}"),
            };
            changes
                .notes
                .push(format!("publishes catalog v{l} from this Mac ({there})"));
        }
        let mut ids: Vec<String> = Vec::new();
        let mut removal_bytes = 0u64;
        for id in self.catalog.pending_deletes()? {
            ids.push(id);
        }
        for b in self
            .catalog
            .blobs_in_state(crate::catalog::BlobState::PendingGc)?
        {
            removal_bytes += self.geometry.blob_size;
            ids.push(b.drive_file_id);
        }
        ids.sort();
        if !ids.is_empty() {
            changes.notes.push(format!(
                "{} replaced object(s) are deleted from storage afterwards",
                ids.len()
            ));
        }
        let cid = self.commit_id()?.unwrap_or_default();
        let joined = ids.join(",");
        let token = token_of(&[
            b"resume",
            &l.to_le_bytes(),
            &r.to_le_bytes(),
            cid.as_bytes(),
            joined.as_bytes(),
        ]);
        Ok(ResumePlan {
            publish_version,
            remote_version: r,
            changes,
            removals: ids.len(),
            removal_bytes,
            token,
        })
    }

    /// The newest file list before `l` that storage has, to show what `l` changes. This Mac kept a
    /// copy of the last one it published. One that is damaged there and not kept here is skipped.
    async fn list_before(&self, l: u64, remote: &[u64]) -> Result<Option<Catalog>> {
        for v in remote.iter().rev().filter(|v| **v < l) {
            let list = match self.signed_copy(*v) {
                Some(c) => Ok(c.sqlite),
                None => self.download_snapshot(*v).await,
            };
            match list {
                Err(Error::Integrity(why)) => tracing::warn!("the file list before v{l}: {why}"),
                list => return Catalog::from_serialized(&list?).map(Some),
            }
        }
        Ok(None)
    }

    /// Finish what [`Vault::plan_resume`] showed: publish the pending catalog and delete the
    /// queued objects. Refuses with [`Error::Stale`] (writing nothing to the vault) if anything
    /// differs from the preview.
    pub async fn execute_resume(&mut self, token: u64) -> Result<ResumeReport> {
        let _awake = crate::power::stay_awake();
        if let Err(e) = self.begin_write_checked(true).await {
            let _ = self.release().await;
            return Err(e);
        }
        let r = async {
            let plan = self.plan_resume().await?;
            if plan.token != token {
                return Err(Error::Stale(
                    "the vault changed since the preview; review Resume Upload again".into(),
                ));
            }
            let mut rep = ResumeReport::default();
            if let Some(v) = plan.publish_version {
                self.upload_snapshot().await?; // also deletes the queued objects
                rep.published = Some(v);
            } else {
                // As in the upload that was cut off: first the second copy of the list.
                self.second_list_again().await;
                self.process_pending_gc().await?;
            }
            rep.removed = plan.removals;
            Ok(rep)
        }
        .await;
        let rel = self.release().await;
        let rep = r?;
        rel?;
        Ok(rep)
    }

    /// Preview putting this Mac's catalog back because storage lost (or damaged) the current one.
    /// It goes back as the version it is: every other Mac already knows it by that number.
    ///
    /// Only what was read and does not verify counts as damaged. If storage cannot be read, this
    /// fails and says so.
    pub async fn plan_catalog_recovery(&mut self) -> Result<CatalogRecoveryPlan> {
        self.mend_list()?;
        let damage = self.catalog.damage()?;
        // The last version storage is known to have had from this Mac's point of view.
        let l = match damage {
            None => self.version(),
            Some(_) => self.state.uploaded_version,
        };
        let remote = self.remote_versions().await?;
        let newest = remote.last().copied().unwrap_or(0);
        let mut remote_copy_damaged = false;
        if newest == l && l > 0 {
            remote_copy_damaged = match self.fetch_snapshot(l).await {
                Ok(_) => false,
                Err(Error::Integrity(_)) => true,
                Err(e) => return Err(e),
            };
        }
        let signed = self.signed_copy(l);
        let signed_catalog = match &signed {
            Some(c) => Some(Catalog::from_serialized(&c.sqlite)?),
            None => None,
        };
        let same_commit = match (&damage, &signed_catalog) {
            (None, Some(c)) => c.meta_get("commit_id")? == self.catalog.meta_get("commit_id")?,
            _ => true,
        };
        let c = signed_catalog.as_ref().unwrap_or(&self.catalog);
        let refused = match &damage {
            Some(why) if signed.is_none() => Some(format!(
                "this Mac's catalog does not pass its own check ({why}), and there is no signed \
                 copy of it"
            )),
            _ if l == 0 => Some("this Mac has no catalog for the vault".to_string()),
            _ if newest > l => Some(format!(
                "storage holds a newer catalog (v{newest}); an ordinary sync uses it"
            )),
            _ if self.state.uploaded_version < l => Some(format!(
                "catalog v{l} on this Mac was never published; use Resume Upload instead"
            )),
            _ if l < self.state.high_water => Some(format!(
                "this Mac has seen catalog v{} but holds only v{l}",
                self.state.high_water
            )),
            _ if newest == l && !remote_copy_damaged => {
                Some(format!("storage's catalog v{l} is present and opens"))
            }
            _ if !same_commit => Some(format!(
                "this Mac's working catalog and its signed copy of v{l} are not the same; \
                 nothing was changed"
            )),
            _ => None,
        };
        let (mut missing_blobs, mut missing_parity) = (Vec::new(), Vec::new());
        let mut affected = std::collections::BTreeSet::new();
        // A catalog that does not pass its check is not worth asking.
        if damage.is_none() || signed.is_some() {
            let mut stored = std::collections::HashSet::new();
            let mut parity = std::collections::HashSet::new();
            let names = self.keys.names();
            let there = self.list_against(c).await?;
            for o in &there.objects {
                match names.decode(&o.name) {
                    Some(ObjectName::Blob(id)) => stored.insert(id),
                    Some(ObjectName::Parity(id)) => parity.insert(id),
                    _ => false,
                };
            }
            for b in c.blobs()? {
                if b.state != crate::catalog::BlobState::PendingGc
                    && !stored.contains(&b.blob_id)
                    && !there.is_newer(&b.drive_file_id)
                {
                    missing_blobs.push(b.blob_id);
                    affected.extend(crate::repair::files_in_blob(c, &b.blob_id)?);
                }
            }
            for p in c.all_parity()? {
                if !parity.contains(&p.object_id) && !there.is_newer(&p.drive_file_id) {
                    missing_parity.push(p.object_id);
                }
            }
            missing_blobs.sort_unstable();
            missing_parity.sort_unstable();
        }
        let local_created = match &signed {
            Some(c) => Some(c.created_at),
            None => self.catalog.snapshot_created_at(l).unwrap_or(None),
        };
        let cid = c.meta_get("commit_id").ok().flatten().unwrap_or_default();
        let versions: Vec<u8> = remote.iter().flat_map(|v| v.to_le_bytes()).collect();
        // Everything that is shown, by name: as many missing objects are not the same objects.
        let files: Vec<&str> = affected.iter().map(String::as_str).collect();
        let token = token_of(&[
            b"catalog-recovery",
            &l.to_le_bytes(),
            cid.as_bytes(),
            &versions,
            &[remote_copy_damaged as u8, signed.is_some() as u8],
            missing_blobs.as_flattened(),
            missing_parity.as_flattened(),
            files.join("\0").as_bytes(),
        ]);
        let reason = refused.clone().unwrap_or_else(|| {
            format!(
                "storage {} catalog v{l}; {}",
                if remote_copy_damaged {
                    "holds a damaged"
                } else {
                    "is missing"
                },
                if signed.is_some() {
                    "this Mac kept the signed file as it was published and can put it back"
                } else {
                    "this Mac's own catalog passes its check and can be signed and published again"
                }
            )
        });
        Ok(CatalogRecoveryPlan {
            local_version: l,
            local_created,
            remote_versions: remote,
            remote_copy_damaged,
            signed_copy: signed.is_some(),
            missing_blobs: missing_blobs.len(),
            affected_files: affected.into_iter().collect(),
            missing_parity: missing_parity.len(),
            allowed: refused.is_none(),
            reason,
            token,
        })
    }

    /// Put this Mac's catalog back as [`Vault::plan_catalog_recovery`] showed. Storage, the plan
    /// and the writer are checked again under the lock. The copy is created next to a damaged
    /// one and read back before that one goes to the trash. Nothing else is cleaned up. Ordinary
    /// rollback checks stay in place for every other operation.
    pub async fn recover_catalog_from_local(&mut self, token: u64) -> Result<u64> {
        if let Err(e) = self.acquire_lease().await {
            let _ = self.release().await;
            return Err(e);
        }
        let r = async {
            let plan = self.plan_catalog_recovery().await?;
            if plan.token != token {
                return Err(Error::Stale(
                    "storage changed since the preview; review Restore File List again".into(),
                ));
            }
            if !plan.allowed {
                return Err(Error::Invalid(plan.reason));
            }
            let v = plan.local_version;
            if self.signed_copy(v).is_some() != plan.signed_copy {
                return Err(Error::Stale(
                    "this Mac's copy changed since the preview; review Restore File List again"
                        .into(),
                ));
            }
            self.check_writer()?;
            self.claim_writer = false;
            let damaged = self.snapshot_copies(v).await?.bad;
            self.put_list_back(v).await?;
            self.state.uploaded_version = v;
            self.state.high_water = self.state.high_water.max(v);
            self.save_state()?;
            self.retire_copies(&damaged).await?;
            Ok(v)
        }
        .await;
        let rel = self.release().await;
        let v = r?;
        rel?;
        Ok(v)
    }
}

/// What unlocks this Mac's key file.
pub enum UnlockWith<'a> {
    Passphrase(&'a [u8]),
    QuickKey(&'a SecretKey32),
}

/// A vault that an ordinary unlock refuses, because storage lost the catalog this Mac published.
/// It is opened from this Mac's files alone, and can do nothing but put that catalog back.
pub struct CatalogRecovery(Vault);

impl CatalogRecovery {
    pub fn open(
        home: &Home,
        vault_id: [u8; 16],
        backend: DynBackend,
        key: UnlockWith<'_>,
        settings: Settings,
    ) -> Result<Self> {
        Vault::open_for_recovery(home, vault_id, backend, key, settings).map(Self)
    }

    /// See [`Vault::plan_catalog_recovery`].
    pub async fn plan(&mut self) -> Result<CatalogRecoveryPlan> {
        self.0.plan_catalog_recovery().await
    }

    /// See [`Vault::recover_catalog_from_local`].
    pub async fn publish(&mut self, token: u64) -> Result<u64> {
        self.0.recover_catalog_from_local(token).await
    }
}

/// File changes from `old` (None: an empty vault) to `new`, by node id.
pub fn diff_catalogs(old: Option<&Catalog>, new: &Catalog, out: &mut ChangeSet) -> Result<()> {
    let live = |c: &Catalog| -> Result<HashMap<i64, (String, crate::catalog::NodeRow)>> {
        Ok(c.subtree(ROOT_ID, false)?
            .into_iter()
            .filter(|(_, n)| n.node_type != NodeType::Dir && n.deleted_at.is_none())
            .map(|(p, n)| (n.node_id, (p, n)))
            .collect())
    };
    let before = match old {
        Some(c) => live(c)?,
        None => HashMap::new(),
    };
    let after = live(new)?;
    let hex = |s: &Option<Vec<u8>>| s.as_ref().map(hex::encode);
    let mut ids: Vec<&i64> = after.keys().collect();
    ids.sort();
    for id in ids {
        let (p, n) = &after[id];
        match before.get(id) {
            None => out.added.push(FileChange {
                path: p.clone(),
                size: n.size_bytes,
                sha512: hex(&n.sha512),
            }),
            Some((op, o)) => {
                if op != p {
                    out.renamed.push(Rename {
                        from: op.clone(),
                        to: p.clone(),
                    });
                }
                if o.sha512 != n.sha512 || o.size_bytes != n.size_bytes {
                    out.overwritten.push(Overwrite {
                        path: p.clone(),
                        old_size: o.size_bytes,
                        new_size: n.size_bytes,
                        old_sha512: hex(&o.sha512),
                        new_sha512: hex(&n.sha512),
                    });
                }
            }
        }
    }
    let mut gone: Vec<_> = before
        .iter()
        .filter(|(id, _)| !after.contains_key(id))
        .collect();
    gone.sort_by_key(|(id, _)| **id);
    for (_, (p, o)) in gone {
        out.deleted.push(FileChange {
            path: p.clone(),
            size: o.size_bytes,
            sha512: hex(&o.sha512),
        });
    }
    Ok(())
}
