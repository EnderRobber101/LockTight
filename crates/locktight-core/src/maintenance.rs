//! Garbage collection and Optimize/Defrag.
//!
//! * **GC** permanently purges soft-deleted files (optionally only those deleted more than N days
//!   ago), deletes blobs that no longer hold any referenced bytes (no re-upload needed), and
//!   sweeps orphan blobs left behind by interrupted uploads.
//! * **Defrag** picks sealed blobs whose unreferenced share exceeds a threshold (default 20%),
//!   plus the Active Tail, downloads only their referenced bytes, orders them folder by folder
//!   using Locality-First Best-Fit, repacks them into 99–100% full blobs, re-reads every affected
//!   file through the new layout and checks its SHA-512, and only then commits and deletes the old
//!   blobs.

use crate::backend::{ObjectInfo, Stored, retry};
use crate::catalog::*;
use crate::error::{Error, Result};
use crate::format::blob_name;
use crate::local_blob::LocalBlob;
use crate::names::ObjectName;
use crate::packer::{EncodedChunk, PackItem, PackOutput, PackSource, Packer};
use crate::preflight::{BlobChange, ChangeSet, FileChange, fmt_bytes};
use crate::reader::{
    ChunkCallback, ChunkRef, ReadFile, VerifySink, chunks_of, read_files, stream_chunks,
};
use crate::stripes::ParityRemovalCost;
use crate::vault::{Vault, hex_sha};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug)]
pub struct GcPlan {
    pub version: u64,
    pub purge: Vec<i64>,
    pub blobs: Vec<[u8; 16]>,
    pub orphans: Vec<ObjectInfo>,
    /// Other leftovers of this vault that nothing uses, moved to the provider's trash rather
    /// than deleted: second copies under one name, uploads of an unexpected size, file lists
    /// past the retention.
    pub strays: Vec<Stray>,
    /// Files in the folder this vault's keys can't name (other vaults, backups, the user's own
    /// files). Clean Up never touches them; counted so the preview can say so.
    pub foreign: usize,
    pub parity: ParityRemovalCost,
    pub changes: ChangeSet,
}

/// Why a stray is left over, and so how it is checked again before it goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StrayKind {
    /// A second file under the name of a blob or parity file the catalog records with another id.
    Duplicate,
    /// This vault's name for a blob or parity object, unknown to the catalog, and not the size of
    /// a whole upload.
    OddSize,
    /// A file list older than the ones kept.
    OldSnapshot,
}

#[derive(Clone, Debug)]
pub struct Stray {
    pub object: ObjectInfo,
    pub kind: StrayKind,
}

impl Stray {
    pub fn detail(&self) -> &'static str {
        match self.kind {
            StrayKind::Duplicate => {
                "second copy under the same name (Drive allows that); the vault uses the other one"
            }
            StrayKind::OddSize => "leftover of an unexpected size that the vault doesn't use",
            StrayKind::OldSnapshot => "old copy of the file list, past the ones kept",
        }
    }
}

/// What `classify_leftovers` found in the folder.
#[derive(Clone, Debug, Default)]
pub struct Leftovers {
    pub orphans: Vec<ObjectInfo>,
    pub strays: Vec<Stray>,
    pub foreign: usize,
}

#[derive(Clone, Debug, Default)]
pub struct GcReport {
    pub purged_nodes: usize,
    pub blobs_deleted: usize,
    pub orphans_deleted: usize,
    /// Strays moved to the provider's trash.
    pub strays_trashed: usize,
    pub version: u64,
}

#[derive(Clone, Debug)]
pub struct DefragPlan {
    pub version: u64,
    pub sources: Vec<[u8; 16]>,
    /// Sources that hold nothing else once the planned chunks move (deleted afterwards).
    pub freed: Vec<[u8; 16]>,
    /// Chunks to relocate, already in Locality-First Best-Fit order.
    pub chunks: Vec<(i64, ChunkRef)>,
    pub bytes: u64,
    /// What leaving their parity groups costs the freed blobs.
    pub parity: ParityRemovalCost,
    /// How many of the sources are only written again because no parity covers them.
    pub uncovered: usize,
    pub changes: ChangeSet,
}

/// One piece of a file that repacking moves: the file, where in the file it starts, and where in
/// which blobs its bytes are now.
pub type MovedChunk<'a> = (i64, u64, &'a [ExtentRow]);

impl DefragPlan {
    /// Exactly what is read, written and freed, for an approval of it: the blobs that are taken
    /// apart, those that are freed, every chunk with its place and size, and the bytes moved.
    #[allow(clippy::type_complexity)]
    pub fn work(&self) -> (&[[u8; 16]], &[[u8; 16]], Vec<MovedChunk<'_>>, u64) {
        let chunks = self
            .chunks
            .iter()
            .map(|(n, c)| (*n, c.file_offset, c.pieces.as_slice()))
            .collect();
        (&self.sources, &self.freed, chunks, self.bytes)
    }

    /// Whether this is the work that was approved, for no more downloads and uploads.
    fn is_as_approved(&self, approved: &DefragPlan) -> bool {
        self.work() == approved.work()
            && self.parity.download_bytes <= approved.parity.download_bytes
            && self.parity.upload_bytes <= approved.parity.upload_bytes
    }
}

/// What a Clean Up did.
#[derive(Clone, Debug, Default)]
pub struct CleanupReport {
    pub gc: GcReport,
    pub defrag: DefragReport,
    /// The repacking would have been other work than what was approved, so it was not done. It
    /// needs another preview.
    pub repack_left_out: bool,
}

#[derive(Clone, Debug, Default)]
pub struct DefragReport {
    pub chunks_moved: usize,
    pub bytes_moved: u64,
    pub blobs_written: usize,
    pub blobs_freed: usize,
    pub files_verified: usize,
    pub version: u64,
}

/// Order directory groups so that, simulating the fill of fixed-size blobs, each next group is the
/// largest one that still fits whole in the current blob; if none fits, the next folder in path
/// order is placed and split across the boundary.
pub fn best_fit_order(groups: &[(String, u64)], capacity: u64) -> Vec<usize> {
    let mut by_size: BTreeSet<(u64, usize)> =
        groups.iter().enumerate().map(|(i, g)| (g.1, i)).collect();
    let mut by_path: BTreeSet<usize> = (0..groups.len()).collect();
    let mut space = capacity;
    let mut order = Vec::with_capacity(groups.len());
    while let Some(&first) = by_path.iter().next() {
        let pick = by_size
            .range(..=(space, usize::MAX))
            .next_back()
            .map(|&(_, i)| i)
            .unwrap_or(first);
        by_size.remove(&(groups[pick].1, pick));
        by_path.remove(&pick);
        order.push(pick);
        let size = groups[pick].1;
        if size < space {
            space -= size;
        } else {
            let over = size - space;
            space = capacity - over % capacity;
        }
    }
    order
}

impl Vault {
    // ============================================================================ GC

    pub async fn plan_gc(&mut self, older_than_secs: Option<i64>) -> Result<GcPlan> {
        self.plan_gc_with(older_than_secs, false).await
    }

    /// `keep_dead`: leave empty blobs on Drive when taking them out of their parity group would
    /// mean downloading them. They are removed for free once every blob in the group is empty,
    /// or by the next `defrag`. Trades Drive space for no downloads.
    pub async fn plan_gc_with(
        &mut self,
        older_than_secs: Option<i64>,
        keep_dead: bool,
    ) -> Result<GcPlan> {
        // All of them are more than the ones up to now: if this Mac's clock was wrong once, a file
        // can have been deleted at a time that is still to come.
        let cutoff = match older_than_secs.unwrap_or(0) {
            0 => i64::MAX,
            s => now_unix() - s,
        };
        // One listing of the folder for orphans and strays. Only names this vault's own key
        // made (and nothing else in the folder) can be either.
        let there = self.list_stored(false).await?;
        let _one_moment = self.catalog.one_moment()?;
        let purge_nodes = self.catalog.soft_deleted_before(cutoff)?;
        let conn = self.catalog.conn();
        conn.execute_batch("CREATE TEMP TABLE IF NOT EXISTS gc_purge (node_id INTEGER PRIMARY KEY); DELETE FROM gc_purge;")?;
        {
            let mut st = conn.prepare("INSERT OR IGNORE INTO gc_purge (node_id) VALUES (?1)")?;
            for n in &purge_nodes {
                st.execute([n.node_id])?;
            }
        }
        let mut st = conn.prepare(
            "SELECT b.blob_id FROM blobs b WHERE b.state != 'PENDING_GC' AND NOT EXISTS (
                 SELECT 1 FROM extents e WHERE e.blob_id = b.blob_id
                 AND e.node_id NOT IN (SELECT node_id FROM gc_purge))",
        )?;
        let blob_ids: Vec<[u8; 16]> = st
            .query_map([], |r| r.get::<_, Vec<u8>>(0))?
            .filter_map(|r| r.ok().and_then(|v| v.as_slice().try_into().ok()))
            .collect();
        drop(st);
        conn.execute_batch("DELETE FROM gc_purge;")?;

        let mut kept_dead = 0usize;
        let blob_ids = if keep_dead {
            let mut keep = HashSet::new();
            for (stripe_id, leaving) in self.group_by_stripe(&blob_ids)? {
                if leaving.len() < self.catalog.stripe_members(stripe_id)?.len() {
                    keep.extend(leaving.into_iter().map(|(b, _)| b));
                }
            }
            kept_dead = keep.len();
            blob_ids.into_iter().filter(|b| !keep.contains(b)).collect()
        } else {
            blob_ids
        };

        let mut changes = ChangeSet::new("garbage collection");
        if kept_dead > 0 {
            changes.notes.push(format!(
                "{kept_dead} empty blob(s) stay on Drive ({}) so nothing is downloaded; they go once their whole parity group is empty, or with the next defrag",
                fmt_bytes(kept_dead as u64 * self.geometry.blob_size)
            ));
        }
        for n in &purge_nodes {
            let path = self.catalog.path_of(n.node_id)?;
            if n.is_dir() {
                changes.dirs_purged.push(path);
            } else {
                changes.purged.push(FileChange {
                    path,
                    size: n.size_bytes,
                    sha512: hex_sha(&n.sha512),
                });
            }
        }
        for id in &blob_ids {
            let b = self.catalog.blob(id)?.unwrap();
            changes.blobs_deleted.push(BlobChange {
                blob: blob_name(id),
                live_bytes: 0,
                detail: format!(
                    "{} with no remaining referenced data",
                    if b.state == BlobState::ActiveTail {
                        "active tail"
                    } else {
                        "sealed blob"
                    }
                ),
            });
        }
        let found = self.classify_leftovers(&there)?;
        for o in &found.orphans {
            let parity = matches!(
                self.keys.names().decode(&o.name),
                Some(ObjectName::Parity(_))
            );
            changes.blobs_deleted.push(BlobChange {
                blob: o.name.clone(),
                live_bytes: 0,
                detail: if parity {
                    "orphan parity (not in the catalog; left by an interrupted upload)".into()
                } else {
                    "orphan (not in the catalog; left by an interrupted upload)".into()
                },
            });
        }
        for st in &found.strays {
            changes.blobs_deleted.push(BlobChange {
                blob: st.object.name.clone(),
                live_bytes: 0,
                detail: format!("{} (moved to the trash)", st.detail()),
            });
        }
        if found.foreign > 0 {
            changes.notes.push(format!(
                "{} other file(s) in the folder aren't this vault's (another vault, a backup or your own files) and are left alone",
                found.foreign
            ));
        }
        let orphans = found.orphans;
        let strays = found.strays;
        let foreign = found.foreign;
        let parity = self.parity_removal_cost(&blob_ids)?;
        changes.notes.extend(parity.notes());
        let freed = (blob_ids.len() + orphans.len()) as u64 * self.geometry.blob_size
            + strays.iter().map(|s| s.object.size).sum::<u64>()
            + parity.freed_bytes;
        if freed > 0 {
            changes
                .notes
                .push(format!("frees {} of Drive storage", fmt_bytes(freed)));
        }
        if !purge_nodes.is_empty() {
            changes
                .notes
                .push("what is purged can no longer be restored with `undelete`".into());
        }
        Ok(GcPlan {
            version: self.version(),
            purge: purge_nodes.iter().map(|n| n.node_id).collect(),
            blobs: blob_ids,
            orphans,
            strays,
            foreign,
            parity,
            changes,
        })
    }

    /// Sort the folder's files into orphans (whole uploads nothing records: deleted), strays
    /// (other unused leftovers: trashed) and files of others (left alone). Lease, settings and
    /// the recovery-sealed config are never either, nor is anything the catalog records.
    pub(crate) fn classify_leftovers(&self, there: &Stored) -> Result<Leftovers> {
        let _one_moment = self.catalog.one_moment()?;
        let names = self.keys.names();
        let blob_ids: HashMap<[u8; 16], String> = self
            .catalog
            .blobs()?
            .into_iter()
            .map(|b| (b.blob_id, b.drive_file_id))
            .collect();
        let parity_ids: HashMap<[u8; 16], String> = self
            .catalog
            .all_parity()?
            .into_iter()
            .map(|r| (r.object_id, r.drive_file_id))
            .collect();
        let queued: HashSet<String> = self.catalog.pending_deletes()?.into_iter().collect();
        let blob_size = self.geometry.blob_size;
        let version = self.version();
        let keep_from = version.saturating_sub(self.settings.snapshot_retention.max(1) as u64 - 1);
        let cfg = crate::names::config_name(&self.config.recovery_public);
        let mut out = Leftovers::default();
        for o in &there.objects {
            if o.name == cfg {
                continue;
            }
            let Some(name) = names.decode(&o.name) else {
                out.foreign += 1;
                continue;
            };
            if queued.contains(&o.id) {
                continue;
            }
            // Replaced since storage was asked: whoever did that deletes it.
            let replaced = there.was_known(&o.id);
            // A second copy counts only while the copy the catalog records is there too: if it
            // isn't, Check & Repair deals with it and nothing here is touched.
            let duplicate =
                |recorded: &String| recorded != &o.id && there.size_of(recorded).is_some();
            let stray = match name {
                ObjectName::Blob(id) => match blob_ids.get(&id) {
                    Some(rec) if duplicate(rec) => Some(StrayKind::Duplicate),
                    Some(_) => None,
                    None if replaced => None,
                    None if o.size == blob_size => {
                        out.orphans.push(o.clone());
                        None
                    }
                    None => Some(StrayKind::OddSize),
                },
                ObjectName::Parity(id) => match parity_ids.get(&id) {
                    Some(rec) if duplicate(rec) => Some(StrayKind::Duplicate),
                    Some(_) => None,
                    None if replaced => None,
                    None if o.size == blob_size => {
                        out.orphans.push(o.clone());
                        None
                    }
                    None => Some(StrayKind::OddSize),
                },
                ObjectName::Snapshot(v)
                    if v < keep_from && self.state.uploaded_version >= version =>
                {
                    Some(StrayKind::OldSnapshot)
                }
                _ => None,
            };
            if let Some(kind) = stray {
                out.strays.push(Stray {
                    object: o.clone(),
                    kind,
                });
            }
        }
        out.orphans.sort_by(|a, b| a.name.cmp(&b.name));
        out.strays.sort_by(|a, b| a.object.name.cmp(&b.object.name));
        Ok(out)
    }

    pub async fn execute_gc(&mut self, plan: GcPlan) -> Result<GcReport> {
        let _awake = crate::power::stay_awake();
        if plan.changes.is_empty() {
            return Ok(GcReport {
                version: self.version(),
                ..Default::default()
            });
        }
        self.begin_write().await?;
        let r = self.execute_gc_inner(plan).await;
        let rel = self.release().await;
        let rep = r?;
        rel?;
        Ok(rep)
    }

    async fn execute_gc_inner(&mut self, plan: GcPlan) -> Result<GcReport> {
        self.check_plan_version(plan.version)?;
        let mut version = self.version();
        // Blobs that leave a stripe are folded out of its parity first (uploaded under fresh
        // names); the commit below switches to the new parity together with the deletions.
        let leaving = self.members_among(&plan.blobs)?;
        let mut ptxn = None;
        let mut uploaded = Vec::new();
        if !leaving.is_empty() {
            self.progress.set_phase("updating parity");
            let mut t = self.parity_txn()?;
            let r = async {
                self.unfold_members(&mut t, &leaving).await?;
                self.upload_parity(&t).await
            }
            .await;
            match r {
                Ok(u) => uploaded = u,
                Err(e) => {
                    t.discard();
                    return Err(e);
                }
            }
            ptxn = Some(t);
        }
        let mut stripe_ids = HashMap::new();
        if !plan.purge.is_empty() || !plan.blobs.is_empty() {
            self.txn_begin()?;
            let res = (|| -> Result<bool> {
                let tail = self.apply_gc(&plan)?;
                if let Some(t) = &ptxn {
                    stripe_ids = self.apply_parity(t, &uploaded, &[])?;
                }
                Ok(tail)
            })();
            let tail_dropped = match res.and_then(|t| self.txn_commit().map(|v| (t, v))) {
                Ok((t, v)) => {
                    version = v;
                    t
                }
                Err(e) => {
                    self.txn_rollback();
                    self.delete_new_parity(&uploaded).await;
                    if let Some(t) = ptxn {
                        t.discard();
                    }
                    return Err(e);
                }
            };
            if let Some(t) = ptxn.take() {
                self.finish_parity(t, &stripe_ids, &uploaded)?;
            }
            if tail_dropped {
                self.clear_tail_cache()?;
            }
            self.upload_snapshot().await?;
        }
        // Orphans: delete only those shown in the plan and still unknown to the catalog.
        let known: HashSet<[u8; 16]> = self
            .catalog
            .blobs()?
            .into_iter()
            .map(|b| b.blob_id)
            .collect();
        let known_parity: HashSet<[u8; 16]> = self
            .catalog
            .all_parity()?
            .into_iter()
            .map(|r| r.object_id)
            .collect();
        let mut orphans_deleted = 0;
        for o in &plan.orphans {
            let orphan = match self.keys.names().decode(&o.name) {
                Some(ObjectName::Blob(id)) => !known.contains(&id),
                Some(ObjectName::Parity(id)) => !known_parity.contains(&id),
                _ => false,
            };
            if orphan {
                retry(&self.settings.retry, "delete orphan", || {
                    self.backend.delete(&o.id)
                })
                .await?;
                orphans_deleted += 1;
            }
        }
        // Strays: only those shown in the plan that are still strays now, to the trash.
        let mut strays_trashed = 0;
        if !plan.strays.is_empty() {
            let there = self.list_storage().await?;
            let now: HashSet<String> = self
                .classify_leftovers(&there)?
                .strays
                .into_iter()
                .map(|s| s.object.id)
                .collect();
            for st in plan.strays.iter().filter(|s| now.contains(&s.object.id)) {
                retry(&self.settings.retry, "move to trash", || {
                    self.backend.trash(&st.object.id)
                })
                .await?;
                strays_trashed += 1;
            }
        }
        self.second_list_again().await;
        Ok(GcReport {
            purged_nodes: plan.purge.len(),
            blobs_deleted: plan.blobs.len(),
            orphans_deleted,
            strays_trashed,
            version,
        })
    }

    /// Remove the planned items and blobs from the catalog, inside a transaction. Returns whether
    /// the Active Tail went with them.
    fn apply_gc(&self, plan: &GcPlan) -> Result<bool> {
        let mut tail = false;
        for &n in &plan.purge {
            self.catalog.purge_node(n)?;
        }
        for id in &plan.blobs {
            if self.catalog.referenced_bytes(id)? != 0 {
                return Err(Error::Integrity(
                    "a blob scheduled for GC is still referenced".into(),
                ));
            }
            if self.catalog.blob(id)?.map(|b| b.state) == Some(BlobState::ActiveTail) {
                tail = true;
            }
            self.catalog.set_blob_state(id, BlobState::PendingGc)?;
        }
        Ok(tail)
    }

    // ============================================================================ clean up

    /// Plan the repacking that is left once `gc` is done. Removing deleted files empties blobs
    /// further, so a plan made from the catalog as it is now would show too little. The removal is
    /// tried out in a transaction that is always rolled back.
    pub fn plan_defrag_after(
        &self,
        gc: &GcPlan,
        threshold: f64,
        path: Option<&str>,
    ) -> Result<DefragPlan> {
        let trial = self.catalog.trial()?;
        self.check_plan_version(gc.version)?;
        self.apply_gc(gc)?;
        for (stripe, leaving) in self.group_by_stripe(&gc.blobs)? {
            for (blob, _) in &leaving {
                self.catalog.remove_member(blob)?;
            }
            for (blob, _) in self.damage_known()?.leaving_with(self, stripe, &leaving)? {
                self.catalog.remove_member(&blob)?;
            }
            if self.catalog.stripe_members(stripe)?.is_empty() {
                self.catalog.delete_stripe(stripe)?;
            }
        }
        self.catalog
            .recompute_blob_stats(self.geometry.capacity())?;
        let plan = self.plan_defrag(threshold, path)?;
        trial.rollback()?;
        Ok(plan)
    }

    /// Remove what `gc` lists for good, and then repack as approved. The repacking is planned
    /// again on what is really there. If it is not the approved work, it is left out.
    pub async fn execute_cleanup(
        &mut self,
        gc: GcPlan,
        repack: Option<DefragPlan>,
        threshold: f64,
    ) -> Result<CleanupReport> {
        let mut rep = CleanupReport {
            gc: self.execute_gc(gc).await?,
            ..Default::default()
        };
        if let Some(approved) = repack {
            let plan = self.plan_defrag(threshold, None)?;
            if plan.is_as_approved(&approved) {
                rep.defrag = self.execute_defrag(plan).await?;
            } else {
                rep.repack_left_out = true;
            }
        }
        Ok(rep)
    }

    // ============================================================================ defrag

    pub fn plan_defrag(&self, threshold: f64, path: Option<&str>) -> Result<DefragPlan> {
        let _one_moment = self.catalog.one_moment()?;
        let cap = self.geometry.capacity();
        let mut changes = ChangeSet::new("optimize & defrag");
        let mut sources: Vec<[u8; 16]> = Vec::new();
        // Blobs from before parity was turned on. An older version also left some without it.
        let bare: HashSet<[u8; 16]> = match self.catalog.parity_params()? {
            (_, 0) => HashSet::new(),
            _ => self
                .catalog
                .unprotected_sealed()?
                .iter()
                .map(|b| b.blob_id)
                .collect(),
        };
        let mut uncovered = 0;
        for b in self.catalog.blobs_in_state(BlobState::Sealed)? {
            let referenced = self.catalog.referenced_bytes(&b.blob_id)?;
            let used = cap - b.padding_bytes;
            let garbage = used.saturating_sub(referenced) + b.padding_bytes;
            let ratio = garbage as f64 / cap as f64;
            let wasteful = ratio > threshold;
            if wasteful || bare.contains(&b.blob_id) {
                sources.push(b.blob_id);
                uncovered += !wasteful as usize;
                changes.blobs_rewritten.push(BlobChange {
                    blob: blob_name(&b.blob_id),
                    live_bytes: referenced,
                    detail: if wasteful {
                        format!("{:.1}% reclaimable", ratio * 100.0)
                    } else {
                        "has no parity; written again with it".into()
                    },
                });
            }
        }
        let mut wanted: Vec<(i64, ChunkRef)> = Vec::new();
        let mut seen: HashSet<(i64, u64)> = HashSet::new();
        let mut node_extents: HashMap<i64, Vec<ChunkRef>> = HashMap::new();
        let mut chunks_for = |node: i64, cat: &Catalog| -> Result<Vec<ChunkRef>> {
            if let Some(c) = node_extents.get(&node) {
                return Ok(c.clone());
            }
            let c = chunks_of(&cat.extents_of(node)?)?;
            node_extents.insert(node, c.clone());
            Ok(c)
        };
        let path_nodes: Vec<i64> = match path {
            Some(p) => {
                let root = self.catalog.resolve_required(p)?;
                self.catalog
                    .subtree(root.node_id, false)?
                    .into_iter()
                    .filter(|(_, n)| n.node_type == NodeType::File)
                    .map(|(_, n)| n.node_id)
                    .collect()
            }
            None => vec![],
        };
        if sources.is_empty() && path_nodes.is_empty() {
            return Ok(DefragPlan {
                version: self.version(),
                sources,
                freed: vec![],
                chunks: vec![],
                bytes: 0,
                parity: Default::default(),
                uncovered,
                changes,
            });
        }
        // Always fold the Active Tail in: it is local, so this costs no download and compacts it.
        if let Some(t) = self.catalog.active_tail()? {
            sources.push(t.blob_id);
            changes.blobs_rewritten.push(BlobChange {
                blob: blob_name(&t.blob_id),
                live_bytes: self.catalog.referenced_bytes(&t.blob_id)?,
                detail: "active tail (folded in)".into(),
            });
        }
        let source_set: HashSet<[u8; 16]> = sources.iter().copied().collect();
        for s in &sources {
            let nodes: BTreeSet<i64> = self
                .catalog
                .extents_in_blob(s)?
                .iter()
                .map(|e| e.node_id)
                .collect();
            for n in nodes {
                for c in chunks_for(n, &self.catalog)? {
                    if c.pieces.iter().any(|p| source_set.contains(&p.blob_id))
                        && seen.insert((n, c.file_offset))
                    {
                        wanted.push((n, c));
                    }
                }
            }
        }
        for n in path_nodes {
            for c in chunks_for(n, &self.catalog)? {
                if seen.insert((n, c.file_offset)) {
                    wanted.push((n, c));
                }
            }
        }
        // Group by parent folder, keep file order inside a group, then Locality-First Best-Fit.
        let mut parent_path: HashMap<i64, String> = HashMap::new();
        let mut groups: HashMap<String, Vec<usize>> = HashMap::new();
        let mut node_name: HashMap<i64, String> = HashMap::new();
        for (i, (n, _)) in wanted.iter().enumerate() {
            let node = self
                .catalog
                .node(*n)?
                .ok_or_else(|| Error::Integrity(format!("dangling node {n}")))?;
            let pid = node.parent_id.unwrap_or(ROOT_ID);
            let pp = match parent_path.get(&pid) {
                Some(p) => p.clone(),
                None => {
                    let p = self.catalog.path_of(pid)?;
                    parent_path.insert(pid, p.clone());
                    p
                }
            };
            node_name.insert(*n, node.name);
            groups.entry(pp).or_default().push(i);
        }
        let mut group_list: Vec<(String, Vec<usize>)> = groups.into_iter().collect();
        group_list.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, idxs) in &mut group_list {
            idxs.sort_by(|&a, &b| {
                let (na, ca) = &wanted[a];
                let (nb, cb) = &wanted[b];
                (&node_name[na], na, ca.file_offset).cmp(&(&node_name[nb], nb, cb.file_offset))
            });
        }
        let sizes: Vec<(String, u64)> = group_list
            .iter()
            .map(|(p, idxs)| {
                (
                    p.clone(),
                    idxs.iter().map(|&i| wanted[i].1.stored_len()).sum(),
                )
            })
            .collect();
        let order = best_fit_order(&sizes, cap);
        let mut slots: Vec<Option<(i64, ChunkRef)>> = wanted.into_iter().map(Some).collect();
        let mut chunks = Vec::with_capacity(slots.len());
        for gi in order {
            for &i in &group_list[gi].1 {
                chunks.push(slots[i].take().unwrap());
            }
        }
        let bytes: u64 = chunks.iter().map(|(_, c)| c.stored_len()).sum();
        let files: HashSet<i64> = chunks.iter().map(|(n, _)| *n).collect();
        // Sources left with no referenced bytes once the planned chunks move out.
        let mut moving: HashMap<[u8; 16], u64> = HashMap::new();
        for (_, c) in &chunks {
            for p in &c.pieces {
                *moving.entry(p.blob_id).or_default() += p.compressed_len;
            }
        }
        let mut freed = Vec::new();
        for s in &sources {
            if self.catalog.referenced_bytes(s)? == moving.get(s).copied().unwrap_or(0) {
                freed.push(*s);
            }
        }
        let parity = self.parity_removal_cost(&freed)?;
        changes.notes.extend(parity.notes());
        for s in &sources {
            changes.blobs_deleted.push(BlobChange {
                blob: blob_name(s),
                live_bytes: 0,
                detail: "replaced by repacked blobs (deleted after SHA-512 verification)".into(),
            });
        }
        changes.notes.push(format!(
            "{} chunks from {} files ({}) in {} folders will be repacked into ~{} new blob(s)",
            chunks.len(),
            files.len(),
            fmt_bytes(bytes),
            group_list.len(),
            bytes.div_ceil(cap).max(1)
        ));
        Ok(DefragPlan {
            version: self.version(),
            sources,
            freed,
            chunks,
            bytes,
            parity,
            uncovered,
            changes,
        })
    }

    pub async fn execute_defrag(&mut self, plan: DefragPlan) -> Result<DefragReport> {
        let _awake = crate::power::stay_awake();
        if plan.changes.is_empty() {
            return Ok(DefragReport {
                version: self.version(),
                ..Default::default()
            });
        }
        self.begin_write().await?;
        let r = self.execute_defrag_inner(plan).await;
        let rel = self.release().await;
        let rep = r?;
        rel?;
        Ok(rep)
    }

    async fn execute_defrag_inner(&mut self, plan: DefragPlan) -> Result<DefragReport> {
        self.check_plan_version(plan.version)?;
        self.progress.reset();
        self.progress.set_phase("repacking");
        let old_tail = self.ensure_tail_cache().await?;
        let ctx = self.read_ctx(None)?;
        let mut packer = Packer::new(
            self.keys.clone(),
            self.packer_config(),
            self.backend.clone(),
            tokio::runtime::Handle::current(),
            self.progress.clone(),
        );
        packer.set_parity(self.begin_parity(true)?);
        // Stream the relocation in batches of about one blob of stored data.
        let batch_limit = self.geometry.capacity();
        let mut start = 0;
        while start < plan.chunks.len() {
            let mut end = start;
            let mut acc = 0u64;
            while end < plan.chunks.len()
                && (acc == 0 || acc + plan.chunks[end].1.stored_len() <= batch_limit)
            {
                acc += plan.chunks[end].1.stored_len();
                end += 1;
            }
            let batch: Vec<ChunkRef> = plan.chunks[start..end]
                .iter()
                .map(|(_, c)| c.clone())
                .collect();
            let collected: Arc<Mutex<Vec<Option<Vec<u8>>>>> =
                Arc::new(Mutex::new(vec![None; batch.len()]));
            let col = collected.clone();
            let cb: ChunkCallback = Box::new(move |i, bytes| {
                let bytes = bytes.map_err(|d| cannot_move(&d.why))?;
                col.lock().unwrap()[i] = Some(bytes.to_vec());
                Ok(())
            });
            if let Err(e) = stream_chunks(&ctx, Arc::new(batch), Default::default(), cb).await {
                let mut p = packer;
                tokio::task::spawn_blocking(move || p.abort()).await.ok();
                return Err(e);
            }
            let data = std::mem::take(&mut *collected.lock().unwrap());
            let mut items = Vec::with_capacity(data.len());
            for (k, d) in data.into_iter().enumerate() {
                let (node, c) = &plan.chunks[start + k];
                let d = d.ok_or_else(|| Error::Integrity("chunk was not read".into()))?;
                items.push(PackItem {
                    key: *node as u64,
                    source: PackSource::Chunks(vec![EncodedChunk {
                        data: d,
                        uncompressed_len: c.uncompressed_len,
                        compression: c.compression,
                        file_offset: c.file_offset,
                    }]),
                });
            }
            packer = tokio::task::spawn_blocking(move || -> Result<Packer> {
                match packer.add_items(items) {
                    Ok(()) => Ok(packer),
                    Err(e) => {
                        packer.abort();
                        Err(e)
                    }
                }
            })
            .await
            .map_err(|e| Error::Backend(e.to_string()))??;
            start = end;
        }
        let mut out: PackOutput = tokio::task::spawn_blocking(move || packer.finish())
            .await
            .map_err(|e| Error::Backend(e.to_string()))??;
        let mut ptxn = out.parity.take();

        self.progress.set_phase("verifying");
        self.txn_begin()?;
        let applied = self.apply_defrag(&plan, &out);
        let affected = match applied {
            Ok(a) => a,
            Err(e) => {
                self.txn_rollback();
                self.delete_blobs(&out).await;
                return Err(e);
            }
        };
        // Read every affected file back through the new (uncommitted) layout.
        let verify = async {
            let mut files = Vec::new();
            for n in &affected {
                let node = self
                    .catalog
                    .node(*n)?
                    .ok_or_else(|| Error::Integrity(format!("node {n} vanished")))?;
                if node.node_type == NodeType::File {
                    files.push(ReadFile {
                        key: node.node_id as u64,
                        size: node.size_bytes,
                        sha512: node.sha512.clone(),
                        extents: self.catalog.extents_of(node.node_id)?,
                    });
                }
            }
            let extra = out.tail.as_ref().map(|(i, pt)| {
                (
                    out.blobs[*i].blob_id,
                    Arc::new(LocalBlob::Memory(pt.clone())),
                )
            });
            let ctx = self.read_ctx(extra)?;
            let n = files.len();
            let sink = read_files(&ctx, files, VerifySink::default()).await?;
            if let Some((_, d)) = sink.unreadable.first() {
                return Err(cannot_move(&d.why));
            }
            if !sink.bad.is_empty() || !sink.unhashed.is_empty() {
                return Err(Error::Integrity(format!(
                    "defrag verification failed for {} file(s); nothing was changed",
                    sink.bad.len() + sink.unhashed.len()
                )));
            }
            Ok::<usize, Error>(n)
        }
        .await;
        let verified = match verify {
            Ok(n) => n,
            Err(e) => {
                self.txn_rollback();
                self.delete_blobs(&out).await;
                return Err(e);
            }
        };
        // Freed sources leave their stripes; then the new parity is uploaded and recorded in
        // the same commit as the new layout.
        let parity = async {
            let freed: Vec<[u8; 16]> = self
                .catalog
                .blobs_in_state(BlobState::PendingGc)?
                .into_iter()
                .map(|b| b.blob_id)
                .filter(|b| plan.sources.contains(b))
                .collect();
            let leaving = self.members_among(&freed)?;
            if !leaving.is_empty() && ptxn.is_none() {
                ptxn = Some(self.parity_txn()?);
            }
            let Some(t) = ptxn.as_mut() else {
                return Ok((Vec::new(), HashMap::new()));
            };
            if !leaving.is_empty() {
                self.progress.set_phase("updating parity");
                self.unfold_members(t, &leaving).await?;
            }
            if !t.any_changes() {
                return Ok((Vec::new(), HashMap::new()));
            }
            let uploaded = self.upload_parity(t).await?;
            let new_ids: Vec<[u8; 16]> = out.blobs.iter().map(|b| b.blob_id).collect();
            match self.apply_parity(t, &uploaded, &new_ids) {
                Ok(ids) => Ok((uploaded, ids)),
                Err(e) => {
                    self.delete_new_parity(&uploaded).await;
                    Err(e)
                }
            }
        }
        .await;
        let (uploaded, stripe_ids) = match parity {
            Ok(x) => x,
            Err(e) => {
                self.txn_rollback();
                self.delete_blobs(&out).await;
                if let Some(t) = ptxn {
                    t.discard();
                }
                return Err(e);
            }
        };
        let version = match self.txn_commit() {
            Ok(v) => v,
            Err(e) => {
                self.delete_blobs(&out).await;
                self.delete_new_parity(&uploaded).await;
                if let Some(t) = ptxn {
                    t.discard();
                }
                return Err(e);
            }
        };
        if let Some(t) = ptxn {
            self.finish_parity(t, &stripe_ids, &uploaded)?;
        }
        if out.tail.is_some() {
            self.set_tail_after_pack(&out)?;
        } else if old_tail.is_some() {
            self.clear_tail_cache()?;
        }
        let freed = self.catalog.blobs_in_state(BlobState::PendingGc)?.len();
        self.progress.set_phase("uploading catalog");
        self.upload_snapshot().await?;
        Ok(DefragReport {
            chunks_moved: plan.chunks.len(),
            bytes_moved: plan.bytes,
            blobs_written: out.blobs.len(),
            blobs_freed: freed,
            files_verified: verified,
            version,
        })
    }

    async fn delete_blobs(&self, out: &PackOutput) {
        for b in &out.blobs {
            let _ = self.backend.delete(&b.drive_file_id).await;
        }
    }

    /// Rewrite extent maps for relocated chunks. Returns affected node ids.
    fn apply_defrag(&mut self, plan: &DefragPlan, out: &PackOutput) -> Result<Vec<i64>> {
        let ids = self.insert_packed_blobs(out)?;
        let mut relocated: HashMap<i64, HashSet<u64>> = HashMap::new();
        let mut moved_ranges: HashMap<i64, Vec<(u64, u64)>> = HashMap::new();
        for (n, c) in &plan.chunks {
            relocated.entry(*n).or_default().insert(c.file_offset);
            moved_ranges
                .entry(*n)
                .or_default()
                .push((c.file_offset, c.uncompressed_len));
        }
        let mut new_by_node: HashMap<i64, Vec<ExtentRow>> = HashMap::new();
        for pe in &out.extents {
            new_by_node
                .entry(pe.key as i64)
                .or_default()
                .push(ExtentRow {
                    node_id: pe.key as i64,
                    extent_index: 0,
                    blob_id: ids[pe.blob_index],
                    blob_offset: pe.blob_offset,
                    compressed_len: pe.stored_len,
                    uncompressed_len: pe.uncompressed_len,
                    compression: pe.compression,
                    file_offset: pe.file_offset,
                });
        }
        let mut affected: Vec<i64> = relocated.keys().copied().collect();
        affected.sort_unstable();
        for &n in &affected {
            let moved = &relocated[&n];
            let mut all: Vec<ChunkRef> = chunks_of(&self.catalog.extents_of(n)?)?
                .into_iter()
                .filter(|c| !moved.contains(&c.file_offset))
                .collect();
            let new_chunks = chunks_of(new_by_node.get(&n).map(|v| v.as_slice()).unwrap_or(&[]))?;
            // The packer may split an uncompressed chunk at a blob boundary into independent
            // pieces, so compare the byte ranges covered rather than chunk counts.
            let before = coverage(moved_ranges.remove(&n).unwrap_or_default());
            let after = coverage(
                new_chunks
                    .iter()
                    .map(|c| (c.file_offset, c.uncompressed_len))
                    .collect(),
            );
            if before != after {
                return Err(Error::Integrity(format!(
                    "node {n}: repacked chunks do not cover the moved byte ranges"
                )));
            }
            all.extend(new_chunks);
            all.sort_by_key(|c| c.file_offset);
            self.catalog.delete_extents_of(n)?;
            let mut idx = 0u32;
            for c in all {
                for mut p in c.pieces {
                    p.node_id = n;
                    p.extent_index = idx;
                    idx += 1;
                    self.catalog.insert_extent(&p)?;
                }
            }
        }
        for s in &plan.sources {
            if self.catalog.referenced_bytes(s)? == 0 {
                self.catalog.set_blob_state(s, BlobState::PendingGc)?;
            }
        }
        Ok(affected)
    }
}

fn cannot_move(why: &str) -> Error {
    Error::Integrity(format!(
        "{why}, and it holds data of a file that would be repacked. Nothing was changed. Run a \
         full check and then Repair (`locktight check`, `locktight repair`). Files that cannot \
         be repaired have to be deleted before their blobs can be repacked"
    ))
}

/// Merge (offset, len) ranges into a sorted list of disjoint, non-adjacent intervals.
fn coverage(mut v: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    v.retain(|r| r.1 > 0);
    v.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(v.len());
    for (o, l) in v {
        match out.last_mut() {
            Some(last) if o <= last.0 + last.1 => last.1 = last.1.max(o + l - last.0),
            _ => out.push((o, l)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn best_fit_prefers_whole_folders() {
        // capacity 100: A=70 goes first (path order, nothing placed yet fits best = largest <= 100 is A=70),
        // then the largest that fits in 30 is C=25, then B=60 must split.
        let g = vec![
            ("/a".to_string(), 70),
            ("/b".to_string(), 60),
            ("/c".to_string(), 25),
        ];
        assert_eq!(best_fit_order(&g, 100), vec![0, 2, 1]);
        // Groups that fit whole are placed before an oversized one that must span blobs anyway.
        let g = vec![
            ("/x".to_string(), 250),
            ("/y".to_string(), 50),
            ("/z".to_string(), 40),
        ];
        assert_eq!(best_fit_order(&g, 100), vec![1, 2, 0]);
        // After x spills (250 -> 50 free in its last blob), y fits exactly.
        let g = vec![("/x".to_string(), 250), ("/y".to_string(), 50)];
        let g2 = vec![("/x".to_string(), 250), ("/y".to_string(), 120)];
        assert_eq!(best_fit_order(&g, 100), vec![1, 0]);
        assert_eq!(best_fit_order(&g2, 100), vec![0, 1]);
    }
}
