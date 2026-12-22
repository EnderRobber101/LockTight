//! `locktight repair` (plan §10): rebuild missing or damaged blobs and parity objects.
//!
//! Damage comes from two places: what the storage listing shows right now (objects that are gone
//! or the wrong size) and what the last Full Check on this Mac found (frames whose authentication
//! tag failed, parity whose SHA-512 or contents are wrong). For every stripe with damage the
//! repair reads only what Reed–Solomon needs: the same byte ranges of the stripe's other blobs
//! and one or both parity objects (a whole blob when one is missing, a few frames when only those
//! are damaged).
//!
//! Before anything is uploaded, every rebuilt blob must pass every frame tag and every affected
//! file must match its SHA-512. A rebuilt blob is uploaded with its original name (identical bytes,
//! so the stripe's parity and the catalog's extents stay valid); rebuilt parity gets a fresh name.
//! The damaged objects are moved to the storage provider's trash, never deleted, in case they are
//! needed for manual recovery. More damage than parity covers is reported with the files it
//! affects, and nothing about those stripes changes.

use crate::backend::{finish_with_retry, retry, upload_chunk_with_retry};
use crate::catalog::*;
use crate::check::BlobDamage;
use crate::consts::{BLOB_HEADER_LEN, FRAME_CIPHERTEXT};
use crate::error::{Error, Result};
use crate::format::{BlobBuilder, BlobHeader, UploadChunk, blob_name, decrypt_frames};
use crate::local_blob::LocalBlob;
use crate::parity::{Need, ParityIdx, mask_xor, parity_key, plan_rebuild, rebuild};
use crate::preflight::{BlobChange, ChangeSet, fmt_bytes};
use crate::reader::{BlobLoc, ReadFile, VerifySink, read_files};
use crate::vault::Vault;
use bytes::Bytes;
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::Arc;

/// One lost data blob of a stripe.
#[derive(Clone, Debug)]
pub struct DataLoss {
    pub blob_id: [u8; 16],
    pub pos: usize,
    /// Missing from storage, or its header is damaged beyond the frames: rebuilt whole.
    pub whole: bool,
    /// Damaged ciphertext ranges `(offset, len)` when only some frames are bad.
    pub ranges: Vec<(u64, u64)>,
}

#[derive(Clone, Debug)]
pub struct StripeRepair {
    pub stripe_id: i64,
    pub data: Vec<DataLoss>,
    /// Parity objects to rebuild (missing or damaged).
    pub parity: Vec<ParityIdx>,
    pub need: Need,
    /// Byte ranges rebuilt (the whole blob when anything is missing or parity is rebuilt).
    pub ranges: Vec<(u64, u64)>,
}

#[derive(Clone, Debug)]
pub struct Unrepairable {
    pub object: String,
    pub reason: String,
    pub files: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct RepairPlan {
    pub version: u64,
    pub stripes: Vec<StripeRepair>,
    /// The Active Tail, rebuilt from this Mac's local copy of its plaintext.
    pub tail: Option<[u8; 16]>,
    pub unrepairable: Vec<Unrepairable>,
    /// The sealed vault config or the newest catalog snapshot, re-uploaded from this Mac.
    pub control: Vec<crate::control_files::ControlProblem>,
    pub download_bytes: u64,
    pub upload_bytes: u64,
    pub changes: ChangeSet,
    /// A repair was interrupted; this one finishes it (or undoes its unused uploads) first.
    pub interrupted: bool,
}

impl RepairPlan {
    pub fn is_empty(&self) -> bool {
        self.stripes.is_empty()
            && self.tail.is_none()
            && self.control.is_empty()
            && !self.interrupted
    }
}

#[derive(Clone, Debug, Default)]
pub struct RepairReport {
    pub blobs_rebuilt: usize,
    pub parity_rebuilt: usize,
    pub files_verified: usize,
    pub failed: Vec<Unrepairable>,
    pub version: u64,
    /// Control files (vault config, catalog snapshot) re-uploaded from this Mac.
    pub control_fixed: usize,
}

/// The record of a repair in progress (`vaults/<id>/repair-journal.json`). A repair uploads
/// every replacement first, reads it back, publishes a catalog that uses it, and only then
/// moves the damaged copies to the trash. After an interruption the next `repair` looks at this
/// record and the catalog: replacements the catalog uses are published and the old copies
/// retired; replacements it does not use are deleted, so the old references stay as they were.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct RepairJournal {
    blobs: Vec<JournalBlob>,
    parity: Vec<JournalParity>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct JournalBlob {
    blob_id: String,
    /// Storage ids holding this blob's name before the repair (the damaged copies).
    old_ids: Vec<String>,
    /// The uploaded replacement, once uploaded.
    new_id: Option<String>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct JournalParity {
    stripe_id: i64,
    idx: i64,
    old_id: Option<String>,
    new_id: Option<String>,
}

const JOURNAL: &str = "repair-journal.json";

pub(crate) fn journal_exists(vault_dir: &std::path::Path) -> bool {
    vault_dir.join(JOURNAL).exists()
}

impl RepairJournal {
    fn load(dir: &std::path::Path) -> Result<Option<RepairJournal>> {
        match std::fs::read(dir.join(JOURNAL)) {
            Ok(b) => Ok(Some(serde_json::from_slice(&b)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn save(&self, dir: &std::path::Path) -> Result<()> {
        crate::home::write_atomic(&dir.join(JOURNAL), &serde_json::to_vec_pretty(self)?)
    }

    fn remove(dir: &std::path::Path) -> Result<()> {
        match std::fs::remove_file(dir.join(JOURNAL)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

fn merge(mut v: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    v.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (o, l) in v {
        if let Some(last) = out.last_mut()
            && o <= last.0 + last.1
        {
            let end = (last.0 + last.1).max(o + l);
            last.1 = end - last.0;
            continue;
        }
        out.push((o, l));
    }
    out
}

impl Vault {
    fn repair_dir(&self) -> PathBuf {
        self.dir.join("repair")
    }

    fn files_in_blob(&self, id: &[u8; 16]) -> Result<Vec<String>> {
        let mut out = BTreeSet::new();
        for e in self.catalog.extents_in_blob(id)? {
            if let Some(n) = self.catalog.node(e.node_id)?
                && n.deleted_at.is_none()
            {
                out.insert(self.catalog.path_of(e.node_id)?);
            }
        }
        Ok(out.into_iter().collect())
    }

    /// Work out what can be rebuilt and what it costs. Lists the storage folder; changes nothing.
    pub async fn plan_repair(&mut self) -> Result<RepairPlan> {
        let _awake = crate::power::stay_awake();
        let g = self.geometry;
        let size = g.blob_size;
        let c = &self.catalog;
        // What storage holds right now: name -> [(id, size)].
        let mut listing: HashMap<String, Vec<(String, u64)>> = HashMap::new();
        for o in retry(&self.settings.retry, "list folder", || self.backend.list()).await? {
            listing.entry(o.name).or_default().push((o.id, o.size));
        }
        let present = |name: &str, id: &str| {
            listing
                .get(name)
                .map(|v| v.iter().any(|(i, s)| i == id && *s == size))
                .unwrap_or(false)
        };
        // Damage: from the listing, then from the last check.
        let mut blob_damage: BTreeMap<[u8; 16], BlobDamage> = BTreeMap::new();
        for b in c.blobs()? {
            if b.state != BlobState::PendingGc && !present(&blob_name(&b.blob_id), &b.drive_file_id)
            {
                blob_damage.insert(
                    b.blob_id,
                    BlobDamage {
                        blob: hex::encode(b.blob_id),
                        missing: true,
                        ..Default::default()
                    },
                );
            }
        }
        let mut parity_damage: BTreeMap<(i64, ParityIdx), String> = BTreeMap::new();
        for r in c.all_parity()? {
            if !present(&blob_name(&r.object_id), &r.drive_file_id) {
                parity_damage.insert((r.stripe_id, r.idx), "missing".into());
            }
        }
        if let Some(rep) = self.last_check_report() {
            for d in rep.damaged_blobs {
                let Some(id) = hex::decode(&d.blob)
                    .ok()
                    .and_then(|b| <[u8; 16]>::try_from(b).ok())
                else {
                    continue;
                };
                match c.blob(&id)? {
                    Some(b) if b.state != BlobState::PendingGc => {}
                    _ => continue,
                }
                blob_damage.entry(id).or_insert(d);
            }
            for d in rep.damaged_parity {
                let Some(oid) = hex::decode(&d.object)
                    .ok()
                    .and_then(|b| <[u8; 16]>::try_from(b).ok())
                else {
                    continue;
                };
                if let Some(r) = c.parity_by_object(&oid)? {
                    let why = if d.missing {
                        "missing"
                    } else if d.bad_hash {
                        "damaged (SHA-512 mismatch)"
                    } else {
                        "does not match its group"
                    };
                    parity_damage
                        .entry((r.stripe_id, r.idx))
                        .or_insert(why.into());
                }
            }
        }

        let mut changes = ChangeSet::new("repair");
        let mut unrepairable = Vec::new();
        let mut tail = None;
        let mut by_stripe: BTreeMap<i64, Vec<DataLoss>> = BTreeMap::new();
        for (id, d) in &blob_damage {
            let row = c.blob(id)?.unwrap();
            if let Some((sid, pos)) = c.member_of(id)? {
                let whole = d.missing;
                let mut ranges: Vec<(u64, u64)> =
                    d.bad_frames.iter().map(|&f| g.ct_span(f, f + 1)).collect();
                if d.bad_header {
                    ranges.push((0, BLOB_HEADER_LEN as u64));
                }
                by_stripe.entry(sid).or_default().push(DataLoss {
                    blob_id: *id,
                    pos,
                    whole,
                    ranges: merge(ranges),
                });
            } else if row.state == BlobState::ActiveTail && self.tail_plaintext_for(id).is_some() {
                tail = Some(*id);
            } else {
                unrepairable.push(Unrepairable {
                    object: blob_name(id),
                    reason: if row.state == BlobState::ActiveTail {
                        "the Active Tail is not covered by parity and this Mac has no copy of it"
                            .into()
                    } else {
                        "not covered by parity".into()
                    },
                    files: self.files_in_blob(id)?,
                });
            }
        }
        // Stripes with only parity damage.
        for (sid, _) in parity_damage.keys() {
            by_stripe.entry(*sid).or_default();
        }
        let mut stripes = Vec::new();
        let mut download = 0u64;
        let mut upload = 0u64;
        for (sid, data) in by_stripe {
            let Some(st) = c.stripe(sid)? else { continue };
            let members: Vec<usize> = c.stripe_members(sid)?.into_iter().map(|(p, _)| p).collect();
            let rows = c.parity_of(sid)?;
            let has = |i: ParityIdx| rows.iter().any(|r| r.idx == i);
            let bad = |i: ParityIdx| parity_damage.contains_key(&(sid, i));
            let parity: Vec<ParityIdx> = [ParityIdx::P, ParityIdx::Q]
                .into_iter()
                .filter(|&i| (i as usize) < st.m && (bad(i) || !has(i)))
                .collect();
            let erased: Vec<usize> = data.iter().map(|d| d.pos).collect();
            let p_ok = has(ParityIdx::P) && !bad(ParityIdx::P);
            let q_ok = st.m >= 2 && has(ParityIdx::Q) && !bad(ParityIdx::Q);
            let want_p = parity.contains(&ParityIdx::P);
            let want_q = parity.contains(&ParityIdx::Q);
            let Some(need) = plan_rebuild(&members, &erased, p_ok, q_ok, want_p, want_q) else {
                for d in &data {
                    unrepairable.push(Unrepairable {
                        object: blob_name(&d.blob_id),
                        reason: format!(
                            "group {sid} has {} damaged blob(s) and {} damaged parity object(s): more than its {} parity can rebuild",
                            data.len(),
                            parity.len(),
                            st.m
                        ),
                        files: self.files_in_blob(&d.blob_id)?,
                    });
                }
                if data.is_empty() {
                    unrepairable.push(Unrepairable {
                        object: format!("parity of group {sid}"),
                        reason: "cannot be recomputed".into(),
                        files: vec![],
                    });
                }
                continue;
            };
            let whole = data.iter().any(|d| d.whole) || !parity.is_empty();
            let ranges = if whole {
                vec![(0, size)]
            } else {
                merge(data.iter().flat_map(|d| d.ranges.iter().copied()).collect())
            };
            let span: u64 = ranges.iter().map(|r| r.1).sum();
            let reads = need.data.len() as u64 + need.p as u64 + need.q as u64;
            download += reads * span;
            // A damaged-but-present blob is downloaded whole for its intact bytes.
            if !whole {
                download += data.len() as u64 * size;
            }
            upload += (data.len() + parity.len()) as u64 * size;
            for d in &data {
                changes.blobs_rewritten.push(BlobChange {
                    blob: blob_name(&d.blob_id),
                    live_bytes: c.referenced_bytes(&d.blob_id)?,
                    detail: if d.whole {
                        format!("missing: rebuilt from group {sid}")
                    } else {
                        format!(
                            "{} damaged range(s) rebuilt from group {sid}",
                            d.ranges.len()
                        )
                    },
                });
            }
            for i in &parity {
                changes.blobs_rewritten.push(BlobChange {
                    blob: format!("parity {} of group {sid}", i.letter()),
                    live_bytes: 0,
                    detail: parity_damage
                        .get(&(sid, *i))
                        .cloned()
                        .unwrap_or_else(|| "missing from the catalog".into()),
                });
            }
            stripes.push(StripeRepair {
                stripe_id: sid,
                data,
                parity,
                need,
                ranges,
            });
        }
        if let Some(t) = tail {
            upload += size;
            changes.blobs_rewritten.push(BlobChange {
                blob: blob_name(&t),
                live_bytes: c.referenced_bytes(&t)?,
                detail: "Active Tail: re-uploaded from this Mac's copy".into(),
            });
        }
        // The vault config and the newest snapshot: re-uploaded from this Mac's good copies.
        let mut control = Vec::new();
        for p in self.check_control_files().await? {
            match self.can_fix_control(&p) {
                Ok(()) => {
                    upload += crate::consts::SMALL_OBJECT_SIZE;
                    changes.blobs_rewritten.push(BlobChange {
                        blob: match &p {
                            crate::control_files::ControlProblem::ConfigMissing
                            | crate::control_files::ControlProblem::ConfigDamaged => {
                                "vault settings file (sealed to the recovery kit)".into()
                            }
                            crate::control_files::ControlProblem::SnapshotMissing(v)
                            | crate::control_files::ControlProblem::SnapshotDamaged(v, _) => {
                                format!("catalog snapshot v{v}")
                            }
                        },
                        live_bytes: 0,
                        detail: format!("{p}; a fresh copy is uploaded from this Mac"),
                    });
                    control.push(p);
                }
                Err(why) => unrepairable.push(Unrepairable {
                    object: p.to_string(),
                    reason: why,
                    files: vec![],
                }),
            }
        }
        if download + upload > 0 {
            changes.notes.push(format!(
                "repair downloads {} and uploads {}",
                fmt_bytes(download),
                fmt_bytes(upload)
            ));
            changes.notes.push(
                "damaged objects are moved to the storage provider's trash, not deleted".into(),
            );
        }
        for u in &unrepairable {
            changes.notes.push(format!(
                "cannot repair {}: {} ({} file(s) affected)",
                u.object,
                u.reason,
                u.files.len()
            ));
        }
        let interrupted = journal_exists(&self.dir);
        if interrupted {
            changes.notes.push(
                "an interrupted repair is finished first (or its unused uploads removed)".into(),
            );
        }
        Ok(RepairPlan {
            version: self.version(),
            stripes,
            tail,
            unrepairable,
            control,
            download_bytes: download,
            upload_bytes: upload,
            changes,
            interrupted,
        })
    }

    /// The Active Tail's plaintext from this Mac's cache, if it is the one for `id`.
    fn tail_plaintext_for(&self, id: &[u8; 16]) -> Option<Vec<u8>> {
        let ts = self.state_tail()?;
        if ts.0 != hex::encode(id) {
            return None;
        }
        let b = std::fs::read(self.dir.join("tail.bin")).ok()?;
        (b.len() as u64 == ts.1 && hex::encode(crate::crypto::sha512(&b)) == ts.2).then_some(b)
    }

    pub async fn execute_repair(&mut self, plan: RepairPlan) -> Result<RepairReport> {
        let _awake = crate::power::stay_awake();
        if plan.is_empty() {
            return Ok(RepairReport {
                version: self.version(),
                failed: plan.unrepairable,
                ..Default::default()
            });
        }
        if let Err(e) = self.begin_write_checked(journal_exists(&self.dir)).await {
            let _ = self.release().await;
            return Err(e);
        }
        let r = async {
            let settled = self.settle_repair_journal().await?;
            if settled.is_some() && plan.stripes.is_empty() && plan.tail.is_none() {
                return Ok::<_, Error>(RepairReport {
                    version: self.version(),
                    failed: plan.unrepairable.clone(),
                    ..Default::default()
                });
            }
            let mut rep = if plan.stripes.is_empty() && plan.tail.is_none() {
                RepairReport {
                    version: self.version(),
                    failed: plan.unrepairable.clone(),
                    ..Default::default()
                }
            } else {
                self.execute_repair_inner(plan.clone()).await?
            };
            if !plan.control.is_empty() {
                // Look again: rebuilding blobs above may already have uploaded a newer snapshot.
                let still = self.check_control_files().await?;
                rep.control_fixed = self.fix_control_files(&still).await?;
            }
            Ok::<_, Error>(rep)
        }
        .await;
        let rel = self.release().await;
        let rep = r?;
        rel?;
        Ok(rep)
    }

    async fn execute_repair_inner(&mut self, plan: RepairPlan) -> Result<RepairReport> {
        self.check_plan_version(plan.version)?;
        self.progress.reset();
        self.progress.set_phase("rebuilding");
        let g = self.geometry;
        let dir = self.repair_dir();
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let mut failed = plan.unrepairable.clone();
        // Per stripe: rebuilt data blobs and parity in stage files; a stripe whose rebuild or
        // verification fails changes nothing.
        let mut locals: HashMap<[u8; 16], Arc<LocalBlob>> = HashMap::new();
        let mut good_blobs: Vec<([u8; 16], PathBuf)> = Vec::new();
        let mut rebuilt_parity: Vec<(i64, ParityIdx, PathBuf)> = Vec::new();
        for sr in &plan.stripes {
            let fail = |why: String, this: &Vault| -> Result<Vec<Unrepairable>> {
                let mut out = Vec::new();
                for d in &sr.data {
                    out.push(Unrepairable {
                        object: blob_name(&d.blob_id),
                        reason: why.clone(),
                        files: this.files_in_blob(&d.blob_id)?,
                    });
                }
                if sr.data.is_empty() {
                    out.push(Unrepairable {
                        object: format!("parity of group {}", sr.stripe_id),
                        reason: why,
                        files: vec![],
                    });
                }
                Ok(out)
            };
            let (blobs, parity) = match self.rebuild_stripe(sr, &dir).await {
                Ok(x) => x,
                Err(e) => {
                    failed.extend(fail(format!("rebuild failed: {e}"), self)?);
                    continue;
                }
            };
            self.progress.set_phase("verifying");
            let mut ok = Vec::new();
            let mut err = None;
            for (id, path) in &blobs {
                match verify_stage(&self.keys, g, id, path) {
                    Ok(pt) => ok.push((*id, path.clone(), pt)),
                    Err(e) => {
                        err = Some(e);
                        break;
                    }
                }
            }
            if let Some(e) = err {
                failed.extend(fail(
                    format!(
                        "the rebuilt blob does not verify ({e}): group {} has more damage than its parity covers",
                        sr.stripe_id
                    ),
                    self,
                )?);
                continue;
            }
            for (id, path, pt) in ok {
                locals.insert(id, Arc::new(LocalBlob::Memory(pt)));
                good_blobs.push((id, path));
            }
            rebuilt_parity.extend(parity);
        }
        let tail_pt = plan
            .tail
            .and_then(|t| self.tail_plaintext_for(&t).map(|pt| (t, pt)));
        if let Some((t, pt)) = &tail_pt {
            locals.insert(*t, Arc::new(LocalBlob::Memory(pt.clone())));
        }
        // Every file with bytes in a rebuilt blob must match its SHA-512 through the new bytes.
        let mut nodes = BTreeSet::new();
        for id in locals.keys() {
            for e in self.catalog.extents_in_blob(id)? {
                nodes.insert(e.node_id);
            }
        }
        let mut files = Vec::new();
        for n in &nodes {
            if let Some(node) = self.catalog.node(*n)?
                && node.node_type == NodeType::File
            {
                files.push(ReadFile {
                    key: node.node_id as u64,
                    size: node.size_bytes,
                    sha512: node.sha512.clone(),
                    extents: self.catalog.extents_of(node.node_id)?,
                });
            }
        }
        let files_verified = files.len();
        if !files.is_empty() {
            let mut ctx = self.read_ctx(None)?;
            let mut map: HashMap<[u8; 16], BlobLoc> = (*ctx.blobs).clone();
            for (id, pt) in &locals {
                if let Some(loc) = map.get_mut(id) {
                    loc.local = Some(pt.clone());
                }
            }
            ctx.blobs = Arc::new(map);
            let sink = read_files(&ctx, files, VerifySink::default()).await?;
            if !sink.bad.is_empty() || !sink.unhashed.is_empty() {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(Error::Integrity(format!(
                    "{} file(s) do not match their SHA-512 after the rebuild; nothing was changed",
                    sink.bad.len() + sink.unhashed.len()
                )));
            }
        }
        drop(locals);

        // Upload every rebuilt object next to the damaged copy (storage allows two files with
        // one name; reads go by the id the catalog records), read each back, publish a catalog
        // that uses them, and only then move the damaged copies to the trash. The journal
        // records each step, so an interruption is finished or undone by the next `repair`.
        self.progress.set_phase("uploading");
        let mut listing: HashMap<String, Vec<String>> = HashMap::new();
        for o in retry(&self.settings.retry, "list folder", || self.backend.list()).await? {
            listing.entry(o.name).or_default().push(o.id);
        }
        let mut to_upload: Vec<([u8; 16], Upload)> = good_blobs
            .into_iter()
            .map(|(id, p)| (id, Upload::File(p)))
            .collect();
        if let Some((t, pt)) = tail_pt {
            to_upload.push((t, Upload::Plain(pt)));
        }
        let mut journal = RepairJournal::default();
        for (id, _) in &to_upload {
            journal.blobs.push(JournalBlob {
                blob_id: hex::encode(id),
                old_ids: listing.get(&blob_name(id)).cloned().unwrap_or_default(),
                new_id: None,
            });
        }
        for (sid, idx, _) in &rebuilt_parity {
            let old = self
                .catalog
                .parity_of(*sid)?
                .into_iter()
                .find(|r| r.idx == *idx)
                .map(|r| r.drive_file_id);
            journal.parity.push(JournalParity {
                stripe_id: *sid,
                idx: *idx as i64,
                old_id: old,
                new_id: None,
            });
        }
        journal.save(&self.dir)?;
        let uploaded = async {
            let mut new_blob_ids: Vec<([u8; 16], String)> = Vec::new();
            for (i, (id, src)) in to_upload.iter().enumerate() {
                self.progress.set_phase("uploading");
                let (fid, sha) = match src {
                    Upload::File(p) => self.upload_stage(id, p).await?,
                    Upload::Plain(pt) => self.upload_plain_blob(id, pt).await?,
                };
                journal.blobs[i].new_id = Some(fid.clone());
                journal.save(&self.dir)?;
                self.progress.set_phase("reading back");
                self.verify_uploaded(&fid, &sha).await?;
                new_blob_ids.push((*id, fid));
            }
            let mut new_parity: Vec<ParityRow> = Vec::new();
            for (j, (sid, idx, path)) in rebuilt_parity.iter().enumerate() {
                self.progress.set_phase("uploading");
                let (oid, fid, sha) = self.upload_parity_stage(path).await?;
                journal.parity[j].new_id = Some(fid.clone());
                journal.save(&self.dir)?;
                self.progress.set_phase("reading back");
                self.verify_uploaded(&fid, &sha).await?;
                new_parity.push(ParityRow {
                    stripe_id: *sid,
                    idx: *idx,
                    object_id: oid,
                    drive_file_id: fid,
                    sha512: sha,
                });
            }
            Ok::<_, Error>((new_blob_ids, new_parity))
        }
        .await;
        let (new_blob_ids, new_parity) = match uploaded {
            Ok(x) => x,
            Err(e) => {
                // Nothing references the new uploads yet: remove them, keep the old references.
                let _ = self.undo_journal_uploads(&journal).await;
                return Err(e);
            }
        };

        // Commit and publish a catalog that uses the replacements, then confirm it reads back.
        self.progress.set_phase("committing");
        self.txn_begin()?;
        let res = (|| -> Result<()> {
            for (id, fid) in &new_blob_ids {
                self.catalog.set_blob_drive_file_id(id, fid)?;
            }
            for r in &new_parity {
                self.catalog.set_parity(r)?;
            }
            Ok(())
        })();
        let version = match res.and_then(|_| self.txn_commit()) {
            Ok(v) => v,
            Err(e) => {
                self.txn_rollback();
                let _ = self.undo_journal_uploads(&journal).await;
                return Err(e);
            }
        };
        self.upload_snapshot().await?;
        self.confirm_published(version).await?;
        // Only now: the damaged copies (and replaced parity) go to the trash.
        self.retire_journal(&journal).await?;
        if !new_parity.is_empty() {
            self.clear_parity_cache()?;
        }
        let blobs: Vec<String> = new_blob_ids.iter().map(|(id, _)| hex::encode(id)).collect();
        let mut parity_objs: Vec<String> = Vec::new();
        for sr in &plan.stripes {
            for d in self
                .last_check_report()
                .map(|r| r.damaged_parity)
                .unwrap_or_default()
            {
                if d.stripe_id == sr.stripe_id {
                    parity_objs.push(d.object);
                }
            }
        }
        self.clear_check_damage(&blobs, &parity_objs)?;
        let _ = std::fs::remove_dir_all(&dir);
        Ok(RepairReport {
            blobs_rebuilt: new_blob_ids.len(),
            parity_rebuilt: new_parity.len(),
            files_verified,
            failed,
            version,
            control_fixed: 0,
        })
    }

    /// Rebuild one stripe's damage into stage files. Returns the rebuilt data blobs and parity.
    #[allow(clippy::type_complexity)]
    async fn rebuild_stripe(
        &self,
        sr: &StripeRepair,
        dir: &std::path::Path,
    ) -> Result<(Vec<([u8; 16], PathBuf)>, Vec<(i64, ParityIdx, PathBuf)>)> {
        let g = self.geometry;
        let size = g.blob_size;
        let c = &self.catalog;
        let members = c.stripe_members(sr.stripe_id)?;
        let loc = |pos: usize| -> Result<String> {
            let (_, b) = members
                .iter()
                .find(|(p, _)| *p == pos)
                .ok_or_else(|| Error::Integrity("group member vanished".into()))?;
            Ok(c.blob(b)?
                .ok_or_else(|| Error::Integrity("group member has no blob row".into()))?
                .drive_file_id)
        };
        let rows = c.parity_of(sr.stripe_id)?;
        let prow = |i: ParityIdx| rows.iter().find(|r| r.idx == i).cloned();
        let whole = sr.ranges == vec![(0, size)];
        // Stage files: damaged blobs start as their stored bytes (or zeros when rebuilt whole).
        let mut stages = Vec::new();
        for d in &sr.data {
            let path = dir.join(format!("{}.bin", hex::encode(d.blob_id)));
            let f = std::fs::File::create(&path)?;
            f.set_len(size)?;
            if !whole {
                let fid = c.blob(&d.blob_id)?.unwrap().drive_file_id;
                let step = self.settings.slice_size.max(1) as u64;
                let mut off = 0;
                while off < size {
                    let len = step.min(size - off);
                    let b = retry(&self.settings.retry, "download damaged blob", || {
                        self.backend.read_range(&fid, off, len)
                    })
                    .await?;
                    f.write_all_at(&b, off)?;
                    off += len;
                }
            }
            stages.push((d.blob_id, path));
        }
        let mut pstages = Vec::new();
        for i in &sr.parity {
            let path = dir.join(format!("parity-{}-{}.bin", sr.stripe_id, i.letter()));
            std::fs::File::create(&path)?.set_len(size)?;
            pstages.push((sr.stripe_id, *i, path));
        }
        let erased: Vec<usize> = sr.data.iter().map(|d| d.pos).collect();
        let want_p = sr.parity.contains(&ParityIdx::P);
        let want_q = sr.parity.contains(&ParityIdx::Q);
        // Rebuilt parity is computed from the members, so they are checked frame by frame on the
        // way (frame-aligned slices); rebuilt data is checked afterwards as a whole blob.
        let verify_members = want_p || want_q;
        let per = (self.settings.slice_size / FRAME_CIPHERTEXT).max(1) as u64;
        let mut work: Vec<(u64, u64, Option<u64>)> = Vec::new();
        for &(r0, rlen) in &sr.ranges {
            if whole {
                work.push((0, BLOB_HEADER_LEN as u64, None));
                let n = g.frame_count();
                let mut f0 = 0;
                while f0 < n {
                    let f1 = (f0 + per).min(n);
                    let (o, l) = g.ct_span(f0, f1);
                    work.push((o, l, Some(f0)));
                    f0 = f1;
                }
            } else {
                let mut off = r0;
                let step = (per * FRAME_CIPHERTEXT as u64).max(1);
                while off < r0 + rlen {
                    let len = step.min(r0 + rlen - off);
                    work.push((off, len, None));
                    off += len;
                }
            }
        }
        for (off, len, frame0) in work {
            {
                let mut present: Vec<(usize, Bytes)> = Vec::new();
                for &pos in &sr.need.data {
                    let fid = loc(pos)?;
                    let b = retry(&self.settings.retry, "read group member", || {
                        self.backend.read_range(&fid, off, len)
                    })
                    .await?;
                    if verify_members {
                        let bid = members.iter().find(|(p, _)| *p == pos).unwrap().1;
                        let ok = match frame0 {
                            None if off == 0 => BlobHeader::decode(&self.keys, &b)
                                .map(|h| h.blob_id == bid)
                                .unwrap_or(false),
                            Some(f0) => decrypt_frames(&self.keys, g, &bid, f0, &b).is_ok(),
                            None => true,
                        };
                        if !ok {
                            return Err(Error::Integrity(format!(
                                "group member {} is damaged too; run `locktight check`",
                                blob_name(&bid)
                            )));
                        }
                    }
                    present.push((pos, b));
                }
                let read_parity = |i: ParityIdx| {
                    let row = prow(i);
                    async move {
                        let row =
                            row.ok_or_else(|| Error::Integrity("parity row missing".into()))?;
                        let b = retry(&self.settings.retry, "read parity", || {
                            self.backend.read_range(&row.drive_file_id, off, len)
                        })
                        .await?;
                        let mut v = b.to_vec();
                        mask_xor(&parity_key(&self.keys, &row.object_id), off, &mut v);
                        Ok::<Vec<u8>, Error>(v)
                    }
                };
                let p = if sr.need.p {
                    Some(read_parity(ParityIdx::P).await?)
                } else {
                    None
                };
                let q = if sr.need.q {
                    Some(read_parity(ParityIdx::Q).await?)
                } else {
                    None
                };
                let pres: Vec<(usize, &[u8])> =
                    present.iter().map(|(i, b)| (*i, b.as_ref())).collect();
                let (data, np, nq) = rebuild(
                    len as usize,
                    &pres,
                    &erased,
                    p.as_deref(),
                    q.as_deref(),
                    want_p,
                    want_q,
                )?;
                for ((_, path), bytes) in stages.iter().zip(data.iter()) {
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(path)?
                        .write_all_at(bytes, off)?;
                }
                for (_, i, path) in &pstages {
                    let bytes = if *i == ParityIdx::P { &np } else { &nq };
                    if let Some(b) = bytes {
                        std::fs::OpenOptions::new()
                            .write(true)
                            .open(path)?
                            .write_all_at(b, off)?;
                    }
                }
                crate::progress::Progress::add(
                    &self.progress.bytes_downloaded,
                    len * (sr.need.data.len() + sr.need.p as usize + sr.need.q as usize) as u64,
                );
            }
        }
        Ok((stages, pstages))
    }

    async fn upload_stage(
        &self,
        id: &[u8; 16],
        path: &std::path::Path,
    ) -> Result<(String, [u8; 64])> {
        let size = self.geometry.blob_size;
        let policy = self.settings.retry;
        let mut up = retry(&policy, "begin upload", || {
            self.backend.begin_blob(id, size)
        })
        .await?;
        let f = std::fs::File::open(path)?;
        let step = self.settings.upload_chunk as u64;
        let mut off = 0;
        let mut h = Sha512::new();
        while off < size {
            let len = step.min(size - off) as usize;
            let mut buf = vec![0u8; len];
            f.read_exact_at(&mut buf, off)?;
            h.update(&buf);
            let chunk = UploadChunk {
                offset: off,
                last: off + len as u64 == size,
                data: Bytes::from(buf),
            };
            if let Err(e) = upload_chunk_with_retry(&policy, &mut up, &chunk).await {
                up.abort().await;
                return Err(e);
            }
            off += len as u64;
        }
        let fid = finish_with_retry(&policy, &mut up).await?;
        Ok((fid, h.finalize().into()))
    }

    async fn upload_plain_blob(&self, id: &[u8; 16], pt: &[u8]) -> Result<(String, [u8; 64])> {
        let mut b =
            BlobBuilder::with_id(&self.keys, self.geometry, self.settings.upload_chunk, *id);
        b.append(pt);
        let (chunks, _) = b.finish();
        let policy = self.settings.retry;
        let mut up = retry(&policy, "begin upload", || {
            self.backend.begin_blob(id, self.geometry.blob_size)
        })
        .await?;
        let mut h = Sha512::new();
        for c in &chunks {
            h.update(&c.data);
            if let Err(e) = upload_chunk_with_retry(&policy, &mut up, c).await {
                up.abort().await;
                return Err(e);
            }
        }
        let fid = finish_with_retry(&policy, &mut up).await?;
        Ok((fid, h.finalize().into()))
    }

    /// Read an uploaded object back in full and compare it with what was sent.
    async fn verify_uploaded(&self, fid: &str, sha: &[u8; 64]) -> Result<()> {
        let size = self.geometry.blob_size;
        let step = (self.settings.slice_size as u64).max(1 << 20);
        let mut h = Sha512::new();
        let mut off = 0;
        while off < size {
            let len = step.min(size - off);
            let b = retry(&self.settings.retry, "read back the upload", || {
                self.backend.read_range(fid, off, len)
            })
            .await?;
            if b.len() as u64 != len {
                return Err(Error::Integrity("the uploaded copy is too short".into()));
            }
            h.update(&b);
            off += len;
        }
        if h.finalize().as_slice() != sha.as_slice() {
            return Err(Error::Integrity(
                "the uploaded copy does not read back as sent; nothing was changed".into(),
            ));
        }
        Ok(())
    }

    /// Download the catalog just published and check it is ours.
    async fn confirm_published(&self, version: u64) -> Result<()> {
        let sqlite = self.download_snapshot(version).await?;
        let theirs = Catalog::meta_from_bytes(&sqlite, "commit_id")?;
        if theirs.is_none() || theirs != self.catalog.meta_get("commit_id")? {
            return Err(Error::Integrity(format!(
                "catalog v{version} does not read back as published"
            )));
        }
        Ok(())
    }

    /// Delete uploads the journal recorded that the catalog does not use, and drop the journal.
    async fn undo_journal_uploads(&self, j: &RepairJournal) -> Result<()> {
        for (new, used) in self.journal_uses(j)? {
            if !used {
                let _ = retry(&self.settings.retry, "remove an unused upload", || {
                    self.backend.delete(&new)
                })
                .await;
            }
        }
        RepairJournal::remove(&self.dir)
    }

    /// Every replacement the journal recorded, and whether the catalog uses it.
    fn journal_uses(&self, j: &RepairJournal) -> Result<Vec<(String, bool)>> {
        let mut out = Vec::new();
        for b in &j.blobs {
            let Some(new) = &b.new_id else { continue };
            let id: [u8; 16] = hex::decode(&b.blob_id)
                .ok()
                .and_then(|v| v.try_into().ok())
                .ok_or_else(|| Error::Integrity("repair journal names a bad blob id".into()))?;
            let used = self
                .catalog
                .blob(&id)?
                .is_some_and(|r| r.drive_file_id == *new);
            out.push((new.clone(), used));
        }
        for p in &j.parity {
            let Some(new) = &p.new_id else { continue };
            let used = self
                .catalog
                .parity_of(p.stripe_id)?
                .into_iter()
                .any(|r| r.idx as i64 == p.idx && r.drive_file_id == *new);
            out.push((new.clone(), used));
        }
        Ok(out)
    }

    /// Move the copies the repair replaced to the trash, then drop the journal.
    async fn retire_journal(&self, j: &RepairJournal) -> Result<()> {
        let keep: std::collections::HashSet<String> =
            self.journal_uses(j)?.into_iter().map(|(n, _)| n).collect();
        let mut old: Vec<String> = j.blobs.iter().flat_map(|b| b.old_ids.clone()).collect();
        old.extend(j.parity.iter().filter_map(|p| p.old_id.clone()));
        for o in old.into_iter().filter(|o| !keep.contains(o)) {
            match retry(
                &self.settings.retry,
                "move a damaged copy to the trash",
                || self.backend.trash(&o),
            )
            .await
            {
                Ok(()) | Err(Error::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        RepairJournal::remove(&self.dir)
    }

    /// After an interruption: finish a repair whose replacements the catalog uses (publish if
    /// needed, then retire the old copies), or remove replacements it does not use.
    pub(crate) async fn settle_repair_journal(&mut self) -> Result<Option<&'static str>> {
        let Some(j) = RepairJournal::load(&self.dir)? else {
            return Ok(None);
        };
        let uses = self.journal_uses(&j)?;
        if !uses.is_empty() && uses.iter().all(|(_, used)| *used) {
            if self.version() > self.state.uploaded_version {
                self.upload_snapshot().await?;
            }
            self.confirm_published(self.version()).await?;
            self.retire_journal(&j).await?;
            Ok(Some("finished"))
        } else {
            self.undo_journal_uploads(&j).await?;
            Ok(Some("undone"))
        }
    }

    async fn upload_parity_stage(
        &self,
        path: &std::path::Path,
    ) -> Result<([u8; 16], String, [u8; 64])> {
        let id = self.keys.names().new_parity_id();
        let key = parity_key(&self.keys, &id);
        let size = self.geometry.blob_size;
        let policy = self.settings.retry;
        let mut up = retry(&policy, "begin parity upload", || {
            self.backend.begin_blob(&id, size)
        })
        .await?;
        let f = std::fs::File::open(path)?;
        let mut h = Sha512::new();
        let step = self.settings.upload_chunk as u64;
        let mut off = 0;
        while off < size {
            let len = step.min(size - off) as usize;
            let mut buf = vec![0u8; len];
            f.read_exact_at(&mut buf, off)?;
            mask_xor(&key, off, &mut buf);
            h.update(&buf);
            let chunk = UploadChunk {
                offset: off,
                last: off + len as u64 == size,
                data: Bytes::from(buf),
            };
            if let Err(e) = upload_chunk_with_retry(&policy, &mut up, &chunk).await {
                up.abort().await;
                return Err(e);
            }
            off += len as u64;
        }
        let fid = finish_with_retry(&policy, &mut up).await?;
        Ok((id, fid, h.finalize().into()))
    }
}

enum Upload {
    File(PathBuf),
    Plain(Vec<u8>),
}

/// Check a rebuilt blob's header and every frame; return its plaintext (the written capacity).
fn verify_stage(
    keys: &crate::crypto::VaultKeys,
    g: crate::format::Geometry,
    id: &[u8; 16],
    path: &std::path::Path,
) -> Result<Vec<u8>> {
    let ct = std::fs::read(path)?;
    if ct.len() as u64 != g.blob_size {
        return Err(Error::Integrity("rebuilt blob has the wrong size".into()));
    }
    let h = BlobHeader::decode(keys, &ct[..BLOB_HEADER_LEN])?;
    if h.blob_id != *id {
        return Err(Error::Integrity("rebuilt blob names another blob".into()));
    }
    decrypt_frames(keys, g, id, 0, &ct[BLOB_HEADER_LEN..])
}
