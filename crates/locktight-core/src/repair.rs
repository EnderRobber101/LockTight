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
//!
//! What is read for a rebuild is checked on the way. Damage that was not known yet is noted, the
//! stripe stays as it is, and the next preview includes it.

use crate::backend::{NewObject, SealedNow, read_around, read_if_good, retry, send_object};
use crate::catalog::*;
use crate::check::{BlobDamage, Damage, ParityDamage};
use crate::consts::{BLOB_HEADER_LEN, FRAME_CIPHERTEXT};
use crate::control_files::ControlProblem;
use crate::error::{Error, Result};
use crate::format::{BlobBytes, BlobHeader, blob_name, decrypt_around};
use crate::local_blob::LocalBlob;
use crate::parity::{Need, ParityIdx, Rebuild, mask_xor, parity_key, plan_rebuild};
use crate::preflight::{BlobChange, ChangeSet, fmt_bytes};
use crate::reader::{BlobLoc, ReadFile, VerifySink, read_files};
use crate::stripes::ObjectFile;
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
    pub control: Vec<ControlProblem>,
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

/// Why a stripe was left as it is, when the parity may still cover all of the damage.
const MORE_DAMAGE: &str =
    "more damage was found in its group. Repair again: the next preview includes it";

/// What was made of one stripe.
enum Rebuilt {
    /// The data blobs and the parity, in stage files.
    Stages(Vec<([u8; 16], PathBuf)>, Vec<(i64, ParityIdx, PathBuf)>),
    /// Nothing: something that was read for it is damaged, too.
    MoreDamage(Damage),
}

/// Parity that cannot be used for a rebuild.
fn as_damaged(r: &ParityRow) -> ParityDamage {
    ParityDamage {
        stripe_id: r.stripe_id,
        idx: r.idx as u8,
        object: hex::encode(r.object_id),
        mismatch: true,
        ..Default::default()
    }
}

const JOURNAL: &str = "repair-journal.json";

pub(crate) fn journal_exists(vault_dir: &std::path::Path) -> bool {
    vault_dir.join(JOURNAL).exists()
}

impl RepairJournal {
    fn save(&self, dir: &std::path::Path) -> Result<()> {
        crate::home::save(&dir.join(JOURNAL), self)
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

/// The files that need this blob.
pub(crate) fn files_in_blob(c: &Catalog, id: &[u8; 16]) -> Result<Vec<String>> {
    let mut out = BTreeSet::new();
    for e in c.extents_in_blob(id)? {
        if let Some(n) = c.node(e.node_id)?
            && n.deleted_at.is_none()
        {
            out.insert(c.path_of(e.node_id)?);
        }
    }
    Ok(out.into_iter().collect())
}

impl Vault {
    pub(crate) fn repair_dir(&self) -> PathBuf {
        self.dir.join("repair")
    }

    fn files_in_blob(&self, id: &[u8; 16]) -> Result<Vec<String>> {
        files_in_blob(&self.catalog, id)
    }

    /// Work out what can be rebuilt and what it costs. Lists the storage folder; changes nothing.
    pub async fn plan_repair(&mut self) -> Result<RepairPlan> {
        let _awake = crate::power::stay_awake();
        let g = self.geometry;
        let size = g.blob_size;
        // What storage holds right now: name -> [(id, size)].
        let there = self.list_stored(true).await?;
        let c = &self.catalog;
        let _one_moment = c.one_moment()?;
        let mut listing: HashMap<&str, Vec<(&str, u64)>> = HashMap::new();
        for o in &there.objects {
            listing.entry(&o.name).or_default().push((&o.id, o.size));
        }
        let present = |name: &str, id: &str| {
            let v = listing.get(name);
            v.is_some_and(|v| v.contains(&(id, size))) || there.is_newer(id)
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
        let known = self.known_damage();
        // An interrupted repair may have replaced some of them.
        let mended = match crate::home::load(&self.dir.join(JOURNAL)) {
            Ok(j) => self.mended_blobs(&j)?,
            Err(_) => Vec::new(),
        };
        for d in known.blobs() {
            if mended.contains(&d.blob) {
                continue;
            }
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
            blob_damage.entry(id).or_insert_with(|| d.clone());
        }
        for d in &known.parity {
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
            } else if self.tail_plaintext_for(id).is_some() {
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
                        blob: p.file().to_string(),
                        live_bytes: 0,
                        detail: match &p {
                            ControlProblem::DamagedCopies(..) => {
                                format!("{p}; it goes to the trash")
                            }
                            _ => format!("{p}; a fresh copy is uploaded from this Mac"),
                        },
                    });
                    control.push(p);
                }
                Err(why) => unrepairable.push(Unrepairable {
                    object: p.file().to_string(),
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
            let files = match u.files.len() {
                0 => String::new(),
                n => format!(" ({n} file(s) affected)"),
            };
            (changes.notes).push(format!("cannot repair {}: {}{files}", u.object, u.reason));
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
        // It adds no files. And the recovery words can be right while the settings file that they
        // open is the one that needs the repair.
        if let Err(e) = self
            .begin_write_without_kit(journal_exists(&self.dir))
            .await
        {
            let _ = self.release().await;
            return Err(e);
        }
        let r = async {
            self.settle_repair_journal().await?;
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
                // The other Macs know the settings file by its checksum in the file list.
                if !self.config_is_known_to_all()? && self.is_published() {
                    self.txn_begin()?;
                    if let Err(e) = self.txn_commit() {
                        self.txn_rollback();
                        return Err(e);
                    }
                    self.upload_snapshot().await?;
                    rep.version = self.version();
                }
            }
            self.second_copies().await;
            Ok::<_, Error>(rep)
        }
        .await;
        // Whole blobs, which would stay on the disk after a repair that failed.
        let _ = std::fs::remove_dir_all(self.repair_dir());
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
                Ok(Rebuilt::Stages(b, p)) => (b, p),
                Ok(Rebuilt::MoreDamage(found)) => {
                    self.note_damage(&found)?;
                    failed.extend(fail(MORE_DAMAGE.into(), self)?);
                    continue;
                }
                Err(e) if e.is_about_the_object() => {
                    failed.extend(fail(format!("rebuild failed: {e}"), self)?);
                    continue;
                }
                // The connection or the room on this Mac's disk, for example.
                Err(e) => return Err(e),
            };
            self.progress.set_phase("verifying");
            let mut ok = Vec::new();
            let mut err = None;
            for (id, path) in &blobs {
                match LocalBlob::sealed(path, self.keys.clone(), g, *id) {
                    Ok(b) => ok.push((*id, path.clone(), b)),
                    Err(e) => {
                        err = Some(e);
                        break;
                    }
                }
            }
            if let Some(e) = err {
                // The other blobs were checked on the way, so it is the parity.
                let mut used = self.catalog.parity_of(sr.stripe_id)?;
                used.retain(|r| match r.idx {
                    ParityIdx::P => sr.need.p,
                    ParityIdx::Q => sr.need.q,
                });
                let why = match used.as_slice() {
                    [one] => {
                        let mut found = Damage::default();
                        found.add_parity(as_damaged(one));
                        self.note_damage(&found)?;
                        MORE_DAMAGE.into()
                    }
                    _ => format!(
                        "the rebuilt blob does not verify ({e}): group {} has more damage than its parity covers",
                        sr.stripe_id
                    ),
                };
                failed.extend(fail(why, self)?);
                continue;
            }
            for (id, path, b) in ok {
                locals.insert(id, Arc::new(b));
                good_blobs.push((id, path));
            }
            rebuilt_parity.extend(parity);
        }
        let tail_pt = plan
            .tail
            .and_then(|t| self.tail_plaintext_for(&t).map(|pt| (t, Bytes::from(pt))));
        if let Some((t, pt)) = &tail_pt {
            locals.insert(*t, Arc::new(LocalBlob::Memory(pt.clone())));
        }
        if locals.is_empty() && rebuilt_parity.is_empty() {
            return Ok(RepairReport {
                version: self.version(),
                failed,
                ..Default::default()
            });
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
        let mut files_verified = files.len();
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
            // A file can have data in another damaged blob, too. That is not about these.
            let (ours, others): (Vec<_>, Vec<_>) = (sink.unreadable.iter())
                .partition(|(_, d)| locals.contains_key(&d.blob) || d.blob == [0; 16]);
            files_verified -= others.len();
            let wrong = sink.bad.len() + sink.unhashed.len() + ours.len();
            if wrong > 0 {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(Error::Integrity(format!(
                    "{wrong} file(s) do not match their SHA-512 after the rebuild; nothing was changed"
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
                let beside = &journal.blobs[i].old_ids;
                let (fid, sha) = self.upload_rebuilt(id, beside, src).await?;
                journal.blobs[i].new_id = Some(fid.clone());
                journal.save(&self.dir)?;
                self.progress.set_phase("reading back");
                self.verify_uploaded(&fid, &sha).await?;
                new_blob_ids.push((*id, fid));
            }
            let mut new_parity: Vec<ParityRow> = Vec::new();
            for (j, (sid, idx, path)) in rebuilt_parity.iter().enumerate() {
                self.progress.set_phase("uploading");
                let (oid, fid, sha) = self.upload_parity_file(path).await?;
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
        let replaced = |d: &ParityDamage| {
            (new_parity.iter()).any(|r| r.stripe_id == d.stripe_id && r.idx as u8 == d.idx)
        };
        let known = self.known_damage().parity;
        let parity: Vec<String> = known
            .into_iter()
            .filter(replaced)
            .map(|d| d.object)
            .collect();
        self.clear_check_damage(&blobs, &parity)?;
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

    /// Rebuild one stripe's damage into stage files. The blobs that are read for it are checked
    /// frame by frame on the way, and what is rebuilt is checked afterwards as a whole blob.
    async fn rebuild_stripe(&self, sr: &StripeRepair, dir: &std::path::Path) -> Result<Rebuilt> {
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
                    let (b, _) = read_around(
                        &self.backend,
                        &self.settings.retry,
                        "download damaged blob",
                        &fid,
                        (off, len),
                        FRAME_CIPHERTEXT,
                    )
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
        // The header, and whole frames from the one with this number.
        let per = (self.settings.slice_size / FRAME_CIPHERTEXT).max(1) as u64;
        let head = BLOB_HEADER_LEN as u64;
        let mut work: Vec<(u64, u64, Option<u64>)> = Vec::new();
        for &(r0, rlen) in &sr.ranges {
            if r0 == 0 {
                work.push((0, head, None));
            }
            let mut f0 = r0.saturating_sub(head) / FRAME_CIPHERTEXT as u64;
            let end = (r0 + rlen).saturating_sub(head);
            let end = end.div_ceil(FRAME_CIPHERTEXT as u64);
            while f0 < end {
                let f1 = (f0 + per).min(end);
                let (o, l) = g.ct_span(f0, f1);
                work.push((o, l, Some(f0)));
                f0 = f1;
            }
        }
        let mut found = Damage::default();
        for (off, len, frame0) in work {
            {
                let mut range = Rebuild::new(len as usize);
                for &pos in &sr.need.data {
                    let fid = loc(pos)?;
                    let bid = members.iter().find(|(p, _)| *p == pos).unwrap().1;
                    let policy = &self.settings.retry;
                    let what = "read group member";
                    let b = read_if_good(&self.backend, policy, what, &fid, (off, len)).await?;
                    crate::progress::Progress::add(&self.progress.bytes_downloaded, len);
                    let mut bad = BlobDamage {
                        blob: hex::encode(bid),
                        ..Default::default()
                    };
                    match (&b, frame0) {
                        (Ok(b), None) => {
                            let h = BlobHeader::decode(&self.keys, b);
                            bad.bad_header = !h.is_ok_and(|h| h.blob_id == bid);
                        }
                        (Ok(b), Some(f0)) => {
                            let cipher = BlobHeader::v1(bid).cipher(&self.keys);
                            bad.bad_frames = decrypt_around(&cipher, g, f0, b).1;
                        }
                        (Err(_), None) => bad.bad_header = true,
                        (Err(_), Some(f0)) => {
                            let n = len.div_ceil(FRAME_CIPHERTEXT as u64);
                            bad.bad_frames = (f0..f0 + n).collect();
                        }
                    }
                    match b {
                        Ok(b) if !bad.bad_header && bad.bad_frames.is_empty() => {
                            range.add(pos, &b)?
                        }
                        _ => found.add_blob(&fid, &bad),
                    }
                }
                if !found.is_empty() {
                    // The rest of the group is still looked at, so that all of it is known.
                    continue;
                }
                let mut parity = [None, None];
                for (i, wanted) in [(ParityIdx::P, sr.need.p), (ParityIdx::Q, sr.need.q)] {
                    if !wanted {
                        continue;
                    }
                    let row = rows.iter().find(|r| r.idx == i);
                    let row = row.ok_or_else(|| Error::Integrity("parity row missing".into()))?;
                    let (policy, id) = (&self.settings.retry, &row.drive_file_id);
                    let b =
                        read_if_good(&self.backend, policy, "read parity", id, (off, len)).await?;
                    crate::progress::Progress::add(&self.progress.bytes_downloaded, len);
                    let Ok(b) = b else {
                        found.add_parity(as_damaged(row));
                        continue;
                    };
                    let mut v = b.to_vec();
                    mask_xor(&parity_key(&self.keys, &row.object_id), off, &mut v);
                    parity[i as usize] = Some(v);
                }
                if !found.is_empty() {
                    continue;
                }
                let [p, q] = &parity;
                let (data, np, nq) = range.finish(&erased, p.as_deref(), q.as_deref())?;
                for ((_, path), bytes) in stages.iter().zip(data.iter()) {
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(path)?
                        .write_all_at(bytes, off)?;
                }
                for (_, i, path) in &pstages {
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(path)?
                        .write_all_at(if *i == ParityIdx::P { &np } else { &nq }, off)?;
                }
            }
        }
        Ok(match found.is_empty() {
            true => Rebuilt::Stages(stages, pstages),
            false => Rebuilt::MoreDamage(found),
        })
    }

    /// Upload a rebuilt blob next to the copies that are there (`beside`). Returns its storage id
    /// and the SHA-512 of the stored bytes.
    async fn upload_rebuilt(
        &self,
        id: &[u8; 16],
        beside: &[String],
        from: &Upload,
    ) -> Result<(String, [u8; 64])> {
        let object = NewObject {
            id,
            total: self.geometry.blob_size,
            chunk: self.settings.upload_chunk,
            beside,
        };
        let policy = &self.settings.retry;
        match from {
            Upload::File(path) => {
                let mut f = ObjectFile {
                    file: std::fs::File::open(path)?,
                    mask: None,
                    sha512: Sha512::new(),
                };
                let fid = send_object(&self.backend, policy, object, &self.progress, &mut f);
                Ok((fid.await?, f.sha512.finalize().into()))
            }
            Upload::Plain(pt) => {
                let blob = Arc::new(BlobBytes::new(&self.keys, self.geometry, *id, pt.clone()));
                let sha = blob.sha512(object.chunk);
                let mut blob = SealedNow(blob);
                let fid = send_object(&self.backend, policy, object, &self.progress, &mut blob);
                Ok((fid.await?, sha))
            }
        }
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
    /// If that is not possible now, the journal stays, and the next repair begins with this.
    async fn undo_journal_uploads(&self, j: &RepairJournal) -> Result<()> {
        for (new, used) in self.journal_uses(j)? {
            if used {
                continue;
            }
            let gone = retry(&self.settings.retry, "remove an unused upload", || {
                self.backend.delete(&new)
            });
            match gone.await {
                Ok(()) | Err(Error::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        RepairJournal::remove(&self.dir)
    }

    /// The blobs (hex ids) that the catalog has the journal's replacement for.
    fn mended_blobs(&self, j: &RepairJournal) -> Result<Vec<String>> {
        let uses: std::collections::HashSet<String> = self
            .journal_uses(j)?
            .into_iter()
            .filter_map(|(new, used)| used.then_some(new))
            .collect();
        let mended = |b: &&JournalBlob| b.new_id.as_ref().is_some_and(|n| uses.contains(n));
        Ok(j.blobs
            .iter()
            .filter(mended)
            .map(|b| b.blob_id.clone())
            .collect())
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

    /// Move the copies the repair replaced to the trash, then drop the journal. What the catalog
    /// uses is never one of them: in a folder on a disk, a replacement has the name, and so the
    /// id, of the copy it replaces.
    async fn retire_journal(&self, j: &RepairJournal) -> Result<()> {
        let blobs = self.catalog.blobs()?.into_iter().map(|b| b.drive_file_id);
        let parity = self
            .catalog
            .all_parity()?
            .into_iter()
            .map(|r| r.drive_file_id);
        let keep: std::collections::HashSet<String> = blobs.chain(parity).collect();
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
        if !journal_exists(&self.dir) {
            return Ok(None);
        }
        let j: RepairJournal = match crate::home::load(&self.dir.join(JOURNAL)) {
            Ok(j) => j,
            Err(why) => {
                // The catalog says what the vault uses, so only what is left over is unknown.
                tracing::warn!("the record of the interrupted repair: {why}");
                self.notes.push(
                    "This Mac's record of a repair that was cut off was damaged. Your files are \
                     not affected. Clean Up finds what that repair left on storage."
                        .into(),
                );
                RepairJournal::remove(&self.dir)?;
                return Ok(Some("dropped"));
            }
        };
        let uses = self.journal_uses(&j)?;
        let mended = self.mended_blobs(&j)?;
        let done = if uses.len() == j.blobs.len() + j.parity.len() && uses.iter().all(|u| u.1) {
            if self.version() > self.state.uploaded_version {
                self.upload_snapshot().await?;
            }
            self.confirm_published(self.version()).await?;
            self.retire_journal(&j).await?;
            "finished"
        } else {
            self.undo_journal_uploads(&j).await?;
            "undone"
        };
        self.clear_check_damage(&mended, &[])?;
        Ok(Some(done))
    }
}

enum Upload {
    File(PathBuf),
    Plain(Bytes),
}
