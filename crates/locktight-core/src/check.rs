//! Full Check (plan §11): a resumable, deep verification of everything the vault stores.
//!
//! * Every blob is downloaded and checked: present, exactly one blob long, header and every 64 KiB
//!   frame's authentication tag (decrypted in memory; nothing but scratch is written to disk).
//! * Every file's SHA-512 is recomputed from the decrypted bytes as the blobs stream past, in
//!   whatever order the file's chunks turn up (out-of-order pieces wait in a small spill area).
//! * Every parity object is checked against the SHA-512 the signed catalog records and, stripe by
//!   stripe, against parity recomputed from the stripe's members.
//!
//! Progress is saved after every object in the vault's folder on this Mac, so a check can be paused
//! (Ctrl-C, a pause request, quitting) and continued later without downloading anything already
//! checked; a blob interrupted halfway is checked again from its start. If the vault changes in
//! between, new objects are added, removed ones dropped, and checked ones are not checked again.
//!
//! A check never changes the vault. Its report says what is damaged, which files are affected and
//! whether parity can rebuild it; `locktight repair` does the rebuilding.

use crate::backend::retry;
use crate::catalog::*;
use crate::consts::FRAME_PLAINTEXT;
use crate::consts::{BLOB_HEADER_LEN, FRAME_CIPHERTEXT};
use crate::error::{Error, Result};
use crate::format::BlobHeader;
use crate::home::write_atomic;
use crate::parity::{ParityFiles, ParityIdx, mask_xor, parity_key};
use crate::progress::Progress;
use crate::reader::{ChunkRef, chunks_of};
use crate::vault::Vault;
use base64::Engine as _;
use futures::StreamExt;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::digest::common::hazmat::SerializableState;
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Default)]
pub struct CheckOptions {
    /// Check only this fraction (0 < f ≤ 1) of the objects, chosen at random each run.
    pub sample: Option<f64>,
    /// Download at most this many bytes per second.
    pub max_rate: Option<u64>,
    /// Discard saved progress and start over.
    pub restart: bool,
}

/// What a check (or the rest of a paused one) will download.
#[derive(Clone, Debug, Default)]
pub struct CheckPlan {
    pub resuming: bool,
    pub objects_total: usize,
    pub objects_remaining: usize,
    pub bytes_remaining: u64,
    /// At the download speed measured by earlier checks, if known.
    pub est_secs: Option<u64>,
    pub sample: Option<f64>,
}

impl CheckPlan {
    /// The data-use notice shown before a check starts.
    pub fn notice(&self) -> String {
        let what = if self.resuming {
            "The rest of this check downloads"
        } else {
            "This check downloads"
        };
        let mut s = format!(
            "{what} about {} ({} object{}) from storage.",
            crate::preflight::fmt_bytes(self.bytes_remaining),
            self.objects_remaining,
            if self.objects_remaining == 1 { "" } else { "s" }
        );
        if let Some(secs) = self.est_secs {
            s.push_str(&format!(
                " At your recent speed that takes about {}.",
                fmt_duration(secs)
            ));
        }
        s.push_str(
            " On a slow or metered connection it can count against data caps. You can pause and continue at any time.",
        );
        s
    }
}

pub fn fmt_duration(secs: u64) -> String {
    if secs < 90 {
        format!("{secs} seconds")
    } else if secs < 90 * 60 {
        format!("{} minutes", secs.div_ceil(60))
    } else {
        format!("{:.1} hours", secs as f64 / 3600.0)
    }
}

/// A blob found missing or damaged.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlobDamage {
    /// Blob id (hex).
    pub blob: String,
    pub missing: bool,
    pub bad_header: bool,
    /// Frames whose authentication tag failed.
    pub bad_frames: Vec<u64>,
}

/// A parity object found missing or damaged.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParityDamage {
    pub stripe_id: i64,
    /// 0 = P, 1 = Q.
    pub idx: u8,
    /// Parity object id (hex).
    pub object: String,
    pub missing: bool,
    /// The stored bytes differ from what was uploaded (SHA-512 mismatch).
    pub bad_hash: bool,
    /// The stored parity does not match parity recomputed from the stripe's members.
    pub mismatch: bool,
}

impl BlobDamage {
    /// The blob's file name in storage (as `locktight inspect` shows it).
    pub fn name(&self) -> String {
        hex::decode(&self.blob)
            .ok()
            .and_then(|b| <[u8; 16]>::try_from(b).ok())
            .map(|id| crate::format::blob_name(&id))
            .unwrap_or_else(|| self.blob.clone())
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CheckReport {
    /// Every object in scope was checked (false while paused).
    pub complete: bool,
    pub sample: Option<f64>,
    pub catalog_version: u64,
    pub objects_checked: u64,
    pub bytes_downloaded: u64,
    pub damaged_blobs: Vec<BlobDamage>,
    pub damaged_parity: Vec<ParityDamage>,
    pub files_verified: u64,
    /// Files whose SHA-512 does not match although every frame passed (a catalog problem).
    pub files_bad: Vec<String>,
    /// Files with bytes in a damaged or missing blob.
    pub files_affected: Vec<String>,
    /// Files not verified: they changed during the check, or lie outside a sample.
    pub files_unverified: u64,
    pub stripes_compared: u64,
    pub notes: Vec<String>,
    /// Damage to the sealed vault config or the newest catalog snapshot on storage.
    #[serde(default)]
    pub control_problems: Vec<String>,
}

impl CheckReport {
    pub fn is_clean(&self) -> bool {
        self.control_problems.is_empty()
            && self.damaged_blobs.is_empty()
            && self.damaged_parity.is_empty()
            && self.files_bad.is_empty()
            && self.files_affected.is_empty()
    }
}

#[derive(Debug)]
pub enum CheckOutcome {
    Finished(CheckReport),
    Paused(CheckReport),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
enum Obj {
    Blob { id: String },
    Parity { stripe_id: i64, idx: u8, id: String },
}

impl Obj {
    fn key(&self) -> String {
        match self {
            Obj::Blob { id } | Obj::Parity { id, .. } => id.clone(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct StripeProgress {
    stripe_id: i64,
    /// Members expected (hex ids) and those folded into the scratch parity so far.
    members: BTreeSet<String>,
    folded: BTreeSet<String>,
    /// A member was damaged or the stripe changed: compare parity hashes only.
    tainted: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct FileProgress {
    next_chunk: usize,
    /// Serialized SHA-512 state (base64).
    hasher: String,
    /// Pieces waiting for earlier chunks: (chunk index, piece index), stored on disk.
    pending: Vec<(usize, usize)>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct CheckState {
    sample: Option<f64>,
    catalog_version: u64,
    queue: Vec<Obj>,
    done: BTreeSet<String>,
    report: CheckReport,
    stripe: Option<StripeProgress>,
    files: BTreeMap<i64, FileProgress>,
    /// Blobs found damaged (hex), for file attribution and parity comparison.
    damaged: BTreeSet<String>,
}

/// Whether the stored bytes `[off, off + len)` of a damaged blob are unreadable: anywhere in a
/// missing blob, otherwise only inside a frame that failed authentication. A damaged header
/// alone leaves every frame (and so every file) readable.
fn range_damaged(d: &BlobDamage, off: u64, len: u64) -> bool {
    if d.missing {
        return true;
    }
    let fpt = FRAME_PLAINTEXT as u64;
    let end = off + len.max(1);
    d.bad_frames.iter().any(|f| {
        let s = f * fpt;
        s < end && off < s + fpt
    })
}

fn hasher_to_string(h: &Sha512) -> String {
    base64::engine::general_purpose::STANDARD.encode(h.serialize().as_slice())
}

fn hasher_from_string(s: &str) -> Option<Sha512> {
    let b = base64::engine::general_purpose::STANDARD.decode(s).ok()?;
    let arr =
        sha2::digest::common::hazmat::SerializedState::<Sha512>::try_from(b.as_slice()).ok()?;
    Sha512::deserialize(&arr).ok()
}

/// Decrypt frames `[first, …)` from contiguous ciphertext, collecting the frames that fail their
/// tag (their plaintext is left as zeros) instead of stopping at the first.
fn decrypt_frames_lenient(
    cipher: &crate::crypto::FrameCipher,
    g: crate::format::Geometry,
    first: u64,
    ct: &[u8],
) -> (Vec<u8>, Vec<u64>) {
    let n = ct.len().div_ceil(FRAME_CIPHERTEXT) as u64;
    let (_, pt_len) = g.pt_span(first, first + n);
    let mut pt = vec![0u8; pt_len as usize];
    let bad: Vec<u64> = pt
        .par_chunks_mut(crate::consts::FRAME_PLAINTEXT)
        .zip(ct.par_chunks(FRAME_CIPHERTEXT))
        .enumerate()
        .filter_map(|(k, (o, c))| {
            let i = first + k as u64;
            if cipher.decrypt_frame(i, c, o).is_err() {
                o.fill(0);
                Some(i)
            } else {
                None
            }
        })
        .collect();
    (pt, bad)
}

/// Paces downloads to a byte rate.
struct Pacer {
    start: Instant,
    bytes: u64,
    rate: Option<u64>,
}

impl Pacer {
    async fn add(&mut self, n: u64) {
        self.bytes += n;
        if let Some(r) = self.rate.filter(|&r| r > 0) {
            let due = Duration::from_secs_f64(self.bytes as f64 / r as f64);
            let el = self.start.elapsed();
            if due > el {
                tokio::time::sleep(due - el).await;
            }
        }
    }
}

impl Vault {
    fn check_dir(&self) -> PathBuf {
        self.dir.join("check")
    }

    /// Ask a running check (in another process) to pause after its current slice.
    pub fn request_check_pause(&self) -> Result<()> {
        std::fs::create_dir_all(self.check_dir())?;
        std::fs::write(self.check_dir().join("pause"), b"")?;
        Ok(())
    }

    fn load_check_state(&self) -> Option<CheckState> {
        let b = std::fs::read(self.check_dir().join("state.json")).ok()?;
        serde_json::from_slice(&b).ok()
    }

    fn save_check_state(&self, st: &CheckState) -> Result<()> {
        write_atomic(
            &self.check_dir().join("state.json"),
            &serde_json::to_vec(st)?,
        )
    }

    /// When the last check on this Mac ran and how it ended (from its report file's time).
    pub fn last_check(&self) -> Option<crate::storage::LastCheck> {
        let at = |p: &std::path::Path| -> Option<i64> {
            let m = std::fs::metadata(p).ok()?.modified().ok()?;
            Some(m.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs() as i64)
        };
        let (report, when) = if let Some(st) = self.load_check_state() {
            (st.report, at(&self.check_dir().join("state.json"))?)
        } else {
            let p = self.check_dir().join("report.json");
            (
                serde_json::from_slice::<CheckReport>(&std::fs::read(&p).ok()?).ok()?,
                at(&p)?,
            )
        };
        Some(crate::storage::LastCheck {
            at: when,
            finished: report.complete,
            clean: report.is_clean(),
            sample: report.sample,
        })
    }

    /// The report of the last check on this Mac (finished or paused), if any.
    pub fn last_check_report(&self) -> Option<CheckReport> {
        if let Some(st) = self.load_check_state() {
            return Some(st.report);
        }
        let b = std::fs::read(self.check_dir().join("report.json")).ok()?;
        serde_json::from_slice(&b).ok()
    }

    /// Forget damage that a repair has fixed.
    pub(crate) fn clear_check_damage(&self, blobs: &[String], parity: &[String]) -> Result<()> {
        let path = self.check_dir().join("report.json");
        if let Ok(b) = std::fs::read(&path)
            && let Ok(mut r) = serde_json::from_slice::<CheckReport>(&b)
        {
            r.damaged_blobs.retain(|d| !blobs.contains(&d.blob));
            r.damaged_parity.retain(|d| !parity.contains(&d.object));
            r.files_affected.clear();
            r.notes
                .push("repaired since: run the check again for an up-to-date file list".into());
            write_atomic(&path, &serde_json::to_vec_pretty(&r)?)?;
        }
        Ok(())
    }

    /// Every object a full check covers, in check order: each stripe's members, then its parity,
    /// then blobs no stripe covers.
    fn check_objects(&self) -> Result<Vec<Obj>> {
        let c = &self.catalog;
        let mut out = Vec::new();
        let mut covered = HashSet::new();
        let seq: HashMap<[u8; 16], i64> =
            c.blobs()?.into_iter().map(|b| (b.blob_id, b.seq)).collect();
        for st in c.stripes()? {
            let mut members = c.stripe_members(st.stripe_id)?;
            members.sort_by_key(|(_, b)| seq.get(b).copied().unwrap_or(0));
            for (_, b) in members {
                covered.insert(b);
                out.push(Obj::Blob { id: hex::encode(b) });
            }
            for r in c.parity_of(st.stripe_id)? {
                out.push(Obj::Parity {
                    stripe_id: st.stripe_id,
                    idx: r.idx as u8,
                    id: hex::encode(r.object_id),
                });
            }
        }
        for b in c.blobs()? {
            if b.state != BlobState::PendingGc && !covered.contains(&b.blob_id) {
                out.push(Obj::Blob {
                    id: hex::encode(b.blob_id),
                });
            }
        }
        Ok(out)
    }

    fn sample_objects(objs: Vec<Obj>, frac: f64) -> Vec<Obj> {
        let n = ((objs.len() as f64 * frac).ceil() as usize).clamp(1.min(objs.len()), objs.len());
        let mut keyed: Vec<(u64, Obj)> = objs
            .into_iter()
            .map(|o| (u64::from_le_bytes(crate::crypto::random_array::<8>()), o))
            .collect();
        keyed.sort_by_key(|(k, _)| *k);
        keyed.into_iter().take(n).map(|(_, o)| o).collect()
    }

    /// Build or bring up to date the saved check state, without downloading anything.
    fn prepare_check(&self, opts: &CheckOptions) -> Result<(CheckState, bool)> {
        let saved = if opts.restart {
            None
        } else {
            self.load_check_state()
        };
        let version = self.version();
        match saved {
            Some(mut st) if st.sample == opts.sample || opts.sample.is_none() => {
                if st.catalog_version != version {
                    // The vault changed while paused: drop objects that are gone, add new ones.
                    let current = self.check_objects()?;
                    let keys: HashSet<String> = current.iter().map(|o| o.key()).collect();
                    st.queue.retain(|o| keys.contains(&o.key()));
                    if st.sample.is_none() {
                        let queued: HashSet<String> = st.queue.iter().map(|o| o.key()).collect();
                        for o in current {
                            if !st.done.contains(&o.key()) && !queued.contains(&o.key()) {
                                st.queue.push(o);
                            }
                        }
                    }
                    if let Some(sp) = &mut st.stripe {
                        let now: BTreeSet<String> = self
                            .catalog
                            .stripe_members(sp.stripe_id)?
                            .iter()
                            .map(|(_, b)| hex::encode(b))
                            .collect();
                        if now != sp.members {
                            sp.tainted = true;
                        }
                    }
                    // Files whose hashing was under way may have moved: count them unverified.
                    st.report.files_unverified += st.files.len() as u64;
                    st.files.clear();
                    let _ = std::fs::remove_dir_all(self.check_dir().join("pieces"));
                    st.report.notes.push(format!(
                        "the vault changed during the check (v{} -> v{version})",
                        st.catalog_version
                    ));
                    st.catalog_version = version;
                }
                Ok((st, true))
            }
            _ => {
                let _ = std::fs::remove_dir_all(self.check_dir());
                let mut queue = self.check_objects()?;
                if let Some(f) = opts.sample {
                    queue = Self::sample_objects(queue, f);
                }
                let st = CheckState {
                    sample: opts.sample,
                    catalog_version: version,
                    queue,
                    report: CheckReport {
                        sample: opts.sample,
                        catalog_version: version,
                        ..Default::default()
                    },
                    ..Default::default()
                };
                Ok((st, false))
            }
        }
    }

    /// What the check (or the rest of a paused one) will download. Changes nothing remotely.
    pub fn plan_check(&self, opts: &CheckOptions) -> Result<CheckPlan> {
        let (st, resuming) = self.prepare_check(opts)?;
        let total = st.queue.len() + st.done.len();
        let bytes = st.queue.len() as u64 * self.geometry.blob_size;
        Ok(CheckPlan {
            resuming,
            objects_total: total,
            objects_remaining: st.queue.len(),
            bytes_remaining: bytes,
            est_secs: self
                .state
                .recent_download_bps
                .filter(|&b| b > 0)
                .map(|bps| bytes.div_ceil(bps)),
            sample: st.sample,
        })
    }

    /// Run (or continue) the Full Check. Stops early, saving progress, when `cancel` is set or a
    /// pause is requested with [`Vault::request_check_pause`].
    pub async fn check(
        &mut self,
        opts: &CheckOptions,
        cancel: Arc<AtomicBool>,
    ) -> Result<CheckOutcome> {
        let _awake = crate::power::stay_awake();
        self.sync_down(false).await?;
        let (mut st, _) = self.prepare_check(opts)?;
        let _ = std::fs::remove_file(self.check_dir().join("pause"));
        std::fs::create_dir_all(self.check_dir())?;
        self.save_check_state(&st)?;
        self.progress.reset();
        self.progress.set_phase("checking");
        self.progress.total_bytes.store(
            st.queue.len() as u64 * self.geometry.blob_size,
            Ordering::Relaxed,
        );
        let listing: HashMap<String, (String, u64)> =
            retry(&self.settings.retry, "list folder", || self.backend.list())
                .await?
                .into_iter()
                .map(|o| (o.name, (o.id, o.size)))
                .collect();
        let mut pacer = Pacer {
            start: Instant::now(),
            bytes: 0,
            rate: opts.max_rate,
        };
        let mut chunk_cache: HashMap<i64, Vec<ChunkRef>> = HashMap::new();
        let mut pending: HashMap<(i64, usize, usize), Vec<u8>> = self.load_pending(&st)?;
        let session_start = Instant::now();
        let mut session_bytes = 0u64;
        let paused = |c: &Arc<AtomicBool>, dir: &PathBuf| {
            c.load(Ordering::Relaxed) || dir.join("pause").exists()
        };
        let dir = self.check_dir();
        while let Some(obj) = st.queue.first().cloned() {
            if paused(&cancel, &dir) {
                return self.pause_check(st, &pending, session_bytes, session_start);
            }
            let res = match &obj {
                Obj::Blob { id } => {
                    self.check_one_blob(
                        id,
                        &listing,
                        &mut st,
                        &mut pacer,
                        &mut chunk_cache,
                        &mut pending,
                        &cancel,
                    )
                    .await
                }
                Obj::Parity { stripe_id, idx, id } => {
                    self.check_one_parity(
                        *stripe_id, *idx, id, &listing, &mut st, &mut pacer, &cancel,
                    )
                    .await
                }
            };
            match res {
                Ok(Some(n)) => {
                    session_bytes += n;
                    st.report.bytes_downloaded += n;
                    st.report.objects_checked += 1;
                    st.done.insert(obj.key());
                    st.queue.remove(0);
                    self.save_check_state(&st)?;
                }
                Ok(None) => {
                    // Interrupted mid-object: it is checked again from its start next time.
                    return self.pause_check(st, &pending, session_bytes, session_start);
                }
                Err(e) => {
                    self.save_check_state(&st)?;
                    return Err(e);
                }
            }
        }
        st.report.control_problems = self
            .check_control_files()
            .await?
            .iter()
            .map(|p| p.to_string())
            .collect();
        self.finish_check(st, session_bytes, session_start)
    }

    fn record_speed(&mut self, bytes: u64, since: Instant) -> Result<()> {
        let secs = since.elapsed().as_secs_f64();
        if bytes >= 4 * 1024 * 1024 && secs > 0.5 {
            self.state.recent_download_bps = Some((bytes as f64 / secs) as u64);
            self.save_state()?;
        }
        Ok(())
    }

    fn pause_check(
        &mut self,
        mut st: CheckState,
        pending: &HashMap<(i64, usize, usize), Vec<u8>>,
        bytes: u64,
        since: Instant,
    ) -> Result<CheckOutcome> {
        let pdir = self.check_dir().join("pieces");
        let _ = std::fs::remove_dir_all(&pdir);
        std::fs::create_dir_all(&pdir)?;
        for (fp_node, fp) in st.files.iter_mut() {
            fp.pending.clear();
            for ((n, c, p), data) in pending {
                if n == fp_node {
                    std::fs::write(pdir.join(format!("{n}-{c}-{p}")), data)?;
                    fp.pending.push((*c, *p));
                }
            }
        }
        st.report.complete = false;
        let _ = std::fs::remove_file(self.check_dir().join("pause"));
        self.save_check_state(&st)?;
        self.record_speed(bytes, since)?;
        Ok(CheckOutcome::Paused(st.report))
    }

    fn load_pending(&self, st: &CheckState) -> Result<HashMap<(i64, usize, usize), Vec<u8>>> {
        let pdir = self.check_dir().join("pieces");
        let mut out = HashMap::new();
        for (n, fp) in &st.files {
            for (c, p) in &fp.pending {
                let data = std::fs::read(pdir.join(format!("{n}-{c}-{p}")))?;
                out.insert((*n, *c, *p), data);
            }
        }
        Ok(out)
    }

    fn finish_check(
        &mut self,
        mut st: CheckState,
        bytes: u64,
        since: Instant,
    ) -> Result<CheckOutcome> {
        let c = &self.catalog;
        // Files with bytes in damaged or missing blobs.
        let mut affected: BTreeSet<String> = BTreeSet::new();
        for d in &st.report.damaged_blobs {
            if let Ok(b) = hex::decode(&d.blob)
                && let Ok(id) = <[u8; 16]>::try_from(b.as_slice())
            {
                for e in c.extents_in_blob(&id)? {
                    if range_damaged(d, e.blob_offset, e.compressed_len)
                        && let Some(n) = c.node(e.node_id)?
                        && n.deleted_at.is_none()
                    {
                        affected.insert(c.path_of(e.node_id)?);
                    }
                }
            }
        }
        // Files never completed (outside a sample, or behind damage).
        for n in st.files.keys() {
            let path = c.path_of(*n)?;
            if !affected.contains(&path) {
                st.report.files_unverified += 1;
            }
        }
        // Empty files have no extents: verify them here.
        if st.sample.is_none() {
            for (_, n) in c.subtree(ROOT_ID, false)? {
                if n.node_type == NodeType::File
                    && n.size_bytes == 0
                    && c.extents_of(n.node_id)?.is_empty()
                {
                    if n.sha512.as_deref() == Some(&Sha512::digest([])[..]) {
                        st.report.files_verified += 1;
                    } else {
                        st.report.files_bad.push(c.path_of(n.node_id)?);
                    }
                }
            }
        }
        st.report.files_affected = affected.into_iter().collect();
        st.report.complete = true;
        let report = st.report.clone();
        write_atomic(
            &self.check_dir().join("report.json"),
            &serde_json::to_vec_pretty(&report)?,
        )?;
        let _ = std::fs::remove_file(self.check_dir().join("state.json"));
        let _ = std::fs::remove_dir_all(self.check_dir().join("pieces"));
        let _ = std::fs::remove_dir_all(self.check_dir().join("stripe"));
        self.record_speed(bytes, since)?;
        Ok(CheckOutcome::Finished(report))
    }

    /// Check one blob. `Ok(None)` means it was interrupted (nothing about it is recorded).
    #[allow(clippy::too_many_arguments)]
    async fn check_one_blob(
        &self,
        id_hex: &str,
        listing: &HashMap<String, (String, u64)>,
        st: &mut CheckState,
        pacer: &mut Pacer,
        chunk_cache: &mut HashMap<i64, Vec<ChunkRef>>,
        pending: &mut HashMap<(i64, usize, usize), Vec<u8>>,
        cancel: &Arc<AtomicBool>,
    ) -> Result<Option<u64>> {
        let id: [u8; 16] = hex::decode(id_hex)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| Error::Integrity("bad blob id in check state".into()))?;
        let Some(row) = self.catalog.blob(&id)? else {
            return Ok(Some(0));
        };
        if row.state == BlobState::PendingGc {
            return Ok(Some(0));
        }
        let g = self.geometry;
        let member = self.catalog.member_of(&id)?;
        // Stripe bookkeeping for the parity comparison.
        if st.sample.is_none()
            && let Some((sid, _)) = member
            && st.stripe.as_ref().map(|s| s.stripe_id) != Some(sid)
        {
            self.start_stripe(st, sid)?;
        }
        let name = crate::format::blob_name(&id);
        let present = listing
            .get(&name)
            .map(|(_, sz)| *sz == g.blob_size)
            .unwrap_or(false);
        if !present {
            st.report.damaged_blobs.push(BlobDamage {
                blob: id_hex.to_string(),
                missing: true,
                ..Default::default()
            });
            st.damaged.insert(id_hex.to_string());
            if let Some(sp) = &mut st.stripe {
                sp.tainted = true;
            }
            self.drop_file_tracks_for(&id, st, pending)?;
            return Ok(Some(0));
        }
        // Download: header, then frame-aligned slices (a few in flight at once).
        let stage = self.check_dir().join("blob.stage");
        let stage_f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&stage)?;
        let header = retry(&self.settings.retry, "check blob", || {
            self.backend
                .read_range(&row.drive_file_id, 0, BLOB_HEADER_LEN as u64)
        })
        .await?;
        stage_f.write_all_at(&header, 0)?;
        let mut downloaded = header.len() as u64;
        let bad_header = BlobHeader::decode(&self.keys, &header)
            .map(|h| h.blob_id != id)
            .unwrap_or(true);
        let cipher = Arc::new(BlobHeader::v1(id).cipher(&self.keys));
        let per = (self.settings.slice_size / FRAME_CIPHERTEXT).max(1) as u64;
        let n = g.frame_count();
        let spans: Vec<(u64, u64)> = (0..n.div_ceil(per))
            .map(|i| (i * per, ((i + 1) * per).min(n)))
            .collect();
        let mut pt = vec![0u8; g.capacity() as usize];
        let mut bad_frames = Vec::new();
        let backend = self.backend.clone();
        let policy = self.settings.retry;
        let fid = row.drive_file_id.clone();
        let mut stream = futures::stream::iter(spans.into_iter().map(|(f0, f1)| {
            let backend = backend.clone();
            let fid = fid.clone();
            async move {
                let (off, len) = g.ct_span(f0, f1);
                let r = retry(&policy, "check blob", || backend.read_range(&fid, off, len)).await;
                (f0, off, len, r)
            }
        }))
        .buffered(self.settings.download_concurrency.clamp(1, 4));
        while let Some((f0, off, len, r)) = stream.next().await {
            let ct = r?;
            if ct.len() as u64 != len {
                return Err(Error::Integrity("short read while checking a blob".into()));
            }
            stage_f.write_all_at(&ct, off)?;
            let c2 = cipher.clone();
            let (slice_pt, bad) = tokio::task::spawn_blocking(move || {
                decrypt_frames_lenient(c2.as_ref(), g, f0, &ct)
            })
            .await
            .map_err(|e| Error::Backend(e.to_string()))?;
            let (pt_off, _) = g.pt_span(f0, f0);
            pt[pt_off as usize..pt_off as usize + slice_pt.len()].copy_from_slice(&slice_pt);
            bad_frames.extend(bad);
            downloaded += len;
            Progress::add(&self.progress.bytes_downloaded, len);
            pacer.add(len).await;
            if cancel.load(Ordering::Relaxed) || self.check_dir().join("pause").exists() {
                drop(stage_f);
                let _ = std::fs::remove_file(&stage);
                return Ok(None);
            }
        }
        drop(stream);
        bad_frames.sort_unstable();
        let damaged = bad_header || !bad_frames.is_empty();
        if damaged {
            st.report.damaged_blobs.push(BlobDamage {
                blob: id_hex.to_string(),
                missing: false,
                bad_header,
                bad_frames: bad_frames.clone(),
            });
            st.damaged.insert(id_hex.to_string());
        }
        // Parity comparison: fold this member's stored bytes into the scratch parity.
        if let (Some((sid, pos)), Some(sp)) = (member, st.stripe.as_mut())
            && sp.stripe_id == sid
        {
            if damaged {
                sp.tainted = true;
            } else if !sp.tainted && !sp.folded.contains(id_hex) {
                let files = self.stripe_scratch(sid)?;
                let step = self.settings.slice_size.max(1) as u64;
                let mut off = 0;
                while off < g.blob_size {
                    let len = step.min(g.blob_size - off) as usize;
                    let mut buf = vec![0u8; len];
                    stage_f.read_exact_at(&mut buf, off)?;
                    files.fold_at(pos, off, &buf)?;
                    off += len as u64;
                }
                sp.folded.insert(id_hex.to_string());
            }
        }
        drop(stage_f);
        let _ = std::fs::remove_file(&stage);
        // File hashes from the decrypted bytes. Files with bytes in a bad frame are dropped
        // there; the rest of a damaged blob's files are still verified.
        self.hash_files_in_blob(&id, &pt, st, chunk_cache, pending)?;
        Ok(Some(downloaded))
    }

    fn stripe_scratch(&self, stripe_id: i64) -> Result<ParityFiles> {
        let d = self.check_dir().join("stripe");
        let m = self.catalog.stripe(stripe_id)?.map(|s| s.m).unwrap_or(2);
        Ok(ParityFiles {
            p: d.join(format!("{stripe_id}-p.bin")),
            q: (m >= 2).then(|| d.join(format!("{stripe_id}-q.bin"))),
        })
    }

    fn start_stripe(&self, st: &mut CheckState, stripe_id: i64) -> Result<()> {
        let d = self.check_dir().join("stripe");
        let _ = std::fs::remove_dir_all(&d);
        let m = self.catalog.stripe(stripe_id)?.map(|s| s.m).unwrap_or(2);
        ParityFiles::create_zeroed(&d, &stripe_id.to_string(), m, self.geometry.blob_size)?;
        let members = self
            .catalog
            .stripe_members(stripe_id)?
            .iter()
            .map(|(_, b)| hex::encode(b))
            .collect();
        st.stripe = Some(StripeProgress {
            stripe_id,
            members,
            folded: BTreeSet::new(),
            // Members checked before this stripe started (a resumed, reordered check) cannot be
            // folded in any more.
            tainted: false,
        });
        if let Some(sp) = &mut st.stripe
            && sp.members.iter().any(|m| st.done.contains(m))
        {
            sp.tainted = true;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn check_one_parity(
        &self,
        stripe_id: i64,
        idx: u8,
        id_hex: &str,
        listing: &HashMap<String, (String, u64)>,
        st: &mut CheckState,
        pacer: &mut Pacer,
        cancel: &Arc<AtomicBool>,
    ) -> Result<Option<u64>> {
        let oid: [u8; 16] = hex::decode(id_hex)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| Error::Integrity("bad parity id in check state".into()))?;
        let Some(row) = self.catalog.parity_by_object(&oid)? else {
            return Ok(Some(0));
        };
        let g = self.geometry;
        let name = crate::format::blob_name(&oid);
        let present = listing
            .get(&name)
            .map(|(_, sz)| *sz == g.blob_size)
            .unwrap_or(false);
        let mut damage = ParityDamage {
            stripe_id,
            idx,
            object: id_hex.to_string(),
            ..Default::default()
        };
        let mut downloaded = 0u64;
        if !present {
            damage.missing = true;
        } else {
            // Compare with recomputed parity only when every member was folded cleanly.
            let compare = match &st.stripe {
                Some(sp) => {
                    st.sample.is_none()
                        && sp.stripe_id == stripe_id
                        && !sp.tainted
                        && sp.folded == sp.members
                }
                None => false,
            };
            let scratch = if compare {
                Some(self.stripe_scratch(stripe_id)?)
            } else {
                None
            };
            let key = parity_key(&self.keys, &oid);
            let mut h = Sha512::new();
            let step = self.settings.slice_size.max(1) as u64;
            let mut off = 0;
            let mut mismatch = false;
            while off < g.blob_size {
                let len = step.min(g.blob_size - off);
                let data = retry(&self.settings.retry, "check parity", || {
                    self.backend.read_range(&row.drive_file_id, off, len)
                })
                .await?;
                if data.len() as u64 != len {
                    return Err(Error::Integrity("short read while checking parity".into()));
                }
                h.update(&data);
                if let Some(s) = &scratch {
                    let mut plain = data.to_vec();
                    mask_xor(&key, off, &mut plain);
                    let path = s
                        .path(ParityIdx::from_index(idx as i64).unwrap_or(ParityIdx::P))
                        .ok_or_else(|| Error::Integrity("stripe scratch is missing".into()))?;
                    let f = std::fs::File::open(path)?;
                    let mut want = vec![0u8; len as usize];
                    f.read_exact_at(&mut want, off)?;
                    if want != plain {
                        mismatch = true;
                    }
                }
                downloaded += len;
                off += len;
                Progress::add(&self.progress.bytes_downloaded, len);
                pacer.add(len).await;
                if cancel.load(Ordering::Relaxed) || self.check_dir().join("pause").exists() {
                    return Ok(None);
                }
            }
            let got: [u8; 64] = h.finalize().into();
            damage.bad_hash = got != row.sha512;
            damage.mismatch = scratch.is_some() && mismatch && !damage.bad_hash;
            if scratch.is_some()
                && !damage.bad_hash
                && !mismatch
                && idx as usize + 1 == row_count(self, stripe_id)?
            {
                st.report.stripes_compared += 1;
            }
        }
        if damage.missing || damage.bad_hash || damage.mismatch {
            st.report.damaged_parity.push(damage);
        }
        // The stripe's last parity object closes its comparison.
        if idx as usize + 1 >= row_count(self, stripe_id)?
            && st.stripe.as_ref().map(|s| s.stripe_id) == Some(stripe_id)
        {
            st.stripe = None;
            let _ = std::fs::remove_dir_all(self.check_dir().join("stripe"));
        }
        Ok(Some(downloaded))
    }

    /// Damaged blob: stop hashing files that have bytes in it (they are reported as affected).
    /// Forget the hashing progress of every file with bytes in a missing blob.
    fn drop_file_tracks_for(
        &self,
        id: &[u8; 16],
        st: &mut CheckState,
        pending: &mut HashMap<(i64, usize, usize), Vec<u8>>,
    ) -> Result<()> {
        for e in self.catalog.extents_in_blob(id)? {
            st.files.remove(&e.node_id);
            pending.retain(|(n, _, _), _| *n != e.node_id);
        }
        Ok(())
    }

    fn hash_files_in_blob(
        &self,
        id: &[u8; 16],
        pt: &[u8],
        st: &mut CheckState,
        chunk_cache: &mut HashMap<i64, Vec<ChunkRef>>,
        pending: &mut HashMap<(i64, usize, usize), Vec<u8>>,
    ) -> Result<()> {
        let c = &self.catalog;
        let extents = c.extents_in_blob(id)?;
        let mut nodes: Vec<i64> = extents.iter().map(|e| e.node_id).collect();
        nodes.sort_unstable();
        nodes.dedup();
        for node in nodes {
            let Some(nrow) = c.node(node)? else { continue };
            if nrow.node_type != NodeType::File {
                continue;
            }
            // A file another damaged blob already disqualified stays out.
            let chunks = match chunk_cache.get(&node) {
                Some(ch) => ch.clone(),
                None => {
                    let ch = chunks_of(&c.extents_of(node)?)?;
                    chunk_cache.insert(node, ch.clone());
                    ch
                }
            };
            let hit = chunks.iter().flat_map(|ch| ch.pieces.iter()).any(|p| {
                let h = hex::encode(p.blob_id);
                st.damaged.contains(&h)
                    && st
                        .report
                        .damaged_blobs
                        .iter()
                        .find(|d| d.blob == h)
                        .is_none_or(|d| range_damaged(d, p.blob_offset, p.compressed_len))
            });
            if hit {
                st.files.remove(&node);
                pending.retain(|(n, _, _), _| *n != node);
                continue;
            }
            let fp = st.files.entry(node).or_insert_with(|| FileProgress {
                next_chunk: 0,
                hasher: hasher_to_string(&Sha512::new()),
                pending: Vec::new(),
            });
            // Stash this blob's pieces of the file.
            for (ci, ch) in chunks.iter().enumerate() {
                if ci < fp.next_chunk {
                    continue;
                }
                for (pi, p) in ch.pieces.iter().enumerate() {
                    if p.blob_id == *id {
                        let s = p.blob_offset as usize;
                        let e = s + p.compressed_len as usize;
                        if e > pt.len() {
                            return Err(Error::Integrity(format!(
                                "node {node}: extent runs past its blob"
                            )));
                        }
                        pending.insert((node, ci, pi), pt[s..e].to_vec());
                    }
                }
            }
            // Feed every chunk that is now complete and next in file order.
            let mut hasher = hasher_from_string(&fp.hasher)
                .ok_or_else(|| Error::Integrity("check state has a corrupt hash state".into()))?;
            let mut bad = false;
            while fp.next_chunk < chunks.len() {
                let ci = fp.next_chunk;
                let ch = &chunks[ci];
                if !(0..ch.pieces.len()).all(|pi| pending.contains_key(&(node, ci, pi))) {
                    break;
                }
                let mut stored = Vec::new();
                for pi in 0..ch.pieces.len() {
                    stored.extend(pending.remove(&(node, ci, pi)).unwrap());
                }
                match ch.compression {
                    Compression::None => hasher.update(&stored),
                    Compression::Zstd => {
                        match zstd::bulk::decompress(&stored, ch.uncompressed_len as usize) {
                            Ok(d) if d.len() as u64 == ch.uncompressed_len => hasher.update(&d),
                            _ => {
                                bad = true;
                                break;
                            }
                        }
                    }
                    Compression::ZstdCont => {
                        bad = true;
                        break;
                    }
                }
                fp.next_chunk += 1;
            }
            let finished = !bad && fp.next_chunk == chunks.len();
            if bad || finished {
                let path = c.path_of(node)?;
                let ok = !bad && nrow.sha512.as_deref() == Some(&hasher.clone().finalize()[..]);
                if nrow.deleted_at.is_none() {
                    if ok {
                        st.report.files_verified += 1;
                    } else {
                        st.report.files_bad.push(path);
                    }
                }
                st.files.remove(&node);
                pending.retain(|(n, _, _), _| *n != node);
                chunk_cache.remove(&node);
            } else {
                fp.hasher = hasher_to_string(&hasher);
            }
        }
        Ok(())
    }
}

fn row_count(v: &Vault, stripe_id: i64) -> Result<usize> {
    Ok(v.catalog.parity_of(stripe_id)?.len())
}
