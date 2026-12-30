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

use crate::backend::{Stored, read_around};
use crate::catalog::*;
use crate::consts::FRAME_PLAINTEXT;
use crate::consts::{BLOB_HEADER_LEN, FRAME_CIPHERTEXT};
use crate::error::{Error, Result};
use crate::format::{BlobHeader, decrypt_around};
use crate::home;
use crate::parity::{ParityFiles, ParityIdx, mask_xor, parity_key};
use crate::progress::Progress;
use crate::reader::{ChunkRef, chunks_of};
use crate::vault::Vault;
use base64::Engine as _;
use futures::StreamExt;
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
    /// How many objects a paused check has already looked at that this one does not continue.
    pub discards: Option<usize>,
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
        if self.resuming && self.sample.is_some() {
            s.push_str(
                " It is a paused quick check, which looks at some of the objects only. Start over \
                 for a full check.",
            );
        }
        if let Some(n) = self.discards {
            s.push_str(&format!(
                " A paused check has already looked at {n} object{}. It cannot be continued once \
                 this one starts.",
                if n == 1 { "" } else { "s" }
            ));
        }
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
    /// Frames whose authentication tag failed, or that could not be read.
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

impl BlobDamage {
    fn add(&mut self, more: &BlobDamage) {
        self.missing |= more.missing;
        self.bad_header |= more.bad_header;
        self.bad_frames.extend(&more.bad_frames);
        self.bad_frames.sort_unstable();
        self.bad_frames.dedup();
    }
}

/// Damage that is known without the last check, in the folder `check`: what an earlier one found and
/// this one has not looked at, and what a repair came across.
const KNOWN: &str = "known.json";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct Damage {
    /// Each with the id of the stored file. Another one now means that the blob was replaced.
    blobs: Vec<(String, BlobDamage)>,
    pub parity: Vec<ParityDamage>,
}

impl Damage {
    pub(crate) fn add_blob(&mut self, stored: &str, d: &BlobDamage) {
        match self.blobs.iter_mut().find(|(_, o)| o.blob == d.blob) {
            Some((_, o)) => o.add(d),
            None => self.blobs.push((stored.to_string(), d.clone())),
        }
    }

    pub(crate) fn add_parity(&mut self, d: ParityDamage) {
        if !self.parity.iter().any(|o| o.object == d.object) {
            self.parity.push(d);
        }
    }

    pub(crate) fn blobs(&self) -> impl Iterator<Item = &BlobDamage> {
        self.blobs.iter().map(|(_, d)| d)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.blobs.is_empty() && self.parity.is_empty()
    }

    fn forget(&mut self, looked_at: impl Fn(&str) -> bool) {
        self.blobs.retain(|(_, d)| !looked_at(&d.blob));
        self.parity.retain(|d| !looked_at(&d.object));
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
    /// Files not verified: they lie outside a sample, the vault changed during the check, or the
    /// check was cut off while it looked at them.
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
    /// What the scratch parity had in it (SHA-512, P then Q) when the check stopped. While one
    /// runs, and after one that was killed, nobody knows.
    #[serde(default)]
    sums: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct FileProgress {
    next_chunk: usize,
    /// Serialized SHA-512 state (base64).
    hasher: String,
    /// What the file was then ([`shape_of`]).
    #[serde(default)]
    shape: String,
}

/// A sign of the contents of a file and of how they are cut into pieces. When its data is moved,
/// as by an upload that goes on in the newest blob, that stays the same.
fn shape_of(n: &NodeRow, extents: &[ExtentRow]) -> String {
    let mut h = Sha512::new();
    h.update(n.sha512.as_deref().unwrap_or_default());
    for e in extents {
        h.update(e.compressed_len.to_le_bytes());
        h.update(e.uncompressed_len.to_le_bytes());
        h.update(e.compression.as_str());
    }
    hex::encode(&h.finalize()[..16])
}

/// A file, with the beginning of the SHA-512 of its contents.
type Contents = (i64, [u8; 8]);

fn contents(n: &NodeRow) -> Contents {
    let sha = n.sha512.as_deref().and_then(|h| h.first_chunk());
    (n.node_id, sha.copied().unwrap_or_default())
}

/// The files that were found right, one after the other, in the folder `check`.
const RIGHT: &str = "verified";
const RIGHT_LEN: usize = 16;

/// The blob that is being looked at, in the folder `check`.
const STAGE: &str = "blob.stage";

/// Pieces of files that wait for an earlier one, by file, chunk and piece.
type Waiting = HashMap<(i64, usize, usize), Vec<u8>>;

fn piece_name((node, chunk, piece): &(i64, usize, usize)) -> String {
    format!("{node}-{chunk}-{piece}")
}

fn piece_of(name: &str) -> Option<(i64, usize, usize)> {
    let mut n = name.split('-');
    let k = (
        n.next()?.parse().ok()?,
        n.next()?.parse().ok()?,
        n.next()?.parse().ok()?,
    );
    n.next().is_none().then_some(k)
}

fn sum_of(data: &[u8]) -> String {
    hex::encode(&crate::crypto::sha512(data)[..16])
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct CheckState {
    sample: Option<f64>,
    catalog_version: u64,
    /// The commit that made this version: two Macs can both make one with the same number.
    #[serde(default)]
    commit: Option<String>,
    queue: Vec<Obj>,
    done: BTreeSet<String>,
    report: CheckReport,
    stripe: Option<StripeProgress>,
    files: BTreeMap<i64, FileProgress>,
    /// Blobs found damaged (hex), for file attribution and parity comparison.
    damaged: BTreeSet<String>,
    /// Their ids in storage then. Another one now means that the blob was replaced.
    #[serde(default)]
    damaged_as: BTreeMap<String, String>,
    /// Files that were half-way through when their data was moved in such a way that a part of it
    /// is not seen again.
    #[serde(default)]
    cut: BTreeSet<i64>,
    /// How many files the list [`RIGHT`] has. Checks of older versions did not keep one.
    #[serde(default)]
    right: Option<u64>,
    /// Files with wrong contents.
    #[serde(default)]
    wrong: BTreeSet<Contents>,
    /// The pieces in `check/pieces` ([`piece_name`]), with checksums.
    #[serde(default)]
    pieces: BTreeMap<String, String>,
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

/// A check while it runs.
struct Run {
    st: CheckState,
    /// What storage holds, compared with the file list that the check is about.
    there: Stored,
    /// Where the pieces of the files are that are being hashed, and their shape.
    chunks: HashMap<i64, (String, Vec<ChunkRef>)>,
    waiting: Waiting,
    /// Files found right that are not in the list [`RIGHT`] yet.
    right: Vec<Contents>,
    pacer: Pacer,
    cancel: Arc<AtomicBool>,
}

impl Run {
    fn forget(&mut self, node: i64) {
        self.st.files.remove(&node);
        self.chunks.remove(&node);
        self.waiting.retain(|(n, _, _), _| *n != node);
    }

    /// After a change of the vault: pieces may be somewhere else now.
    fn look_up_files_again(&mut self) {
        self.chunks.clear();
        let files = &self.st.files;
        self.waiting.retain(|(n, _, _), _| files.contains_key(n));
    }
}

/// What came of looking at one object.
enum Looked {
    /// All of it was seen, with this much downloaded.
    At(u64),
    /// The check was stopped.
    Stopped,
    /// The file list has changed, so that this may be about something that it does not use now.
    Outdated,
}

/// A blob, for the check: the stored bytes in a file, and what is in them.
struct Fetched {
    stage: Stage,
    plain: Vec<u8>,
    damage: BlobDamage,
    downloaded: u64,
}

/// The file [`STAGE`]. It is removed when it is no longer needed.
struct Stage(std::fs::File, PathBuf);

impl Stage {
    fn new(path: PathBuf) -> Result<Stage> {
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;
        Ok(Stage(f, path))
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.1);
    }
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

    /// One check at a time: two would write to the same notes.
    fn check_lock(&self) -> Result<std::fs::File> {
        crate::write_gate::try_lock(&self.dir.join("check.lock"))?.ok_or_else(|| {
            Error::Invalid(
                "a check of this vault is already running, in the app or in Terminal".into(),
            )
        })
    }

    fn load_check_state(&self) -> Option<CheckState> {
        home::load(&self.check_dir().join("state.json")).ok()
    }

    fn save_check_state(&self, st: &CheckState) -> Result<()> {
        home::save(&self.check_dir().join("state.json"), st)
    }

    fn load_check_report(&self) -> Option<CheckReport> {
        home::load(&self.check_dir().join("report.json")).ok()
    }

    /// Write down how far the check is. What files still wait for goes to the disk first, each
    /// piece once, so that a check that ends without warning goes on without a gap.
    fn note_check(&self, run: &mut Run) -> Result<()> {
        let (st, dir) = (&mut run.st, self.check_dir());
        if !run.right.is_empty() {
            let had = st.right.unwrap_or(0);
            let f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(dir.join(RIGHT))?;
            let mut list = Vec::with_capacity(run.right.len() * RIGHT_LEN);
            for (node, sha) in &run.right {
                list.extend_from_slice(&node.to_le_bytes());
                list.extend_from_slice(sha);
            }
            f.write_all_at(&list, had * RIGHT_LEN as u64)?;
            st.right = Some(had + run.right.len() as u64);
            run.right.clear();
        }
        let dir = dir.join("pieces");
        let mut now = BTreeMap::new();
        for (key, data) in &run.waiting {
            let name = piece_name(key);
            let sum = match st.pieces.remove(&name) {
                Some(sum) => sum,
                None => {
                    std::fs::create_dir_all(&dir)?;
                    std::fs::write(dir.join(&name), data)?;
                    sum_of(data)
                }
            };
            now.insert(name, sum);
        }
        let over = std::mem::replace(&mut st.pieces, now);
        self.save_check_state(st)?;
        for name in over.keys() {
            let _ = std::fs::remove_file(dir.join(name));
        }
        Ok(())
    }

    /// The check ends here for now. The next one can count on the scratch parity.
    fn stop_check(&self, run: &mut Run) -> Result<()> {
        if let Some(sp) = run.st.stripe.as_mut().filter(|sp| !sp.tainted) {
            // Without checksums the next one does not count on it.
            sp.sums = self.scratch_sums(sp.stripe_id).unwrap_or_default();
        }
        self.note_check(run)
    }

    fn scratch_sums(&self, stripe_id: i64) -> Result<Vec<String>> {
        let sums = self.stripe_scratch(stripe_id)?.sha512s()?;
        Ok(sums.iter().map(hex::encode).collect())
    }

    /// Take up a check that stopped or was killed. Only what is known to be as it was is used:
    /// a group whose scratch parity is not has its stored parity compared with the checksums
    /// alone, and a file that has lost a piece counts as not verified.
    fn take_up_check(&self, st: &mut CheckState) -> Waiting {
        if let Some(sp) = st.stripe.as_mut() {
            let sums = std::mem::take(&mut sp.sums);
            if !sp.tainted {
                let now = self.scratch_sums(sp.stripe_id);
                sp.tainted = sums.is_empty() || now.ok() != Some(sums);
            }
        }
        let dir = self.check_dir().join("pieces");
        let mut waiting = Waiting::new();
        st.pieces.retain(|name, sum| {
            let data = std::fs::read(dir.join(name)).ok();
            match (piece_of(name), data) {
                (Some(key), Some(d)) if sum_of(&d) == *sum => {
                    waiting.insert(key, d);
                    true
                }
                _ => false,
            }
        });
        waiting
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
            (self.load_check_report()?, at(&p)?)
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
        match self.load_check_state() {
            Some(st) => Some(st.report),
            None => self.load_check_report(),
        }
    }

    /// The id of a blob's file in storage.
    fn stored_as(&self, blob: &str) -> Option<String> {
        let id: [u8; 16] = hex::decode(blob).ok()?.try_into().ok()?;
        Some(self.catalog.blob(&id).ok()??.drive_file_id)
    }

    fn load_known(&self) -> Damage {
        home::load(&self.check_dir().join(KNOWN)).unwrap_or_default()
    }

    fn save_known(&self, d: &Damage) -> Result<()> {
        let path = self.check_dir().join(KNOWN);
        if d.is_empty() {
            let _ = std::fs::remove_file(path);
            return Ok(());
        }
        std::fs::create_dir_all(self.check_dir())?;
        home::save(&path, d)
    }

    /// Everything that is known to be damaged or gone and that no repair has fixed.
    pub(crate) fn known_damage(&self) -> Damage {
        let mut all = self.load_known();
        let now = |b: &str| self.stored_as(b);
        (all.blobs).retain(|(stored, d)| now(&d.blob).as_ref() == Some(stored));
        let last = self.last_check_report().unwrap_or_default();
        for d in &last.damaged_blobs {
            all.add_blob(&now(&d.blob).unwrap_or_default(), d);
        }
        for d in last.damaged_parity {
            all.add_parity(d);
        }
        all
    }

    /// Damage that a repair came across. The next preview of a repair has it.
    pub(crate) fn note_damage(&self, found: &Damage) -> Result<()> {
        let mut known = self.load_known();
        for (stored, d) in &found.blobs {
            known.blobs.retain(|(s, o)| o.blob != d.blob || s == stored);
            known.add_blob(stored, d);
        }
        for d in &found.parity {
            known.add_parity(d.clone());
        }
        self.save_known(&known)
    }

    /// Forget damage that a repair has fixed. A check that is paused looks at it again.
    pub(crate) fn clear_check_damage(&self, blobs: &[String], parity: &[String]) -> Result<()> {
        let clear = |r: &mut CheckReport| {
            r.damaged_blobs.retain(|d| !blobs.contains(&d.blob));
            r.damaged_parity.retain(|d| !parity.contains(&d.object));
            r.files_affected.clear();
            let note = "repaired since: run the check again for an up-to-date file list";
            if !r.notes.iter().any(|n| n == note) {
                r.notes.push(note.into());
            }
        };
        if let Some(mut st) = self.load_check_state() {
            clear(&mut st.report);
            for id in blobs {
                st.damaged.remove(id);
                st.damaged_as.remove(id);
                if st.done.remove(id) {
                    st.queue.push(Obj::Blob { id: id.clone() });
                }
            }
            self.save_check_state(&st)?;
        }
        if let Some(mut r) = self.load_check_report() {
            clear(&mut r);
            home::save(&self.check_dir().join("report.json"), &r)?;
        }
        let mut known = self.load_known();
        known.forget(|id| blobs.iter().chain(parity).any(|o| o == id));
        self.save_known(&known)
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

    /// Build or bring up to date the saved check state, without downloading or changing anything.
    /// Also says whether it is a saved one.
    fn prepare_check(&self, opts: &CheckOptions) -> Result<(CheckState, bool)> {
        let _one_moment = self.catalog.one_moment()?;
        let saved = match opts.restart {
            true => None,
            false => self.load_check_state(),
        };
        let fits = |st: &CheckState| {
            st.right.is_some() && (st.sample == opts.sample || opts.sample.is_none())
        };
        if let Some(mut st) = saved.filter(fits) {
            self.follow_change(&mut st)?;
            return Ok((st, true));
        }
        let mut queue = self.check_objects()?;
        if let Some(f) = opts.sample {
            queue = Self::sample_objects(queue, f);
        }
        let version = self.version();
        let st = CheckState {
            sample: opts.sample,
            catalog_version: version,
            commit: self.commit_id()?,
            queue,
            report: CheckReport {
                sample: opts.sample,
                catalog_version: version,
                ..Default::default()
            },
            right: Some(0),
            ..Default::default()
        };
        Ok((st, false))
    }

    /// The vault has changed since the check took it in: what it does not use any more needs no
    /// look, and what is new does.
    fn follow_change(&self, st: &mut CheckState) -> Result<()> {
        let _one_moment = self.catalog.one_moment()?;
        let (version, commit) = (self.version(), self.commit_id()?);
        if st.catalog_version == version && st.commit == commit {
            return Ok(());
        }
        let current = self.check_objects()?;
        let keys: HashSet<String> = current.iter().map(|o| o.key()).collect();
        st.queue.retain(|o| keys.contains(&o.key()));
        // What was damaged and has been replaced is looked at again.
        let stored = |b: &str| self.stored_as(b);
        let (damaged, done) = (&mut st.damaged, &mut st.done);
        st.damaged_as.retain(|b, file| {
            let same = keys.contains(b) && stored(b).as_ref() == Some(file);
            if !same {
                damaged.remove(b);
                done.remove(b);
            }
            same
        });
        st.report
            .damaged_blobs
            .retain(|d| damaged.contains(&d.blob));
        st.report
            .damaged_parity
            .retain(|d| keys.contains(&d.object));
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
        for (node, fp) in std::mem::take(&mut st.files) {
            let Some(n) = self.catalog.node(node)? else {
                continue;
            };
            let extents = self.catalog.extents_of(node)?;
            let chunks = chunks_of(&extents)?;
            let to_come = |chunk: usize, waiting: &BTreeMap<String, String>| {
                (chunks.iter().enumerate().skip(chunk)).all(|(ci, ch)| {
                    ch.pieces.iter().enumerate().all(|(pi, p)| {
                        !st.done.contains(&hex::encode(p.blob_id))
                            || waiting.contains_key(&piece_name(&(node, ci, pi)))
                    })
                })
            };
            if fp.shape == shape_of(&n, &extents) && to_come(fp.next_chunk, &st.pieces) {
                st.files.insert(node, fp);
            } else if !to_come(0, &BTreeMap::new()) {
                st.cut.insert(node);
            } // Otherwise it begins again.
        }
        st.pieces.retain(|name, _| {
            piece_of(name).is_some_and(|(node, _, _)| st.files.contains_key(&node))
        });
        let note = "the vault changed during the check";
        st.report.notes.retain(|n| !n.starts_with(note));
        let from = st.report.catalog_version;
        let note = format!("{note} (v{from} -> v{version})");
        st.report.notes.push(note);
        st.catalog_version = version;
        st.commit = commit;
        Ok(())
    }

    /// What the check (or the rest of a paused one) will download. Changes nothing remotely.
    pub fn plan_check(&self, opts: &CheckOptions) -> Result<CheckPlan> {
        let (st, resuming) = self.prepare_check(opts)?;
        let paused = self.load_check_state().filter(|_| !resuming);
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
            discards: paused.map(|p| p.done.len()).filter(|n| *n > 0),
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
        let _one = self.check_lock()?;
        self.catch_up().await?;
        let (st, goes_on) = self.prepare_check(opts)?;
        let dir = self.check_dir();
        if !goes_on {
            let known = self.known_damage();
            let _ = std::fs::remove_dir_all(&dir);
            self.save_known(&known)?;
        }
        for left in ["pause", STAGE] {
            let _ = std::fs::remove_file(dir.join(left));
        }
        std::fs::create_dir_all(&dir)?;
        let mut run = Run {
            st,
            there: Stored::default(),
            chunks: HashMap::new(),
            waiting: Waiting::new(),
            right: Vec::new(),
            pacer: Pacer {
                start: Instant::now(),
                bytes: 0,
                rate: opts.max_rate,
            },
            cancel,
        };
        run.waiting = self.take_up_check(&mut run.st);
        self.note_check(&mut run)?;
        self.progress.reset();
        self.progress.set_phase("checking");
        self.set_check_total(&run);
        match self.check_objects_of(&mut run).await {
            Ok(true) => self.finish_check(run),
            Ok(false) => self.pause_check(run),
            Err(e) => {
                // The connection is gone, for example. It goes on from here later.
                if let Err(e) = self.stop_check(&mut run) {
                    tracing::warn!("how far the check is could not be written down: {e}");
                }
                Err(e)
            }
        }
    }

    fn set_check_total(&self, run: &Run) {
        let left = run.st.queue.len() as u64 * self.geometry.blob_size;
        let all = run.pacer.bytes + left;
        self.progress.total_bytes.store(all, Ordering::Relaxed);
    }

    fn check_stopped(&self, run: &Run) -> bool {
        run.cancel.load(Ordering::Relaxed) || self.check_dir().join("pause").exists()
    }

    /// Look at everything that is left, and sum up. False if it was stopped.
    async fn check_objects_of(&mut self, run: &mut Run) -> Result<bool> {
        loop {
            if self.check_stopped(run) {
                return Ok(false);
            }
            if self.progress.newer_list_wanted.load(Ordering::SeqCst) {
                if let Err(e) = self.look_for_newer_list().await {
                    tracing::info!("looking for a newer file list: {e}");
                }
                self.progress
                    .newer_list_wanted
                    .store(false, Ordering::SeqCst);
            }
            if run.there.version != Some(self.version()) {
                // The beginning, or another program or Mac has changed the vault.
                run.there = self.list_stored(true).await?;
                self.follow_change(&mut run.st)?;
                run.look_up_files_again();
                self.set_check_total(run);
                continue;
            }
            let Some(obj) = run.st.queue.first().cloned() else {
                let problems = self.check_control_files().await?;
                run.st.report.control_problems = problems.iter().map(|p| p.to_string()).collect();
                let _one_moment = self.catalog.one_moment()?;
                if run.there.version == Some(self.version()) {
                    self.sum_up_check(&mut run.st)?;
                    return Ok(true);
                }
                continue;
            };
            let looked = match &obj {
                Obj::Blob { id } => self.check_one_blob(id, run).await?,
                Obj::Parity { stripe_id, idx, id } => {
                    self.check_one_parity(*stripe_id, *idx, id, run).await?
                }
            };
            match looked {
                Looked::At(n) => {
                    run.st.report.bytes_downloaded += n;
                    run.st.report.objects_checked += 1;
                    run.st.done.insert(obj.key());
                    run.st.queue.retain(|o| *o != obj);
                    self.note_check(run)?;
                }
                // It is checked again from its start next time.
                Looked::Stopped => return Ok(false),
                // The list and what is in storage are looked up again.
                Looked::Outdated => {
                    run.there.version = None;
                    run.st.commit = None;
                }
            }
        }
    }

    /// Something is not in storage. Whether that may be because it was replaced: the file list has
    /// changed since the check took it in, or there is a newer one.
    async fn is_outdated(&mut self, run: &Run, gone_just_now: bool) -> Result<bool> {
        if gone_just_now && run.there.version == Some(self.version()) {
            self.look_for_newer_list().await?;
        }
        Ok(run.there.version != Some(self.version()))
    }

    fn record_speed(&mut self, run: &Run) -> Result<()> {
        let (bytes, secs) = (run.pacer.bytes, run.pacer.start.elapsed().as_secs_f64());
        if bytes >= 4 * 1024 * 1024 && secs > 0.5 {
            self.state.recent_download_bps = Some((bytes as f64 / secs) as u64);
            self.save_state()?;
        }
        Ok(())
    }

    fn pause_check(&mut self, mut run: Run) -> Result<CheckOutcome> {
        run.st.report.complete = false;
        self.stop_check(&mut run)?;
        let _ = std::fs::remove_file(self.check_dir().join("pause"));
        self.record_speed(&run)?;
        Ok(CheckOutcome::Paused(run.st.report))
    }

    fn finish_check(&mut self, mut run: Run) -> Result<CheckOutcome> {
        run.st.report.complete = true;
        let dir = self.check_dir();
        home::save(&dir.join("report.json"), &run.st.report)?;
        let mut known = self.load_known();
        known.forget(|id| run.st.sample.is_none() || run.st.done.contains(id));
        self.save_known(&known)?;
        for name in ["state.json", RIGHT] {
            let _ = std::fs::remove_file(dir.join(name));
        }
        for name in ["pieces", "stripe"] {
            let _ = std::fs::remove_dir_all(dir.join(name));
        }
        self.record_speed(&run)?;
        Ok(CheckOutcome::Finished(run.st.report))
    }

    /// Work out what the check says about each file.
    fn sum_up_check(&self, st: &mut CheckState) -> Result<()> {
        let c = &self.catalog;
        // Files with bytes in damaged or missing blobs.
        let mut affected: BTreeMap<i64, String> = BTreeMap::new();
        for d in &st.report.damaged_blobs {
            if let Ok(b) = hex::decode(&d.blob)
                && let Ok(id) = <[u8; 16]>::try_from(b.as_slice())
            {
                for e in c.extents_in_blob(&id)? {
                    if range_damaged(d, e.blob_offset, e.compressed_len)
                        && let Some(n) = c.node(e.node_id)?
                        && n.deleted_at.is_none()
                    {
                        affected.insert(e.node_id, c.path_of(e.node_id)?);
                    }
                }
            }
        }
        let r = &mut st.report;
        if st.sample.is_some() {
            // Of the files that it has seen a part of.
            for n in st.cut.iter().chain(st.files.keys()) {
                if c.node(*n)?.is_some_and(|n| n.deleted_at.is_none()) && !affected.contains_key(n)
                {
                    r.files_unverified += 1;
                }
            }
        } else {
            let list = std::fs::read(self.check_dir().join(RIGHT)).unwrap_or_default();
            let right: HashSet<Contents> = list
                .as_chunks::<RIGHT_LEN>()
                .0
                .iter()
                .take(st.right.unwrap_or(0) as usize)
                .map(|e| {
                    let (node, sha) = e.split_at(8);
                    let node = i64::from_le_bytes(node.try_into().unwrap());
                    (node, sha.try_into().unwrap())
                })
                .collect();
            (r.files_verified, r.files_unverified) = (0, 0);
            r.files_bad.clear();
            for (path, n) in c.subtree(ROOT_ID, false)? {
                if n.node_type != NodeType::File || affected.contains_key(&n.node_id) {
                    continue;
                }
                // Empty files are in no blob.
                let empty = n.size_bytes == 0 && c.extents_of(n.node_id)?.is_empty();
                let is_right = match empty {
                    true => Some(n.sha512.as_deref() == Some(&Sha512::digest([])[..])),
                    false if st.wrong.contains(&contents(&n)) => Some(false),
                    false => right.contains(&contents(&n)).then_some(true),
                };
                match is_right {
                    Some(true) => r.files_verified += 1,
                    Some(false) => r.files_bad.push(path),
                    // Its data was moved, it is new, or it was behind damage that was repaired
                    // before the check went on.
                    None => r.files_unverified += 1,
                }
            }
        }
        r.files_affected = affected.into_values().collect();
        r.files_affected.sort();
        Ok(())
    }

    /// Download a blob and decrypt it. `None` if the check was stopped.
    async fn fetch_for_check(
        &self,
        id: [u8; 16],
        file: &str,
        run: &mut Run,
    ) -> Result<Option<Fetched>> {
        let g = self.geometry;
        let mut out = Fetched {
            stage: Stage::new(self.check_dir().join(STAGE))?,
            plain: Vec::new(),
            damage: BlobDamage {
                blob: hex::encode(id),
                ..Default::default()
            },
            downloaded: 0,
        };
        let is_gone = |why: &Option<Error>| matches!(why, Some(Error::NotFound(_)));
        // What cannot be read comes as zeros, and they never pass for a header or a frame.
        let (policy, what) = (self.settings.retry, "check blob");
        let head = (0, BLOB_HEADER_LEN as u64);
        let r = read_around(&self.backend, &policy, what, file, head, BLOB_HEADER_LEN);
        let (header, why) = r.await?;
        if is_gone(&why) {
            out.damage.missing = true;
            return Ok(Some(out));
        }
        out.stage.0.write_all_at(&header, 0)?;
        out.downloaded = header.len() as u64;
        out.damage.bad_header = BlobHeader::decode(&self.keys, &header)
            .map(|h| h.blob_id != id)
            .unwrap_or(true);
        // Then frame-aligned slices (a few in flight at once).
        let cipher = Arc::new(BlobHeader::v1(id).cipher(&self.keys));
        let per = (self.settings.slice_size / FRAME_CIPHERTEXT).max(1) as u64;
        let n = g.frame_count();
        let spans: Vec<(u64, u64)> = (0..n.div_ceil(per))
            .map(|i| (i * per, ((i + 1) * per).min(n)))
            .collect();
        out.plain = vec![0u8; g.capacity() as usize];
        let backend = &self.backend;
        let mut stream = futures::stream::iter(spans.into_iter().map(|(f0, f1)| async move {
            let (off, len) = g.ct_span(f0, f1);
            let r = read_around(backend, &policy, what, file, (off, len), FRAME_CIPHERTEXT).await;
            (f0, off, len, r)
        }))
        .buffered(self.settings.download_concurrency.clamp(1, 4));
        while let Some((f0, off, len, r)) = stream.next().await {
            let (ct, why) = r?;
            if is_gone(&why) {
                out.damage = BlobDamage {
                    blob: hex::encode(id),
                    missing: true,
                    ..Default::default()
                };
                return Ok(Some(out));
            }
            out.stage.0.write_all_at(&ct, off)?;
            let c2 = cipher.clone();
            let (slice_pt, bad) =
                tokio::task::spawn_blocking(move || decrypt_around(c2.as_ref(), g, f0, &ct))
                    .await
                    .map_err(|e| Error::Backend(e.to_string()))?;
            let (pt_off, _) = g.pt_span(f0, f0);
            out.plain[pt_off as usize..pt_off as usize + slice_pt.len()].copy_from_slice(&slice_pt);
            out.damage.bad_frames.extend(bad);
            out.downloaded += len;
            Progress::add(&self.progress.bytes_downloaded, len);
            run.pacer.add(len).await;
            if self.check_stopped(run) {
                return Ok(None);
            }
        }
        out.damage.bad_frames.sort_unstable();
        Ok(Some(out))
    }

    async fn check_one_blob(&mut self, id_hex: &str, run: &mut Run) -> Result<Looked> {
        let id: [u8; 16] = hex::decode(id_hex)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| Error::Integrity("bad blob id in check state".into()))?;
        let Some(row) = self.catalog.blob(&id)? else {
            return Ok(Looked::Outdated);
        };
        let g = self.geometry;
        // Stripe bookkeeping for the parity comparison.
        if run.st.sample.is_none()
            && let Some((sid, _)) = self.catalog.member_of(&id)?
            && run.st.stripe.as_ref().map(|s| s.stripe_id) != Some(sid)
        {
            self.start_stripe(&mut run.st, sid)?;
        }
        // By its id: another copy with this name does not help while the catalog uses this one.
        let listed = run.there.has(&row.drive_file_id, g.blob_size);
        let seen = match listed {
            true => match self.fetch_for_check(id, &row.drive_file_id, run).await? {
                Some(f) => Some(f),
                None => return Ok(Looked::Stopped),
            },
            false => None,
        };
        let missing = seen.as_ref().is_none_or(|f| f.damage.missing);
        if missing && self.is_outdated(run, listed).await? {
            return Ok(Looked::Outdated);
        }
        // All that is written down about it belongs to one state of the list.
        let _one_moment = self.catalog.one_moment()?;
        self.follow_change(&mut run.st)?;
        run.look_up_files_again();
        let now = self.catalog.blob(&id)?;
        if now
            .is_none_or(|b| b.state == BlobState::PendingGc || b.drive_file_id != row.drive_file_id)
        {
            return Ok(Looked::Outdated);
        }
        let damage = match &seen {
            Some(f) => f.damage.clone(),
            None => BlobDamage {
                blob: id_hex.to_string(),
                missing: true,
                ..Default::default()
            },
        };
        let damaged = missing || damage.bad_header || !damage.bad_frames.is_empty();
        if damaged {
            let st = &mut run.st;
            st.report.damaged_blobs.push(damage);
            st.damaged.insert(id_hex.to_string());
            st.damaged_as.insert(id_hex.to_string(), row.drive_file_id);
        }
        // Parity comparison: fold this member's stored bytes into the scratch parity.
        if let Some((sid, pos)) = self.catalog.member_of(&id)?
            && let Some(sp) = run.st.stripe.as_mut()
            && sp.stripe_id == sid
        {
            match &seen {
                Some(f) if !damaged && !sp.tainted && !sp.folded.contains(id_hex) => {
                    let files = self.stripe_scratch(sid)?;
                    let step = self.settings.slice_size.max(1) as u64;
                    // Until all of it is in, the scratch parity is that of nothing.
                    sp.tainted = true;
                    let mut off = 0;
                    while off < g.blob_size {
                        let len = step.min(g.blob_size - off) as usize;
                        let mut buf = vec![0u8; len];
                        f.stage.0.read_exact_at(&mut buf, off)?;
                        files.fold_at(pos, off, &buf)?;
                        off += len as u64;
                    }
                    sp.tainted = false;
                    sp.folded.insert(id_hex.to_string());
                }
                _ => sp.tainted |= damaged,
            }
        }
        // File hashes from the decrypted bytes. Files with bytes in a bad frame are dropped
        // there; the rest of a damaged blob's files are still verified.
        match seen.filter(|_| !missing) {
            Some(f) => {
                self.hash_files_in_blob(&id, &f.plain, run)?;
                Ok(Looked::At(f.downloaded))
            }
            None => {
                for e in self.catalog.extents_in_blob(&id)? {
                    run.forget(e.node_id);
                }
                Ok(Looked::At(0))
            }
        }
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
            sums: Vec::new(),
        });
        if let Some(sp) = &mut st.stripe
            && sp.members.iter().any(|m| st.done.contains(m))
        {
            sp.tainted = true;
        }
        Ok(())
    }

    async fn check_one_parity(
        &mut self,
        stripe_id: i64,
        idx: u8,
        id_hex: &str,
        run: &mut Run,
    ) -> Result<Looked> {
        let oid: [u8; 16] = hex::decode(id_hex)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| Error::Integrity("bad parity id in check state".into()))?;
        let Some(row) = self.catalog.parity_by_object(&oid)? else {
            return Ok(Looked::Outdated);
        };
        let g = self.geometry;
        let listed = run.there.has(&row.drive_file_id, g.blob_size);
        let mut damage = ParityDamage {
            stripe_id,
            idx,
            object: id_hex.to_string(),
            missing: !listed,
            ..Default::default()
        };
        let mut downloaded = 0u64;
        if listed {
            // Compare with recomputed parity only when every member was folded cleanly.
            let compare = run.st.sample.is_none()
                && run.st.stripe.as_ref().is_some_and(|sp| {
                    sp.stripe_id == stripe_id && !sp.tainted && sp.folded == sp.members
                });
            let scratch = match compare {
                true => Some(self.stripe_scratch(stripe_id)?),
                false => None,
            };
            let key = parity_key(&self.keys, &oid);
            let mut h = Sha512::new();
            let step = self.settings.slice_size.max(1) as u64;
            let mut off = 0;
            let mut mismatch = false;
            while off < g.blob_size {
                let len = step.min(g.blob_size - off);
                // Zeros for what cannot be read make its SHA-512 a wrong one.
                let (data, why) = read_around(
                    &self.backend,
                    &self.settings.retry,
                    "check parity",
                    &row.drive_file_id,
                    (off, len),
                    len as usize,
                )
                .await?;
                if matches!(why, Some(Error::NotFound(_))) {
                    damage.missing = true;
                    break;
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
                run.pacer.add(len).await;
                if self.check_stopped(run) {
                    return Ok(Looked::Stopped);
                }
            }
            if !damage.missing {
                damage.bad_hash = h.finalize()[..] != row.sha512;
                damage.mismatch = mismatch && !damage.bad_hash;
                if scratch.is_some()
                    && !damage.bad_hash
                    && !mismatch
                    && idx as usize + 1 == row_count(self, stripe_id)?
                {
                    run.st.report.stripes_compared += 1;
                }
            }
        }
        if damage.missing && self.is_outdated(run, listed).await? {
            return Ok(Looked::Outdated);
        }
        if damage.missing || damage.bad_hash || damage.mismatch {
            if self.catalog.parity_by_object(&oid)?.is_none() {
                return Ok(Looked::Outdated);
            }
            run.st.report.damaged_parity.push(damage);
        }
        // The stripe's last parity object closes its comparison.
        if idx as usize + 1 >= row_count(self, stripe_id)?
            && run.st.stripe.as_ref().map(|s| s.stripe_id) == Some(stripe_id)
        {
            run.st.stripe = None;
            let _ = std::fs::remove_dir_all(self.check_dir().join("stripe"));
        }
        Ok(Looked::At(downloaded))
    }

    fn hash_files_in_blob(&self, id: &[u8; 16], pt: &[u8], run: &mut Run) -> Result<()> {
        let c = &self.catalog;
        let extents = c.extents_in_blob(id)?;
        let mut nodes: Vec<i64> = extents.iter().map(|e| e.node_id).collect();
        nodes.sort_unstable();
        nodes.dedup();
        for node in nodes {
            let Some(nrow) = c.node(node)? else { continue };
            if nrow.node_type != NodeType::File || run.st.cut.contains(&node) {
                continue;
            }
            let (shape, chunks) = match run.chunks.get(&node) {
                Some(known) => known.clone(),
                None => {
                    let extents = c.extents_of(node)?;
                    let known = (shape_of(&nrow, &extents), chunks_of(&extents)?);
                    run.chunks.insert(node, known.clone());
                    known
                }
            };
            // A file another damaged blob already disqualified stays out.
            let st = &mut run.st;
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
                run.forget(node);
                continue;
            }
            let pending = &mut run.waiting;
            let fp = st.files.entry(node).or_insert_with(|| FileProgress {
                next_chunk: 0,
                hasher: hasher_to_string(&Sha512::new()),
                shape,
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
                let ok = !bad && nrow.sha512.as_deref() == Some(&hasher.clone().finalize()[..]);
                // The report says so while the check is paused; at the end all files are counted.
                match ok {
                    true => run.right.push(contents(&nrow)),
                    false => drop(st.wrong.insert(contents(&nrow))),
                }
                if nrow.deleted_at.is_none() {
                    match ok {
                        true => st.report.files_verified += 1,
                        false => st.report.files_bad.push(c.path_of(node)?),
                    }
                }
                run.forget(node);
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
