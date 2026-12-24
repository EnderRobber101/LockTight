//! Phase 5: encrypted backups of folders on this Mac (plan §12).
//!
//! A backup lives in the same `LockTight` folder as the vault and looks exactly like it to
//! Google: keyed random names, 256 MiB blobs, power-of-two small objects, everything encrypted.
//!
//! ```text
//! settings   sealed to the backup key's public half; its name is derived from that public key,
//!            so the key file alone finds it (names key, signing seeds, blob size)
//! blobs      the vault's blob format, each run under a fresh random run key
//! versions   one index per run: run-key envelope || AES-GCM(index key, padded(sig || zstd(json)))
//! ```
//!
//! The Mac keeps only the public key, the names key and the signing seeds. Each run seals its
//! fresh run key to the public key and forgets it, so the Mac can write backups but never read
//! them, and someone who later gets into the Mac cannot read old versions of changed files.
//! Restoring always needs the key file (see [`restore`]).

pub mod coverage;
pub mod db;
pub mod key;
mod place;
pub mod restore;
pub mod target;

use crate::backend::BackendSpec;
use crate::backend::{
    DynBackend, ObjectInfo, ObjectKind, ObjectSource, RetryPolicy, retry, send_object,
};
use crate::catalog::now_unix;
use crate::consts::*;
use crate::crypto::{
    HybridEnvelope, HybridKemPublic, HybridKemSecret, HybridSigner, MLKEM1024_CT_LEN, SecretKey32,
    VaultKeys, b64, hkdf_key, hybrid_open, hybrid_seal, pad_to, random_array, seal_once, sha512,
    unpad,
};
use crate::error::{Error, Result};
use crate::format::{BlobBuilder, Geometry, UploadChunk};
use crate::home::{Home, write_atomic};
use crate::names::{Names, ObjectName, object_name};
use crate::progress::Progress;
use crate::stable::freeze_for;
use coverage::{OldBackup, Unread};
use db::{About, BlobRec, FileRec, IndexDb, PieceRec, RunCommit, Seen, VersionRow};
use key::BackupKey;
pub use place::{DeletedGeneration, Deleting, DeletingPart, TargetReport};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use target::DirId;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// Folder and file names skipped by default (one path component each; `*` matches anything).
pub const DEFAULT_EXCLUDES: &[&str] = &[
    ".DS_Store",
    "._*",
    ".Trash",
    ".Trashes",
    ".Spotlight-V100",
    ".fseventsd",
    ".TemporaryItems",
    "node_modules",
    "Caches",
    ".cache",
    "__pycache__",
    ".build",
    "DerivedData",
    "*.tmp",
];

/// Already-compressed formats: stored as they are, not run through zstd again.
const STORED_EXTENSIONS: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "heic", "heif", "webp", "avif", "mp4", "mov", "m4v", "mkv", "avi",
    "webm", "mp3", "m4a", "aac", "flac", "ogg", "opus", "zip", "gz", "tgz", "bz2", "xz", "zst",
    "7z", "rar", "dmg", "pkg", "jar", "apk", "ipa", "docx", "xlsx", "pptx", "pages", "numbers",
    "key", "epub",
];

/// Envelope of one run's key: ML-KEM ciphertext, X25519 ephemeral key, sealed 32-byte key.
const RUN_ENVELOPE_LEN: usize = MLKEM1024_CT_LEN + 32 + 32 + TAG_LEN;
const SETTINGS_OVERHEAD: usize = MLKEM1024_CT_LEN + 32 + TAG_LEN;

#[derive(Clone, Debug)]
pub struct BackupParams {
    pub blob_size: u64,
    /// Largest compression unit (uncompressed).
    pub piece_size: usize,
    pub zstd_level: i32,
    /// Share of blobs downloaded and compared with their recorded SHA-512 on every run.
    pub check_fraction: f64,
    /// Versions kept, newest first (a pinned version is kept on top of these).
    pub keep_versions: usize,
    pub upload_chunk: usize,
    pub upload_concurrency: usize,
    pub slice_size: usize,
    pub retry: RetryPolicy,
}

impl Default for BackupParams {
    fn default() -> Self {
        BackupParams {
            blob_size: PRODUCTION_BLOB_SIZE,
            piece_size: 64 * 1024 * 1024,
            zstd_level: 19,
            check_fraction: 0.05,
            keep_versions: 2,
            upload_chunk: DEFAULT_UPLOAD_CHUNK,
            upload_concurrency: 2,
            slice_size: DEFAULT_SLICE_SIZE,
            retry: RetryPolicy::default(),
        }
    }
}

/// This Mac's record of one backup (`backups/<set>/backup.json`). No key in it can decrypt a
/// backup: the KEM key is the public half, the others name files and sign versions.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackupState {
    pub set: String,
    pub backup_id: String,
    pub target: BackendSpec,
    pub public: HybridKemPublic,
    #[serde(with = "b64")]
    pub names_key: Vec<u8>,
    #[serde(with = "b64")]
    pub sig_mldsa_seed: Vec<u8>,
    #[serde(with = "b64")]
    pub sig_ed_seed: Vec<u8>,
    pub folders: Vec<PathBuf>,
    pub excludes: Vec<String>,
    /// "weekly" (Sunday 03:00) or "daily" (03:00). The Mac app runs the schedule.
    pub schedule: String,
    pub pinned: Option<u64>,
    pub blob_size: u64,
    pub piece_size: usize,
    pub zstd_level: i32,
    pub created_at: i64,
    pub key_saved_path: Option<PathBuf>,
    pub key_verified_at: Option<i64>,
    pub key_verified_path: Option<PathBuf>,
    pub last_run: Option<RunSummary>,
    pub last_success_at: Option<i64>,
    /// Earlier keys. Their files are removed once a backup under the new key has all of them that
    /// are still on this Mac.
    #[serde(default)]
    pub retired: Vec<Retired>,
    /// SHA-512 of each settings object that this Mac wrote for the current key: this Mac cannot
    /// open them, and their name alone does not prove that they are this backup's.
    #[serde(default)]
    pub settings_sums: Vec<String>,
    /// The last run found nothing of this backup in Google Drive.
    #[serde(default)]
    pub target_lost: bool,
    /// The highest version number used before the backup was started again in another place.
    #[serde(default)]
    pub version_floor: u64,
    /// Which record in `index.db` is this backup's: another one after a new key, and after the
    /// backup was started again in another place. Empty for one from an older LockTight.
    #[serde(default)]
    pub record: String,
    #[serde(default)]
    pub deleting: Option<Deleting>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Retired {
    #[serde(with = "b64")]
    pub names_key: Vec<u8>,
    pub settings_name: String,
    #[serde(default)]
    pub backup_id: Option<String>,
    #[serde(default)]
    pub settings_sums: Vec<String>,
    /// The versions made with this key that are still to be removed.
    #[serde(default)]
    pub versions: Vec<u64>,
    /// What was backed up with this key when it was replaced.
    #[serde(default)]
    pub folders: Vec<PathBuf>,
    /// This Mac's record of that backup, a file next to `index.db`. An older LockTight kept none.
    #[serde(default)]
    pub index: Option<String>,
    #[serde(default)]
    pub pinned: Option<u64>,
    /// What the last run found: why the backup made with this key is still kept.
    #[serde(default)]
    pub kept: Option<OldBackup>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RunSummary {
    pub started_at: i64,
    pub finished_at: i64,
    pub ok: bool,
    pub message: String,
    pub version: Option<u64>,
    /// The person stopped it.
    #[serde(default)]
    pub stopped: bool,
}

/// The settings object on Drive (sealed to the backup key).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct RemoteSettings {
    pub format: u32,
    pub backup_id: String,
    #[serde(with = "b64")]
    pub names_key: Vec<u8>,
    #[serde(with = "b64")]
    pub sig_mldsa_seed: Vec<u8>,
    #[serde(with = "b64")]
    pub sig_ed_seed: Vec<u8>,
    pub blob_size: u64,
    pub created_at: i64,
}

/// The newest backup settings and version index this build can read.
pub(crate) const SETTINGS_FORMAT: u32 = 1;
pub(crate) const INDEX_FORMAT: u32 = 1;

/// Refuse a newer backup format before reading the rest, whose fields may have changed.
pub(crate) fn check_format(json: &[u8], known: u32) -> Result<()> {
    #[derive(Deserialize)]
    struct Head {
        format: u32,
    }
    let h: Head = serde_json::from_slice(json)?;
    crate::error::check_format("this backup", h.format, known)
}

/// One version's index (encrypted and signed inside its object).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct VersionIndex {
    pub format: u32,
    pub backup_id: String,
    pub version: u64,
    pub created_at: i64,
    /// Top-level name in the backup → the folder it came from on the Mac.
    pub roots: BTreeMap<String, String>,
    /// Every run whose blobs this version uses, with its sealed run key.
    pub runs: Vec<(u64, String)>,
    pub pieces: Vec<PieceRec>,
    pub files: Vec<FileRec>,
    /// What could not be read when this version was made.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unread: Vec<Unread>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct RunReport {
    pub version: u64,
    pub files_total: u64,
    /// Changed or new files uploaded (including files written again after damage).
    pub files_uploaded: u64,
    pub files_unchanged: u64,
    /// Files with the size and date of the last backup whose contents were read and compared.
    pub files_compared: u64,
    pub bytes_compared: u64,
    /// The same, but only in iCloud: kept by size and date, not downloaded to compare them.
    pub files_not_compared: u64,
    pub files_deduplicated: u64,
    pub files_repacked: u64,
    pub bytes_read: u64,
    pub bytes_stored: u64,
    pub blobs_written: u64,
    pub blobs_checked: u64,
    pub damaged_blobs: Vec<String>,
    pub files_rewritten_after_damage: u64,
    /// Files that point at damaged data and could not be written again from this Mac.
    pub unfixable: Vec<String>,
    pub versions_kept: Vec<u64>,
    pub versions_removed: u64,
    pub blobs_deleted: u64,
    pub warnings: Vec<String>,
    /// Folders and files that could not be read.
    pub unread: Vec<Unread>,
    /// Files whose last copy was kept because of that.
    pub files_carried: u64,
    /// Backups made with earlier keys that are still kept.
    pub old_backups: Vec<OldBackup>,
    /// Files of earlier keys that were moved to the trash.
    pub old_files_trashed: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct VersionView {
    pub version: u64,
    pub created_at: i64,
    pub files: u64,
    pub bytes: u64,
    pub pinned: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct StatusReport {
    pub set: String,
    pub backup_id: String,
    pub target: String,
    pub folders: Vec<String>,
    pub excludes: Vec<String>,
    pub schedule: String,
    pub versions: Vec<VersionView>,
    pub blobs: usize,
    pub stored_bytes: u64,
    pub last_run: Option<RunSummary>,
    pub last_success_at: Option<i64>,
    pub key_saved_path: Option<String>,
    pub key_verified_at: Option<i64>,
    /// Backups wait until the key file has been checked once.
    pub needs_key_check: bool,
    /// A year since the key file was last checked (USB flash fades without power).
    pub key_check_due: bool,
    /// A copy of the key file is still in Downloads (it was copied, not moved).
    pub key_copy_in_downloads: Option<String>,
    /// Why the backup cannot run where it is: "relative" (the place is on record as a relative
    /// path), "missing" (no such folder) or "empty" (nothing of this backup is there).
    pub target_problem: Option<&'static str>,
    /// A delete was begun and is not finished; the backup does not run until it is.
    pub delete_pending: bool,
    /// What the newest version could not read, and when the copy it has of that was made.
    pub unread: Vec<Unread>,
    /// Backups made with earlier keys that are still kept.
    pub old_backups: Vec<OldBackup>,
}

#[derive(Clone, Debug, Serialize)]
pub struct InitReport {
    pub set: String,
    /// Where the backup is kept, as a full path.
    pub target: String,
    pub backup_id: String,
    pub key_file: Option<String>,
    pub verified: bool,
    /// Why the key file should not stay where it was saved.
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct VerifyReport {
    pub backup_id: String,
    pub verified_at: i64,
    pub key_copy_in_downloads: Option<String>,
    /// Why the key file should not stay where it is.
    pub warnings: Vec<String>,
}

pub struct InitOptions {
    pub folders: Vec<PathBuf>,
    pub excludes: Option<Vec<String>>,
    /// Use an existing key file instead of making a new one (for a second target).
    pub existing_key: Option<BackupKey>,
    pub key_dir: Option<PathBuf>,
    pub passphrase: Option<(Vec<u8>, crate::crypto::KdfParams)>,
    pub allow_synced: bool,
    pub params: BackupParams,
}

/// What [`Backup::delete_remote`] moved to the trash.
#[derive(Debug, Default, Serialize)]
pub struct DeleteReport {
    pub files: u64,
    pub bytes: u64,
    pub failed: u64,
    /// The same for each key: the current one first, then those from before a new key was made.
    pub generations: Vec<DeletedGeneration>,
    /// What was left in the folder because it is not proven to be this backup's.
    pub notes: Vec<String>,
}

/// How a run looks for changes.
#[derive(Clone, Copy, Debug, Default)]
pub struct RunOptions {
    /// Read every file and compare its contents with the last backup, also where nothing about
    /// the file suggests a change.
    pub compare_contents: bool,
}

pub struct Backup {
    pub dir: PathBuf,
    pub state: BackupState,
    db: IndexDb,
    backend: DynBackend,
    pub params: BackupParams,
    pub progress: Arc<Progress>,
}

// ---------------------------------------------------------------------------- shared encodings

pub(crate) fn settings_name(public: &HybridKemPublic) -> String {
    crate::names::for_public(public, KDF_BACKUP_SETTINGS_NAME).config()
}

fn envelope_bytes(env: &HybridEnvelope) -> Vec<u8> {
    [
        env.mlkem_ct.as_slice(),
        env.x25519_eph.as_slice(),
        env.sealed.as_slice(),
    ]
    .concat()
}

pub(crate) fn envelope_from(b: &[u8]) -> Result<HybridEnvelope> {
    if b.len() < MLKEM1024_CT_LEN + 32 + TAG_LEN {
        return Err(Error::Integrity("sealed key is too short".into()));
    }
    Ok(HybridEnvelope {
        suite: SUITE_V1,
        mlkem_ct: b[..MLKEM1024_CT_LEN].to_vec(),
        x25519_eph: b[MLKEM1024_CT_LEN..MLKEM1024_CT_LEN + 32].to_vec(),
        sealed: b[MLKEM1024_CT_LEN + 32..].to_vec(),
    })
}

fn seal_settings(public: &HybridKemPublic, s: &RemoteSettings) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(s)?;
    let pt = pad_to(&json, SMALL_OBJECT_SIZE as usize - SETTINGS_OVERHEAD)?;
    Ok(envelope_bytes(&hybrid_seal(
        public,
        AAD_BACKUP_SETTINGS,
        &pt,
    )?))
}

pub(crate) fn open_settings(kem: &HybridKemSecret, data: &[u8]) -> Result<RemoteSettings> {
    let pt = hybrid_open(kem, &envelope_from(data)?, AAD_BACKUP_SETTINGS)
        .map_err(|_| Error::BadRecoveryKit("this key doesn't open the backup's settings".into()))?;
    let json = unpad(&pt)?;
    check_format(json, SETTINGS_FORMAT)?;
    Ok(serde_json::from_slice(json)?)
}

pub(crate) fn run_aad(backup_id: &str, run: u64) -> Vec<u8> {
    [AAD_BACKUP_RUN, backup_id.as_bytes(), &run.to_be_bytes()].concat()
}

pub(crate) fn index_key(k_run: &[u8; 32], run: u64) -> SecretKey32 {
    hkdf_key(k_run, &run.to_be_bytes(), &[KDF_BACKUP_INDEX])
}

/// Blob keys for one run: the vault's blob format, keyed by the run key.
pub(crate) fn run_keyring(k_run: &[u8; 32], backup_id: &str) -> VaultKeys {
    let id: [u8; 16] = sha512(backup_id.as_bytes())[..16].try_into().unwrap();
    VaultKeys::new(SecretKey32::from_bytes(k_run), id)
}

fn signer_from(mldsa: &[u8], ed: &[u8]) -> Result<HybridSigner> {
    let a: [u8; 32] = mldsa
        .try_into()
        .map_err(|_| Error::Integrity("bad signing seed".into()))?;
    let b: [u8; 32] = ed
        .try_into()
        .map_err(|_| Error::Integrity("bad signing seed".into()))?;
    Ok(HybridSigner::from_seeds(&a, &b))
}

pub(crate) fn index_message(version: u64, backup_id: &str, json: &[u8]) -> Vec<u8> {
    [
        &version.to_be_bytes()[..],
        backup_id.as_bytes(),
        &sha512(json),
    ]
    .concat()
}

/// `run envelope || AES-GCM(index key, padded(signature || zstd(json)))`, a power of two in size.
fn encode_index(
    idx: &VersionIndex,
    env_raw: &[u8],
    k_run: &[u8; 32],
    signer: &HybridSigner,
) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(idx)?;
    let sig = signer.sign(
        SIG_CTX_BACKUP_INDEX,
        &index_message(idx.version, &idx.backup_id, &json),
    )?;
    let mut body = sig;
    body.extend_from_slice(&zstd::bulk::compress(&json, 9)?);
    let need = (RUN_ENVELOPE_LEN + TAG_LEN + 4 + body.len()) as u64;
    let size = need.max(SMALL_OBJECT_SIZE).next_power_of_two() as usize;
    let padded = pad_to(&body, size - RUN_ENVELOPE_LEN - TAG_LEN)?;
    let mut out = env_raw.to_vec();
    out.extend_from_slice(&seal_once(
        &index_key(k_run, idx.version),
        &run_aad(&idx.backup_id, idx.version),
        &padded,
    ));
    debug_assert_eq!(out.len(), size);
    Ok(out)
}

pub(crate) fn decode_index(
    data: &[u8],
    version: u64,
    backup_id: &str,
    kem: &HybridKemSecret,
    verifier: &crate::crypto::HybridVerifier,
) -> Result<VersionIndex> {
    if data.len() <= RUN_ENVELOPE_LEN + TAG_LEN {
        return Err(Error::Integrity(format!("version {version} is too short")));
    }
    let aad = run_aad(backup_id, version);
    let k = hybrid_open(kem, &envelope_from(&data[..RUN_ENVELOPE_LEN])?, &aad)
        .map_err(|_| Error::Integrity(format!("version {version}'s key does not open")))?;
    let k: [u8; 32] = k.as_slice().try_into().unwrap();
    let padded = crate::crypto::open_once(&index_key(&k, version), &aad, &data[RUN_ENVELOPE_LEN..])
        .map_err(|_| Error::Integrity(format!("version {version} was changed or damaged")))?;
    let body = unpad(&padded)?;
    if body.len() < HYBRID_SIG_LEN {
        return Err(Error::Integrity(format!("version {version} is damaged")));
    }
    let (sig, z) = body.split_at(HYBRID_SIG_LEN);
    let json = zstd::bulk::decompress(z, 1 << 30)?;
    if !verifier.verify(
        SIG_CTX_BACKUP_INDEX,
        &index_message(version, backup_id, &json),
        sig,
    ) {
        return Err(Error::Integrity(format!(
            "version {version}'s signature does not verify"
        )));
    }
    check_format(&json, INDEX_FORMAT)?;
    let idx: VersionIndex = serde_json::from_slice(&json)?;
    if idx.version != version || idx.backup_id != backup_id {
        return Err(Error::Rollback(format!(
            "the file named as version {version} holds version {} (swapped or replaced)",
            idx.version
        )));
    }
    Ok(idx)
}

use crate::crypto::HYBRID_SIG_LEN;

// ------------------------------------------------------------------------------- local files

pub fn backups_dir(home: &Home) -> PathBuf {
    home.root.join("backups")
}

/// Backup sets set up on this Mac (usually one, "main").
pub fn list_sets(home: &Home) -> Result<Vec<String>> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(backups_dir(home)) {
        for e in rd.flatten() {
            if e.path().join("backup.json").exists() {
                out.push(e.file_name().to_string_lossy().into_owned());
            }
        }
    }
    out.sort();
    Ok(out)
}

/// The set to use when none is named: the only one, or "main".
pub fn default_set(home: &Home) -> Result<String> {
    let sets = list_sets(home)?;
    match sets.as_slice() {
        [] => Err(Error::NotFound(
            "no backup is set up on this Mac (run `locktight backup init`)".into(),
        )),
        [one] => Ok(one.clone()),
        _ if sets.iter().any(|s| s == "main") => Ok("main".into()),
        _ => Err(Error::Invalid(format!(
            "several backups are set up ({}); pick one with --set",
            sets.join(", ")
        ))),
    }
}

/// The last version of the backup `backup_id` that this Mac made in `target`, by its own record.
/// `None` if this Mac did not make that backup or its record is lost.
pub fn last_made(home: &Home, backup_id: &str, target: &BackendSpec) -> Option<u64> {
    let place = |t: &BackendSpec| target::folder(t).and_then(|f| DirId::of(&f));
    let mut last = None;
    for set in list_sets(home).ok()? {
        let Ok(s) = load_state(home, &set) else {
            continue;
        };
        let here = place(target);
        if s.target != *target && (here.is_none() || place(&s.target) != here) {
            continue;
        }
        let dir = backups_dir(home).join(&set);
        let mut records = Vec::new();
        if s.backup_id == backup_id {
            records.push(dir.join("index.db"));
        }
        records.extend(
            (s.retired.iter())
                .filter(|r| r.backup_id.as_deref() == Some(backup_id))
                .filter_map(|r| r.index.as_ref().map(|n| dir.join(n))),
        );
        for r in records.into_iter().filter(|r| r.is_file()) {
            let newest = IndexDb::open(&r)
                .and_then(|db| db.versions())
                .ok()
                .and_then(|v| v.last().map(|v| v.version));
            last = last.max(newest);
        }
    }
    last
}

pub fn load_state(home: &Home, set: &str) -> Result<BackupState> {
    let p = backups_dir(home).join(set).join("backup.json");
    let data = std::fs::read(&p).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::NotFound(format!("no backup named '{set}' on this Mac"))
        } else {
            e.into()
        }
    })?;
    Ok(serde_json::from_slice(&data)?)
}

fn save_state(dir: &Path, s: &BackupState) -> Result<()> {
    let p = dir.join("backup.json");
    write_atomic(&p, &serde_json::to_vec_pretty(s)?)?;
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn new_record() -> String {
    hex::encode(random_array::<8>())
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(x), Ok(y)) => x.dev() == y.dev() && x.ino() == y.ino(),
        _ => false,
    }
}

fn glob(pat: &str, name: &str) -> bool {
    let parts: Vec<&str> = pat.split('*').collect();
    if parts.len() == 1 {
        return pat == name;
    }
    let mut rest = name;
    for (i, p) in parts.iter().enumerate() {
        if i == 0 {
            match rest.strip_prefix(p) {
                Some(r) => rest = r,
                None => return false,
            }
        } else if i == parts.len() - 1 {
            return rest.ends_with(p);
        } else {
            match rest.find(p) {
                Some(j) => rest = &rest[j + p.len()..],
                None => return false,
            }
        }
    }
    true
}

pub fn is_excluded(excludes: &[String], name: &str) -> bool {
    excludes.iter().any(|p| glob(p, name))
}

fn stored_as_is(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| STORED_EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

/// Folders that a run never reads, whatever they are called.
#[derive(Clone, Copy, Default)]
struct Skip {
    /// Where this backup itself is kept.
    own: Option<DirId>,
    /// LockTight's index and clones for backups.
    work: Option<DirId>,
}

struct Found {
    rec: FileRec,
    path: PathBuf,
    seen: Seen,
    /// Its contents are only in iCloud: reading it would download it.
    in_cloud: bool,
}

#[cfg(target_os = "macos")]
fn in_cloud(m: &std::fs::Metadata) -> bool {
    const SF_DATALESS: u32 = 0x4000_0000;
    std::os::macos::fs::MetadataExt::st_flags(m) & SF_DATALESS != 0
}

#[cfg(not(target_os = "macos"))]
fn in_cloud(_: &std::fs::Metadata) -> bool {
    false
}

#[derive(Default)]
struct Scan {
    found: Vec<Found>,
    /// The folders that belong to this version, also those that could not be read.
    roots: BTreeMap<String, String>,
    /// Those of them that were read and have nothing in them.
    empty: Vec<(String, PathBuf)>,
    unread: Vec<Unread>,
    warnings: Vec<String>,
}

/// Walk the chosen folders. Paths in the backup are `<folder name>/<relative path>`.
fn scan(folders: &[(String, PathBuf)], excludes: &[String], skip: Skip) -> Scan {
    fn found(rec: FileRec, path: PathBuf, m: &std::fs::Metadata) -> Found {
        Found {
            rec,
            path,
            seen: Seen::of(m),
            in_cloud: in_cloud(m),
        }
    }
    fn own_place(path: &Path) -> String {
        format!(
            "skipped {}: this backup is kept there, and a backup does not back up itself",
            path.display()
        )
    }
    fn rec(kind: &str, path: String, m: &std::fs::Metadata) -> FileRec {
        FileRec {
            path,
            kind: kind.into(),
            size: if kind == "f" { m.len() } else { 0 },
            mtime_ns: m.mtime() * 1_000_000_000 + m.mtime_nsec(),
            mode: m.mode() & 0o7777,
            sha512: String::new(),
            link: None,
            ext: Vec::new(),
            attrs: Default::default(),
        }
    }
    /// A file's or folder's Finder tags and other attributes.
    fn attrs(path: &Path, warnings: &mut Vec<String>) -> crate::attrs::Attrs {
        let found = crate::attrs::Attrs::read(path);
        if found.too_large {
            warnings.push(format!(
                "{} has a custom icon or other extra information too large to keep; the item \
                 itself is backed up",
                path.display()
            ));
        }
        found.attrs
    }
    fn walk(dir: &Path, prefix: &str, excludes: &[String], skip: Skip, s: &mut Scan) {
        let mut entries: Vec<std::fs::DirEntry> = Vec::new();
        match std::fs::read_dir(dir) {
            Ok(rd) => {
                for e in rd {
                    match e {
                        Ok(e) => entries.push(e),
                        // The rest of the folder is not known.
                        Err(e) => {
                            s.unread.push(Unread::new(prefix, dir, e));
                            break;
                        }
                    }
                }
            }
            Err(e) => {
                s.unread.push(Unread::new(prefix, dir, e));
                return;
            }
        }
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            if is_excluded(excludes, &name) {
                continue;
            }
            let path = e.path();
            let bpath = format!("{prefix}/{name}");
            let m = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                // Deleted since the folder was listed.
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    s.unread.push(Unread::new(&bpath, &path, err));
                    continue;
                }
            };
            let ft = m.file_type();
            if ft.is_dir() {
                let id = Some(DirId::from(&m));
                if id == skip.own {
                    s.warnings.push(own_place(&path));
                    continue;
                }
                if id == skip.work {
                    continue;
                }
                let mut r = rec("d", bpath.clone(), &m);
                r.attrs = attrs(&path, &mut s.warnings);
                s.found.push(found(r, path.clone(), &m));
                walk(&path, &bpath, excludes, skip, s);
            } else if ft.is_file() {
                let mut r = rec("f", bpath, &m);
                r.attrs = attrs(&path, &mut s.warnings);
                s.found.push(found(r, path, &m));
            } else if ft.is_symlink() {
                let mut r = rec("l", bpath, &m);
                r.link = std::fs::read_link(&path)
                    .ok()
                    .map(|t| t.to_string_lossy().into_owned());
                s.found.push(found(r, path, &m));
            }
        }
    }
    let mut s = Scan::default();
    for (label, f) in folders {
        let m = std::fs::metadata(f);
        // One that is not there now may be on a disk that is not connected. It stays a part of the
        // backup, so its files are not taken for deleted.
        let m = match m {
            Ok(m) if m.is_dir() => m,
            other => {
                s.roots
                    .insert(label.clone(), f.to_string_lossy().into_owned());
                s.unread.push(match other {
                    Ok(_) => Unread::new(label, f, "it is not a folder any more"),
                    Err(e) => match e.kind() {
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory => {
                            Unread::new(label, f, coverage::NOT_THERE)
                        }
                        _ => Unread::new(label, f, e),
                    },
                });
                continue;
            }
        };
        let above = target::with_parents(f);
        if skip.own.is_some_and(|id| above.contains(&id)) {
            s.warnings.push(own_place(f));
            continue;
        }
        if skip.work.is_some_and(|id| above.contains(&id)) {
            s.warnings.push(format!(
                "skipped {}: LockTight keeps its own working files there",
                f.display()
            ));
            continue;
        }
        s.roots
            .insert(label.clone(), f.to_string_lossy().into_owned());
        let mut r = rec("d", label.clone(), &m);
        r.attrs = attrs(f, &mut s.warnings);
        s.found.push(found(r, f.clone(), &m));
        let (before, unread) = (s.found.len(), s.unread.len());
        walk(f, label, excludes, skip, &mut s);
        if s.found.len() == before && s.unread.len() == unread {
            s.empty.push((label.clone(), f.clone()));
        }
    }
    s
}

/// A file that looks as it did in the last backup.
struct LooksSame {
    index: usize,
    path: PathBuf,
    size: u64,
    seen: Seen,
    sha512: String,
}

/// Read these files and return the ones that do not have the recorded contents, or could not be
/// read as they were found: those are backed up like changed ones.
fn compare(
    rt: &tokio::runtime::Handle,
    progress: &Progress,
    files: Vec<LooksSame>,
) -> Result<Vec<usize>> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut buf = vec![0u8; 1 << 20];
    let mut other = Vec::new();
    for l in files {
        let as_found = |f: &std::fs::File| {
            f.metadata()
                .is_ok_and(|m| m.is_file() && m.len() == l.size && Seen::of(&m) == l.seen)
        };
        // Never wait for a pipe or follow a link that took the file's place.
        let file = std::fs::File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&l.path);
        let mut same = false;
        if let Ok(mut f) = file
            && as_found(&f)
        {
            let mut h = Sha512::new();
            let whole = loop {
                rt.block_on(progress.control.checkpoint())?;
                match f.read(&mut buf) {
                    Ok(0) => break true,
                    Ok(n) => {
                        h.update(&buf[..n]);
                        Progress::add(&progress.bytes_read, n as u64);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break false,
                }
            };
            same = whole && as_found(&f) && hex::encode(h.finalize()) == l.sha512;
        }
        if !same {
            other.push(l.index);
        }
        Progress::add(&progress.files_done, 1);
    }
    Ok(other)
}

// ------------------------------------------------------------------------------------ writer

/// Pieces compressed at once.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| Error::Backend(e.to_string()))
}

fn batch_len() -> usize {
    rayon::current_num_threads().clamp(1, 4)
}

struct RawPiece {
    id: i64,
    raw: Vec<u8>,
    compressible: bool,
}

fn compress_piece(p: RawPiece, level: i32) -> Result<(RawPiece, Vec<u8>, bool)> {
    if !p.compressible || p.raw.is_empty() {
        return Ok((p, Vec::new(), false));
    }
    use zstd::stream::raw::CParameter;
    let mut c = zstd::bulk::Compressor::new(level)?;
    c.set_parameter(CParameter::EnableLongDistanceMatching(true))?;
    c.set_parameter(CParameter::WindowLog(26))?;
    let z = c.compress(&p.raw)?;
    if z.len() as u64 * 100 >= p.raw.len() as u64 * 97 {
        return Ok((p, Vec::new(), false));
    }
    Ok((p, z, true))
}

/// Packs file data into pieces, compresses them in parallel and streams them into encrypted
/// blobs, which upload in the background.
struct Writer {
    backend: DynBackend,
    keyring: Arc<VaultKeys>,
    names: Names,
    geometry: Geometry,
    params: BackupParams,
    run: u64,
    progress: Arc<Progress>,
    builder: Option<BlobBuilder>,
    next_piece: i64,
    pieces: Vec<PieceRec>,
    tasks: JoinSet<Result<BlobRec>>,
    sem: Arc<Semaphore>,
    stored_bytes: u64,
    /// Folder for clones of files being read (see `stable`).
    clones: PathBuf,
}

impl Writer {
    async fn write_piece(
        &mut self,
        id: i64,
        raw_len: u64,
        stored: &[u8],
        z: bool,
        raw_sha: String,
    ) -> Result<()> {
        let mut segs = Vec::new();
        let mut off = 0usize;
        while off < stored.len() {
            if self.builder.is_none() {
                self.builder = Some(BlobBuilder::with_id(
                    &self.keyring,
                    self.geometry,
                    self.params.upload_chunk,
                    self.names.new_blob_id(),
                ));
            }
            let b = self.builder.as_mut().unwrap();
            let take = (b.remaining() as usize).min(stored.len() - off);
            segs.push((object_name(&b.blob_id), b.used(), take as u64));
            b.append(&stored[off..off + take]);
            off += take;
            if b.remaining() == 0 {
                self.seal().await?;
            }
        }
        self.stored_bytes += stored.len() as u64;
        self.pieces.push(PieceRec {
            id,
            run: self.run,
            raw_len,
            zstd: z,
            segs,
            raw_sha,
        });
        Ok(())
    }

    async fn seal(&mut self) -> Result<()> {
        let Some(b) = self.builder.take() else {
            return Ok(());
        };
        let used = b.used();
        let id = b.blob_id;
        let (chunks, sha) = tokio::task::spawn_blocking(move || {
            let (chunks, _) = b.finish();
            let mut h = Sha512::new();
            for c in &chunks {
                h.update(&c.data);
            }
            (chunks, hex::encode(h.finalize()))
        })
        .await
        .map_err(|e| Error::Backend(e.to_string()))?;
        let sem = self.sem.clone();
        let permit = self
            .progress
            .control
            .unless_stopped(async {
                sem.acquire_owned()
                    .await
                    .map_err(|e| Error::Backend(e.to_string()))
            })
            .await?;
        let backend = self.backend.clone();
        let retry_policy = self.progress.control.policy(self.params.retry);
        let total = self.geometry.blob_size;
        let progress = self.progress.clone();
        let run = self.run;
        self.tasks.spawn(async move {
            let object_id =
                upload_blob(&backend, &id, chunks, total, &retry_policy, &progress).await?;
            drop(permit);
            Ok(BlobRec {
                name: object_name(&id),
                run,
                object_id,
                sha512: sha,
                used,
                damaged: false,
            })
        });
        Ok(())
    }

    async fn compress_batch(&mut self, batch: Vec<RawPiece>) -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        self.progress.control.checkpoint().await?;
        let level = self.params.zstd_level;
        let out = tokio::task::spawn_blocking(move || {
            batch
                .into_par_iter()
                .map(|p| {
                    let sha = hex::encode(sha512(&p.raw));
                    compress_piece(p, level).map(|(p, z, c)| (p, z, c, sha))
                })
                .collect::<Result<Vec<_>>>()
        })
        .await
        .map_err(|e| Error::Backend(e.to_string()))??;
        for (p, z, compressed, sha) in out {
            let stored = if compressed { &z } else { &p.raw };
            self.write_piece(p.id, p.raw.len() as u64, stored, compressed, sha)
                .await?;
        }
        Ok(())
    }

    /// Write single pieces of big files again from this Mac: `(file, extent index, offset in
    /// the file, expected SHA-512 of the piece)`. Each piece is checked against its recorded
    /// hash, so a file that changed under the same size and time is never stored half old.
    /// Returns the files whose pieces did not match (to be written again whole).
    async fn write_slices(
        &mut self,
        files: &mut [FileRec],
        abs: &[PathBuf],
        slices: &[(usize, usize, u64, String)],
    ) -> Result<Vec<usize>> {
        use std::io::{Seek, SeekFrom};
        let batch_len = rayon::current_num_threads().clamp(1, 4);
        let mut failed = Vec::new();
        let mut batch = Vec::new();
        let mut moves: Vec<(usize, usize, i64)> = Vec::new();
        for (i, pos, off, want) in slices {
            if failed.contains(i) {
                continue;
            }
            let len = files[*i].ext[*pos].2 as usize;
            let mut buf = vec![0u8; len];
            let ok = std::fs::File::open(&abs[*i])
                .and_then(|mut f| {
                    f.seek(SeekFrom::Start(*off))?;
                    f.read_exact(&mut buf)
                })
                .is_ok()
                && hex::encode(sha512(&buf)) == *want;
            if !ok {
                failed.push(*i);
                continue;
            }
            Progress::add(&self.progress.bytes_read, len as u64);
            self.next_piece += 1;
            moves.push((*i, *pos, self.next_piece - 1));
            batch.push(RawPiece {
                id: self.next_piece - 1,
                raw: buf,
                compressible: !stored_as_is(&abs[*i]),
            });
            if batch.len() >= batch_len {
                let b = std::mem::take(&mut batch);
                self.compress_batch(b).await?;
            }
        }
        self.compress_batch(batch).await?;
        for (i, pos, id) in moves {
            if !failed.contains(&i) {
                files[i].ext[pos].0 = id;
            }
        }
        Ok(failed)
    }

    /// Queue the contents of one file, as it was at one moment, and record where they go. Returns
    /// why it was left out, if so: then nothing of it was queued (see `stable`), and its record is
    /// as it was.
    async fn write_file(
        &mut self,
        rec: &mut FileRec,
        path: &Path,
        cur: &mut Option<RawPiece>,
        batch: &mut Vec<RawPiece>,
    ) -> Result<Option<String>> {
        let piece_size = self.params.piece_size;
        let compressible = !stored_as_is(path);
        let frozen = {
            let (path, clones) = (path.to_path_buf(), self.clones.clone());
            let (rt, progress) = (tokio::runtime::Handle::current(), self.progress.clone());
            blocking(move || freeze_for(&rt, &progress, &path, Some(&clones), piece_size, None))
                .await??
        };
        let mut f = match frozen {
            Ok(f) => f,
            Err(why) => return Ok(Some(why)),
        };
        let (size, stamp, mut sha) = (f.size, f.stamp, f.sha512);
        let mut ext = Vec::new();
        if size < piece_size as u64 {
            // It shares a piece with other small files.
            let buf = f.next_piece()?.map(|(b, _)| b).unwrap_or_default();
            if cur
                .as_ref()
                .is_some_and(|c| c.raw.len() + buf.len() > piece_size)
            {
                batch.push(cur.take().unwrap());
            }
            if !buf.is_empty() {
                let c = cur.get_or_insert_with(|| {
                    self.next_piece += 1;
                    RawPiece {
                        id: self.next_piece - 1,
                        raw: Vec::new(),
                        compressible: false,
                    }
                });
                ext.push((c.id, c.raw.len() as u64, buf.len() as u64));
                c.compressible |= compressible;
                c.raw.extend_from_slice(&buf);
            }
            sha = sha.or_else(|| Some(sha512(&buf)));
            Progress::add(&self.progress.bytes_read, size);
        } else {
            if let Some(c) = cur.take() {
                batch.push(c);
            }
            loop {
                let (back, piece) = blocking(move || {
                    let p = f.next_piece();
                    (f, p)
                })
                .await?;
                f = back;
                let Some((raw, _)) = piece? else {
                    break;
                };
                sha = sha.or_else(|| Some(sha512(&raw)));
                Progress::add(&self.progress.bytes_read, raw.len() as u64);
                self.next_piece += 1;
                ext.push((self.next_piece - 1, 0, raw.len() as u64));
                batch.push(RawPiece {
                    id: self.next_piece - 1,
                    raw,
                    compressible,
                });
                if batch.len() >= batch_len() {
                    let b = std::mem::take(batch);
                    self.compress_batch(b).await?;
                }
            }
        }
        rec.size = size;
        rec.mtime_ns = stamp.mtime_ns();
        rec.mode = stamp.mode() & 0o7777;
        rec.sha512 = hex::encode(sha.expect("every file has a first piece"));
        rec.ext = ext;
        Ok(None)
    }

    /// Read `todo` (indices into `files`) from this Mac and store them. Updates each entry's
    /// size, SHA-512 and extents. Returns the entries that could not be read.
    async fn write_files(
        &mut self,
        files: &mut [FileRec],
        abs: &[PathBuf],
        todo: &[usize],
    ) -> Result<Vec<(usize, String)>> {
        let batch_len = batch_len();
        let mut failed = Vec::new();
        let mut cur: Option<RawPiece> = None;
        let mut batch: Vec<RawPiece> = Vec::new();
        for &i in todo {
            match self
                .write_file(&mut files[i], &abs[i], &mut cur, &mut batch)
                .await?
            {
                None => Progress::add(&self.progress.files_done, 1),
                Some(why) => failed.push((i, why)),
            }
            if batch.len() >= batch_len {
                let b = std::mem::take(&mut batch);
                self.compress_batch(b).await?;
            }
        }
        if let Some(c) = cur.take() {
            batch.push(c);
        }
        self.compress_batch(batch).await?;
        Ok(failed)
    }

    async fn finish(mut self) -> Result<(Vec<PieceRec>, Vec<BlobRec>, u64)> {
        if self.builder.as_ref().is_some_and(|b| b.used() > 0) {
            self.seal().await?;
        }
        let mut blobs = Vec::new();
        let mut first_err = None;
        while let Some(r) = self.tasks.join_next().await {
            match r {
                Ok(Ok(b)) => blobs.push(b),
                Ok(Err(e)) => {
                    first_err.get_or_insert(e);
                }
                Err(e) => {
                    first_err.get_or_insert(Error::Backend(e.to_string()));
                }
            }
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        Ok((self.pieces, blobs, self.stored_bytes))
    }
}

async fn upload_blob(
    backend: &DynBackend,
    id: &[u8; 16],
    chunks: Vec<UploadChunk>,
    total: u64,
    policy: &RetryPolicy,
    progress: &Progress,
) -> Result<String> {
    // Pieces are sent as the blob was cut up, all of one size but the last.
    let step = chunks.first().map_or(1, |c| c.data.len());
    send_object(
        backend,
        policy,
        id,
        total,
        step,
        progress,
        &mut InMemory(chunks),
    )
    .await
}

struct InMemory(Vec<UploadChunk>);

#[async_trait::async_trait]
impl ObjectSource for InMemory {
    async fn read(&mut self, offset: u64, n: usize) -> Result<bytes::Bytes> {
        self.0
            .iter()
            .find(|c| c.offset == offset && c.data.len() == n)
            .map(|c| c.data.clone())
            .ok_or_else(|| Error::Backend(format!("no piece of {n} bytes at {offset}")))
    }
}

/// SHA-512 of a whole object, downloaded in slices.
pub(crate) async fn object_sha512(
    backend: &DynBackend,
    o: &ObjectInfo,
    slice: usize,
    policy: &RetryPolicy,
    progress: &Progress,
) -> Result<String> {
    let mut h = Sha512::new();
    let mut off = 0u64;
    while off < o.size {
        let n = (slice as u64).min(o.size - off);
        progress.control.checkpoint().await?;
        let b = progress
            .control
            .unless_stopped(retry(policy, "spot check", || {
                backend.read_range(&o.id, off, n)
            }))
            .await?;
        if b.len() as u64 != n {
            return Err(Error::Integrity("short read".into()));
        }
        h.update(&b);
        Progress::add(&progress.bytes_downloaded, n);
        off += n;
    }
    Ok(hex::encode(h.finalize()))
}

/// `n` distinct random indices below `len`.
fn random_sample(len: usize, n: usize) -> Vec<usize> {
    let mut idx: Vec<usize> = (0..len).collect();
    for i in 0..n.min(len) {
        let r = u64::from_be_bytes(random_array::<8>()) as usize;
        let j = i + r % (len - i);
        idx.swap(i, j);
    }
    idx.truncate(n.min(len));
    idx
}

// ------------------------------------------------------------------------------------ backup

impl Backup {
    pub async fn init(
        home: &Home,
        set: &str,
        target: BackendSpec,
        backend: DynBackend,
        opts: InitOptions,
    ) -> Result<(Backup, InitReport)> {
        if set.is_empty() || set.contains('/') || set.starts_with('.') {
            return Err(Error::Invalid(format!(
                "'{set}' is not a usable backup name"
            )));
        }
        let dir = backups_dir(home).join(set);
        if dir.join("backup.json").exists() {
            return Err(Error::Exists(format!(
                "a backup named '{set}' is already set up on this Mac"
            )));
        }
        if opts.folders.is_empty() {
            return Err(Error::Invalid(
                "choose at least one folder to back up".into(),
            ));
        }
        let mut folders = Vec::new();
        for f in &opts.folders {
            let c = std::fs::canonicalize(f)
                .map_err(|e| Error::Invalid(format!("{}: {e}", f.display())))?;
            if !c.is_dir() {
                return Err(Error::Invalid(format!("{} is not a folder", f.display())));
            }
            folders.push(c);
        }
        let target = target::resolve(&target)?;
        target::refuse_inside(&target, &folders)?;
        let key_dir = opts.key_dir.clone().unwrap_or_else(key::downloads_dir);
        if opts.existing_key.is_none()
            && !opts.allow_synced
            && let Some(service) = key::synced_location(&key_dir)
        {
            return Err(Error::Invalid(format!(
                "{} is synced by {service}, so the key file would go online next to the backups. Save it somewhere else (--key-file), or pass --allow-synced",
                key_dir.display()
            )));
        }
        let new_key = opts.existing_key.is_none();
        let key = opts.existing_key.unwrap_or_else(BackupKey::generate);
        let public = key.public();
        let backup_id = key::backup_id(&public);
        let now = now_unix();
        let state = BackupState {
            set: set.into(),
            backup_id: backup_id.clone(),
            target,
            public,
            names_key: random_array::<32>().to_vec(),
            sig_mldsa_seed: random_array::<32>().to_vec(),
            sig_ed_seed: random_array::<32>().to_vec(),
            folders,
            excludes: opts
                .excludes
                .unwrap_or_else(|| DEFAULT_EXCLUDES.iter().map(|s| s.to_string()).collect()),
            schedule: "weekly".into(),
            pinned: None,
            blob_size: opts.params.blob_size,
            piece_size: opts.params.piece_size,
            zstd_level: opts.params.zstd_level,
            created_at: now,
            key_saved_path: None,
            key_verified_at: (!new_key).then_some(now),
            key_verified_path: None,
            last_run: None,
            last_success_at: None,
            retired: Vec::new(),
            settings_sums: Vec::new(),
            target_lost: false,
            version_floor: 0,
            record: new_record(),
            deleting: None,
        };
        Geometry::new(state.blob_size)?;
        // Another backup's settings are never replaced: its versions could not be found again.
        // Damaged ones may be all that is wrong with it.
        let settings = settings_name(&state.public);
        let there = retry(&opts.params.retry, "list the backup folder", || {
            backend.list()
        })
        .await?;
        if there.iter().any(|o| o.name == settings) {
            return Err(place::taken(&backup_id));
        }
        backend.prepare().await?;
        let mut state = state;
        let mut b = Backup::attach(dir.clone(), state.clone(), backend, opts.params)?;
        let made = b.create_settings(&mut state).await?;
        let mut saved_key = None;
        let mut finish = || -> Result<IndexDb> {
            if new_key {
                let pass = opts.passphrase.as_ref().map(|(p, k)| (p.as_slice(), *k));
                let text = key.file_text(&backup_id, now, pass)?;
                saved_key = Some(key::save_key_file(&key_dir, &text)?);
                state.key_saved_path = saved_key.clone();
            }
            std::fs::create_dir_all(&dir)?;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
            let mut db = IndexDb::open(&dir.join("index.db"))?;
            db.belongs_to(&state.record)?;
            save_state(&dir, &state)?;
            Ok(db)
        };
        match finish() {
            Ok(db) => b.db = db,
            Err(e) => {
                // No backup was set up, so nothing of it stays.
                b.take_back(&made).await;
                if let Some(k) = saved_key {
                    let _ = std::fs::remove_file(k);
                }
                return Err(e);
            }
        }
        b.state = state;
        let warnings = saved_key.as_deref().map(|k| b.key_warnings(k));
        let key_file = saved_key.map(|p| p.to_string_lossy().into_owned());
        let report = InitReport {
            set: set.into(),
            target: b.state.target.display(),
            backup_id,
            key_file,
            verified: !new_key,
            warnings: warnings.unwrap_or_default(),
        };
        Ok((b, report))
    }

    fn attach(
        dir: PathBuf,
        state: BackupState,
        backend: DynBackend,
        mut params: BackupParams,
    ) -> Result<Backup> {
        params.blob_size = state.blob_size;
        params.piece_size = state.piece_size;
        params.zstd_level = state.zstd_level;
        let mut db = if dir.exists() {
            IndexDb::open(&dir.join("index.db"))?
        } else {
            IndexDb::open(Path::new(":memory:"))?
        };
        db.belongs_to(&state.record)?;
        Ok(Backup {
            dir,
            state,
            db,
            backend,
            params,
            progress: Arc::new(Progress::default()),
        })
    }

    pub fn open(
        home: &Home,
        set: &str,
        backend: DynBackend,
        params: BackupParams,
    ) -> Result<Backup> {
        let state = load_state(home, set)?;
        Backup::attach(backups_dir(home).join(set), state, backend, params)
    }

    /// Remove this Mac's record of a backup. Nothing on Drive is touched.
    pub fn forget(home: &Home, set: &str) -> Result<()> {
        let dir = backups_dir(home).join(set);
        load_state(home, set)?;
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    fn names(&self) -> Names {
        let k: [u8; 32] = self.state.names_key.as_slice().try_into().unwrap();
        Names::new(&SecretKey32::from_bytes(&k))
    }

    fn signer(&self) -> Result<HybridSigner> {
        signer_from(&self.state.sig_mldsa_seed, &self.state.sig_ed_seed)
    }

    pub fn save(&self) -> Result<()> {
        save_state(&self.dir, &self.state)
    }

    pub fn set_folders(&mut self, folders: Vec<PathBuf>) -> Result<()> {
        let mut out = Vec::new();
        for f in folders {
            // One that is in the list already may be on a disk that is not connected now.
            if self.state.folders.contains(&f) {
                if !out.contains(&f) {
                    out.push(f);
                }
                continue;
            }
            let c = std::fs::canonicalize(&f)
                .map_err(|e| Error::Invalid(format!("{}: {e}", f.display())))?;
            if !c.is_dir() {
                return Err(Error::Invalid(format!("{} is not a folder", f.display())));
            }
            if !out.contains(&c) {
                out.push(c);
            }
        }
        if out.is_empty() {
            return Err(Error::Invalid("a backup needs at least one folder".into()));
        }
        // Only the new ones: a backup from before this check can still be put right step by step.
        let new: Vec<PathBuf> = out
            .iter()
            .filter(|f| !self.state.folders.contains(f))
            .cloned()
            .collect();
        if !target::is_relative(&self.state.target) {
            target::refuse_inside(&self.state.target, &new)?;
        }
        self.state.folders = out;
        self.save()
    }

    pub fn set_excludes(&mut self, excludes: Vec<String>) -> Result<()> {
        self.state.excludes = excludes;
        self.save()
    }

    pub fn set_schedule(&mut self, schedule: &str) -> Result<()> {
        if schedule != "weekly" && schedule != "daily" {
            return Err(Error::Invalid("the schedule is 'weekly' or 'daily'".into()));
        }
        self.state.schedule = schedule.into();
        self.save()
    }

    /// Keep one version beyond the usual two (or `None` to stop keeping it).
    pub fn pin(&mut self, version: Option<u64>) -> Result<()> {
        if let Some(v) = version
            && !self.db.versions()?.iter().any(|r| r.version == v)
        {
            return Err(Error::NotFound(format!("version {v}")));
        }
        self.state.pinned = version;
        self.save()
    }

    fn downloads_copy(&self, verified: Option<&Path>) -> Option<String> {
        let saved = self.state.key_saved_path.as_ref()?;
        if !saved.exists() {
            return None;
        }
        match verified {
            Some(v) if same_file(saved, v) => None,
            _ => Some(saved.to_string_lossy().into_owned()),
        }
    }

    /// Check a key file against this Mac's public key. Backups start only after this.
    pub fn verify_key(&mut self, key: &BackupKey, path: Option<&Path>) -> Result<VerifyReport> {
        if key.public() != self.state.public {
            return Err(Error::BadRecoveryKit(format!(
                "this key belongs to another backup (Backup ID {}); this Mac's backup is {}",
                key::backup_id(&key.public()),
                self.state.backup_id
            )));
        }
        let now = now_unix();
        self.state.key_verified_at = Some(now);
        self.state.key_verified_path = path.map(|p| std::fs::canonicalize(p).unwrap_or(p.into()));
        self.save()?;
        Ok(VerifyReport {
            backup_id: self.state.backup_id.clone(),
            verified_at: now,
            key_copy_in_downloads: self.downloads_copy(path),
            warnings: path.map(|p| self.key_warnings(p)).unwrap_or_default(),
        })
    }

    fn key_warnings(&self, key: &Path) -> Vec<String> {
        let key = std::fs::canonicalize(key).unwrap_or(key.into());
        target::key_warnings(&key, &self.state.target, &self.state.folders)
    }

    pub fn status(&self) -> Result<StatusReport> {
        let versions = self.db.versions()?;
        let blobs = self.db.blobs()?;
        let now = now_unix();
        Ok(StatusReport {
            set: self.state.set.clone(),
            backup_id: self.state.backup_id.clone(),
            target: self.state.target.display(),
            folders: self
                .state
                .folders
                .iter()
                .map(|f| f.to_string_lossy().into_owned())
                .collect(),
            excludes: self.state.excludes.clone(),
            schedule: self.state.schedule.clone(),
            versions: versions
                .iter()
                .rev()
                .map(|v| VersionView {
                    version: v.version,
                    created_at: v.created_at,
                    files: v.files,
                    bytes: v.bytes,
                    pinned: self.state.pinned == Some(v.version),
                })
                .collect(),
            blobs: blobs.len(),
            stored_bytes: blobs.len() as u64 * self.state.blob_size,
            last_run: self.state.last_run.clone(),
            last_success_at: self.state.last_success_at,
            key_saved_path: self
                .state
                .key_saved_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            key_verified_at: self.state.key_verified_at,
            needs_key_check: self.state.key_verified_at.is_none(),
            key_check_due: self
                .state
                .key_verified_at
                .is_some_and(|t| now - t > 365 * 86_400),
            key_copy_in_downloads: self.downloads_copy(self.state.key_verified_path.as_deref()),
            target_problem: self.target_problem()?,
            delete_pending: self.state.deleting.is_some(),
            unread: match versions.last() {
                Some(v) => self.db.about(v.version)?.unwrap_or_default().unread,
                None => vec![],
            },
            old_backups: self.old_backups(),
        })
    }

    /// A new key when the old key file is lost but this Mac still works. The next run uploads
    /// everything under the new key. The old key's files are moved to the trash once a version
    /// under the new key has all of them that are still on this Mac.
    pub async fn new_key(
        &mut self,
        key_dir: Option<PathBuf>,
        passphrase: Option<(Vec<u8>, crate::crypto::KdfParams)>,
        allow_synced: bool,
    ) -> Result<InitReport> {
        let dir = key_dir.unwrap_or_else(key::downloads_dir);
        if !allow_synced && let Some(service) = key::synced_location(&dir) {
            return Err(Error::Invalid(format!(
                "{} is synced by {service}; save the key somewhere else or pass --allow-synced",
                dir.display()
            )));
        }
        let _lock = self.lock()?;
        self.open_place(&self.params.retry.clone()).await?;
        let key = BackupKey::generate();
        let index = format!("earlier-{}.db", hex::encode(random_array::<4>()));
        self.db.copy_to(&self.dir.join(&index))?;
        let mut state = self.state.clone();
        state.retired.push(Retired {
            folders: state.folders.clone(),
            index: Some(index.clone()),
            pinned: state.pinned,
            kept: None,
            names_key: std::mem::replace(&mut state.names_key, random_array::<32>().to_vec()),
            settings_name: settings_name(&self.state.public),
            backup_id: Some(self.state.backup_id.clone()),
            settings_sums: std::mem::take(&mut state.settings_sums),
            versions: self.db.versions()?.iter().map(|v| v.version).collect(),
        });
        state.public = key.public();
        state.backup_id = key::backup_id(&state.public);
        state.sig_mldsa_seed = random_array::<32>().to_vec();
        state.sig_ed_seed = random_array::<32>().to_vec();
        state.key_verified_at = None;
        state.key_verified_path = None;
        state.pinned = None;
        state.version_floor = 0;
        state.record = new_record();
        let record = self.dir.join(&index);
        let made = match self.create_settings(&mut state).await {
            Ok(m) => m,
            Err(e) => {
                IndexDb::remove(&record);
                return Err(e);
            }
        };
        let now = now_unix();
        let pass = passphrase.as_ref().map(|(p, k)| (p.as_slice(), *k));
        let saved = key
            .file_text(&state.backup_id, now, pass)
            .and_then(|text| key::save_key_file(&dir, &text));
        let path = match saved {
            Ok(p) => p,
            Err(e) => {
                self.take_back(&made).await;
                IndexDb::remove(&record);
                return Err(e);
            }
        };
        state.key_saved_path = Some(path.clone());
        if let Err(e) = save_state(&self.dir, &state) {
            self.take_back(&made).await;
            let _ = std::fs::remove_file(&path);
            IndexDb::remove(&record);
            return Err(e);
        }
        self.state = state;
        self.db.begin(&self.state.record)?;
        Ok(InitReport {
            set: self.state.set.clone(),
            target: self.state.target.display(),
            backup_id: self.state.backup_id.clone(),
            key_file: Some(path.to_string_lossy().into_owned()),
            verified: false,
            warnings: self.key_warnings(&path),
        })
    }

    /// Back up the chosen folders now: a new version, checked, then old versions retired.
    pub async fn run(&mut self) -> Result<RunReport> {
        self.run_with(RunOptions::default()).await
    }

    pub async fn run_with(&mut self, opts: RunOptions) -> Result<RunReport> {
        let _awake = crate::power::stay_awake();
        if self.state.key_verified_at.is_none() {
            return Err(Error::Invalid(
                "the backup key file hasn't been checked yet: move it to a USB drive, then run `locktight backup verify-key <file>`. Backups start after that, so none is made with a key nobody kept".into(),
            ));
        }
        let _lock = self.lock()?;
        let started = now_unix();
        let r = self.run_inner(opts).await;
        self.state.last_run = Some(RunSummary {
            started_at: started,
            finished_at: now_unix(),
            ok: r.is_ok(),
            message: match &r {
                Ok(rep) => format!(
                    "version {}: {} files, {} uploaded",
                    rep.version, rep.files_total, rep.files_uploaded
                ),
                Err(Error::Cancelled) => "stopped before it finished".into(),
                Err(e) => e.to_string(),
            },
            version: r.as_ref().ok().map(|rep| rep.version),
            stopped: matches!(r, Err(Error::Cancelled)),
        });
        if r.is_ok() {
            self.state.last_success_at = Some(started);
        }
        self.save()?;
        r
    }

    fn lock(&self) -> Result<std::fs::File> {
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.dir.join("run.lock"))?;
        use std::os::fd::AsRawFd;
        // SAFETY: flock on a valid descriptor we own.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(Error::Locked(
                "a backup of this set is already running".into(),
            ));
        }
        Ok(f)
    }

    async fn run_inner(&mut self, opts: RunOptions) -> Result<RunReport> {
        let p = self.progress.clone();
        p.reset();
        p.set_phase("scanning");
        let mut rep = RunReport::default();
        let names = self.names();
        let patient = p.control.policy(self.params.retry);
        let listing = p.control.unless_stopped(self.open_place(&patient)).await?;
        let mut remote_blobs: HashMap<String, ObjectInfo> = HashMap::new();
        let mut remote_versions: BTreeMap<u64, ObjectInfo> = BTreeMap::new();
        let settings = settings_name(&self.state.public);
        let mut have_settings = false;
        for o in &listing {
            if o.name == settings {
                have_settings = true;
            }
            match names.decode(&o.name) {
                Some(ObjectName::Blob(_)) => {
                    remote_blobs.insert(o.name.clone(), o.clone());
                }
                Some(ObjectName::Snapshot(n)) => {
                    remote_versions.insert(n, o.clone());
                }
                _ => {}
            }
        }
        if !have_settings {
            // Damaged or deleted on Drive: this Mac can write it again (it's sealed to the
            // public key).
            let mut state = self.state.clone();
            self.create_settings(&mut state).await?;
            self.state = state;
            self.save()?;
            rep.warnings
                .push("the backup's settings file was missing on Drive; uploaded it again".into());
        }
        let local_versions = self.db.versions()?;
        let run = local_versions
            .last()
            .map(|v| v.version)
            .unwrap_or(0)
            .max(remote_versions.keys().last().copied().unwrap_or(0))
            .max(self.state.version_floor)
            + 1;
        let k_run = SecretKey32::random();
        let env_raw = envelope_bytes(&hybrid_seal(
            &self.state.public,
            &run_aad(&self.state.backup_id, run),
            k_run.expose(),
        )?);
        debug_assert_eq!(env_raw.len(), RUN_ENVELOPE_LEN);
        let keyring = Arc::new(run_keyring(k_run.expose(), &self.state.backup_id));
        let geometry = Geometry::new(self.state.blob_size)?;

        let folders = self.labels()?;
        let excludes = self.state.excludes.clone();
        let skip = Skip {
            own: target::folder(&self.state.target).and_then(|f| DirId::of(&f)),
            work: self.dir.parent().and_then(DirId::of),
        };
        let scanned_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as i64);
        let scanned = blocking(move || scan(&folders, &excludes, skip)).await?;
        rep.warnings.extend(scanned.warnings);
        let roots = scanned.roots;
        let mut unread = scanned.unread;
        let unknown = remote_versions
            .keys()
            .any(|n| !local_versions.iter().any(|v| v.version == *n));
        for (label, folder) in scanned.empty {
            if self.had_files(&label, &folder, unknown)? {
                unread.push(Unread::new(&label, &folder, coverage::EMPTY));
            }
        }
        if roots.keys().all(|l| unread.iter().any(|u| u.path == *l)) && !unread.is_empty() {
            return Err(Error::NotFound(format!(
                "nothing could be backed up: {}. If a folder is on a disk or a server, connect \
                 that and try again. Nothing was changed, and earlier backups stay as they are",
                unread
                    .iter()
                    .map(|u| format!("{}: {}", u.place, u.why))
                    .collect::<Vec<_>>()
                    .join("; ")
            )));
        }
        let mut files = Vec::with_capacity(scanned.found.len());
        let mut abs = Vec::with_capacity(scanned.found.len());
        let mut seen = Vec::with_capacity(scanned.found.len());
        for f in scanned.found {
            files.push(f.rec);
            abs.push(f.path);
            seen.push((f.seen, f.in_cloud));
        }
        // What could not be read keeps its last copy. Those files are not on this Mac now, or not
        // for us, so they are never read, compared or stored again.
        let nothing_seen = (
            Seen {
                dev: 0,
                ino: 0,
                ctime_ns: 0,
            },
            false,
        );
        let mut carried: HashSet<usize> = HashSet::new();
        let have: HashSet<String> = files.iter().map(|f: &FileRec| f.path.clone()).collect();
        for c in self.carry_over(&mut unread, &have)? {
            carried.insert(files.len());
            files.push(c.rec);
            abs.push(c.place);
            seen.push(nothing_seen);
        }

        let (prev, seen_before): (HashMap<String, FileRec>, HashMap<String, Seen>) =
            match local_versions.last() {
                Some(v) => (
                    self.db
                        .files(v.version)?
                        .into_iter()
                        .map(|f| (f.path.clone(), f))
                        .collect(),
                    self.db.seen(v.version)?,
                ),
                None => Default::default(),
            };
        let mut pieces = self.db.pieces()?;
        let mut blobs = self.db.blobs()?;
        let mut newly_damaged: Vec<String> = Vec::new();
        for b in blobs.values_mut() {
            if !b.damaged && !remote_blobs.contains_key(&b.name) {
                b.damaged = true;
                newly_damaged.push(b.name.clone());
            }
        }
        let bad_piece =
            |pid: &i64, pieces: &HashMap<i64, PieceRec>, blobs: &HashMap<String, BlobRec>| {
                pieces.get(pid).is_none_or(|pc| {
                    pc.segs
                        .iter()
                        .any(|s| blobs.get(&s.0).is_none_or(|b| b.damaged))
                })
            };

        // Unchanged files keep their place; everything else is read from this Mac. A program can
        // change a file and put its old size and date back, but not its change time and identity.
        // Where those differ, or are not on record, the contents decide.
        let mut todo: BTreeSet<usize> = BTreeSet::new();
        let mut looks_same: Vec<LooksSame> = Vec::new();
        // Files whose recorded contents were not read in the state they were found in.
        let mut unproven: HashSet<usize> = carried.clone();
        let mut is_new: HashSet<usize> = HashSet::new();
        for (i, f) in files.iter_mut().enumerate() {
            if f.kind != "f" || carried.contains(&i) {
                continue;
            }
            match prev.get(&f.path) {
                Some(o) if o.kind == "f" && o.size == f.size && o.mtime_ns == f.mtime_ns => {
                    f.sha512 = o.sha512.clone();
                    f.ext = o.ext.clone();
                    if f.ext
                        .iter()
                        .any(|(pid, _, _)| bad_piece(pid, &pieces, &blobs))
                    {
                        todo.insert(i);
                        continue;
                    }
                    rep.files_unchanged += 1;
                    let (now, in_cloud) = &seen[i];
                    let same_file = seen_before.get(&f.path) == Some(now);
                    if f.size == 0 || (same_file && !opts.compare_contents) {
                        continue;
                    }
                    if *in_cloud && !opts.compare_contents {
                        rep.files_not_compared += 1;
                        unproven.insert(i);
                        continue;
                    }
                    looks_same.push(LooksSame {
                        index: i,
                        path: abs[i].clone(),
                        size: f.size,
                        seen: *now,
                        sha512: f.sha512.clone(),
                    });
                }
                Some(_) => {
                    todo.insert(i);
                }
                None => {
                    todo.insert(i);
                    is_new.insert(i);
                }
            }
        }
        if !looks_same.is_empty() {
            p.set_phase("comparing files");
            rep.files_compared = looks_same.len() as u64;
            rep.bytes_compared = looks_same.iter().map(|l| l.size).sum();
            p.total_files.store(rep.files_compared, Ordering::Relaxed);
            p.total_bytes.store(rep.bytes_compared, Ordering::Relaxed);
            let (rt, progress) = (tokio::runtime::Handle::current(), p.clone());
            let changed = blocking(move || compare(&rt, &progress, looks_same)).await??;
            rep.files_unchanged -= changed.len() as u64;
            todo.extend(changed);
            // From here on the counters are about what is stored.
            p.reset();
        }
        // New paths whose content is already stored (a move, rename or copy): reuse it.
        let mut by_sha: HashMap<String, Vec<(i64, u64, u64)>> = HashMap::new();
        for f in prev.values() {
            if f.kind == "f"
                && !f.sha512.is_empty()
                && !f
                    .ext
                    .iter()
                    .any(|(pid, _, _)| bad_piece(pid, &pieces, &blobs))
            {
                by_sha.insert(f.sha512.clone(), f.ext.clone());
            }
        }
        if !by_sha.is_empty() {
            for &i in &is_new {
                if let Ok(sha) = crate::crypto::sha512_file_path(&abs[i]) {
                    let sha = hex::encode(sha);
                    if let Some(ext) = by_sha.get(&sha) {
                        files[i].sha512 = sha;
                        files[i].ext = ext.clone();
                        todo.remove(&i);
                        rep.files_deduplicated += 1;
                    }
                }
            }
        }
        // Space from dropped versions: blobs whose live share (in this version) is under half
        // are emptied by writing their still-needed files again from this Mac.
        let capacity = geometry.capacity();
        let mut live: HashMap<String, u64> = HashMap::new();
        let mut counted = HashSet::new();
        for (i, f) in files.iter().enumerate() {
            if todo.contains(&i) {
                continue;
            }
            for (pid, _, _) in &f.ext {
                if counted.insert(*pid)
                    && let Some(pc) = pieces.get(pid)
                {
                    for s in &pc.segs {
                        *live.entry(s.0.clone()).or_default() += s.2;
                    }
                }
            }
        }
        let sparse: HashSet<String> = live
            .iter()
            .filter(|(_, l)| (**l as f64) < 0.5 * capacity as f64)
            .map(|(n, _)| n.clone())
            .collect();
        // Pieces shared by several files: write those files again whole (they're small).
        // Pieces of one big file: write just those pieces again, read from their place in the
        // file, so a big file is never uploaded in full because one piece sits in such a blob.
        let in_sparse = |pid: &i64| {
            pieces
                .get(pid)
                .is_some_and(|pc| pc.segs.iter().any(|s| sparse.contains(&s.0)))
        };
        let mut slices: Vec<(usize, usize, u64, String)> = Vec::new();
        let mut repacked_whole: HashSet<usize> = HashSet::new();
        for (i, f) in files.iter().enumerate() {
            let stays = todo.contains(&i) || carried.contains(&i) || f.kind != "f";
            if stays || !f.ext.iter().any(|e| in_sparse(&e.0)) {
                continue;
            }
            let own_pieces = f.size >= self.params.piece_size as u64
                && f.ext.iter().all(|(pid, off, len)| {
                    *off == 0
                        && pieces
                            .get(pid)
                            .is_some_and(|pc| pc.raw_len == *len && !pc.raw_sha.is_empty())
                });
            if own_pieces {
                let mut at = 0u64;
                for (pos, (pid, _, len)) in f.ext.iter().enumerate() {
                    if in_sparse(pid) {
                        slices.push((i, pos, at, pieces[pid].raw_sha.clone()));
                    }
                    at += len;
                }
            } else {
                todo.insert(i);
                repacked_whole.insert(i);
            }
            rep.files_repacked += 1;
            if is_new.contains(&i) {
                rep.files_deduplicated = rep.files_deduplicated.saturating_sub(1);
            } else {
                rep.files_unchanged = rep.files_unchanged.saturating_sub(1);
            }
        }
        // Upload.
        let todo: Vec<usize> = todo.into_iter().collect();
        p.set_phase("uploading");
        p.total_files.store(todo.len() as u64, Ordering::Relaxed);
        p.total_bytes.store(
            todo.iter().map(|&i| files[i].size).sum::<u64>()
                + slices
                    .iter()
                    .map(|(i, pos, _, _)| files[*i].ext[*pos].2)
                    .sum::<u64>(),
            Ordering::Relaxed,
        );
        // Whole blobs, without counting on compression. Nothing has been uploaded yet.
        let bytes = Progress::get(&p.total_bytes);
        if bytes > 0 {
            let needed = bytes.div_ceil(capacity) * self.state.blob_size;
            crate::storage::check_room(&self.backend, &patient, &p.control, needed).await?;
        }
        let clones = self.dir.join("clones");
        crate::stable::clean_clones(&clones);
        let mut writer = Writer {
            backend: self.backend.clone(),
            keyring: keyring.clone(),
            names: names.clone(),
            geometry,
            params: self.params.clone(),
            run,
            progress: p.clone(),
            builder: None,
            next_piece: self.db.next_piece_id()?,
            pieces: Vec::new(),
            tasks: JoinSet::new(),
            sem: Arc::new(Semaphore::new(self.params.upload_concurrency.max(1))),
            stored_bytes: 0,
            clones: clones.clone(),
        };
        let mut failed = writer.write_files(&mut files, &abs, &todo).await?;
        let mut todo = todo;
        let changed = writer.write_slices(&mut files, &abs, &slices).await?;
        if !changed.is_empty() {
            // Changed under the same size and time: store them whole (counted as changed).
            rep.files_repacked = rep.files_repacked.saturating_sub(changed.len() as u64);
            failed.extend(writer.write_files(&mut files, &abs, &changed).await?);
            todo.extend(changed);
        }
        // A file that could not be read keeps its last copy too, if it has one.
        let mut drop_paths: HashSet<usize> = HashSet::new();
        let mut shut: Vec<Unread> = Vec::new();
        for (i, e) in failed {
            let mut u = Unread::new(&files[i].path, &abs[i], e);
            if files[i].ext.is_empty() || !prev.contains_key(&files[i].path) {
                drop_paths.insert(i);
            } else {
                u.copy_from = local_versions.last().map(|v| v.created_at);
                unproven.insert(i);
            }
            shut.push(u);
        }
        let have: HashSet<String> = files
            .iter()
            .enumerate()
            .filter(|(i, _)| !drop_paths.contains(i))
            .map(|(_, f)| f.path.clone())
            .collect();
        for c in self.carry_over(&mut shut, &have)? {
            carried.insert(files.len());
            unproven.insert(files.len());
            files.push(c.rec);
            abs.push(c.place);
            seen.push(nothing_seen);
        }
        unread.extend(shut);
        // Changed or new files (and files written again after damage); not the unchanged ones
        // only moved out of a mostly empty blob, which `files_repacked` counts, nor those whose
        // last copy was kept.
        rep.files_uploaded = todo
            .iter()
            .filter(|i| !drop_paths.contains(i) && !repacked_whole.contains(i))
            .filter(|i| !unproven.contains(i))
            .count() as u64;

        // Spot check: a random share of the backup's blobs, compared with their recorded hash.
        let (mut new_pieces, mut new_blobs, mut stored) = writer.finish().await?;
        for pc in &new_pieces {
            pieces.insert(pc.id, pc.clone());
        }
        for b in &new_blobs {
            blobs.insert(b.name.clone(), b.clone());
        }
        p.set_phase("checking");
        let candidates: Vec<String> = {
            let mut v: Vec<String> = blobs
                .values()
                .filter(|b| !b.damaged)
                .map(|b| b.name.clone())
                .collect();
            v.sort();
            v
        };
        let n = ((candidates.len() as f64 * self.params.check_fraction).ceil() as usize)
            .max(usize::from(!candidates.is_empty()));
        for j in random_sample(candidates.len(), n) {
            let b = &blobs[&candidates[j]];
            let info = ObjectInfo {
                name: b.name.clone(),
                id: b.object_id.clone(),
                size: self.state.blob_size,
            };
            let ok = match object_sha512(&self.backend, &info, self.params.slice_size, &patient, &p)
                .await
            {
                Ok(h) => h == b.sha512,
                // Only an answer about the blob itself says that it is damaged. A lost
                // sign-in, for one, says nothing about it.
                Err(e @ (Error::NotFound(_) | Error::Integrity(_) | Error::Backend(_))) => {
                    tracing::warn!("spot check: {e}");
                    false
                }
                Err(e) => return Err(e),
            };
            rep.blobs_checked += 1;
            if !ok {
                newly_damaged.push(b.name.clone());
                blobs.get_mut(&candidates[j]).unwrap().damaged = true;
            }
        }
        // Damage: write the affected files of this version again from this Mac.
        if !newly_damaged.is_empty() {
            let redo: Vec<usize> = files
                .iter()
                .enumerate()
                .filter(|(i, f)| {
                    !drop_paths.contains(i)
                        && f.ext
                            .iter()
                            .any(|(pid, _, _)| bad_piece(pid, &pieces, &blobs))
                })
                .map(|(i, _)| i)
                .collect();
            if !redo.is_empty() {
                p.set_phase("rewriting damaged data");
                let mut w2 = Writer {
                    backend: self.backend.clone(),
                    keyring: keyring.clone(),
                    names: names.clone(),
                    geometry,
                    params: self.params.clone(),
                    run,
                    progress: p.clone(),
                    builder: None,
                    next_piece: new_pieces
                        .iter()
                        .map(|pc| pc.id + 1)
                        .max()
                        .unwrap_or(self.db.next_piece_id()?),
                    pieces: Vec::new(),
                    tasks: JoinSet::new(),
                    sem: Arc::new(Semaphore::new(self.params.upload_concurrency.max(1))),
                    stored_bytes: 0,
                    clones: clones.clone(),
                };
                let failed = w2.write_files(&mut files, &abs, &redo).await?;
                let (p2, b2, s2) = w2.finish().await?;
                let failed: HashSet<usize> = failed.into_iter().map(|(i, _)| i).collect();
                rep.files_rewritten_after_damage = (redo.len() - failed.len()) as u64;
                for i in failed {
                    rep.unfixable.push(files[i].path.clone());
                }
                for pc in &p2 {
                    pieces.insert(pc.id, pc.clone());
                }
                for b in &b2 {
                    blobs.insert(b.name.clone(), b.clone());
                }
                new_pieces.extend(p2);
                new_blobs.extend(b2);
                stored += s2;
            }
        }
        rep.damaged_blobs = newly_damaged.clone();
        // Whatever still points at damaged data is as good as missing: an older version may have
        // a whole copy, so this one does not replace that.
        let broken: Vec<(String, PathBuf)> = files
            .iter()
            .enumerate()
            .filter(|(i, f)| {
                !drop_paths.contains(i)
                    && f.ext
                        .iter()
                        .any(|(pid, _, _)| bad_piece(pid, &pieces, &blobs))
            })
            .map(|(i, f)| (f.path.clone(), abs[i].clone()))
            .collect();
        for (path, _) in &broken {
            if !rep.unfixable.contains(path) {
                rep.unfixable.push(path.clone());
            }
        }
        Backup::note_damaged(&mut unread, &broken);
        unread.sort_by(|a, b| a.path.cmp(&b.path));
        rep.files_carried = carried.iter().filter(|i| files[**i].kind == "f").count() as u64;
        rep.warnings.extend(unread.iter().map(Unread::says));
        rep.unread = unread.clone();

        // The version index, then this Mac's record of it.
        p.set_phase("saving");
        let seen: Vec<(String, Seen)> = files
            .iter()
            .enumerate()
            .filter(|(i, f)| f.kind == "f" && !drop_paths.contains(i) && !unproven.contains(i))
            .map(|(i, f)| (f.path.clone(), seen[i].0))
            .filter(|(_, s)| s.is_telling(scanned_at))
            .collect();
        let files: Vec<FileRec> = files
            .into_iter()
            .enumerate()
            .filter(|(i, _)| !drop_paths.contains(i))
            .map(|(_, f)| f)
            .collect();
        let used: BTreeSet<i64> = files
            .iter()
            .flat_map(|f| f.ext.iter().map(|e| e.0))
            .collect();
        let idx_pieces: Vec<PieceRec> = used
            .iter()
            .filter_map(|id| pieces.get(id).cloned())
            .collect();
        let envelopes = self.db.run_envelopes()?;
        let runs_used: BTreeSet<u64> = idx_pieces.iter().map(|pc| pc.run).collect();
        let mut runs = Vec::new();
        use base64::Engine;
        let b64e = base64::engine::general_purpose::STANDARD;
        for r in &runs_used {
            let env = if *r == run {
                env_raw.clone()
            } else {
                envelopes.get(r).cloned().ok_or_else(|| {
                    Error::Integrity(format!("this Mac has no sealed key for run {r}"))
                })?
            };
            runs.push((*r, b64e.encode(env)));
        }
        let now = now_unix();
        let total_bytes: u64 = files.iter().map(|f| f.size).sum();
        let idx = VersionIndex {
            format: INDEX_FORMAT,
            backup_id: self.state.backup_id.clone(),
            version: run,
            created_at: now,
            roots: roots.clone(),
            runs,
            pieces: idx_pieces,
            files: files.clone(),
            unread: unread.clone(),
        };
        let obj = encode_index(&idx, &env_raw, k_run.expose(), &self.signer()?)?;
        drop(k_run);
        let object_name = names.snapshot(run);
        // From here the new version exists, so the run can only finish.
        p.control.close().await?;
        retry(&self.params.retry, "upload backup version", || {
            self.backend.put_named(
                ObjectKind::Catalog,
                &object_name,
                bytes::Bytes::from(obj.clone()),
            )
        })
        .await?;
        rep.blobs_written = new_blobs.len() as u64;
        rep.bytes_stored = stored;
        rep.bytes_read = Progress::get(&p.bytes_read);
        rep.files_total = files.iter().filter(|f| f.kind == "f").count() as u64;
        rep.version = run;
        self.db.commit_run(&RunCommit {
            run,
            envelope: env_raw,
            blobs: new_blobs,
            pieces: new_pieces,
            version: VersionRow {
                version: run,
                created_at: now,
                files: rep.files_total,
                bytes: total_bytes,
                pinned: false,
                object_name,
            },
            files,
            seen,
            damaged: newly_damaged,
            about: About { roots, unread },
        })?;

        // Retire old versions and free what nothing uses any more.
        p.set_phase("cleaning up");
        self.retire(&remote_versions, &remote_blobs, &mut rep)
            .await?;
        self.retire_old_keys(&obj, &mut rep).await?;
        Ok(rep)
    }

    async fn delete_quietly(&self, id: &str, trash: bool, rep: &mut RunReport) -> bool {
        let r = retry(&self.params.retry, "remove an old backup file", || async {
            if trash {
                self.backend.trash(id).await
            } else {
                self.backend.delete(id).await
            }
        })
        .await;
        match r {
            Ok(()) => true,
            Err(Error::NotFound(_)) => true,
            Err(e) => {
                rep.warnings.push(format!(
                    "couldn't remove an old backup file ({e}); will retry next run"
                ));
                false
            }
        }
    }

    /// What the damage found by this run cost the older version `v`: files that only it had. The
    /// rest was written again from this Mac, or is whole in the new version.
    fn lost_in(&self, v: &VersionRow, rep: &RunReport) -> Result<Option<String>> {
        let damaged: HashSet<&String> = rep.damaged_blobs.iter().collect();
        let bad: HashSet<i64> = (self.db.pieces()?.into_values())
            .filter(|p| p.segs.iter().any(|s| damaged.contains(&s.0)))
            .map(|p| p.id)
            .collect();
        let new: HashSet<String> = (self.db.files(rep.version)?.into_iter())
            .map(|f| f.sha512)
            .collect();
        let lost: Vec<String> = (self.db.files(v.version)?.into_iter())
            .filter(|f| f.ext.iter().any(|e| bad.contains(&e.0)) && !new.contains(&f.sha512))
            .map(|f| f.path)
            .collect();
        if lost.is_empty() {
            return Ok(None);
        }
        let more = match lost.len() {
            0..=3 => String::new(),
            n => format!(" and {} more", n - 3),
        };
        Ok(Some(format!(
            "damaged on the backup and no longer on this Mac as they were: {} file(s) of the \
             backup made {} ({}{more}). The new backup is complete",
            lost.len(),
            key::local_date(v.created_at),
            lost.iter().take(3).cloned().collect::<Vec<_>>().join(", "),
        )))
    }

    /// Remove the pieces that none of the versions `keep` needs from this Mac's record. Returns
    /// the blobs that hold the others.
    fn forget_unused_pieces(&mut self, keep: &BTreeSet<u64>) -> Result<HashSet<String>> {
        let mut used_pieces = HashSet::new();
        for v in keep {
            for f in self.db.files(*v)? {
                used_pieces.extend(f.ext.iter().map(|e| e.0));
            }
        }
        let mut live_blobs = HashSet::new();
        let mut dead_pieces = Vec::new();
        for (id, pc) in &self.db.pieces()? {
            if used_pieces.contains(id) {
                live_blobs.extend(pc.segs.iter().map(|s| s.0.clone()));
            } else {
                dead_pieces.push(*id);
            }
        }
        self.db.delete_pieces(&dead_pieces)?;
        Ok(live_blobs)
    }

    async fn retire(
        &mut self,
        remote_versions: &BTreeMap<u64, ObjectInfo>,
        remote_blobs: &HashMap<String, ObjectInfo>,
        rep: &mut RunReport,
    ) -> Result<()> {
        let versions = self.db.versions()?;
        let mut keep: BTreeSet<u64> = versions
            .iter()
            .rev()
            .take(self.params.keep_versions.max(1))
            .map(|v| v.version)
            .collect();
        if let Some(pv) = self.state.pinned
            && versions.iter().any(|v| v.version == pv)
        {
            keep.insert(pv);
        }
        // With something unread, older versions may have the only copy of it.
        let gaps = rep.unread.iter().any(Unread::is_gap);
        let full = keep.len() >= self.params.keep_versions.max(1) && !gaps;
        for v in self.needed_for_gaps(&versions, &keep)? {
            keep.insert(v);
            rep.warnings.push(format!(
                "version {v} is kept longer: it has the only copy of files that could not be read"
            ));
        }
        for v in &versions {
            if keep.contains(&v.version) {
                continue;
            }
            if let Some(o) = remote_versions.get(&v.version)
                && !self.delete_quietly(&o.id, false, rep).await
            {
                continue;
            }
            self.db.drop_version(v.version)?;
            rep.versions_removed += 1;
        }
        // Versions this Mac knows nothing about (its index was lost): dropped once enough
        // versions it does know exist.
        let known: HashSet<u64> = versions.iter().map(|v| v.version).collect();
        let mut unknown_left = 0;
        for (n, o) in remote_versions {
            if known.contains(n) {
                continue;
            }
            if full && self.delete_quietly(&o.id, false, rep).await {
                rep.versions_removed += 1;
            } else {
                unknown_left += 1;
            }
        }
        rep.versions_kept = keep.iter().rev().copied().collect();
        if !rep.damaged_blobs.is_empty() {
            for v in versions.iter().filter(|v| v.version != rep.version) {
                if keep.contains(&v.version) {
                    rep.warnings.extend(self.lost_in(v, rep)?);
                }
            }
        }

        let live_blobs = self.forget_unused_pieces(&keep)?;
        let blobs = self.db.blobs()?;
        for b in blobs.values() {
            if live_blobs.contains(&b.name) {
                continue;
            }
            if self.delete_quietly(&b.object_id, b.damaged, rep).await {
                self.db.delete_blob(&b.name)?;
                rep.blobs_deleted += 1;
            }
        }
        // Blobs from runs that never finished (or from before a lost index).
        if unknown_left == 0 {
            for (name, o) in remote_blobs {
                if !blobs.contains_key(name) && self.delete_quietly(&o.id, false, rep).await {
                    rep.blobs_deleted += 1;
                }
            }
        }
        self.db.prune_runs()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excludes_match_names() {
        let ex: Vec<String> = DEFAULT_EXCLUDES.iter().map(|s| s.to_string()).collect();
        assert!(is_excluded(&ex, ".DS_Store"));
        assert!(is_excluded(&ex, "._photo.jpg"));
        assert!(is_excluded(&ex, "node_modules"));
        assert!(is_excluded(&ex, "draft.tmp"));
        assert!(!is_excluded(&ex, "notes.txt"));
        assert!(!is_excluded(&ex, "tmp"));
        assert!(glob("a*b*c", "aXXbYYc") && !glob("a*b*c", "aXXc"));
    }

    #[test]
    fn random_sample_is_distinct() {
        let s = random_sample(10, 4);
        assert_eq!(s.len(), 4);
        assert_eq!(s.iter().collect::<HashSet<_>>().len(), 4);
        assert!(s.iter().all(|&i| i < 10));
        assert_eq!(random_sample(3, 9).len(), 3);
        assert!(random_sample(0, 1).is_empty());
    }
}
