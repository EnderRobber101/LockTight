//! The vault engine: lifecycle (create / unlock / recover), catalog sync and the commit protocol,
//! and the everyday file operations. GC and defrag live in `maintenance.rs`.
//!
//! Commit protocol (crash-safe at every step):
//! 1. Pack and upload new blobs (orphans if we crash here; swept by `gc`).
//! 2. One SQLite transaction: new nodes/extents/blobs, superseded blobs -> PENDING_GC,
//!    `snapshot_version += 1`.
//! 3. Upload the encrypted, signed snapshot (re-attempted on next start if we crash first).
//! 4. Delete PENDING_GC blobs and old snapshots from the backend.

use crate::attrs::Attrs;
use crate::backend::{
    DynBackend, ObjectInfo, ObjectKind, RetryPolicy, Stored, delete_unfinished, list_whole,
    look_again, read_if_good, retry,
};
use crate::backup::target::DirId;
use crate::catalog::*;
use crate::consts::*;
use crate::control_files::{LIST, ListState, list_file, open_list, write_list};
use crate::crypto::{KdfParams, RecoverySeed, SecretKey32, VaultKeys, random_array, sha512};
use crate::error::{Error, Result};
use crate::format::{Geometry, decrypt_frames};
use crate::gone::any_left;
use crate::home::{Home, load, save, write_and_open};
use crate::lease::Lease;
use crate::lease::LockCodec;
use crate::local_blob::LocalBlob;
use crate::names::{ObjectName, config_name, object_name};
use crate::own_places::{self, OwnPlaces};
use crate::packer::{PackItem, PackOutput, PackSource, Packer, PackerConfig};
use crate::preflight::{ChangeSet, FileChange, LeftOut, MetaChange, Overwrite, Rename, Skipped};
use crate::progress::Progress;
use crate::reader::{BlobLoc, FileSink, FileTarget, ReadCtx, ReadFile, read_files};
use crate::restore_names::RestoreNames;
use crate::snapshot::decode_snapshot;
use crate::spelling::with_tail;
use crate::vaultfile::{KeyFile, VaultConfig};
use crate::writer::WRITER_META;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Settings {
    pub upload_concurrency: usize,
    pub download_concurrency: usize,
    pub zstd_level: i32,
    pub upload_chunk: usize,
    pub slice_size: usize,
    pub retry: RetryPolicy,
    pub lease_secs: u64,
    pub lease_settle: Duration,
    pub snapshot_retention: usize,
    pub force_unlock: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            upload_concurrency: 4,
            download_concurrency: 8,
            zstd_level: 6,
            upload_chunk: DEFAULT_UPLOAD_CHUNK,
            slice_size: DEFAULT_SLICE_SIZE,
            retry: RetryPolicy::default(),
            lease_secs: 900,
            lease_settle: Duration::from_secs(2),
            snapshot_retention: 2,
            force_unlock: false,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct LocalState {
    pub(crate) uploaded_version: u64,
    pub(crate) high_water: u64,
    tail: Option<TailState>,
    #[serde(default)]
    pub(crate) parity_cache: Option<crate::stripes::ParityCache>,
    /// Download speed measured by the last check (bytes per second), for time estimates.
    #[serde(default)]
    pub(crate) recent_download_bps: Option<u64>,
    /// SHA-512 (hex) of the sealed vault config as this Mac uploaded or opened it, so damage to
    /// the storage copy can be detected without the recovery words.
    #[serde(default)]
    pub(crate) config_sha512: Option<String>,
    /// SHA-256 of the same, which Google gives for each file.
    #[serde(default)]
    pub(crate) config_sha256: Option<String>,
    /// SHA-512 of a sealed config that is replacing a damaged one, noted before its upload.
    #[serde(default)]
    pub(crate) config_replacement: Option<String>,
    /// The version of the signed snapshot kept on this Mac (`Vault::keep_signed`).
    #[serde(default)]
    pub(crate) signed_copy: Option<u64>,
    /// Set when this Mac joined the vault with the recovery kit. A new installation starts
    /// read-only until it is made the vault's writer (`Vault::take_over_writer`).
    #[serde(default)]
    pub(crate) new_install: bool,
    /// The vault and the recovery kit that someone has shown to have, on this Mac
    /// (`Vault::confirm_recovery_kit`). The vault takes no files without it. A record that is
    /// lost, damaged or from a version that did not write this proves nothing.
    #[serde(default)]
    pub(crate) kit_confirmed: Option<String>,
    /// Set when the vault is created, until its kit is confirmed: its setup is not finished.
    #[serde(default)]
    pub(crate) kit_pending: bool,
    /// Names of the settings files of recovery kits that are being replaced, noted before the
    /// replacement starts. They go to the trash once a kit is confirmed. The catalog has a list
    /// of its own (`kit::KitRecord`), for when this file is lost.
    #[serde(default)]
    pub(crate) old_configs: Vec<String>,
    /// Set when [`Vault::destroy`] begins, until the vault is opened as usual again. What storage
    /// lacks after that was cut off is in its trash.
    #[serde(default)]
    deleting: bool,
}

impl LocalState {
    /// A record that is lost or damaged says nothing, as on a new Mac.
    pub(crate) fn load(vault_dir: &Path) -> LocalState {
        load(&vault_dir.join(STATE_FILE)).unwrap_or_default()
    }

    /// The SHA-512 of `tail.bin`, if it is this blob with this many bytes.
    pub(crate) fn tail_sum(&self, blob_id: &[u8; 16], len: u64) -> Option<&str> {
        let t = self.tail.as_ref()?;
        (t.blob_id == hex::encode(blob_id) && t.len == len).then_some(t.sha512.as_str())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct TailState {
    blob_id: String,
    len: u64,
    sha512: String,
}

/// What `Vault::destroy` moved to the trash.
#[derive(Clone, Debug, Default)]
pub struct DestroyReport {
    pub files: u64,
    pub bytes: u64,
}

/// Whoever shows the vault's files. It is called when what the vault holds has changed, also in the
/// middle of a job: the data of the file list before may be gone soon.
pub type Follower =
    Arc<dyn for<'a> Fn(&'a mut Vault) -> futures::future::LocalBoxFuture<'a, ()> + Send + Sync>;

pub struct Vault {
    pub(crate) dir: PathBuf,
    pub config: VaultConfig,
    pub(crate) keys: Arc<VaultKeys>,
    pub(crate) catalog: Catalog,
    pub(crate) backend: DynBackend,
    pub settings: Settings,
    pub progress: Arc<Progress>,
    pub(crate) geometry: Geometry,
    holder: String,
    pub(crate) state: LocalState,
    /// The same as it was when this process last read or wrote it.
    state_on_disk: LocalState,
    pub(crate) tail_cache: Option<(String, Arc<LocalBlob>)>,
    /// The Active Tail (its id in storage) if it is damaged there or gone, so that it is not
    /// downloaded for every read.
    bad_tail: Option<String>,
    pub(crate) lease: Option<Lease>,
    /// This Mac's per-vault write gate, held from `acquire_lease` to `release`.
    gate: Option<crate::write_gate::WriteGate>,
    /// While set (`hold_write` .. `end_hold`), `release` keeps the gate and the lease, so several
    /// steps run as one exclusive operation.
    hold: bool,
    /// Inside [`Vault::settings_change`].
    setting_up: bool,
    /// The next commit records this Mac as the vault's writer.
    pub(crate) claim_writer: bool,
    in_txn: bool,
    /// The file that `catalog` has open. Another process can put a new one in its place.
    pub(crate) list_file: Option<FileId>,
    /// When the working copy of the file list was last known to be good (`mend_list`).
    pub(crate) list_checked: Option<crate::control_files::ListCheck>,
    /// The signed file list took the working copy's place in the last sync. Plans made before are
    /// void.
    pub(crate) mended: bool,
    set_up_again: bool,
    pub(crate) notes: Vec<String>,
    pub follower: Option<Follower>,
    /// The settings files of this vault, for all recovery words that are known here, that storage
    /// had at the last look.
    pub(crate) kits_there: Option<BTreeSet<String>>,
}

/// Read one of the files without which this Mac cannot open the vault.
fn needed<T: serde::de::DeserializeOwned>(dir: &Path, file: &str) -> Result<T> {
    load(&dir.join(file)).map_err(|why| made_again(file, &why))
}

fn made_again(file: &str, why: &str) -> Error {
    let what = match file {
        KEY_FILE => "key file",
        _ => "settings file",
    };
    Error::Refused(format!(
        "this Mac's {what} for the vault cannot be used ({why}). Your files are not affected, and \
         changes that wait on this Mac stay. To open the vault again, set a new passphrase with \
         your recovery kit (Forgot Your Passphrase, or `locktight recover`)"
    ))
}

pub(crate) const KEY_FILE: &str = "keyfile.json";
pub(crate) const SETTINGS_FILE: &str = "vault.json";
const STATE_FILE: &str = "state.json";

/// Seal the vault's keys under a new passphrase, and keep a quick-unlock slot that is there.
fn write_key_file(dir: &Path, keys: &VaultKeys, passphrase: &[u8], kdf: KdfParams) -> Result<()> {
    let path = dir.join(KEY_FILE);
    let mut kf = KeyFile::wrap(keys, passphrase, kdf)?;
    kf.quick = load::<KeyFile>(&path).ok().and_then(|k| k.quick);
    save(&path, &kf)
}

/// The version of the newest file list in `there`.
fn newest_list(there: &[(ObjectName, ObjectInfo)]) -> u64 {
    let version = |(n, _): &(ObjectName, ObjectInfo)| match n {
        ObjectName::Snapshot(v) => Some(*v),
        _ => None,
    };
    there.iter().filter_map(version).max().unwrap_or(0)
}

/// A plan was made with a file list that turned out to be damaged.
pub(crate) fn list_was_damaged() -> Error {
    Error::Stale(
        "this Mac's copy of the file list was damaged, and the last signed copy has taken its \
         place. The vault was not changed. Please review the changes again"
            .into(),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncOutcome {
    UpToDate,
    Downloaded(u64),
    UploadedPending(u64),
    LocalAheadReadOnly(u64),
}

// ---------------------------------------------------------------------------------------- plans

#[derive(Clone, Debug)]
pub enum EntryKind {
    File,
    Dir,
    Symlink(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PutAction {
    Add,
    Overwrite {
        old_node: i64,
    },
    /// The contents are the same; Finder tags, other attributes, permissions or the date differ.
    UpdateMeta {
        node: i64,
    },
    Unchanged,
    CreateDir,
    ExistingDir,
}

#[derive(Clone, Debug)]
pub struct PutEntry {
    pub vault_path: String,
    pub local: PathBuf,
    pub kind: EntryKind,
    pub size: u64,
    pub mtime: i64,
    pub mode: u32,
    /// Finder tags and other extended attributes (files and folders).
    pub attrs: Attrs,
    pub action: PutAction,
    /// The version of the file that was reviewed (files only).
    pub reviewed: Option<crate::stable::Reviewed>,
}

pub use crate::catalog::CatalogOp;

#[derive(Clone, Debug)]
pub struct PutPlan {
    pub version: u64,
    pub entries: Vec<PutEntry>,
    pub changes: ChangeSet,
    /// Fail instead of leaving out a file that cannot be read. Set for the Finder mount's staged
    /// changes: those are LockTight's own copies, and one that went missing must not be dropped.
    pub strict: bool,
    /// Catalog changes (renames, deletions, folders) published in the same version, before the
    /// entries.
    pub ops: Vec<CatalogOp>,
}

impl PutPlan {
    /// The size of the files that will be uploaded, before compression.
    pub fn upload_bytes(&self) -> u64 {
        self.entries
            .iter()
            .filter(|e| {
                matches!(e.kind, EntryKind::File)
                    && matches!(e.action, PutAction::Add | PutAction::Overwrite { .. })
            })
            .map(|e| e.size)
            .sum()
    }
}

#[derive(Clone, Debug, Default)]
pub struct PutReport {
    pub files: u64,
    pub bytes_in: u64,
    pub bytes_stored: u64,
    pub blobs_written: usize,
    pub version: u64,
    /// Files on this Mac that were not uploaded, and why.
    pub left_out: Vec<LeftOut>,
}

#[derive(Clone, Debug)]
pub struct RmPlan {
    pub version: u64,
    pub nodes: Vec<i64>,
    pub changes: ChangeSet,
}

/// A change to the file list alone (a new folder, a move, something restored), to be reviewed
/// before it is made.
#[derive(Clone, Debug)]
pub struct EditPlan {
    pub version: u64,
    pub changes: ChangeSet,
    edit: Edit,
}

#[derive(Clone, Debug)]
enum Edit {
    Mkdir {
        path: String,
    },
    Move {
        node: i64,
        parent: i64,
        name: String,
    },
    /// Everything that was deleted together with `node` comes back with it.
    Restore {
        node: i64,
        deleted_at: i64,
        parent: i64,
        name: String,
    },
}

#[derive(Clone, Debug, Default)]
pub struct GetReport {
    pub files: u64,
    pub bytes: u64,
    pub dirs: u64,
    /// Files that could not be read back as they were saved, and why. Nothing is written for them.
    pub failed: Vec<(String, String)>,
    /// Items written under another name, because the disk sees two names as the same.
    pub renamed: Vec<Rename>,
}

#[derive(Clone, Debug, Default)]
pub struct VerifyReport {
    pub blobs_checked: usize,
    pub missing_blobs: Vec<String>,
    pub wrong_size_blobs: Vec<String>,
    pub orphan_blobs: Vec<String>,
    pub catalog_errors: Vec<String>,
    /// Parity objects the catalog records that storage does not hold (or holds at a wrong size).
    pub missing_parity: Vec<String>,
    /// Parity bookkeeping problems (stripe invariants).
    pub parity_errors: Vec<String>,
    /// Sealed blobs no parity covers (normal right after parity is turned on, until the next
    /// `defrag`; also when parity is off).
    pub unprotected_sealed: u64,
    pub files_verified: u64,
    pub files_corrupt: Vec<String>,
    /// Damage to the sealed vault config or the newest catalog snapshot on storage.
    pub control_problems: Vec<String>,
}

impl VerifyReport {
    pub fn is_clean(&self) -> bool {
        self.control_problems.is_empty()
            && self.missing_blobs.is_empty()
            && self.wrong_size_blobs.is_empty()
            && self.catalog_errors.is_empty()
            && self.missing_parity.is_empty()
            && self.parity_errors.is_empty()
            && self.files_corrupt.is_empty()
    }
}

#[derive(Clone, Debug, Default)]
pub struct StatusReport {
    pub vault_id: String,
    pub backend: String,
    pub version: u64,
    pub uploaded_version: u64,
    pub files: u64,
    pub file_bytes: u64,
    pub deleted_files: u64,
    pub deleted_bytes: u64,
    pub blobs_sealed: u64,
    pub blobs_pending_gc: u64,
    pub tail_used: Option<u64>,
    pub blob_size: u64,
    pub capacity: u64,
    pub drive_bytes: u64,
    pub live_bytes: u64,
    pub referenced_bytes: u64,
    pub garbage_bytes: u64,
}

/// Which deleted item this is: its lasting identity, and the deletion that it went with. Another
/// item with the same path has another one, and an item that is gone for good never gets its
/// identity back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeletedId {
    pub uid: i64,
    pub deleted_at: i64,
}

/// A deleted folder that has to come back before something inside it can.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RestoreFirst {
    pub path: String,
    #[serde(flatten)]
    pub id: DeletedId,
}

/// One deleted file or folder that can still be restored.
#[derive(Clone, Debug, Serialize)]
pub struct DeletedItem {
    /// Together with `deleted_at` its exact identity (see [`DeletedId`]).
    pub uid: i64,
    pub path: String,
    pub folder: bool,
    /// Files deleted with it (1 for a file).
    pub files: u64,
    pub bytes: u64,
    pub deleted_at: i64,
    /// Its folder is deleted too, so this one comes first. Without it the item can only go into
    /// the top folder.
    pub restore_first: Option<RestoreFirst>,
}

impl DeletedItem {
    pub fn id(&self) -> DeletedId {
        DeletedId {
            uid: self.uid,
            deleted_at: self.deleted_at,
        }
    }
}

pub fn new_vault_id() -> [u8; 16] {
    random_array()
}

/// The permission bits of a mode, without the kind of file.
const MODE_BITS: u32 = 0o7777;

fn mtime_of(md: &std::fs::Metadata) -> i64 {
    md.mtime()
}

pub(crate) fn hex_sha(v: &Option<Vec<u8>>) -> Option<String> {
    v.as_ref().map(hex::encode)
}

fn sha512_file(path: &Path) -> Result<[u8; 64]> {
    crate::crypto::sha512_file_path(path)
}

fn parent_of(path: &str) -> (String, String) {
    let comps: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
    match comps.split_last() {
        Some((last, rest)) => (format!("/{}", rest.join("/")), last.to_string()),
        None => ("/".into(), String::new()),
    }
}

impl Vault {
    // ================================================================ lifecycle

    /// Create a vault. It takes no files until its recovery kit is confirmed
    /// ([`Vault::confirm_recovery_kit`]): whoever loses this Mac before that has lost nothing.
    #[allow(clippy::too_many_arguments)]
    pub async fn create(
        home: &Home,
        spec: crate::backend::BackendSpec,
        backend: DynBackend,
        vault_id: [u8; 16],
        passphrase: &[u8],
        geometry: Geometry,
        kdf: KdfParams,
        settings: Settings,
    ) -> Result<(Vault, RecoverySeed)> {
        let dir = home.vault_dir(&vault_id);
        if dir.join(KEY_FILE).exists() {
            return Err(Error::Exists(format!(
                "a local vault {} already exists",
                hex::encode(vault_id)
            )));
        }
        backend.prepare().await?;
        let keys = VaultKeys::new(SecretKey32::random(), vault_id);
        let seed = RecoverySeed::generate();
        let created = now_unix();
        let config = VaultConfig::new(&keys, geometry, &seed.kem_secret().public(), created)?;
        let sealed = Bytes::from(config.seal_for_drive()?);
        let sealed_name = config_name(&config.recovery_public);
        std::fs::create_dir_all(&dir)?;
        write_key_file(&dir, &keys, passphrase, kdf)?;
        save(&dir.join(SETTINGS_FILE), &config)?;
        retry(&settings.retry, "upload vault config", || {
            backend.put_named(ObjectKind::VaultConfig, &sealed_name, sealed.clone())
        })
        .await?;
        let catalog = Catalog::open(&dir.join("catalog.db"))?;
        catalog.meta_set("vault_id", &hex::encode(vault_id))?;
        catalog.meta_set("snapshot_version", "0")?;
        let mut v = Vault::assemble(home, dir, config, keys, catalog, backend, settings)?;
        v.state.config_sha512 = Some(hex::encode(sha512(&sealed)));
        v.state.kit_pending = true;
        v.save_state()?;
        v.acquire_lease().await?;
        v.claim_writer = true;
        v.txn_begin()?;
        v.note_first_kit()?;
        v.txn_commit()?;
        v.upload_snapshot().await?;
        v.release().await?;
        home.register_vault(&vault_id, spec, created)?;
        Ok((v, seed))
    }

    pub async fn unlock(
        home: &Home,
        vault_id: [u8; 16],
        backend: DynBackend,
        passphrase: &[u8],
        settings: Settings,
    ) -> Result<Vault> {
        let keys = Self::read_key_file(home, &vault_id)?.unwrap(passphrase)?;
        Self::open_local(home, vault_id, backend, keys, settings)?
            .opened()
            .await
    }

    /// Bring a vault opened from this Mac's files up to date with storage. This is where a
    /// catalog that went missing or was rolled back is refused.
    async fn opened(mut self) -> Result<Vault> {
        self.sync_down(false).await?;
        if std::mem::take(&mut self.state.deleting) {
            self.save_state()?;
        }
        self.keep_local_name()?;
        if let Err(e) = self.note_lost_config().await {
            tracing::warn!("looking for the vault's settings file: {e}");
        }
        Ok(self)
    }

    /// Unlock with the quick-unlock key (Touch ID in the Mac app) instead of the passphrase.
    pub async fn unlock_quick(
        home: &Home,
        vault_id: [u8; 16],
        backend: DynBackend,
        quick_key: &SecretKey32,
        settings: Settings,
    ) -> Result<Vault> {
        let keys = Self::read_key_file(home, &vault_id)?.unwrap_quick(quick_key)?;
        Self::open_local(home, vault_id, backend, keys, settings)?
            .opened()
            .await
    }

    /// Open the vault from this Mac's files alone. Nothing looks at `backend` yet, so this also
    /// works when storage lost the vault. A change of the vault looks there first, as always.
    pub fn open_here(
        home: &Home,
        vault_id: [u8; 16],
        backend: DynBackend,
        key: crate::writer::UnlockWith<'_>,
        settings: Settings,
    ) -> Result<Vault> {
        let kf = Self::read_key_file(home, &vault_id)?;
        let keys = match key {
            crate::writer::UnlockWith::Passphrase(p) => kf.unwrap(p)?,
            crate::writer::UnlockWith::QuickKey(k) => kf.unwrap_quick(k)?,
        };
        Self::open_local(home, vault_id, backend, keys, settings)
    }

    /// Open the vault to delete it. An ordinary unlock refuses if storage lost the newest file
    /// list. Here that comes with the vault, for the person to decide: without the list nobody can
    /// bring the files back from the trash. After a [`Vault::destroy`] that was cut off, the list
    /// is in the trash, too, and there is nothing to decide.
    pub async fn open_to_delete(
        home: &Home,
        vault_id: [u8; 16],
        backend: DynBackend,
        key: crate::writer::UnlockWith<'_>,
        settings: Settings,
    ) -> Result<(Vault, Option<Error>)> {
        let mut v = Self::open_here(home, vault_id, backend, key, settings)?;
        let no_list = match v.sync_down(false).await {
            Ok(_) => None,
            Err(Error::Rollback(_) | Error::Integrity(_) | Error::VaultGone(_))
                if v.deletion_began() =>
            {
                None
            }
            Err(e @ (Error::Rollback(_) | Error::Integrity(_))) => Some(e),
            Err(e) => return Err(e),
        };
        Ok((v, no_list))
    }

    /// Whether a [`Vault::destroy`] on this Mac was cut off since the vault was last opened as
    /// usual.
    pub fn deletion_began(&self) -> bool {
        self.state.deleting
    }

    fn read_key_file(home: &Home, vault_id: &[u8; 16]) -> Result<KeyFile> {
        needed(&home.vault_dir(vault_id), KEY_FILE)
    }

    /// Add a quick-unlock slot to this Mac's key file (needs the passphrase) and return its key.
    /// Only the local key file changes; nothing is uploaded.
    pub fn enable_quick_unlock(
        home: &Home,
        vault_id: [u8; 16],
        passphrase: &[u8],
    ) -> Result<SecretKey32> {
        let mut kf = Self::read_key_file(home, &vault_id)?;
        let keys = kf.unwrap(passphrase)?;
        let k = kf.add_quick(&keys, now_unix());
        save(&home.vault_dir(&vault_id).join(KEY_FILE), &kf)?;
        Ok(k)
    }

    /// Remove the quick-unlock slot. Returns whether there was one.
    pub fn disable_quick_unlock(home: &Home, vault_id: [u8; 16]) -> Result<bool> {
        let mut kf = Self::read_key_file(home, &vault_id)?;
        let had = kf.quick.take().is_some();
        if had {
            save(&home.vault_dir(&vault_id).join(KEY_FILE), &kf)?;
        }
        Ok(had)
    }

    pub fn quick_unlock_enabled(home: &Home, vault_id: [u8; 16]) -> Result<bool> {
        Ok(Self::read_key_file(home, &vault_id)?.quick.is_some())
    }

    /// Open the vault from this Mac's files alone: nothing on storage is read or compared.
    fn open_local(
        home: &Home,
        vault_id: [u8; 16],
        backend: DynBackend,
        keys: VaultKeys,
        settings: Settings,
    ) -> Result<Vault> {
        let dir = home.vault_dir(&vault_id);
        // The Drive copy of the config is sealed to the recovery kit, so it cannot stand in here.
        let config: VaultConfig = needed(&dir, SETTINGS_FILE)?;
        config.verify(&keys).map_err(|e| match e {
            Error::NewerVersion(_) => e,
            e => made_again(SETTINGS_FILE, &e.to_string()),
        })?;
        let (catalog, notes) = open_list(&dir, &keys)?;
        let mut v = Vault::assemble(home, dir, config, keys, catalog, backend, settings)?;
        v.notes = notes;
        v.mend_list()?;
        Ok(v)
    }

    /// Set up this Mac from the printed recovery kit.
    #[allow(clippy::too_many_arguments)]
    /// The vault is found from the words alone: its sealed config's name is derived from them.
    pub async fn recover(
        home: &Home,
        spec: crate::backend::BackendSpec,
        backend: DynBackend,
        words: &str,
        passphrase: &[u8],
        kdf: KdfParams,
        settings: Settings,
    ) -> Result<Vault> {
        let seed = RecoverySeed::from_words(words)?;
        let name = config_name(&seed.kem_secret().public());
        backend.look_for(&name);
        let copies = retry(&settings.retry, "fetch vault config", || {
            backend.get_copies(ObjectKind::VaultConfig, &name)
        })
        .await?;
        if copies.is_empty() {
            return Err(Error::NotFound(format!(
                "no vault for these recovery words was found in {}. If the words and the place are \
                 right, the vault's settings file may have been deleted. Look in the trash for a \
                 file called {name}, put it back, and try again",
                backend.describe()
            )));
        }
        // The file's name is derived from the words, so finding it proves the words are right:
        // failing to open it means the file is damaged. While a damaged one is being replaced
        // there are two; the good one opens.
        let mut opened = Err(Error::Integrity(String::new()));
        for (_, b) in copies {
            opened = VaultConfig::open_from_drive(&seed, &b).map(|(c, k)| (c, k, b));
            if opened.is_ok() {
                break;
            }
        }
        let (config, keys, b) = opened.map_err(|e| match e {
            Error::BadRecoveryKit(_) | Error::Json(_) | Error::Integrity(_) => {
                Error::Integrity(format!(
                    "the vault settings file for these words is in {} but it is damaged (the \
                     words themselves are right). On a Mac that still has this vault, run \
                     `locktight check` and then `locktight repair` to upload a fresh copy",
                    backend.describe()
                ))
            }
            e => e,
        })?;
        let config_sha512 = hex::encode(sha512(&b));
        let vault_id = config.vault_id_bytes()?;
        let dir = home.vault_dir(&vault_id);
        let has = |f: &str| dir.join(f).exists();
        if has(KEY_FILE) || has(STATE_FILE) || has(crate::control_files::SIGNED_COPY) {
            let (fresh, wrap) = ((config, config_sha512), (passphrase, kdf));
            return Self::set_up_again(home, spec, backend, words, fresh, keys, wrap, settings)
                .await;
        }
        std::fs::create_dir_all(&dir)?;
        write_key_file(&dir, &keys, passphrase, kdf)?;
        save(&dir.join(SETTINGS_FILE), &config)?;
        for f in [
            "catalog.db",
            "catalog.db-wal",
            "catalog.db-shm",
            "tail.bin",
            STATE_FILE,
            crate::control_files::SIGNED_COPY,
        ] {
            let _ = std::fs::remove_file(dir.join(f));
        }
        let catalog = Catalog::open(&dir.join("catalog.db"))?;
        catalog.meta_set("vault_id", &hex::encode(vault_id))?;
        catalog.meta_set("snapshot_version", "0")?;
        let mut v = Vault::assemble(home, dir.clone(), config, keys, catalog, backend, settings)?;
        v.state.config_sha512 = Some(config_sha512);
        // The words just opened the vault from what is on storage.
        v.state.kit_confirmed = Some(crate::kit::kit_of(&v.config));
        v.state.new_install = true;
        v.save_state()?;
        let synced = match v.sync_down(false).await {
            Ok(SyncOutcome::Downloaded(_)) => Ok(()),
            Ok(_) => Err(Error::NotFound(
                "no catalog snapshot found on the backend".into(),
            )),
            Err(e) => Err(e),
        };
        if let Err(e) = synced {
            // Leave nothing half set up, so recovery can simply be run again once fixed.
            drop(v);
            for f in [
                KEY_FILE,
                SETTINGS_FILE,
                "catalog.db",
                "catalog.db-wal",
                "catalog.db-shm",
                "tail.bin",
                STATE_FILE,
                "name",
                crate::control_files::SIGNED_COPY,
            ] {
                let _ = std::fs::remove_file(dir.join(f));
            }
            return Err(e);
        }
        home.register_vault(&vault_id, spec, v.config.created_at)?;
        Ok(v)
    }

    /// [`Vault::recover`] on a Mac that has the vault already: its passphrase was forgotten, or its
    /// key file or settings are damaged. They are made again. Everything else on this Mac stays,
    /// because there may be changes in it that are nowhere else.
    #[allow(clippy::too_many_arguments)]
    async fn set_up_again(
        home: &Home,
        spec: crate::backend::BackendSpec,
        backend: DynBackend,
        words: &str,
        (config, config_sha512): (VaultConfig, String),
        keys: VaultKeys,
        (passphrase, kdf): (&[u8], KdfParams),
        settings: Settings,
    ) -> Result<Vault> {
        let vault_id = keys.vault_id();
        let dir = home.vault_dir(&vault_id);
        let kept =
            load(&dir.join(SETTINGS_FILE)).is_ok_and(|c: VaultConfig| c.verify(&keys).is_ok());
        if !kept {
            save(&dir.join(SETTINGS_FILE), &config)?;
        }
        write_key_file(&dir, &keys, passphrase, kdf)?;
        home.register_vault(&vault_id, spec, config.created_at)?;
        let mut v = Self::open_local(home, vault_id, backend, keys, settings)?;
        v.set_up_again = true;
        if !kept || v.state.config_sha512.is_none() {
            v.state.config_sha512 = Some(config_sha512);
            v.save_state()?;
        }
        if v.version() < v.state.high_water {
            // This Mac's own list is gone, so there is none to put back. Like a new Mac, it takes
            // what is there, and says so.
            let newest = v.remote_versions().await?.last().copied().unwrap_or(0);
            if (1..v.state.high_water).contains(&newest) {
                v.notes.push(format!(
                    "The newest file list on {} is v{newest}. This Mac had seen v{} before its own \
                     copy was lost. What was changed in between is missing.",
                    v.backend.describe(),
                    v.state.high_water
                ));
                v.state.high_water = newest;
                v.state.uploaded_version = v.state.uploaded_version.min(newest);
                v.save_state()?;
            }
        }
        let mut v = v.opened().await?;
        // These words opened the vault from storage just now. That is what a confirmation asks for.
        if v.kit_pending()
            && let Err(e) = v.confirm_recovery_kit(words).await
        {
            tracing::warn!("confirming the recovery kit: {e}");
        }
        Ok(v)
    }

    /// Whether the last [`Vault::sync_down`] replaced a damaged working copy of the file list.
    pub fn list_was_mended(&self) -> bool {
        self.mended
    }

    /// Whether [`Vault::recover`] found the vault on this Mac and gave it a new passphrase.
    pub fn was_here(&self) -> bool {
        self.set_up_again
    }

    fn assemble(
        home: &Home,
        dir: PathBuf,
        config: VaultConfig,
        keys: VaultKeys,
        catalog: Catalog,
        backend: DynBackend,
        settings: Settings,
    ) -> Result<Vault> {
        let state = LocalState::load(&dir);
        let geometry = config.geometry;
        let list_file = list_file(&dir);
        backend.look_for(&config_name(&config.recovery_public));
        Ok(Vault {
            dir,
            config,
            keys: Arc::new(keys),
            catalog,
            backend,
            settings,
            progress: Arc::new(Progress::default()),
            geometry,
            holder: home.install_id()?,
            state_on_disk: state.clone(),
            state,
            tail_cache: None,
            bad_tail: None,
            lease: None,
            gate: None,
            setting_up: false,
            hold: false,
            claim_writer: false,
            in_txn: false,
            list_file,
            list_checked: None,
            mended: false,
            set_up_again: false,
            notes: Vec::new(),
            follower: None,
            kits_there: None,
        })
    }

    /// Re-wrap the master key under a new passphrase. A quick-unlock slot (Touch ID) is kept:
    /// it is sealed under its own key, not the passphrase.
    pub fn change_passphrase(&self, new_passphrase: &[u8], kdf: KdfParams) -> Result<()> {
        write_key_file(&self.dir, &self.keys, new_passphrase, kdf)
    }

    pub fn vault_id(&self) -> [u8; 16] {
        self.keys.vault_id()
    }

    /// For the settings of Local Sharing, which are only on this Mac.
    pub fn sharing_key(&self) -> SecretKey32 {
        self.keys.sharing_key()
    }

    /// A private in-memory copy of the catalog as it is now.
    pub fn catalog_copy(&mut self) -> Result<Catalog> {
        let bytes = self.catalog.serialize()?;
        Catalog::from_serialized(&bytes)
    }

    /// This vault's folder on this Mac.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn geometry(&self) -> Geometry {
        self.geometry
    }

    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    /// Read from another place for a while. Returns the one that it had.
    pub fn swap_backend(&mut self, other: DynBackend) -> DynBackend {
        std::mem::replace(&mut self.backend, other)
    }

    pub fn backend(&self) -> &DynBackend {
        &self.backend
    }

    pub fn version(&self) -> u64 {
        self.catalog.meta_u64("snapshot_version").unwrap_or(0)
    }

    pub(crate) fn check_plan_version(&self, planned: u64) -> Result<()> {
        if self.version() != planned {
            return Err(Error::Invalid(
                "the vault changed since the preview was made, so nothing was done; review it again"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Save what this process has changed in its record of the vault. The app, the Finder mount and
    /// commands in Terminal can have the vault open at once, and each keeps what the others wrote.
    pub(crate) fn save_state(&mut self) -> Result<()> {
        let _turn = crate::home::my_turn(&self.dir.join("state.lock"));
        self.look_at_state()?;
        save(&self.dir.join(STATE_FILE), &self.state)?;
        self.state_on_disk = self.state.clone();
        Ok(())
    }

    /// Take over what other processes have written since this one last read the record.
    pub(crate) fn look_at_state(&mut self) -> Result<()> {
        let Ok(now) = load::<LocalState>(&self.dir.join(STATE_FILE)) else {
            return Ok(()); // lost or damaged: this process knows it best
        };
        let mut s = crate::home::merged(&self.state_on_disk, &self.state, &now)?;
        // These two only go up, unless this process sets them back on purpose.
        let up = |of: fn(&LocalState) -> u64| {
            let (before, mine) = (of(&self.state_on_disk), of(&self.state));
            if mine < before {
                mine
            } else {
                mine.max(of(&now))
            }
        };
        s.high_water = up(|s| s.high_water);
        s.uploaded_version = up(|s| s.uploaded_version);
        self.state = s;
        self.state_on_disk = now;
        Ok(())
    }

    // ================================================================ lease & sync

    /// Whether this handle holds this Mac's write gate.
    pub(crate) fn has_gate(&self) -> bool {
        self.gate.is_some()
    }

    /// No other program on this Mac changes the vault from here on, until [`Vault::release`].
    fn take_gate(&mut self) -> Result<()> {
        if self.gate.is_none() {
            self.gate = Some(crate::write_gate::WriteGate::try_acquire(&self.dir)?);
            self.look_at_state()?;
        }
        Ok(())
    }

    pub(crate) async fn acquire_lease(&mut self) -> Result<()> {
        // This Mac first (before anything is written to storage), then the other Macs.
        self.take_gate()?;
        if self.lease.is_none() {
            self.lease = Some(
                Lease::acquire(
                    self.backend.clone(),
                    self.lock_codec(),
                    &self.holder,
                    self.settings.lease_secs,
                    self.settings.lease_settle,
                    self.settings.force_unlock,
                    self.settings.retry,
                )
                .await?,
            );
        }
        Ok(())
    }

    /// Take this Mac's write gate and the single-writer lease, and bring the local catalog up to
    /// date (read-only) before a mutation. Refuses, before writing any vault object, if this Mac
    /// is not the vault's writer or an earlier upload is still unfinished (that one is finished
    /// only by an explicit, reviewed `resume`).
    pub(crate) async fn begin_write(&mut self) -> Result<()> {
        if self.hold {
            return Ok(());
        }
        let r = self.begin_write_checked(false).await;
        if r.is_err() {
            let _ = self.release().await;
        }
        r
    }

    pub(crate) async fn begin_write_checked(&mut self, allow_pending: bool) -> Result<()> {
        if self.kit_pending() && !self.setting_up {
            return Err(Error::KitPending);
        }
        self.begin_write_without_kit(allow_pending).await?;
        // Another Mac may have made new words since.
        match self.kit_pending() && !self.setting_up {
            true => Err(Error::KitPending),
            false => Ok(()),
        }
    }

    /// The same for work that adds no files, and that must not wait for the recovery kit.
    pub(crate) async fn begin_write_without_kit(&mut self, allow_pending: bool) -> Result<()> {
        self.refuse_reader().await?;
        if let Some(found) = self.look_before_lock().await? {
            self.may_write(found, allow_pending)?;
        }
        self.acquire_lease().await?;
        // Whole blobs that a repair left here when it was killed.
        let _ = std::fs::remove_dir_all(self.repair_dir());
        let found = self.sync_down(false).await?;
        self.may_write(found, allow_pending)?;
        self.check_writer()?;
        Ok(())
    }

    /// Until this Mac takes the lock, the lock file says which Mac wrote last. With an unfinished
    /// upload that can matter (`own_list_is_damaged`), so then storage is looked at first.
    pub(crate) async fn look_before_lock(&mut self) -> Result<Option<SyncOutcome>> {
        // An upload by another program on this Mac is not an unfinished one.
        self.take_gate()?;
        self.use_current_list()?;
        match self.is_published() {
            true => Ok(None),
            false => self.sync_down(false).await.map(Some),
        }
    }

    /// [`Vault::acquire_lease`] for work on a vault that has a file list.
    pub(crate) async fn look_and_lock(&mut self) -> Result<()> {
        self.look_before_lock().await?;
        self.acquire_lease().await
    }

    fn may_write(&self, synced: SyncOutcome, allow_pending: bool) -> Result<()> {
        if self.mended {
            return Err(list_was_damaged());
        }
        match synced {
            SyncOutcome::LocalAheadReadOnly(v) if !allow_pending => Err(self.unfinished_upload(v)),
            _ => Ok(()),
        }
    }

    /// Why nothing can change after [`SyncOutcome::LocalAheadReadOnly`]. If another program on this
    /// Mac is uploading at this moment, its list is not published yet either, but that is no
    /// unfinished upload.
    pub fn unfinished_upload(&self, v: u64) -> Error {
        let other = match self.has_gate() {
            true => None,
            false => crate::write_gate::WriteGate::try_acquire(&self.dir).err(),
        };
        other.unwrap_or_else(|| {
            Error::PendingUpload(format!(
                "catalog v{v} on this Mac was never published. Review it with Resume Upload \
                 (`locktight resume`) before making other changes"
            ))
        })
    }

    /// Run several mutating steps as one exclusive operation: take the gate and the lease and
    /// sync (read-only) now, keep them until [`Vault::end_hold`]. Returns the catalog's commit id
    /// after the sync, for binding an approval to the exact vault state.
    pub async fn hold_write(&mut self) -> Result<Option<String>> {
        if let Err(e) = self.begin_write_checked(false).await {
            let _ = self.release().await;
            return Err(e);
        }
        self.hold = true;
        self.catalog.meta_get("commit_id")
    }

    /// End a [`Vault::hold_write`]: release the lease and the gate.
    pub async fn end_hold(&mut self) -> Result<()> {
        self.hold = false;
        self.release().await
    }

    /// This installation's random id (the lease holder and, when designated, the writer).
    pub(crate) fn holder(&self) -> String {
        self.holder.clone()
    }

    /// The commit id of the local catalog (changes with every commit, ours or another Mac's).
    pub fn commit_id(&self) -> Result<Option<String>> {
        self.catalog.meta_get("commit_id")
    }

    /// Release the lease and this Mac's write gate (call after mutating commands). A no-op while
    /// a [`Vault::hold_write`] is active.
    pub async fn release(&mut self) -> Result<()> {
        if self.hold {
            return Ok(());
        }
        let r = match self.lease.take() {
            // A stopped job does not wait for a lost connection: the lease runs out by itself.
            Some(l) => {
                let ctl = &self.progress.control;
                ctl.unless_stopped_offline(l.release()).await
            }
            None => Ok(()),
        };
        self.gate = None;
        r
    }

    /// The vault's keyed object names: which files in the folder are this vault's, and what each
    /// is. (Tests use it to make stray files.)
    pub fn object_names(&self) -> crate::names::Names {
        self.keys.names()
    }

    /// Encrypts the lease record and names the lease object.
    pub fn lock_codec(&self) -> LockCodec {
        LockCodec::new(self.keys.clone())
    }

    /// This vault's objects in the LockTight folder, classified by their keyed names. Files of
    /// other vaults (and anything else) do not decode and are left out.
    pub async fn remote_objects(&self) -> Result<Vec<(ObjectName, ObjectInfo)>> {
        self.decoded(|_| true).await
    }

    /// [`Vault::remote_objects`], asked for as in [`list_whole`].
    async fn decoded(
        &self,
        whole: impl Fn(&[ObjectInfo]) -> bool,
    ) -> Result<Vec<(ObjectName, ObjectInfo)>> {
        let list = list_whole(&self.backend, &self.settings.retry, whole).await?;
        Ok(self.decode(&list))
    }

    pub(crate) fn decode(&self, list: &[ObjectInfo]) -> Vec<(ObjectName, ObjectInfo)> {
        let names = self.keys.names();
        list.iter()
            .filter_map(|o| names.decode(&o.name).map(|n| (n, o.clone())))
            .collect()
    }

    /// The files in storage, to find out what of `c` is missing there. So the list is asked for
    /// again while it lacks something.
    pub(crate) async fn list_against(&self, c: &Catalog) -> Result<Stored> {
        let then = c.in_use()?;
        let objects = list_whole(&self.backend, &self.settings.retry, |l| {
            l.iter().filter(|o| then.used.contains(&o.id)).count() == then.used.len()
        })
        .await?;
        Ok(Stored::new(objects, then))
    }

    /// The files in storage, to find out what is there that the vault has no use for.
    pub(crate) async fn list_storage(&self) -> Result<Stored> {
        let then = self.catalog.in_use()?;
        let list = retry(&self.settings.retry, "list folder", || self.backend.list()).await?;
        Ok(Stored::new(list, then))
    }

    /// The files in storage, and this Mac's file list as new as them. Without the newest list,
    /// what another Mac has replaced looks lost, and what it has uploaded looks left over. With
    /// `all`, storage is asked again while something of the list is missing.
    pub(crate) async fn list_stored(&mut self, all: bool) -> Result<Stored> {
        loop {
            let (version, then) = {
                let _one_moment = self.catalog.one_moment()?;
                (self.version(), self.catalog.in_use()?)
            };
            let list = list_whole(&self.backend, &self.settings.retry, |l| {
                let whole =
                    || l.iter().filter(|o| then.used.contains(&o.id)).count() == then.used.len();
                !all || whole() || self.has_newer_list(l, version)
            })
            .await?;
            if self.has_newer_list(&list, version) {
                self.fetch_newer_list().await?;
            }
            if self.version() == version {
                let mut there = Stored::new(list, then);
                there.version = Some(version);
                return Ok(there);
            }
        }
    }

    fn has_newer_list(&self, list: &[ObjectInfo], version: u64) -> bool {
        let names = self.keys.names();
        list.iter()
            .any(|o| matches!(names.decode(&o.name), Some(ObjectName::Snapshot(v)) if v > version))
    }

    /// If it cannot be had, that is for [`Vault::check_control_files`] to tell.
    async fn fetch_newer_list(&mut self) -> Result<()> {
        match self.catch_up().await {
            Err(e) if e.is_out_of_reach() => Err(e),
            Err(e) => {
                tracing::warn!("fetching the newest file list: {e}");
                Ok(())
            }
            Ok(_) => Ok(()),
        }
    }

    /// Get what other Macs have uploaded, in the middle of a job.
    pub(crate) async fn catch_up(&mut self) -> Result<SyncOutcome> {
        let r = self.sync_down(false).await;
        self.show_change().await;
        r
    }

    pub async fn show_change(&mut self) {
        if let Some(f) = self.follower.clone() {
            f(self).await;
        }
    }

    /// Something that the file list uses is gone from storage. That is no loss if another Mac has
    /// replaced it, so look for a newer list, which can take some seconds to show.
    pub async fn look_for_newer_list(&mut self) -> Result<()> {
        let version = self.version();
        let list = list_whole(&self.backend, &self.settings.retry, |l| {
            self.has_newer_list(l, version)
        })
        .await?;
        match self.has_newer_list(&list, version) {
            true => self.fetch_newer_list().await,
            false => Ok(()),
        }
    }

    /// Every file in the LockTight folder, exactly as the storage provider sees it (name and
    /// size), with what it is to this vault, decoded locally with the vault's keys. `None` means
    /// the file is not this vault's (another vault's, or not LockTight's at all).
    pub async fn inspect_remote(&self) -> Result<Vec<(ObjectInfo, Option<String>)>> {
        let names = self.keys.names();
        let cfg = config_name(&self.config.recovery_public);
        let mut list = retry(&self.settings.retry, "list folder", || self.backend.list()).await?;
        list.sort_by(|a, b| a.name.cmp(&b.name));
        let _one_moment = self.catalog.one_moment()?;
        Ok(list
            .into_iter()
            .map(|o| {
                let what = if o.name == cfg {
                    Some("vault config (sealed to the recovery kit)".to_string())
                } else {
                    names.decode(&o.name).map(|n| match n {
                        ObjectName::Blob(id) => match self.catalog.blob(&id).ok().flatten() {
                            None => "blob (orphan; removable with gc)".to_string(),
                            Some(b) => {
                                match (b.state, self.catalog.member_of(&id).ok().flatten()) {
                                    (_, Some((sid, pos))) => {
                                        format!("blob (group {sid}, slot {})", pos + 1)
                                    }
                                    (BlobState::ActiveTail, None) => {
                                        "blob (active tail; not yet in a parity group)".to_string()
                                    }
                                    (BlobState::PendingGc, None) => {
                                        "blob (queued for deletion)".to_string()
                                    }
                                    _ => "blob (not in a parity group)".to_string(),
                                }
                            }
                        },
                        ObjectName::Snapshot(v) => format!("catalog snapshot v{v}"),
                        ObjectName::Lock => "lease".to_string(),
                        ObjectName::Config => "vault config".to_string(),
                        ObjectName::Parity(id) => match self.catalog.parity_by_object(&id) {
                            Ok(Some(r)) => {
                                format!("parity {} of group {}", r.idx.letter(), r.stripe_id)
                            }
                            _ => "parity (orphan; removable with gc)".to_string(),
                        },
                    })
                };
                (o, what)
            })
            .collect())
    }

    /// Every file in the LockTight folder as the provider sees it, and in detail what it is
    /// responsible for: which files' data a blob holds and how full it is, which blobs a parity
    /// file protects, which file list a snapshot is, and what Clean Up would do with leftovers.
    /// Worked out on this Mac from the catalog and the keys; nothing is downloaded.
    pub async fn inspect_entries(&mut self) -> Result<Vec<InspectEntry>> {
        const MAX_FILES: usize = 50;
        let names = self.keys.names();
        let cfg = config_name(&self.config.recovery_public);
        let (there, _one_moment) = loop {
            let there = self.list_stored(false).await?;
            let now = self.catalog.one_moment()?;
            if there.version == Some(self.version()) {
                break (there, now);
            }
        };
        let left = self.classify_leftovers(&there)?;
        let mut list = there.objects;
        let orphan_ids: HashSet<String> = left.orphans.iter().map(|o| o.id.clone()).collect();
        let strays: HashMap<String, crate::maintenance::Stray> = left
            .strays
            .into_iter()
            .map(|s| (s.object.id.clone(), s))
            .collect();
        let queued: HashSet<String> = self.catalog.pending_deletes()?.into_iter().collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        let version = self.version();
        let retention = self.settings.snapshot_retention.max(1) as u64;
        let (_, parity_m) = self.catalog.parity_params()?;
        let mut out = Vec::with_capacity(list.len());
        for o in list {
            let mut e = InspectEntry {
                name: o.name.clone(),
                size: o.size,
                ours: true,
                kind: "other",
                what: String::new(),
                role: String::new(),
                files: Vec::new(),
                file_count: 0,
                deleted_count: 0,
                live_bytes: None,
                protects: Vec::new(),
                group: None,
            };
            if o.name == cfg {
                e.kind = "recovery";
                e.what = "vault config (sealed to the recovery kit)".into();
                e.role = "The vault's keys, sealed so that only your 24-word recovery kit can open them (post-quantum ML-KEM-1024 together with X25519). A new Mac reads it to recover the vault; day to day this Mac uses its own copy. There are two of these, because no new Mac can open the vault without one.".into();
                out.push(e);
                continue;
            }
            let Some(name) = names.decode(&o.name) else {
                e.ours = false;
                e.what = "not this vault's".into();
                e.role = "Not this vault's: another vault in the same folder, a backup, or a file that isn't LockTight's. This vault's keys can't read it, and LockTight never changes it from here.".into();
                out.push(e);
                continue;
            };
            if let Some(st) = strays.get(&o.id) {
                e.kind = "stray";
                e.what = "stray file".into();
                e.role = format!(
                    "Left over: {}. Nothing in the vault uses it; Clean Up moves it to the Drive trash.",
                    st.detail()
                );
                out.push(e);
                continue;
            }
            if orphan_ids.contains(&o.id) {
                e.kind = "orphan";
                e.what = "orphan (left by an interrupted upload)".into();
                e.role = "Left over from an upload that was interrupted before it was recorded. Nothing in the vault uses it; Clean Up deletes it.".into();
                out.push(e);
                continue;
            }
            if queued.contains(&o.id) {
                e.kind = "queued";
                e.what = "queued for deletion".into();
                e.role = "Replaced by a newer upload and no longer used. It is deleted with the next upload or Clean Up.".into();
                out.push(e);
                continue;
            }
            match name {
                ObjectName::Blob(id) => {
                    let b = self.catalog.blob(&id)?;
                    let mut live: BTreeSet<String> = BTreeSet::new();
                    let mut deleted: HashSet<i64> = HashSet::new();
                    let mut seen: HashSet<i64> = HashSet::new();
                    for x in self.catalog.extents_in_blob(&id)? {
                        if !seen.insert(x.node_id) {
                            continue;
                        }
                        match self.catalog.node(x.node_id)? {
                            Some(n) if n.deleted_at.is_none() => {
                                live.insert(self.catalog.path_of(x.node_id)?);
                            }
                            Some(_) => {
                                deleted.insert(x.node_id);
                            }
                            None => {}
                        }
                    }
                    e.file_count = live.len() as u64;
                    e.deleted_count = deleted.len() as u64;
                    e.files = live.into_iter().take(MAX_FILES).collect();
                    let Some(b) = b else {
                        e.kind = "orphan";
                        e.what = "blob not in the catalog".into();
                        e.role =
                            "A blob the file list doesn't record. Nothing in the vault uses it."
                                .into();
                        out.push(e);
                        continue;
                    };
                    e.live_bytes = Some(b.live_bytes);
                    let holds =
                        holds_text(e.file_count, e.deleted_count, b.live_bytes, b.total_bytes);
                    let member = self.catalog.member_of(&id)?;
                    match (b.state, member) {
                        (BlobState::PendingGc, _) => {
                            e.kind = "queued";
                            e.what = "blob (queued for deletion)".into();
                            e.role = "No longer holds anything the vault uses. It is deleted with the next upload or Clean Up.".into();
                        }
                        (BlobState::ActiveTail, _) => {
                            e.kind = "tail";
                            e.what = "blob (active tail; not yet in a parity group)".into();
                            e.role = format!(
                                "Your newest small files, packed together: {holds} It is rewritten as you add files and sealed once full; until then parity doesn't cover it."
                            );
                        }
                        (_, Some((sid, pos))) => {
                            let k = self.catalog.stripe_members(sid)?.len();
                            let par: Vec<String> = self
                                .catalog
                                .parity_of(sid)?
                                .iter()
                                .map(|r| object_name(&r.object_id))
                                .collect();
                            e.kind = "blob";
                            e.group = Some(sid);
                            e.what = format!("blob (group {sid}, slot {})", pos + 1);
                            e.role = format!(
                                "Encrypted, compressed pieces of your files: {holds} One of {} in parity group {sid}; its {} can rebuild it if it is damaged or lost.",
                                count(k as u64, "blob"),
                                count(par.len() as u64, "parity file")
                            );
                            e.protects = par;
                        }
                        _ => {
                            e.kind = "blob";
                            e.what = "blob (not in a parity group)".into();
                            e.role = format!(
                                "Encrypted, compressed pieces of your files: {holds} {}",
                                if parity_m == 0 {
                                    "Parity is off, so a damaged copy can't be rebuilt."
                                } else {
                                    "Not covered by parity yet: Clean Up with repacking writes it again with parity."
                                }
                            );
                        }
                    }
                }
                ObjectName::Parity(oid) => match self.catalog.parity_by_object(&oid)? {
                    Some(r) => {
                        let members = self.catalog.stripe_members(r.stripe_id)?;
                        let m = self.catalog.parity_of(r.stripe_id)?.len();
                        e.kind = "parity";
                        e.group = Some(r.stripe_id);
                        e.what = format!("parity {} of group {}", r.idx.letter(), r.stripe_id);
                        e.role = format!(
                            "Parity for group {}: with the group's {}, LockTight can rebuild up to {} that {} damaged or missing among its {}, listed below. It is computed from the encrypted blobs, so it reveals nothing they don't.",
                            r.stripe_id,
                            count(m as u64, "parity file"),
                            count(m as u64, "blob"),
                            if m == 1 { "is" } else { "are" },
                            count(members.len() as u64, "data blob")
                        );
                        e.protects = members.iter().map(|(_, b)| object_name(b)).collect();
                    }
                    None => {
                        e.kind = "orphan";
                        e.what = "parity not in the catalog".into();
                        e.role = "A parity file the file list doesn't record. Nothing in the vault uses it.".into();
                    }
                },
                ObjectName::Snapshot(v) => {
                    e.kind = "catalog";
                    e.what = format!("catalog snapshot v{v}");
                    e.role = if v == version {
                        format!(
                            "The file list, version {v}: every file and folder name, size, checksum and where each file's pieces are, encrypted and signed (ML-DSA-87 with Ed25519) so any change to it is noticed. This is the version in use. There are two copies of it, so that a new Mac can open the vault although one is damaged."
                        )
                    } else if v > version {
                        format!(
                            "A newer file list (version {v}) from another Mac. This Mac picks it up with Check for Changes from Other Macs."
                        )
                    } else {
                        format!(
                            "An earlier version of the file list (version {v}), kept so a rolled-back or damaged list is noticed and can be recovered. The last {retention} are kept."
                        )
                    };
                }
                ObjectName::Lock => {
                    e.kind = "lease";
                    e.what = "lease".into();
                    e.role = "The write lock: while a Mac uploads or cleans up, it says which one (encrypted), so two Macs never change the vault at the same time.".into();
                }
                ObjectName::Config => {
                    e.kind = "config";
                    e.what = "vault settings".into();
                    e.role = "The vault's settings, encrypted.".into();
                }
            }
            out.push(e);
        }
        Ok(out)
    }

    /// This vault's files in the LockTight folder, for the person to review before
    /// [`Vault::destroy`]: only files whose names decode with this vault's keys, and the settings
    /// file sealed to its recovery kit.
    pub async fn destroy_plan(&self) -> Result<Vec<ObjectInfo>> {
        Ok(self
            .own_objects()
            .await?
            .into_iter()
            .map(|(_, o)| o)
            .collect())
    }

    /// Every object of this vault, in the order in which `destroy` removes them (0: blobs and
    /// file lists, 1: settings, 2: the lease).
    async fn own_objects(&self) -> Result<Vec<(u8, ObjectInfo)>> {
        let cfg = config_name(&self.config.recovery_public);
        let kits = self.known_kits()?;
        let names = self.keys.names();
        let listed = retry(&self.settings.retry, "list folder", || self.backend.list()).await?;
        let mut ours: Vec<(u8, ObjectInfo)> = listed
            .into_iter()
            .filter_map(|o| {
                let rank = if o.name == cfg || kits.contains(&o.name) {
                    1
                } else {
                    match names.decode(&o.name)? {
                        ObjectName::Lock => 2,
                        _ => 0,
                    }
                };
                Some((rank, o))
            })
            .collect();
        ours.sort_by(|a, b| (a.0, &a.1.name).cmp(&(b.0, &b.1.name)));
        Ok(ours)
    }

    /// Moves the vault's files to the provider's trash, then forgets the vault on this Mac.
    /// Other vaults' files and the user's own files are not touched. Until Drive empties its
    /// trash (30 days), restoring the files and running `recover` with the recovery kit brings
    /// the vault back.
    ///
    /// `approved` is the [`Vault::destroy_plan`] the person saw. Holding the lease, this looks
    /// again: if another Mac has become the vault's writer, or the files are not exactly those
    /// (the lease aside, which taking it writes), nothing is removed.
    ///
    /// Blobs and snapshots go first, then the config, then the lease, so an interrupted run
    /// leaves a vault that `destroy` can finish (the local state is removed last).
    pub async fn destroy(mut self, home: &Home, approved: &[ObjectInfo]) -> Result<DestroyReport> {
        let mut report = DestroyReport::default();
        if approved.is_empty() && self.deletion_began() {
            // The files are in the trash already. Only this Mac's part is left.
            self.take_gate()?;
            self.leave(home)?;
            return Ok(report);
        }
        self.refuse_reader().await?;
        self.take_gate()?;
        if !self.is_published() {
            // As in `look_before_lock`. A damaged list keeps nobody from deleting the vault.
            self.recheck_destroy(approved).await?;
        }
        self.acquire_lease().await?;
        let ours = match self.recheck_destroy(approved).await {
            Ok(o) => o,
            Err(e) => {
                let _ = self.release().await;
                return Err(e);
            }
        };

        self.state.deleting = true;
        if let Err(e) = self.save_state() {
            // The next attempt asks more questions then.
            tracing::warn!("noting that the vault is being deleted: {e}");
        }
        let lease = self.lease.take();
        // Everything but the lease, while still holding it.
        for (_, o) in ours.iter().filter(|(r, _)| *r < 2) {
            if let Err(e) = retry(&self.settings.retry, "move to trash", || {
                self.backend.trash(&o.id)
            })
            .await
            {
                if let Some(l) = lease {
                    let _ = l.release().await;
                }
                return Err(e);
            }
            report.files += 1;
            report.bytes += o.size;
        }
        // The lease object last, after its refresher has stopped (or it would be written again).
        if let Some(l) = lease {
            l.abandon().await;
        }
        for (_, o) in ours.iter().filter(|(r, _)| *r == 2) {
            retry(&self.settings.retry, "move to trash", || {
                self.backend.trash(&o.id)
            })
            .await?;
            report.files += 1;
            report.bytes += o.size;
        }
        self.leave(home)?;
        Ok(report)
    }

    /// Remove the vault from this Mac.
    fn leave(self, home: &Home) -> Result<()> {
        let id = self.vault_id();
        drop(self);
        home.forget_vault(&id)
    }

    async fn recheck_destroy(&mut self, approved: &[ObjectInfo]) -> Result<Vec<(u8, ObjectInfo)>> {
        match self.sync_down(false).await {
            // No readable file list: an earlier `destroy` was cut off, or the vault is damaged.
            // Both can still be removed; this Mac's own copy says who writes.
            Ok(_) | Err(Error::Rollback(_)) | Err(Error::Integrity(_)) => {}
            Err(Error::VaultGone(_)) if self.deletion_began() => {}
            Err(e) => return Err(e),
        }
        self.check_writer()?;
        let ours = self.own_objects().await?;
        let key = |o: &ObjectInfo| (o.id.clone(), o.name.clone(), o.size);
        let lock = self.keys.names().lock();
        let seen: std::collections::BTreeSet<_> = approved
            .iter()
            .filter(|o| o.name != lock)
            .map(key)
            .collect();
        let now: std::collections::BTreeSet<_> = ours
            .iter()
            .filter(|(r, _)| *r < 2)
            .map(|(_, o)| key(o))
            .collect();
        if seen != now {
            return Err(Error::Invalid(
                "the vault's files changed since you reviewed them, so nothing was removed. \
                 Look at them again and repeat the deletion"
                    .into(),
            ));
        }
        Ok(ours)
    }

    /// This vault's blobs in the LockTight folder.
    pub async fn remote_blobs(&self) -> Result<Vec<([u8; 16], ObjectInfo)>> {
        Ok(self
            .remote_objects()
            .await?
            .into_iter()
            .filter_map(|(n, o)| match n {
                ObjectName::Blob(id) => Some((id, o)),
                _ => None,
            })
            .collect())
    }

    async fn remote_snapshots(&self) -> Result<Vec<(u64, ObjectInfo)>> {
        let mut v: Vec<(u64, ObjectInfo)> = self
            .remote_objects()
            .await?
            .into_iter()
            .filter_map(|(n, o)| match n {
                ObjectName::Snapshot(v) => Some((v, o)),
                _ => None,
            })
            .collect();
        v.sort_unstable_by_key(|(v, _)| *v);
        Ok(v)
    }

    pub(crate) async fn remote_versions(&self) -> Result<Vec<u64>> {
        let all = self.remote_snapshots().await?.into_iter();
        let mut versions: Vec<u64> = all.map(|(v, _)| v).collect();
        versions.dedup();
        Ok(versions)
    }

    pub(crate) async fn download_snapshot(&self, r: u64) -> Result<Vec<u8>> {
        Ok(self.fetch_snapshot(r).await?.1)
    }

    /// Download snapshot `r`: the signed file as it is, and the catalog in it. `Integrity` means
    /// that every copy of it was read and none verifies.
    pub(crate) async fn fetch_snapshot(&self, r: u64) -> Result<(Bytes, Vec<u8>)> {
        self.valid_copies(r).await.map(|mut l| l.swap_remove(0))
    }

    /// The same if it is in the list `there`. Usually the copies are equal, as Google's checksums
    /// say, and then one of them is enough.
    async fn fetch_listed(
        &self,
        r: u64,
        there: &[(ObjectName, ObjectInfo)],
    ) -> Result<(Bytes, Vec<u8>)> {
        let copies = || (there.iter()).filter(|(n, _)| *n == ObjectName::Snapshot(r));
        if let Some((_, o)) = copies().next()
            && o.sha256.is_some()
            && copies().all(|(_, c)| c.sha256 == o.sha256)
        {
            let (policy, what) = (&self.settings.retry, "download catalog");
            let read = read_if_good(&self.backend, policy, what, &o.id, (0, o.size)).await?;
            if let Ok(data) = read {
                let (keys, d) = (self.keys.clone(), data.clone());
                let decoded = tokio::task::spawn_blocking(move || decode_snapshot(&keys, &d))
                    .await
                    .map_err(|e| Error::Backend(e.to_string()))?;
                if let Ok((info, sqlite)) = decoded
                    && info.version == r
                {
                    return Ok((data, sqlite));
                }
            }
        }
        self.fetch_snapshot(r).await
    }

    /// Every valid copy of snapshot `r`, at least one, as in [`Vault::fetch_snapshot`]. They are
    /// the same, unless a Mac was cut off right after it found that another was faster.
    async fn valid_copies(&self, r: u64) -> Result<Vec<(Bytes, Vec<u8>)>> {
        let snap_name = self.keys.names().snapshot(r);
        let policy = &self.settings.retry;
        let look = || {
            retry(policy, "download catalog", || {
                self.backend.get_copies(ObjectKind::Catalog, &snap_name)
            })
        };
        let there = |c: &Vec<(String, Bytes)>| !c.is_empty();
        let copies = look_again(&self.backend, policy, look, there).await?;
        let (mut valid, mut why) = (Vec::new(), None);
        let count = copies.len();
        for (_, data) in copies {
            let keys = self.keys.clone();
            let (data, decoded) = tokio::task::spawn_blocking(move || {
                let d = decode_snapshot(&keys, &data);
                (data, d)
            })
            .await
            .map_err(|e| Error::Backend(e.to_string()))?;
            why = Some(match decoded {
                Ok((info, sqlite)) if info.version == r => {
                    valid.push((data, sqlite));
                    continue;
                }
                Ok((info, _)) => format!("the file contains version {}", info.version),
                Err(e @ Error::NewerVersion(_)) => return Err(e),
                Err(e) => e.to_string(),
            });
        }
        if !valid.is_empty() {
            return Ok(valid);
        }
        let Some(why) = why else {
            return Err(Error::NotFound(format!("catalog snapshot v{r}")));
        };
        // An older list is never taken without asking. Who has no other way can choose it.
        let before = self.remote_versions().await.unwrap_or_default();
        let which = match count {
            1 => format!("the file {snap_name}"),
            n => format!("the {n} files whose names begin with {snap_name}"),
        };
        let way_out = match before.into_iter().rfind(|v| *v < r) {
            Some(v) => format!(
                ". If there is no such Mac any more, move {which} from the LockTight folder to the \
                 trash and try again. LockTight then uses the list before it (v{v}). What was \
                 uploaded last is lost then, and so is everything in the blobs that the last \
                 upload replaced"
            ),
            None => String::new(),
        };
        Err(Error::Integrity(format!(
            "catalog snapshot v{r} on storage is damaged ({why}). On a Mac that still has this \
             vault, Check & Repair (`locktight check`, then `locktight repair`) uploads a fresh \
             copy{way_out}"
        )))
    }

    /// Reconcile the local catalog with the newest snapshot on the backend.
    pub async fn sync_down(&mut self, writable: bool) -> Result<SyncOutcome> {
        let had = self.version();
        self.mended = false;
        let damaged = matches!(self.mend_list()?, ListState::Damaged(_));
        // This Mac knows of a list at least this new.
        let names = self.keys.names();
        let known = self.state.high_water.max(self.state.uploaded_version);
        let has_it = |o: &ObjectInfo| matches!(names.decode(&o.name), Some(ObjectName::Snapshot(v)) if v >= known);
        let list = list_whole(&self.backend, &self.settings.retry, |l| {
            known == 0 || l.iter().any(has_it)
        })
        .await?;
        let there = self.decode(&list);
        if !any_left(&there) && self.kits_among(&list)?.is_empty() && self.was_in_storage()? {
            return Err(self.vault_gone());
        }
        let outcome = match damaged {
            true => self.start_from_storage(&there).await?,
            false => self.follow_storage(writable, had, &there).await?,
        };
        // The newest list knows of recovery words that another Mac made.
        self.kits_there = Some(self.kits_among(&list)?);
        // The vault can be read without this, and it takes no files before the words are shown.
        if let Err(e) = self.follow_new_kit() {
            tracing::warn!("taking over the new recovery words of another Mac: {e}");
        }
        if matches!(outcome, SyncOutcome::UpToDate | SyncOutcome::Downloaded(_))
            && let Err(e) = self.forget_done_deletes(&there)
        {
            tracing::warn!("what is left to delete: {e}");
        }
        Ok(outcome)
    }

    fn vault_gone(&self) -> Error {
        let (why, trash) = match self.backend.local_folder() {
            Some(_) => (
                "or the LockTight folder was emptied, moved or deleted",
                "trash",
            ),
            None => (
                "the LockTight folder was emptied, moved or deleted, or this is another Google \
                 account than before",
                "Drive trash",
            ),
        };
        Error::VaultGone(format!(
            "{} holds no file of this vault any more. Maybe another Mac deleted the vault, {why}. \
             Nothing was changed on this Mac. If the files are still in the {trash}, put them \
             back and try again",
            self.backend.describe()
        ))
    }

    /// Whether storage had anything of this vault before, as far as it is known here. A vault whose
    /// setup was cut off early never was there.
    fn was_in_storage(&self) -> Result<bool> {
        let s = &self.state;
        Ok(s.high_water.max(s.uploaded_version) > 0 || !self.catalog.blobs()?.is_empty())
    }

    /// A published list says what is to be deleted after it. The Mac that made it does that and
    /// notes it in its own copy only, so on another Mac, or after this one's copy was replaced,
    /// it looked as if that was still to be done.
    fn forget_done_deletes(&self, there: &[(ObjectName, ObjectInfo)]) -> Result<()> {
        let gone = |id: &str| !there.iter().any(|(_, o)| o.id == id);
        for id in self.catalog.pending_deletes()? {
            if gone(&id) {
                self.catalog.clear_pending_delete(&id)?;
            }
        }
        for b in self.catalog.blobs_in_state(BlobState::PendingGc)? {
            if gone(&b.drive_file_id) {
                self.catalog.delete_blob_row(&b.blob_id)?;
            }
        }
        Ok(())
    }

    /// This Mac's list is damaged and it has no signed copy of its own, so the newest one on storage
    /// takes its place. If the damaged one was never published, that upload has to be done again:
    /// publishing it would bring the damage to every Mac.
    async fn start_from_storage(
        &mut self,
        there: &[(ObjectName, ObjectInfo)],
    ) -> Result<SyncOutcome> {
        let (r, seen) = (newest_list(there), self.state.high_water);
        if r < seen.max(1) {
            return Err(Error::Rollback(format!(
                "this Mac's copy of the file list is damaged, it was v{seen}, and the newest one \
                 on {} is v{r}. Nothing was changed. Look for the newer files in the Drive trash. \
                 To go on with what is there, set this Mac up again with the recovery kit",
                self.backend.describe()
            )));
        }
        let unfinished = self.catalog.newest_commit().unwrap_or(0) > self.state.uploaded_version;
        let (signed, sqlite) = self.fetch_listed(r, there).await?;
        self.adopt_remote(&signed, &sqlite, r)?;
        self.mended = true;
        self.list_was_replaced(unfinished);
        Ok(SyncOutcome::Downloaded(r))
    }

    /// `had`: the version that this Mac had before. `there`: what is on the backend.
    async fn follow_storage(
        &mut self,
        writable: bool,
        had: u64,
        there: &[(ObjectName, ObjectInfo)],
    ) -> Result<SyncOutcome> {
        let r = newest_list(there);
        let l = self.version();
        if r == l && r > 0 && self.state.uploaded_version < l {
            // Our commit v{l} was never confirmed as uploaded (crash between upload and state
            // save, or before the upload). Drive's v{l} is either ours or another Mac's.
            let ours = self.catalog.meta_get("commit_id")?;
            let mut lists = match self.valid_copies(r).await {
                Err(Error::Integrity(_)) if self.wrote_last().await? => {
                    return self.publish_later(writable).await;
                }
                lists => lists?,
            };
            // Both: this Mac was cut off before it could take its own back. The other one counts.
            let other = lists.iter().position(|(_, c)| {
                Catalog::meta_from_bytes(c, "commit_id").is_ok_and(|id| id.is_some() && id != ours)
            });
            let (signed, sqlite) = lists.swap_remove(other.unwrap_or(0));
            if other.is_none() && ours.is_some() {
                self.keep_signed(r, &signed);
                self.state.uploaded_version = l;
                self.state.high_water = self.state.high_water.max(l);
                self.save_state()?;
                return Ok(SyncOutcome::UpToDate);
            }
            // Another Mac published first: our unpublished commit is discarded (its blobs are
            // unreferenced on Drive and are removed by the next `gc`).
            tracing::warn!("discarding unpublished local catalog v{l}: Drive has a different v{r}");
            self.adopt_remote(&signed, &sqlite, r)?;
            return Ok(SyncOutcome::Downloaded(r));
        }
        if r > l {
            if r < self.state.high_water {
                return Err(Error::Rollback(format!(
                    "Drive's newest catalog is v{r} but this Mac has already seen v{}",
                    self.state.high_water
                )));
            }
            let (signed, sqlite) = self.fetch_listed(r, there).await?;
            self.adopt_remote(&signed, &sqlite, r)?;
            return Ok(SyncOutcome::Downloaded(r));
        }
        if r < l {
            if self.state.uploaded_version < l {
                return self.publish_later(writable).await;
            }
            if r == 0 {
                return Err(Error::Rollback(format!(
                    "this Mac uploaded catalog v{l}, but {} holds no catalog for this vault at \
                     all: the LockTight folder may have been emptied, moved or deleted (check \
                     the Drive trash). Nothing was changed. If only the catalog is gone, \
                     Restore File List (`locktight repair --catalog-from-mac`) reviews putting \
                     this Mac's copy back",
                    self.backend.describe()
                )));
            }
            return Err(Error::Rollback(format!(
                "this Mac uploaded catalog v{l} but Drive's newest is v{r}; snapshots were removed \
                 or rolled back. Nothing was changed. Restore File List (`locktight repair \
                 --catalog-from-mac`) reviews putting this Mac's verified copy of v{l} back"
            )));
        }
        if r < self.state.high_water {
            let (seen, place) = (self.state.high_water, self.backend.describe());
            let what = match r {
                0 => format!(
                    "{place} holds no catalog for this vault any more, and this Mac's copy is \
                     gone as well. It was v{seen}"
                ),
                _ => format!(
                    "the newest catalog on {place} and on this Mac is v{r}, but this Mac has \
                     already seen v{seen}"
                ),
            };
            return Err(Error::Rollback(format!(
                "{what}. Nothing was changed. Look for the newer files in the Drive trash. To go \
                 on with what is there, set this Mac up again with the recovery kit"
            )));
        }
        if r > 0 && !self.has_signed(r) {
            // From before this Mac kept it, or it could not be written, or it was lost. Opening
            // does not depend on it: damage to storage's copy is for `check` to report.
            match self.fetch_listed(r, there).await {
                Ok((signed, _)) => {
                    self.keep_signed(r, &signed);
                    self.save_state()?;
                    self.list_checked = None;
                    self.mend_list()?;
                }
                Err(e) => tracing::warn!("keeping a copy of the published file list: {e}"),
            }
        }
        // The working copy may have been set back to this version just now.
        Ok(match self.version() == had {
            true => SyncOutcome::UpToDate,
            false => SyncOutcome::Downloaded(r),
        })
    }

    /// This Mac's newest list still has to be published.
    async fn publish_later(&mut self, writable: bool) -> Result<SyncOutcome> {
        let l = self.version();
        if !writable {
            return Ok(SyncOutcome::LocalAheadReadOnly(l));
        }
        self.upload_snapshot().await?;
        Ok(SyncOutcome::UploadedPending(l))
    }

    /// Storage has a list `v` that this Mac was publishing when it was cut off, and what arrived of
    /// it is damaged. This Mac still has the whole list, so that upload is only unfinished.
    ///
    /// If another Mac wrote after this one, the list may be that Mac's. Then it must not be
    /// replaced: there would be two vaults, and each would undo what the other one uploads.
    async fn own_list_is_damaged(&self, v: u64) -> Result<bool> {
        match self.valid_copies(v).await {
            Err(Error::Integrity(_)) => self.wrote_last().await,
            lists => lists.map(|_| false),
        }
    }

    /// Whether this Mac was the last one to take the lock. What is not known counts as no.
    async fn wrote_last(&self) -> Result<bool> {
        let (codec, policy) = (self.lock_codec(), &self.settings.retry);
        let last = crate::lease::last_holder(&self.backend, &codec, policy).await?;
        Ok(last.as_deref() == Some(self.holder.as_str()))
    }

    /// Replace the local catalog with a verified remote snapshot of version `r`.
    fn adopt_remote(&mut self, signed: &[u8], sqlite: &[u8], r: u64) -> Result<()> {
        if Catalog::meta_from_bytes(sqlite, "vault_id")?.as_deref()
            != Some(&hex::encode(self.vault_id()))
        {
            return Err(Error::Integrity(
                "downloaded catalog belongs to another vault".into(),
            ));
        }
        // Everything that can refuse it comes before this Mac's own copy is replaced.
        Catalog::check_bytes(sqlite)?;
        if Catalog::meta_from_bytes(sqlite, "snapshot_version")?.as_deref()
            != Some(r.to_string().as_str())
        {
            return Err(Error::Integrity(
                "downloaded catalog has an inconsistent version".into(),
            ));
        }
        self.replace_catalog(sqlite)?;
        self.keep_signed(r, signed);
        self.state.uploaded_version = r;
        self.state.high_water = self.state.high_water.max(r);
        self.tail_cache = None;
        self.save_state()?;
        self.keep_local_name()
    }

    pub(crate) fn replace_catalog(&mut self, sqlite: &[u8]) -> Result<()> {
        let new = write_list(&self.dir, sqlite)?;
        self.catalog = Catalog::open_in_memory()?; // closes the old connection
        self.list_checked = None;
        let placed = new.take_place(&self.dir);
        self.catalog = Catalog::open(&self.dir.join(LIST))?;
        self.list_file = list_file(&self.dir);
        placed
    }

    // ================================================================ transactions & snapshots

    pub(crate) fn txn_begin(&mut self) -> Result<()> {
        // The upload that comes before this can take hours.
        self.need_good_list()?;
        self.catalog.conn().execute_batch("BEGIN IMMEDIATE")?;
        self.in_txn = true;
        Ok(())
    }

    pub(crate) fn txn_rollback(&mut self) {
        if self.in_txn {
            let _ = self.catalog.conn().execute_batch("ROLLBACK");
            self.in_txn = false;
        }
    }

    /// Bump the snapshot version, refresh blob statistics and commit.
    pub(crate) fn txn_commit(&mut self) -> Result<u64> {
        let r = (|| -> Result<u64> {
            let old = self.version();
            let v = old + 1;
            self.catalog.meta_set("snapshot_version", &v.to_string())?;
            self.catalog
                .meta_set(crate::catalog::UIDS_THROUGH, &v.to_string())?;
            // A random id per commit lets sync_down tell "Drive has my v{n}" from "another Mac
            // published its own v{n} while mine was never uploaded".
            let mut cid = [0u8; 16];
            crate::crypto::fill_random(&mut cid);
            self.catalog.meta_set("commit_id", &hex::encode(cid))?;
            if self.claim_writer {
                self.catalog.meta_set(WRITER_META, &self.holder)?;
            }
            self.catalog
                .insert_snapshot(v, (old > 0).then_some(old), now_unix())?;
            self.catalog
                .recompute_blob_stats(self.geometry.capacity())?;
            self.drop_unpublished();
            self.catalog.conn().execute_batch("COMMIT")?;
            Ok(v)
        })();
        match r {
            Ok(v) => {
                self.in_txn = false;
                self.claim_writer = false;
                Ok(v)
            }
            Err(e) => {
                self.txn_rollback();
                Err(e)
            }
        }
    }

    /// Encrypt, sign and upload the current catalog, then delete superseded objects.
    pub(crate) async fn upload_snapshot(&mut self) -> Result<()> {
        if let Some(l) = &self.lease {
            l.confirm().await?;
        }
        let version = self.version();
        let there = self.list_with_config().await?;
        // Single-writer check: nobody else may have published a newer snapshot meanwhile.
        let newest = newest_list(&self.decode(&there));
        if newest >= version
            && self.state.uploaded_version < newest
            && (newest > version || !self.own_list_is_damaged(version).await?)
        {
            return Err(Error::Locked(format!(
                "another Mac published version {newest} of the file list meanwhile, so nothing \
                 was published here"
            )));
        }
        // Before the list is signed, which gets the checksum of the settings file.
        self.keep_config(&there).await;
        let (data, sig) = self.sign_catalog(version).await?;
        self.keep_unpublished(&data);
        let id = self.publish(version, &data).await?;
        self.catalog.set_snapshot_uploaded(version, &sig, &id)?;
        self.keep_signed(version, &data);
        self.state.uploaded_version = version;
        self.state.high_water = self.state.high_water.max(version);
        self.save_state()?;
        self.show_change().await;
        // What this list replaces is deleted now, and with it the last way back to the list before.
        // For a new Mac all depends on this one from here on, so there are two of it.
        let twice = self.second_list(version, &data).await;
        self.process_pending_gc().await?;
        if !twice {
            // On a full storage there is room only now.
            self.second_list(version, &data).await;
        }
        // Snapshot retention.
        let keep_from = version.saturating_sub(self.settings.snapshot_retention.max(1) as u64 - 1);
        for (v, o) in self.remote_snapshots().await? {
            if v < keep_from {
                retry(&self.settings.retry, "delete old catalog", || {
                    self.backend.delete(&o.id)
                })
                .await?;
            }
        }
        Ok(())
    }

    /// Put the signed file list of `version` into storage, and make sure that it is the only one.
    ///
    /// Between any two steps here the Mac may have slept for days, with the lease long gone and
    /// the vault in the hands of another Mac. So nothing is ever written in the place of a file
    /// that is there, and whoever finds another Mac's list of the same or a newer version next to
    /// their own takes their own back.
    async fn publish(&self, version: u64, data: &Bytes) -> Result<String> {
        let name = self.keys.names().snapshot(version);
        let policy = &self.settings.retry;
        let mut backoff = crate::backend::Backoff::default();
        let mut sent_before = false;
        let id = loop {
            let r = async {
                if sent_before {
                    // It may have arrived although the answer was lost, or be out of date by now.
                    let ours = self.backend.get_copies(ObjectKind::Catalog, &name).await?;
                    if let Some((id, _)) = ours.into_iter().find(|(_, d)| d == data) {
                        return Ok(id);
                    }
                    self.not_overtaken(version, None).await?;
                    if let Some(l) = &self.lease {
                        l.confirm().await?;
                    }
                }
                self.backend
                    .create_named(ObjectKind::Catalog, &name, data.clone())
                    .await
            }
            .await;
            match r {
                Ok(id) => break id,
                Err(e) => match backoff.next(policy, &e) {
                    Some(d) => {
                        tracing::debug!("upload catalog: will retry in {d:?}: {e}");
                        tokio::time::sleep(d).await;
                        sent_before = true;
                    }
                    None => return Err(e),
                },
            }
        };
        crate::backend::mark_online();
        if let Err(e) = retry(policy, "check catalog", || {
            self.not_overtaken(version, Some(&id))
        })
        .await
        {
            if matches!(e, Error::Locked(_)) {
                retry(policy, "delete catalog", || self.backend.delete(&id)).await?;
            }
            return Err(e);
        }
        Ok(id)
    }

    /// `Locked` if storage has a newer file list than `version`, or another one of the same
    /// version than ours, which is `id`.
    async fn not_overtaken(&self, version: u64, id: Option<&str>) -> Result<()> {
        let all = self.remote_snapshots().await?;
        let newest = all.last().map_or(0, |(v, _)| *v);
        let mut overtaken = newest > version;
        let others = all
            .iter()
            .any(|(v, o)| *v == version && Some(o.id.as_str()) != id);
        if !overtaken && others {
            let ours = self.catalog.meta_get("commit_id")?;
            // One that is damaged is nobody's list.
            let lists = match self.valid_copies(version).await {
                Err(Error::Integrity(_) | Error::NotFound(_)) => Vec::new(),
                l => l?,
            };
            overtaken = lists
                .iter()
                .any(|(_, c)| Catalog::meta_from_bytes(c, "commit_id").ok() != Some(ours.clone()));
        }
        if overtaken {
            return Err(Error::Locked(format!(
                "another Mac published version {newest} of the file list while this one was \
                 asleep or offline, so nothing was published here"
            )));
        }
        Ok(())
    }

    /// Is this Mac's newest version of the vault the one in storage, or an older one of those?
    /// If not, it can still be dropped in favor of another Mac's.
    pub fn is_published(&self) -> bool {
        self.state.uploaded_version >= self.version()
    }

    /// Delete blobs queued for deletion once the snapshot that dropped them is on the backend.
    pub(crate) async fn process_pending_gc(&mut self) -> Result<usize> {
        if self.state.uploaded_version < self.version() {
            return Ok(0);
        }
        self.process_pending_deletes().await?;
        let pending = self.catalog.blobs_in_state(BlobState::PendingGc)?;
        for b in &pending {
            retry(&self.settings.retry, "delete blob", || {
                self.backend.delete(&b.drive_file_id)
            })
            .await?;
            self.catalog.delete_blob_row(&b.blob_id)?;
        }
        Ok(pending.len())
    }

    // ================================================================ tail cache & reading

    /// The retry policy for the steps of an upload up to its point of no return.
    pub(crate) fn upload_retry(&self) -> RetryPolicy {
        self.progress.control.policy(self.settings.retry)
    }

    pub(crate) fn packer_config(&self) -> PackerConfig {
        // Finished blobs wait for their upload in a spool: room for one more blob than run at
        // once, plus 1 GiB to spare. Without the room, blobs stream from RAM one at a time.
        let n = self.settings.upload_concurrency.max(1) as u64;
        let dir = self.dir.join("upload-spool");
        let need = (n + 1) * self.geometry.blob_size + (1 << 30);
        let room = crate::safe_write::disk_free(&self.dir).is_none_or(|free| free >= need);
        let spool = room.then_some(dir);
        PackerConfig {
            geometry: self.geometry,
            upload_chunk: self.settings.upload_chunk,
            upload_concurrency: self.settings.upload_concurrency,
            zstd_level: self.settings.zstd_level,
            retry: self.upload_retry(),
            spool,
            clones: Some(self.dir.join("clones")),
        }
    }

    /// Make sure the Active Tail's plaintext is cached locally, downloading it only if the local
    /// copy is missing or stale (e.g. right after recovery on a new Mac).
    ///
    /// `None` also if storage has the tail damaged or not at all. What is left of it is then read
    /// from there, like any other blob, and nothing is added to it (see `take_tail`).
    pub async fn ensure_tail_cache(&mut self) -> Result<Option<(BlobRow, Arc<LocalBlob>)>> {
        let Some(tail) = self.catalog.active_tail()? else {
            self.tail_cache = None;
            return Ok(None);
        };
        let id_hex = hex::encode(tail.blob_id);
        if let Some((id, data)) = &self.tail_cache
            && *id == id_hex
            && !data.is_damaged()
        {
            return Ok(Some((tail, data.clone())));
        }
        let used = self.geometry.capacity() - tail.padding_bytes;
        let path = self.dir.join("tail.bin");
        if let Some(sum) = self.state.tail_sum(&tail.blob_id, used)
            && let Some(b) = LocalBlob::open(&path, used, sum)
        {
            let data = Arc::new(b);
            self.tail_cache = Some((id_hex, data.clone()));
            return Ok(Some((tail, data)));
        }
        if self.bad_tail.as_ref() == Some(&tail.drive_file_id) {
            return Ok(None);
        }
        // Download only the used frames of the tail.
        let (f0, f1) = self.geometry.frames_covering(0, used.max(1));
        let ct = self
            .progress
            .control
            .unless_stopped(read_if_good(
                &self.backend,
                &self.upload_retry(),
                "download tail",
                &tail.drive_file_id,
                self.geometry.ct_span(f0, f1),
            ))
            .await?;
        let keys = self.keys.clone();
        let g = self.geometry;
        let bid = tail.blob_id;
        let pt = tokio::task::spawn_blocking(move || decrypt_frames(&keys, g, &bid, f0, &ct?))
            .await
            .map_err(|e| Error::Backend(e.to_string()))?;
        let mut pt = match pt {
            Ok(pt) => pt,
            Err(e) => {
                tracing::warn!("the newest blob is damaged or not in storage: {e}");
                self.tail_cache = None;
                self.bad_tail = Some(tail.drive_file_id);
                return Ok(None);
            }
        };
        pt.truncate(used as usize);
        let data = self.store_tail_cache(&tail.blob_id, &pt)?;
        Ok(Some((tail, data)))
    }

    /// The Active Tail and all of its plaintext, to continue it in a new blob. If storage does not
    /// have all of it, there is nothing to continue: a new one begins, and the old one stays as it
    /// is, as a sealed blob without parity.
    async fn take_tail(&mut self) -> Result<Option<(BlobRow, Option<Vec<u8>>)>> {
        // It may have been repaired.
        self.bad_tail = None;
        let mut tries = 0;
        while let Some((row, data)) = self.ensure_tail_cache().await? {
            // With room for the rest of the new blob, so that it is in memory only once.
            let room = self.geometry.capacity() as usize;
            let all = tokio::task::spawn_blocking(move || data.read_all(room).ok())
                .await
                .map_err(|e| Error::Backend(e.to_string()))?;
            match all {
                Some(pt) => return Ok(Some((row, Some(pt)))),
                // Damaged since it was opened: the next round downloads it again.
                None if tries == 0 => tries += 1,
                None => {
                    return Err(Error::Integrity(
                        "this Mac's copy of the Active Tail cannot be read back from the disk"
                            .into(),
                    ));
                }
            }
        }
        Ok(self.catalog.active_tail()?.map(|row| (row, None)))
    }

    fn store_tail_cache(&mut self, blob_id: &[u8; 16], pt: &[u8]) -> Result<Arc<LocalBlob>> {
        // Another program may remove it again before this one has read any of it.
        let file = write_and_open(&self.dir.join("tail.bin"), pt)?;
        self.state.tail = Some(TailState {
            blob_id: hex::encode(blob_id),
            len: pt.len() as u64,
            sha512: hex::encode(sha512(pt)),
        });
        self.save_state()?;
        let data = Arc::new(LocalBlob::written(file, pt));
        self.tail_cache = Some((hex::encode(blob_id), data.clone()));
        Ok(data)
    }

    /// The cached Active Tail's (blob id hex, length, SHA-512 hex), if any.
    pub(crate) fn state_tail(&self) -> Option<(String, u64, String)> {
        self.state
            .tail
            .as_ref()
            .map(|t| (t.blob_id.clone(), t.len, t.sha512.clone()))
    }

    pub(crate) fn clear_tail_cache(&mut self) -> Result<()> {
        let _ = std::fs::remove_file(self.dir.join("tail.bin"));
        self.state.tail = None;
        self.tail_cache = None;
        self.save_state()
    }

    pub(crate) fn set_tail_after_pack(&mut self, out: &PackOutput) -> Result<()> {
        if let Some((idx, pt)) = &out.tail {
            self.store_tail_cache(&out.blobs[*idx].blob_id, pt)?;
        }
        Ok(())
    }

    /// To read every byte from storage, for checks. The copy of the newest blob on this Mac says
    /// nothing about the one on storage.
    fn read_ctx_storage_only(&self) -> Result<ReadCtx> {
        let mut ctx = self.read_ctx(None)?;
        for b in Arc::make_mut(&mut ctx.blobs).values_mut() {
            b.local = None;
        }
        Ok(ctx)
    }

    /// Everything needed to read file data (blob locations, keys, backend), as of now.
    pub fn read_ctx(&self, extra_local: Option<([u8; 16], Arc<LocalBlob>)>) -> Result<ReadCtx> {
        let mut map = HashMap::new();
        for b in self.catalog.blobs()? {
            let mut local = None;
            if let Some((id, data)) = &self.tail_cache
                && *id == hex::encode(b.blob_id)
            {
                local = Some(data.clone());
            }
            if let Some((id, data)) = &extra_local
                && *id == b.blob_id
            {
                local = Some(data.clone());
            }
            map.insert(
                b.blob_id,
                BlobLoc {
                    drive_file_id: b.drive_file_id,
                    seq: b.seq,
                    local,
                },
            );
        }
        Ok(ReadCtx {
            keys: self.keys.clone(),
            geometry: self.geometry,
            backend: self.backend.clone(),
            retry: self.settings.retry,
            concurrency: self.settings.download_concurrency,
            slice_size: self.settings.slice_size,
            blobs: Arc::new(map),
            progress: self.progress.clone(),
        })
    }

    pub(crate) fn read_file_of(&self, node: &NodeRow) -> Result<ReadFile> {
        Ok(ReadFile {
            key: node.node_id as u64,
            size: node.size_bytes,
            sha512: node.sha512.clone(),
            extents: self.catalog.extents_of(node.node_id)?,
        })
    }

    /// Insert packed blobs; the tail (if any) becomes ACTIVE_TAIL. Returns blob ids by index.
    pub(crate) fn insert_packed_blobs(&self, out: &PackOutput) -> Result<Vec<[u8; 16]>> {
        let first_seq = self.catalog.next_blob_seq()?;
        let now = now_unix();
        let cap = self.geometry.capacity();
        let mut ids = Vec::new();
        for (seq, (i, b)) in (first_seq..).zip(out.blobs.iter().enumerate()) {
            let is_tail = out.tail.as_ref().map(|(t, _)| *t == i).unwrap_or(false);
            self.catalog.insert_blob(&BlobRow {
                blob_id: b.blob_id,
                drive_file_id: b.drive_file_id.clone(),
                state: if is_tail {
                    BlobState::ActiveTail
                } else {
                    BlobState::Sealed
                },
                seq,
                total_bytes: self.geometry.blob_size,
                live_bytes: 0,
                dead_bytes: 0,
                padding_bytes: cap - b.used,
                created_at: now,
            })?;
            ids.push(b.blob_id);
        }
        Ok(ids)
    }

    // ================================================================ put

    /// Build the Pre-Flight Diff for copying local `sources` into vault folder `dest_dir`.
    pub fn plan_put(&self, sources: &[PathBuf], dest_dir: &str) -> Result<PutPlan> {
        // Reading the local files can take long. If the vault changes meanwhile, the plan is for
        // the version before that, and is not carried out.
        let version = self.version();
        let spelled = self.catalog.spelled(dest_dir)?;
        let dest_dir = &spelled[..];
        if let Some(n) = self.catalog.resolve(dest_dir)?
            && !n.is_dir()
        {
            return Err(Error::Invalid(format!(
                "{dest_dir} is a file, not a folder"
            )));
        }
        let store = self.backend.local_folder();
        let mut scan = Scan {
            // It has the vault's own folder in it, at `vaults/<id>`.
            own: OwnPlaces::new(self.dir.ancestors().nth(2), store.as_deref()),
            ..Default::default()
        };
        let once = scan.add_sources(sources, dest_dir)?;
        // Parent folders of dest_dir that do not exist yet.
        let mut missing = Vec::new();
        let mut p = dest_dir.to_string();
        while p != "/" && self.catalog.resolve(&p)?.is_none() {
            missing.push(p.clone());
            p = parent_of(&p).0;
        }
        missing.reverse();
        let mut plan = resolve_put(
            &self.catalog,
            version,
            scan,
            format!("copy into {dest_dir}"),
            missing,
            false,
        )?;
        if !once.is_empty() {
            let shown: Vec<String> = once.iter().map(|p| p.display().to_string()).collect();
            plan.changes.notes.push(format!(
                "Chosen twice, or inside a folder that is chosen too, so uploaded once: {}",
                crate::preflight::some_of(&shown, 10)
            ));
        }
        Ok(plan)
    }

    /// Build the Pre-Flight Diff for copying individual local files (or symlinks, or empty
    /// folders) to explicit vault paths, e.g. the Finder mount's staged changes. Missing parent
    /// folders are created.
    pub fn plan_put_files(&self, items: &[(PathBuf, String)], label: &str) -> Result<PutPlan> {
        plan_put_files_in(&self.catalog, self.version(), items, label)
    }

    /// Plan catalog changes and the files that go with them, to be published as one version. The
    /// files are planned against the catalog as it is after `ops`.
    pub fn plan_changes(
        &mut self,
        ops: Vec<CatalogOp>,
        items: &[(PathBuf, String)],
        label: &str,
    ) -> Result<PutPlan> {
        let after = self.catalog_copy()?;
        after.apply_ops(&ops)?;
        let mut plan = plan_put_files_in(&after, self.version(), items, label)?;
        plan.ops = ops;
        Ok(plan)
    }

    /// Execute a confirmed put plan.
    pub async fn execute_put(&mut self, plan: PutPlan) -> Result<PutReport> {
        if plan.changes.is_empty() && plan.ops.is_empty() {
            return Ok(PutReport {
                version: self.version(),
                left_out: plan.changes.left_out,
                ..Default::default()
            });
        }
        let _awake = crate::power::stay_awake();
        let progress = self.progress.clone();
        // Before anything is written. This also waits until storage can be reached.
        self.check_room(plan.upload_bytes()).await?;
        if let Err(e) = progress
            .control
            .unless_stopped_offline(self.begin_write())
            .await
        {
            let _ = self.release().await;
            return Err(e);
        }
        let mut r = self.execute_put_inner(plan).await;
        if r.is_err() && progress.control.is_stopping() {
            // Whatever a stopped upload tripped over, it ended because it was stopped.
            r = Err(Error::Cancelled);
        }
        let rel = self.release().await;
        let rep = r?;
        rel?;
        Ok(rep)
    }

    async fn execute_put_inner(&mut self, plan: PutPlan) -> Result<PutReport> {
        self.check_plan_version(plan.version)?;
        self.progress.reset();
        self.progress.set_phase("uploading");
        let mut file_idx: Vec<usize> = plan
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                matches!(e.kind, EntryKind::File)
                    && matches!(e.action, PutAction::Add | PutAction::Overwrite { .. })
            })
            .map(|(i, _)| i)
            .collect();
        // Directory-grouped packing: all files of one folder are contiguous.
        file_idx.sort_by(|&a, &b| {
            let pa = parent_of(&plan.entries[a].vault_path);
            let pb = parent_of(&plan.entries[b].vault_path);
            (pa.0, pa.1).cmp(&(pb.0, pb.1))
        });
        let total: u64 = file_idx.iter().map(|&i| plan.entries[i].size).sum();
        self.progress
            .total_bytes
            .store(total, std::sync::atomic::Ordering::Relaxed);
        self.progress
            .total_files
            .store(file_idx.len() as u64, std::sync::atomic::Ordering::Relaxed);

        let (old_tail, seed) = if file_idx.is_empty() {
            (None, None)
        } else {
            self.take_tail().await?.unzip()
        };
        let seed = seed.flatten();
        let items: Vec<PackItem> = file_idx
            .iter()
            .map(|&i| PackItem {
                key: i as u64,
                source: PackSource::File {
                    path: plan.entries[i].local.clone(),
                    reviewed: plan.entries[i].reviewed,
                },
            })
            .collect();

        let mut out = if items.is_empty() {
            None
        } else {
            let mut packer = Packer::new(
                self.keys.clone(),
                self.packer_config(),
                self.backend.clone(),
                tokio::runtime::Handle::current(),
                self.progress.clone(),
            );
            packer.set_parity(self.begin_parity(true)?);
            if let Some(plaintext) = seed {
                packer.seed_tail(plaintext);
            }
            Some(
                tokio::task::spawn_blocking(move || -> Result<PackOutput> {
                    if let Err(e) = packer.add_items(items) {
                        packer.abort();
                        return Err(e);
                    }
                    packer.finish()
                })
                .await
                .map_err(|e| Error::Backend(e.to_string()))??,
            )
        };

        let mut left_out = plan.changes.left_out.clone();
        let sent = |o: &PackOutput| -> Vec<String> {
            o.blobs.iter().map(|b| b.drive_file_id.clone()).collect()
        };
        if let Some(o) = out.take_if(|o| !o.left_out.is_empty()) {
            for (key, reason) in &o.left_out {
                left_out.push(LeftOut {
                    path: plan.entries[*key as usize].local.display().to_string(),
                    reason: reason.clone(),
                });
            }
            if plan.strict {
                delete_unfinished(&self.backend, &sent(&o)).await;
                let l = left_out.last().expect("just added");
                return Err(Error::Io(std::io::Error::other(format!(
                    "{}: {}",
                    l.path, l.reason
                ))));
            }
            if o.files.is_empty() {
                // Nothing in these blobs is of use.
                delete_unfinished(&self.backend, &sent(&o)).await;
            } else {
                out = Some(o);
            }
        }
        let other_changes = plan.entries.iter().any(|e| match (&e.action, &e.kind) {
            (PutAction::UpdateMeta { .. }, _) => true,
            (PutAction::Unchanged | PutAction::ExistingDir, _) => false,
            (_, kind) => !matches!(kind, EntryKind::File),
        });
        if out.is_none() && !other_changes && plan.ops.is_empty() {
            return Ok(PutReport {
                version: self.version(),
                left_out,
                ..Default::default()
            });
        }

        // Parity of the stripes the new sealed blobs joined, uploaded under fresh names.
        let ptxn = out.as_mut().and_then(|o| o.parity.take());
        let uploaded = match &ptxn {
            Some(t) if t.any_changes() => match self.upload_parity(t).await {
                Ok(u) => u,
                Err(e) => {
                    if let Some(o) = &out {
                        delete_unfinished(&self.backend, &sent(o)).await;
                    }
                    return Err(e);
                }
            },
            _ => Vec::new(),
        };
        let new_ids: Vec<[u8; 16]> = out
            .as_ref()
            .map(|o| o.blobs.iter().map(|b| b.blob_id).collect())
            .unwrap_or_default();

        // The last chance to pause or stop: from here on the upload only finishes.
        if let Err(e) = self.progress.control.close().await {
            if let Some(o) = &out {
                delete_unfinished(&self.backend, &sent(o)).await;
            }
            self.delete_new_parity(&uploaded).await;
            return Err(e);
        }
        // The upload may have waited for hours. If another Mac took the vault over meanwhile,
        // nothing is recorded here either.
        if let Some(l) = &self.lease
            && let Err(e) = l.confirm().await
        {
            if let Some(o) = &out {
                delete_unfinished(&self.backend, &sent(o)).await;
            }
            self.delete_new_parity(&uploaded).await;
            return Err(e);
        }
        self.progress.set_phase("committing");
        self.txn_begin()?;
        let applied = self
            .catalog
            .apply_ops(&plan.ops)
            .and_then(|_| self.apply_put(&plan, out.as_ref(), old_tail.as_ref()))
            .and_then(|_| match &ptxn {
                Some(t) if t.any_changes() => self.apply_parity(t, &uploaded, &new_ids),
                _ => Ok(HashMap::new()),
            });
        let (version, stripe_ids) =
            match applied.and_then(|ids| self.txn_commit().map(|v| (v, ids))) {
                Ok(v) => v,
                Err(e) => {
                    self.txn_rollback();
                    if let Some(o) = &out {
                        delete_unfinished(&self.backend, &sent(o)).await;
                    }
                    self.delete_new_parity(&uploaded).await;
                    return Err(e);
                }
            };
        if let Some(t) = ptxn {
            self.finish_parity(t, &stripe_ids, &uploaded)?;
        }
        if let Some(o) = &out {
            self.set_tail_after_pack(o)?;
            if o.tail.is_none() && old_tail.is_some() {
                self.clear_tail_cache()?;
            }
        }
        self.progress.set_phase("uploading catalog");
        self.upload_snapshot().await?;
        let (bytes_in, bytes_stored, files, blobs) = out
            .as_ref()
            .map(|o| {
                (
                    o.stats.bytes_in,
                    o.stats.bytes_stored,
                    o.stats.files,
                    o.blobs.len(),
                )
            })
            .unwrap_or_default();
        Ok(PutReport {
            files,
            bytes_in,
            bytes_stored,
            blobs_written: blobs,
            version,
            left_out,
        })
    }

    fn apply_put(
        &mut self,
        plan: &PutPlan,
        out: Option<&PackOutput>,
        old_tail: Option<&BlobRow>,
    ) -> Result<()> {
        let now = now_unix();
        let mut del_stamp: Option<i64> = None;
        let mut blob_ids = Vec::new();
        let mut files: HashMap<u64, &crate::packer::PackedFile> = HashMap::new();
        let mut extents: HashMap<u64, Vec<&crate::packer::PackedExtent>> = HashMap::new();
        if let Some(o) = out {
            blob_ids = self.insert_packed_blobs(o)?;
            match (o.seeded, old_tail) {
                (Some(seeded), Some(t)) => {
                    self.catalog.conn().execute(
                        "UPDATE extents SET blob_id = ?1 WHERE blob_id = ?2",
                        rusqlite::params![&blob_ids[seeded][..], &t.blob_id[..]],
                    )?;
                    (self.catalog).set_blob_state(&t.blob_id, BlobState::PendingGc)?;
                }
                // It could not be continued. Without new blobs, for example when all new files are
                // empty, it stays the tail.
                (None, Some(t)) if !blob_ids.is_empty() => {
                    self.catalog.set_blob_state(&t.blob_id, BlobState::Sealed)?
                }
                _ => {}
            }
            for f in &o.files {
                files.insert(f.key, f);
            }
            for e in &o.extents {
                extents.entry(e.key).or_default().push(e);
            }
        }
        for (i, e) in plan.entries.iter().enumerate() {
            let (parent_path, name) = parent_of(&e.vault_path);
            match (&e.action, &e.kind) {
                (PutAction::CreateDir, _) => {
                    let node = self.catalog.mkdirs(&e.vault_path, e.mtime)?;
                    self.catalog.set_attrs(node, &e.attrs)?;
                    self.catalog
                        .set_meta(node, Some(e.mode & MODE_BITS), Some(e.mtime))?;
                }
                (PutAction::UpdateMeta { node }, _) => {
                    self.catalog.set_attrs(*node, &e.attrs)?;
                    self.catalog
                        .set_meta(*node, Some(e.mode & MODE_BITS), Some(e.mtime))?;
                }
                // Left out: the vault keeps the copy it has, if any.
                (_, EntryKind::File)
                    if !matches!(e.action, PutAction::Unchanged)
                        && !files.contains_key(&(i as u64)) => {}
                (PutAction::Add | PutAction::Overwrite { .. }, kind) => {
                    if let PutAction::Overwrite { old_node } = e.action {
                        let stamp = *del_stamp.get_or_insert(self.catalog.next_deletion_stamp()?);
                        self.catalog.soft_delete(old_node, stamp)?;
                    }
                    let parent = self.catalog.mkdirs(&parent_path, now)?;
                    match kind {
                        EntryKind::File => {
                            // As it was when its contents were read, not when it was planned.
                            let f = files[&(i as u64)];
                            let node = self.catalog.insert_node(
                                parent,
                                &name,
                                NodeType::File,
                                f.size,
                                f.mtime,
                                f.mode,
                                Some(&f.sha512),
                                None,
                            )?;
                            self.catalog.set_attrs(node, &e.attrs)?;
                            for (k, pe) in
                                extents.get(&(i as u64)).into_iter().flatten().enumerate()
                            {
                                self.catalog.insert_extent(&ExtentRow {
                                    node_id: node,
                                    extent_index: k as u32,
                                    blob_id: blob_ids[pe.blob_index],
                                    blob_offset: pe.blob_offset,
                                    compressed_len: pe.stored_len,
                                    uncompressed_len: pe.uncompressed_len,
                                    compression: pe.compression,
                                    file_offset: pe.file_offset,
                                })?;
                            }
                        }
                        EntryKind::Symlink(t) => {
                            self.catalog.insert_node(
                                parent,
                                &name,
                                NodeType::Symlink,
                                0,
                                e.mtime,
                                e.mode,
                                None,
                                Some(t),
                            )?;
                        }
                        EntryKind::Dir => unreachable!(),
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    // ================================================================ delete / restore / rename

    /// Plan to delete `paths` with everything inside them. What is shown and what is deleted come
    /// from one list, in which every file and folder stands once.
    pub fn plan_rm(&self, paths: &[String], recursive: bool) -> Result<RmPlan> {
        let _one_moment = self.catalog.one_moment()?;
        let mut changes = ChangeSet::new("delete");
        let mut nodes = Vec::new();
        let mut seen = HashSet::new();
        for p in paths {
            let n = self.catalog.resolve_required(p)?;
            if n.parent_id.is_none() {
                return Err(Error::Invalid("refusing to delete the vault root".into()));
            }
            if n.is_dir() && !recursive && !self.catalog.children(n.node_id, false)?.is_empty() {
                return Err(Error::Invalid(format!(
                    "{p} is a non-empty folder (use -r)"
                )));
            }
            for (path, node) in self.catalog.subtree(n.node_id, false)? {
                if !seen.insert(node.node_id) {
                    continue; // already in a folder that is deleted, or named twice
                }
                nodes.push(node.node_id);
                if node.is_dir() {
                    changes.dirs_deleted.push(path);
                } else {
                    changes.deleted.push(FileChange {
                        path,
                        size: node.size_bytes,
                        sha512: hex_sha(&node.sha512),
                    });
                }
            }
        }
        Ok(RmPlan {
            version: self.version(),
            nodes,
            changes,
        })
    }

    pub async fn execute_rm(&mut self, plan: RmPlan) -> Result<u64> {
        if plan.nodes.is_empty() {
            return Ok(self.version());
        }
        self.begin_write().await?;
        let r = async {
            self.check_plan_version(plan.version)?;
            self.txn_begin()?;
            let res = self.catalog.next_deletion_stamp().and_then(|ts| {
                plan.nodes
                    .iter()
                    .try_for_each(|&n| self.catalog.soft_delete(n, ts))
            });
            let v = match res.and_then(|_| self.txn_commit()) {
                Ok(v) => v,
                Err(e) => {
                    self.txn_rollback();
                    return Err(e);
                }
            };
            self.upload_snapshot().await?;
            Ok(v)
        }
        .await;
        let rel = self.release().await;
        let v = r?;
        rel?;
        Ok(v)
    }

    /// Deleted items that can still be restored (until `gc` removes them for good), newest first:
    /// each deleted file or folder once, not everything inside a deleted folder.
    pub fn deleted_items(&self, limit: usize) -> Result<Vec<DeletedItem>> {
        let _one_moment = self.catalog.one_moment()?;
        let rows: Vec<(i64, String, u64, i64)> = {
            let mut st = self.catalog.conn().prepare(
                "SELECT n.node_id, n.node_type, n.size_bytes, n.deleted_at FROM nodes n
                 LEFT JOIN nodes p ON p.node_id = n.parent_id
                 WHERE n.deleted_at IS NOT NULL
                   AND (p.node_id IS NULL OR p.deleted_at IS NULL OR p.deleted_at != n.deleted_at)
                 ORDER BY n.deleted_at DESC, n.node_id DESC LIMIT ?1",
            )?;
            let it = st.query_map([limit as i64], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? as u64, r.get(3)?))
            })?;
            it.collect::<rusqlite::Result<Vec<_>>>()?
        };
        let mut out = Vec::with_capacity(rows.len());
        for (node_id, kind, size, at) in rows {
            let folder = kind == NodeType::Dir.as_str();
            let (files, bytes) = if folder {
                let mut f = 0;
                let mut b = 0;
                for (_, n) in self.catalog.subtree(node_id, true)? {
                    if n.node_type == NodeType::File && n.deleted_at == Some(at) {
                        f += 1;
                        b += n.size_bytes;
                    }
                }
                (f, b)
            } else {
                (1, size)
            };
            let restore_first = match self.catalog.deleted_folder_above(node_id)? {
                Some(f) => Some(RestoreFirst {
                    path: self.catalog.path_of(f.node_id)?,
                    id: DeletedId {
                        uid: self.lasting_id(f.node_id)?,
                        deleted_at: f.deleted_at.unwrap_or_default(),
                    },
                }),
                None => None,
            };
            out.push(DeletedItem {
                uid: self.lasting_id(node_id)?,
                path: self.catalog.path_of(node_id)?,
                folder,
                files,
                bytes,
                deleted_at: at,
                restore_first,
            });
        }
        Ok(out)
    }

    /// Change this Mac's passphrase after checking the current one. The new one must meet the
    /// passphrase rule; the key file keeps its Argon2id settings and its Touch ID slot.
    pub fn change_passphrase_checked(&self, current: &[u8], new: &str) -> Result<()> {
        let kf: KeyFile = needed(&self.dir, KEY_FILE)?;
        kf.unwrap(current)?;
        if let Some(m) = crate::passphrase::problem(new) {
            return Err(Error::Invalid(format!(
                "the new passphrase doesn't meet the rule: {m}"
            )));
        }
        self.change_passphrase(new.as_bytes(), kf.kdf)
    }

    fn lasting_id(&self, node_id: i64) -> Result<i64> {
        self.catalog.uid_of(node_id)?.ok_or_else(|| {
            Error::Integrity(format!("item {node_id} of the catalog has no identity"))
        })
    }

    /// Restore the most recently deleted item at `path`. Returns the restored path.
    pub async fn undelete(&mut self, path: &str) -> Result<String> {
        self.edit_now(|v| v.plan_undelete(path)).await
    }

    /// Restore exactly this deleted item, whatever else was deleted at the same path. If its
    /// folder is deleted too, that folder comes first, unless the item goes into the top folder
    /// (`to_top`). Returns the restored path.
    pub async fn restore(&mut self, id: DeletedId, to_top: bool) -> Result<String> {
        self.edit_now(|v| v.plan_restore(id, to_top)).await
    }

    pub async fn mkdir(&mut self, path: &str) -> Result<()> {
        self.edit_now(|v| v.plan_mkdir(path)).await.map(|_| ())
    }

    /// Preview a new folder, with the folders above it that do not exist yet.
    pub fn plan_mkdir(&self, path: &str) -> Result<EditPlan> {
        let _one_moment = self.catalog.one_moment()?;
        if self.catalog.resolve(path)?.is_some() {
            return Err(Error::Exists(path.to_string()));
        }
        let path = format!("/{}", split_path(path)?.join("/"));
        let mut changes = ChangeSet::new("new folder");
        let mut p = path.clone();
        let there = loop {
            match self.catalog.resolve(&p)? {
                Some(n) => break n,
                None => changes.dirs_created.push(p.clone()),
            }
            p = parent_of(&p).0;
        };
        if !there.is_dir() {
            return Err(Error::Exists(format!(
                "{path}: a file is in the way at {p}"
            )));
        }
        changes.dirs_created.reverse();
        Ok(self.edit_plan(changes, Edit::Mkdir { path }))
    }

    /// Preview renaming or moving a file or folder.
    pub fn plan_mv(&self, src: &str, dst: &str) -> Result<EditPlan> {
        let _one_moment = self.catalog.one_moment()?;
        let (node, parent, name) = Self::mv_target(&self.catalog, src, dst)?;
        let mut changes = ChangeSet::new("rename or move");
        changes.renamed.push(Rename {
            from: self.catalog.path_of(node)?,
            to: join_path(&self.catalog.path_of(parent)?, &name),
        });
        Ok(self.edit_plan(changes, Edit::Move { node, parent, name }))
    }

    /// Preview restoring the most recently deleted item at `path`.
    pub fn plan_undelete(&self, path: &str) -> Result<EditPlan> {
        let _one_moment = self.catalog.one_moment()?;
        let (parent_path, name) = parent_of(path);
        let parent = self
            .catalog
            .resolve(&parent_path)?
            .filter(|p| p.is_dir())
            .ok_or_else(|| {
                Error::NotFound(format!(
                    "the folder {parent_path}. If it was deleted too, restore it first"
                ))
            })?;
        use unicode_normalization::UnicodeNormalization;
        let (whole, parts): (String, String) = (name.nfc().collect(), name.nfd().collect());
        let mut found = self.catalog.conn().prepare(
            "SELECT node_id FROM nodes WHERE parent_id = ?1 AND name IN (?2, ?3, ?4)
             AND deleted_at IS NOT NULL ORDER BY deleted_at DESC, node_id DESC LIMIT 1",
        )?;
        let named = rusqlite::params![parent.node_id, name, whole, parts];
        let node = found
            .query_map(named, |r| r.get(0))?
            .next()
            .transpose()?
            .map_or(Ok(None), |id: i64| self.catalog.node(id))?;
        let Some(node) = node else {
            return Err(Error::NotFound(format!(
                "no deleted item at {path} (it may have been purged by GC)"
            )));
        };
        self.plan_bring_back(&node, parent.node_id)
    }

    /// Preview restoring exactly this deleted item (see [`Vault::restore`]).
    pub fn plan_restore(&self, id: DeletedId, to_top: bool) -> Result<EditPlan> {
        let _one_moment = self.catalog.one_moment()?;
        let node = self
            .catalog
            .node_by_uid(id.uid)?
            .filter(|n| n.deleted_at == Some(id.deleted_at));
        let Some(node) = node else {
            return Err(Error::Stale(
                "This item is no longer in Recently Deleted. It was restored or removed for good \
                 meanwhile. Nothing was restored."
                    .into(),
            ));
        };
        let parent = match (to_top, node.parent_id) {
            (true, _) | (_, None) => ROOT_ID,
            (false, Some(p)) => {
                if let Some(f) = self.catalog.deleted_folder_above(node.node_id)? {
                    return Err(Error::Refused(format!(
                        "The folder {} is deleted too. Restore that folder first, or restore {} \
                         into the top folder.",
                        self.catalog.path_of(f.node_id)?,
                        node.name
                    )));
                }
                p
            }
        };
        self.plan_bring_back(&node, parent)
    }

    fn plan_bring_back(&self, node: &NodeRow, parent: i64) -> Result<EditPlan> {
        let stamp = node.deleted_at.unwrap_or_default();
        // Never in the place of something that is there now.
        let mut name = node.name.clone();
        let mut n = 1;
        while self.catalog.child_alike(parent, &name)?.is_some() {
            name = match n {
                1 => with_tail(&node.name, &format!(" (restored {stamp})")),
                n => with_tail(&node.name, &format!(" (restored {stamp}) {n}")),
            };
            n += 1;
        }
        let old = self.catalog.path_of(node.node_id)?;
        let new = join_path(&self.catalog.path_of(parent)?, &name);
        let mut changes = ChangeSet::new("restore");
        for (path, x) in self.catalog.subtree(node.node_id, true)? {
            if x.deleted_at != Some(stamp) {
                continue;
            }
            let path = format!("{new}{}", path.strip_prefix(&old).unwrap_or_default());
            if x.is_dir() {
                changes.dirs_restored.push(path);
            } else {
                changes.restored.push(FileChange {
                    path,
                    size: x.size_bytes,
                    sha512: hex_sha(&x.sha512),
                });
            }
        }
        Ok(self.edit_plan(
            changes,
            Edit::Restore {
                node: node.node_id,
                deleted_at: stamp,
                parent,
                name,
            },
        ))
    }

    fn edit_plan(&self, changes: ChangeSet, edit: Edit) -> EditPlan {
        EditPlan {
            version: self.version(),
            changes,
            edit,
        }
    }

    /// Make a reviewed change to the file list. Returns the path of the new, moved or restored
    /// item.
    pub async fn execute_edit(&mut self, plan: EditPlan) -> Result<String> {
        self.edit_now(|v| {
            v.check_plan_version(plan.version)?;
            Ok(plan)
        })
        .await
    }

    /// Plan a change to the file list once the newest one has arrived and no other Mac can change
    /// it, and make it.
    async fn edit_now(&mut self, plan: impl FnOnce(&Vault) -> Result<EditPlan>) -> Result<String> {
        if let Err(e) = self.begin_write().await {
            let _ = self.release().await;
            return Err(e);
        }
        let r = async {
            let plan = plan(self)?;
            self.txn_begin()?;
            let done = Self::apply_edit(&self.catalog, &plan.edit)
                .and_then(|p| self.txn_commit().map(|_| p));
            match done {
                Ok(p) => {
                    self.upload_snapshot().await?;
                    Ok(p)
                }
                Err(e) => {
                    self.txn_rollback();
                    Err(e)
                }
            }
        }
        .await;
        let rel = self.release().await;
        let p = r?;
        rel?;
        Ok(p)
    }

    fn apply_edit(c: &Catalog, edit: &Edit) -> Result<String> {
        let node = match edit {
            Edit::Mkdir { path } => c.mkdirs(path, now_unix())?,
            Edit::Move { node, parent, name } => {
                c.rename(*node, *parent, name)?;
                *node
            }
            Edit::Restore {
                node,
                deleted_at,
                parent,
                name,
            } => {
                c.rename(*node, *parent, name)?;
                for (_, n) in c.subtree(*node, true)? {
                    if n.deleted_at == Some(*deleted_at) {
                        c.undelete(n.node_id)?;
                    }
                }
                *node
            }
        };
        c.path_of(node)
    }

    /// Apply catalog-only operations (folders, moves, soft deletes) in order, in one commit.
    /// Used by the Finder mount, whose staged renames and deletions can depend on each other
    /// (rename B over a deleted A, move a file out of a folder that is then deleted, swap two
    /// names): detach every moved node first, then delete, then create folders and place the
    /// moved nodes, parents first.
    pub async fn apply_catalog_ops(&mut self, ops: &[CatalogOp]) -> Result<u64> {
        if ops.is_empty() {
            return Ok(self.version());
        }
        let ops = ops.to_vec();
        self.simple_mutation(move |c| c.apply_ops(&ops)).await?;
        Ok(self.version())
    }

    /// Rename or move within the vault (catalog only; no data is rewritten).
    ///
    /// What moves and where to is worked out again after the newest file list has arrived, while
    /// no other Mac can change it. If the same words now mean another file or folder than before,
    /// nothing moves.
    pub async fn mv(&mut self, src: &str, dst: &str) -> Result<String> {
        let meant = Self::mv_target(&self.catalog, src, dst).ok();
        let mut moved = None;
        self.simple_mutation(|c| {
            let now = Self::mv_target(c, src, dst)?;
            if meant.is_some_and(|m| m != now) {
                return Err(Error::Invalid(format!(
                    "the vault changed on another Mac, and {src} or {dst} is something else now. \
                     Nothing was moved; look again"
                )));
            }
            let (node, parent, name) = &now;
            c.rename(*node, *parent, name)?;
            moved = Some(c.path_of(*node)?);
            Ok(())
        })
        .await?;
        moved.ok_or_else(|| Error::Invalid("nothing was moved".into()))
    }

    /// What `mv` means in this file list: the item, its new folder and its new name.
    fn mv_target(c: &Catalog, src: &str, dst: &str) -> Result<(i64, i64, String)> {
        let n = c.resolve_required(src)?;
        if n.parent_id.is_none() {
            return Err(Error::Invalid("cannot move the root".into()));
        }
        let (new_parent, new_name) = match c.resolve(dst)? {
            Some(d) if d.is_dir() => (d.node_id, n.name.clone()),
            Some(_) => return Err(Error::Exists(format!("{dst} already exists"))),
            None => {
                let (pp, nm) = parent_of(dst);
                let p = c.resolve(&pp)?.ok_or_else(|| Error::NotFound(pp.clone()))?;
                if !p.is_dir() {
                    return Err(Error::Invalid(format!("{pp} is not a folder")));
                }
                (p.node_id, nm)
            }
        };
        if c.child_alike(new_parent, &new_name)?.is_some() {
            return Err(Error::Exists(format!(
                "{new_name} already exists in the destination"
            )));
        }
        // Refuse moving a folder into itself.
        let mut cur = Some(new_parent);
        while let Some(id) = cur {
            if id == n.node_id {
                return Err(Error::Invalid("cannot move a folder into itself".into()));
            }
            cur = c.node(id)?.and_then(|x| x.parent_id);
        }
        Ok((n.node_id, new_parent, new_name))
    }

    /// A change to an empty vault's settings, which its recovery kit does not have to wait for.
    pub(crate) async fn settings_change(
        &mut self,
        f: impl FnOnce(&Catalog) -> Result<()>,
    ) -> Result<()> {
        self.setting_up = true;
        let r = self.simple_mutation(f).await;
        self.setting_up = false;
        r
    }

    pub(crate) async fn simple_mutation(
        &mut self,
        f: impl FnOnce(&Catalog) -> Result<()>,
    ) -> Result<()> {
        self.begin_write().await?;
        let r = async {
            self.txn_begin()?;
            if let Err(e) = f(&self.catalog).and_then(|_| self.txn_commit().map(|_| ())) {
                self.txn_rollback();
                return Err(e);
            }
            self.upload_snapshot().await
        }
        .await;
        let rel = self.release().await;
        r?;
        rel
    }

    // ================================================================ read side

    pub fn list(&self, path: &str, include_deleted: bool) -> Result<Vec<NodeRow>> {
        let n = self.catalog.resolve_required(path)?;
        if !n.is_dir() {
            return Ok(vec![n]);
        }
        self.catalog.children(n.node_id, include_deleted)
    }

    /// Download a file or folder to `local_dest` (like `cp -R`), verifying every SHA-512.
    ///
    /// Nothing is written through a symbolic link below the chosen folder, an existing file is
    /// never replaced unless `overwrite`, and a failed download leaves no partial file. A damaged
    /// file in a folder does not stop the others.
    pub async fn get(
        &mut self,
        vault_path: &str,
        local_dest: &Path,
        overwrite: bool,
    ) -> Result<GetReport> {
        self.get_some(vault_path, local_dest, overwrite, &|_| true)
            .await
    }

    /// [`Vault::get`] for a part of what is there. Folders above what is `wanted` have to be
    /// wanted, too.
    pub async fn get_some(
        &mut self,
        vault_path: &str,
        local_dest: &Path,
        overwrite: bool,
        wanted: &(dyn Fn(&NodeRow) -> bool + Sync),
    ) -> Result<GetReport> {
        use crate::safe_write::{DestRoot, Existing};
        let node = self.catalog.resolve_required(vault_path)?;
        // The folder the person chose, and the name of the copy inside it.
        let (base, prefix) = if local_dest.is_dir() {
            if node.parent_id.is_some() {
                (local_dest.to_path_buf(), PathBuf::from(&node.name))
            } else {
                (local_dest.to_path_buf(), PathBuf::new())
            }
        } else {
            let name = local_dest.file_name().ok_or_else(|| {
                Error::Invalid(format!(
                    "{} is not a usable destination",
                    local_dest.display()
                ))
            })?;
            let parent = match local_dest.parent() {
                Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
                _ => PathBuf::from("."),
            };
            (parent, PathBuf::from(name))
        };
        self.ensure_tail_cache().await?;
        let one_moment = self.catalog.one_moment()?;
        let node = self.catalog.resolve_required(vault_path)?;
        let mut version = self.version();
        let mut root = DestRoot::open(&base)?;
        let mut report = GetReport::default();
        let mut targets = HashMap::new();
        let mut files = Vec::new();
        let mut links = Vec::new();
        let mut dirs = Vec::new();
        let catalog_base = self.catalog.path_of(node.node_id)?;
        let mut tree = self.catalog.subtree(node.node_id, false)?;
        tree.retain(|(_, n)| wanted(n));
        let rel_of = |path: &str| -> String {
            path.strip_prefix(&catalog_base)
                .unwrap_or("")
                .trim_start_matches('/')
                .to_string()
        };
        let rels: Vec<String> = tree.iter().map(|(p, _)| rel_of(p)).collect();
        let mut names = RestoreNames::new(root.ignores_case(), rels.iter().map(|r| r.as_str()));
        let mut paths: HashMap<u64, (String, u64)> = HashMap::new();
        for ((path, n), rel) in tree.into_iter().zip(&rels) {
            let dest = prefix.join(names.place(rel));
            // `join("")` leaves a trailing separator; the item itself has none.
            let dest: PathBuf = dest.components().collect();
            let attrs = self.catalog.attrs_of(n.node_id)?;
            match n.node_type {
                NodeType::Dir => {
                    if !dest.as_os_str().is_empty() && root.mkdirs(&dest)? {
                        root.set_dir_attrs(&dest, &attrs)?;
                        // The vault itself is not a folder that someone put there.
                        if n.parent_id.is_some() {
                            dirs.push((dest, n.mode, n.mtime));
                        }
                    }
                    report.dirs += 1;
                }
                NodeType::Symlink => {
                    if !overwrite && root.existing(&dest)?.is_some() {
                        return Err(Error::Exists(base.join(&dest).display().to_string()));
                    }
                    links.push((dest, n.symlink_target.clone().unwrap_or_default()));
                }
                NodeType::File => {
                    match root.existing(&dest)? {
                        Some(Existing::Dir) => {
                            return Err(Error::Exists(format!(
                                "{} is a folder",
                                base.join(&dest).display()
                            )));
                        }
                        Some(_) if !overwrite => {
                            return Err(Error::Exists(format!(
                                "{} (use --force to overwrite)",
                                base.join(&dest).display()
                            )));
                        }
                        _ => {}
                    }
                    report.files += 1;
                    report.bytes += n.size_bytes;
                    paths.insert(n.node_id as u64, (path, n.size_bytes));
                    targets.insert(
                        n.node_id as u64,
                        FileTarget {
                            rel: dest,
                            mode: n.mode,
                            mtime: n.mtime,
                            sha512: n.sha512.clone(),
                            attrs,
                        },
                    );
                    files.push(self.read_file_of(&n)?);
                }
            }
        }
        let mut ctx = self.read_ctx(None)?;
        drop(one_moment);
        report.renamed = std::mem::take(&mut names.renamed);
        crate::safe_write::check_restore_room(&base, report.bytes)?;
        let _awake = crate::power::stay_awake();
        self.progress.reset();
        self.progress.set_phase("downloading");
        self.progress
            .total_bytes
            .store(report.bytes, std::sync::atomic::Ordering::Relaxed);
        self.progress
            .total_files
            .store(report.files, std::sync::atomic::Ordering::Relaxed);
        let mut folders = root.try_clone()?;
        let mut sink = FileSink::new(root, targets, overwrite);
        loop {
            sink = read_files(&ctx, files, sink).await?;
            let mut failed = std::mem::take(&mut sink.failed);
            let sha = |k: &u64| sink.contents_of(*k);
            let m = self.moved(&mut failed, version, sha).await?;
            sink.failed = failed;
            for k in m.deleted {
                let (path, size) = paths.remove(&k).unwrap_or_default();
                let why = "it was changed or deleted in the vault meanwhile".into();
                if k == node.node_id as u64 {
                    return Err(Error::NotFound(format!("{path}: {why}")));
                }
                report.files -= 1;
                report.bytes -= size;
                report.failed.push((path, why));
            }
            (files, version) = (m.files, m.version);
            if files.is_empty() {
                break;
            }
            ctx = self.read_ctx(None)?;
        }
        for (key, damage) in sink.failed {
            if key == node.node_id as u64 {
                return Err(damage.error());
            }
            let (path, size) = paths.remove(&key).unwrap_or_default();
            report.files -= 1;
            report.bytes -= size;
            report.failed.push((path, damage.why));
        }
        report.failed.sort();
        for (dest, target) in links {
            folders.symlink(&dest, std::ffi::OsStr::new(&target), overwrite)?;
        }
        // Permissions and dates of the new folders last, the innermost first: whatever is written
        // into a folder changes its date. Folders that were there before keep theirs.
        for (dest, mode, mtime) in dirs.into_iter().rev() {
            let t = std::time::UNIX_EPOCH + Duration::from_secs(mtime.max(0) as u64);
            if let Err(e) = folders.set_dir_meta(&dest, mode, t) {
                tracing::warn!("{}: {e}", base.join(&dest).display());
            }
        }
        Ok(report)
    }

    /// Read files into memory (tests, small files).
    pub async fn read_to_memory(&mut self, vault_path: &str) -> Result<Vec<u8>> {
        let node = self.catalog.resolve_required(vault_path)?;
        if node.node_type != NodeType::File {
            return Err(Error::Invalid(format!("{vault_path} is not a file")));
        }
        self.ensure_tail_cache().await?;
        let (ctx, rf) = {
            let _one_moment = self.catalog.one_moment()?;
            (self.read_ctx(None)?, self.read_file_of(&node)?)
        };
        let sink = read_files(&ctx, vec![rf], crate::reader::MemSink::default()).await?;
        if !sink.bad.is_empty() {
            return Err(Error::Integrity(format!(
                "SHA-512 mismatch for {vault_path}"
            )));
        }
        Ok(sink
            .files
            .get(&(node.node_id as u64))
            .cloned()
            .unwrap_or_default())
    }

    pub fn status(&self) -> Result<StatusReport> {
        let _one_moment = self.catalog.one_moment()?;
        let (files, file_bytes) = self.catalog.live_file_count()?;
        let (deleted_files, deleted_bytes) = self.catalog.soft_deleted_count()?;
        let blobs = self.catalog.blobs()?;
        let cap = self.geometry.capacity();
        let mut s = StatusReport {
            vault_id: hex::encode(self.vault_id()),
            backend: self.backend.describe(),
            version: self.version(),
            uploaded_version: self.state.uploaded_version,
            files,
            file_bytes,
            deleted_files,
            deleted_bytes,
            blob_size: self.geometry.blob_size,
            capacity: cap,
            ..Default::default()
        };
        for b in &blobs {
            match b.state {
                BlobState::PendingGc => s.blobs_pending_gc += 1,
                BlobState::Sealed => s.blobs_sealed += 1,
                BlobState::ActiveTail => s.tail_used = Some(cap - b.padding_bytes),
            }
            if b.state != BlobState::PendingGc {
                s.drive_bytes += b.total_bytes;
                s.live_bytes += b.live_bytes;
                let r = self.catalog.referenced_bytes(&b.blob_id)?;
                s.referenced_bytes += r;
                s.garbage_bytes += (cap - b.padding_bytes).saturating_sub(r);
            }
        }
        Ok(s)
    }

    /// Integrity audit. Quick mode checks the blob inventory and catalog invariants; full mode
    /// also downloads and SHA-512-verifies every live file.
    pub async fn verify(&mut self, full: bool) -> Result<VerifyReport> {
        let _awake = crate::power::stay_awake();
        let mut rep = VerifyReport::default();
        loop {
            let there = self.list_stored(true).await?;
            if self.verify_list(&there, &mut rep)? {
                break;
            }
        }
        rep.control_problems = self
            .check_control_files()
            .await?
            .iter()
            .map(|p| p.to_string())
            .collect();
        if full {
            self.verify_files(&mut rep).await?;
        }
        Ok(rep)
    }

    /// The part of [`Vault::verify`] that needs only the file list and a listing of storage. False
    /// if the vault has changed since that listing, which says nothing about what is new.
    fn verify_list(&self, there: &Stored, rep: &mut VerifyReport) -> Result<bool> {
        let _one_moment = self.catalog.one_moment()?;
        if there.version != Some(self.version()) {
            return Ok(false);
        }
        let names = self.keys.names();
        let size = self.geometry.blob_size;
        let blobs = self.catalog.blobs()?;
        let cap = self.geometry.capacity();
        // By their ids: that is how they are read.
        for b in &blobs {
            if b.state == BlobState::PendingGc || there.is_newer(&b.drive_file_id) {
                continue;
            }
            rep.blobs_checked += 1;
            let name = crate::format::blob_name(&b.blob_id);
            match there.size_of(&b.drive_file_id) {
                None => rep.missing_blobs.push(name),
                Some(n) if n != size => rep.wrong_size_blobs.push(name),
                _ => {}
            }
        }
        let known: HashSet<[u8; 16]> = blobs.iter().map(|b| b.blob_id).collect();
        rep.orphan_blobs = (there.objects.iter())
            .filter(|o| match names.decode(&o.name) {
                Some(ObjectName::Blob(id)) => {
                    !known.contains(&id) && o.size == size && !there.was_known(&o.id)
                }
                _ => false,
            })
            .map(|o| o.name.clone())
            .collect();
        // Catalog invariants.
        let by_id: HashMap<[u8; 16], &BlobRow> = blobs.iter().map(|b| (b.blob_id, b)).collect();
        let mut st = self.catalog.conn().prepare(
            "SELECT e.node_id, e.blob_id, e.blob_offset, e.compressed_len FROM extents e",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)? as u64,
                r.get::<_, i64>(3)? as u64,
            ))
        })?;
        for row in rows {
            let (node, blob, off, len) = row?;
            let bid: [u8; 16] = blob.as_slice().try_into().unwrap_or([0; 16]);
            match by_id.get(&bid) {
                None => rep.catalog_errors.push(format!(
                    "node {node} points at unknown blob {}",
                    hex::encode(bid)
                )),
                Some(b) if b.state == BlobState::PendingGc => rep
                    .catalog_errors
                    .push(format!("node {node} points at a blob queued for deletion")),
                Some(b) if off + len > cap - b.padding_bytes => rep.catalog_errors.push(format!(
                    "node {node} extent runs past the written part of its blob"
                )),
                _ => {}
            }
        }
        drop(st);
        // Parity: every object the catalog records is there at full size, and the stripes are
        // consistent. (Contents are compared by `locktight check`, which downloads them.)
        for r in self.catalog.all_parity()? {
            if !there.has(&r.drive_file_id, size) {
                rep.missing_parity.push(format!(
                    "parity {} of group {}",
                    r.idx.letter(),
                    r.stripe_id
                ));
            }
        }
        rep.parity_errors = self.parity_bookkeeping_errors()?;
        rep.unprotected_sealed = self.catalog.unprotected_sealed()?.len() as u64;
        Ok(true)
    }

    /// Download every live file and compare it with its SHA-512.
    async fn verify_files(&mut self, rep: &mut VerifyReport) -> Result<()> {
        let mut paths = HashMap::new();
        let mut files = Vec::new();
        let (mut version, mut ctx) = {
            let _one_moment = self.catalog.one_moment()?;
            for (path, n) in self.catalog.subtree(ROOT_ID, false)? {
                if n.node_type == NodeType::File {
                    paths.insert(n.node_id as u64, (path, n.sha512.clone()));
                    files.push(self.read_file_of(&n)?);
                }
            }
            (self.version(), self.read_ctx_storage_only()?)
        };
        let mut sink = crate::reader::VerifySink::default();
        loop {
            sink = read_files(&ctx, files, sink).await?;
            let sha = |k: &u64| paths[k].1.clone();
            // What was deleted for good meanwhile is not looked for any more.
            let m = self.moved(&mut sink.unreadable, version, sha).await?;
            (files, version) = (m.files, m.version);
            if files.is_empty() {
                break;
            }
            ctx = self.read_ctx_storage_only()?;
        }
        rep.files_verified = sink.ok.len() as u64;
        rep.files_corrupt = sink.bad.iter().map(|k| paths[k].0.clone()).collect();
        rep.files_corrupt.extend(
            sink.unreadable
                .iter()
                .map(|(k, d)| format!("{} (unreadable: {})", paths[k].0, d.why)),
        );
        rep.files_corrupt.extend(
            sink.unhashed
                .iter()
                .map(|k| format!("{} (no hash recorded)", paths[k].0)),
        );
        Ok(())
    }

    /// Another program or Mac can move the data of files while they are read, and delete the blobs
    /// it was in. If the vault is not at `version` any more, this takes the files that failed for
    /// that reason out of `failed`, and says where their contents (`sha`) are now.
    async fn moved(
        &mut self,
        failed: &mut Vec<(u64, crate::reader::Damage)>,
        version: u64,
        sha: impl Fn(&u64) -> Option<Vec<u8>>,
    ) -> Result<Moved> {
        let mut m = Moved {
            version,
            ..Default::default()
        };
        if !failed.iter().any(|(_, d)| d.gone) {
            return Ok(m);
        }
        if self.version() == version {
            self.look_for_newer_list().await?;
        }
        let _one_moment = self.catalog.one_moment()?;
        m.version = self.version();
        if m.version != version {
            let (gone, lost) = std::mem::take(failed)
                .into_iter()
                .partition(|(_, d)| d.gone);
            *failed = lost;
            for (k, _) in gone {
                let n = self.catalog.node(k as i64)?;
                match n.filter(|n| n.sha512.is_some() && n.sha512 == sha(&k)) {
                    Some(n) => m.files.push(self.read_file_of(&n)?),
                    None => m.deleted.push(k),
                }
            }
        }
        Ok(m)
    }
}

/// What became of files whose data was not where it had been ([`Vault::moved`]).
#[derive(Default)]
struct Moved {
    /// Where the data is now.
    files: Vec<ReadFile>,
    /// The vault does not have these any more.
    deleted: Vec<u64>,
    version: u64,
}

/// [`Vault::plan_put_files`] against any catalog (the Finder mount uses a simulated one to show
/// an exact Pre-Flight Diff before committing).
pub fn plan_put_files_in(
    catalog: &Catalog,
    version: u64,
    items: &[(PathBuf, String)],
    label: &str,
) -> Result<PutPlan> {
    let mut scan = Scan::default();
    let mut missing: Vec<String> = Vec::new();
    for (local, vault_path) in items {
        let name = parent_of(vault_path).1;
        let md = std::fs::symlink_metadata(local).map_err(|e| {
            Error::Io(std::io::Error::new(
                e.kind(),
                format!("{}: {e}", local.display()),
            ))
        })?;
        if is_macos_clutter(&name) {
            scan.skip(vault_path.clone(), md.is_dir(), HELPER);
            continue;
        }
        if !scan.add_item(local, &md, vault_path)? {
            continue;
        }
        let mut p = parent_of(vault_path).0;
        while p != "/" && catalog.resolve(&p)?.is_none() && !items.iter().any(|(_, v)| *v == p) {
            if !missing.contains(&p) {
                missing.push(p.clone());
            }
            p = parent_of(&p).0;
        }
    }
    missing.sort();
    resolve_put(catalog, version, scan, label.to_string(), missing, true)
}

fn resolve_put(
    catalog: &Catalog,
    version: u64,
    scan: Scan,
    label: String,
    missing_dirs: Vec<String>,
    strict: bool,
) -> Result<PutPlan> {
    let mut changes = ChangeSet::new(label);
    changes.dirs_created.extend(missing_dirs);
    changes.left_out = scan.left_out;
    changes.skipped = scan.skipped;
    let mut found = one_place_each(scan.entries, strict)?;
    if !strict {
        as_the_vault_spells(catalog, &mut found)?;
    }
    let mut entries = Vec::with_capacity(found.len());
    // Same contents: note what else differs, if anything.
    let details = |e: &PutEntry, n: &NodeRow, changes: &mut ChangeSet| -> Result<bool> {
        let attrs = catalog.attrs_of(n.node_id)? != e.attrs;
        if attrs {
            changes.attrs_changed.push(e.vault_path.clone());
        }
        let (old_mode, new_mode) = (n.mode & MODE_BITS, e.mode & MODE_BITS);
        let meta = (old_mode, n.mtime) != (new_mode, e.mtime);
        if meta {
            changes.meta_changed.push(MetaChange {
                path: e.vault_path.clone(),
                folder: n.is_dir(),
                old_mode,
                new_mode,
                old_mtime: n.mtime,
                new_mtime: e.mtime,
            });
        }
        Ok(attrs || meta)
    };
    for mut e in found {
        let existing = catalog.resolve(&e.vault_path)?;
        let old_size = existing.as_ref().map_or(0, |n| n.size_bytes);
        e.action = match (&e.kind, existing) {
            (EntryKind::Dir, None) => PutAction::CreateDir,
            (EntryKind::Dir, Some(n)) if n.is_dir() => {
                if details(&e, &n, &mut changes)? {
                    PutAction::UpdateMeta { node: n.node_id }
                } else {
                    PutAction::ExistingDir
                }
            }
            (_, None) => PutAction::Add,
            (EntryKind::Dir, Some(_))
            | (
                _,
                Some(NodeRow {
                    node_type: NodeType::Dir,
                    ..
                }),
            ) => {
                return Err(Error::Exists(format!(
                    "{} exists with a different type (file vs folder); remove it first",
                    e.vault_path
                )));
            }
            (EntryKind::Symlink(t), Some(n)) => {
                if n.symlink_target.as_deref() == Some(t.as_str()) {
                    PutAction::Unchanged
                } else {
                    PutAction::Overwrite {
                        old_node: n.node_id,
                    }
                }
            }
            (EntryKind::File, Some(n)) => {
                let new_sha = match sha512_file(&e.local) {
                    Ok(h) => h,
                    Err(err) if !strict => {
                        changes.left_out.push(left_out(&e.local, &err));
                        continue;
                    }
                    Err(err) => return Err(err),
                };
                if let Some(r) = &mut e.reviewed {
                    r.sha512 = Some(new_sha);
                }
                if n.size_bytes == e.size && n.sha512.as_deref() == Some(&new_sha[..]) {
                    if details(&e, &n, &mut changes)? {
                        PutAction::UpdateMeta { node: n.node_id }
                    } else {
                        PutAction::Unchanged
                    }
                } else {
                    changes.overwritten.push(Overwrite {
                        path: e.vault_path.clone(),
                        old_size: n.size_bytes,
                        new_size: e.size,
                        old_sha512: hex_sha(&n.sha512),
                        new_sha512: Some(hex::encode(new_sha)),
                    });
                    PutAction::Overwrite {
                        old_node: n.node_id,
                    }
                }
            }
        };
        match (&e.action, &e.kind) {
            (PutAction::CreateDir, _) => changes.dirs_created.push(e.vault_path.clone()),
            (PutAction::Add, _) => changes.added.push(FileChange {
                path: e.vault_path.clone(),
                size: e.size,
                sha512: None,
            }),
            (PutAction::Overwrite { .. }, EntryKind::Symlink(_)) => {
                changes.overwritten.push(Overwrite {
                    path: e.vault_path.clone(),
                    old_size,
                    new_size: 0,
                    old_sha512: None,
                    new_sha512: None,
                });
            }
            (PutAction::Unchanged, _) => changes.unchanged.push(e.vault_path.clone()),
            _ => {}
        }
        entries.push(e);
    }
    if scan.large_attrs > 0 {
        changes.notes.push(format!(
            "{} item(s) have a custom icon or other extra information over {}, which is not \
             kept; the files themselves are",
            scan.large_attrs,
            crate::preflight::fmt_bytes(crate::attrs::MAX_PER_ITEM as u64)
        ));
    }
    Ok(PutPlan {
        version,
        entries,
        changes,
        strict,
        ops: Vec::new(),
    })
}

/// Give everything the name that the vault has for it already, where only the spelling of accents
/// differs. Otherwise the vault would get a second item that looks the same.
fn as_the_vault_spells(catalog: &Catalog, entries: &mut [PutEntry]) -> Result<()> {
    let given: HashSet<String> = entries.iter().map(|e| e.vault_path.clone()).collect();
    // Folders of this upload that the vault spells in another way.
    let mut folders: HashMap<String, String> = HashMap::new();
    for e in entries {
        let (folder, name) = parent_of(&e.vault_path);
        let there = folders.get(&folder).unwrap_or(&folder);
        let mut path = join_path(there, &name);
        if !name.is_ascii()
            && let Some(d) = catalog.resolve(there)?
            && let Some(n) = catalog.child_alike(d.node_id, &name)?
            && n.name != name
            // A disk that tells the two apart can have both, and then both go up.
            && !given.contains(&join_path(&folder, &n.name))
        {
            path = join_path(there, &n.name);
        }
        if path != e.vault_path {
            let was = std::mem::replace(&mut e.vault_path, path.clone());
            if matches!(e.kind, EntryKind::Dir) {
                folders.insert(was, path);
            }
        }
    }
    Ok(())
}

/// Refuse an upload in which two different things would get one place in the vault, before any of
/// it is sent. Folders with one name become one folder, as `cp -R` does it.
///
/// Names that differ only in capital letters stay apart, as everywhere in a vault. Names that
/// differ only in how their accents are written look the same, and a Mac keeps only one of them in
/// a folder, so they count as one, unless they lie side by side on a disk that tells them apart.
/// The files of a Finder change (`strict`) have the names that the mount gave them.
fn one_place_each(entries: Vec<PutEntry>, strict: bool) -> Result<Vec<PutEntry>> {
    use unicode_normalization::UnicodeNormalization;
    let mut out: Vec<PutEntry> = Vec::with_capacity(entries.len());
    let mut places: HashMap<(String, String), Vec<usize>> = HashMap::new();
    let mut clashes: Vec<(usize, Vec<PathBuf>)> = Vec::new();
    'next: for e in entries {
        let (folder, name) = parent_of(&e.vault_path);
        let name = if strict { name } else { name.nfc().collect() };
        let taken = places.entry((folder, name)).or_default();
        for &i in taken.iter() {
            let first = &out[i];
            let one_place = first.vault_path == e.vault_path;
            let both_folders = matches!((&first.kind, &e.kind), (EntryKind::Dir, EntryKind::Dir));
            if one_place && (both_folders || first.local == e.local) {
                continue 'next;
            }
            if one_place || first.local.parent() != e.local.parent() {
                match clashes.iter_mut().find(|(f, _)| *f == i) {
                    Some((_, others)) => others.push(e.local),
                    None => clashes.push((i, vec![e.local])),
                }
                continue 'next;
            }
        }
        taken.push(out.len());
        out.push(e);
    }
    if clashes.is_empty() {
        return Ok(out);
    }
    let lines: Vec<String> = clashes
        .iter()
        .map(|(i, others)| {
            let locals: Vec<String> = std::iter::once(&out[*i].local)
                .chain(others)
                .map(|p| p.display().to_string())
                .collect();
            format!("{} from {}", out[*i].vault_path, locals.join(" and "))
        })
        .collect();
    let more = match lines.len() {
        n if n > 10 => format!("\nand {} more", n - 10),
        _ => String::new(),
    };
    Err(Error::Refused(format!(
        "Nothing was uploaded, because different files or folders would get the same place in the \
         vault. Rename them, or upload them into different folders:\n{}{more}",
        lines[..lines.len().min(10)].join("\n")
    )))
}

/// Something chosen for an upload, and where it is on the disk.
struct Source<'a> {
    path: &'a Path,
    name: String,
    md: std::fs::Metadata,
    /// Its own path without links on the way, and the folders that it lies in, the closest first.
    real: PathBuf,
    within: Vec<(PathBuf, FileId)>,
}

/// Device and number of a file: the same for one file however its path is written.
pub(crate) type FileId = (u64, u64);

pub(crate) fn file_id(md: &std::fs::Metadata) -> FileId {
    (md.dev(), md.ino())
}

impl<'a> Source<'a> {
    fn new(path: &'a Path) -> Result<Source<'a>> {
        let md = std::fs::symlink_metadata(path).map_err(|e| {
            Error::Io(std::io::Error::new(
                e.kind(),
                format!("{}: {e}", path.display()),
            ))
        })?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| Error::Invalid(format!("cannot copy {}", path.display())))?
            .to_string();
        // A link is uploaded as a link, so it is not followed here either.
        let real = if md.is_symlink() {
            let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
            std::fs::canonicalize(parent.unwrap_or(Path::new("."))).map(|p| p.join(&name))
        } else {
            std::fs::canonicalize(path)
        }
        .unwrap_or_default();
        let within = real
            .ancestors()
            .skip(1)
            .filter_map(|a| {
                let md = std::fs::symlink_metadata(a).ok()?;
                Some((a.to_path_buf(), file_id(&md)))
            })
            .collect();
        Ok(Source {
            path,
            name,
            md,
            real,
            within,
        })
    }

    /// Whether both are one file or folder. Two hard links to one file are two files.
    fn same(&self, other: &Source) -> bool {
        let folder = |s: &Source| s.within.first().map(|(_, id)| *id);
        if file_id(&self.md) != file_id(&other.md) {
            return false;
        }
        if self.md.is_dir() || self.real == other.real {
            return true;
        }
        if folder(self).is_none() || folder(self) != folder(other) {
            return false;
        }
        // One folder, two spellings: one file on a disk that ignores capital letters.
        let names = std::fs::read_dir(&self.within[0].0).map(|rd| {
            use std::os::unix::fs::DirEntryExt;
            rd.filter_map(|e| e.ok())
                .filter(|e| e.ino() == self.md.ino())
                .count()
        });
        names.is_ok_and(|n| n < 2)
    }

    /// Where a walk through the folder `other` comes across this one.
    fn path_inside(&self, other: &Source) -> Option<PathBuf> {
        if !other.md.is_dir() {
            return None;
        }
        let id = file_id(&other.md);
        let (above, _) = self.within.iter().find(|(_, i)| *i == id)?;
        Some(other.path.join(self.real.strip_prefix(above).ok()?))
    }
}

/// Why an upload passes something over.
const HELPER: &str = "macOS keeps its own notes under names like this";
const NO_FILE: &str = "it is not a file, a folder or a link";
const NO_NAME: &str = "its name is not readable text";

/// What an upload found on this Mac.
#[derive(Default)]
struct Scan {
    /// What it passes over, and where that is.
    own: OwnPlaces,
    open: Vec<PathBuf>,
    entries: Vec<PutEntry>,
    /// Passed over because of their name or kind.
    skipped: Vec<Skipped>,
    /// Files and folders that cannot be read.
    left_out: Vec<LeftOut>,
    /// Items with attributes too large to keep.
    large_attrs: u64,
}

fn left_out(local: &Path, e: &dyn std::fmt::Display) -> LeftOut {
    LeftOut {
        path: local.display().to_string(),
        reason: e.to_string(),
    }
}

impl Scan {
    fn skip(&mut self, path: String, folder: bool, reason: &str) {
        self.skipped.push(Skipped {
            path,
            folder,
            reason: reason.into(),
        });
    }

    /// Add everything that was chosen. What is chosen twice, by itself or with a folder around it,
    /// is added once; returns those paths.
    fn add_sources(&mut self, chosen: &[PathBuf], dest_dir: &str) -> Result<Vec<PathBuf>> {
        let mut sources: Vec<Source> = Vec::with_capacity(chosen.len());
        let mut once = Vec::new();
        for path in chosen {
            let s = Source::new(path)?;
            if sources.iter().any(|o| o.same(&s)) {
                once.push(path.clone());
            } else {
                sources.push(s);
            }
        }
        // Folders before what lies inside them.
        let (inner, outer): (Vec<&Source>, Vec<&Source>) = sources
            .iter()
            .partition(|s| sources.iter().any(|o| s.path_inside(o).is_some()));
        self.open = outer
            .iter()
            .flat_map(|s| self.own.open_in(s.path))
            .collect();
        for s in &outer {
            self.walk(s.path, &s.md, &join_path(dest_dir, &s.name));
        }
        for s in inner {
            // It may lie in a folder that was passed over or that cannot be read.
            let reached = outer.iter().any(|o| {
                s.path_inside(o)
                    .is_some_and(|p| self.has(&p, &file_id(&s.md)))
            });
            if reached {
                once.push(s.path.to_path_buf());
            } else {
                self.walk(s.path, &s.md, &join_path(dest_dir, &s.name));
            }
        }
        Ok(once)
    }

    /// Whether the walk came across this item, whatever became of it.
    fn has(&self, local: &Path, id: &FileId) -> bool {
        let shown = local.display().to_string();
        self.entries.iter().any(|e| e.local == local)
            || self.left_out.iter().any(|l| l.path == shown)
            || self.skipped.iter().any(|s| s.path == shown)
            // The disk may spell the path in another way.
            || self.entries.iter().any(|e| {
                e.local.file_name().map(|n| n.to_ascii_lowercase())
                    == local.file_name().map(|n| n.to_ascii_lowercase())
                    && std::fs::symlink_metadata(&e.local).is_ok_and(|m| file_id(&m) == *id)
            })
    }

    /// Add one file, link or folder (not what is inside it). False if it is a special file.
    fn add_item(&mut self, src: &Path, md: &std::fs::Metadata, vault_path: &str) -> Result<bool> {
        let ft = md.file_type();
        let kind = if ft.is_symlink() {
            EntryKind::Symlink(std::fs::read_link(src)?.to_string_lossy().to_string())
        } else if ft.is_file() {
            EntryKind::File
        } else if ft.is_dir() {
            EntryKind::Dir
        } else {
            self.skip(src.display().to_string(), false, NO_FILE);
            return Ok(false);
        };
        let found = if ft.is_symlink() {
            Default::default()
        } else {
            Attrs::read(src)
        };
        self.large_attrs += u64::from(found.too_large);
        self.entries.push(PutEntry {
            vault_path: vault_path.to_string(),
            local: src.to_path_buf(),
            size: if ft.is_file() { md.len() } else { 0 },
            kind,
            mtime: mtime_of(md),
            mode: md.mode(),
            attrs: found.attrs,
            action: PutAction::Add,
            reviewed: ft.is_file().then(|| crate::stable::Reviewed {
                stamp: md.into(),
                sha512: None,
            }),
        });
        Ok(true)
    }

    /// Add `src` and everything below it. What cannot be read is listed, and the rest goes on.
    fn walk(&mut self, src: &Path, md: &std::fs::Metadata, vault_path: &str) {
        let name = src.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if is_macos_clutter(name) {
            self.skip(src.display().to_string(), md.is_dir(), HELPER);
            return;
        }
        if md.is_dir() {
            let id = Some(DirId::from(md));
            for (own, why) in [
                (self.own.store, own_places::STORE),
                (self.own.work, own_places::WORK),
            ] {
                if id == own {
                    self.skip(src.display().to_string(), true, why);
                    return;
                }
            }
        }
        let mut kids = Vec::new();
        let readable = if md.is_dir() {
            std::fs::read_dir(src)
                .and_then(|rd| rd.collect::<std::io::Result<Vec<_>>>())
                .map(|v| kids = v)
        } else if md.is_file() {
            std::fs::File::open(src).map(|_| ())
        } else {
            Ok(())
        };
        if let Err(e) = readable {
            self.left_out.push(left_out(src, &e));
            return;
        }
        if let Err(e) = self.add_item(src, md, vault_path) {
            self.left_out.push(left_out(src, &e));
            return;
        }
        kids.sort_by_key(|e| e.file_name());
        for k in kids {
            let kname = k.file_name();
            let Some(kname) = kname.to_str() else {
                let folder = k.file_type().is_ok_and(|t| t.is_dir());
                self.skip(k.path().display().to_string(), folder, NO_NAME);
                continue;
            };
            if self.open.contains(&k.path()) {
                self.skip(k.path().display().to_string(), true, own_places::OPEN);
                continue;
            }
            match std::fs::symlink_metadata(k.path()) {
                Ok(kmd) => self.walk(&k.path(), &kmd, &join_path(vault_path, kname)),
                Err(e) => self.left_out.push(left_out(&k.path(), &e)),
            }
        }
    }
}

/// One file in the LockTight folder as the provider sees it, and what it is responsible for.
#[derive(Clone, Debug, Serialize)]
pub struct InspectEntry {
    pub name: String,
    pub size: u64,
    /// False for a file this vault's keys can't name (another vault's, a backup's, the user's).
    pub ours: bool,
    /// blob, tail, parity, catalog, lease, config, recovery, orphan, stray, queued or other.
    pub kind: &'static str,
    /// A short label ("blob (group 1, slot 3)").
    pub what: String,
    /// What the file is responsible for, in a sentence or two.
    pub role: String,
    /// Paths of (up to 50) files with data in this blob.
    pub files: Vec<String>,
    /// How many files have data in this blob, and how many deleted (restorable) ones.
    pub file_count: u64,
    pub deleted_count: u64,
    /// Bytes in this blob that live files use.
    pub live_bytes: Option<u64>,
    /// For a parity file: the blobs it protects. For a blob: the parity files that protect it.
    pub protects: Vec<String>,
    pub group: Option<i64>,
}

/// "1 blob", "3 blobs".
fn count(n: u64, thing: &str) -> String {
    if n == 1 {
        format!("1 {thing}")
    } else {
        format!("{n} {thing}s")
    }
}

/// "12 files, 180.20 MiB in use of 256.00 MiB (70% full)."
fn holds_text(files: u64, deleted: u64, live: u64, total: u64) -> String {
    let pct = if total > 0 {
        (live as f64 / total as f64 * 100.0).round() as u64
    } else {
        0
    };
    let mut t = match files {
        0 => "no current files".to_string(),
        n => count(n, "file"),
    };
    if deleted > 0 {
        t += &format!(
            " and {} you can still restore",
            count(deleted, "deleted file")
        );
    }
    format!(
        "{t}, {} in use of {} ({pct}% full).",
        crate::preflight::fmt_bytes(live),
        crate::preflight::fmt_bytes(total)
    )
}
