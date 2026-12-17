//! The vault engine: lifecycle (create / unlock / recover), catalog sync and the commit protocol,
//! and the everyday file operations. GC and defrag live in `maintenance.rs`.
//!
//! Commit protocol (crash-safe at every step):
//! 1. Pack and upload new blobs (orphans if we crash here; swept by `gc`).
//! 2. One SQLite transaction: new nodes/extents/blobs, superseded blobs -> PENDING_GC,
//!    `snapshot_version += 1`.
//! 3. Upload the encrypted, signed snapshot (re-attempted on next start if we crash first).
//! 4. Delete PENDING_GC blobs and old snapshots from the backend.

use crate::backend::{DynBackend, ObjectKind, RetryPolicy, VAULT_CONFIG_NAME, catalog_name, parse_catalog_name, retry};
use crate::catalog::*;
use crate::consts::*;
use crate::crypto::{KdfParams, RecoverySeed, SecretKey32, VaultKeys, random_array, sha512};
use crate::error::{Error, Result};
use crate::format::{Geometry, decrypt_frames};
use crate::home::{Home, write_atomic};
use crate::lease::Lease;
use crate::packer::{PackItem, PackOutput, PackSource, Packer, PackerConfig};
use crate::preflight::{ChangeSet, FileChange, Overwrite};
use crate::progress::Progress;
use crate::reader::{BlobLoc, FileSink, FileTarget, ReadCtx, ReadFile, VerifySink, read_files};
use crate::snapshot::{decode_snapshot, encode_snapshot};
use crate::vaultfile::{KeyFile, VaultConfig};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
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
            upload_concurrency: 3,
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
struct LocalState {
    uploaded_version: u64,
    high_water: u64,
    tail: Option<TailState>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct TailState {
    blob_id: String,
    len: u64,
    sha512: String,
}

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
    state: LocalState,
    tail_cache: Option<(String, Arc<Vec<u8>>)>,
    lease: Option<Lease>,
    in_txn: bool,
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
    Overwrite { old_node: i64 },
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
    pub action: PutAction,
}

#[derive(Clone, Debug)]
pub struct PutPlan {
    pub version: u64,
    pub entries: Vec<PutEntry>,
    pub changes: ChangeSet,
}

#[derive(Clone, Debug, Default)]
pub struct PutReport {
    pub files: u64,
    pub bytes_in: u64,
    pub bytes_stored: u64,
    pub blobs_written: usize,
    pub version: u64,
}

#[derive(Clone, Debug)]
pub struct RmPlan {
    pub version: u64,
    pub nodes: Vec<i64>,
    pub changes: ChangeSet,
}

#[derive(Clone, Debug, Default)]
pub struct GetReport {
    pub files: u64,
    pub bytes: u64,
    pub dirs: u64,
}

#[derive(Clone, Debug, Default)]
pub struct VerifyReport {
    pub blobs_checked: usize,
    pub missing_blobs: Vec<String>,
    pub wrong_size_blobs: Vec<String>,
    pub orphan_blobs: Vec<String>,
    pub catalog_errors: Vec<String>,
    pub files_verified: u64,
    pub files_corrupt: Vec<String>,
}

impl VerifyReport {
    pub fn is_clean(&self) -> bool {
        self.missing_blobs.is_empty()
            && self.wrong_size_blobs.is_empty()
            && self.catalog_errors.is_empty()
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

pub fn new_vault_id() -> [u8; 16] {
    random_array()
}

fn mtime_of(md: &std::fs::Metadata) -> i64 {
    md.mtime()
}

pub(crate) fn hex_sha(v: &Option<Vec<u8>>) -> Option<String> {
    v.as_ref().map(hex::encode)
}

fn sha512_file(path: &Path) -> Result<[u8; 64]> {
    use sha2::{Digest, Sha512};
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha512::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().into())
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
        if dir.join("keyfile.json").exists() {
            return Err(Error::Exists(format!("a local vault {} already exists", hex::encode(vault_id))));
        }
        backend.prepare().await?;
        if backend.get_named(ObjectKind::VaultConfig, VAULT_CONFIG_NAME).await?.is_some() {
            return Err(Error::Exists("the backend already holds a vault with this id".into()));
        }
        let keys = VaultKeys::new(SecretKey32::random(), vault_id);
        let seed = RecoverySeed::generate();
        let created = now_unix();
        let config = VaultConfig::new(&keys, geometry, &seed.kem_secret().public(), created)?;
        let cfg_bytes = serde_json::to_vec_pretty(&config)?;
        std::fs::create_dir_all(&dir)?;
        write_atomic(&dir.join("keyfile.json"), &serde_json::to_vec_pretty(&KeyFile::wrap(&keys, passphrase, kdf)?)?)?;
        write_atomic(&dir.join("vault.json"), &cfg_bytes)?;
        retry(&settings.retry, "upload vault.json", || {
            backend.put_named(ObjectKind::VaultConfig, VAULT_CONFIG_NAME, Bytes::from(cfg_bytes.clone()))
        })
        .await?;
        let catalog = Catalog::open(&dir.join("catalog.db"))?;
        catalog.meta_set("vault_id", &hex::encode(vault_id))?;
        catalog.meta_set("snapshot_version", "0")?;
        let mut v = Vault::assemble(home, dir, config, keys, catalog, backend, settings)?;
        v.acquire_lease().await?;
        v.txn_begin()?;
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
        let dir = home.vault_dir(&vault_id);
        let kf: KeyFile = serde_json::from_slice(
            &std::fs::read(dir.join("keyfile.json"))
                .map_err(|_| Error::NotFound(format!("no key file for vault {}", hex::encode(vault_id))))?,
        )?;
        let keys = kf.unwrap(passphrase)?;
        let config: VaultConfig = match std::fs::read(dir.join("vault.json")) {
            Ok(b) => serde_json::from_slice(&b)?,
            Err(_) => {
                let b = backend
                    .get_named(ObjectKind::VaultConfig, VAULT_CONFIG_NAME)
                    .await?
                    .ok_or_else(|| Error::NotFound("vault.json on backend".into()))?;
                write_atomic(&dir.join("vault.json"), &b)?;
                serde_json::from_slice(&b)?
            }
        };
        config.verify(&keys)?;
        let catalog = Catalog::open(&dir.join("catalog.db"))?;
        let mut v = Vault::assemble(home, dir, config, keys, catalog, backend, settings)?;
        v.sync_down(false).await?;
        Ok(v)
    }

    /// Set up this Mac from the printed recovery kit.
    #[allow(clippy::too_many_arguments)]
    pub async fn recover(
        home: &Home,
        spec: crate::backend::BackendSpec,
        backend: DynBackend,
        vault_id: [u8; 16],
        words: &str,
        passphrase: &[u8],
        kdf: KdfParams,
        settings: Settings,
    ) -> Result<Vault> {
        let dir = home.vault_dir(&vault_id);
        if dir.join("keyfile.json").exists() {
            return Err(Error::Exists(format!(
                "vault {} is already set up on this Mac (remove {} to redo recovery)",
                hex::encode(vault_id),
                dir.display()
            )));
        }
        let seed = RecoverySeed::from_words(words)?;
        let b = retry(&settings.retry, "fetch vault.json", || {
            backend.get_named(ObjectKind::VaultConfig, VAULT_CONFIG_NAME)
        })
        .await?
        .ok_or_else(|| Error::NotFound("no vault.json found on the backend for this vault".into()))?;
        let config: VaultConfig = serde_json::from_slice(&b)?;
        if config.vault_id_bytes()? != vault_id {
            return Err(Error::Integrity("vault.json describes a different vault".into()));
        }
        let keys = config.open_with_recovery(&seed)?;
        std::fs::create_dir_all(&dir)?;
        write_atomic(&dir.join("keyfile.json"), &serde_json::to_vec_pretty(&KeyFile::wrap(&keys, passphrase, kdf)?)?)?;
        write_atomic(&dir.join("vault.json"), &b)?;
        for f in ["catalog.db", "catalog.db-wal", "catalog.db-shm", "tail.bin", "state.json"] {
            let _ = std::fs::remove_file(dir.join(f));
        }
        let catalog = Catalog::open(&dir.join("catalog.db"))?;
        catalog.meta_set("vault_id", &hex::encode(vault_id))?;
        catalog.meta_set("snapshot_version", "0")?;
        let mut v = Vault::assemble(home, dir, config, keys, catalog, backend, settings)?;
        match v.sync_down(false).await? {
            SyncOutcome::Downloaded(_) => {}
            _ => return Err(Error::NotFound("no catalog snapshot found on the backend".into())),
        }
        home.register_vault(&vault_id, spec, v.config.created_at)?;
        Ok(v)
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
        let state: LocalState = std::fs::read(dir.join("state.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let geometry = config.geometry;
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
            state,
            tail_cache: None,
            lease: None,
            in_txn: false,
        })
    }

    pub fn change_passphrase(&self, new_passphrase: &[u8], kdf: KdfParams) -> Result<()> {
        write_atomic(
            &self.dir.join("keyfile.json"),
            &serde_json::to_vec_pretty(&KeyFile::wrap(&self.keys, new_passphrase, kdf)?)?,
        )
    }

    pub fn vault_id(&self) -> [u8; 16] {
        self.keys.vault_id()
    }

    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    pub fn backend(&self) -> &DynBackend {
        &self.backend
    }

    pub fn version(&self) -> u64 {
        self.catalog.meta_u64("snapshot_version").unwrap_or(0)
    }

    pub(crate) fn check_plan_version(&self, planned: u64) -> Result<()> {
        if self.version() != planned {
            return Err(Error::Invalid(format!(
                "the catalog changed since the plan was made (v{planned} -> v{}); please re-run",
                self.version()
            )));
        }
        Ok(())
    }

    fn save_state(&self) -> Result<()> {
        write_atomic(&self.dir.join("state.json"), &serde_json::to_vec_pretty(&self.state)?)
    }

    // ================================================================ lease & sync

    pub(crate) async fn acquire_lease(&mut self) -> Result<()> {
        if self.lease.is_none() {
            self.lease = Some(
                Lease::acquire(
                    self.backend.clone(),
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

    /// Take the single-writer lease and bring local and remote state in line before a mutation.
    pub(crate) async fn begin_write(&mut self) -> Result<()> {
        self.acquire_lease().await?;
        self.sync_down(true).await?;
        self.process_pending_gc().await?;
        Ok(())
    }

    /// Release the lease (call after mutating commands).
    pub async fn release(&mut self) -> Result<()> {
        if let Some(l) = self.lease.take() {
            l.release().await?;
        }
        Ok(())
    }

    async fn remote_versions(&self) -> Result<Vec<u64>> {
        let list = retry(&self.settings.retry, "list catalog", || self.backend.list(ObjectKind::Catalog)).await?;
        let mut v: Vec<u64> = list.iter().filter_map(|o| parse_catalog_name(&o.name)).collect();
        v.sort_unstable();
        Ok(v)
    }

    /// Reconcile the local catalog with the newest snapshot on the backend.
    async fn download_snapshot(&self, r: u64) -> Result<Vec<u8>> {
        let snap_name = catalog_name(r);
        let data = retry(&self.settings.retry, "download catalog", || {
            self.backend.get_named(ObjectKind::Catalog, &snap_name)
        })
        .await?
        .ok_or_else(|| Error::NotFound(format!("catalog snapshot v{r}")))?;
        let keys = self.keys.clone();
        let (info, sqlite) = tokio::task::spawn_blocking(move || decode_snapshot(&keys, &data))
            .await
            .map_err(|e| Error::Backend(e.to_string()))??;
        if info.version != r {
            return Err(Error::Integrity(format!("snapshot file v{r} contains version {}", info.version)));
        }
        Ok(sqlite)
    }

    pub async fn sync_down(&mut self, writable: bool) -> Result<SyncOutcome> {
        let remote = self.remote_versions().await?;
        let r = remote.last().copied().unwrap_or(0);
        let l = self.version();
        if r == l && r > 0 && self.state.uploaded_version < l {
            // Our commit v{l} was never confirmed as uploaded (crash between upload and state
            // save, or before the upload). Drive's v{l} is either ours or another Mac's.
            let sqlite = self.download_snapshot(r).await?;
            let theirs = Catalog::meta_from_bytes(&sqlite, "commit_id")?;
            if theirs.is_some() && theirs == self.catalog.meta_get("commit_id")? {
                self.state.uploaded_version = l;
                self.state.high_water = self.state.high_water.max(l);
                self.save_state()?;
                return Ok(SyncOutcome::UpToDate);
            }
            // Another Mac published first: our unpublished commit is discarded (its blobs are
            // unreferenced on Drive and are removed by the next `gc`).
            tracing::warn!("discarding unpublished local catalog v{l}: Drive has a different v{r}");
            self.adopt_remote(&sqlite, r)?;
            return Ok(SyncOutcome::Downloaded(r));
        }
        if r > l {
            if r < self.state.high_water {
                return Err(Error::Rollback(format!(
                    "Drive's newest catalog is v{r} but this Mac has already seen v{}",
                    self.state.high_water
                )));
            }
            let sqlite = self.download_snapshot(r).await?;
            self.adopt_remote(&sqlite, r)?;
            return Ok(SyncOutcome::Downloaded(r));
        }
        if r < l {
            if self.state.uploaded_version < l {
                if !writable {
                    return Ok(SyncOutcome::LocalAheadReadOnly(l));
                }
                self.upload_snapshot().await?;
                return Ok(SyncOutcome::UploadedPending(l));
            }
            return Err(Error::Rollback(format!(
                "this Mac uploaded catalog v{l} but Drive's newest is v{r}; snapshots were removed or rolled back"
            )));
        }
        Ok(SyncOutcome::UpToDate)
    }

    /// Replace the local catalog with a verified remote snapshot of version `r`.
    fn adopt_remote(&mut self, sqlite: &[u8], r: u64) -> Result<()> {
        if Catalog::meta_from_bytes(sqlite, "vault_id")?.as_deref() != Some(&hex::encode(self.vault_id())) {
            return Err(Error::Integrity("downloaded catalog belongs to another vault".into()));
        }
        self.replace_catalog(sqlite)?;
        if self.version() != r {
            return Err(Error::Integrity("downloaded catalog has an inconsistent version".into()));
        }
        self.state.uploaded_version = r;
        self.state.high_water = self.state.high_water.max(r);
        self.tail_cache = None;
        self.save_state()?;
        Ok(())
    }

    fn replace_catalog(&mut self, sqlite: &[u8]) -> Result<()> {
        let path = self.dir.join("catalog.db");
        let tmp = self.dir.join("catalog.db.download");
        std::fs::write(&tmp, sqlite)?;
        self.catalog = Catalog::open_in_memory()?; // closes the old connection
        for ext in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(self.dir.join(format!("catalog.db{ext}")));
        }
        std::fs::rename(&tmp, &path)?;
        self.catalog = Catalog::open(&path)?;
        Ok(())
    }

    // ================================================================ transactions & snapshots

    pub(crate) fn txn_begin(&mut self) -> Result<()> {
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
            // A random id per commit lets sync_down tell "Drive has my v{n}" from "another Mac
            // published its own v{n} while mine was never uploaded".
            let mut cid = [0u8; 16];
            crate::crypto::fill_random(&mut cid);
            self.catalog.meta_set("commit_id", &hex::encode(cid))?;
            self.catalog.insert_snapshot(v, (old > 0).then_some(old), now_unix())?;
            self.catalog.recompute_blob_stats(self.geometry.capacity())?;
            self.catalog.conn().execute_batch("COMMIT")?;
            Ok(v)
        })();
        match r {
            Ok(v) => {
                self.in_txn = false;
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
        let version = self.version();
        // Single-writer check: nobody else may have published a newer snapshot meanwhile.
        if let Some(&newest) = self.remote_versions().await?.last()
            && newest >= version
            && self.state.uploaded_version < newest
        {
            return Err(Error::Locked(format!("another Mac published catalog v{newest} concurrently")));
        }
        let sqlite = self.catalog.serialize()?;
        let keys = self.keys.clone();
        let parent = version.checked_sub(1).filter(|&p| p > 0);
        let level = self.settings.zstd_level;
        let (data, sig) =
            tokio::task::spawn_blocking(move || encode_snapshot(&keys, version, parent, now_unix(), &sqlite, level))
                .await
                .map_err(|e| Error::Backend(e.to_string()))??;
        let data = Bytes::from(data);
        let name = catalog_name(version);
        let id = retry(&self.settings.retry, "upload catalog", || {
            self.backend.put_named(ObjectKind::Catalog, &name, data.clone())
        })
        .await?;
        self.catalog.set_snapshot_uploaded(version, &sig, &id)?;
        self.state.uploaded_version = version;
        self.state.high_water = self.state.high_water.max(version);
        self.save_state()?;
        self.process_pending_gc().await?;
        // Snapshot retention.
        let keep_from = version.saturating_sub(self.settings.snapshot_retention.max(1) as u64 - 1);
        let list = retry(&self.settings.retry, "list catalog", || self.backend.list(ObjectKind::Catalog)).await?;
        for o in list {
            if let Some(v) = parse_catalog_name(&o.name)
                && v < keep_from
            {
                retry(&self.settings.retry, "delete old catalog", || self.backend.delete(&o.id)).await?;
            }
        }
        Ok(())
    }

    /// Delete blobs queued for deletion once the snapshot that dropped them is on the backend.
    pub(crate) async fn process_pending_gc(&mut self) -> Result<usize> {
        if self.state.uploaded_version < self.version() {
            return Ok(0);
        }
        let pending = self.catalog.blobs_in_state(BlobState::PendingGc)?;
        for b in &pending {
            retry(&self.settings.retry, "delete blob", || self.backend.delete(&b.drive_file_id)).await?;
            self.catalog.delete_blob_row(&b.blob_id)?;
        }
        Ok(pending.len())
    }

    // ================================================================ tail cache & reading

    pub(crate) fn packer_config(&self) -> PackerConfig {
        PackerConfig {
            geometry: self.geometry,
            upload_chunk: self.settings.upload_chunk,
            upload_concurrency: self.settings.upload_concurrency,
            zstd_level: self.settings.zstd_level,
            retry: self.settings.retry,
        }
    }

    /// Make sure the Active Tail's plaintext is cached locally, downloading it only if the local
    /// copy is missing or stale (e.g. right after recovery on a new Mac).
    pub(crate) async fn ensure_tail_cache(&mut self) -> Result<Option<(BlobRow, Arc<Vec<u8>>)>> {
        let Some(tail) = self.catalog.active_tail()? else {
            self.tail_cache = None;
            return Ok(None);
        };
        let id_hex = hex::encode(tail.blob_id);
        if let Some((id, data)) = &self.tail_cache
            && *id == id_hex
        {
            return Ok(Some((tail, data.clone())));
        }
        let used = self.geometry.capacity() - tail.padding_bytes;
        let path = self.dir.join("tail.bin");
        if let Some(ts) = &self.state.tail
            && ts.blob_id == id_hex
            && ts.len == used
            && let Ok(b) = std::fs::read(&path)
            && b.len() as u64 == used
            && hex::encode(sha512(&b)) == ts.sha512
        {
            let data = Arc::new(b);
            self.tail_cache = Some((id_hex, data.clone()));
            return Ok(Some((tail, data)));
        }
        // Download only the used frames of the tail.
        let (f0, f1) = self.geometry.frames_covering(0, used.max(1));
        let (off, len) = self.geometry.ct_span(f0, f1);
        let ct = retry(&self.settings.retry, "download tail", || {
            self.backend.read_range(&tail.drive_file_id, off, len)
        })
        .await?;
        let keys = self.keys.clone();
        let g = self.geometry;
        let bid = tail.blob_id;
        let mut pt = tokio::task::spawn_blocking(move || decrypt_frames(&keys, g, &bid, f0, &ct))
            .await
            .map_err(|e| Error::Backend(e.to_string()))??;
        pt.truncate(used as usize);
        self.store_tail_cache(&tail.blob_id, pt.clone())?;
        Ok(Some((tail, Arc::new(pt))))
    }

    fn store_tail_cache(&mut self, blob_id: &[u8; 16], pt: Vec<u8>) -> Result<()> {
        write_atomic(&self.dir.join("tail.bin"), &pt)?;
        self.state.tail =
            Some(TailState { blob_id: hex::encode(blob_id), len: pt.len() as u64, sha512: hex::encode(sha512(&pt)) });
        self.save_state()?;
        self.tail_cache = Some((hex::encode(blob_id), Arc::new(pt)));
        Ok(())
    }

    pub(crate) fn clear_tail_cache(&mut self) -> Result<()> {
        let _ = std::fs::remove_file(self.dir.join("tail.bin"));
        self.state.tail = None;
        self.tail_cache = None;
        self.save_state()
    }

    pub(crate) fn set_tail_after_pack(&mut self, out: &PackOutput) -> Result<()> {
        if let Some((idx, pt)) = &out.tail {
            self.store_tail_cache(&out.blobs[*idx].blob_id, pt.clone())
        } else {
            Ok(())
        }
    }

    pub(crate) fn read_ctx(&self, extra_local: Option<([u8; 16], Arc<Vec<u8>>)>) -> Result<ReadCtx> {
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
            map.insert(b.blob_id, BlobLoc { drive_file_id: b.drive_file_id, seq: b.seq, local });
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
                state: if is_tail { BlobState::ActiveTail } else { BlobState::Sealed },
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
        if let Some(n) = self.catalog.resolve(dest_dir)?
            && !n.is_dir()
        {
            return Err(Error::Invalid(format!("{dest_dir} is a file, not a folder")));
        }
        let mut entries = Vec::new();
        let mut skipped = 0u64;
        for src in sources {
            let md = std::fs::symlink_metadata(src)
                .map_err(|e| Error::Io(std::io::Error::new(e.kind(), format!("{}: {e}", src.display()))))?;
            let name = src
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| Error::Invalid(format!("cannot copy {}", src.display())))?
                .to_string();
            walk(src, &md, &join_path(dest_dir, &name), &mut entries, &mut skipped)?;
        }
        let mut changes = ChangeSet::new(format!("copy into {dest_dir}"));
        // Parent folders of dest_dir that do not exist yet.
        let mut missing = Vec::new();
        let mut p = dest_dir.to_string();
        while p != "/" && self.catalog.resolve(&p)?.is_none() {
            missing.push(p.clone());
            p = parent_of(&p).0;
        }
        missing.reverse();
        changes.dirs_created.extend(missing);
        for e in &mut entries {
            let existing = self.catalog.resolve(&e.vault_path)?;
            e.action = match (&e.kind, existing) {
                (EntryKind::Dir, None) => PutAction::CreateDir,
                (EntryKind::Dir, Some(n)) if n.is_dir() => PutAction::ExistingDir,
                (_, None) => PutAction::Add,
                (EntryKind::Dir, Some(_)) | (_, Some(NodeRow { node_type: NodeType::Dir, .. })) => {
                    return Err(Error::Exists(format!(
                        "{} exists with a different type (file vs folder); remove it first",
                        e.vault_path
                    )));
                }
                (EntryKind::Symlink(t), Some(n)) => {
                    if n.symlink_target.as_deref() == Some(t.as_str()) {
                        PutAction::Unchanged
                    } else {
                        PutAction::Overwrite { old_node: n.node_id }
                    }
                }
                (EntryKind::File, Some(n)) => {
                    let new_sha = sha512_file(&e.local)?;
                    if n.size_bytes == e.size && n.sha512.as_deref() == Some(&new_sha[..]) {
                        PutAction::Unchanged
                    } else {
                        changes.overwritten.push(Overwrite {
                            path: e.vault_path.clone(),
                            old_size: n.size_bytes,
                            new_size: e.size,
                            old_sha512: hex_sha(&n.sha512),
                            new_sha512: Some(hex::encode(new_sha)),
                        });
                        PutAction::Overwrite { old_node: n.node_id }
                    }
                }
            };
            match (&e.action, &e.kind) {
                (PutAction::CreateDir, _) => changes.dirs_created.push(e.vault_path.clone()),
                (PutAction::Add, _) => {
                    changes.added.push(FileChange { path: e.vault_path.clone(), size: e.size, sha512: None })
                }
                (PutAction::Overwrite { old_node }, EntryKind::Symlink(_)) => {
                    let n = self.catalog.node(*old_node)?.unwrap();
                    changes.overwritten.push(Overwrite {
                        path: e.vault_path.clone(),
                        old_size: n.size_bytes,
                        new_size: 0,
                        old_sha512: None,
                        new_sha512: None,
                    });
                }
                (PutAction::Unchanged, _) => changes.unchanged.push(e.vault_path.clone()),
                _ => {}
            }
        }
        if skipped > 0 {
            changes.notes.push(format!("{skipped} macOS metadata files (.DS_Store, ._*) and special files skipped"));
        }
        Ok(PutPlan { version: self.version(), entries, changes })
    }

    /// Execute a confirmed put plan.
    pub async fn execute_put(&mut self, plan: PutPlan) -> Result<PutReport> {
        if plan.changes.is_empty() {
            return Ok(PutReport { version: self.version(), ..Default::default() });
        }
        self.begin_write().await?;
        let r = self.execute_put_inner(plan).await;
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
                matches!(e.kind, EntryKind::File) && matches!(e.action, PutAction::Add | PutAction::Overwrite { .. })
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
        self.progress.total_bytes.store(total, std::sync::atomic::Ordering::Relaxed);
        self.progress.total_files.store(file_idx.len() as u64, std::sync::atomic::Ordering::Relaxed);

        let old_tail = if file_idx.is_empty() { None } else { self.ensure_tail_cache().await? };
        let items: Vec<PackItem> = file_idx
            .iter()
            .map(|&i| PackItem { key: i as u64, source: PackSource::File { path: plan.entries[i].local.clone() } })
            .collect();

        let out = if items.is_empty() {
            None
        } else {
            let mut packer = Packer::new(
                self.keys.clone(),
                self.packer_config(),
                self.backend.clone(),
                tokio::runtime::Handle::current(),
                self.progress.clone(),
            );
            if let Some((_, data)) = &old_tail {
                packer.seed_tail(data.as_ref().clone());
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

        self.progress.set_phase("committing");
        self.txn_begin()?;
        let applied = self.apply_put(&plan, out.as_ref(), old_tail.as_ref().map(|t| &t.0));
        let version = match applied.and_then(|_| self.txn_commit()) {
            Ok(v) => v,
            Err(e) => {
                self.txn_rollback();
                if let Some(o) = &out {
                    for b in &o.blobs {
                        let _ = self.backend.delete(&b.drive_file_id).await;
                    }
                }
                return Err(e);
            }
        };
        if let Some(o) = &out {
            self.set_tail_after_pack(o)?;
            if o.tail.is_none() && o.seeded.is_some() {
                self.clear_tail_cache()?;
            }
        }
        self.progress.set_phase("uploading catalog");
        self.upload_snapshot().await?;
        let (bytes_in, bytes_stored, files, blobs) = out
            .as_ref()
            .map(|o| (o.stats.bytes_in, o.stats.bytes_stored, o.stats.files, o.blobs.len()))
            .unwrap_or_default();
        Ok(PutReport { files, bytes_in, bytes_stored, blobs_written: blobs, version })
    }

    fn apply_put(&mut self, plan: &PutPlan, out: Option<&PackOutput>, old_tail: Option<&BlobRow>) -> Result<()> {
        let now = now_unix();
        let mut del_stamp: Option<i64> = None;
        let mut blob_ids = Vec::new();
        let mut files: HashMap<u64, (u64, [u8; 64])> = HashMap::new();
        let mut extents: HashMap<u64, Vec<&crate::packer::PackedExtent>> = HashMap::new();
        if let Some(o) = out {
            blob_ids = self.insert_packed_blobs(o)?;
            if let (Some(seeded), Some(t)) = (o.seeded, old_tail) {
                self.catalog.conn().execute(
                    "UPDATE extents SET blob_id = ?1 WHERE blob_id = ?2",
                    rusqlite::params![&blob_ids[seeded][..], &t.blob_id[..]],
                )?;
                self.catalog.set_blob_state(&t.blob_id, BlobState::PendingGc)?;
            }
            for f in &o.files {
                files.insert(f.key, (f.size, f.sha512));
            }
            for e in &o.extents {
                extents.entry(e.key).or_default().push(e);
            }
        }
        for (i, e) in plan.entries.iter().enumerate() {
            let (parent_path, name) = parent_of(&e.vault_path);
            match (&e.action, &e.kind) {
                (PutAction::CreateDir, _) => {
                    self.catalog.mkdirs(&e.vault_path, e.mtime)?;
                }
                (PutAction::Add | PutAction::Overwrite { .. }, kind) => {
                    if let PutAction::Overwrite { old_node } = e.action {
                        let stamp = *del_stamp.get_or_insert(self.catalog.next_deletion_stamp()?);
                        self.catalog.soft_delete(old_node, stamp)?;
                    }
                    let parent = self.catalog.mkdirs(&parent_path, now)?;
                    match kind {
                        EntryKind::File => {
                            let (size, sha) = files
                                .get(&(i as u64))
                                .copied()
                                .ok_or_else(|| Error::Integrity(format!("{} was not packed", e.vault_path)))?;
                            let node = self.catalog.insert_node(
                                parent, &name, NodeType::File, size, e.mtime, e.mode, Some(&sha), None,
                            )?;
                            for (k, pe) in extents.get(&(i as u64)).into_iter().flatten().enumerate() {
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
                            self.catalog.insert_node(parent, &name, NodeType::Symlink, 0, e.mtime, e.mode, None, Some(t))?;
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

    pub fn plan_rm(&self, paths: &[String], recursive: bool) -> Result<RmPlan> {
        let mut changes = ChangeSet::new("delete");
        let mut nodes = Vec::new();
        for p in paths {
            let n = self.catalog.resolve_required(p)?;
            if n.parent_id.is_none() {
                return Err(Error::Invalid("refusing to delete the vault root".into()));
            }
            if n.is_dir() && !recursive && !self.catalog.children(n.node_id, false)?.is_empty() {
                return Err(Error::Invalid(format!("{p} is a non-empty folder (use -r)")));
            }
            for (path, node) in self.catalog.subtree(n.node_id, false)? {
                if node.node_type != NodeType::Dir {
                    changes.deleted.push(FileChange { path, size: node.size_bytes, sha512: hex_sha(&node.sha512) });
                } else if node.node_id == n.node_id && changes.deleted.is_empty() {
                    changes.notes.push(format!("folder {path} will be removed"));
                }
                nodes.push(node.node_id);
            }
        }
        Ok(RmPlan { version: self.version(), nodes, changes })
    }

    pub async fn execute_rm(&mut self, plan: RmPlan) -> Result<u64> {
        if plan.nodes.is_empty() {
            return Ok(self.version());
        }
        self.begin_write().await?;
        let r = async {
            self.check_plan_version(plan.version)?;
            self.txn_begin()?;
            let res = self
                .catalog
                .next_deletion_stamp()
                .and_then(|ts| plan.nodes.iter().try_for_each(|&n| self.catalog.soft_delete(n, ts)));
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

    /// Restore the most recently soft-deleted item at `path`. Returns the restored path.
    pub async fn undelete(&mut self, path: &str) -> Result<String> {
        let (parent_path, name) = parent_of(path);
        self.begin_write().await?;
        let r = async {
            let parent = self.catalog.resolve_required(&parent_path)?;
            let cand: Option<(i64, i64)> = self
                .catalog
                .conn()
                .query_row(
                    "SELECT node_id, deleted_at FROM nodes WHERE parent_id = ?1 AND name = ?2 AND deleted_at IS NOT NULL ORDER BY deleted_at DESC, node_id DESC LIMIT 1",
                    rusqlite::params![parent.node_id, name],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map(Some)
                .or_else(|e| if e == rusqlite::Error::QueryReturnedNoRows { Ok(None) } else { Err(e) })?;
            let Some((node_id, ts)) = cand else {
                return Err(Error::NotFound(format!("no deleted item at {path} (it may have been purged by GC)")));
            };
            self.txn_begin()?;
            let res = (|| -> Result<String> {
                let mut final_name = name.clone();
                if self.catalog.child(parent.node_id, &name)?.is_some() {
                    final_name = format!("{name} (restored {ts})");
                    self.catalog.rename(node_id, parent.node_id, &final_name)?;
                }
                for (_, n) in self.catalog.subtree(node_id, true)? {
                    if n.deleted_at == Some(ts) {
                        self.catalog.undelete(n.node_id)?;
                    }
                }
                Ok(join_path(&parent_path, &final_name))
            })();
            let restored = match res.and_then(|p| self.txn_commit().map(|_| p)) {
                Ok(p) => p,
                Err(e) => {
                    self.txn_rollback();
                    return Err(e);
                }
            };
            self.upload_snapshot().await?;
            Ok(restored)
        }
        .await;
        let rel = self.release().await;
        let p = r?;
        rel?;
        Ok(p)
    }

    pub async fn mkdir(&mut self, path: &str) -> Result<()> {
        if self.catalog.resolve(path)?.is_some() {
            return Err(Error::Exists(path.to_string()));
        }
        self.simple_mutation(|c| c.mkdirs(path, now_unix()).map(|_| ())).await
    }

    /// Rename or move within the vault (catalog only; no data is rewritten).
    pub async fn mv(&mut self, src: &str, dst: &str) -> Result<String> {
        let n = self.catalog.resolve_required(src)?;
        if n.parent_id.is_none() {
            return Err(Error::Invalid("cannot move the root".into()));
        }
        let (new_parent, new_name) = match self.catalog.resolve(dst)? {
            Some(d) if d.is_dir() => (d.node_id, n.name.clone()),
            Some(_) => return Err(Error::Exists(format!("{dst} already exists"))),
            None => {
                let (pp, nm) = parent_of(dst);
                let p = self.catalog.resolve(&pp)?.ok_or_else(|| Error::NotFound(pp.clone()))?;
                if !p.is_dir() {
                    return Err(Error::Invalid(format!("{pp} is not a folder")));
                }
                (p.node_id, nm)
            }
        };
        if self.catalog.child(new_parent, &new_name)?.is_some() {
            return Err(Error::Exists(format!("{new_name} already exists in the destination")));
        }
        // Refuse moving a folder into itself.
        let mut cur = Some(new_parent);
        while let Some(id) = cur {
            if id == n.node_id {
                return Err(Error::Invalid("cannot move a folder into itself".into()));
            }
            cur = self.catalog.node(id)?.and_then(|x| x.parent_id);
        }
        let nid = n.node_id;
        self.simple_mutation(move |c| c.rename(nid, new_parent, &new_name)).await?;
        self.catalog.path_of(nid)
    }

    async fn simple_mutation(&mut self, f: impl FnOnce(&Catalog) -> Result<()>) -> Result<()> {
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
    pub async fn get(&mut self, vault_path: &str, local_dest: &Path, overwrite: bool) -> Result<GetReport> {
        let node = self.catalog.resolve_required(vault_path)?;
        let root = if local_dest.is_dir() && node.parent_id.is_some() {
            local_dest.join(&node.name)
        } else {
            local_dest.to_path_buf()
        };
        self.ensure_tail_cache().await?;
        let mut report = GetReport::default();
        let mut targets = HashMap::new();
        let mut files = Vec::new();
        let base = self.catalog.path_of(node.node_id)?;
        for (path, n) in self.catalog.subtree(node.node_id, false)? {
            let rel = path.strip_prefix(&base).unwrap_or("").trim_start_matches('/');
            let dest = if rel.is_empty() { root.clone() } else { root.join(rel) };
            match n.node_type {
                NodeType::Dir => {
                    std::fs::create_dir_all(&dest)?;
                    report.dirs += 1;
                }
                NodeType::Symlink => {
                    if let Some(p) = dest.parent() {
                        std::fs::create_dir_all(p)?;
                    }
                    if dest.symlink_metadata().is_ok() {
                        if !overwrite {
                            return Err(Error::Exists(dest.display().to_string()));
                        }
                        std::fs::remove_file(&dest)?;
                    }
                    std::os::unix::fs::symlink(n.symlink_target.clone().unwrap_or_default(), &dest)?;
                }
                NodeType::File => {
                    if dest.exists() && !overwrite {
                        return Err(Error::Exists(format!("{} (use --force to overwrite)", dest.display())));
                    }
                    report.files += 1;
                    report.bytes += n.size_bytes;
                    targets.insert(n.node_id as u64, FileTarget { path: dest, mode: n.mode, mtime: n.mtime });
                    files.push(self.read_file_of(&n)?);
                }
            }
        }
        self.progress.reset();
        self.progress.set_phase("downloading");
        self.progress.total_bytes.store(report.bytes, std::sync::atomic::Ordering::Relaxed);
        self.progress.total_files.store(report.files, std::sync::atomic::Ordering::Relaxed);
        let ctx = self.read_ctx(None)?;
        read_files(&ctx, files, FileSink::new(targets)).await?;
        Ok(report)
    }

    /// Read files into memory (tests, small files).
    pub async fn read_to_memory(&mut self, vault_path: &str) -> Result<Vec<u8>> {
        let node = self.catalog.resolve_required(vault_path)?;
        if node.node_type != NodeType::File {
            return Err(Error::Invalid(format!("{vault_path} is not a file")));
        }
        self.ensure_tail_cache().await?;
        let ctx = self.read_ctx(None)?;
        let rf = self.read_file_of(&node)?;
        let sink = read_files(&ctx, vec![rf], crate::reader::MemSink::default()).await?;
        if !sink.bad.is_empty() {
            return Err(Error::Integrity(format!("SHA-512 mismatch for {vault_path}")));
        }
        Ok(sink.files.get(&(node.node_id as u64)).cloned().unwrap_or_default())
    }

    pub fn status(&self) -> Result<StatusReport> {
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
        let mut rep = VerifyReport::default();
        let remote = retry(&self.settings.retry, "list blobs", || self.backend.list(ObjectKind::Blob)).await?;
        let remote: HashMap<String, u64> = remote.into_iter().map(|o| (o.name, o.size)).collect();
        let blobs = self.catalog.blobs()?;
        let cap = self.geometry.capacity();
        let known: std::collections::HashSet<String> =
            blobs.iter().map(|b| crate::format::blob_name(&b.blob_id)).collect();
        for b in &blobs {
            if b.state == BlobState::PendingGc {
                continue;
            }
            rep.blobs_checked += 1;
            let name = crate::format::blob_name(&b.blob_id);
            match remote.get(&name) {
                None => rep.missing_blobs.push(name),
                Some(&sz) if sz != self.geometry.blob_size => rep.wrong_size_blobs.push(name),
                _ => {}
            }
        }
        rep.orphan_blobs = remote.keys().filter(|n| !known.contains(*n)).cloned().collect();
        // Catalog invariants.
        let by_id: HashMap<[u8; 16], &BlobRow> = blobs.iter().map(|b| (b.blob_id, b)).collect();
        let mut st = self.catalog.conn().prepare(
            "SELECT e.node_id, e.blob_id, e.blob_offset, e.compressed_len FROM extents e",
        )?;
        let rows = st.query_map([], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, i64>(2)? as u64, r.get::<_, i64>(3)? as u64))
        })?;
        for row in rows {
            let (node, blob, off, len) = row?;
            let bid: [u8; 16] = blob.as_slice().try_into().unwrap_or([0; 16]);
            match by_id.get(&bid) {
                None => rep.catalog_errors.push(format!("node {node} points at unknown blob {}", hex::encode(bid))),
                Some(b) if b.state == BlobState::PendingGc => {
                    rep.catalog_errors.push(format!("node {node} points at a blob queued for deletion"))
                }
                Some(b) if off + len > cap - b.padding_bytes => {
                    rep.catalog_errors.push(format!("node {node} extent runs past the written part of its blob"))
                }
                _ => {}
            }
        }
        drop(st);
        if full {
            self.ensure_tail_cache().await?;
            let mut files = Vec::new();
            let mut paths = HashMap::new();
            for (path, n) in self.catalog.subtree(ROOT_ID, false)? {
                if n.node_type == NodeType::File {
                    paths.insert(n.node_id as u64, path);
                    files.push(self.read_file_of(&n)?);
                }
            }
            let ctx = self.read_ctx(None)?;
            let sink = read_files(&ctx, files, VerifySink::default()).await?;
            rep.files_verified = sink.ok.len() as u64;
            rep.files_corrupt = sink.bad.iter().map(|k| paths[k].clone()).collect();
            rep.files_corrupt.extend(sink.unhashed.iter().map(|k| format!("{} (no hash recorded)", paths[k])));
        }
        Ok(rep)
    }
}

fn walk(src: &Path, md: &std::fs::Metadata, vault_path: &str, out: &mut Vec<PutEntry>, skipped: &mut u64) -> Result<()> {
    let name = src.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if is_macos_clutter(name) {
        *skipped += 1;
        return Ok(());
    }
    let ft = md.file_type();
    let base = |kind, size| PutEntry {
        vault_path: vault_path.to_string(),
        local: src.to_path_buf(),
        kind,
        size,
        mtime: mtime_of(md),
        mode: md.mode(),
        action: PutAction::Add,
    };
    if ft.is_symlink() {
        let t = std::fs::read_link(src)?.to_string_lossy().to_string();
        out.push(base(EntryKind::Symlink(t), 0));
    } else if ft.is_file() {
        out.push(base(EntryKind::File, md.len()));
    } else if ft.is_dir() {
        out.push(base(EntryKind::Dir, 0));
        let mut kids: Vec<_> = std::fs::read_dir(src)?.collect::<std::io::Result<Vec<_>>>()?;
        kids.sort_by_key(|e| e.file_name());
        for k in kids {
            let kname = k.file_name();
            let Some(kname) = kname.to_str() else {
                *skipped += 1;
                continue;
            };
            let kmd = std::fs::symlink_metadata(k.path())?;
            walk(&k.path(), &kmd, &join_path(vault_path, kname), out, skipped)?;
        }
    } else {
        *skipped += 1;
    }
    Ok(())
}
