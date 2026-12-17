//! Storage backends. Google Drive is the production backend; `local` mirrors Drive's layout in a
//! folder (the mock Drive used for development and tests); `faulty` injects failures.
//!
//! Layout (identical on every backend):
//! ```text
//! LockTight/vault-<vault_id>/
//!     vault.json                 public vault parameters + recovery envelope
//!     lock.json                  single-writer lease
//!     catalog/snap_<version>.bin encrypted, signed, padded catalog snapshots
//!     blobs/00/ .. blobs/ff/     256 MiB encrypted blobs named by UUID
//! ```

pub mod drive;
pub mod faulty;
pub mod local;

use crate::error::{Error, Result};
use crate::format::UploadChunk;
use async_trait::async_trait;
use bytes::Bytes;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObjectKind {
    Blob,
    Catalog,
    VaultConfig,
    Lock,
}

#[derive(Clone, Debug)]
pub struct ObjectInfo {
    pub name: String,
    pub id: String,
    pub size: u64,
}

pub const VAULT_CONFIG_NAME: &str = "vault.json";
pub const LOCK_NAME: &str = "lock.json";

pub fn vault_folder_name(vault_id: &[u8; 16]) -> String {
    format!("vault-{}", hex::encode(vault_id))
}

pub fn catalog_name(version: u64) -> String {
    format!("snap_{version:020}.bin")
}

pub fn parse_catalog_name(name: &str) -> Option<u64> {
    name.strip_prefix("snap_")?.strip_suffix(".bin")?.parse().ok()
}

#[async_trait]
pub trait Backend: Send + Sync {
    fn describe(&self) -> String;

    /// Create the vault folder layout if it does not exist yet.
    async fn prepare(&self) -> Result<()>;

    /// Create or replace a small named object (vault config, lock, catalog snapshot).
    async fn put_named(&self, kind: ObjectKind, name: &str, data: Bytes) -> Result<String>;

    async fn get_named(&self, kind: ObjectKind, name: &str) -> Result<Option<Bytes>>;

    /// List objects of a kind. For blobs this walks every shard folder.
    async fn list(&self, kind: ObjectKind) -> Result<Vec<ObjectInfo>>;

    /// Start a resumable upload of one blob of exactly `total` bytes.
    async fn begin_blob(&self, blob_id: &[u8; 16], total: u64) -> Result<Box<dyn BlobUpload>>;

    async fn read_range(&self, id: &str, offset: u64, len: u64) -> Result<Bytes>;

    async fn delete(&self, id: &str) -> Result<()>;
}

#[async_trait]
pub trait BlobUpload: Send {
    /// Upload the next chunk. Chunks arrive in order; retrying the same chunk is allowed.
    async fn put_chunk(&mut self, chunk: &UploadChunk) -> Result<()>;
    /// Complete the upload and return the backend's object id.
    async fn finish(&mut self) -> Result<String>;
    async fn abort(&mut self);
}

pub type DynBackend = Arc<dyn Backend>;

#[derive(Clone, Copy, Debug)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub base_delay: Duration,
    pub max_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        RetryPolicy { max_attempts: 8, base_delay: Duration::from_millis(500), max_delay: Duration::from_secs(64) }
    }
}

impl RetryPolicy {
    pub fn fast() -> Self {
        RetryPolicy { max_attempts: 12, base_delay: Duration::from_millis(1), max_delay: Duration::from_millis(5) }
    }

    pub fn delay(&self, attempt: u32) -> Duration {
        let exp = self.base_delay.saturating_mul(1u32 << attempt.min(16));
        let capped = exp.min(self.max_delay);
        // Full jitter.
        let jitter = (crate::crypto::random_array::<4>().iter().fold(0u32, |a, &b| a << 8 | b as u32) as f64)
            / u32::MAX as f64;
        capped.mul_f64(0.5 + 0.5 * jitter)
    }
}

/// Retry an idempotent operation on transient errors with exponential backoff.
pub async fn retry<T, F, Fut>(policy: &RetryPolicy, what: &str, mut f: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    let mut attempt = 0;
    loop {
        match f().await {
            Ok(v) => return Ok(v),
            Err(e) if e.is_transient() && attempt + 1 < policy.max_attempts => {
                tracing::debug!("{what}: transient error (attempt {}): {e}", attempt + 1);
                tokio::time::sleep(policy.delay(attempt)).await;
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Upload all chunks of one blob, retrying each chunk on transient errors.
pub async fn upload_chunk_with_retry(
    policy: &RetryPolicy,
    up: &mut Box<dyn BlobUpload>,
    chunk: &UploadChunk,
) -> Result<()> {
    let mut attempt = 0;
    loop {
        match up.put_chunk(chunk).await {
            Ok(()) => return Ok(()),
            Err(e) if e.is_transient() && attempt + 1 < policy.max_attempts => {
                tokio::time::sleep(policy.delay(attempt)).await;
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Finish an upload, retrying transient failures (e.g. the final status query); aborts on failure.
pub async fn finish_with_retry(policy: &RetryPolicy, up: &mut Box<dyn BlobUpload>) -> Result<String> {
    let mut attempt = 0;
    loop {
        match up.finish().await {
            Ok(id) => return Ok(id),
            Err(e) if e.is_transient() && attempt + 1 < policy.max_attempts => {
                tokio::time::sleep(policy.delay(attempt)).await;
                attempt += 1;
            }
            Err(e) => {
                up.abort().await;
                return Err(e);
            }
        }
    }
}

/// Parse a backend spec string: `local:/path/to/folder` or `drive`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum BackendSpec {
    Local { path: std::path::PathBuf },
    Drive,
}

impl BackendSpec {
    pub fn parse(s: &str) -> Result<Self> {
        if let Some(p) = s.strip_prefix("local:") {
            return Ok(BackendSpec::Local { path: std::path::PathBuf::from(p) });
        }
        if s == "drive" || s == "gdrive" {
            return Ok(BackendSpec::Drive);
        }
        Err(Error::Invalid(format!("unknown backend '{s}' (use 'drive' or 'local:/path')")))
    }

    pub fn display(&self) -> String {
        match self {
            BackendSpec::Local { path } => format!("local:{}", path.display()),
            BackendSpec::Drive => "drive".into(),
        }
    }
}
