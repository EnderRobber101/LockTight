//! Storage backends. Google Drive is the production backend; `local` mirrors Drive's layout in a
//! folder (the mock Drive used for development and tests); `faulty` injects failures.
//!
//! Layout (identical on every backend): one flat folder, no subfolders.
//! ```text
//! LockTight/
//!     <uuid-like name>   256 MiB encrypted blob
//!     <uuid-like name>   encrypted, signed catalog snapshot   (power of two >= 1 MiB)
//!     <uuid-like name>   vault config sealed to the recovery kit (1 MiB)
//!     <uuid-like name>   encrypted single-writer lease          (1 MiB)
//! ```
//! Names are keyed (see [`crate::names`]): only the vault itself can tell which file is which, and
//! several vaults can share the folder. Backends know nothing about names or kinds; they store,
//! list, read and delete files in the folder. A backend never lists or touches anything outside it,
//! skips subfolders, and on Google Drive only sees files LockTight created (`drive.file`).

pub mod drive;
pub mod faulty;
pub mod local;
mod pace;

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

#[async_trait]
pub trait Backend: Send + Sync {
    fn describe(&self) -> String;

    /// Create the LockTight folder if it does not exist yet.
    async fn prepare(&self) -> Result<()>;

    /// Create or replace a small named object (vault config, lock, catalog snapshot). `kind` is
    /// only a hint for diagnostics and fault injection; it is never stored.
    async fn put_named(&self, kind: ObjectKind, name: &str, data: Bytes) -> Result<String>;

    async fn get_named(&self, kind: ObjectKind, name: &str) -> Result<Option<Bytes>>;

    /// Every file in the LockTight folder (subfolders and partial uploads are skipped).
    async fn list(&self) -> Result<Vec<ObjectInfo>>;

    /// Start a resumable upload of one blob of exactly `total` bytes (named by its blob id).
    async fn begin_blob(&self, blob_id: &[u8; 16], total: u64) -> Result<Box<dyn BlobUpload>>;

    async fn read_range(&self, id: &str, offset: u64, len: u64) -> Result<Bytes>;

    /// Delete an object for good (garbage collection, replaced snapshots).
    async fn delete(&self, id: &str) -> Result<()>;

    /// Move an object to the provider's trash, where the user can still restore it (Google Drive
    /// keeps trashed files for 30 days; the local backend uses `LockTight/.trash`). Already gone
    /// is not an error.
    async fn trash(&self, id: &str) -> Result<()>;

    /// How much room the storage has left (Google Drive's storage quota, or the disk's free
    /// space). `None` when the backend can't tell.
    async fn space(&self) -> Result<Option<crate::storage::Space>> {
        Ok(None)
    }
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
    /// How long one operation waits for a lost connection to come back (no route, refused,
    /// timed out, reset) before it gives up. Server errors still count against `max_attempts`.
    /// Background jobs wait; reading a file in Finder does not (`interactive`).
    pub offline_patience: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        RetryPolicy {
            max_attempts: 8,
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(64),
            offline_patience: Duration::from_secs(15 * 60),
        }
    }
}

/// While waiting for the connection, try again at least this often.
const OFFLINE_POLL: Duration = Duration::from_secs(20);

impl RetryPolicy {
    pub fn fast() -> Self {
        RetryPolicy {
            max_attempts: 12,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(5),
            offline_patience: Duration::ZERO,
        }
    }

    /// The same policy without waiting for a lost connection: for reads someone is waiting on
    /// (a file opened in Finder), which should fail in about a minute, not hang for minutes.
    pub fn interactive(self) -> Self {
        RetryPolicy {
            offline_patience: Duration::ZERO,
            ..self
        }
    }

    pub fn delay(&self, attempt: u32) -> Duration {
        let exp = self.base_delay.saturating_mul(1u32 << attempt.min(16));
        let capped = exp.min(self.max_delay);
        // Full jitter.
        let jitter = (crate::crypto::random_array::<4>()
            .iter()
            .fold(0u32, |a, &b| a << 8 | b as u32) as f64)
            / u32::MAX as f64;
        capped.mul_f64(0.5 + 0.5 * jitter)
    }
}

/// When the connection was lost (Unix seconds), or 0 while it works. Set when an operation
/// starts waiting for the connection and cleared by the next one that succeeds; the Finder
/// mount reports it so the app can say a job is waiting for the Internet.
static OFFLINE_SINCE: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

/// Since when operations have been waiting for a lost connection, if they are.
pub fn offline_since() -> Option<i64> {
    match OFFLINE_SINCE.load(std::sync::atomic::Ordering::Relaxed) {
        0 => None,
        t => Some(t),
    }
}

pub(crate) fn mark_online() {
    OFFLINE_SINCE.store(0, std::sync::atomic::Ordering::Relaxed);
}

fn mark_offline() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1)
        .max(1);
    let _ = OFFLINE_SINCE.compare_exchange(
        0,
        now,
        std::sync::atomic::Ordering::Relaxed,
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// The retry decision for one operation: server errors get `max_attempts` tries with
/// exponential backoff; a lost connection is waited out for up to `offline_patience`, trying
/// again at least every 20 seconds.
#[derive(Default)]
pub(crate) struct Backoff {
    attempt: u32,
    offline_from: Option<std::time::Instant>,
}

impl Backoff {
    /// How long to wait before the next try, or `None` to give up with `e`.
    pub(crate) fn next(&mut self, policy: &RetryPolicy, e: &Error) -> Option<Duration> {
        if e.is_network() && !policy.offline_patience.is_zero() {
            let from = *self
                .offline_from
                .get_or_insert_with(std::time::Instant::now);
            if from.elapsed() < policy.offline_patience {
                mark_offline();
                let d = policy.delay(self.attempt).min(OFFLINE_POLL);
                self.attempt = (self.attempt + 1).min(16);
                return Some(d);
            }
            // Gave up: this one is no longer waiting. Others still waiting set it again.
            mark_online();
            return None;
        }
        if e.is_transient() && self.attempt + 1 < policy.max_attempts {
            let d = policy.delay(self.attempt);
            self.attempt += 1;
            return Some(d);
        }
        None
    }
}

/// Retry an idempotent operation on transient errors with exponential backoff, waiting out a
/// lost connection for up to `offline_patience`.
pub async fn retry<T, F, Fut>(policy: &RetryPolicy, what: &str, mut f: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    let mut backoff = Backoff::default();
    loop {
        match f().await {
            Ok(v) => {
                mark_online();
                return Ok(v);
            }
            Err(e) => match backoff.next(policy, &e) {
                Some(d) => {
                    tracing::debug!("{what}: will retry in {d:?}: {e}");
                    tokio::time::sleep(d).await;
                }
                None => return Err(e),
            },
        }
    }
}

/// Upload one chunk of a blob, retrying like `retry`. A chunk cut off part way is continued
/// from the last byte the server confirmed, so a dropped connection never re-sends a blob.
pub async fn upload_chunk_with_retry(
    policy: &RetryPolicy,
    up: &mut Box<dyn BlobUpload>,
    chunk: &UploadChunk,
) -> Result<()> {
    let mut backoff = Backoff::default();
    loop {
        match up.put_chunk(chunk).await {
            Ok(()) => {
                mark_online();
                return Ok(());
            }
            Err(e) => match backoff.next(policy, &e) {
                Some(d) => {
                    tracing::debug!("upload chunk: will retry in {d:?}: {e}");
                    tokio::time::sleep(d).await;
                }
                None => return Err(e),
            },
        }
    }
}

/// Upload one piece of a job that can be paused and stopped: waits while it is paused, and gives
/// up when it is stopped. The last piece completes the object, so that one is only given up when
/// the connection is lost.
pub(crate) async fn send_piece(
    policy: &RetryPolicy,
    up: &mut Box<dyn BlobUpload>,
    chunk: &UploadChunk,
    progress: &crate::progress::Progress,
) -> Result<()> {
    let ctl = &progress.control;
    let r = async {
        ctl.checkpoint().await?;
        let _sending = ctl.sending();
        let send = upload_chunk_with_retry(policy, up, chunk);
        if chunk.last {
            ctl.unless_stopped_offline(send).await
        } else {
            ctl.unless_stopped(send).await
        }
    }
    .await;
    if let Err(e) = r {
        // Without a connection there is nobody to tell; the server drops the upload by itself.
        let _ = tokio::time::timeout(Duration::from_secs(10), up.abort()).await;
        return Err(e);
    }
    crate::progress::Progress::add(&progress.bytes_uploaded, chunk.data.len() as u64);
    Ok(())
}

/// Best effort: delete objects that a failed or stopped job had already uploaded. Without a
/// connection the rest are left for Clean Up, which finds them as strays.
pub(crate) async fn delete_unfinished(backend: &DynBackend, ids: &[String]) {
    for id in ids {
        match tokio::time::timeout(Duration::from_secs(20), backend.delete(id)).await {
            Ok(Err(e)) if e.is_network() => return,
            Ok(_) => {}
            Err(_) => return,
        }
    }
}

/// Finish an upload, retrying transient failures (e.g. the final status query); aborts on failure.
pub async fn finish_with_retry(
    policy: &RetryPolicy,
    up: &mut Box<dyn BlobUpload>,
) -> Result<String> {
    let mut backoff = Backoff::default();
    loop {
        match up.finish().await {
            Ok(id) => {
                mark_online();
                return Ok(id);
            }
            Err(e) => match backoff.next(policy, &e) {
                Some(d) => {
                    tracing::debug!("finish upload: will retry in {d:?}: {e}");
                    tokio::time::sleep(d).await;
                }
                None => {
                    up.abort().await;
                    return Err(e);
                }
            },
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
            return Ok(BackendSpec::Local {
                path: std::path::PathBuf::from(p),
            });
        }
        if s == "drive" || s == "gdrive" {
            return Ok(BackendSpec::Drive);
        }
        Err(Error::Invalid(format!(
            "unknown backend '{s}' (use 'drive' or 'local:/path')"
        )))
    }

    pub fn display(&self) -> String {
        match self {
            BackendSpec::Local { path } => format!("local:{}", path.display()),
            BackendSpec::Drive => "drive".into(),
        }
    }
}
