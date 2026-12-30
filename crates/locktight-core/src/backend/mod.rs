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
use crate::format::{BlobBytes, UploadChunk, blob_name};
use async_trait::async_trait;
use bytes::Bytes;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObjectKind {
    Blob,
    Catalog,
    VaultConfig,
    Lock,
}

/// The largest a real object of this kind can be. What claims to be larger is not read.
pub(crate) fn max_size(kind: ObjectKind) -> u64 {
    match kind {
        ObjectKind::Catalog | ObjectKind::Blob => 4 << 30,
        ObjectKind::VaultConfig | ObjectKind::Lock => 16 << 20,
    }
}

#[derive(Clone, Debug)]
pub struct ObjectInfo {
    pub name: String,
    pub id: String,
    pub size: u64,
    /// Hex SHA-256 of the contents, where the storage knows it. Google Drive does.
    pub sha256: Option<String>,
}

#[async_trait]
pub trait Backend: Send + Sync {
    fn describe(&self) -> String;

    /// Create the LockTight folder if it does not exist yet. Nothing that only reads does that.
    async fn prepare(&self) -> Result<()>;

    /// The folder to use is the one with the object `name`: the settings file of a vault or a
    /// backup. Only on Google Drive can that be another than the usual one.
    fn look_for(&self, _name: &str) {}

    /// Whether a list can be some seconds behind what was stored or deleted.
    fn lists_lag(&self) -> bool {
        false
    }

    /// The folder on this Mac that the objects are in, if they are on a disk.
    fn local_folder(&self) -> Option<std::path::PathBuf> {
        None
    }

    /// Create or replace a small named object (vault config, lock, catalog snapshot). `kind` is
    /// only a hint for diagnostics and fault injection; it is never stored.
    async fn put_named(&self, kind: ObjectKind, name: &str, data: Bytes) -> Result<String>;

    async fn get_named(&self, kind: ObjectKind, name: &str) -> Result<Option<Bytes>>;

    /// Create a small object called `name` next to any that already has that name, which stays
    /// as it is. Returns the new object's own id.
    async fn create_named(&self, kind: ObjectKind, name: &str, data: Bytes) -> Result<String>;

    /// Every object called `name`, each with its own id, oldest first. There are several while a
    /// damaged one is being replaced, or after that was interrupted. One that is far larger than
    /// it can be, or that cannot be read, comes back empty. One that another program removes
    /// meanwhile is left out: it is not damaged.
    async fn get_copies(&self, kind: ObjectKind, name: &str) -> Result<Vec<(String, Bytes)>> {
        let mut out = Vec::new();
        for o in self.list().await?.into_iter().filter(|o| o.name == name) {
            let data = if o.size == 0 || o.size > max_size(kind) {
                Bytes::new()
            } else {
                match self.read_range(&o.id, 0, o.size).await {
                    Err(Error::NotFound(_)) => continue,
                    // Another copy may be good.
                    Err(e) if e.is_about_the_object() => {
                        tracing::warn!("one copy of a file in storage cannot be read: {e}");
                        Bytes::new()
                    }
                    r => r?,
                }
            };
            out.push((o.id, data));
        }
        Ok(out)
    }

    /// Every file in the LockTight folder (subfolders and partial uploads are skipped).
    async fn list(&self) -> Result<Vec<ObjectInfo>>;

    /// Start a resumable upload of one blob of exactly `total` bytes (named by its blob id).
    async fn begin_blob(&self, blob_id: &[u8; 16], total: u64) -> Result<Box<dyn BlobUpload>>;

    async fn read_range(&self, id: &str, offset: u64, len: u64) -> Result<Bytes>;

    /// Delete an object for good (garbage collection, replaced snapshots).
    async fn delete(&self, id: &str) -> Result<()>;

    /// Move an object to the provider's trash, where the user can still restore it (Google Drive
    /// keeps trashed files for 30 days; the local backend uses `LockTight/Trash`). Already gone
    /// is not an error.
    async fn trash(&self, id: &str) -> Result<()>;

    /// What a person should know about that trash, as sentences.
    fn about_trash(&self) -> String {
        "What is in the trash takes up space until the trash is emptied.".into()
    }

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
    /// Also wait when Google signed this Mac out, until someone signs in again (`patient`).
    pub wait_for_sign_in: bool,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        RetryPolicy {
            max_attempts: 8,
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(64),
            offline_patience: Duration::from_secs(15 * 60),
            wait_for_sign_in: false,
        }
    }
}

/// While waiting for the connection, try again at least this often.
const OFFLINE_POLL: Duration = Duration::from_secs(20);
/// While waiting for a new sign-in, look for it this often (on this Mac; Google is not asked).
const SIGN_IN_POLL: Duration = Duration::from_secs(3);
/// A job that has been waiting for longer than this no longer keeps the Mac awake.
const KEEP_AWAKE_FOR: i64 = 15 * 60;

impl RetryPolicy {
    pub fn fast() -> Self {
        RetryPolicy {
            max_attempts: 12,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(5),
            offline_patience: Duration::ZERO,
            wait_for_sign_in: false,
        }
    }

    /// The same policy for a job that a person can stop at any time: it waits for a lost
    /// connection, or for a new Google sign-in, as long as it takes, and then continues.
    pub fn patient(self) -> Self {
        RetryPolicy {
            offline_patience: Duration::MAX,
            wait_for_sign_in: true,
            ..self
        }
    }

    /// The same policy without waiting for a lost connection: for reads someone is waiting on
    /// (a file opened in Finder), which should fail in about a minute, not hang for minutes.
    pub fn interactive(self) -> Self {
        RetryPolicy {
            offline_patience: Duration::ZERO,
            wait_for_sign_in: false,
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
static OFFLINE_SINCE: AtomicI64 = AtomicI64::new(0);
/// When Google refused this Mac's sign-in (Unix seconds), or 0 while it works. Unlike the
/// connection, this is known whether or not anything waits for it.
static SIGNED_OUT_SINCE: AtomicI64 = AtomicI64::new(0);

fn since(at: &AtomicI64) -> Option<i64> {
    Some(at.load(Ordering::Relaxed)).filter(|&t| t != 0)
}

/// Set `at` to now if it is not set; whether that was longer ago than `KEEP_AWAKE_FOR`.
fn start(at: &AtomicI64) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1)
        .max(1);
    match at.compare_exchange(0, now, Ordering::Relaxed, Ordering::Relaxed) {
        Ok(_) => false,
        Err(from) => now - from > KEEP_AWAKE_FOR,
    }
}

/// Since when operations have been waiting for a lost connection, if they are.
pub fn offline_since() -> Option<i64> {
    since(&OFFLINE_SINCE)
}

/// Since when Google has refused this Mac's sign-in, if it does.
pub fn signed_out_since() -> Option<i64> {
    since(&SIGNED_OUT_SINCE)
}

/// Nothing gets through to the storage right now.
pub(crate) fn cut_off() -> bool {
    offline_since().is_some() || signed_out_since().is_some()
}

pub(crate) fn mark_online() {
    if OFFLINE_SINCE.swap(0, Ordering::Relaxed) != 0 {
        crate::power::set_waiting(false);
    }
}

pub(crate) fn mark_signed_in() {
    if SIGNED_OUT_SINCE.swap(0, Ordering::Relaxed) != 0 {
        crate::power::set_waiting(false);
    }
}

pub(crate) fn mark_signed_out() {
    start(&SIGNED_OUT_SINCE);
}

/// An operation is waiting. After a while the Mac may go to sleep over it.
fn wait_on(at: &AtomicI64) {
    if start(at) {
        crate::power::set_waiting(true);
    }
}

/// The retry decision for one operation: server errors get `max_attempts` tries with
/// exponential backoff; a lost connection is waited out for up to `offline_patience`, trying
/// again at least every 20 seconds; a refused sign-in only with `wait_for_sign_in`.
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
                wait_on(&OFFLINE_SINCE);
                let d = policy.delay(self.attempt).min(OFFLINE_POLL);
                self.attempt = (self.attempt + 1).min(16);
                return Some(d);
            }
            // Gave up: this one is no longer waiting. Others still waiting set it again.
            mark_online();
            return None;
        }
        if matches!(e, Error::SignedOut) && policy.wait_for_sign_in {
            wait_on(&SIGNED_OUT_SINCE);
            return Some(policy.max_delay.min(SIGN_IN_POLL));
        }
        if e.is_transient() && self.attempt + 1 < policy.max_attempts {
            let d = policy.delay(self.attempt);
            self.attempt += 1;
            return Some(d);
        }
        None
    }
}

/// Google may not show a new file in a list for some seconds, and nothing promises how long that
/// takes. So before one counts as gone, `look` is done again until `whole` finds everything
/// there, up to four times in about five seconds.
pub async fn look_again<T, F, Fut>(
    backend: &DynBackend,
    policy: &RetryPolicy,
    mut look: F,
    whole: impl Fn(&T) -> bool,
) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    let mut looks = 0;
    loop {
        let seen = look().await?;
        if looks == 4 || !backend.lists_lag() || whole(&seen) {
            return Ok(seen);
        }
        tokio::time::sleep(policy.delay(looks)).await;
        looks += 1;
    }
}

/// The files in storage, asked for as in [`look_again`].
pub async fn list_whole(
    backend: &DynBackend,
    policy: &RetryPolicy,
    whole: impl Fn(&[ObjectInfo]) -> bool,
) -> Result<Vec<ObjectInfo>> {
    let look = || retry(policy, "list folder", || backend.list());
    look_again(backend, policy, look, |l: &Vec<ObjectInfo>| whole(l)).await
}

/// Files of a file list by their ids: those that it uses, and those that it has no use for any
/// more and that wait to be deleted.
#[derive(Default)]
pub(crate) struct InUse {
    pub used: HashSet<String>,
    pub queued: HashSet<String>,
}

/// The files in storage, and what the file list said about them when storage was asked. By the
/// time the answer is there, another program can have uploaded files that are in use now and not
/// in the answer, and deleted others that are still in it.
#[derive(Default)]
pub(crate) struct Stored {
    pub objects: Vec<ObjectInfo>,
    /// The version of the file list then.
    pub version: Option<u64>,
    sizes: HashMap<String, u64>,
    then: InUse,
}

impl Stored {
    pub fn new(objects: Vec<ObjectInfo>, then: InUse) -> Stored {
        let sizes = objects.iter().map(|o| (o.id.clone(), o.size)).collect();
        Stored {
            objects,
            version: None,
            sizes,
            then,
        }
    }

    /// Whether the file list had this file when storage was asked.
    pub fn was_known(&self, id: &str) -> bool {
        self.then.used.contains(id) || self.then.queued.contains(id)
    }

    pub fn size_of(&self, id: &str) -> Option<u64> {
        self.sizes.get(id).copied()
    }

    /// Whether this file came into use after storage was asked. The answer says nothing about it.
    pub fn is_newer(&self, id: &str) -> bool {
        !self.sizes.contains_key(id) && !self.then.used.contains(id)
    }

    /// Whether this file is there with `size` bytes, as far as anybody knows.
    pub fn has(&self, id: &str, size: u64) -> bool {
        self.size_of(id) == Some(size) || self.is_newer(id)
    }
}

/// The files in a place that LockTight may not have used yet.
pub async fn list_if_any(backend: &DynBackend, policy: &RetryPolicy) -> Result<Vec<ObjectInfo>> {
    match retry(policy, "list folder", || backend.list()).await {
        Err(Error::StorageGone(_)) => Ok(Vec::new()),
        r => r,
    }
}

/// An error if storage has no files at all, as when its folder was moved to the trash. That says
/// nothing about one of them.
pub async fn still_there(backend: &DynBackend, policy: &RetryPolicy) -> Result<()> {
    if retry(policy, "list folder", || backend.list())
        .await?
        .is_empty()
    {
        return Err(Error::StorageGone(format!(
            "{} has no files any more",
            backend.describe()
        )));
    }
    Ok(())
}

/// `len` bytes at `off` of an object. The inner error is about this object, while storage as a
/// whole works: it is gone, too short, or in a bad place on the disk.
pub async fn read_if_good(
    backend: &DynBackend,
    policy: &RetryPolicy,
    what: &str,
    id: &str,
    (off, len): (u64, u64),
) -> Result<std::result::Result<Bytes, Error>> {
    let mut again = false;
    loop {
        let e = match retry(policy, what, || backend.read_range(id, off, len)).await {
            Ok(b) if b.len() as u64 == len => return Ok(Ok(b)),
            Ok(_) => Error::Integrity("the stored file is shorter than it should be".into()),
            Err(e) if e.is_about_the_object() => e,
            Err(e) => return Err(e),
        };
        if again {
            tracing::warn!("{what}: {id} cannot be read: {e}");
            return Ok(Err(e));
        }
        still_there(backend, policy).await?;
        again = true;
    }
}

/// [`read_if_good`], with zeros for what cannot be read and the reason. A disk can be bad in one
/// place only, so there a run is read again in pieces of `step` bytes.
pub async fn read_around(
    backend: &DynBackend,
    policy: &RetryPolicy,
    what: &str,
    id: &str,
    (off, len): (u64, u64),
    step: usize,
) -> Result<(Bytes, Option<Error>)> {
    let why = match read_if_good(backend, policy, what, id, (off, len)).await? {
        Ok(b) => return Ok((b, None)),
        Err(e) => e,
    };
    let mut all = vec![0u8; len as usize];
    if matches!(why, Error::Io(_)) {
        for (at, part) in (off..).step_by(step).zip(all.chunks_mut(step)) {
            match backend.read_range(id, at, part.len() as u64).await {
                Ok(b) if b.len() == part.len() => part.copy_from_slice(&b),
                Err(e) if !e.is_about_the_object() => return Err(e),
                _ => {}
            }
        }
        still_there(backend, policy).await?;
    }
    Ok((all.into(), Some(why)))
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

/// How often one object is started over because the provider dropped its unfinished upload, or
/// stored something else than what was sent.
const MAX_RESTARTS: usize = 3;

/// The bytes of an object to upload, readable again from the start.
#[async_trait]
pub(crate) trait ObjectSource: Send {
    /// The next `n` bytes, which begin at `offset`: in order, and again from 0 if the upload
    /// starts over.
    async fn read(&mut self, offset: u64, n: usize) -> Result<Bytes>;
}

/// A blob that is encrypted while it is sent.
pub(crate) struct SealedNow<P>(pub Arc<BlobBytes<P>>);

#[async_trait]
impl<P: AsRef<[u8]> + Send + Sync + 'static> ObjectSource for SealedNow<P> {
    async fn read(&mut self, offset: u64, n: usize) -> Result<Bytes> {
        let blob = self.0.clone();
        tokio::task::spawn_blocking(move || blob.read(offset, n))
            .await
            .map_err(|e| Error::Backend(e.to_string()))
    }
}

/// A whole object to upload: a blob or a parity file.
pub(crate) struct NewObject<'a> {
    pub id: &'a [u8; 16],
    pub total: u64,
    /// The size of the pieces it is sent in.
    pub chunk: usize,
    /// Storage ids of objects that have its name already. They stay.
    pub beside: &'a [String],
}

/// Upload one whole object.
///
/// A piece that was cut off continues from the last byte the provider confirmed. Google keeps an
/// unfinished upload for a week; when it is gone, only this object is sent again, after removing
/// whatever the first try left under its name.
pub(crate) async fn send_object(
    backend: &DynBackend,
    policy: &RetryPolicy,
    object: NewObject<'_>,
    progress: &crate::progress::Progress,
    source: &mut dyn ObjectSource,
) -> Result<String> {
    use crate::progress::Progress;
    let NewObject {
        id, total, chunk, ..
    } = object;
    let ctl = &progress.control;
    let mut restarts = 0;
    loop {
        ctl.checkpoint().await?;
        let mut up = ctl
            .unless_stopped(retry(policy, "begin upload", || {
                backend.begin_blob(id, total)
            }))
            .await?;
        let mut off = 0u64;
        let r = async {
            while off < total {
                let n = chunk.min((total - off) as usize);
                let data = match source.read(off, n).await {
                    Ok(d) => d,
                    Err(e) => {
                        up.abort().await;
                        return Err(e);
                    }
                };
                let c = UploadChunk {
                    offset: off,
                    data,
                    last: off + n as u64 == total,
                };
                send_piece(policy, &mut up, &c, progress).await?;
                off += n as u64;
            }
            ctl.unless_stopped_offline(finish_with_retry(policy, &mut up))
                .await
        }
        .await;
        match r {
            Err(Error::UploadLost(why) | Error::UploadDamaged(why)) if restarts < MAX_RESTARTS => {
                tracing::warn!("sending an object again from its start: {why}");
                restarts += 1;
                Progress::sub(&progress.bytes_uploaded, off);
                ctl.unless_stopped(remove_copies(backend, policy, &object))
                    .await?;
            }
            r => return r,
        }
    }
}

/// Delete what an upload left under the object's name. Google may have stored one whose upload was
/// lost at the very end, before the answer with its file id arrived.
async fn remove_copies(
    backend: &DynBackend,
    policy: &RetryPolicy,
    object: &NewObject<'_>,
) -> Result<()> {
    let name = blob_name(object.id);
    for o in retry(policy, "list folder", || backend.list()).await? {
        if o.name == name && !object.beside.contains(&o.id) {
            retry(policy, "delete a lost upload", || backend.delete(&o.id)).await?;
        }
    }
    Ok(())
}

/// Best effort: delete objects that a failed or stopped job had already uploaded. Without a
/// connection the rest are left for Clean Up, which finds them as strays.
pub(crate) async fn delete_unfinished(backend: &DynBackend, ids: &[String]) {
    for id in ids {
        match tokio::time::timeout(Duration::from_secs(20), backend.delete(id)).await {
            Ok(Err(e)) if e.is_network() || matches!(e, Error::SignedOut) => return,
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
