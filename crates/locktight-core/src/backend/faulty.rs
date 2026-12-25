//! Fault-injecting backend wrapper used by the chaos test suite.
//!
//! * `transient_rate`: probability that any call fails with a retryable error *before* touching
//!   the inner backend (so retries are always safe).
//! * `crash_after`: after this many calls, every call fails permanently, simulating the Mac
//!   losing power or network mid-operation. `last_arrives`: the first of them does its work, and
//!   only its answer is lost.
//! * `at_call`: something happens to the storage just before one call.

use super::*;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

pub struct FaultState {
    transient_rate: Mutex<f64>,
    fail_put_kind: Mutex<Option<ObjectKind>>,
    fail_blobs: std::sync::atomic::AtomicBool,
    damage_created: std::sync::atomic::AtomicBool,
    rng: Mutex<u64>,
    crash_after: AtomicI64,
    last_arrives: std::sync::atomic::AtomicBool,
    at_call: Mutex<Option<(i64, Event)>>,
    pub injected: AtomicU64,
}

type Event = Box<dyn FnOnce() + Send>;

impl FaultState {
    fn next_f64(&self) -> f64 {
        let mut s = self.rng.lock().unwrap();
        *s ^= *s << 13;
        *s ^= *s >> 7;
        *s ^= *s << 17;
        (*s >> 11) as f64 / (1u64 << 53) as f64
    }

    /// Do `call`, unless it fails before it arrives.
    async fn pass<T>(&self, op: &str, call: impl Future<Output = Result<T>>) -> Result<T> {
        let answer_is_lost = self.gate(op)?;
        let r = call.await;
        match answer_is_lost {
            true => Err(crashed(op)),
            false => r,
        }
    }

    /// Whether the call arrives and its answer does not.
    fn gate(&self, op: &str) -> Result<bool> {
        let now = {
            let mut at = self.at_call.lock().unwrap();
            if let Some((left, _)) = at.as_mut() {
                *left -= 1;
            }
            at.take_if(|(left, _)| *left < 0)
        };
        // It may use this storage too.
        if let Some((_, event)) = now {
            event();
        }
        let left = self.crash_after.fetch_sub(1, Ordering::SeqCst);
        if left == 0 && self.last_arrives.load(Ordering::SeqCst) {
            return Ok(true);
        }
        if left <= 0 {
            return Err(crashed(op));
        }
        let rate = *self.transient_rate.lock().unwrap();
        if rate > 0.0 && self.next_f64() < rate {
            self.injected.fetch_add(1, Ordering::Relaxed);
            return Err(Error::Transient(format!("injected fault during {op}")));
        }
        Ok(false)
    }
}

fn crashed(op: &str) -> Error {
    Error::Backend(format!("simulated crash during {op}"))
}

pub struct FaultyBackend {
    inner: DynBackend,
    pub state: Arc<FaultState>,
}

impl FaultyBackend {
    pub fn new(inner: DynBackend, transient_rate: f64, seed: u64) -> Self {
        FaultyBackend {
            inner,
            state: Arc::new(FaultState {
                transient_rate: Mutex::new(transient_rate),
                fail_put_kind: Mutex::new(None),
                fail_blobs: Default::default(),
                damage_created: Default::default(),
                rng: Mutex::new(seed | 1),
                crash_after: AtomicI64::new(i64::MAX),
                last_arrives: Default::default(),
                at_call: Mutex::new(None),
                injected: AtomicU64::new(0),
            }),
        }
    }

    /// Fail permanently after `n` more calls (`None` disables).
    pub fn set_crash_after(&self, n: Option<i64>) {
        self.state
            .crash_after
            .store(n.unwrap_or(i64::MAX), Ordering::SeqCst);
    }

    /// The call at which the crash comes still reaches the storage.
    pub fn set_last_arrives(&self, on: bool) {
        self.state.last_arrives.store(on, Ordering::SeqCst);
    }

    /// Do `f` after `n` more calls, before the next one.
    pub fn at_call(&self, n: i64, f: impl FnOnce() + Send + 'static) {
        *self.state.at_call.lock().unwrap() = Some((n, Box::new(f)));
    }

    /// Whether what [`FaultyBackend::at_call`] was given has not happened yet. It will not now.
    pub fn clear_call(&self) -> bool {
        self.state.at_call.lock().unwrap().take().is_some()
    }

    /// Make every `put_named` of this kind fail permanently (e.g. catalog uploads), simulating
    /// a crash between the local commit and publishing the snapshot.
    pub fn set_fail_put_kind(&self, kind: Option<ObjectKind>) {
        *self.state.fail_put_kind.lock().unwrap() = kind;
    }

    /// Make every new blob upload fail permanently, while everything else works.
    pub fn set_fail_blobs(&self, on: bool) {
        self.state.fail_blobs.store(on, Ordering::SeqCst);
    }

    /// Damage every object made by `create_named` on its way to storage.
    pub fn set_damage_created(&self, on: bool) {
        self.state.damage_created.store(on, Ordering::SeqCst);
    }

    /// Calls left before the simulated crash (for measuring how many calls an operation makes).
    pub fn calls_left(&self) -> i64 {
        self.state.crash_after.load(Ordering::SeqCst)
    }

    pub fn set_transient_rate(&self, rate: f64) {
        *self.state.transient_rate.lock().unwrap() = rate;
    }

    pub fn injected(&self) -> u64 {
        self.state.injected.load(Ordering::Relaxed)
    }
}

#[async_trait]
impl Backend for FaultyBackend {
    fn describe(&self) -> String {
        format!("faulty({})", self.inner.describe())
    }
    async fn prepare(&self) -> Result<()> {
        self.inner.prepare().await
    }
    fn lists_lag(&self) -> bool {
        self.inner.lists_lag()
    }

    fn local_folder(&self) -> Option<std::path::PathBuf> {
        self.inner.local_folder()
    }

    fn look_for(&self, name: &str) {
        self.inner.look_for(name)
    }
    async fn put_named(&self, kind: ObjectKind, name: &str, data: Bytes) -> Result<String> {
        if *self.state.fail_put_kind.lock().unwrap() == Some(kind) {
            return Err(Error::Backend(format!(
                "simulated crash before uploading {name}"
            )));
        }
        let call = self.inner.put_named(kind, name, data);
        self.state.pass("put_named", call).await
    }
    async fn get_named(&self, kind: ObjectKind, name: &str) -> Result<Option<Bytes>> {
        let call = self.inner.get_named(kind, name);
        self.state.pass("get_named", call).await
    }
    async fn create_named(&self, kind: ObjectKind, name: &str, data: Bytes) -> Result<String> {
        if *self.state.fail_put_kind.lock().unwrap() == Some(kind) {
            return Err(Error::Backend(format!(
                "simulated crash before uploading {name}"
            )));
        }
        let mut data = data;
        if self.state.damage_created.load(Ordering::SeqCst) {
            let mut b = data.to_vec();
            b[100] ^= 1;
            data = b.into();
        }
        let call = self.inner.create_named(kind, name, data);
        self.state.pass("create_named", call).await
    }
    async fn get_copies(&self, kind: ObjectKind, name: &str) -> Result<Vec<(String, Bytes)>> {
        let call = self.inner.get_copies(kind, name);
        self.state.pass("get_copies", call).await
    }
    async fn list(&self) -> Result<Vec<ObjectInfo>> {
        self.state.pass("list", self.inner.list()).await
    }
    async fn begin_blob(&self, blob_id: &[u8; 16], total: u64) -> Result<Box<dyn BlobUpload>> {
        if self.state.fail_blobs.load(Ordering::SeqCst) {
            return Err(Error::Backend("simulated failure of a blob upload".into()));
        }
        let call = self.inner.begin_blob(blob_id, total);
        let inner = self.state.pass("begin_blob", call).await?;
        Ok(Box::new(FaultyUpload {
            inner,
            state: self.state.clone(),
        }))
    }
    async fn read_range(&self, id: &str, offset: u64, len: u64) -> Result<Bytes> {
        let call = self.inner.read_range(id, offset, len);
        self.state.pass("read_range", call).await
    }
    async fn delete(&self, id: &str) -> Result<()> {
        self.state.pass("delete", self.inner.delete(id)).await
    }
    async fn trash(&self, id: &str) -> Result<()> {
        self.state.pass("trash", self.inner.trash(id)).await
    }

    fn about_trash(&self) -> String {
        self.inner.about_trash()
    }

    async fn space(&self) -> Result<Option<crate::storage::Space>> {
        self.inner.space().await
    }
}

struct FaultyUpload {
    inner: Box<dyn BlobUpload>,
    state: Arc<FaultState>,
}

#[async_trait]
impl BlobUpload for FaultyUpload {
    async fn put_chunk(&mut self, chunk: &UploadChunk) -> Result<()> {
        let call = self.inner.put_chunk(chunk);
        self.state.pass("put_chunk", call).await
    }
    async fn finish(&mut self) -> Result<String> {
        let call = self.inner.finish();
        self.state.pass("finish_upload", call).await
    }
    async fn abort(&mut self) {
        self.inner.abort().await
    }
}
