//! Storage that watches every encrypted byte it is given, also in uploads that fail later.
//!
//! LockTight's nonces are counters, so the same key must never encrypt two different contents:
//! with AES-GCM that would give away both, and let someone forge more. A blob's key comes from its
//! ID, and a file list's and a lease's key from the salt they begin with; the sealed settings begin
//! with a fresh ML-KEM ciphertext. So one ID, and one beginning, may only ever have one content.

use locktight_core::backend::{BlobUpload, DynBackend, ObjectInfo, ObjectKind};
use locktight_core::error::Result;
use locktight_core::format::UploadChunk;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

type Hash = [u8; 32];

#[derive(Default)]
pub struct Seen {
    chunks: Mutex<HashMap<([u8; 16], u64), Hash>>,
    small: Mutex<HashMap<[u8; 32], Hash>>,
    again: std::sync::atomic::AtomicUsize,
    twice: Mutex<Vec<String>>,
    meanwhile: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// The storage does not say how much room it has, so nothing is refused for that.
    pub keeps_quiet: std::sync::atomic::AtomicBool,
}

impl Seen {
    fn note<K: std::hash::Hash + Eq>(
        &self,
        map: &Mutex<HashMap<K, Hash>>,
        k: K,
        data: &[u8],
        what: String,
    ) {
        let h = locktight_core::crypto::sha256(data);
        match map.lock().unwrap().insert(k, h) {
            Some(old) if old != h => self.twice.lock().unwrap().push(what),
            Some(_) => {
                self.again
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            None => {}
        }
    }

    /// Do this when the next blob is begun, as another program would in the middle of an upload.
    #[allow(dead_code)]
    pub fn at_the_next_blob(&self, f: impl FnOnce() + Send + 'static) {
        *self.meanwhile.lock().unwrap() = Some(Box::new(f));
    }

    /// Fails if a key was used for two contents. Says how much was looked at.
    #[allow(dead_code)]
    pub fn assert_one_content_per_key(&self) -> String {
        let twice = self.twice.lock().unwrap();
        assert!(twice.is_empty(), "one key, two contents: {twice:?}");
        format!(
            "{} parts of blobs and {} small objects, {} sent again unchanged",
            self.chunks.lock().unwrap().len(),
            self.small.lock().unwrap().len(),
            self.again.load(std::sync::atomic::Ordering::Relaxed)
        )
    }
}

pub struct Watch {
    inner: DynBackend,
    seen: Arc<Seen>,
}

impl Watch {
    #[allow(dead_code)]
    pub fn over(inner: DynBackend) -> (DynBackend, Arc<Seen>) {
        let seen = Arc::new(Seen::default());
        (Watch::with(inner, seen.clone()), seen)
    }

    pub fn with(inner: DynBackend, seen: Arc<Seen>) -> DynBackend {
        Arc::new(Watch { inner, seen })
    }

    fn small(&self, kind: ObjectKind, data: &[u8]) {
        let begin: [u8; 32] = data[..32].try_into().unwrap();
        let what = format!("a {kind:?} that begins with {}", hex::encode(&begin[..8]));
        self.seen.note(&self.seen.small, begin, data, what);
    }
}

struct WatchUpload {
    id: [u8; 16],
    inner: Box<dyn BlobUpload>,
    seen: Arc<Seen>,
}

#[async_trait::async_trait]
impl BlobUpload for WatchUpload {
    async fn put_chunk(&mut self, c: &UploadChunk) -> Result<()> {
        let what = format!("blob {} at {}", hex::encode(self.id), c.offset);
        self.seen
            .note(&self.seen.chunks, (self.id, c.offset), &c.data, what);
        self.inner.put_chunk(c).await
    }
    async fn finish(&mut self) -> Result<String> {
        self.inner.finish().await
    }
    async fn abort(&mut self) {
        self.inner.abort().await
    }
}

#[async_trait::async_trait]
impl locktight_core::backend::Backend for Watch {
    fn describe(&self) -> String {
        self.inner.describe()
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
    async fn put_named(&self, k: ObjectKind, name: &str, d: bytes::Bytes) -> Result<String> {
        self.small(k, &d);
        self.inner.put_named(k, name, d).await
    }
    async fn create_named(&self, k: ObjectKind, name: &str, d: bytes::Bytes) -> Result<String> {
        self.small(k, &d);
        self.inner.create_named(k, name, d).await
    }
    async fn get_named(&self, k: ObjectKind, name: &str) -> Result<Option<bytes::Bytes>> {
        self.inner.get_named(k, name).await
    }
    async fn get_copies(&self, k: ObjectKind, name: &str) -> Result<Vec<(String, bytes::Bytes)>> {
        self.inner.get_copies(k, name).await
    }
    async fn list(&self) -> Result<Vec<ObjectInfo>> {
        self.inner.list().await
    }
    async fn begin_blob(&self, id: &[u8; 16], total: u64) -> Result<Box<dyn BlobUpload>> {
        let meanwhile = self.seen.meanwhile.lock().unwrap().take();
        if let Some(f) = meanwhile {
            f();
        }
        Ok(Box::new(WatchUpload {
            id: *id,
            inner: self.inner.begin_blob(id, total).await?,
            seen: self.seen.clone(),
        }))
    }
    async fn read_range(&self, id: &str, offset: u64, len: u64) -> Result<bytes::Bytes> {
        self.inner.read_range(id, offset, len).await
    }
    async fn delete(&self, id: &str) -> Result<()> {
        self.inner.delete(id).await
    }
    async fn trash(&self, id: &str) -> Result<()> {
        self.inner.trash(id).await
    }
    async fn space(&self) -> Result<Option<locktight_core::storage::Space>> {
        if self
            .seen
            .keeps_quiet
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Ok(None);
        }
        self.inner.space().await
    }
}
