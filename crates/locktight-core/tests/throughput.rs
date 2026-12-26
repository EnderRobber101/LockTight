//! Parallel transfers fill a connection that one stream cannot.
//!
//! Each request to the simulated Drive is held to a fixed speed per connection plus a fixed
//! delay, the way a single TCP stream to Google behaves on a long or busy path. The total
//! speed then depends on how many requests run at once. These tests check that uploads and
//! downloads really do overlap when the settings allow it (the internet speed modes set those
//! settings), and that one at a time stays one at a time.

use async_trait::async_trait;
use bytes::Bytes;
use locktight_core::Result;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{
    Backend, BackendSpec, BlobUpload, DynBackend, ObjectInfo, ObjectKind, RetryPolicy,
};
use locktight_core::crypto::KdfParams;
use locktight_core::format::{Geometry, UploadChunk};
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const BLOB: u64 = 1024 * 1024;
const MIB: f64 = 1024.0 * 1024.0;
/// Delay before each request starts sending (a round trip to Google and back).
const LATENCY: Duration = Duration::from_millis(15);

/// Holds every data request to a fixed speed per connection and counts how many run at once.
/// Uploads get a slower connection than downloads, as on most home lines, so the time spent
/// sending stays well above the time spent compressing and encrypting in a test build.
struct Throttled {
    inner: DynBackend,
    up_per_stream: f64,
    down_per_stream: f64,
    active: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
    /// The files that were downloaded.
    read: Mutex<Vec<String>>,
}

impl Throttled {
    fn new(inner: DynBackend) -> Self {
        Throttled {
            inner,
            up_per_stream: 2.0 * MIB,
            down_per_stream: 4.0 * MIB,
            active: Arc::new(AtomicUsize::new(0)),
            peak: Arc::new(AtomicUsize::new(0)),
            read: Mutex::default(),
        }
    }

    fn reset(&self) {
        self.peak.store(0, Ordering::SeqCst);
        self.read.lock().unwrap().clear();
    }

    fn read(&self) -> Vec<String> {
        self.read.lock().unwrap().clone()
    }

    fn peak(&self) -> usize {
        self.peak.load(Ordering::SeqCst)
    }
}

async fn transfer(active: &AtomicUsize, peak: &AtomicUsize, bytes: usize, per_stream: f64) {
    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
    peak.fetch_max(now, Ordering::SeqCst);
    tokio::time::sleep(LATENCY + Duration::from_secs_f64(bytes as f64 / per_stream)).await;
    active.fetch_sub(1, Ordering::SeqCst);
}

#[async_trait]
impl Backend for Throttled {
    fn describe(&self) -> String {
        format!("throttled({})", self.inner.describe())
    }
    async fn prepare(&self) -> Result<()> {
        self.inner.prepare().await
    }
    async fn put_named(&self, kind: ObjectKind, name: &str, data: Bytes) -> Result<String> {
        self.inner.put_named(kind, name, data).await
    }
    async fn create_named(&self, kind: ObjectKind, name: &str, data: Bytes) -> Result<String> {
        self.inner.create_named(kind, name, data).await
    }
    async fn get_named(&self, kind: ObjectKind, name: &str) -> Result<Option<Bytes>> {
        self.inner.get_named(kind, name).await
    }
    /// With the checksums that Google gives.
    async fn list(&self) -> Result<Vec<ObjectInfo>> {
        let mut all = self.inner.list().await?;
        for o in &mut all {
            let data = self.inner.read_range(&o.id, 0, o.size).await?;
            o.sha256 = Some(hex::encode(Sha256::digest(&data)));
        }
        Ok(all)
    }
    async fn begin_blob(&self, blob_id: &[u8; 16], total: u64) -> Result<Box<dyn BlobUpload>> {
        Ok(Box::new(ThrottledUpload {
            inner: self.inner.begin_blob(blob_id, total).await?,
            active: self.active.clone(),
            peak: self.peak.clone(),
            per_stream: self.up_per_stream,
        }))
    }
    async fn read_range(&self, id: &str, offset: u64, len: u64) -> Result<Bytes> {
        self.read.lock().unwrap().push(id.to_string());
        transfer(&self.active, &self.peak, len as usize, self.down_per_stream).await;
        self.inner.read_range(id, offset, len).await
    }
    async fn delete(&self, id: &str) -> Result<()> {
        self.inner.delete(id).await
    }
    async fn trash(&self, id: &str) -> Result<()> {
        self.inner.trash(id).await
    }
    async fn space(&self) -> Result<Option<locktight_core::storage::Space>> {
        self.inner.space().await
    }
}

struct ThrottledUpload {
    inner: Box<dyn BlobUpload>,
    active: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
    per_stream: f64,
}

#[async_trait]
impl BlobUpload for ThrottledUpload {
    async fn put_chunk(&mut self, chunk: &UploadChunk) -> Result<()> {
        transfer(&self.active, &self.peak, chunk.data.len(), self.per_stream).await;
        self.inner.put_chunk(chunk).await
    }
    async fn finish(&mut self) -> Result<String> {
        self.inner.finish().await
    }
    async fn abort(&mut self) {
        self.inner.abort().await
    }
}

fn rnd(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E3779B97F4A7C15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

struct Fx {
    _tmp: tempfile::TempDir,
    src: std::path::PathBuf,
    out: std::path::PathBuf,
    v: Vault,
    net: Arc<Throttled>,
}

async fn fixture() -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let drive = root.join("drive");
    let home = Home::new(root.join("home")).unwrap();
    let net = Arc::new(Throttled::new(Arc::new(LocalBackend::new(&drive))));
    let backend: DynBackend = net.clone();
    let (mut v, seed) = Vault::create(
        &home,
        BackendSpec::Local {
            path: drive.clone(),
        },
        backend,
        new_vault_id(),
        b"pw",
        Geometry::new(BLOB).unwrap(),
        KdfParams::INSECURE_FAST,
        Settings {
            retry: RetryPolicy::fast(),
            lease_settle: Duration::ZERO,
            upload_chunk: 256 * 1024,
            slice_size: 256 * 1024,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&seed.to_words()).await.unwrap();
    let src = root.join("src");
    let out = root.join("out");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&out).unwrap();
    Fx {
        _tmp: tmp,
        src,
        out,
        v,
        net,
    }
}

/// Upload `blobs` blobs' worth of random data with `uploads` at once; seconds taken.
async fn upload(fx: &mut Fx, name: &str, blobs: usize, uploads: usize) -> f64 {
    let dir = fx.src.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    for i in 0..blobs {
        std::fs::write(
            dir.join(format!("f{i}.bin")),
            rnd(BLOB as usize - 64 * 1024, i as u64 + 1),
        )
        .unwrap();
    }
    fx.v.settings.upload_concurrency = uploads;
    fx.net.reset();
    let plan = fx.v.plan_put(std::slice::from_ref(&dir), "/").unwrap();
    let t = Instant::now();
    fx.v.execute_put(plan).await.unwrap();
    t.elapsed().as_secs_f64()
}

/// Download one file with `downloads` at once; seconds taken.
async fn download(fx: &mut Fx, path: &str, downloads: usize) -> f64 {
    fx.v.settings.download_concurrency = downloads;
    fx.net.reset();
    let dest = fx.out.join(format!("d{downloads}"));
    std::fs::create_dir_all(&dest).unwrap();
    let t = Instant::now();
    fx.v.get(path, &dest, false).await.unwrap();
    t.elapsed().as_secs_f64()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uploads_overlap_when_the_mode_allows_it() {
    let mut fx = fixture().await;
    let one = upload(&mut fx, "one", 8, 1).await;
    let (one_peak, one_read) = (fx.net.peak(), fx.net.read());
    let eight = upload(&mut fx, "eight", 8, 8).await;
    let (eight_peak, eight_read) = (fx.net.peak(), fx.net.read());
    eprintln!(
        "8 blobs: one at a time {one:.2}s (peak {one_peak}), 8 at a time {eight:.2}s (peak {eight_peak})"
    );
    // The first upload makes a second copy of the settings file, and reads it back. Nothing else is
    // downloaded, and above all not the file list, which can be large.
    assert!(one_read.len() <= 2, "{one_read:?}");
    assert!(eight_read.is_empty(), "{eight_read:?}");
    assert_eq!(one_peak, 1, "one upload at a time must stay one at a time");
    assert!(eight_peak >= 4, "only {eight_peak} uploads ran at once");
    assert!(
        one / eight >= 2.5,
        "8 at a time was only {:.1}x faster",
        one / eight
    );
    // Everything still reads back.
    for (dir, n) in [("one", 8), ("eight", 8)] {
        for i in 0..n {
            let got =
                fx.v.read_to_memory(&format!("/{dir}/f{i}.bin"))
                    .await
                    .unwrap();
            assert!(got == rnd(BLOB as usize - 64 * 1024, i as u64 + 1));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_large_file_downloads_over_many_connections() {
    let mut fx = fixture().await;
    // One file spread over 12 blobs, like a large video over several 256 MiB blobs. Each
    // request fetches at most one compression chunk's piece of one blob, so the file needs
    // enough pieces to keep 16 connections busy.
    let data = rnd(12 * BLOB as usize, 99);
    std::fs::write(fx.src.join("movie.bin"), &data).unwrap();
    let plan = fx.v.plan_put(&[fx.src.join("movie.bin")], "/").unwrap();
    fx.v.execute_put(plan).await.unwrap();

    let one = download(&mut fx, "/movie.bin", 1).await;
    let one_peak = fx.net.peak();
    let sixteen = download(&mut fx, "/movie.bin", 16).await;
    let sixteen_peak = fx.net.peak();
    eprintln!(
        "12 MiB file: one connection {one:.2}s (peak {one_peak}), 16 connections {sixteen:.2}s (peak {sixteen_peak})"
    );
    assert_eq!(one_peak, 1);
    assert!(
        sixteen_peak >= 8,
        "only {sixteen_peak} downloads ran at once"
    );
    assert!(
        one / sixteen >= 4.0,
        "16 at a time was only {:.1}x faster",
        one / sixteen
    );
    for d in ["d1", "d16"] {
        assert!(std::fs::read(fx.out.join(d).join("movie.bin")).unwrap() == data);
    }
}
