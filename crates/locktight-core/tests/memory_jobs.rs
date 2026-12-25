//! An upload, a backup and a repair hold every blob in memory only once. One test, because it
//! measures the whole program.

use async_trait::async_trait;
use bytes::Bytes;
use locktight_core::Result;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{
    Backend, BackendSpec, BlobUpload, DynBackend, ObjectInfo, ObjectKind, RetryPolicy,
};
use locktight_core::backup::key::BackupKey;
use locktight_core::backup::{Backup, BackupParams, InitOptions};
use locktight_core::catalog::BlobState;
use locktight_core::check::{CheckOptions, CheckOutcome};
use locktight_core::crypto::KdfParams;
use locktight_core::format::{Geometry, UploadChunk, blob_name};
use locktight_core::home::Home;
use locktight_core::memory::{ReturnLarge, footprint};
use locktight_core::vault::{Settings, Vault, new_vault_id};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[global_allocator]
static ALLOCATOR: ReturnLarge = ReturnLarge;

const MIB: u64 = 1 << 20;
const BLOB: u64 = 64 * MIB;

/// Storage that takes a moment for every piece, so that finished blobs wait for their upload.
struct Slow(DynBackend);

struct SlowUpload(Box<dyn BlobUpload>);

#[async_trait]
impl Backend for Slow {
    fn describe(&self) -> String {
        self.0.describe()
    }
    async fn prepare(&self) -> Result<()> {
        self.0.prepare().await
    }
    async fn put_named(&self, kind: ObjectKind, name: &str, data: Bytes) -> Result<String> {
        self.0.put_named(kind, name, data).await
    }
    async fn create_named(&self, kind: ObjectKind, name: &str, data: Bytes) -> Result<String> {
        self.0.create_named(kind, name, data).await
    }
    async fn get_named(&self, kind: ObjectKind, name: &str) -> Result<Option<Bytes>> {
        self.0.get_named(kind, name).await
    }
    async fn list(&self) -> Result<Vec<ObjectInfo>> {
        self.0.list().await
    }
    async fn begin_blob(&self, id: &[u8; 16], total: u64) -> Result<Box<dyn BlobUpload>> {
        Ok(Box::new(SlowUpload(self.0.begin_blob(id, total).await?)))
    }
    async fn read_range(&self, id: &str, offset: u64, len: u64) -> Result<Bytes> {
        self.0.read_range(id, offset, len).await
    }
    async fn delete(&self, id: &str) -> Result<()> {
        self.0.delete(id).await
    }
    async fn trash(&self, id: &str) -> Result<()> {
        self.0.trash(id).await
    }
    async fn space(&self) -> Result<Option<locktight_core::storage::Space>> {
        self.0.space().await
    }
}

#[async_trait]
impl BlobUpload for SlowUpload {
    async fn put_chunk(&mut self, chunk: &UploadChunk) -> Result<()> {
        tokio::time::sleep(Duration::from_millis(60)).await;
        self.0.put_chunk(chunk).await
    }
    async fn finish(&mut self) -> Result<String> {
        self.0.finish().await
    }
    async fn abort(&mut self) {
        self.0.abort().await
    }
}

/// Watches how much more memory this program uses than when the watch began.
struct Watch {
    before: u64,
    done: Arc<AtomicBool>,
    highest: std::thread::JoinHandle<u64>,
}

impl Watch {
    fn begin() -> Watch {
        let done = Arc::new(AtomicBool::new(false));
        let d = done.clone();
        Watch {
            before: footprint().unwrap(),
            done,
            highest: std::thread::spawn(move || {
                let mut highest = 0;
                while !d.load(Ordering::Relaxed) {
                    highest = highest.max(footprint().unwrap());
                    std::thread::sleep(Duration::from_micros(500));
                }
                highest
            }),
        }
    }

    /// The most that was used, in MiB.
    fn end(self, what: &str) -> u64 {
        self.done.store(true, Ordering::Relaxed);
        let grew = self.highest.join().unwrap().saturating_sub(self.before) / MIB;
        eprintln!("{what}: {grew} MiB");
        grew
    }
}

/// Random bytes, so that nothing gets smaller.
fn write_random(path: &Path, mib: u64, seed: u64) {
    use rand::{Rng, SeedableRng};
    let mut data = vec![0u8; (mib * MIB) as usize];
    rand::rngs::StdRng::seed_from_u64(seed).fill_bytes(&mut data);
    std::fs::write(path, data).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_blob_is_in_memory_only_once() {
    if footprint().is_none() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = root.join("src");
    std::fs::create_dir(&src).unwrap();
    for i in 0..18 {
        write_random(&src.join(format!("{i}.bin")), 20, i);
    }
    let home = Home::new(root.join("home")).unwrap();
    let mut limits = Vec::new();

    // A vault. Finished blobs wait on the disk, so only the one being filled is in memory.
    let drive = root.join("drive");
    let backend: DynBackend = Arc::new(Slow(Arc::new(LocalBackend::new(&drive))));
    let (mut v, seed) = Vault::create(
        &home,
        BackendSpec::Local {
            path: drive.clone(),
        },
        backend.clone(),
        new_vault_id(),
        b"pw",
        Geometry::new(BLOB).unwrap(),
        KdfParams::INSECURE_FAST,
        Settings {
            retry: RetryPolicy::fast(),
            lease_settle: Duration::ZERO,
            upload_chunk: (4 * MIB) as usize,
            slice_size: (2 * MIB) as usize,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&seed.to_words()).await.unwrap();
    v.set_parity(4, 2).await.unwrap();
    let w = Watch::begin();
    let plan = v.plan_put(std::slice::from_ref(&src), "/").unwrap();
    v.execute_put(plan).await.unwrap();
    limits.push(("the first upload", w.end("first upload"), 300));

    // One more small file: the newest blob, 40 MiB full, is filled up and sent again.
    std::fs::write(src.join("small.txt"), "a few words").unwrap();
    let w = Watch::begin();
    let plan = v.plan_put(&[src.join("small.txt")], "/").unwrap();
    v.execute_put(plan).await.unwrap();
    limits.push(("a small upload", w.end("small upload"), 120));

    // Two blobs of one group are gone.
    let sealed: Vec<_> = (v.catalog().blobs().unwrap().into_iter())
        .filter(|b| b.state == BlobState::Sealed)
        .map(|b| b.blob_id)
        .collect();
    assert!(sealed.len() >= 4, "{}", sealed.len());
    for id in &sealed[..2] {
        std::fs::remove_file(drive.join("LockTight").join(blob_name(id))).unwrap();
    }
    let opts = CheckOptions {
        restart: true,
        ..Default::default()
    };
    let w = Watch::begin();
    let stop = Arc::new(AtomicBool::new(false));
    let CheckOutcome::Finished(r) = v.check(&opts, stop).await.unwrap() else {
        panic!("nobody paused it");
    };
    assert_eq!(r.damaged_blobs.len(), 2);
    limits.push(("a check", w.end("check"), 140));
    let w = Watch::begin();
    let plan = v.plan_repair().await.unwrap();
    v.execute_repair(plan).await.unwrap();
    limits.push(("a repair", w.end("repair"), 140));
    assert!(v.verify(true).await.unwrap().is_clean());
    drop(v);

    // A backup. Its finished blobs wait in memory: two that are sent, and the next one.
    let (mut b, rep) = Backup::init(
        &home,
        "main",
        BackendSpec::Local {
            path: root.join("backups"),
        },
        Arc::new(Slow(Arc::new(LocalBackend::new(&root.join("backups"))))),
        InitOptions {
            folders: vec![src.clone()],
            excludes: None,
            existing_key: None,
            key_dir: Some(root.join("usb")),
            passphrase: None,
            allow_synced: false,
            params: BackupParams {
                blob_size: BLOB,
                piece_size: (4 * MIB) as usize,
                zstd_level: 3,
                check_fraction: 1.0,
                keep_versions: 2,
                upload_chunk: (4 * MIB) as usize,
                upload_concurrency: 2,
                slice_size: (2 * MIB) as usize,
                retry: RetryPolicy::fast(),
            },
        },
    )
    .await
    .unwrap();
    let key = std::fs::read_to_string(rep.key_file.unwrap()).unwrap();
    b.verify_key(&BackupKey::parse(&key, None).unwrap(), None)
        .unwrap();
    let w = Watch::begin();
    let r = b.run().await.unwrap();
    assert_eq!(r.files_uploaded, 19);
    limits.push(("a backup", w.end("backup"), 3 * 64 + 160));

    for (what, used, limit) in limits {
        assert!(
            used < limit,
            "{what} used {used} MiB more, not under {limit}"
        );
    }
}
