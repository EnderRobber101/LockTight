//! The Internet connection drops in the middle of an upload or a download.
//!
//! A short cut is waited out and the job finishes as if nothing happened. A cut longer than
//! the job's patience stops it cleanly: nothing half done is published, no partial file is left
//! where a restore was going, and the same job runs again once the connection is back.

use async_trait::async_trait;
use bytes::Bytes;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{
    Backend, BackendSpec, BlobUpload, DynBackend, ObjectInfo, ObjectKind, RetryPolicy,
    offline_since, retry,
};
use locktight_core::crypto::KdfParams;
use locktight_core::format::{Geometry, UploadChunk};
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_core::{Error, Result};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const BLOB: u64 = 1024 * 1024;

/// "Is the job waiting for the Internet" is one flag for the whole process, so these tests take
/// turns.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A connection that can be cut: while down, every call fails the way a dropped connection
/// does. `cut_after` cuts it after that many more data requests (uploads and downloads).
struct Line {
    inner: DynBackend,
    down: AtomicBool,
    cut_after: AtomicI64,
    /// Bring the connection back this long after it was cut (none: stays down).
    back_after: std::sync::Mutex<Option<Duration>>,
    refused: AtomicUsize,
}

impl Line {
    fn new(inner: DynBackend) -> Arc<Self> {
        Arc::new(Line {
            inner,
            down: AtomicBool::new(false),
            cut_after: AtomicI64::new(i64::MAX),
            back_after: std::sync::Mutex::new(None),
            refused: AtomicUsize::new(0),
        })
    }

    fn cut_after(&self, n: i64, back_after: Option<Duration>) {
        *self.back_after.lock().unwrap() = back_after;
        self.cut_after.store(n, Ordering::SeqCst);
    }

    fn restore(&self) {
        self.cut_after.store(i64::MAX, Ordering::SeqCst);
        self.down.store(false, Ordering::SeqCst);
    }

    fn gate(self: &Arc<Self>, data: bool) -> Result<()> {
        if data && self.cut_after.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.down.store(true, Ordering::SeqCst);
            if let Some(d) = *self.back_after.lock().unwrap() {
                let me = self.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(d).await;
                    me.restore();
                });
            }
        }
        if self.down.load(Ordering::SeqCst) {
            self.refused.fetch_add(1, Ordering::SeqCst);
            return Err(Error::Network("simulated outage: no route to host".into()));
        }
        Ok(())
    }
}

struct LineBackend(Arc<Line>);

#[async_trait]
impl Backend for LineBackend {
    fn describe(&self) -> String {
        "line".into()
    }
    async fn prepare(&self) -> Result<()> {
        self.0.gate(false)?;
        self.0.inner.prepare().await
    }
    async fn put_named(&self, kind: ObjectKind, name: &str, data: Bytes) -> Result<String> {
        self.0.gate(false)?;
        self.0.inner.put_named(kind, name, data).await
    }
    async fn create_named(&self, kind: ObjectKind, name: &str, data: Bytes) -> Result<String> {
        self.0.gate(false)?;
        self.0.inner.create_named(kind, name, data).await
    }
    async fn get_named(&self, kind: ObjectKind, name: &str) -> Result<Option<Bytes>> {
        self.0.gate(false)?;
        self.0.inner.get_named(kind, name).await
    }
    async fn list(&self) -> Result<Vec<ObjectInfo>> {
        self.0.gate(false)?;
        self.0.inner.list().await
    }
    async fn begin_blob(&self, blob_id: &[u8; 16], total: u64) -> Result<Box<dyn BlobUpload>> {
        self.0.gate(false)?;
        Ok(Box::new(LineUpload {
            inner: self.0.inner.begin_blob(blob_id, total).await?,
            line: self.0.clone(),
        }))
    }
    async fn read_range(&self, id: &str, offset: u64, len: u64) -> Result<Bytes> {
        self.0.gate(true)?;
        // Long enough that other requests are still running when the line is cut.
        tokio::time::sleep(Duration::from_millis(5)).await;
        self.0.inner.read_range(id, offset, len).await
    }
    async fn delete(&self, id: &str) -> Result<()> {
        self.0.gate(false)?;
        self.0.inner.delete(id).await
    }
    async fn trash(&self, id: &str) -> Result<()> {
        self.0.gate(false)?;
        self.0.inner.trash(id).await
    }
    async fn space(&self) -> Result<Option<locktight_core::storage::Space>> {
        self.0.inner.space().await
    }
}

struct LineUpload {
    inner: Box<dyn BlobUpload>,
    line: Arc<Line>,
}

#[async_trait]
impl BlobUpload for LineUpload {
    async fn put_chunk(&mut self, chunk: &UploadChunk) -> Result<()> {
        self.line.gate(true)?;
        tokio::time::sleep(Duration::from_millis(5)).await;
        self.inner.put_chunk(chunk).await
    }
    async fn finish(&mut self) -> Result<String> {
        self.line.gate(false)?;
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
    root: PathBuf,
    v: Vault,
    line: Arc<Line>,
    words: String,
}

/// Retries as in the app, but quick: a lost connection is waited out for `patience`.
fn policy(patience: Duration) -> RetryPolicy {
    RetryPolicy {
        max_attempts: 4,
        base_delay: Duration::from_millis(2),
        max_delay: Duration::from_millis(20),
        offline_patience: patience,
        wait_for_sign_in: false,
    }
}

async fn fixture(patience: Duration) -> Fx {
    fixture_with(patience, Settings::default().lease_secs).await
}

async fn fixture_with(patience: Duration, lease_secs: u64) -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let drive = root.join("drive");
    let home = Home::new(root.join("home")).unwrap();
    let line = Line::new(Arc::new(LocalBackend::new(&drive)));
    let backend: DynBackend = Arc::new(LineBackend(line.clone()));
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
            retry: policy(patience),
            lease_settle: Duration::ZERO,
            lease_secs,
            upload_chunk: 256 * 1024,
            slice_size: 256 * 1024,
            upload_concurrency: 3,
            download_concurrency: 4,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&seed.to_words()).await.unwrap();
    v.set_parity(4, 2).await.unwrap();
    Fx {
        _tmp: tmp,
        root,
        v,
        line,
        words: seed.to_words().to_string(),
    }
}

fn write_files(dir: &Path, n: usize, seed: u64) {
    std::fs::create_dir_all(dir).unwrap();
    for i in 0..n {
        std::fs::write(
            dir.join(format!("f{i}.bin")),
            rnd(BLOB as usize - 100 * 1024, seed + i as u64),
        )
        .unwrap();
    }
}

async fn assert_reads_back(v: &mut Vault, dir: &str, n: usize, seed: u64) {
    for i in 0..n {
        let got = v.read_to_memory(&format!("/{dir}/f{i}.bin")).await.unwrap();
        assert!(
            got == rnd(BLOB as usize - 100 * 1024, seed + i as u64),
            "/{dir}/f{i}.bin differs"
        );
    }
}

/// Everything in `dir`, hidden files included.
fn entries(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_short_outage_during_an_upload_is_waited_out() {
    let _turn = SERIAL.lock().await;
    let mut fx = fixture(Duration::from_secs(20)).await;
    let src = fx.root.join("src/photos");
    write_files(&src, 8, 1);
    // Cut the line a few chunks in, while several blobs are on their way, for 1.5 seconds.
    fx.line.cut_after(6, Some(Duration::from_millis(1500)));
    let watch = {
        let saw = Arc::new(AtomicBool::new(false));
        let s2 = saw.clone();
        let t = tokio::spawn(async move {
            for _ in 0..400 {
                if offline_since().is_some() {
                    s2.store(true, Ordering::SeqCst);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        (saw, t)
    };
    let plan = fx.v.plan_put(std::slice::from_ref(&src), "/").unwrap();
    let t = Instant::now();
    fx.v.execute_put(plan).await.unwrap();
    let took = t.elapsed();
    assert!(
        fx.line.refused.load(Ordering::SeqCst) > 0,
        "the line was never cut"
    );
    assert!(took >= Duration::from_millis(1400), "finished in {took:?}");
    watch.1.abort();
    assert!(
        watch.0.load(Ordering::SeqCst),
        "the job never reported that it was waiting for the Internet"
    );
    assert_eq!(
        offline_since(),
        None,
        "still reported as offline afterwards"
    );
    assert_reads_back(&mut fx.v, "photos", 8, 1).await;
    let rep = fx.v.verify(true).await.unwrap();
    assert!(rep.is_clean(), "{rep:?}");
    assert!(rep.orphan_blobs.is_empty(), "{:?}", rep.orphan_blobs);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_outage_stops_an_upload_cleanly_and_it_runs_again_later() {
    let _turn = SERIAL.lock().await;
    let mut fx = fixture(Duration::from_millis(400)).await;
    let src = fx.root.join("src/docs");
    write_files(&src, 8, 50);
    let before = fx.v.version();

    // The line goes down for good part way through. With at most 3 blobs uploading at once
    // and 4 chunks per blob, a 13th chunk means at least one blob is already complete on
    // Drive when the line drops. An upload reads the newest file list first, so that is the
    // 14th request.
    fx.line.cut_after(14, None);
    let plan = fx.v.plan_put(std::slice::from_ref(&src), "/").unwrap();
    let t = Instant::now();
    let err = fx.v.execute_put(plan).await.unwrap_err();
    assert!(err.is_network(), "{err}");
    assert!(
        t.elapsed() >= Duration::from_millis(400),
        "gave up after {:?}, before its patience ran out",
        t.elapsed()
    );
    let on_drive_after_cut = walk(&fx.root.join("drive"))
        .iter()
        .filter(|p| p.is_file())
        .count();
    // Nothing was published: same version, and the files are not in the vault.
    assert_eq!(fx.v.version(), before);
    assert!(fx.v.read_to_memory("/docs/f0.bin").await.is_err());

    // Back online: the vault reopens fine and the same upload runs to the end.
    fx.line.restore();
    let rep = fx.v.verify(false).await.unwrap();
    assert!(rep.is_clean(), "{rep:?}");
    let on_drive_before_retry = walk(&fx.root.join("drive"))
        .iter()
        .filter(|p| p.is_file())
        .count();
    let plan = fx.v.plan_put(std::slice::from_ref(&src), "/").unwrap();
    fx.v.execute_put(plan).await.unwrap();
    assert!(fx.v.version() > before);
    eprintln!(
        "files on the stand-in Drive: {on_drive_after_cut} after the cut, {on_drive_before_retry} before the retry, {} after it",
        walk(&fx.root.join("drive"))
            .iter()
            .filter(|p| p.is_file())
            .count()
    );
    assert_reads_back(&mut fx.v, "docs", 8, 50).await;
    // The encrypted upload queue on this Mac is empty again.
    let spool = fx.root.join("home");
    let leftover: Vec<_> = walk(&spool)
        .into_iter()
        .filter(|p| p.to_string_lossy().contains("upload-spool") && p.is_file())
        .collect();
    assert!(leftover.is_empty(), "spool leftovers: {leftover:?}");

    // Blobs the cut-off upload had already sent are leftovers that Clean Up removes; after it,
    // the vault is clean and complete.
    let gc = fx.v.plan_gc(None).await.unwrap();
    let leftovers = gc.orphans.len() + gc.strays.len();
    assert!(
        leftovers >= 1,
        "expected the finished blob of the cut-off upload as a leftover"
    );
    fx.v.execute_gc(gc).await.unwrap();
    let rep = fx.v.verify(true).await.unwrap();
    assert!(rep.is_clean(), "{rep:?}");
    assert!(rep.orphan_blobs.is_empty(), "{:?}", rep.orphan_blobs);
    eprintln!("Clean Up removed {leftovers} leftover(s) of the cut-off upload");
    assert_reads_back(&mut fx.v, "docs", 8, 50).await;
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk(&p));
            }
            out.push(p);
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn downloads_wait_out_a_short_outage_and_a_long_one_leaves_no_partial_file() {
    let _turn = SERIAL.lock().await;
    let mut fx = fixture(Duration::from_secs(20)).await;
    let data = rnd(6 * BLOB as usize, 7);
    let src = fx.root.join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("movie.bin"), &data).unwrap();
    let plan = fx.v.plan_put(&[src.join("movie.bin")], "/").unwrap();
    fx.v.execute_put(plan).await.unwrap();

    // Short cut in the middle of a restore: it finishes and the file is exact.
    let out1 = fx.root.join("restore1");
    std::fs::create_dir_all(&out1).unwrap();
    fx.line.cut_after(4, Some(Duration::from_millis(1000)));
    fx.v.get("/movie.bin", &out1, false).await.unwrap();
    assert!(
        fx.line.refused.load(Ordering::SeqCst) > 0,
        "the line was never cut"
    );
    assert!(std::fs::read(out1.join("movie.bin")).unwrap() == data);
    assert_eq!(entries(&out1), vec!["movie.bin".to_string()]);

    // Long cut: the restore stops, and the folder holds nothing, not even a hidden temp file.
    fx.v.settings.retry = policy(Duration::from_millis(300));
    let out2 = fx.root.join("restore2");
    std::fs::create_dir_all(&out2).unwrap();
    fx.line.cut_after(4, None);
    let err = fx.v.get("/movie.bin", &out2, false).await.unwrap_err();
    assert!(err.is_network(), "{err}");
    assert!(
        entries(&out2).is_empty(),
        "left behind: {:?}",
        entries(&out2)
    );

    // Back online, the same restore works.
    fx.line.restore();
    fx.v.get("/movie.bin", &out2, false).await.unwrap();
    assert!(std::fs::read(out2.join("movie.bin")).unwrap() == data);
    assert_eq!(entries(&out2), vec!["movie.bin".to_string()]);
}

#[tokio::test]
async fn reads_someone_waits_on_do_not_wait_for_the_connection() {
    let _turn = SERIAL.lock().await;
    let patient = policy(Duration::from_millis(300));
    let tries = AtomicUsize::new(0);
    let offline = || {
        tries.fetch_add(1, Ordering::SeqCst);
        async { Err::<(), _>(Error::Network("no route to host".into())) }
    };

    // A job keeps trying until its patience runs out.
    let t = Instant::now();
    assert!(
        retry(&patient, "job", offline)
            .await
            .unwrap_err()
            .is_network()
    );
    assert!(t.elapsed() >= Duration::from_millis(300));
    assert!(tries.load(Ordering::SeqCst) > patient.max_attempts as usize);

    // A Finder read gives up after its usual number of tries.
    tries.store(0, Ordering::SeqCst);
    let quick = patient.interactive();
    assert!(
        retry(&quick, "read", offline)
            .await
            .unwrap_err()
            .is_network()
    );
    assert_eq!(tries.load(Ordering::SeqCst), quick.max_attempts as usize);
    assert_eq!(
        RetryPolicy::default().interactive().offline_patience,
        Duration::ZERO
    );
    assert_eq!(
        RetryPolicy::default().offline_patience,
        Duration::from_secs(15 * 60)
    );

    // A server error is not a lost connection: it is not waited out.
    tries.store(0, Ordering::SeqCst);
    let busy = || {
        tries.fetch_add(1, Ordering::SeqCst);
        async { Err::<(), _>(Error::Transient("Drive API 503".into())) }
    };
    assert!(retry(&patient, "busy", busy).await.is_err());
    assert_eq!(tries.load(Ordering::SeqCst), patient.max_attempts as usize);
    assert_eq!(offline_since(), None);
}

/// An upload in the app (one a person can stop) outlasts any outage: far longer than the
/// patience of a command, it continues with what was not sent yet and leaves nothing behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_someone_can_stop_waits_out_a_long_outage() {
    let _turn = SERIAL.lock().await;
    let mut fx = fixture(Duration::from_millis(100)).await;
    let src = fx.root.join("src/trip");
    write_files(&src, 8, 70);
    let before = fx.v.version();
    fx.line.cut_after(13, Some(Duration::from_millis(2500)));
    let plan = fx.v.plan_put(std::slice::from_ref(&src), "/").unwrap();
    fx.v.progress.control.open();
    let t = Instant::now();
    fx.v.execute_put(plan).await.unwrap();
    fx.v.progress.control.end();
    assert!(t.elapsed() >= Duration::from_millis(2400), "never waited");
    assert_eq!(fx.v.version(), before + 1);
    assert_reads_back(&mut fx.v, "trip", 8, 70).await;
    let rep = fx.v.verify(true).await.unwrap();
    assert!(rep.is_clean(), "{rep:?}");
    assert!(rep.orphan_blobs.is_empty(), "{:?}", rep.orphan_blobs);
}

/// While an upload waits out an outage its lease runs out, and another Mac takes the vault
/// over. The upload must then record nothing and remove what it had sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vault_taken_over_during_an_outage_is_left_alone() {
    let _turn = SERIAL.lock().await;
    let mut fx = fixture_with(Duration::from_millis(100), 1).await;
    let src = fx.root.join("src/trip");
    write_files(&src, 8, 90);
    let drive = fx.root.join("drive");
    let home_b = Home::new(fx.root.join("home-b")).unwrap();
    let mut b = Vault::recover(
        &home_b,
        BackendSpec::Local {
            path: drive.clone(),
        },
        Arc::new(LocalBackend::new(&drive)),
        &fx.words,
        b"pw-b",
        KdfParams::INSECURE_FAST,
        Settings {
            retry: RetryPolicy::fast(),
            lease_settle: Duration::ZERO,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    fx.line.cut_after(13, None);
    let plan = fx.v.plan_put(std::slice::from_ref(&src), "/").unwrap();
    fx.v.progress.control.open();
    let line = fx.line.clone();
    let done = AtomicBool::new(false);
    let upload = async {
        let r = tokio::time::timeout(Duration::from_secs(30), fx.v.execute_put(plan)).await;
        done.store(true, Ordering::SeqCst);
        r.expect("the upload never ended")
    };
    let (r, theirs) = tokio::join!(upload, async {
        while !line.down.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert!(!done.load(Ordering::SeqCst));
        let plan = b.plan_takeover().await.unwrap();
        b.take_over_writer(plan.token, true).await.unwrap();
        line.restore();
        b.version()
    });
    fx.v.progress.control.end();
    let e = r.unwrap_err();
    assert!(matches!(e, Error::Locked(_)), "{e}");
    // The other Mac's vault is untouched, and none of the upload's files stay behind.
    b.sync_down(false).await.unwrap();
    assert_eq!(b.version(), theirs);
    let rep = b.verify(true).await.unwrap();
    assert!(rep.is_clean(), "{rep:?}");
    assert!(rep.orphan_blobs.is_empty(), "{:?}", rep.orphan_blobs);
}
