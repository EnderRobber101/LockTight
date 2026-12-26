//! Things real Macs do to a file store: tags, files that change or cannot be read, two names a
//! disk sees as one, a newer version of LockTight on another Mac, and an upload that is paused
//! or stopped.

use async_trait::async_trait;
use bytes::Bytes;
use locktight_core::attrs::Attrs;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{
    Backend, BackendSpec, BlobUpload, DynBackend, ObjectInfo, ObjectKind, RetryPolicy,
};
use locktight_core::backup::key::BackupKey;
use locktight_core::backup::restore::{Source, VersionSel};
use locktight_core::backup::{Backup, BackupParams, InitOptions};
use locktight_core::catalog::CatalogOp;
use locktight_core::crypto::{KdfParams, RecoverySeed};
use locktight_core::error::{Error, Result};
use locktight_core::format::{Geometry, UploadChunk};
use locktight_core::home::Home;
use locktight_core::progress::Progress;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

const TAGS: &str = "com.apple.metadata:_kMDItemUserTags";
const FORK: &str = "com.apple.ResourceFork";

/// Google Drive as a slow line that can go down.
struct Line {
    inner: DynBackend,
    ms_per_piece: AtomicU64,
    down: Arc<AtomicBool>,
}

struct LineUpload {
    inner: Box<dyn BlobUpload>,
    ms: u64,
    down: Arc<AtomicBool>,
}

fn up(down: &AtomicBool) -> Result<()> {
    if down.load(Ordering::SeqCst) {
        return Err(Error::Network("the line is down".into()));
    }
    Ok(())
}

#[async_trait]
impl Backend for Line {
    fn describe(&self) -> String {
        self.inner.describe()
    }
    async fn prepare(&self) -> Result<()> {
        up(&self.down)?;
        self.inner.prepare().await
    }
    async fn put_named(&self, kind: ObjectKind, name: &str, data: Bytes) -> Result<String> {
        up(&self.down)?;
        self.inner.put_named(kind, name, data).await
    }
    async fn create_named(&self, kind: ObjectKind, name: &str, data: Bytes) -> Result<String> {
        up(&self.down)?;
        self.inner.create_named(kind, name, data).await
    }
    async fn get_named(&self, kind: ObjectKind, name: &str) -> Result<Option<Bytes>> {
        up(&self.down)?;
        self.inner.get_named(kind, name).await
    }
    async fn list(&self) -> Result<Vec<ObjectInfo>> {
        up(&self.down)?;
        self.inner.list().await
    }
    async fn begin_blob(&self, id: &[u8; 16], total: u64) -> Result<Box<dyn BlobUpload>> {
        up(&self.down)?;
        Ok(Box::new(LineUpload {
            inner: self.inner.begin_blob(id, total).await?,
            ms: self.ms_per_piece.load(Ordering::SeqCst),
            down: self.down.clone(),
        }))
    }
    async fn read_range(&self, id: &str, offset: u64, len: u64) -> Result<Bytes> {
        up(&self.down)?;
        self.inner.read_range(id, offset, len).await
    }
    async fn delete(&self, id: &str) -> Result<()> {
        up(&self.down)?;
        self.inner.delete(id).await
    }
    async fn trash(&self, id: &str) -> Result<()> {
        up(&self.down)?;
        self.inner.trash(id).await
    }
    async fn space(&self) -> Result<Option<locktight_core::storage::Space>> {
        self.inner.space().await
    }
}

#[async_trait]
impl BlobUpload for LineUpload {
    async fn put_chunk(&mut self, chunk: &UploadChunk) -> Result<()> {
        up(&self.down)?;
        tokio::time::sleep(Duration::from_millis(self.ms)).await;
        self.inner.put_chunk(chunk).await
    }
    async fn finish(&mut self) -> Result<String> {
        up(&self.down)?;
        self.inner.finish().await
    }
    async fn abort(&mut self) {
        self.inner.abort().await
    }
}

struct Fx {
    tmp: tempfile::TempDir,
    line: Arc<Line>,
    seed: RecoverySeed,
    v: Vault,
}

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy {
            offline_patience: Duration::from_secs(60),
            wait_for_sign_in: false,
            ..RetryPolicy::fast()
        },
        lease_settle: Duration::ZERO,
        upload_chunk: 256 * 1024,
        upload_concurrency: 2,
        ..Default::default()
    }
}

impl Fx {
    async fn new() -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        let drive = tmp.path().join("drive");
        let line = Arc::new(Line {
            inner: Arc::new(LocalBackend::new(&drive)),
            ms_per_piece: AtomicU64::new(0),
            down: Arc::new(AtomicBool::new(false)),
        });
        let (mut v, seed) = Vault::create(
            &Home::new(tmp.path().join("home")).unwrap(),
            BackendSpec::Local { path: drive },
            line.clone(),
            new_vault_id(),
            b"pw",
            Geometry::new(1024 * 1024).unwrap(),
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap();
        v.confirm_recovery_kit(&seed.to_words()).await.unwrap();
        Fx { tmp, line, seed, v }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.tmp.path().join(rel)
    }

    fn write(&self, rel: &str, data: &[u8]) -> PathBuf {
        let p = self.path(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, data).unwrap();
        p
    }

    async fn put(&mut self, rel: &str) -> locktight_core::vault::PutReport {
        let plan = self.v.plan_put(&[self.path(rel)], "/").unwrap();
        self.v.execute_put(plan).await.unwrap()
    }

    async fn healthy(&mut self) {
        let r = self.v.verify(true).await.unwrap();
        assert!(r.is_clean(), "{r:?}");
        assert!(r.orphan_blobs.is_empty(), "{:?}", r.orphan_blobs);
    }

    /// Objects in the LockTight folder.
    async fn stored(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .line
            .inner
            .list()
            .await
            .unwrap()
            .into_iter()
            .map(|o| o.name)
            .collect();
        v.sort();
        v
    }
}

fn tag(p: &Path, attrs: &[(&str, &[u8])]) -> Attrs {
    let mut a = Attrs::default();
    for (k, v) in attrs {
        assert!(a.insert(k, v.to_vec()));
    }
    let f = std::fs::File::open(p).unwrap();
    // Start from none.
    for name in [TAGS, FORK, "org.example.note"] {
        let c = std::ffi::CString::new(name).unwrap();
        unsafe { libc::fremovexattr(f.as_raw_fd(), c.as_ptr(), 0) };
    }
    assert_eq!(a.apply(f.as_raw_fd()), 0);
    a
}

fn noise(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    locktight_core::crypto::fill_random(&mut b);
    b
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn finder_tags_come_back() {
    let mut fx = Fx::new().await;
    let file = fx.write("P/report.txt", b"quarterly numbers");
    fx.write("P/plain.txt", b"no tags here");
    let a = tag(
        &file,
        &[
            (TAGS, b"red"),
            (FORK, &[5; 3000]),
            ("org.example.note", b""),
        ],
    );
    let folder = tag(&fx.path("P"), &[(TAGS, b"blue")]);
    fx.put("P").await;

    let out = fx.path("out");
    std::fs::create_dir_all(&out).unwrap();
    fx.v.get("/P", &out, false).await.unwrap();
    assert_eq!(Attrs::read(&out.join("P/report.txt")).attrs, a);
    assert_eq!(Attrs::read(&out.join("P")).attrs, folder);
    assert!(Attrs::read(&out.join("P/plain.txt")).attrs.is_empty());
    assert_eq!(
        std::fs::read(out.join("P/report.txt")).unwrap(),
        b"quarterly numbers"
    );

    // Nothing changed: nothing to do.
    let plan = fx.v.plan_put(&[fx.path("P")], "/").unwrap();
    assert!(plan.changes.is_empty(), "{}", plan.changes.render(20));

    // Only a tag changed: shown, and saved without sending the file again.
    let green = tag(&file, &[(TAGS, b"green")]);
    let none = tag(&fx.path("P"), &[]);
    let plan = fx.v.plan_put(&[fx.path("P")], "/").unwrap();
    assert_eq!(plan.changes.attrs_changed, ["/P", "/P/report.txt"]);
    assert!(plan.changes.summary().contains("2 with changed tags"));
    let before = fx.v.version();
    let r = fx.v.execute_put(plan).await.unwrap();
    assert_eq!((r.files, r.blobs_written), (0, 0));
    assert_eq!(fx.v.version(), before + 1);

    // Through the catalog alone, as the Finder mount does it; then deleted and brought back.
    fx.v.apply_catalog_ops(&[CatalogOp::SetAttrs {
        path: "/P/plain.txt".into(),
        attrs: folder.clone(),
    }])
    .await
    .unwrap();
    let plan = fx.v.plan_rm(&["/P".into()], true).unwrap();
    fx.v.execute_rm(plan).await.unwrap();
    fx.v.undelete("/P").await.unwrap();

    // Another Mac, from the recovery kit, gets them too.
    let mut v2 = Vault::recover(
        &Home::new(fx.path("home2")).unwrap(),
        BackendSpec::Local {
            path: fx.path("drive"),
        },
        fx.line.clone(),
        &fx.seed.to_words(),
        b"pw2",
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    let out2 = fx.path("out2");
    std::fs::create_dir_all(&out2).unwrap();
    v2.get("/P", &out2, false).await.unwrap();
    assert_eq!(Attrs::read(&out2.join("P/report.txt")).attrs, green);
    assert_eq!(Attrs::read(&out2.join("P/plain.txt")).attrs, folder);
    assert_eq!(Attrs::read(&out2.join("P")).attrs, none);
    fx.healthy().await;
}

/// Writes pass after pass over a file until dropped. Pass n fills it with n from the start, so
/// at any one moment the file holds at most two values, in one run each.
struct Busy(Arc<AtomicBool>, Option<std::thread::JoinHandle<()>>);

impl Busy {
    fn new(p: &Path, size: usize) -> Busy {
        const PART: usize = 128 * 1024;
        std::fs::write(p, vec![0u8; size]).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (s, p) = (stop.clone(), p.to_path_buf());
        let t = std::thread::spawn(move || {
            let f = std::fs::File::options().write(true).open(p).unwrap();
            let mut n = 0u8;
            while !s.load(Ordering::Relaxed) {
                n = n.wrapping_add(1);
                for off in (0..size).step_by(PART) {
                    f.write_all_at(&vec![n; PART.min(size - off)], off as u64)
                        .unwrap();
                }
            }
        });
        Busy(stop, Some(t))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
        self.1.take().unwrap().join().unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_that_changes_is_never_stored_as_a_mix() {
    let mut fx = Fx::new().await;
    fx.write("D/other.bin", &noise(300_000));
    // One read in one go and one cloned up front (64 MiB and more).
    for size in [9 << 20, 66 << 20] {
        let p = fx.path("D/busy.bin");
        let busy = Busy::new(&p, size);
        let r = fx.put("D").await;
        drop(busy);
        // By the time it is read it is no longer what was reviewed.
        assert_eq!(r.left_out.len(), 1, "{r:?}");
        assert!(r.left_out[0].reason.contains("after you reviewed it"));
        assert!(fx.v.read_to_memory("/D/busy.bin").await.is_err());
        // At rest it goes up whole.
        let r = fx.put("D").await;
        assert_eq!((r.files, r.left_out.len()), (1, 0), "{r:?}");
        let got = fx.v.read_to_memory("/D/busy.bin").await.unwrap();
        assert!(got == std::fs::read(&p).unwrap());
        let plan = fx.v.plan_rm(&["/D/busy.bin".into()], false).unwrap();
        fx.v.execute_rm(plan).await.unwrap();
    }
    assert_eq!(
        std::fs::read_dir(fx.v.dir().join("clones"))
            .unwrap()
            .count(),
        0
    );
    fx.healthy().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_that_never_holds_still_is_left_out_and_named() {
    let mut fx = Fx::new().await;
    let p = fx.write("D/busy.bin", b"the good old copy");
    fx.write("D/calm.bin", &noise(300_000));
    fx.put("D").await;
    // No clones, as for a file on a disk that has none.
    let clones = fx.v.dir().join("clones");
    let _ = std::fs::remove_dir_all(&clones);
    std::fs::write(&clones, b"in the way").unwrap();
    let calm = noise(2_500_000);
    fx.write("D/calm.bin", &calm);
    let busy = Busy::new(&p, 24 << 20);
    let r = fx.put("D").await;
    drop(busy);
    assert_eq!(r.left_out.len(), 1, "{r:?}");
    assert_eq!(r.left_out[0].path, p.display().to_string());
    assert!(r.left_out[0].reason.contains("kept changing"));
    assert_eq!(r.files, 1);
    // The vault keeps the copy it had, and the rest went on.
    assert_eq!(
        fx.v.read_to_memory("/D/busy.bin").await.unwrap(),
        b"the good old copy"
    );
    assert_eq!(fx.v.read_to_memory("/D/calm.bin").await.unwrap(), calm);
    // Only that file, and nothing else to do: no commit, nothing left in storage.
    let (version, stored) = (fx.v.version(), fx.stored().await);
    let busy = Busy::new(&p, 24 << 20);
    let r = fx.put("D").await;
    drop(busy);
    assert_eq!((r.files, r.left_out.len()), (0, 1));
    assert_eq!((fx.v.version(), fx.stored().await), (version, stored));
    fx.healthy().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_that_cannot_be_read_do_not_stop_the_others() {
    let mut fx = Fx::new().await;
    let lock = |p: &Path, mode| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap()
    };
    fx.write("D/ok1.txt", b"one");
    let secret = fx.write("D/secret.txt", b"two");
    fx.write("D/closed/inside.txt", b"three");
    let later = fx.write("D/later.txt", b"four");
    let closed = fx.path("D/closed");
    lock(&secret, 0o000);
    lock(&closed, 0o000);
    let plan = fx.v.plan_put(&[fx.path("D")], "/").unwrap();
    let shown: Vec<&str> = plan
        .changes
        .left_out
        .iter()
        .map(|l| l.path.as_str())
        .collect();
    assert_eq!(
        shown,
        [closed.to_str().unwrap(), secret.to_str().unwrap()],
        "{}",
        plan.changes.render(20)
    );
    assert!(plan.changes.render(20).contains("Permission denied"));
    // One more turns unreadable between the preview and the upload.
    lock(&later, 0o000);
    let r = fx.v.execute_put(plan).await.unwrap();
    assert_eq!(r.files, 1);
    assert_eq!(r.left_out.len(), 3, "{:?}", r.left_out);
    assert_eq!(fx.v.read_to_memory("/D/ok1.txt").await.unwrap(), b"one");
    assert!(fx.v.read_to_memory("/D/later.txt").await.is_err());
    for (p, m) in [(&secret, 0o644), (&closed, 0o755), (&later, 0o644)] {
        lock(p, m);
    }
    let r = fx.put("D").await;
    assert_eq!((r.files, r.left_out.len()), (3, 0));

    // A staged Finder change is LockTight's own copy: losing one is an error, not a note.
    let staged = fx.write("staged", b"mine");
    let plan =
        fx.v.plan_put_files(&[(staged.clone(), "/D/mine".into())], "commit")
            .unwrap();
    std::fs::remove_file(&staged).unwrap();
    let before = fx.stored().await;
    assert!(fx.v.execute_put(plan).await.is_err());
    assert_eq!(fx.stored().await, before);
    fx.healthy().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn names_the_disk_sees_as_one_are_both_restored() {
    let mut fx = Fx::new().await;
    let a = fx.write("a", b"capital");
    let b = fx.write("b", b"small");
    let c = fx.write("c", b"one character");
    let d = fx.write("d", b"two characters");
    let items = [
        (a, "/N/Report.txt".to_string()),
        (b, "/N/report.txt".to_string()),
        (c, "/N/caf\u{e9}".to_string()),
        (d, "/N/cafe\u{301}".to_string()),
    ];
    let plan = fx.v.plan_put_files(&items, "test").unwrap();
    fx.v.execute_put(plan).await.unwrap();
    for overwrite in [false, true] {
        let out = fx.path(&format!("out-{overwrite}"));
        std::fs::create_dir_all(&out).unwrap();
        let r = fx.v.get("/N", &out, overwrite).await.unwrap();
        assert_eq!(r.files, 4);
        assert_eq!(r.renamed.len(), 2, "{:?}", r.renamed);
        let mut got: Vec<Vec<u8>> = std::fs::read_dir(out.join("N"))
            .unwrap()
            .map(|e| std::fs::read(e.unwrap().path()).unwrap())
            .collect();
        got.sort();
        let want: [&[u8]; 4] = [b"capital", b"one character", b"small", b"two characters"];
        assert_eq!(got, want);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newer_vault_asks_for_an_update() {
    let mut fx = Fx::new().await;
    fx.write("D/x", b"x");
    fx.put("D").await;
    let home2 = Home::new(fx.path("home2")).unwrap();
    let spec = BackendSpec::Local {
        path: fx.path("drive"),
    };
    let mut v2 = Vault::recover(
        &home2,
        spec,
        fx.line.clone(),
        &fx.seed.to_words(),
        b"pw2",
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    // With its next version, the first Mac moves the file list to a newer format.
    let newer = "CREATE TEMP TRIGGER newer AFTER INSERT ON snapshots BEGIN
                     UPDATE meta SET value = '2' WHERE key = 'schema_version';
                 END";
    fx.v.catalog().conn().execute_batch(newer).unwrap();
    fx.v.mkdir("/new").await.unwrap();
    // The second keeps what it had, and says why.
    let before = v2.version();
    let e = v2.sync_down(false).await.unwrap_err();
    assert!(matches!(e, Error::NewerVersion(_)), "{e}");
    assert!(e.to_string().contains("Update LockTight"));
    assert_eq!(v2.version(), before);
    assert_eq!(v2.read_to_memory("/D/x").await.unwrap(), b"x");
    // And so does an older app on the first Mac itself.
    let id = fx.v.vault_id();
    let home = Home::new(fx.path("home")).unwrap();
    drop(fx.v);
    let e = Vault::unlock(&home, id, fx.line.clone(), b"pw", settings())
        .await
        .err()
        .expect("refused");
    assert!(matches!(e, Error::NewerVersion(_)), "{e}");
}

/// Ends the job when a check fails while it is paused. Otherwise the thread that reads the files
/// waits for somebody to continue, and the test program waits for that thread.
struct NeverLeftPaused(Arc<Progress>);

impl Drop for NeverLeftPaused {
    fn drop(&mut self) {
        self.0.control.end();
    }
}

/// As the app begins a job: nothing is left of the counts of the one before.
fn begin_job(p: &Progress) {
    p.reset();
    p.control.open();
}

async fn wait_for(what: &str, p: impl Fn() -> bool) {
    let t = Instant::now();
    while !p() {
        assert!(t.elapsed() < Duration::from_secs(20), "waiting for {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_pauses_continues_and_stops() {
    let mut fx = Fx::new().await;
    fx.write("D/first", b"already there");
    fx.put("D").await;
    let data = noise(6_500_000);
    fx.write("D/big.bin", &data);
    let (version, stored) = (fx.v.version(), fx.stored().await);
    fx.line.ms_per_piece.store(15, Ordering::SeqCst);
    let p = fx.v.progress.clone();
    let _ends = NeverLeftPaused(p.clone());
    let sent = || Progress::get(&p.bytes_uploaded);

    // Pause, wait, and stop from the pause: nothing is left behind.
    begin_job(&p);
    let plan = fx.v.plan_put(&[fx.path("D")], "/").unwrap();
    let (r, ()) = tokio::join!(fx.v.execute_put(plan), async {
        wait_for("some data", || sent() > 1_000_000).await;
        assert!(p.control.pause());
        wait_for("the pause", || p.control.is_paused()).await;
        let at = sent();
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(sent(), at, "data moved during the pause");
        assert!(p.control.stop());
    });
    p.control.end();
    assert!(matches!(r, Err(Error::Cancelled)), "{r:?}");
    assert_eq!(
        (fx.v.version(), fx.stored().await),
        (version, stored.clone())
    );
    assert!(
        std::fs::read_dir(fx.v.dir().join("upload-spool"))
            .map(|d| d.count())
            .unwrap_or(0)
            == 0
    );

    // Stop at full speed.
    begin_job(&p);
    let plan = fx.v.plan_put(&[fx.path("D")], "/").unwrap();
    let (r, took) = tokio::join!(fx.v.execute_put(plan), async {
        wait_for("some data", || sent() > 1_000_000).await;
        assert!(p.control.stop());
        Instant::now()
    });
    p.control.end();
    assert!(matches!(r, Err(Error::Cancelled)), "{r:?}");
    assert!(took.elapsed() < Duration::from_secs(2));
    assert_eq!((fx.v.version(), fx.stored().await), (version, stored));

    // Pause, continue, and too late to stop once it is recording the files.
    begin_job(&p);
    let plan = fx.v.plan_put(&[fx.path("D")], "/").unwrap();
    let (r, ()) = tokio::join!(fx.v.execute_put(plan), async {
        wait_for("some data", || sent() > 1_000_000).await;
        p.control.pause();
        wait_for("the pause", || p.control.is_paused()).await;
        assert!(p.control.resume());
        wait_for("the end", || !p.control.is_open()).await;
        assert!(!p.control.stop() && !p.control.pause());
    });
    p.control.end();
    assert_eq!(r.unwrap().files, 1);
    assert_eq!(fx.v.read_to_memory("/D/big.bin").await.unwrap(), data);
    fx.healthy().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stopping_works_while_the_connection_is_down() {
    let mut fx = Fx::new().await;
    fx.write("D/big.bin", &noise(6_500_000));
    fx.line.ms_per_piece.store(15, Ordering::SeqCst);
    let p = fx.v.progress.clone();
    let _ends = NeverLeftPaused(p.clone());
    begin_job(&p);
    let plan = fx.v.plan_put(&[fx.path("D")], "/").unwrap();
    let (r, at) = tokio::join!(fx.v.execute_put(plan), async {
        wait_for("some data", || Progress::get(&p.bytes_uploaded) > 1_000_000).await;
        fx.line.down.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(p.control.stop());
        Instant::now()
    });
    p.control.end();
    assert!(matches!(r, Err(Error::Cancelled)), "{r:?}");
    assert!(at.elapsed() < Duration::from_secs(5), "{:?}", at.elapsed());
    // Back online, the same upload goes through; anything left over is a stray for Clean Up.
    fx.line.down.store(false, Ordering::SeqCst);
    fx.line.ms_per_piece.store(0, Ordering::SeqCst);
    let r = fx.put("D").await;
    assert_eq!(r.files, 1);
    let r = fx.v.verify(true).await.unwrap();
    assert!(r.is_clean(), "{r:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_pauses_continues_and_stops() {
    let fx = Fx::new().await;
    let data = noise(6_500_000);
    fx.write("Docs/big.bin", &data);
    fx.write("Docs/note.txt", b"small");
    fx.line.ms_per_piece.store(15, Ordering::SeqCst);
    let before = fx.stored().await.len();
    let home = Home::new(fx.path("backup-home")).unwrap();
    let (mut b, rep) = Backup::init(
        &home,
        "main",
        BackendSpec::Local {
            path: fx.path("drive"),
        },
        fx.line.clone(),
        InitOptions {
            folders: vec![fx.path("Docs")],
            excludes: None,
            existing_key: None,
            key_dir: Some(fx.path("usb")),
            passphrase: None,
            allow_synced: false,
            params: BackupParams {
                blob_size: 1024 * 1024,
                piece_size: 256 * 1024,
                zstd_level: 3,
                check_fraction: 1.0,
                keep_versions: 2,
                upload_chunk: 256 * 1024,
                upload_concurrency: 2,
                slice_size: 256 * 1024,
                retry: RetryPolicy::fast(),
            },
        },
    )
    .await
    .unwrap();
    let text = std::fs::read_to_string(rep.key_file.unwrap()).unwrap();
    let key = BackupKey::parse(&text, None).unwrap();
    b.verify_key(&key, None).unwrap();
    let p = b.progress.clone();
    let _ends = NeverLeftPaused(p.clone());
    let sent = || Progress::get(&p.bytes_uploaded);

    // Stopped from a pause: no version is made, and the status says who ended it.
    begin_job(&p);
    let (r, ()) = tokio::join!(b.run(), async {
        wait_for("some data", || sent() > 1_000_000).await;
        assert!(p.control.pause());
        wait_for("the pause", || p.control.is_paused()).await;
        let at = sent();
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(sent(), at, "data moved during the pause");
        assert!(p.control.stop());
    });
    p.control.end();
    assert!(matches!(r, Err(Error::Cancelled)), "{r:?}");
    let s = b.status().unwrap();
    assert!(s.versions.is_empty() && s.last_success_at.is_none());
    let last = s.last_run.unwrap();
    assert!(last.stopped && !last.ok, "{last:?}");

    // Paused, continued and finished; the first run's leftovers are gone.
    begin_job(&p);
    let (r, ()) = tokio::join!(b.run(), async {
        wait_for("some data", || sent() > 1_000_000).await;
        assert!(p.control.pause());
        wait_for("the pause", || p.control.is_paused()).await;
        assert!(p.control.resume());
    });
    p.control.end();
    let r = r.unwrap();
    assert_eq!((r.version, r.files_total), (1, 2));
    // The settings twice, one version, and its blobs.
    let added = (fx.stored().await.len() - before) as u64;
    assert_eq!(added, r.blobs_written + 3);
    let src = Source::open(fx.line.clone(), &key).await.unwrap();
    let out = fx.path("restored");
    let rep = src
        .restore(VersionSel::Latest, &out, &[], false)
        .await
        .unwrap();
    assert!(rep.problems.is_empty(), "{:?}", rep.problems);
    assert_eq!(std::fs::read(out.join("Docs/big.bin")).unwrap(), data);
}

/// This Mac's clock was years ahead when a file was deleted. It can be cleaned up, and the files
/// deleted after that count from when they were deleted.
#[tokio::test]
async fn deletions_from_a_wrong_clock_can_be_cleaned_up() {
    let mut fx = Fx::new().await;
    for n in ["a", "b", "c"] {
        let f = fx.write(n, &n.repeat(1000).into_bytes());
        let plan = fx.v.plan_put(&[f], "/").unwrap();
        fx.v.execute_put(plan).await.unwrap();
    }
    let now = locktight_core::catalog::now_unix();
    let node = |v: &Vault, p: &str| v.catalog().resolve(p).unwrap().unwrap().node_id;
    let a = node(&fx.v, "/a");
    fx.v.catalog().soft_delete(a, now + 100_000_000).unwrap();
    for n in ["/b", "/c"] {
        let stamp = fx.v.catalog().next_deletion_stamp().unwrap();
        assert!((now..now + 10).contains(&stamp), "{}", stamp - now);
        fx.v.catalog().soft_delete(node(&fx.v, n), stamp).unwrap();
    }
    let stamps: Vec<i64> = (fx.v.deleted_items(9).unwrap().iter())
        .map(|d| d.deleted_at)
        .collect();
    assert_eq!(stamps.len(), 3);
    assert!(stamps[0] > stamps[1] && stamps[1] > stamps[2], "{stamps:?}");
    // The one from the wrong time is kept as long as it may be younger than that.
    assert_eq!(fx.v.plan_gc(Some(-60)).await.unwrap().purge.len(), 2);
    assert_eq!(fx.v.plan_gc(Some(0)).await.unwrap().purge.len(), 3);
}
