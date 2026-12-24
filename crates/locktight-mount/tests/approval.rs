//! Handoff fix 1: a Finder upload commits exactly what was previewed. The approval is bound to
//! the catalog commit, the staged inputs and what is at each destination; it is checked again
//! under the write lock; a stale preview writes nothing; opening never publishes an unfinished
//! upload of this Mac's.

use locktight_core::backend::faulty::FaultyBackend;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, ObjectKind, RetryPolicy};
use locktight_core::crypto::KdfParams;
use locktight_core::error::Error;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_mount::commit;
use locktight_mount::fs::MountFs;
use locktight_mount::mount::{MountOptions, build_fs, commit_staged, preview_for};
use nfsserve::nfs::{filename3, sattr3};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        upload_chunk: 256 * 1024,
        slice_size: 128 * 1024,
        ..Default::default()
    }
}

fn opts(root: &Path) -> MountOptions {
    MountOptions {
        mountpoint: root.join("unused-mountpoint"),
        ssd_cap: 1 << 30,
        ram_cap: 64 << 20,
        speed: locktight_mount::speed::Speed::Normal,
        zip_folders: false,
        nobrowse: true,
    }
}

fn n(s: &str) -> filename3 {
    s.as_bytes().to_vec().into()
}

async fn ino(fs: &MountFs, path: &str) -> u64 {
    let mut i = 1;
    for p in path.split('/').filter(|x| !x.is_empty()) {
        i = fs.op_lookup(i, &n(p)).await.unwrap();
    }
    i
}

async fn create(fs: &MountFs, dir: &str, name: &str, data: &[u8]) {
    let d = ino(fs, dir).await;
    let id = fs
        .op_create(d, &n(name), Some(sattr3::default()))
        .await
        .unwrap()
        .0;
    fs.op_write(id, 0, data).await.unwrap();
}

struct Fx {
    tmp: tempfile::TempDir,
    a: Vault,
    fa: Arc<FaultyBackend>,
    spec: BackendSpec,
    words: String,
    plain: DynBackend,
}

impl Fx {
    fn root(&self) -> PathBuf {
        self.tmp.path().to_path_buf()
    }

    /// Everything in the vault's folder on storage (name and size), to prove "nothing written".
    async fn listing(&self) -> Vec<(String, u64)> {
        let mut v: Vec<(String, u64)> = self
            .plain
            .list()
            .await
            .unwrap()
            .into_iter()
            .map(|o| (o.name, o.size))
            .collect();
        v.sort();
        v
    }

    async fn put(v: &mut Vault, root: &Path, dest: &str, name: &str, data: &[u8]) {
        let src = root.join(format!("src-{}", rand_name()));
        std::fs::create_dir_all(&src).unwrap();
        let f = src.join(name);
        std::fs::write(&f, data).unwrap();
        let plan = v.plan_put(&[f], dest).unwrap();
        v.execute_put(plan).await.unwrap();
    }
}

fn rand_name() -> String {
    hex::encode(locktight_core::crypto::random_array::<6>())
}

async fn fixture() -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let drive = tmp.path().join("drive");
    let spec = BackendSpec::Local {
        path: drive.clone(),
    };
    let fa = Arc::new(FaultyBackend::new(
        Arc::new(LocalBackend::new(&drive)),
        0.0,
        3,
    ));
    let backend: DynBackend = fa.clone();
    let home = Home::new(tmp.path().join("mac-a")).unwrap();
    let (mut a, seed) = Vault::create(
        &home,
        spec.clone(),
        backend,
        new_vault_id(),
        b"pw-a",
        Geometry::new(1024 * 1024).unwrap(),
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    a.confirm_recovery_kit(&seed.to_words()).await.unwrap();
    let root = tmp.path().to_path_buf();
    a.mkdir("/docs").await.unwrap();
    Fx::put(&mut a, &root, "/docs", "a.txt", b"first a").await;
    Fx::put(&mut a, &root, "/docs", "b.txt", b"first b").await;
    Fx {
        tmp,
        a,
        fa,
        spec,
        words: seed.to_words().to_string(),
        plain: Arc::new(LocalBackend::new(&drive)),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_preview_writes_nothing_and_the_fresh_one_names_the_replacement() {
    let mut fx = fixture().await;
    let root = fx.root();
    let fs = build_fs(&mut fx.a, &opts(&root)).await.unwrap();
    // In Finder on Mac A: a new file.
    create(&fs, "/docs", "new.txt", b"from mac a").await;
    let prep = commit::prepare(&fs.st.lock().unwrap()).unwrap();
    let added: Vec<&str> = prep.changes.added.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(added, ["/docs/new.txt"]);
    assert!(prep.changes.overwritten.is_empty());

    // Meanwhile Mac B (now the writer, A having stopped) adds a file at the same path.
    let home_b = Home::new(root.join("mac-b")).unwrap();
    let mut b = Vault::recover(
        &home_b,
        fx.spec.clone(),
        fx.plain.clone(),
        &fx.words,
        b"pw-b",
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    let t = b.plan_takeover().await.unwrap();
    b.take_over_writer(t.token, true).await.unwrap();
    Fx::put(&mut b, &root, "/docs", "new.txt", b"from mac b").await;

    // A approves its old preview: refused, and nothing at all is written to storage.
    let before = fx.listing().await;
    let work = root.join("work");
    let err = commit_staged(&mut fx.a, fs.clone(), work.clone(), Some(prep.token), None)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Stale(_)), "{err:?}");
    assert!(err.to_string().contains("another Mac committed"), "{err}");
    assert_eq!(
        fx.listing().await,
        before,
        "a stale preview wrote something"
    );

    // The new file would replace B's, so it waits until the person says so.
    let fresh = commit::prepare(&fs.st.lock().unwrap()).unwrap();
    assert_eq!(fresh.changes.incomplete.len(), 1);
    assert!(fresh.is_empty(), "{:?}", fresh.changes);
    fs.keep_incomplete("/docs/new.txt").unwrap();
    let fresh = commit::prepare(&fs.st.lock().unwrap()).unwrap();
    assert!(fresh.changes.added.is_empty(), "{:?}", fresh.changes.added);
    let over: Vec<(&str, u64, u64)> = fresh
        .changes
        .overwritten
        .iter()
        .map(|o| (o.path.as_str(), o.old_size, o.new_size))
        .collect();
    assert_eq!(over, [("/docs/new.txt", 10, 10)]);
    assert_ne!(fresh.token, prep.token);

    // A becomes the writer again; that changes the catalog, so even the fresh token is stale.
    let t = fx.a.plan_takeover().await.unwrap();
    fx.a.take_over_writer(t.token, true).await.unwrap();
    let before = fx.listing().await;
    let err = commit_staged(&mut fx.a, fs.clone(), work.clone(), Some(fresh.token), None)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Stale(_)), "{err:?}");
    // Only the lease record may have been touched while checking under the lock.
    let changed: Vec<_> = fx
        .listing()
        .await
        .into_iter()
        .filter(|x| !before.contains(x))
        .collect();
    assert!(changed.len() <= 1, "{changed:?}");

    // The preview made now commits, replacing B's file with A's.
    let last = commit::prepare(&fs.st.lock().unwrap()).unwrap();
    assert_eq!(last.changes.overwritten.len(), 1);
    commit_staged(&mut fx.a, fs.clone(), work, Some(last.token), None)
        .await
        .unwrap();
    assert_eq!(
        fx.a.read_to_memory("/docs/new.txt").await.unwrap(),
        b"from mac a"
    );
    b.sync_down(false).await.unwrap();
    assert_eq!(
        b.read_to_memory("/docs/new.txt").await.unwrap(),
        b"from mac a"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scheduled_upload_over_its_limit_is_refused_before_writing() {
    let mut fx = fixture().await;
    let root = fx.root();
    let fs = build_fs(&mut fx.a, &opts(&root)).await.unwrap();
    let docs = ino(&fs, "/docs").await;
    fs.op_remove(docs, &n("a.txt")).await.unwrap();
    fs.op_remove(docs, &n("b.txt")).await.unwrap();
    let prep = preview_for(&fs, true).unwrap();
    assert_eq!(prep.changes.deleted.len(), 2);
    let before = fx.listing().await;
    let work = root.join("work");
    let err = commit_staged(
        &mut fx.a,
        fs.clone(),
        work.clone(),
        Some(prep.token),
        Some(1),
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("delete or replace 2 files"),
        "{err}"
    );
    assert_eq!(fx.listing().await, before);
    commit_staged(&mut fx.a, fs.clone(), work, Some(prep.token), Some(2))
        .await
        .unwrap();
    assert!(fx.a.catalog().resolve("/docs/a.txt").unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn opening_leaves_an_unfinished_upload_pending_until_resumed() {
    let mut fx = fixture().await;
    let root = fx.root();
    let published = fx.a.version();
    // An upload whose catalog never reached storage.
    fx.fa.set_fail_put_kind(Some(ObjectKind::Catalog));
    let src = root.join("src-pending");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("c.txt"), b"pending").unwrap();
    let plan = fx.a.plan_put(&[src.join("c.txt")], "/docs").unwrap();
    assert!(fx.a.execute_put(plan).await.is_err());
    fx.fa.set_fail_put_kind(None);
    assert_eq!(
        fx.a.pending_work().unwrap().publish_version,
        Some(published + 1)
    );

    // Opening the mount reads storage and publishes nothing.
    let before = fx.listing().await;
    let fs = build_fs(&mut fx.a, &opts(&root)).await.unwrap();
    assert_eq!(fx.listing().await, before, "opening wrote to storage");
    assert!(!fx.a.pending_work().unwrap().is_empty());
    // A Finder commit refuses before writing, pointing at Resume Upload.
    create(&fs, "/docs", "d.txt", b"later").await;
    let prep = commit::prepare(&fs.st.lock().unwrap()).unwrap();
    let work = root.join("work");
    let err = commit_staged(&mut fx.a, fs.clone(), work.clone(), Some(prep.token), None)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::PendingUpload(_)), "{err:?}");
    assert_eq!(fx.listing().await, before);

    // Resume Upload shows what it publishes, then the Finder commit goes through.
    let plan = fx.a.plan_resume().await.unwrap();
    let added: Vec<&str> = plan.changes.added.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(added, ["/docs/c.txt"]);
    fx.a.execute_resume(plan.token).await.unwrap();
    let prep = commit::prepare(&fs.st.lock().unwrap()).unwrap();
    commit_staged(&mut fx.a, fs.clone(), work, Some(prep.token), None)
        .await
        .unwrap();
    assert_eq!(
        fx.a.read_to_memory("/docs/c.txt").await.unwrap(),
        b"pending"
    );
    assert_eq!(fx.a.read_to_memory("/docs/d.txt").await.unwrap(), b"later");
}
