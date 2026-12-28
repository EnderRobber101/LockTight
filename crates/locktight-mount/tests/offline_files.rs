//! What the person keeps offline stays offline: after renames, edits, deletes and restores, here
//! or on another Mac. And what no longer belongs to it does not stay on the disk for good.

use locktight_core::backend::faulty::FaultyBackend;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_mount::fs::MountFs;
use locktight_mount::mount::{MountOptions, build_fs, commit_staged, refresh};
use nfsserve::nfs::{filename3, nfsstat3, sattr3, set_size3};
use rand::rngs::StdRng;
use rand::{Rng, RngExt, SeedableRng};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Bigger than a page of the cache, so that each file has pages of its own.
const SIZE: usize = 2_500_000;

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        ..Default::default()
    }
}

fn data(seed: u64) -> Vec<u8> {
    let mut b = vec![0; SIZE];
    StdRng::seed_from_u64(seed).fill_bytes(&mut b);
    b
}

fn n(s: &str) -> filename3 {
    s.as_bytes().into()
}

struct Fx {
    tmp: tempfile::TempDir,
    v: Vault,
    fs: Arc<MountFs>,
    words: String,
}

async fn open(v: &mut Vault, root: &std::path::Path) -> Arc<MountFs> {
    let opts = MountOptions {
        mountpoint: root.join("unused"),
        ssd_cap: 1 << 30,
        ram_cap: 64 << 20,
        speed: locktight_mount::speed::Speed::Normal,
        zip_folders: false,
        nobrowse: true,
    };
    let fs = build_fs(v, &opts).await.unwrap();
    fs.ask_about_writers(Arc::new(|| Ok(Default::default())));
    fs
}

impl Fx {
    /// `/Docs/keep/a` and `/Docs/keep/b`, `/Docs/other`, and `/Docs/keep` is kept offline.
    async fn new() -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let (spec, backend) = drive(&root);
        let (mut v, words) = Vault::create(
            &Home::new(root.join("home")).unwrap(),
            spec,
            backend,
            new_vault_id(),
            b"pass",
            Geometry::new(1024 * 1024).unwrap(),
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap();
        v.confirm_recovery_kit(&words.to_words()).await.unwrap();
        put(&mut v, &root, "/Docs/keep/a", 1).await;
        put(&mut v, &root, "/Docs/keep/b", 2).await;
        put(&mut v, &root, "/Docs/other", 3).await;
        let fs = open(&mut v, &root).await;
        fs.pin("/Docs/keep").await.unwrap();
        let words = words.to_words().to_string();
        Fx { tmp, v, fs, words }
    }

    fn root(&self) -> PathBuf {
        self.tmp.path().to_path_buf()
    }

    async fn ino(&self, path: &str) -> Result<u64, nfsstat3> {
        let mut i = 1;
        for p in path.split('/').filter(|x| !x.is_empty()) {
            i = self.fs.op_lookup(i, &n(p)).await?;
        }
        Ok(i)
    }

    async fn save(&self, dir: &str, name: &str, seed: u64) {
        let empty = sattr3 {
            size: set_size3::size(0),
            ..Default::default()
        };
        let d = self.ino(dir).await.unwrap();
        let id = self.fs.op_create(d, &n(name), Some(empty)).await.unwrap().0;
        self.fs.op_write(id, 0, &data(seed)).await.unwrap();
    }

    async fn rename(&self, from: (&str, &str), to: (&str, &str)) {
        let (f, t) = (self.ino(from.0).await.unwrap(), self.ino(to.0).await);
        let r = self.fs.op_rename(f, &n(from.1), t.unwrap(), &n(to.1)).await;
        r.unwrap();
    }

    /// Upload, and then what the mount does after it.
    async fn commit(&mut self) {
        let work = self.root().join("work");
        commit_staged(&mut self.v, self.fs.clone(), work, None, None)
            .await
            .unwrap();
        self.fs.vault_changed();
    }

    /// Lock and unlock.
    async fn restart(self) -> Fx {
        let Fx { tmp, v, fs, words } = self;
        let id = v.vault_id();
        drop((v, fs));
        Fx::again(tmp, id, words).await
    }

    /// The same, and the storage is reached through `line`.
    async fn restart_on(self, line: Arc<FaultyBackend>) -> Fx {
        let Fx { tmp, v, fs, words } = self;
        let id = v.vault_id();
        drop((v, fs));
        Fx::again_on(tmp, id, words, line).await
    }

    async fn again(tmp: tempfile::TempDir, id: [u8; 16], words: String) -> Fx {
        let storage = drive(tmp.path()).1;
        Fx::again_on(tmp, id, words, storage).await
    }

    async fn again_on(
        tmp: tempfile::TempDir,
        id: [u8; 16],
        words: String,
        storage: DynBackend,
    ) -> Fx {
        let root = tmp.path().to_path_buf();
        let home = Home::new(root.join("home")).unwrap();
        let mut v = Vault::unlock(&home, id, storage, b"pass", settings())
            .await
            .unwrap();
        let fs = open(&mut v, &root).await;
        fs.check_cache();
        fs.vault_changed();
        Fx { tmp, v, fs, words }
    }

    /// What is listed as kept offline is `pins`, which has `files`, and exactly their data is
    /// kept on this Mac.
    async fn expect(&self, pins: &[&str], files: &[&str]) {
        assert_eq!(self.fs.pins(), pins);
        let mut need = BTreeSet::new();
        for f in files {
            let nodes = self.fs.files_under(f).unwrap();
            assert_eq!(nodes.len(), 1, "{f}");
            need.extend(self.fs.pages_of(&nodes).unwrap());
        }
        // The blob that is not full yet is on this Mac anyway.
        let blobs = self.v.read_ctx(None).unwrap().blobs;
        let mut last = (0, 0, 0);
        for _ in 0..300 {
            let pages = &self.fs.store.pages;
            let (here, not): (Vec<_>, Vec<_>) =
                need.iter().partition(|(b, p)| pages.contains(b, *p));
            let missing = not.iter().filter(|(b, _)| blobs[b].local.is_none());
            last = (
                pages.stats().pinned_pages,
                here.len() as u64,
                missing.count(),
            );
            if last.0 == last.1 && last.2 == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "{files:?}: {} pages are kept, {} of them for these files, and {} are missing",
            last.0, last.1, last.2
        );
    }
}

fn drive(root: &std::path::Path) -> (BackendSpec, DynBackend) {
    let path = root.join("drive");
    let b: DynBackend = Arc::new(LocalBackend::new(&path));
    (BackendSpec::Local { path }, b)
}

async fn put(v: &mut Vault, root: &std::path::Path, to: &str, seed: u64) {
    let f = root.join(format!("src-{seed}"));
    std::fs::write(&f, data(seed)).unwrap();
    let plan = v.plan_put_files(&[(f, to.into())], "test").unwrap();
    v.execute_put(plan).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_renamed_folder_is_still_kept_offline() {
    let mut fx = Fx::new().await;
    fx.expect(&["/Docs/keep"], &["/Docs/keep/a", "/Docs/keep/b"])
        .await;
    // Its own name, and before the upload.
    fx.rename(("/Docs", "keep"), ("/Docs", "kept")).await;
    fx.expect(&["/Docs/kept"], &["/Docs/kept/a", "/Docs/kept/b"])
        .await;
    fx.save("/Docs/kept", "c", 10).await;
    fx.commit().await;
    let abc = ["/Docs/kept/a", "/Docs/kept/b", "/Docs/kept/c"];
    fx.expect(&["/Docs/kept"], &abc).await;
    // The folder above it, and another place.
    fx.rename(("/", "Docs"), ("/", "Papers")).await;
    fx.commit().await;
    fx.rename(("/Papers", "kept"), ("/", "kept")).await;
    fx.save("/kept", "d", 11).await;
    fx.commit().await;
    let all = ["/kept/a", "/kept/b", "/kept/c", "/kept/d"];
    fx.expect(&["/kept"], &all).await;
    fx = fx.restart().await;
    fx.expect(&["/kept"], &all).await;
    // Unpinning by the name it has now.
    fx.fs.unpin("/kept").await.unwrap();
    fx.expect(&[], &[]).await;
}

/// Small files share the pieces that LockTight downloads. Each piece counts once: otherwise a
/// folder with many of them seems to need a hundred times its size, and cannot be kept.
#[tokio::test(flavor = "multi_thread")]
async fn a_folder_of_small_files_needs_little_room() {
    let mut fx = Fx::new().await;
    let many = fx.root().join("many");
    std::fs::create_dir(&many).unwrap();
    for i in 0..400 {
        let mut b = vec![0; 2000];
        StdRng::seed_from_u64(i).fill_bytes(&mut b);
        std::fs::write(many.join(i.to_string()), b).unwrap();
    }
    let plan = fx.v.plan_put(&[many], "/").unwrap();
    fx.v.execute_put(plan).await.unwrap();
    refresh(&mut fx.v, &fx.fs, true).await.unwrap();
    let r = fx.fs.pin("/many").await.unwrap();
    assert_eq!(r["files"], 400);
    assert!(r["pages"].as_u64().unwrap() <= 3, "{r}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rename_that_is_discarded_is_followed_back() {
    let mut fx = Fx::new().await;
    fx.rename(("/Docs", "keep"), ("/Docs", "kept")).await;
    fx.expect(&["/Docs/kept"], &["/Docs/kept/a", "/Docs/kept/b"])
        .await;
    fx.fs.discard(None).unwrap();
    fx.expect(&["/Docs/keep"], &["/Docs/keep/a", "/Docs/keep/b"])
        .await;
    fx = fx.restart().await;
    fx.expect(&["/Docs/keep"], &["/Docs/keep/a", "/Docs/keep/b"])
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_folder_that_was_never_uploaded_can_be_kept_and_renamed() {
    let mut fx = Fx::new().await;
    fx.fs.unpin("/Docs/keep").await.unwrap();
    let docs = fx.ino("/Docs").await.unwrap();
    fx.fs.op_mkdir(docs, &n("untitled folder")).await.unwrap();
    fx.save("/Docs/untitled folder", "x", 20).await;
    fx.fs.pin("/Docs/untitled folder").await.unwrap();
    fx.rename(("/Docs", "untitled folder"), ("/Docs", "Trip"))
        .await;
    assert_eq!(fx.fs.pins(), ["/Docs/Trip"]);
    fx.commit().await;
    fx.expect(&["/Docs/Trip"], &["/Docs/Trip/x"]).await;
    fx = fx.restart().await;
    fx.expect(&["/Docs/Trip"], &["/Docs/Trip/x"]).await;
}

/// The data of earlier versions is ordinary cache again. It would never leave the disk otherwise.
#[tokio::test(flavor = "multi_thread")]
async fn earlier_versions_of_a_file_are_not_kept() {
    let mut fx = Fx::new().await;
    for seed in 30..33 {
        fx.save("/Docs/keep", "a", seed).await;
        fx.commit().await;
        fx.expect(&["/Docs/keep"], &["/Docs/keep/a", "/Docs/keep/b"])
            .await;
    }
    // Moved out of the folder and deleted.
    fx.rename(("/Docs/keep", "a"), ("/Docs", "a")).await;
    fx.commit().await;
    fx.expect(&["/Docs/keep"], &["/Docs/keep/b"]).await;
    let d = fx.ino("/Docs/keep").await.unwrap();
    fx.fs.op_remove(d, &n("b")).await.unwrap();
    fx.commit().await;
    fx.expect(&["/Docs/keep"], &[]).await;
}

/// Many programs save a file by writing a new one and putting it in the place of the old one.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_that_a_program_replaces_is_still_kept() {
    let mut fx = Fx::new().await;
    fx.fs.unpin("/Docs/keep").await.unwrap();
    fx.fs.pin("/Docs/keep/a").await.unwrap();
    // Straight over it.
    fx.save("/Docs/keep", "a.new", 40).await;
    fx.rename(("/Docs/keep", "a.new"), ("/Docs/keep", "a"))
        .await;
    fx.commit().await;
    fx.expect(&["/Docs/keep/a"], &["/Docs/keep/a"]).await;
    // The old one goes out of the way first, and is deleted at the end.
    fx.save("/Docs/keep", "a.new", 41).await;
    fx.rename(("/Docs/keep", "a"), ("/Docs/keep", "a.bak"))
        .await;
    let _ = fx.fs.pins(); // somebody looks at the list right then
    fx.rename(("/Docs/keep", "a.new"), ("/Docs/keep", "a"))
        .await;
    let d = fx.ino("/Docs/keep").await.unwrap();
    fx.fs.op_remove(d, &n("a.bak")).await.unwrap();
    assert_eq!(fx.fs.pins(), ["/Docs/keep/a"]);
    fx.commit().await;
    fx.expect(&["/Docs/keep/a"], &["/Docs/keep/a"]).await;
}

/// Deleted and brought back.
#[tokio::test(flavor = "multi_thread")]
async fn what_comes_back_is_kept_again() {
    let mut fx = Fx::new().await;
    let d = fx.ino("/Docs").await.unwrap();
    for f in ["a", "b"] {
        let k = fx.ino("/Docs/keep").await.unwrap();
        fx.fs.op_remove(k, &n(f)).await.unwrap();
    }
    fx.fs.op_remove(d, &n("keep")).await.unwrap();
    fx.commit().await;
    fx.expect(&["/Docs/keep"], &[]).await;
    fx.v.undelete("/Docs/keep").await.unwrap();
    refresh(&mut fx.v, &fx.fs, false).await.unwrap();
    fx.fs.vault_changed();
    fx.expect(&["/Docs/keep"], &["/Docs/keep/a", "/Docs/keep/b"])
        .await;
}

/// Another Mac renames the folder and adds to it, once while this one is open and once while it
/// is locked.
#[tokio::test(flavor = "multi_thread")]
async fn what_another_mac_renames_is_still_kept() {
    let mut fx = Fx::new().await;
    let root = fx.root();
    let (spec, backend) = drive(&root);
    let mut b = Vault::recover(
        &Home::new(root.join("home-b")).unwrap(),
        spec,
        backend,
        &fx.words,
        b"pw-b",
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    let t = b.plan_takeover().await.unwrap();
    b.take_over_writer(t.token, true).await.unwrap();
    b.mv("/Docs/keep", "/Docs/moved").await.unwrap();
    put(&mut b, &root, "/Docs/moved/c", 50).await;
    fx.v.sync_down(false).await.unwrap();
    refresh(&mut fx.v, &fx.fs, true).await.unwrap();
    fx.fs.vault_changed();
    let abc = ["/Docs/moved/a", "/Docs/moved/b", "/Docs/moved/c"];
    fx.expect(&["/Docs/moved"], &abc).await;

    b.mv("/Docs/moved", "/elsewhere").await.unwrap();
    put(&mut b, &root, "/elsewhere/d", 51).await;
    fx = fx.restart().await;
    fx.v.sync_down(false).await.unwrap();
    refresh(&mut fx.v, &fx.fs, true).await.unwrap();
    fx.fs.vault_changed();
    let all = [
        "/elsewhere/a",
        "/elsewhere/b",
        "/elsewhere/c",
        "/elsewhere/d",
    ];
    fx.expect(&["/elsewhere"], &all).await;
}

/// Without a connection the new data cannot come. That is said, and not forgotten.
#[tokio::test(flavor = "multi_thread")]
async fn what_could_not_be_downloaded_is_said_and_tried_again() {
    let mut fx = Fx::new().await;
    let root = fx.root();
    let wait = |fs: Arc<MountFs>, problem: bool| async move {
        for _ in 0..1000 {
            if fs.offline_problem().is_some() == problem {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the problem is {:?}", fs.offline_problem());
    };
    wait(fx.fs.clone(), false).await;
    for (name, seed) in [("c", 60), ("d", 61), ("e", 62)] {
        fx.save("/Docs/keep", name, seed).await;
    }
    let work = root.join("work");
    commit_staged(&mut fx.v, fx.fs.clone(), work, None, None)
        .await
        .unwrap();
    std::fs::rename(root.join("drive"), root.join("away")).unwrap();
    fx.fs.vault_changed();
    wait(fx.fs.clone(), true).await;
    // Something else cannot be kept either, and nothing is left of the attempt.
    let e = fx.fs.pin("/Docs/other").await.unwrap_err();
    assert!(!e.to_string().is_empty());
    assert_eq!(fx.fs.pins(), ["/Docs/keep"]);
    std::fs::rename(root.join("away"), root.join("drive")).unwrap();
    fx.fs.repin_background();
    wait(fx.fs.clone(), false).await;
    let all = [
        "/Docs/keep/a",
        "/Docs/keep/b",
        "/Docs/keep/c",
        "/Docs/keep/d",
        "/Docs/keep/e",
    ];
    fx.expect(&["/Docs/keep"], &all).await;
}

async fn until(what: &str, is: impl Fn() -> bool) {
    for _ in 0..1000 {
        if is() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never: {what}");
}

/// The vault locks, or the connection is lost, while a folder is being downloaded for offline use.
/// It was asked for once, and that is enough.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_asked_for_is_remembered_before_it_is_here() {
    let mut fx = Fx::new().await;
    let root = fx.root();
    for i in 0..12 {
        put(&mut fx.v, &root, &format!("/Docs/big/{i}"), 100 + i).await;
    }
    let line = Arc::new(FaultyBackend::new(drive(&root).1, 0.0, 1));
    let fx = fx.restart_on(line.clone()).await;
    let idle = fx.fs.store.activity.in_use();
    assert_eq!((idle.offline_left, idle.offline_ago), (None, None));
    // The first piece takes long.
    let (go, wait) = std::sync::mpsc::channel::<()>();
    line.at_call(0, move || {
        let _ = wait.recv();
    });
    let r = fx.fs.pin_soon("/Docs/big").await.unwrap();
    assert_eq!(
        (r["path"].as_str(), r["files"].as_u64()),
        (Some("/Docs/big"), Some(12))
    );
    assert_eq!(fx.fs.pins(), ["/Docs/big", "/Docs/keep"]);
    let a = &fx.fs.store.activity;
    until("it is being downloaded", || {
        a.in_use().offline_left.is_some()
    })
    .await;
    let left = a.in_use().offline_left.unwrap();
    assert!(left > 0 && left <= (12 * 3) << 20, "{left} bytes are left");
    assert_eq!(a.in_use().offline_ago, Some(0));
    assert!(a.moving());
    assert_eq!(fx.fs.offline_problem(), None);
    // Now there is no connection. It is not tried again for each of the other pieces.
    line.set_transient_rate(1.0);
    go.send(()).unwrap();
    until("the reason is known", || fx.fs.offline_problem().is_some()).await;
    assert_eq!(a.in_use().offline_left, None);
    assert!(!a.moving() || a.in_use().read_ago.is_some());
    let tries = line.injected();
    assert!(tries < 60, "{tries} tries without a connection");
    assert_eq!(fx.fs.pins(), ["/Docs/big", "/Docs/keep"]);
    // Lock, and unlock when there is one.
    let fx = fx.restart().await;
    let mut all = vec!["/Docs/keep/a".to_string(), "/Docs/keep/b".into()];
    all.extend((0..12).map(|i| format!("/Docs/big/{i}")));
    let all: Vec<&str> = all.iter().map(String::as_str).collect();
    fx.expect(&["/Docs/big", "/Docs/keep"], &all).await;
    until("nothing is left", || {
        fx.fs.store.activity.in_use().offline_left.is_none()
    })
    .await;
    // It can be taken back, and what is here already is marked at once.
    fx.fs.unpin("/Docs/big").await.unwrap();
    fx.expect(&["/Docs/keep"], &["/Docs/keep/a", "/Docs/keep/b"])
        .await;
    fx.fs.pin_soon("/Docs/big").await.unwrap();
    fx.expect(&["/Docs/big", "/Docs/keep"], &all).await;
    let e = fx.fs.pin_soon("/Docs/nothing").await.unwrap_err();
    assert!(e.to_string().contains("nothing"), "{e}");
}

/// Two folders fit one by one, and not together. The second is refused when it is asked for, not
/// when half of it is here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn there_is_room_for_all_that_is_promised() {
    const MB: u64 = 1 << 20;
    let mut fx = Fx::new().await;
    let root = fx.root();
    for (dir, i) in [("one", 0), ("one", 1), ("two", 2), ("two", 3)] {
        put(&mut fx.v, &root, &format!("/Docs/{dir}/{i}"), 200 + i).await;
    }
    let line = Arc::new(FaultyBackend::new(drive(&root).1, 0.0, 1));
    let fx = fx.restart_on(line.clone()).await;
    let (go, wait) = std::sync::mpsc::channel::<()>();
    line.at_call(0, move || {
        let _ = wait.recv();
    });
    // Each needs 5 or 6 pages of about 1 MB.
    let free = locktight_mount::data::PIN_RESERVE + 8 * MB;
    fx.fs.store.pages.pretend_free(Some(free));
    fx.fs.pin_soon("/Docs/one").await.unwrap();
    until("it is being downloaded", || {
        fx.fs.store.activity.in_use().offline_left.is_some()
    })
    .await;
    let e = fx.fs.pin_soon("/Docs/two").await.unwrap_err().to_string();
    assert!(e.contains("/Docs/two") && e.contains("is free"), "{e}");
    assert_eq!(fx.fs.pins(), ["/Docs/keep", "/Docs/one"]);
    go.send(()).unwrap();
    let keep = ["/Docs/keep/a", "/Docs/keep/b"];
    let one = ["/Docs/one/0", "/Docs/one/1"];
    let files = [&keep[..], &one[..]].concat();
    fx.expect(&["/Docs/keep", "/Docs/one"], &files).await;
    assert_eq!(fx.fs.offline_problem(), None);
    fx.fs.pin_soon("/Docs/two").await.unwrap();
    let files = [&files[..], &["/Docs/two/2", "/Docs/two/3"]].concat();
    fx.expect(&["/Docs/keep", "/Docs/one", "/Docs/two"], &files)
        .await;
}

/// The automatic lock waits while an app copies something into the folder or out of it. A window
/// that only shows the folder does not hold it up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_status_says_when_the_folder_was_last_used() {
    let mut fx = Fx::new().await;
    for what in ["read", "write", "folder", "rename", "remove", "looked at"] {
        fx = fx.restart().await;
        let (fs, docs) = (fx.fs.clone(), fx.ino("/Docs").await.unwrap());
        let a = fx.ino("/Docs/keep/a").await.unwrap();
        assert_eq!(fs.store.activity.in_use(), Default::default(), "{what}");
        match what {
            "read" => drop(fs.op_read(a, 0, 1000).await.unwrap()),
            "write" => drop(fs.op_write(a, 0, b"new").await.unwrap()),
            "folder" => drop(fs.op_mkdir(docs, &n("new")).await.unwrap()),
            "rename" => fx.rename(("/Docs", "other"), ("/Docs", "it")).await,
            "remove" => fs.op_remove(docs, &n("it")).await.unwrap(),
            _ => {
                let (id, _) = fs
                    .op_create(docs, &n(".DS_Store"), Some(sattr3::default()))
                    .await
                    .unwrap();
                fs.op_write(id, 0, b"window").await.unwrap();
                fs.op_read(id, 0, 1000).await.unwrap();
                fs.op_getattr(docs).await.unwrap();
                fs.op_readdir(docs, 0, 100).await.unwrap();
            }
        }
        let now = fs.store.activity.in_use();
        let used = (now.read_ago.is_some(), now.written_ago.is_some());
        let want = match what {
            "read" => (true, false),
            "looked at" => (false, false),
            _ => (false, true),
        };
        assert_eq!(used, want, "{what}");
        assert_eq!(fs.store.activity.moving(), what != "looked at", "{what}");
    }
}

/// What should be there: files and folders by a number that they keep, and where they are.
#[derive(Clone, Default)]
struct Tree(BTreeMap<u64, (u64, String, bool)>);

impl Tree {
    fn path(&self, id: u64) -> String {
        let mut p = String::new();
        let mut at = id;
        while at != 0 {
            let (parent, name, _) = &self.0[&at];
            p = format!("/{name}{p}");
            at = *parent;
        }
        p
    }
    fn below(&self, id: u64) -> Vec<u64> {
        let mut out = vec![id];
        let mut i = 0;
        while i < out.len() {
            let kids = self.0.iter().filter(|(_, n)| n.0 == out[i]);
            let kids: Vec<u64> = kids.map(|(k, _)| *k).collect();
            out.extend(kids);
            i += 1;
        }
        out
    }
    fn some(&self, folder: bool, rng: &mut StdRng) -> Option<u64> {
        let l: Vec<u64> = (self.0.iter().filter(|(_, n)| n.2 == folder))
            .map(|(k, _)| *k)
            .collect();
        (!l.is_empty()).then(|| l[rng.random_range(0..l.len())])
    }
    /// A folder, or the top one.
    fn folder(&self, rng: &mut StdRng) -> u64 {
        match rng.random_ratio(1, 4) {
            true => 0,
            false => self.some(true, rng).unwrap_or(0),
        }
    }
}

struct History {
    fx: Fx,
    now: Tree,
    /// As it is in the vault.
    base: Tree,
    /// What is kept offline, and its path when that was last noted.
    pins: BTreeMap<u64, String>,
    next: u64,
}

impl History {
    fn split(&self, id: u64) -> (String, String) {
        let (parent, name, _) = &self.now.0[&id];
        (self.now.path(*parent), name.clone())
    }

    async fn write(&mut self, dir: u64, name: String, id: u64, rng: &mut StdRng) {
        let len = [0, 900, 70_000, 700_000, 1_300_000][rng.random_range(0..5)];
        let mut b = vec![0; len];
        rng.fill_bytes(&mut b);
        let d = self.fx.ino(&self.now.path(dir)).await.unwrap();
        let empty = sattr3 {
            size: set_size3::size(0),
            ..Default::default()
        };
        let (f, _) = (self.fx.fs.op_create(d, &n(&name), Some(empty)).await).unwrap();
        for (i, part) in b.chunks(500_000).enumerate() {
            self.fx
                .fs
                .op_write(f, i as u64 * 500_000, part)
                .await
                .unwrap();
        }
        self.now.0.insert(id, (dir, name, false));
    }

    async fn delete(&mut self, id: u64) {
        for i in self.now.below(id).into_iter().rev() {
            let (dir, name) = self.split(i);
            let d = self.fx.ino(&dir).await.unwrap();
            self.fx.fs.op_remove(d, &n(&name)).await.unwrap();
            self.now.0.remove(&i);
        }
    }

    fn note(&mut self) {
        for (id, at) in &mut self.pins {
            if self.now.0.contains_key(id) {
                *at = self.now.path(*id);
            }
        }
    }

    fn listed(&self) -> Vec<String> {
        let at = |(id, at): (&u64, &String)| match self.now.0.contains_key(id) {
            true => self.now.path(*id),
            false => at.clone(),
        };
        self.pins
            .iter()
            .map(at)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// When nothing waits for an upload.
    async fn compare(&self) {
        let mut files = BTreeSet::new();
        for id in self.pins.keys().filter(|id| self.now.0.contains_key(id)) {
            let l = self.now.below(*id).into_iter();
            files.extend(l.filter(|i| !self.now.0[i].2).map(|i| self.now.path(i)));
        }
        let (listed, files): (Vec<_>, Vec<_>) = (self.listed(), files.into_iter().collect());
        let s = |l: &[String]| l.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let (a, b) = (s(&listed), s(&files));
        let (a, b): (Vec<&str>, Vec<&str>) = (
            a.iter().map(|x| &x[..]).collect(),
            b.iter().map(|x| &x[..]).collect(),
        );
        self.fx.expect(&a, &b).await;
    }

    async fn commit(&mut self) {
        self.note();
        self.fx.commit().await;
        self.base = self.now.clone();
    }

    async fn step(mut self, rng: &mut StdRng, said: &mut Vec<String>) -> History {
        let what = rng.random_range(0..100);
        let id = self.next;
        self.next += 1;
        let mut tell = |s: String| said.push(s);
        match what {
            0..18 => {
                let d = self.now.folder(rng);
                tell(format!("new file f{id} in {:?}", self.now.path(d)));
                self.write(d, format!("f{id}"), id, rng).await;
            }
            18..26 => {
                let d = self.now.folder(rng);
                tell(format!("new folder d{id} in {:?}", self.now.path(d)));
                let ino = self.fx.ino(&self.now.path(d)).await.unwrap();
                (self.fx.fs.op_mkdir(ino, &n(&format!("d{id}"))).await).unwrap();
                self.now.0.insert(id, (d, format!("d{id}"), true));
            }
            26..46 => {
                let Some(it) = self.now.some(rng.random_bool(0.6), rng) else {
                    return self;
                };
                let to = match rng.random_bool(0.5) {
                    true => self.now.0[&it].0,
                    false => self.now.folder(rng),
                };
                if self.now.below(it).contains(&to) {
                    return self;
                }
                tell(format!(
                    "{} becomes r{id} in {:?}",
                    self.now.path(it),
                    self.now.path(to)
                ));
                let ((dir, name), at) = (self.split(it), self.now.path(to));
                self.fx
                    .rename((&dir, &name), (&at, &format!("r{id}")))
                    .await;
                let kind = self.now.0[&it].2;
                self.now.0.insert(it, (to, format!("r{id}"), kind));
            }
            46..54 => {
                // A program saves: a new file takes the place of the old one, which some programs
                // move away first.
                let Some(it) = self.now.some(false, rng) else {
                    return self;
                };
                let away = rng.random_bool(0.5);
                tell(format!("{} is replaced, {away}", self.now.path(it)));
                let (dir, name) = self.split(it);
                let parent = self.now.0[&it].0;
                let (new, bak) = (format!("t{id}"), format!("b{id}"));
                self.write(parent, new.clone(), id, rng).await;
                if away {
                    // Nothing had changed for a while.
                    self.fx.fs.settle_pins();
                    self.note();
                    self.fx.rename((&dir, &name), (&dir, &bak)).await;
                }
                self.fx.rename((&dir, &new), (&dir, &name)).await;
                if away {
                    let d = self.fx.ino(&dir).await.unwrap();
                    self.fx.fs.op_remove(d, &n(&bak)).await.unwrap();
                    self.fx.fs.settle_pins();
                }
                self.now.0.remove(&id);
            }
            54..62 => {
                let Some(it) = self.now.some(false, rng) else {
                    return self;
                };
                tell(format!("{} is written again", self.now.path(it)));
                let (dir, name, _) = self.now.0[&it].clone();
                self.write(dir, name, it, rng).await;
            }
            62..69 => {
                let Some(it) = self.now.some(rng.random_bool(0.3), rng) else {
                    return self;
                };
                tell(format!("{} is deleted", self.now.path(it)));
                self.delete(it).await;
            }
            69..79 => {
                let Some(it) = self.now.some(rng.random_bool(0.6), rng) else {
                    return self;
                };
                tell(format!("keep {}", self.now.path(it)));
                self.fx.fs.pin(&self.now.path(it)).await.unwrap();
                self.pins.insert(it, self.now.path(it));
            }
            79..82 => {
                let listed = self.listed();
                if listed.is_empty() {
                    return self;
                }
                let p = listed[rng.random_range(0..listed.len())].clone();
                tell(format!("do not keep {p}"));
                self.fx.fs.unpin(&p).await.unwrap();
                let gone = |(id, at): &(&u64, &String)| {
                    *at == &p || self.now.0.contains_key(id) && self.now.path(**id) == p
                };
                let gone: Vec<u64> = self.pins.iter().filter(gone).map(|x| *x.0).collect();
                gone.iter().for_each(|id| drop(self.pins.remove(id)));
            }
            82..85 => {
                tell("everything is discarded".into());
                self.fx.fs.discard(None).unwrap();
                self.now = self.base.clone();
                self.compare().await;
            }
            85..95 => {
                tell("upload".into());
                self.commit().await;
                self.compare().await;
            }
            _ => {
                tell("upload, lock and unlock".into());
                self.commit().await;
                self.fx.fs.store.pages.evict_to(0, None);
                let cache = self.fx.v.dir().join("cache");
                let hurt = ["", "", "index.db", "offline.json"][rng.random_range(0..4)];
                tell(format!("damage {hurt:?}"));
                let Fx { tmp, v, fs, words } = self.fx;
                let id = v.vault_id();
                drop((v, fs));
                if !hurt.is_empty() {
                    let len = std::fs::metadata(cache.join(hurt)).map_or(0, |m| m.len());
                    let cut = rng.random_range(0..len.max(1) / 2 + 1);
                    let f = std::fs::File::options().write(true).open(cache.join(hurt));
                    f.unwrap().set_len(cut).unwrap();
                    for x in ["index.db-wal", "index.db-shm"] {
                        if hurt == "index.db" {
                            let _ = std::fs::remove_file(cache.join(x));
                        }
                    }
                }
                self.fx = Fx::again(tmp, id, words).await;
                self.compare().await;
            }
        }
        assert_eq!(self.fx.fs.pins(), self.listed());
        self
    }
}

/// Random changes, uploads, restarts and damage. `OFFLINE_SEEDS=from..to` and `OFFLINE_STEPS`
/// make other and longer histories.
#[test]
fn random_histories_of_what_is_kept_offline() {
    let var = |k: &str, d: &str| std::env::var(k).unwrap_or(d.into());
    let seeds = var("OFFLINE_SEEDS", "1..7");
    let (from, to) = seeds.split_once("..").unwrap();
    let seeds: Vec<u64> = (from.parse().unwrap()..to.parse().unwrap()).collect();
    let steps: usize = var("OFFLINE_STEPS", "60").parse().unwrap();
    let todo = std::sync::Mutex::new(seeds.into_iter());
    let bad = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|s| {
        // Most of the time is waiting for the disk.
        for _ in 0..12 {
            s.spawn(|| {
                loop {
                    let Some(seed) = todo.lock().unwrap().next() else {
                        return;
                    };
                    let mut said = Vec::new();
                    let one = std::panic::AssertUnwindSafe(|| {
                        let rt = tokio::runtime::Builder::new_multi_thread()
                            .worker_threads(2)
                            .enable_all()
                            .build()
                            .unwrap();
                        rt.block_on(async {
                            let mut rng = StdRng::seed_from_u64(seed);
                            let mut h = History {
                                fx: Fx::new().await,
                                now: Tree::default(),
                                base: Tree::default(),
                                pins: BTreeMap::new(),
                                next: 100,
                            };
                            for (id, parent, name, folder) in [
                                (1, 0, "Docs", true),
                                (2, 1, "keep", true),
                                (3, 2, "a", false),
                                (4, 2, "b", false),
                                (5, 1, "other", false),
                            ] {
                                h.now.0.insert(id, (parent, name.into(), folder));
                            }
                            h.base = h.now.clone();
                            h.pins.insert(2, "/Docs/keep".into());
                            for _ in 0..steps {
                                h = h.step(&mut rng, &mut said).await;
                            }
                            h.commit().await;
                            h.compare().await;
                        });
                    });
                    if std::panic::catch_unwind(one).is_err() {
                        eprintln!("seed {seed} failed after: {said:#?}");
                        bad.lock().unwrap().push(seed);
                    }
                }
            });
        }
    });
    let bad = bad.into_inner().unwrap();
    assert!(bad.is_empty(), "seeds {bad:?}");
}
