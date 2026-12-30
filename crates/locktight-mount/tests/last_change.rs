//! The number that tells an automatic upload whether something changed (`Status::last_change`). It
//! goes up with everything that an upload would take, and with nothing else: what macOS does for
//! itself must not put an upload off, or start one.

use locktight_core::Error;
use locktight_core::attrs::Attrs;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_mount::fs::{MountFs, Waiting};
use locktight_mount::mount::{CommitReport, MountOptions, build_fs, commit_staged, preview_for};
use nfsserve::nfs::{filename3, nfspath3, nfstime3, sattr3, set_mode3, set_mtime, set_size3};
use std::cell::Cell;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

struct Fx {
    root: tempfile::TempDir,
    v: Vault,
    fs: Arc<MountFs>,
}

fn path(root: &tempfile::TempDir, p: &str) -> PathBuf {
    root.path().join(p)
}

async fn mount(v: &mut Vault, root: &tempfile::TempDir) -> Arc<MountFs> {
    let o = MountOptions {
        mountpoint: path(root, "unused-mountpoint"),
        ssd_cap: 1 << 30,
        ram_cap: 64 << 20,
        speed: locktight_mount::speed::Speed::Normal,
        zip_folders: true,
        nobrowse: true,
    };
    let fs = build_fs(v, &o).await.unwrap();
    fs.ask_about_writers(Arc::new(|| Ok(Default::default())));
    fs
}

fn n(s: &str) -> filename3 {
    s.as_bytes().to_vec().into()
}

fn at(secs: u32) -> set_mtime {
    set_mtime::SET_TO_CLIENT_TIME(nfstime3 {
        seconds: secs,
        nseconds: 0,
    })
}

impl Fx {
    /// A vault with the folder `/docs` and three files in it.
    async fn new() -> Fx {
        let root = tempfile::tempdir().unwrap();
        let drive = path(&root, "drive");
        let backend: DynBackend = Arc::new(LocalBackend::new(&drive));
        let (mut v, seed) = Vault::create(
            &Home::new(path(&root, "home")).unwrap(),
            BackendSpec::Local { path: drive },
            backend,
            new_vault_id(),
            b"pw",
            Geometry::new(1024 * 1024).unwrap(),
            KdfParams::INSECURE_FAST,
            Settings {
                retry: RetryPolicy::fast(),
                lease_settle: Duration::ZERO,
                upload_chunk: 256 * 1024,
                upload_concurrency: 1,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        v.confirm_recovery_kit(&seed.to_words()).await.unwrap();
        let docs = path(&root, "src/docs");
        std::fs::create_dir_all(&docs).unwrap();
        for f in ["a.txt", "b.txt", "c.txt"] {
            std::fs::write(docs.join(f), f.as_bytes()).unwrap();
        }
        let plan = v.plan_put(&[docs], "/").unwrap();
        v.execute_put(plan).await.unwrap();
        let fs = mount(&mut v, &root).await;
        Fx { root, v, fs }
    }

    async fn ino(&self, path: &str) -> u64 {
        let mut i = 1;
        for p in path.split('/').filter(|x| !x.is_empty()) {
            i = self.fs.op_lookup(i, &n(p)).await.unwrap();
        }
        i
    }

    /// The folder that `path` is in, and its name there.
    async fn place<'a>(&self, path: &'a str) -> (u64, &'a str) {
        let (dir, name) = path.rsplit_once('/').unwrap();
        (self.ino(dir).await, name)
    }

    async fn write(&self, path: &str, data: &[u8]) {
        let (d, name) = self.place(path).await;
        let sa = sattr3 {
            size: set_size3::size(0),
            ..Default::default()
        };
        let (id, _) = self.fs.op_create(d, &n(name), Some(sa)).await.unwrap();
        self.fs.op_write(id, 0, data).await.unwrap();
    }

    async fn remove(&self, path: &str) {
        let (d, name) = self.place(path).await;
        self.fs.op_remove(d, &n(name)).await.unwrap();
    }

    async fn set(&self, path: &str, sa: sattr3) {
        let id = self.ino(path).await;
        self.fs.op_setattr(id, sa).await.unwrap();
    }

    fn waiting(&self) -> Waiting {
        self.fs.st.lock().unwrap().waiting()
    }

    fn last(&self) -> u64 {
        self.waiting().last_change
    }

    async fn upload(&mut self, limit: Option<usize>) -> Result<CommitReport, Error> {
        let work = path(&self.root, "work");
        commit_staged(&mut self.v, self.fs.clone(), work, None, limit).await
    }

    /// Unlocked again.
    async fn again(mut self) -> Fx {
        self.fs.st.lock().unwrap().ov.flush().unwrap();
        self.fs = mount(&mut self.v, &self.root).await;
        self
    }
}

fn tags(value: &[u8]) -> Vec<u8> {
    let mut a = Attrs::default();
    a.insert("com.apple.metadata:_kMDItemUserTags", value.to_vec());
    a.to_apple_double()
}

/// What only macOS cares about.
fn looked_at(value: &[u8]) -> Vec<u8> {
    let mut a = Attrs::default();
    a.insert("com.apple.lastuseddate#PS", value.to_vec());
    a.to_apple_double()
}

#[tokio::test(flavor = "multi_thread")]
async fn it_goes_up_with_every_change_that_an_upload_takes() {
    let mut f = Fx::new().await;
    assert_eq!(f.waiting(), Waiting::default());
    let before = Cell::new(0);
    let up = |what: &str, f: &Fx| {
        let (was, now) = (before.get(), f.last());
        assert!(now > was, "{what}: {was}, then {now}");
        before.set(now);
    };
    f.write("/docs/new.txt", b"new").await;
    up("a new file", &f);
    let id = f.ino("/docs/new.txt").await;
    f.fs.op_write(id, 3, b" and more").await.unwrap();
    up("more in a new file", &f);
    f.fs.op_write(id, 0, b"NEW").await.unwrap();
    up("the same length", &f);
    f.write("/docs/a.txt", b"other contents").await;
    up("a file that the vault has", &f);
    let sa = sattr3 {
        size: set_size3::size(5),
        ..Default::default()
    };
    f.set("/docs/a.txt", sa).await;
    up("a shorter file", &f);
    let sa = sattr3 {
        mode: set_mode3::mode(0o600),
        ..Default::default()
    };
    f.set("/docs/b.txt", sa).await;
    up("permissions", &f);
    let sa = sattr3 {
        mtime: at(1_000_000),
        ..Default::default()
    };
    f.set("/docs/b.txt", sa).await;
    up("a date", &f);
    f.fs.op_mkdir(1, &n("folder")).await.unwrap();
    up("a new folder", &f);
    let to: nfspath3 = b"docs/a.txt".to_vec().into();
    f.fs.op_symlink(1, &n("link"), &to).await.unwrap();
    up("a link", &f);
    let docs = f.ino("/docs").await;
    f.fs.op_rename(docs, &n("b.txt"), 1, &n("b.txt"))
        .await
        .unwrap();
    up("a move", &f);
    f.fs.op_rename(1, &n("docs"), 1, &n("papers"))
        .await
        .unwrap();
    up("a folder's new name", &f);
    f.remove("/papers/c.txt").await;
    up("a deletion", &f);
    f.write("/papers/._new.txt", &tags(b"Red")).await;
    up("a tag on a new file", &f);
    f.write("/papers/._a.txt", &tags(b"Red")).await;
    up("a tag on a file that the vault has", &f);
    f.write("/papers/._a.txt", &tags(b"Blue")).await;
    up("another tag", &f);

    let done = f.upload(None).await.unwrap();
    assert_eq!(done.last_change, before.get());
    assert_eq!(f.waiting().items, 0);
    assert_eq!(f.last(), 0, "nothing is left to upload");

    // Tags alone: nothing but the companion file says so, and then not even that.
    f.write("/papers/._a.txt", &tags(b"Green")).await;
    up("a tag, and nothing else", &f);
    let done = f.upload(None).await.unwrap();
    assert_eq!((done.last_change, f.last()), (before.get(), 0));
    f.remove("/papers/._a.txt").await;
    assert_eq!(f.waiting().items, 1);
    up("the last tag is gone", &f);
    f.upload(None).await.unwrap();
    assert_eq!(f.waiting().items, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn what_macos_does_for_itself_is_no_change() {
    let mut f = Fx::new().await;
    f.write("/docs/.DS_Store", b"window positions").await;
    f.write("/.DS_Store", b"window positions").await;
    f.write("/docs/._a.txt", &looked_at(b"today")).await;
    assert_eq!((f.waiting().items, f.last()), (0, 0));
    assert!(f.waiting().local > 0, "they are there");

    // The same with a change that waits, and while the folder is only looked at.
    f.write("/docs/new.txt", b"new").await;
    let was = f.last();
    f.write("/docs/.DS_Store", b"other positions").await;
    f.write("/docs/._b.txt", &looked_at(b"now")).await;
    f.write("/docs/._new.txt", &looked_at(b"now")).await;
    f.remove("/docs/._new.txt").await;
    let id = f.ino("/docs/new.txt").await;
    f.fs.op_read(id, 0, 100).await.unwrap();
    let dir = f.ino("/docs").await;
    f.fs.op_readdir(dir, 0, 100).await.unwrap();
    f.fs.op_getattr(id).await.unwrap();
    f.fs.settle_all().unwrap();
    f.fs.st.lock().unwrap().ov.flush().unwrap();
    for scheduled in [false, true] {
        let p = preview_for(&f.fs, scheduled).unwrap();
        assert_eq!(p.last_change, was);
    }
    assert_eq!(f.last(), was);

    // A tag that is what the vault has already, and one that comes and goes.
    f.upload(None).await.unwrap();
    f.write("/docs/._a.txt", &tags(b"Red")).await;
    assert!(f.last() > was);
    f.remove("/docs/._a.txt").await;
    assert_eq!((f.waiting().items, f.last()), (0, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_that_an_upload_did_not_look_at_has_a_higher_number() {
    let mut f = Fx::new().await;
    f.write("/docs/new.txt", b"new").await;
    f.fs.st.lock().unwrap().ov.pretend_quiet();
    f.fs.settle_all().unwrap();
    f.write("/docs/being-saved.txt", b"half of").await;
    let was = f.last();
    let done = f.upload(Some(50)).await.unwrap();
    assert_eq!((done.files_uploaded, done.being_saved), (1, 1));
    assert_eq!(done.last_change, was);
    // What it left out is not newer than what it looked at.
    assert_eq!((f.waiting().items, f.last()), (1, was));
    let id = f.ino("/docs/being-saved.txt").await;
    f.fs.op_write(id, 7, b" it").await.unwrap();
    assert!(f.last() > done.last_change);

    // One that replaces and deletes more than it may looks at everything, and uploads nothing.
    f.write("/docs/a.txt", b"other").await;
    f.remove("/docs/b.txt").await;
    let was = f.last();
    f.fs.st.lock().unwrap().ov.pretend_quiet();
    f.fs.settle_all().unwrap();
    let e = f.upload(Some(1)).await.unwrap_err();
    assert!(e.to_string().contains("without a review"), "{e}");
    assert_eq!(f.last(), was);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_while_an_upload_runs_is_a_later_one() {
    let mut f = Fx::new().await;
    f.write("/docs/new.txt", &vec![7; 600 << 10]).await;
    let was = f.last();
    let fs = f.fs.clone();
    let docs = f.ino("/docs").await;
    let changes = async {
        // As soon as the upload has made its plan and its copies of the files.
        while !path(&f.root, "work").exists() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let sa = sattr3::default();
        let (id, _) = fs.op_create(docs, &n("later.txt"), Some(sa)).await.unwrap();
        fs.op_write(id, 0, b"later").await.unwrap();
    };
    let (work, fs) = (path(&f.root, "work"), f.fs.clone());
    let (done, ()) = tokio::join!(commit_staged(&mut f.v, fs, work, None, None), changes);
    let done = done.unwrap();
    // Whether the upload still took it or not: nothing that it did not look at seems dealt with.
    if done
        .changes
        .added
        .iter()
        .any(|a| a.path.ends_with("later.txt"))
    {
        assert!(done.last_change > was);
    } else {
        assert_eq!(done.last_change, was);
        assert_eq!(f.waiting().items, 1);
        assert!(f.last() > done.last_change);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_numbers_go_on_after_a_restart() {
    let f = Fx::new().await;
    f.write("/docs/new.txt", b"new").await;
    f.write("/docs/._a.txt", &tags(b"Red")).await;
    f.fs.settle_all().unwrap();
    let was = f.last();
    let f = f.again().await;
    assert_eq!((f.waiting().items, f.last()), (2, was));
    f.write("/docs/new.txt", b"newer").await;
    assert!(f.last() > was);

    // When tags were removed is not on the disk. They wait all the same.
    let mut f = f;
    f.upload(None).await.unwrap();
    f.remove("/docs/._a.txt").await;
    assert_eq!(f.waiting().items, 1);
    let mut f = f.again().await;
    assert_eq!(f.waiting().items, 1);
    assert!(f.last() > 0);
    f.upload(None).await.unwrap();
    assert_eq!((f.waiting().items, f.last()), (0, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_as_the_vault_has_it_again_does_not_wait() {
    let mut f = Fx::new().await;
    f.fs.op_mkdir(1, &n("other")).await.unwrap();
    f.upload(None).await.unwrap();
    let docs = f.ino("/docs").await;
    let other = f.ino("/other").await;
    let a = n("a.txt");
    let mode = |m| sattr3 {
        mode: set_mode3::mode(m),
        ..Default::default()
    };
    // Moved away and back, renamed and renamed back, and permissions there and back.
    f.fs.op_rename(docs, &a, other, &a).await.unwrap();
    assert_eq!(f.waiting().items, 1);
    f.fs.op_rename(other, &a, docs, &a).await.unwrap();
    assert_eq!(f.waiting(), Waiting::default());
    f.fs.op_rename(1, &n("docs"), 1, &n("d")).await.unwrap();
    assert_eq!(f.waiting().items, 1);
    f.fs.op_rename(1, &n("d"), 1, &n("docs")).await.unwrap();
    let was = f.fs.op_getattr(f.ino("/docs/b.txt").await).await.unwrap();
    f.set("/docs/b.txt", mode(0o600)).await;
    assert_eq!(f.waiting().items, 1);
    f.set("/docs/b.txt", mode(was.mode)).await;
    assert_eq!(f.waiting(), Waiting::default());
    assert!(preview_for(&f.fs, false).unwrap().is_empty());

    // With another tag, one of them does.
    f.write("/docs/._a.txt", &tags(b"Red")).await;
    assert_eq!(f.waiting().items, 1);
    assert!(f.last() > 0);
    let done = f.upload(None).await.unwrap();
    assert_eq!(
        (done.changes.attrs_changed.len(), f.waiting().items),
        (1, 0)
    );

    // The same for a file that is moved, and tagged: one item, not two.
    f.write("/docs/._b.txt", &tags(b"Red")).await;
    f.fs.op_rename(docs, &n("b.txt"), other, &n("b.txt"))
        .await
        .unwrap();
    f.fs.op_rename(docs, &n("._b.txt"), other, &n("._b.txt"))
        .await
        .unwrap();
    assert_eq!(f.waiting().items, 1);
}
