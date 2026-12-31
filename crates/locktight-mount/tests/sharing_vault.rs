//! The unlocked vault as Local Sharing uses it: what comes from other devices goes into the staging
//! area, like what is saved in Finder, and is made as a whole or not at all.

use locktight_core::attrs::Attrs;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::catalog::{CatalogOp, NodeType};
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_mount::fs::{MountFs, VaultShare};
use locktight_mount::mount::{MountOptions, build_fs, commit_staged, preview, refresh};
use locktight_share::{EntryKind, EntryMeta, ShareError, ShareFs};
use nfsserve::nfs::{fileid3, filename3, nfsstat3, nfstime3, sattr3, set_mtime, set_size3};
use small_disk::SmallDisk;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

#[path = "../../locktight-core/tests/small_disk/mod.rs"]
mod small_disk;

const TAGS: &str = "com.apple.metadata:_kMDItemUserTags";
const GIB: u64 = 1 << 30;

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        upload_chunk: 256 * 1024,
        ..Default::default()
    }
}

fn n(s: &str) -> filename3 {
    s.as_bytes().to_vec().into()
}

fn tag(name: &str) -> Attrs {
    let mut a = Attrs::default();
    assert!(a.insert(TAGS, name.as_bytes().to_vec()));
    a
}

struct Fx {
    root: PathBuf,
    /// For what waits for an upload, if a test fills it.
    disk: Option<SmallDisk>,
    v: Vault,
    fs: Arc<MountFs>,
    share: VaultShare,
    uploads: u32,
    _tmp: tempfile::TempDir,
}

impl Fx {
    /// A vault with some files, unlocked.
    async fn new() -> Fx {
        Self::with(false).await
    }

    /// `small`: what waits for an upload is on a small disk of its own.
    async fn with(small: bool) -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let disk = small.then(|| SmallDisk::new(&root, "stage", 60));
        let drive: DynBackend = Arc::new(LocalBackend::new(&root.join("drive")));
        let (mut v, words) = Vault::create(
            &Home::new(root.join("home")).unwrap(),
            BackendSpec::Local {
                path: root.join("drive"),
            },
            drive,
            new_vault_id(),
            b"pw",
            Geometry::new(1024 * 1024).unwrap(),
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap();
        v.confirm_recovery_kit(&words.to_words()).await.unwrap();
        let src = root.join("src/docs");
        std::fs::create_dir_all(src.join("sub/deep")).unwrap();
        for f in ["a.txt", "b.txt", "sub/c.txt", "sub/deep/d.txt"] {
            std::fs::write(src.join(f), format!("vault {f}")).unwrap();
        }
        std::fs::write(src.join("big.bin"), text("big", 3_000_000)).unwrap();
        let plan = v.plan_put(&[src], "/").unwrap();
        v.execute_put(plan).await.unwrap();
        if let Some(d) = &disk {
            std::os::unix::fs::symlink(d.path(), v.dir().join("stage")).unwrap();
        }
        let fs = Self::show(&mut v, &root).await;
        let share = VaultShare::new(fs.clone(), Arc::new(AtomicBool::new(true)));
        std::fs::create_dir_all(VaultShare::incoming(&fs)).unwrap();
        Fx {
            root,
            disk,
            v,
            fs,
            share,
            uploads: 0,
            _tmp: tmp,
        }
    }

    async fn show(v: &mut Vault, root: &Path) -> Arc<MountFs> {
        let o = MountOptions {
            mountpoint: root.join("unused"),
            ssd_cap: 1 << 30,
            ram_cap: 16 << 20,
            speed: locktight_mount::speed::Speed::Normal,
            zip_folders: true,
            nobrowse: true,
        };
        let fs = build_fs(v, &o).await.unwrap();
        fs.ask_about_writers(Arc::new(|| Ok(Default::default())));
        fs.pretend_free(Some(50 * GIB));
        fs
    }

    async fn restart(&mut self) {
        self.fs = Self::show(&mut self.v, &self.root).await;
        self.share = VaultShare::new(self.fs.clone(), Arc::new(AtomicBool::new(true)));
    }

    /// The vault gets these tags, and the mount sees that.
    async fn tag_in_vault(&mut self, path: &str, a: &Attrs) {
        let op = CatalogOp::SetAttrs {
            path: path.into(),
            attrs: a.clone(),
        };
        self.v.apply_catalog_ops(&[op]).await.unwrap();
        refresh(&mut self.v, &self.fs, true).await.unwrap();
    }

    fn incoming(&self) -> Vec<String> {
        let l = std::fs::read_dir(VaultShare::incoming(&self.fs)).unwrap();
        l.map(|f| f.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    fn arrived(&mut self, data: &[u8]) -> PathBuf {
        self.uploads += 1;
        let name = format!("webdav-{}.part", self.uploads);
        let temp = VaultShare::incoming(&self.fs).join(name);
        std::fs::write(&temp, data).unwrap();
        temp
    }

    /// An upload from another device. Says whether it is a new file.
    async fn put(&mut self, path: &str, data: &[u8]) -> Result<bool, ShareError> {
        let temp = self.arrived(data);
        let len = data.len() as u64;
        self.share.write_from_temp(path, &temp, len, true).await
    }

    async fn stat(&self, path: &str) -> EntryMeta {
        self.share.stat(path).await.unwrap().unwrap()
    }

    async fn is_there(&self, path: &str) -> bool {
        self.share.stat(path).await.unwrap().is_some()
    }

    async fn read(&self, path: &str) -> Vec<u8> {
        let len = self.stat(path).await.size;
        let mut out = Vec::new();
        while (out.len() as u64) < len {
            let b = self.share.read_range(path, out.len() as u64, 1 << 20);
            let b = b.await.unwrap();
            assert!(!b.is_empty());
            out.extend_from_slice(&b);
        }
        out
    }

    async fn names(&self, dir: &str) -> Vec<String> {
        let mut l: Vec<String> = (self.share.list(dir).await.unwrap().into_iter())
            .map(|e| e.name)
            .collect();
        l.sort();
        l
    }

    async fn ino(&self, path: &str) -> Result<u64, nfsstat3> {
        let mut i = 1;
        for p in path.split('/').filter(|x| !x.is_empty()) {
            i = self.fs.op_lookup(i, &n(p)).await?;
        }
        Ok(i)
    }

    /// Save a file in Finder.
    async fn save(&self, path: &str, data: &[u8]) -> u64 {
        let (dir, name) = path.rsplit_once('/').unwrap();
        let dir = self.ino(dir).await.unwrap();
        let sa = sattr3 {
            size: set_size3::size(0),
            ..Default::default()
        };
        let (id, _) = self.fs.op_create(dir, &n(name), Some(sa)).await.unwrap();
        self.fs.op_write(id, 0, data).await.unwrap();
        self.fs.op_commit(id).await.unwrap();
        id
    }

    /// macOS sets the tags of an item on the mount.
    async fn set_tags(&self, path: &str, a: &Attrs) {
        let (dir, name) = path.rsplit_once('/').unwrap();
        self.save(&format!("{dir}/._{name}"), &a.to_apple_double())
            .await;
    }

    async fn upload(&mut self) -> u64 {
        let work = self.root.join("work");
        let token = Some(preview(&self.fs).unwrap().token);
        let done = commit_staged(&mut self.v, self.fs.clone(), work, token, None);
        done.await.unwrap();
        self.v.version()
    }

    fn saved(&self, path: &str) -> Attrs {
        let c = self.v.catalog();
        let node = c.resolve(path).unwrap().unwrap();
        c.attrs_of(node.node_id).unwrap()
    }

    /// The tags that Finder shows.
    async fn shown_tags(&self, path: &str) -> Attrs {
        let (dir, name) = path.rsplit_once('/').unwrap();
        match self.ino(&format!("{dir}/._{name}")).await {
            Err(_) => Attrs::default(),
            Ok(id) => {
                let d = self.fs.op_read(id, 0, 1 << 20).await.unwrap().0;
                Attrs::from_apple_double(&d).unwrap()
            }
        }
    }

    /// Every file that the vault has, with its contents.
    async fn stored(&mut self) -> BTreeMap<String, Vec<u8>> {
        let mut all = BTreeMap::new();
        for (path, row) in self.v.catalog().subtree(1, false).unwrap() {
            if row.node_type == NodeType::File {
                let data = self.v.read_to_memory(&path).await.unwrap();
                all.insert(path, data);
            }
        }
        all
    }
}

fn text(name: &str, len: usize) -> Vec<u8> {
    name.bytes().cycle().take(len).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_other_devices_send_waits_for_the_next_upload() {
    let mut fx = Fx::new().await;
    assert_eq!(
        fx.names("/docs").await,
        ["a.txt", "b.txt", "big.bin", "sub"]
    );
    assert_eq!(fx.names("/").await, ["docs"]);
    let top = fx.stat("/").await;
    assert_eq!((top.name.as_str(), top.kind), ("", EntryKind::Dir));
    assert_eq!(fx.read("/docs/big.bin").await, text("big", 3_000_000));
    assert!(!fx.is_there("/docs/none").await);
    assert!(!fx.is_there("/docs/a.txt/none").await);

    // A new one, one in place of the vault's, and that one once more.
    assert!(fx.put("/docs/new.txt", b"from the phone").await.unwrap());
    assert!(!fx.put("/docs/a.txt", b"a, second").await.unwrap());
    assert!(!fx.put("/docs/a.txt", b"a, the third one").await.unwrap());
    assert!(fx.put("/docs/empty", b"").await.unwrap());
    assert_eq!(fx.incoming(), Vec::<String>::new());
    assert_eq!(fx.read("/docs/a.txt").await, b"a, the third one");
    assert_eq!(fx.read("/docs/new.txt").await, b"from the phone");
    assert_eq!(fx.stat("/docs/empty").await.size, 0);
    // Finder shows the same, and what an app has open stays open.
    let id = fx.ino("/docs/a.txt").await.unwrap();
    assert_eq!(
        fx.fs.op_read(id, 0, 100).await.unwrap().0,
        b"a, the third one"
    );
    assert!(!fx.put("/docs/a.txt", b"a, 4").await.unwrap());
    assert_eq!(fx.fs.op_read(id, 0, 100).await.unwrap().0, b"a, 4");
    // All of it is there and on the disk: nothing has to be asked before the next upload.
    {
        let st = fx.fs.st.lock().unwrap();
        assert!(st.ov.unsynced().is_empty());
        assert!(st.ov.unfinished_here().is_empty());
    }

    fx.share.mkdir("/docs/album").await.unwrap();
    fx.put("/docs/album/1.jpg", b"one").await.unwrap();
    // Nothing is in the vault before the upload, and then exactly this.
    assert!(!fx.stored().await.contains_key("/docs/new.txt"));
    fx.upload().await;
    let has = fx.stored().await;
    assert_eq!(has["/docs/a.txt"], b"a, 4");
    assert_eq!(has["/docs/new.txt"], b"from the phone");
    assert_eq!(has["/docs/empty"], b"");
    assert_eq!(has["/docs/album/1.jpg"], b"one");
    assert_eq!(has.len(), 8);
    assert_eq!(fx.read("/docs/a.txt").await, b"a, 4");
    assert_eq!(fx.fs.op_read(id, 0, 100).await.unwrap().0, b"a, 4");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_cannot_be_done_changes_nothing() {
    let mut fx = Fx::new().await;
    let link = b"b.txt".to_vec().into();
    let docs = fx.ino("/docs").await.unwrap();
    fx.fs.op_symlink(docs, &n("link"), &link).await.unwrap();
    let before = fx.names("/docs").await;

    let e = fx.put("/docs/sub", b"x").await.unwrap_err();
    assert!(matches!(e, ShareError::Conflict(_)), "{e}");
    let e = fx.put("/docs/none/x", b"x").await.unwrap_err();
    assert!(matches!(e, ShareError::NotFound(_)), "{e}");
    let e = fx.put("/docs/a.txt/x", b"x").await.unwrap_err();
    assert!(matches!(e, ShareError::Conflict(_)), "{e}");
    let e = fx.put("/docs/link", b"x").await.unwrap_err();
    assert!(matches!(e, ShareError::Forbidden(_)), "{e}");
    let e = fx.put(&format!("/docs/{}", "x".repeat(300)), b"x").await;
    assert!(matches!(e, Err(ShareError::Invalid(_))), "{e:?}");
    // It is there already.
    let temp = fx.arrived(b"other");
    let e = fx
        .share
        .write_from_temp("/docs/a.txt", &temp, 5, false)
        .await;
    assert!(matches!(e, Err(ShareError::Exists(_))), "{e:?}");
    // Something is wrong with what arrived.
    let e = fx.share.write_from_temp("/docs/a.txt", &temp, 6, true);
    assert!(e.await.is_err());

    let share = &fx.share;
    let e = share.mkdir("/docs/sub").await.unwrap_err();
    assert!(matches!(e, ShareError::Exists(_)), "{e}");
    let e = share.mkdir("/docs/none/sub").await.unwrap_err();
    assert!(matches!(e, ShareError::NotFound(_)), "{e}");
    let e = share.delete("/docs/none").await.unwrap_err();
    assert!(matches!(e, ShareError::NotFound(_)), "{e}");
    let e = share.delete("/").await.unwrap_err();
    assert!(matches!(e, ShareError::Forbidden(_)), "{e}");
    let e = share
        .rename("/docs/a.txt", "/docs/b.txt", false)
        .await
        .unwrap_err();
    assert!(matches!(e, ShareError::Exists(_)), "{e}");
    for (from, to) in [
        ("/docs/a.txt", "/docs/sub"),
        ("/docs/sub", "/docs/a.txt"),
        ("/docs/sub/deep", "/docs/sub"),
    ] {
        let e = share.rename(from, to, true).await.unwrap_err();
        assert!(matches!(e, ShareError::Conflict(_)), "{from} {to}: {e}");
    }
    let e = share.rename("/docs/sub", "/docs/sub/deep/x", true).await;
    assert!(matches!(e, Err(ShareError::Invalid(_))), "{e:?}");
    let e = share.rename("/docs/none", "/docs/x", true).await;
    assert!(matches!(e, Err(ShareError::NotFound(_))), "{e:?}");
    let e = share.list("/docs/a.txt").await.unwrap_err();
    assert!(matches!(e, ShareError::Conflict(_)), "{e}");

    assert_eq!(fx.names("/docs").await, before);
    assert_eq!(fx.read("/docs/a.txt").await, b"vault a.txt");
    assert_eq!(fx.read("/docs/b.txt").await, b"vault b.txt");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_etag_stands_for_the_contents() {
    let mut fx = Fx::new().await;
    let vaults = fx.stat("/docs/a.txt").await.etag;
    assert_eq!(fx.stat("/docs/a.txt").await.etag, vaults);
    assert_ne!(fx.stat("/docs/b.txt").await.etag, vaults);

    // Every change makes another one, also one that is not through yet.
    fx.put("/docs/a.txt", b"one").await.unwrap();
    let one = fx.stat("/docs/a.txt").await.etag;
    assert_ne!(one, vaults);
    fx.put("/docs/a.txt", b"two").await.unwrap();
    let two = fx.stat("/docs/a.txt").await.etag;
    assert_ne!(two, one);
    let id = fx.ino("/docs/a.txt").await.unwrap();
    fx.fs.op_write(id, 0, b"TWO").await.unwrap();
    let finder = fx.stat("/docs/a.txt").await.etag;
    assert_ne!(finder, two);

    // The upload changes nothing about them, so a client that has the file keeps it.
    fx.put("/docs/new.txt", b"new").await.unwrap();
    let new = fx.stat("/docs/new.txt").await.etag;
    fx.put("/docs/unseen.txt", b"nobody asked").await.unwrap();
    fx.upload().await;
    assert_eq!(fx.stat("/docs/a.txt").await.etag, finder);
    assert_eq!(fx.stat("/docs/new.txt").await.etag, new);
    let listed = fx.share.list("/docs").await.unwrap();
    let of = |name: &str| {
        let e = listed.iter().find(|e| e.name == name).unwrap();
        e.etag.clone()
    };
    assert_eq!(of("new.txt"), new);
    assert_eq!(of("a.txt"), finder);
    let unseen = fx.stat("/docs/unseen.txt").await.etag;
    assert!(unseen.starts_with("\"v"), "{unseen}");
    // Another name is not another file.
    let share = &fx.share;
    share
        .rename("/docs/new.txt", "/docs/n.txt", true)
        .await
        .unwrap();
    assert_eq!(fx.stat("/docs/n.txt").await.etag, new);
    fx.upload().await;
    assert_eq!(fx.stat("/docs/n.txt").await.etag, new);

    // A change on this Mac, and one that another Mac made.
    fx.put("/docs/n.txt", b"newer").await.unwrap();
    let newer = fx.stat("/docs/n.txt").await.etag;
    assert_ne!(newer, new);
    fx.upload().await;
    assert_eq!(fx.stat("/docs/n.txt").await.etag, newer);
    let src = fx.root.join("n.txt");
    std::fs::write(&src, b"by another Mac").unwrap();
    let plan = fx.v.plan_put(&[src], "/docs").unwrap();
    fx.v.execute_put(plan).await.unwrap();
    refresh(&mut fx.v, &fx.fs, true).await.unwrap();
    assert_eq!(fx.read("/docs/n.txt").await, b"by another Mac");
    let theirs = fx.stat("/docs/n.txt").await.etag;
    assert!(theirs.starts_with("\"v"), "{theirs}");

    // After a restart nobody knows what the last writes were, so staged files get new ones.
    fx.put("/docs/b.txt", b"waits").await.unwrap();
    let b = fx.stat("/docs/b.txt").await.etag;
    fx.restart().await;
    assert_ne!(fx.stat("/docs/b.txt").await.etag, b);
    assert_eq!(fx.read("/docs/b.txt").await, b"waits");
    assert_eq!(fx.stat("/docs/n.txt").await.etag, theirs);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_etag_never_outlives_a_change_during_the_upload() {
    let mut fx = Fx::new().await;
    fx.put("/docs/a.txt", b"first").await.unwrap();
    let first = fx.stat("/docs/a.txt").await.etag;
    // The upload has taken its copy, and then another one arrives.
    let work = fx.root.join("work");
    let token = Some(preview(&fx.fs).unwrap().token);
    let temp = fx.arrived(b"other");
    let fs = fx.fs.clone();
    let share = VaultShare::new(fs.clone(), Arc::new(AtomicBool::new(true)));
    let done = AtomicBool::new(false);
    let put = async {
        while fs.st.lock().unwrap().ov.get(1).is_some() {
            tokio::task::yield_now().await;
        }
        let r = share.write_from_temp("/docs/a.txt", &temp, 5, true).await;
        done.store(true, Ordering::SeqCst);
        r
    };
    let (up, put) = tokio::join!(commit_staged(&mut fx.v, fs.clone(), work, token, None), put);
    up.unwrap();
    assert!(!put.unwrap());
    assert!(done.load(Ordering::SeqCst));
    assert_eq!(fx.read("/docs/a.txt").await, b"other");
    let other = fx.stat("/docs/a.txt").await.etag;
    assert_ne!(other, first);
    fx.upload().await;
    assert_eq!(fx.stat("/docs/a.txt").await.etag, other);
    assert_eq!(fx.stored().await["/docs/a.txt"], b"other");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tags_and_keep_offline_stay_with_a_file_that_is_replaced() {
    let mut fx = Fx::new().await;
    let red = tag("Red");
    fx.tag_in_vault("/docs/a.txt", &red).await;
    fx.fs.pin("/docs/a.txt").await.unwrap();

    // The upload goes into the same item.
    fx.put("/docs/a.txt", b"second").await.unwrap();
    assert!(fx.shown_tags("/docs/a.txt").await == red);
    assert_eq!(fx.fs.pins(), ["/docs/a.txt"]);
    fx.upload().await;
    assert!(fx.saved("/docs/a.txt") == red);
    assert_eq!(fx.fs.pins(), ["/docs/a.txt"]);

    // An app on another Mac saves with a new file that takes the place of the old one. It cannot
    // see the tags, so it cannot keep them either.
    fx.put("/docs/a.tmp", b"third").await.unwrap();
    let share = &fx.share;
    assert!(
        !share
            .rename("/docs/a.tmp", "/docs/a.txt", true)
            .await
            .unwrap()
    );
    assert!(fx.shown_tags("/docs/a.txt").await == red);
    assert_eq!(fx.fs.pins(), ["/docs/a.txt"]);
    fx.upload().await;
    assert_eq!(fx.stored().await["/docs/a.txt"], b"third");
    assert!(fx.saved("/docs/a.txt") == red);
    assert_eq!(fx.fs.pins(), ["/docs/a.txt"]);

    // Tags of its own win, whether they are in the vault or only in the staging area.
    let blue = tag("Blue");
    fx.set_tags("/docs/b.txt", &blue).await;
    let share = &fx.share;
    share
        .rename("/docs/b.txt", "/docs/a.txt", true)
        .await
        .unwrap();
    assert!(fx.shown_tags("/docs/a.txt").await == blue);
    assert!(fx.ino("/docs/._b.txt").await.is_err());
    fx.upload().await;
    assert!(fx.saved("/docs/a.txt") == blue);
    fx.put("/docs/plain", b"x").await.unwrap();
    fx.set_tags("/docs/plain", &red).await;
    let share = &fx.share;
    share
        .rename("/docs/a.txt", "/docs/plain", true)
        .await
        .unwrap();
    assert!(fx.shown_tags("/docs/plain").await == blue);
    fx.upload().await;
    assert!(fx.saved("/docs/plain") == blue);

    // They go along to another folder, and are gone with the file.
    let share = &fx.share;
    share
        .rename("/docs/plain", "/docs/sub/p", true)
        .await
        .unwrap();
    assert!(fx.shown_tags("/docs/sub/p").await == blue);
    share.delete("/docs/sub/p").await.unwrap();
    fx.put("/docs/sub/p", b"another").await.unwrap();
    assert!(fx.shown_tags("/docs/sub/p").await.is_empty());
    fx.upload().await;
    assert!(fx.saved("/docs/sub/p").is_empty());
}

/// macOS shows what it has read of a file until the file's time changes, and the vault has whole
/// seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contents_from_another_device_always_get_another_time() {
    let mut f = Fx::new().await;
    let path = "/docs/often.txt";
    f.put(path, b"0").await.unwrap();
    let ino = f.ino(path).await.unwrap();
    let time = async |f: &Fx| f.fs.op_getattr(ino).await.unwrap().mtime;
    let mut last = time(&f).await;
    for i in 1..20 {
        f.put(path, i.to_string().as_bytes()).await.unwrap();
        let t = time(&f).await;
        assert!(t.seconds > last.seconds, "{i}: {last:?}, {t:?}");
        assert_eq!(t.nseconds, 0);
        assert_eq!(f.stat(path).await.mtime, t.seconds as i64);
        last = t;
    }
    // The upload keeps the time, or else a program would think that the file has changed again.
    f.upload().await;
    assert_eq!(f.ino(path).await.unwrap(), ino);
    assert_eq!(time(&f).await.seconds, last.seconds);
    f.put(path, b"after the upload").await.unwrap();
    assert!(time(&f).await.seconds > last.seconds);
    // A wrong date does not stay for ever.
    let sa = sattr3 {
        mtime: set_mtime::SET_TO_CLIENT_TIME(nfstime3 {
            seconds: 4_000_000_000,
            nseconds: 0,
        }),
        ..Default::default()
    };
    f.fs.op_setattr(ino, sa).await.unwrap();
    assert_eq!(time(&f).await.seconds, 4_000_000_000);
    f.put(path, b"now").await.unwrap();
    let now = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)).unwrap();
    assert!((time(&f).await.seconds as u64).abs_diff(now.as_secs()) < 10);
}

/// What macOS would say about open files, and how often it was asked.
#[derive(Clone, Default)]
struct Open(Arc<std::sync::Mutex<Option<Vec<fileid3>>>>, Arc<AtomicU32>);

impl Open {
    fn new(f: &Fx) -> Open {
        let open = Open::default();
        let me = open.clone();
        f.fs.ask_about_writers(Arc::new(move || {
            me.1.fetch_add(1, Ordering::SeqCst);
            let open = me.0.lock().unwrap().clone();
            let open = open.ok_or(std::io::ErrorKind::TimedOut)?;
            Ok(open.into_iter().map(|i| (i, "app".into())).collect())
        }));
        open
    }

    /// `None`: macOS cannot say.
    fn now(&self, files: Option<&[fileid3]>) {
        *self.0.lock().unwrap() = files.map(<[_]>::to_vec);
    }

    /// A change is made with an answer that is a moment old.
    async fn moment(&self) {
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    fn asked(&self) -> u32 {
        self.1.swap(0, Ordering::SeqCst)
    }
}

fn locked<T: std::fmt::Debug>(r: Result<T, ShareError>) {
    match r {
        Err(ShareError::Locked(why)) => assert!(why.contains("open for writing"), "{why}"),
        other => panic!("{other:?}"),
    }
}

/// It would go on writing into the new contents, or into a file that is not there any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_program_here_is_writing_is_left_alone() {
    let mut f = Fx::new().await;
    let path = "/docs/sub/in use.db";
    let ino = f.save(path, b"what the program has written so far").await;
    let open = Open::new(&f);
    open.now(Some(&[ino]));
    let before = f.stat(path).await;
    f.put("/docs/other", b"other").await.unwrap();
    assert_eq!(open.asked(), 0, "a new file was asked about");
    locked(f.share.may_replace(path).await);
    locked(f.share.may_replace(path).await);
    assert_eq!(open.asked(), 2, "it is asked anew before a change begins");
    for _ in 0..50 {
        locked(f.put(path, b"from a phone").await);
        locked(f.share.rename("/docs/other", path, true).await);
        locked(f.share.delete(path).await);
        // The same with every folder around it.
        locked(f.share.delete("/docs/sub").await);
        locked(f.share.delete("/docs").await);
    }
    assert!(open.asked() < 100, "an answer is good for a moment");
    assert_eq!(f.stat(path).await.etag, before.etag);
    assert_eq!(f.read(path).await, b"what the program has written so far");
    assert_eq!(f.read("/docs/other").await, b"other");

    // Its folder can be moved, and the program goes on. Other files are not concerned.
    f.share
        .rename("/docs/sub", "/docs/moved", true)
        .await
        .unwrap();
    let path = "/docs/moved/in use.db";
    assert_eq!(f.ino(path).await.unwrap(), ino);
    locked(f.put(path, b"from a phone").await);
    assert!(!f.put("/docs/a.txt", b"a, second").await.unwrap());
    f.share.delete("/docs/other").await.unwrap();
    f.share.delete("/docs/moved/deep").await.unwrap();

    // Many clients make an empty file and then fill it. That is not asked about, unless a program
    // here has made it.
    open.now(Some(&[]));
    assert!(f.put("/docs/new.txt", b"").await.unwrap());
    open.asked();
    f.share.may_replace("/docs/new.txt").await.unwrap();
    assert!(!f.put("/docs/new.txt", b"filled").await.unwrap());
    assert_eq!(open.asked(), 0);
    let empty = f.save("/docs/empty.log", b"").await;
    open.now(Some(&[empty]));
    open.moment().await;
    locked(f.put("/docs/empty.log", b"x").await);

    // The program has closed it, or macOS cannot say.
    open.now(Some(&[]));
    f.share.may_replace(path).await.unwrap();
    assert!(!f.put(path, b"from a phone").await.unwrap());
    assert_eq!(f.read(path).await, b"from a phone");
    open.now(None);
    open.moment().await;
    assert!(!f.put(path, b"from a tablet").await.unwrap());
    assert_eq!(f.read(path).await, b"from a tablet");
    f.share.delete("/docs/moved").await.unwrap();
    assert!(!f.is_there(path).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_goes_with_everything_in_it() {
    let mut fx = Fx::new().await;
    let red = tag("Red");
    fx.tag_in_vault("/docs/sub/c.txt", &red).await;
    // Finder has looked at the tags, so the companion file is there.
    assert!(fx.shown_tags("/docs/sub/c.txt").await == red);
    fx.put("/docs/sub/new.txt", b"new").await.unwrap();
    fx.put("/docs/sub/deep/d.txt", b"changed").await.unwrap();
    let share = &fx.share;
    share.mkdir("/docs/sub/made").await.unwrap();
    share
        .rename("/docs/b.txt", "/docs/sub/made/b.txt", true)
        .await
        .unwrap();

    fx.share.delete("/docs/sub").await.unwrap();
    assert_eq!(fx.names("/docs").await, ["a.txt", "big.bin"]);
    assert!(fx.share.list("/docs/sub").await.is_err());
    // The person can still take it back, with the tags.
    fx.fs.discard(Some("/docs")).unwrap();
    assert_eq!(
        fx.names("/docs").await,
        ["a.txt", "b.txt", "big.bin", "sub"]
    );
    assert_eq!(
        fx.read("/docs/sub/deep/d.txt").await,
        b"vault sub/deep/d.txt"
    );
    assert!(fx.shown_tags("/docs/sub/c.txt").await == red);

    fx.share.delete("/docs/sub").await.unwrap();
    fx.upload().await;
    let has: Vec<String> = fx.stored().await.into_keys().collect();
    assert_eq!(has, ["/docs/a.txt", "/docs/b.txt", "/docs/big.bin"]);
    // Nothing of it is left on this Mac either.
    let data = fx.v.dir().join("stage/data");
    assert_eq!(std::fs::read_dir(data).unwrap().count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_is_gone_leaves_nothing_half_done() {
    let mut fx = Fx::new().await;
    // The connection is cut in the moment in which the change begins.
    let temp = fx.arrived(b"all of it");
    {
        let put = fx.share.write_from_temp("/docs/a.txt", &temp, 9, true);
        tokio::pin!(put);
        assert!(futures::poll!(put.as_mut()).is_pending());
    }
    {
        let read = fx.share.read_range("/docs/big.bin", 0, 1 << 20);
        tokio::pin!(read);
        assert!(futures::poll!(read.as_mut()).is_pending());
    }
    // Switching off waits for it, and then nothing is changed any more.
    assert!(fx.share.close(Duration::from_secs(20)).await);
    assert_eq!(fx.read("/docs/a.txt").await, b"all of it");
    assert_eq!(fx.incoming(), Vec::<String>::new());
    let e = fx.put("/docs/a.txt", b"late").await.unwrap_err();
    assert!(matches!(e, ShareError::Busy(_)), "{e}");
    for e in [
        fx.share.mkdir("/docs/x").await,
        fx.share.delete("/docs/a.txt").await,
        fx.share.rename("/docs/a.txt", "/x", true).await.map(drop),
    ] {
        assert!(matches!(e, Err(ShareError::Busy(_))), "{e:?}");
    }
    assert_eq!(fx.read("/docs/a.txt").await, b"all of it");
    assert_eq!(fx.read("/docs/big.bin").await, text("big", 3_000_000));
}

const CHANGES: usize = 6;

impl Fx {
    /// Something staged for every kind of change.
    async fn get_ready(&self) {
        self.save("/docs/staged.txt", b"staged before").await;
        self.set_tags("/docs/staged.txt", &tag("Red")).await;
        self.save("/docs/sub/more.txt", b"more").await;
        self.fs.settle_all().unwrap();
    }

    /// Where the first changes, the uploads, go.
    const UPLOADS: [&str; 3] = ["/docs/new.txt", "/docs/a.txt", "/docs/staged.txt"];

    /// `arrived`: what an upload has brought.
    async fn change(&self, what: usize, arrived: &Path) -> Result<(), ShareError> {
        match what {
            0..3 => {
                let to = Self::UPLOADS[what];
                let put = self.share.write_from_temp(to, arrived, 14, true).await;
                put.map(drop)
            }
            3 => self.share.mkdir("/docs/made").await,
            4 => self.share.delete("/docs/sub").await,
            _ => {
                let to = "/docs/b.txt";
                let moved = self.share.rename("/docs/staged.txt", to, true).await;
                moved.map(drop)
            }
        }
    }

    /// Change `what` while `fault` is there. Says whether it was made. If not, everything is as it
    /// was, except that an upload may be there but not for good.
    async fn try_change(
        &mut self,
        what: usize,
        fault: impl FnOnce(&Fx),
        mended: impl FnOnce(&Fx),
    ) -> bool {
        let before = self.tree().await;
        let arrived = self.arrived(b"from the phone");
        fault(self);
        let r = self.change(what, &arrived).await;
        mended(self);
        // The server deletes what it could not hand over. Nothing else stays.
        let _ = std::fs::remove_file(arrived);
        assert_eq!(self.incoming(), Vec::<String>::new());
        assert!(self.fs.st.lock().unwrap().ov.incomplete().is_empty());
        let after = self.tree().await;
        let Err(e) = r else {
            // An upload can be there already, from a try that was refused.
            match Self::UPLOADS.get(what) {
                Some(to) => assert_eq!(after[*to], b"from the phone", "{what}"),
                None => assert!(before != after, "{what}"),
            }
            return true;
        };
        assert!(
            matches!(e, ShareError::InsufficientStorage(_) | ShareError::Io(_)),
            "{what}: {e}"
        );
        let mut other = after.iter().filter(|(p, d)| before.get(*p) != Some(d));
        let whole = after.len() >= before.len() && other.all(|(_, d)| d == b"from the phone");
        assert!(after == before || what < 3 && whole, "{what}: {after:?}");
        false
    }

    /// It is the same after a restart.
    async fn check_restart(&mut self) {
        let shown = self.tree().await;
        self.fs.settle_all().unwrap();
        self.restart().await;
        assert_eq!(self.tree().await, shown);
    }
}

/// Change `what` on a disk with more and more room, until it is made.
async fn on_a_full_disk(what: usize) {
    let mut fx = Fx::with(true).await;
    fx.get_ready().await;
    let fill = |fx: &Fx, room: u64| {
        // The journal of the list has no room left over from before either.
        let db = rusqlite::Connection::open(fx.v.dir().join("stage/stage.db")).unwrap();
        let busy = db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0));
        assert_eq!(busy.unwrap_or(1), 0);
        drop(db);
        fx.disk.as_ref().unwrap().fill(room);
    };
    let mut refused = 0;
    let empty = |fx: &Fx| fx.disk.as_ref().unwrap().make_room();
    let room = |refused: u32| match refused {
        0 => 0,
        n => 32 << 10 << n,
    };
    while !(fx.try_change(what, |fx| fill(fx, room(refused)), empty)).await {
        refused += 1;
        assert!(refused < 12, "{what} never works");
    }
    assert!(refused > 0, "{what} needs no room");
    fx.check_restart().await;
}

#[test]
fn a_full_disk_leaves_everything_as_it_was() {
    let one = |what| {
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build();
            rt.unwrap().block_on(on_a_full_disk(what));
        })
    };
    let all: Vec<_> = (0..CHANGES).map(one).collect();
    for one in all {
        one.join().unwrap();
    }
}

/// The list of what waits cannot be written at one point or another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_that_cannot_be_noted_is_undone() {
    let mut fx = Fx::new().await;
    fx.get_ready().await;
    let sql = |fx: &Fx, sql: &str| {
        let db = rusqlite::Connection::open(fx.v.dir().join("stage/stage.db")).unwrap();
        db.busy_timeout(Duration::from_secs(5)).unwrap();
        db.execute_batch(sql).unwrap();
    };
    let tables = [
        "rows", "meta", "unsynced", "unsaved", "base_uid", "seals", "given_up", "tag_base",
    ];
    let mut undone = BTreeMap::new();
    for what in 0..CHANGES {
        for table in tables {
            for event in ["INSERT", "DELETE"] {
                let fault = format!(
                    "CREATE TRIGGER fault BEFORE {event} ON {table}
                     BEGIN SELECT RAISE(FAIL, 'no room'); END"
                );
                let made = (fx.try_change(
                    what,
                    |fx| sql(fx, &fault),
                    |fx| sql(fx, "DROP TRIGGER fault"),
                ))
                .await;
                if !made {
                    undone
                        .entry(what)
                        .or_insert_with(Vec::new)
                        .push((table, event));
                }
                fx.fs.discard(None).unwrap();
                fx.get_ready().await;
            }
        }
    }
    // Otherwise it was not at that point.
    for what in 0..CHANGES {
        let at = &undone[&what];
        assert!(at.contains(&("rows", "INSERT")), "{what}: {at:?}");
        if what < 3 {
            assert!(at.contains(&("unsynced", "INSERT")), "{what}: {at:?}");
            assert!(at.contains(&("unsynced", "DELETE")), "{what}: {at:?}");
            assert!(at.contains(&("unsaved", "DELETE")), "{what}: {at:?}");
        }
    }
    fx.check_restart().await;
}

impl Fx {
    /// Everything that clients could see, with the contents of files.
    async fn tree(&self) -> BTreeMap<String, Vec<u8>> {
        let mut all = BTreeMap::new();
        let mut todo = vec![String::new()];
        while let Some(at) = todo.pop() {
            for e in self.share.list(&at).await.unwrap() {
                let path = format!("{at}/{}", e.name);
                let data = match e.kind {
                    EntryKind::Dir => {
                        todo.push(path.clone());
                        b"folder".to_vec()
                    }
                    _ if e.size > 1 << 20 => format!("{} bytes", e.size).into_bytes(),
                    _ => self.read(&path).await,
                };
                all.insert(path, data);
            }
        }
        all
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upload_makes_a_damaged_edit_whole_again() {
    let mut fx = Fx::new().await;
    fx.save("/docs/a.txt", b"an edit in Finder").await;
    fx.fs.settle_all().unwrap();
    let key = fx.fs.st.lock().unwrap().find("/docs/a.txt").unwrap();
    std::fs::remove_file(fx.v.dir().join(format!("stage/data/{key}"))).unwrap();
    fx.restart().await;
    // Its contents are gone, so it can be seen but not read.
    let e = fx.share.read_range("/docs/a.txt", 0, 10).await.unwrap_err();
    assert!(matches!(e, ShareError::Conflict(_)), "{e}");
    fx.put("/docs/a.txt", b"the whole file again")
        .await
        .unwrap();
    assert_eq!(fx.read("/docs/a.txt").await, b"the whole file again");
    assert!(fx.fs.st.lock().unwrap().ov.incomplete().is_empty());
    fx.upload().await;
    assert_eq!(fx.stored().await["/docs/a.txt"], b"the whole file again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_spellings_of_a_name_are_the_same_file() {
    let mut fx = Fx::new().await;
    // An accent of its own (macOS), and the letter with its accent (most others).
    let (apart, whole) = ("/docs/Cafe\u{301}.txt", "/docs/Caf\u{e9}.txt");
    assert!(fx.put(apart, b"one").await.unwrap());
    assert!(!fx.put(whole, b"two").await.unwrap());
    assert_eq!(fx.read(apart).await, b"two");
    assert_eq!(fx.names("/docs").await.len(), 5);
    fx.share
        .rename(whole, "/docs/tea.txt", false)
        .await
        .unwrap();
    assert!(!fx.is_there(apart).await);
}
