//! Another program fills this Mac's disk while the Finder folder is in use.
//!
//! Whatever is refused for that is not done at all: not half, and not later either. The folder that
//! holds the changes that wait has a small disk of its own here, and everything else has room.

use locktight_core::Error;
use locktight_core::backend::faulty::FaultyBackend;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::catalog::NodeType;
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_mount::cache::PageCache;
use locktight_mount::fs::MountFs;
use locktight_mount::mount::{MountOptions, build_fs, commit_staged, preview, refresh};
use nfsserve::nfs::{filename3, nfsstat3, sattr3, set_size3};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use small_disk::SmallDisk;
use std::collections::BTreeMap;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[path = "../../locktight-core/tests/small_disk/mod.rs"]
mod small_disk;

const PW: &[u8] = b"pw";
const FULL: nfsstat3 = nfsstat3::NFS3ERR_NOSPC;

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

fn size(n: u64) -> sattr3 {
    sattr3 {
        size: set_size3::size(n),
        ..Default::default()
    }
}

fn text(name: &str, len: usize) -> Vec<u8> {
    name.bytes().cycle().take(len).collect()
}

struct Fx {
    disk: Arc<SmallDisk>,
    tmp: tempfile::TempDir,
    id: [u8; 16],
    backend: Arc<FaultyBackend>,
    v: Option<Vault>,
    fs: Option<Arc<MountFs>>,
}

impl Fx {
    /// A vault with `/old.txt` in it, open in Finder.
    async fn new() -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let disk = Arc::new(SmallDisk::new(root, "stage", 60));
        let drive: DynBackend = Arc::new(LocalBackend::new(&root.join("drive")));
        let backend = Arc::new(FaultyBackend::new(drive, 0.0, 1));
        let id = new_vault_id();
        let (mut v, words) = Vault::create(
            &Home::new(root.join("home")).unwrap(),
            BackendSpec::Local {
                path: root.join("drive"),
            },
            backend.clone(),
            id,
            PW,
            Geometry::new(1024 * 1024).unwrap(),
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap();
        v.confirm_recovery_kit(&words.to_words()).await.unwrap();
        std::fs::write(root.join("old.txt"), text("old", 5000)).unwrap();
        let plan = v.plan_put(&[root.join("old.txt")], "/").unwrap();
        v.execute_put(plan).await.unwrap();
        std::os::unix::fs::symlink(disk.path(), v.dir().join("stage")).unwrap();
        let mut fx = Fx {
            disk,
            tmp,
            id,
            backend,
            v: Some(v),
            fs: None,
        };
        fx.show().await.unwrap();
        fx
    }

    fn v(&mut self) -> &mut Vault {
        self.v.as_mut().unwrap()
    }

    fn fs(&self) -> Arc<MountFs> {
        self.fs.clone().unwrap()
    }

    async fn show(&mut self) -> Result<(), Error> {
        let o = MountOptions {
            mountpoint: self.tmp.path().join("unused"),
            ssd_cap: 1 << 30,
            ram_cap: 16 << 20,
            speed: locktight_mount::speed::Speed::Normal,
            zip_folders: false,
            nobrowse: true,
        };
        let fs = build_fs(self.v(), &o).await?;
        fs.ask_about_writers(Arc::new(|| Ok(Default::default())));
        // What LockTight leaves free is more than this disk has.
        fs.pretend_free(Some(20 << 30));
        self.fs = Some(fs);
        Ok(())
    }

    /// The program ends without a word, and starts again.
    async fn restart(&mut self) -> Result<(), Error> {
        self.fs = None;
        self.v = None;
        let home = Home::new(self.tmp.path().join("home")).unwrap();
        let v = Vault::unlock(&home, self.id, self.backend.clone(), PW, settings()).await;
        self.v = Some(v.unwrap());
        self.show().await
    }

    /// Save a new file and close it.
    async fn save(&self, dir: u64, name: &str, data: &[u8]) -> Result<u64, nfsstat3> {
        let fs = self.fs();
        let (id, _) = fs.op_create(dir, &n(name), Some(size(0))).await?;
        fs.op_write(id, 0, data).await?;
        fs.op_commit(id).await?;
        Ok(id)
    }

    /// Everything the folder shows: files with their contents, folders with nothing.
    async fn shown(&self) -> BTreeMap<String, Vec<u8>> {
        let fs = self.fs();
        let mut out = BTreeMap::new();
        let mut todo = vec![(1, String::new())];
        while let Some((dir, at)) = todo.pop() {
            for e in fs.op_readdir(dir, 0, 10_000).await.unwrap().entries {
                let path = format!("{at}/{}", std::str::from_utf8(&e.name.0).unwrap());
                let data = match e.attr.ftype {
                    nfsserve::nfs::ftype3::NF3DIR => {
                        todo.push((e.fileid, path.clone()));
                        Vec::new()
                    }
                    nfsserve::nfs::ftype3::NF3LNK => fs.op_readlink(e.fileid).await.unwrap().0,
                    _ => fs.op_read(e.fileid, 0, 4 << 20).await.unwrap().0,
                };
                assert_eq!(
                    out.insert(path.clone(), data),
                    None,
                    "{path} is there twice"
                );
            }
        }
        out
    }

    fn held(&self) -> Vec<String> {
        let fs = self.fs();
        let st = fs.st.lock().unwrap();
        st.ov.incomplete().values().cloned().collect()
    }

    async fn upload(&mut self) -> Result<(), Error> {
        let (fs, work) = (self.fs(), self.tmp.path().join("work"));
        let token = Some(preview(&fs)?.token);
        let v = self.v.as_mut().unwrap();
        commit_staged(v, fs, work, token, None).await.map(drop)
    }

    /// How many requests it takes to upload these new files.
    async fn requests(names: &[&str]) -> i64 {
        let mut fx = Fx::new().await;
        for name in names {
            fx.save(1, name, &text(name, 9000)).await.unwrap();
        }
        fx.backend.set_crash_after(Some(10_000));
        fx.upload().await.unwrap();
        10_000 - fx.backend.calls_left()
    }

    /// Upload these new files. The disk is full before request `at`. Says if the upload could not
    /// be noted.
    async fn upload_and_fill(&mut self, dir: u64, names: &[&str], at: i64) -> bool {
        for name in names {
            self.save(dir, name, &text(name, 9000)).await.unwrap();
        }
        let disk = self.disk.clone();
        self.backend.at_call(at, move || {
            // The journal of the list has no room left over from before either.
            let list = rusqlite::Connection::open(disk.path().join("stage.db")).unwrap();
            let sql = "PRAGMA wal_checkpoint(TRUNCATE)";
            let busy: i64 = list.query_row(sql, [], |r| r.get(0)).unwrap();
            assert_eq!(busy, 0);
            disk.fill(0);
        });
        let want = self.shown().await;
        let r = self.upload().await;
        assert!(!self.backend.clear_call(), "the disk was never full");
        assert!(self.shown().await == want, "{at}");
        let unnoted = self.fs().st.lock().unwrap().unnoted.is_some();
        if unnoted {
            let has = self.stored().await;
            assert!(
                names
                    .iter()
                    .all(|n| has.keys().any(|p| p.ends_with(&format!("/{n}"))))
            );
            let e = r.unwrap_err();
            assert!(e.is_disk_full(), "{at}: {e}");
            let e = self.upload().await.unwrap_err();
            assert!(e.is_disk_full(), "{at}: {e}");
        } else if let Err(e) = r {
            assert!(e.is_disk_full(), "{at}: {e}");
        }
        self.disk.make_room();
        unnoted
    }

    /// The files that the vault has.
    async fn stored(&mut self) -> BTreeMap<String, Vec<u8>> {
        let v = self.v();
        let mut out = BTreeMap::new();
        for (path, row) in v.catalog().subtree(1, false).unwrap() {
            if row.node_type == NodeType::File {
                out.insert(path.clone(), v.read_to_memory(&path).await.unwrap());
            }
        }
        out
    }
}

/// Most programs save a file by emptying it and writing it again. If macOS refuses to empty it, the
/// old contents are still there, and that is what the folder shows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_that_could_not_be_emptied_keeps_its_contents() {
    let mut fx = Fx::new().await;
    let data = text("mine", 3 << 20);
    let id = fx.save(1, "mine.txt", &data).await.unwrap();
    for change in [size(0), size(1000), size(5 << 20)] {
        fx.disk.fill(0);
        let r = fx.fs().op_setattr(id, change).await;
        assert_eq!(r.map(|_| ()).unwrap_err() as u32, FULL as u32);
        let mut want = fx.shown().await;
        assert!(want["/mine.txt"] == data, "{}", want["/mine.txt"].len());
        // Also after LockTight ended, while there is no room and with some.
        if fx.restart().await.is_ok() {
            assert_eq!(fx.held(), [""; 0]);
            want = fx.shown().await;
        }
        fx.disk.make_room();
        fx.restart().await.unwrap();
        assert_eq!(fx.held(), [""; 0]);
        assert!(fx.shown().await == want && want["/mine.txt"] == data);
    }
    let id = fx.fs().op_lookup(1, &n("mine.txt")).await.unwrap();
    fx.fs().op_setattr(id, size(4)).await.unwrap();
    fx.fs().op_commit(id).await.unwrap();
    fx.upload().await.unwrap();
    assert_eq!(fx.stored().await["/mine.txt"], b"mine");
}

/// An app that saves a file again empties it first, and then there is no room for the new contents.
/// So LockTight does not let go of the old ones once the disk is as good as full.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_is_not_emptied_without_room_to_write_it_again() {
    let fx = Fx::new().await;
    let fs = fx.fs();
    let id = fx.save(1, "mine.txt", b"what I have").await.unwrap();
    let old = fs.op_lookup(1, &n("old.txt")).await.unwrap();
    fs.pretend_free(Some(1 << 29));
    for id in [id, old] {
        let r = fs.op_setattr(id, size(0)).await;
        assert_eq!(r.map(|_| ()).unwrap_err() as u32, FULL as u32);
    }
    let r = fs.op_create(1, &n("mine.txt"), Some(size(0))).await;
    assert_eq!(r.map(|_| ()).unwrap_err() as u32, FULL as u32);
    assert_eq!(fx.shown().await["/mine.txt"], b"what I have");
    assert!(fx.shown().await["/old.txt"] == text("old", 5000));
    // Everything that makes room is fine.
    fs.op_setattr(id, size(4)).await.unwrap();
    fs.op_remove(1, &n("old.txt")).await.unwrap();
    fs.pretend_free(Some(20 << 30));
    fs.op_setattr(id, size(0)).await.unwrap();
    assert_eq!(
        fx.shown().await,
        BTreeMap::from([("/mine.txt".into(), vec![])])
    );
}

/// What was refused does not come back after a restart, and what was done stays done.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_was_refused_did_not_happen() {
    let mut fx = Fx::new().await;
    for i in 0..60 {
        let name = format!("before {i}");
        fx.save(1, &name, &text(&name, 3000)).await.unwrap();
    }
    for left in [0, 16 << 10, 64 << 10] {
        fx.disk.fill(left);
        let fs = fx.fs();
        let mut want = fx.shown().await;
        let mut refused = 0;
        for i in 0..60 {
            let (r, path, data) = match i % 5 {
                0 => {
                    let name = format!("dir {left} {i}");
                    let r = fs.op_mkdir(1, &n(&name)).await.map(|_| ());
                    (r, name, Some(Vec::new()))
                }
                1 => {
                    let name = format!("link {left} {i}");
                    let to = b"to".to_vec();
                    let r = fs.op_symlink(1, &n(&name), &to.clone().into()).await;
                    (r.map(|_| ()), name, Some(to))
                }
                2 => {
                    let name = format!("file {left} {i}");
                    let r = fs.op_create(1, &n(&name), Some(size(0))).await;
                    (r.map(|_| ()), name, Some(Vec::new()))
                }
                3 => {
                    let name = format!("before {}", i / 5 + (left >> 14) as usize * 12);
                    let r = fs.op_remove(1, &n(&name)).await;
                    (r, name, None)
                }
                _ => {
                    let from = format!("before {}", 59 - i / 5);
                    let name = format!("moved {left} {i}");
                    let r = fs.op_rename(1, &n(&from), 1, &n(&name)).await;
                    if r.is_ok() {
                        let data = want.remove(&format!("/{from}"));
                        (r, name, data)
                    } else {
                        assert!(want.contains_key(&format!("/{from}")) || left > 0);
                        (r, name, None)
                    }
                }
            };
            match r {
                Ok(()) => match data {
                    Some(d) => drop(want.insert(format!("/{path}"), d)),
                    None => drop(want.remove(&format!("/{path}"))),
                },
                Err(nfsstat3::NFS3ERR_NOENT) => {}
                Err(e) => {
                    assert_eq!(e as u32, FULL as u32, "{path}");
                    refused += 1;
                }
            }
        }
        assert!(refused > 0 || left > 0);
        assert!(fx.shown().await == want);
        fx.disk.make_room();
        fx.restart().await.unwrap();
        let now = fx.shown().await;
        let names = |m: &BTreeMap<String, Vec<u8>>| m.keys().cloned().collect::<Vec<_>>();
        assert_eq!(names(&now), names(&want), "{left}");
        assert!(now == want);
        assert_eq!(fx.held(), [""; 0]);
    }
    fx.upload().await.unwrap();
    assert!(preview(&fx.fs()).unwrap().is_empty());
}

/// The files are in the vault, but there is no room to note that here. The folder stays as it is,
/// and it is noted as soon as there is room, also when another Mac was faster.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upload_that_cannot_be_noted_is_noted_later() {
    let names = ["gone", "changed", "moved", "same"];
    let (all, mut seen) = (Fx::requests(&names).await, 0);
    for at in all - 13..all {
        let mut fx = Fx::new().await;
        let (dir, _) = fx.fs().op_mkdir(1, &n("dir")).await.unwrap();
        fx.fs().op_remove(1, &n("old.txt")).await.unwrap();
        if fx.upload_and_fill(dir, &names, at).await {
            assert_eq!(fx.stored().await.len(), 4);
            noted_later(fx, dir).await;
            seen += 1;
        }
    }
    assert!(seen > 0);
}

async fn noted_later(mut fx: Fx, dir: u64) {
    // The person goes on in the meantime.
    let fs = fx.fs();
    fs.op_remove(dir, &n("gone")).await.unwrap();
    let id = fs.op_lookup(dir, &n("changed")).await.unwrap();
    fs.op_write(id, 0, b"by me").await.unwrap();
    fs.op_commit(id).await.unwrap();
    fs.op_rename(dir, &n("moved"), 1, &n("moved"))
        .await
        .unwrap();
    let want = fx.shown().await;
    // Another version comes on top of the one that was not noted.
    let v = fx.v();
    let from = v.dir().join("theirs");
    std::fs::write(&from, b"theirs").unwrap();
    let plan = v.plan_put(std::slice::from_ref(&from), "/").unwrap();
    v.execute_put(plan).await.unwrap();
    std::fs::remove_file(&from).unwrap();

    let notes = refresh(fx.v(), &fs, true).await.unwrap();
    assert_eq!(notes, [""; 0]);
    assert!(fs.st.lock().unwrap().unnoted.is_none());
    assert_eq!(fx.held(), [""; 0]);
    let mut now = fx.shown().await;
    assert_eq!(now.remove("/theirs").as_deref(), Some(&b"theirs"[..]));
    assert!(now == want);
    let c = preview(&fs).unwrap().changes;
    let one = |l: usize| assert_eq!(l, 1, "{c:?}");
    one(c.deleted.len());
    one(c.overwritten.len());
    one(c.renamed.len());
    assert_eq!(c.added.len(), 0, "{c:?}");
    fx.upload().await.unwrap();
    let mut has = fx.stored().await;
    has.remove("/theirs");
    now.remove("/dir");
    assert!(has == now);
}

/// The same, and LockTight ends before it can be noted. Then it has to ask about what was changed
/// after the upload, and nothing is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_lost_when_an_upload_was_never_noted() {
    let names = ["changed", "same"];
    let (all, mut seen) = (Fx::requests(&names).await, 0);
    for at in all - 13..all {
        let mut fx = Fx::new().await;
        let unnoted = fx.upload_and_fill(1, &names, at).await;
        never_noted(fx, unnoted).await;
        seen += unnoted as u32;
    }
    assert!(seen > 0);
}

async fn never_noted(mut fx: Fx, unnoted: bool) {
    let fs = fx.fs();
    let id = fs.op_lookup(1, &n("changed")).await.unwrap();
    fs.op_write(id, 0, b"by me").await.unwrap();
    fs.op_commit(id).await.unwrap();
    let want = fx.shown().await;
    drop(fs);
    fx.restart().await.unwrap();
    assert!(fx.shown().await == want);
    let held = fx.held();
    if unnoted {
        assert!(
            held.len() == 1 && held[0].contains("different version"),
            "{held:?}"
        );
        fx.fs().keep_incomplete("/changed").unwrap();
    } else {
        assert_eq!(held, [""; 0]);
    }
    // One that was cut off is finished first, as the app does it.
    if !fx.v().pending_work().unwrap().is_empty() {
        let plan = fx.v().plan_resume().await.unwrap();
        fx.v().execute_resume(plan.token).await.unwrap();
        let fs = fx.fs();
        refresh(fx.v(), &fs, false).await.unwrap();
    }
    fx.upload().await.unwrap();
    assert!(fx.stored().await == want);
}

/// Pages of the cache go and come on a full disk. The cache knows how much it holds after that, so
/// it keeps to its limit.
#[test]
fn the_cache_keeps_count_on_a_full_disk() {
    let tmp = tempfile::tempdir().unwrap();
    let disk = SmallDisk::new(tmp.path(), "cache", 60);
    let dir = disk.path().join("cache");
    let limit = 12 << 20;
    let c = PageCache::open(&dir, limit).unwrap();
    let page = vec![7; 1 << 20];
    let mut refused = 0;
    for round in 0..12u8 {
        for i in 0..8 {
            c.put(&[round; 16], i, &page, i == 3);
        }
        // This page's file is gone, so letting go of it makes no room.
        let file = format!("{0}/{0}-0", hex::encode([round]));
        let file = file.replace('-', &format!("{}-", hex::encode([round; 15])));
        std::fs::remove_file(dir.join("pages").join(file)).unwrap();
        disk.fill([0, 8 << 10, 64 << 10][round as usize % 3]);
        for i in 0..8 {
            c.remove(&[round; 16], i);
            refused += c.contains(&[round; 16], i) as u32;
            c.put(&[round; 16], i + 8, &page, false);
        }
        c.evict_to(4 << 20, None);
        disk.make_room();
        let is = c.stats();
        let has = rusqlite::Connection::open(dir.join("index.db")).unwrap();
        let sql = "SELECT COALESCE(SUM(bytes), 0) FROM pages WHERE pinned = 0";
        let there: i64 = has.query_row(sql, [], |r| r.get(0)).unwrap();
        assert_eq!(is.bytes as i64, there, "round {round}");
        assert!(is.bytes <= limit, "{is:?}");
    }
    assert!(refused > 0, "the disk was never full");
    // It still takes pages, and lets the oldest go.
    for i in 0..30 {
        c.put(&[99; 16], i, &page, false);
    }
    assert!(c.get(&[99; 16], 29).is_some());
    assert_eq!(c.stats().bytes, limit);
}

/// Keeping a file offline leaves some room on the disk. One that is here already needs none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_here_already_can_be_kept_offline_on_an_almost_full_disk() {
    let mut fx = Fx::new().await;
    fx.fs = None;
    // The cache is on the small disk too.
    let (cache, small) = (fx.v().dir().join("cache"), fx.disk.path().join("cache"));
    std::fs::rename(&cache, fx.tmp.path().join("was cache")).unwrap();
    std::fs::create_dir(&small).unwrap();
    std::os::unix::fs::symlink(&small, &cache).unwrap();
    for name in ["read", "not read"] {
        // Bigger than a blob, so that it is not among what an upload keeps here.
        let mut data = vec![0; 3 << 20];
        StdRng::seed_from_u64(name.len() as u64).fill_bytes(&mut data);
        std::fs::write(fx.tmp.path().join(name), data).unwrap();
        let from = [fx.tmp.path().join(name)];
        let plan = fx.v().plan_put(&from, "/").unwrap();
        fx.v().execute_put(plan).await.unwrap();
    }
    fx.show().await.unwrap();
    let fs = fx.fs();
    let e = fs.pin("/read").await.unwrap_err().to_string();
    assert!(e.contains("needs about") && e.contains("is free"), "{e}");
    let id = fs.op_lookup(1, &n("read")).await.unwrap();
    for at in 0..3 {
        fs.op_read(id, at << 20, 1 << 20).await.unwrap();
    }
    let r = fs.pin("/read").await.unwrap();
    assert_eq!(r["downloaded"], 0);
    fs.pin("/not read").await.unwrap_err();
    assert_eq!(fs.pins(), ["/read"]);
}

/// The list of what waits is lost, and there is not enough room to take in the files it had. They
/// are taken in once, however often LockTight tries.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn found_files_are_taken_in_once() {
    let mut fx = Fx::new().await;
    for i in 0..40 {
        let name = format!("file {i}");
        fx.save(1, &name, &text(&name, 3000)).await.unwrap();
    }
    fx.fs = None;
    fx.v = None;
    for f in std::fs::read_dir(fx.disk.path()).unwrap() {
        let p = f.unwrap().path();
        if p.file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("stage")
        {
            std::fs::remove_file(p).unwrap();
        }
    }
    let mut failed = 0;
    for left in [0, 8, 16, 32, 64, 128, 256] {
        fx.disk.fill(left << 10);
        if let Err(e) = fx.restart().await {
            assert!(e.is_disk_full(), "{left} KiB left: {e:?}");
            failed += 1;
        }
        fx.disk.make_room();
    }
    assert!(failed > 0);
    fx.restart().await.unwrap();
    let files: Vec<Vec<u8>> = {
        let st = fx.fs();
        let st = st.st.lock().unwrap();
        let rows = st.ov.rows().filter(|r| r.staged && !r.deleted);
        rows.map(|r| std::fs::read(st.ov.data_path(r.key)).unwrap())
            .collect()
    };
    assert_eq!(files.len(), 40);
    for i in 0..40 {
        assert!(files.contains(&text(&format!("file {i}"), 3000)));
    }
    let data: Vec<PathBuf> = std::fs::read_dir(fx.disk.path().join("data"))
        .unwrap()
        .map(|f| f.unwrap().path())
        .collect();
    assert_eq!(data.len(), 40);
}

/// macOS can never write a file to the disk again when it has refused to make it longer for lack
/// of room, unless it was on the disk before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_that_could_not_get_longer_can_be_saved_later() {
    let mut fx = Fx::new().await;
    let fs = fx.fs();
    let mut ids = Vec::new();
    for i in 0..12 {
        let (id, _) = fs
            .op_create(1, &n(&format!("f{i}")), Some(size(0)))
            .await
            .unwrap();
        fs.op_write(id, 0, &text("f", 2315)).await.unwrap();
        ids.push(id);
    }
    // The list has room in its journal, so it is the file itself that has none.
    let list = rusqlite::Connection::open(fx.disk.path().join("stage.db")).unwrap();
    let sql = "PRAGMA wal_checkpoint(RESTART)";
    let busy: i64 = list.query_row(sql, [], |r| r.get(0)).unwrap();
    assert_eq!(busy, 0);
    fx.disk.fill(0);
    for id in &ids {
        let r = fs.op_setattr(*id, size(60_000)).await;
        assert!(matches!(r, Err(nfsstat3::NFS3ERR_NOSPC)), "{}", r.is_ok());
    }
    fx.disk.make_room();
    for id in &ids {
        fs.op_commit(*id).await.unwrap();
        assert_eq!(fs.op_read(*id, 0, 70_000).await.unwrap().0, text("f", 2315));
    }
    fx.upload().await.unwrap();
    assert_eq!(fx.stored().await.len(), 13);
}

/// One file that macOS cannot write to the disk does not keep the others from getting there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_file_that_cannot_be_written_does_not_stop_the_others() {
    let mut fx = Fx::new().await;
    let fs = fx.fs();
    let mut bad = Vec::new();
    for i in 0..12 {
        let (id, _) = fs
            .op_create(1, &n(&format!("f{i}")), Some(size(0)))
            .await
            .unwrap();
        fs.op_write(id, 0, &text("f", 2315)).await.unwrap();
        bad.push(fs.st.lock().unwrap().canon(id));
    }
    fx.disk.fill(0);
    for key in &bad {
        let at = fx.disk.path().join(format!("data/{key}"));
        let f = std::fs::OpenOptions::new().write(true).open(at).unwrap();
        // macOS gives some room back a moment after a disk was filled. And it only fails for good
        // with contents that are not on the disk by then.
        let refused = (0..50).any(|_| {
            fx.disk.top_up(0);
            let _ = f.write_all_at(&text("f", 2315), 0);
            let r = f.set_len(60_000);
            if r.is_ok() {
                f.set_len(2315).unwrap();
            }
            r.is_err()
        });
        assert!(refused, "the disk never stays full");
    }
    fx.disk.make_room();
    let mut good = Vec::new();
    for i in 0..12 {
        let (id, _) = fs
            .op_create(1, &n(&format!("g{i}")), Some(size(0)))
            .await
            .unwrap();
        fs.op_write(id, 0, &text("g", 4000)).await.unwrap();
        good.push(fs.st.lock().unwrap().canon(id));
    }
    let e = fs.settle_all().unwrap_err();
    assert!(!e.is_disk_full(), "{e}");
    {
        let st = fs.st.lock().unwrap();
        assert!(good.iter().all(|k| !st.ov.unsynced().contains(k)));
        assert!(bad.iter().any(|k| st.ov.unsynced().contains(k)));
    }
    // LockTight ends. The person has to look at those that were never safe, and at no others.
    drop(fs);
    fx.restart().await.unwrap();
    let fs = fx.fs();
    let held = fs.st.lock().unwrap().ov.incomplete().clone();
    assert!(!held.is_empty() && held.keys().all(|k| bad.contains(k)));
    for i in 0..12 {
        let id = fs.op_lookup(1, &n(&format!("g{i}"))).await.unwrap();
        assert_eq!(fs.op_read(id, 0, 9000).await.unwrap().0, text("g", 4000));
    }
}
