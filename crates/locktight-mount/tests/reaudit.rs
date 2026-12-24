//! The re-audit of 2026-12-23, replayed on the mount: a lost Finder edit never empties a file in
//! the vault (F1), resizing never freezes the mount (F6), a commit is one version or nothing (F7),
//! and a removed item's number never leads an edit to another item (F11).

use locktight_core::backend::faulty::FaultyBackend;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{Backend, BackendSpec, DynBackend, RetryPolicy};
use locktight_core::catalog::CatalogOp;
use locktight_core::crypto::KdfParams;
use locktight_core::error::Error;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_mount::commit::{self, Prepared};
use locktight_mount::fs::{MountFs, NfsFs};
use locktight_mount::mount::{self, CommitReport, MountOptions, build_fs, commit_staged, preview};
use nfsserve::nfs::{filename3, nfsstat3, sattr3, set_size3};
use nfsserve::tcp::{NFSTcp, NFSTcpListener};
use nfsserve::vfs::NFSFileSystem;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

fn n(s: &str) -> filename3 {
    s.as_bytes().to_vec().into()
}

struct Fx {
    tmp: tempfile::TempDir,
    v: Vault,
    storage: Arc<FaultyBackend>,
}

impl Fx {
    /// A vault that holds `files` (path, contents).
    async fn new(files: &[(&str, &[u8])]) -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let drive = root.join("drive");
        let home = Home::new(root.join("home")).unwrap();
        let storage = Arc::new(FaultyBackend::new(
            Arc::new(LocalBackend::new(&drive)),
            0.0,
            3,
        ));
        let backend: DynBackend = storage.clone();
        let (mut v, seed) = Vault::create(
            &home,
            BackendSpec::Local { path: drive },
            backend,
            new_vault_id(),
            b"pass",
            Geometry::new(1024 * 1024).unwrap(),
            KdfParams::INSECURE_FAST,
            Settings {
                retry: RetryPolicy::fast(),
                lease_settle: Duration::ZERO,
                upload_chunk: 256 * 1024,
                slice_size: 128 * 1024,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        v.confirm_recovery_kit(&seed.to_words()).await.unwrap();
        let src = root.join("src");
        std::fs::create_dir_all(&src).unwrap();
        let mut items = Vec::new();
        for (i, (path, data)) in files.iter().enumerate() {
            let p = src.join(i.to_string());
            std::fs::write(&p, data).unwrap();
            items.push((p, path.to_string()));
        }
        if !items.is_empty() {
            let plan = v.plan_put_files(&items, "test").unwrap();
            v.execute_put(plan).await.unwrap();
        }
        Fx { tmp, v, storage }
    }

    fn root(&self) -> PathBuf {
        self.tmp.path().to_path_buf()
    }

    /// Open the mount's file system, as a start of LockTight does.
    async fn open(&mut self) -> Arc<MountFs> {
        let opts = MountOptions {
            mountpoint: self.root().join("unused"),
            ssd_cap: 1 << 30,
            ram_cap: 64 << 20,
            speed: locktight_mount::speed::Speed::Normal,
            zip_folders: false,
            nobrowse: true,
        };
        let fs = build_fs(&mut self.v, &opts).await.unwrap();
        // Nothing is open.
        fs.ask_about_writers(std::sync::Arc::new(|| Ok(Default::default())));
        fs
    }

    /// An upload without a preview, started by hand.
    async fn commit(&mut self, fs: &Arc<MountFs>) -> Result<CommitReport, Error> {
        let work = self.root().join("work");
        commit_staged(&mut self.v, fs.clone(), work, None, None).await
    }

    async fn stored(&self) -> Vec<(String, u64)> {
        let mut l: Vec<_> = self.storage.list().await.unwrap();
        l.sort_by(|a, b| a.name.cmp(&b.name));
        l.into_iter().map(|o| (o.name, o.size)).collect()
    }

    async fn vault_has(&mut self, path: &str) -> Option<Vec<u8>> {
        self.v.read_to_memory(path).await.ok()
    }
}

async fn ino(fs: &MountFs, path: &str) -> Result<u64, nfsstat3> {
    let mut i = 1;
    for p in path.split('/').filter(|x| !x.is_empty()) {
        i = fs.op_lookup(i, &n(p)).await?;
    }
    Ok(i)
}

fn size(s: u64) -> sattr3 {
    sattr3 {
        size: set_size3::size(s),
        ..Default::default()
    }
}

/// Save a file the way most programs do: empty it (or create it), then write all of it.
async fn save(fs: &MountFs, dir: &str, name: &str, data: &[u8]) -> u64 {
    let d = ino(fs, dir).await.unwrap();
    let id = fs.op_create(d, &n(name), Some(size(0))).await.unwrap().0;
    if !data.is_empty() {
        fs.op_write(id, 0, data).await.unwrap();
    }
    id
}

async fn read(fs: &MountFs, path: &str) -> Result<Vec<u8>, nfsstat3> {
    let id = ino(fs, path).await?;
    fs.op_read(id, 0, 1 << 20).await.map(|r| r.0)
}

/// The staged contents of the item at `path`.
fn contents(fs: &MountFs, path: &str) -> PathBuf {
    let st = fs.st.lock().unwrap();
    let r = st
        .ov
        .rows()
        .find(|r| r.staged && st.path_of(r.key).as_deref() == Some(path))
        .unwrap_or_else(|| panic!("{path} is not staged"));
    st.ov.data_path(r.key)
}

fn incomplete(p: &Prepared) -> Vec<&str> {
    p.changes
        .incomplete
        .iter()
        .map(|f| f.path.as_str())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_edit_never_empties_the_file_in_the_vault() {
    let mut fx = Fx::new(&[
        ("/a.txt", b"seven b"),
        ("/b.txt", b"other"),
        ("/safe.txt", b"original"),
        ("/moved.txt", b"stays the same"),
    ])
    .await;
    let fs = fx.open().await;
    save(&fs, "/", "a.txt", b"an edit").await;
    // An intended empty save, and a new file.
    save(&fs, "/", "b.txt", b"").await;
    save(&fs, "/", "new.txt", b"new").await;
    // The way many apps save: a new file takes the place of the old one.
    save(&fs, "/", "safe.txt.tmp", b"the next version").await;
    fs.op_rename(1, &n("safe.txt.tmp"), 1, &n("safe.txt"))
        .await
        .unwrap();
    // Moved and edited.
    fs.op_rename(1, &n("moved.txt"), 1, &n("moved too.txt"))
        .await
        .unwrap();
    save(&fs, "/", "moved too.txt", b"edited").await;
    fs.settle_all().unwrap();
    let lost = ["/a.txt", "/safe.txt", "/moved too.txt"];
    let files = lost.map(|p| contents(&fs, p));
    drop(fs);
    for f in &files {
        std::fs::remove_file(f).unwrap();
    }

    let fs = fx.open().await;
    let p = preview(&fs).unwrap();
    let mut held = incomplete(&p);
    held.sort_unstable();
    assert_eq!(held, ["/a.txt", "/moved too.txt", "/safe.txt"]);
    assert!(
        p.changes.deleted.is_empty(),
        "the original of a held file is not deleted: {:?}",
        p.changes.deleted
    );
    let over: Vec<&str> = p
        .changes
        .overwritten
        .iter()
        .map(|o| o.path.as_str())
        .collect();
    assert_eq!(over, ["/b.txt"], "only the intended empty save replaces");
    // Not readable, so no program takes it for the real contents.
    assert_eq!(
        read(&fs, "/a.txt").await.unwrap_err() as u32,
        nfsstat3::NFS3ERR_IO as u32
    );
    assert!(!files[0].exists(), "nothing was made up");

    // The scheduled upload sends the rest and leaves these alone.
    let rep = fx.commit(&fs).await.unwrap();
    assert_eq!(rep.changes.incomplete.len(), 3);
    assert_eq!(fx.vault_has("/a.txt").await.unwrap(), b"seven b");
    assert_eq!(fx.vault_has("/safe.txt").await.unwrap(), b"original");
    // Its move is held with it.
    assert_eq!(fx.vault_has("/moved.txt").await.unwrap(), b"stays the same");
    assert_eq!(fx.vault_has("/moved too.txt").await, None);
    assert_eq!(fx.vault_has("/b.txt").await.unwrap(), b"");
    assert_eq!(fx.vault_has("/new.txt").await.unwrap(), b"new");
    // They are still shown, and a second upload does not touch them either.
    fx.commit(&fs).await.unwrap();
    assert_eq!(incomplete(&preview(&fs).unwrap()).len(), 3);
    assert_eq!(fx.vault_has("/a.txt").await.unwrap(), b"seven b");

    // Ways out. Discard: the vault's version is back.
    fs.discard(Some("/safe.txt")).unwrap();
    assert_eq!(read(&fs, "/safe.txt").await.unwrap(), b"original");
    // Nothing is left of this one to keep.
    assert!(matches!(
        fs.keep_incomplete("/a.txt"),
        Err(Error::NotFound(_))
    ));
    // Saving it again makes it whole.
    save(&fs, "/", "a.txt", b"saved again").await;
    save(&fs, "/", "moved too.txt", b"and this").await;
    assert!(incomplete(&preview(&fs).unwrap()).is_empty());
    fx.commit(&fs).await.unwrap();
    assert_eq!(fx.vault_has("/a.txt").await.unwrap(), b"saved again");
    assert_eq!(fx.vault_has("/moved too.txt").await.unwrap(), b"and this");
    assert_eq!(fx.vault_has("/moved.txt").await, None);
    assert_eq!(fx.vault_has("/safe.txt").await.unwrap(), b"original");
}

#[tokio::test(flavor = "multi_thread")]
async fn contents_that_go_missing_while_it_runs_are_noticed_before_the_upload() {
    let mut fx = Fx::new(&[("/a.txt", b"seven b"), ("/c.txt", b"original c")]).await;
    let fs = fx.open().await;
    save(&fs, "/", "a.txt", b"an edit").await;
    save(&fs, "/", "c.txt", b"a longer edit").await;
    std::fs::remove_file(contents(&fs, "/a.txt")).unwrap();
    std::fs::write(contents(&fs, "/c.txt"), b"a lon").unwrap();
    let rep = fx.commit(&fs).await.unwrap();
    assert_eq!(rep.files_uploaded, 0);
    assert_eq!(rep.changes.incomplete.len(), 2);
    assert_eq!(fx.vault_has("/a.txt").await.unwrap(), b"seven b");
    assert_eq!(fx.vault_has("/c.txt").await.unwrap(), b"original c");
    // The person looks at what is left and wants it.
    assert_eq!(fs.keep_incomplete("/c.txt").unwrap(), 5);
    assert_eq!(read(&fs, "/c.txt").await.unwrap(), b"a lon");
    fx.commit(&fs).await.unwrap();
    assert_eq!(fx.vault_has("/c.txt").await.unwrap(), b"a lon");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_is_only_called_stable_once_it_is_on_the_disk() {
    let mut fx = Fx::new(&[]).await;
    let fs = fx.open().await;
    let id = save(&fs, "/", "f", b"first").await;
    let marked = |fs: &MountFs| fs.st.lock().unwrap().ov.unsynced().len();
    assert_eq!(marked(&fs), 1, "written, not yet safe");
    fs.op_commit(id).await.unwrap();
    assert_eq!(marked(&fs), 0);
    fs.op_write(id, 5, b" second").await.unwrap();
    assert_eq!(marked(&fs), 1);
    // The mount also does it by itself, once nobody writes any more.
    let mut last = Default::default();
    fs.settle_idle(&mut last).unwrap();
    assert_eq!(marked(&fs), 1, "it may still be written to");
    fs.settle_idle(&mut last).unwrap();
    assert_eq!(marked(&fs), 0);
    // Saving fails when the disk does, and is not reported as done.
    fs.op_write(id, 0, b"third").await.unwrap();
    let p = contents(&fs, "/f");
    let away = p.with_extension("away");
    std::fs::rename(&p, &away).unwrap();
    std::fs::create_dir(&p).unwrap();
    let _ = fs.op_commit(id).await;
    std::fs::remove_dir(&p).unwrap();
    std::fs::rename(&away, &p).unwrap();
    fs.op_commit(id).await.unwrap();
    assert_eq!(marked(&fs), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_resize_never_waits_for_itself() {
    let mut fx = Fx::new(&[("/in vault.txt", b"0123456789")]).await;
    let fs = fx.open().await;
    let id = save(&fs, "/", "staged.txt", b"0123456789").await;
    let other = save(&fs, "/", "other.txt", b"other").await;
    // More files than are kept open at once.
    for i in 0..140 {
        save(&fs, "/", &format!("f{i}"), b"x").await;
    }
    let limit = Duration::from_secs(5);
    for new in [4u64, 9, 0, 3] {
        fs.drop_all_fds();
        tokio::time::timeout(limit, fs.op_setattr(id, size(new)))
            .await
            .expect("the resize finishes")
            .unwrap();
        tokio::time::timeout(limit, fs.op_read(other, 0, 10))
            .await
            .expect("other files still answer")
            .unwrap();
    }
    assert_eq!(read(&fs, "/staged.txt").await.unwrap(), [0, 0, 0]);
    // The same after a restart, and for a file that is only in the vault.
    fs.settle_all().unwrap();
    drop(fs);
    let fs = fx.open().await;
    for path in ["/staged.txt", "/in vault.txt"] {
        let id = ino(&fs, path).await.unwrap();
        tokio::time::timeout(limit, fs.op_setattr(id, size(2)))
            .await
            .expect("the resize finishes")
            .unwrap();
        assert_eq!(read(&fs, path).await.unwrap().len(), 2);
    }
    assert_eq!(read(&fs, "/in vault.txt").await.unwrap(), b"01");
}

#[tokio::test(flavor = "multi_thread")]
async fn saves_during_uploads_are_never_lost() {
    let mut fx = Fx::new(&[("/log", b"")]).await;
    let fs = fx.open().await;
    let id = ino(&fs, "/log").await.unwrap();
    let writer = {
        let fs = fs.clone();
        tokio::spawn(async move {
            let mut at = 0u64;
            for i in 0..400u32 {
                let line = format!("line {i:05}\n");
                loop {
                    match fs.op_write(id, at, line.as_bytes()).await {
                        Ok(_) => break,
                        // "Ask again", as the Mac's NFS client does.
                        Err(nfsstat3::NFS3ERR_JUKEBOX) => {}
                        Err(e) => panic!("{e:?}"),
                    }
                }
                at += line.len() as u64;
                if i % 8 == 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
        })
    };
    let mut commits = 0;
    while !writer.is_finished() {
        fx.commit(&fs).await.unwrap();
        // Whatever was captured is a prefix of the log in whole lines.
        let got = String::from_utf8(fx.vault_has("/log").await.unwrap()).unwrap();
        assert!(got.is_empty() || got.ends_with('\n'), "half a write");
        for (i, l) in got.lines().enumerate() {
            assert_eq!(l, format!("line {i:05}"));
        }
        commits += 1;
    }
    writer.await.unwrap();
    fx.commit(&fs).await.unwrap();
    let got = String::from_utf8(fx.vault_has("/log").await.unwrap()).unwrap();
    assert_eq!(
        got.lines().count(),
        400,
        "after {commits} uploads meanwhile"
    );
}

/// Ask again as long as the answer is "later", as the Mac's NFS client does.
macro_rules! ask {
    ($request:expr) => {
        loop {
            match $request.await {
                Ok(x) => break x,
                Err(nfsstat3::NFS3ERR_JUKEBOX) => {}
                Err(e) => panic!("{}: {e:?}", stringify!($request)),
            }
        }
    };
}

/// An upload gives a file another number inside LockTight. Whatever an app asks for in the
/// moment that this happens must still reach the file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_in_the_moment_an_upload_ends_reach_the_file() {
    let mut fx = Fx::new(&[("/replaced", b"in the vault")]).await;
    let fs = fx.open().await;
    let old = ino(&fs, "/replaced").await.unwrap();
    fs.op_setattr(old, size(0)).await.unwrap();
    fs.op_write(old, 0, b"edited").await.unwrap();
    let new = save(&fs, "/", "new", b"fresh").await;
    let cut = save(&fs, "/", "cut", b"").await;

    // Everything an upload does, up to its last step.
    let (prep, items) = {
        let st = fs.st.lock().unwrap();
        let prep = commit::prepare(&st).unwrap();
        let items = commit::stage_files(&st, &prep, &fx.root().join("work")).unwrap();
        (prep, items)
    };
    let plan = fx.v.plan_changes(prep.ops.clone(), &items, "test").unwrap();
    fx.v.execute_put(plan).await.unwrap();
    let cat = mount::learn_new_data(&mut fx.v, &fs).unwrap();
    let waiting: Vec<tokio::task::JoinHandle<()>> = {
        // The last step waits for writes under way, and these requests wait for the last step.
        let _still = fs.hold_writes();
        let write = |id: u64, at: u64, data: &'static [u8]| {
            let fs = fs.clone();
            tokio::spawn(async move {
                ask!(fs.op_write(id, at, data));
                fs.op_commit(id).await.unwrap();
            })
        };
        let resize = {
            let fs = fs.clone();
            tokio::spawn(async move {
                ask!(fs.op_setattr(cut, size(3)));
            })
        };
        let w = vec![write(old, 6, b" again"), write(new, 5, b" too"), resize];
        std::thread::sleep(Duration::from_millis(200));
        let mut st = fs.st.lock().unwrap();
        commit::finish(&mut st, &prep.covered, cat, true).unwrap();
        w
    };
    for w in waiting {
        w.await.unwrap();
    }
    assert_eq!(read(&fs, "/replaced").await.unwrap(), b"edited again");
    assert_eq!(read(&fs, "/new").await.unwrap(), b"fresh too");
    assert_eq!(read(&fs, "/cut").await.unwrap(), [0, 0, 0]);
    fx.commit(&fs).await.unwrap();
    assert_eq!(fx.vault_has("/replaced").await.unwrap(), b"edited again");
    assert_eq!(fx.vault_has("/new").await.unwrap(), b"fresh too");
    assert_eq!(fx.vault_has("/cut").await.unwrap(), [0, 0, 0]);
}

/// Clean Up deletes the old copy of data that it moved before the mount knows the new place. An
/// app that reads such a file is asked to wait, and is not told that the file is broken.
#[tokio::test(flavor = "multi_thread")]
async fn reading_a_file_that_is_being_moved_waits() {
    // Too large and too random for the newest blob alone, which this Mac has a copy of.
    let mut data = vec![0u8; 3 << 20];
    locktight_core::crypto::fill_random(&mut data);
    let mut fx = Fx::new(&[("/big", &data)]).await;
    let fs = fx.open().await;
    let id = ino(&fs, "/big").await.unwrap();
    let blobs = fx.v.read_ctx(None).unwrap().blobs;
    let sealed: Vec<_> = blobs.values().filter(|b| b.local.is_none()).collect();
    assert!(!sealed.is_empty(), "nothing would be read from storage");
    for b in &sealed {
        fx.storage.delete(&b.drive_file_id).await.unwrap();
    }
    fs.moving_data
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let read = fs.op_read(id, 0, 3 << 20).await;
    assert!(matches!(read, Err(nfsstat3::NFS3ERR_JUKEBOX)), "{read:?}");
    let edit = fs.op_write(id, 0, b"x").await;
    assert!(matches!(edit, Err(nfsstat3::NFS3ERR_JUKEBOX)));
    // When nothing is being moved, the data is really missing, and that is said.
    fs.moving_data
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let read = fs.op_read(id, 0, 3 << 20).await;
    assert!(matches!(read, Err(nfsstat3::NFS3ERR_IO)), "{read:?}");
}

/// The same for everything else that Finder does, at any moment, one upload after the other.
#[tokio::test(flavor = "multi_thread")]
async fn work_in_finder_goes_on_while_uploads_end() {
    let mut fx = Fx::new(&[("/kept", b"x")]).await;
    let fs = fx.open().await;
    let worker = {
        let fs = fs.clone();
        tokio::spawn(async move {
            for i in 0..60u32 {
                let text = format!("contents {i}");
                let dir = ask!(fs.op_mkdir(1, &n("folder"))).0;
                let id = ask!(fs.op_create(dir, &n("a"), Some(size(0)))).0;
                ask!(fs.op_write(id, 0, text.as_bytes()));
                ask!(fs.op_commit(id));
                assert_eq!(ask!(fs.op_read(id, 0, 100)).0, text.as_bytes());
                ask!(fs.op_rename(dir, &n("a"), dir, &n("b")));
                ask!(fs.op_setattr(id, size(8)));
                assert_eq!(ask!(fs.op_read(id, 0, 100)).0, b"contents");
                ask!(fs.op_write(id, 8, &text.as_bytes()[8..]));
                ask!(fs.op_symlink(dir, &n("link"), &b"b".to_vec().into()));
                ask!(fs.op_remove(dir, &n("link")));
                ask!(fs.op_rename(1, &n("folder"), 1, &n(&format!("done {i}"))));
                assert_eq!(ask!(fs.op_read(id, 0, 100)).0, text.as_bytes());
            }
        })
    };
    let mut uploads = 0;
    while !worker.is_finished() {
        fx.commit(&fs).await.unwrap();
        uploads += 1;
    }
    worker.await.unwrap();
    fx.commit(&fs).await.unwrap();
    for i in 0..60 {
        let got = fx.vault_has(&format!("/done {i}/b")).await;
        let want = format!("contents {i}").into_bytes();
        assert_eq!(got, Some(want), "file {i}, {uploads} uploads meanwhile");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mixed_batch_is_one_version_or_nothing() {
    let mut fx = Fx::new(&[
        ("/move me.txt", b"moved"),
        ("/delete me.txt", b"deleted"),
        ("/dir/x", b"x"),
    ])
    .await;
    let fs = fx.open().await;
    fs.op_mkdir(1, &n("new")).await.unwrap();
    let new = ino(&fs, "/new").await.unwrap();
    fs.op_rename(1, &n("move me.txt"), new, &n("moved.txt"))
        .await
        .unwrap();
    fs.op_remove(1, &n("delete me.txt")).await.unwrap();
    let data = vec![7u8; 3 << 20];
    save(&fs, "/new", "big.bin", &data).await;
    let v0 = fx.v.version();
    let before = fx.stored().await;

    // Storage fails while the file is being sent, after everything was accepted.
    fx.storage.set_fail_blobs(true);
    let e = fx.commit(&fs).await;
    fx.storage.set_fail_blobs(false);
    assert!(e.is_err());
    assert_eq!(fx.v.version(), v0, "no version was made");
    assert!(fx.vault_has("/move me.txt").await.is_some());
    assert!(fx.vault_has("/delete me.txt").await.is_some());
    assert!(fx.vault_has("/new/moved.txt").await.is_none());
    assert_eq!(fx.stored().await, before);
    // Everything is still waiting, as it was.
    let p = preview(&fs).unwrap();
    assert_eq!(
        (
            p.changes.renamed.len(),
            p.changes.deleted.len(),
            p.changes.added.len()
        ),
        (1, 1, 1)
    );

    // Stopped by the person: the same.
    fx.v.progress.control.open();
    fx.v.progress.control.stop();
    assert!(matches!(fx.commit(&fs).await, Err(Error::Cancelled)));
    fx.v.progress.control.end();
    assert_eq!(fx.v.version(), v0);
    assert!(fx.vault_has("/delete me.txt").await.is_some());

    // And then all of it, as one version.
    let rep = fx.commit(&fs).await.unwrap();
    assert_eq!((rep.version, rep.files_uploaded), (v0 + 1, 1));
    assert_eq!(fx.vault_has("/new/moved.txt").await.unwrap(), b"moved");
    assert_eq!(fx.vault_has("/new/big.bin").await.unwrap(), data);
    assert!(fx.vault_has("/delete me.txt").await.is_none());
    assert!(preview(&fs).unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reused_number_never_leads_an_edit_to_another_item() {
    let mut fx = Fx::new(&[("/keep", b"k"), ("/mine.txt", b"mine"), ("/dir/in", b"i")]).await;
    let old = fx.v.catalog().resolve("/mine.txt").unwrap().unwrap();
    let dir = fx.v.catalog().resolve("/dir").unwrap().unwrap();
    let fs = fx.open().await;
    save(&fs, "/", "mine.txt", b"my edit").await;
    save(&fs, "/dir", "added", b"added in dir").await;
    fs.settle_all().unwrap();
    drop(fs);
    // Meanwhile these are deleted for good, and other items get their numbers.
    fx.v.apply_catalog_ops(&[
        CatalogOp::Delete { node: old.node_id },
        CatalogOp::Delete { node: dir.node_id },
    ])
    .await
    .unwrap();
    for (_, k) in fx.v.catalog().subtree(1, true).unwrap() {
        if k.deleted_at.is_some() {
            fx.v.catalog().purge_node(k.node_id).unwrap();
        }
    }
    let mut taken = Vec::new();
    for i in 0..8 {
        let path = format!("/other{i}");
        fx.v.mkdir(&path).await.unwrap();
        taken.push(fx.v.catalog().resolve(&path).unwrap().unwrap().node_id);
    }
    assert!(taken.contains(&old.node_id) || taken.contains(&dir.node_id));

    let fs = fx.open().await;
    fx.commit(&fs).await.unwrap();
    for i in 0..8 {
        let kids = fx.v.list(&format!("/other{i}"), false).unwrap();
        assert!(kids.is_empty(), "nothing landed in another folder");
    }
    assert_eq!(fx.vault_has("/mine.txt").await.unwrap(), b"my edit");
    assert_eq!(fx.vault_has("/added").await.unwrap(), b"added in dir");
}

/// One NFSv3 call to the server, as a Mac's kernel sends it: the reply after its RPC header.
async fn call(s: &mut tokio::net::TcpStream, procedure: u32, args: &[u8]) -> Vec<u8> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    static XID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
    // The server ignores a number it has seen.
    let xid = XID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut m = Vec::new();
    // xid, call, RPC 2, NFS, version 3, procedure, no credentials, no verifier
    for x in [xid, 0, 2, 100_003, 3, procedure, 0, 0, 0, 0] {
        m.extend(u32::to_be_bytes(x));
    }
    m.extend(args);
    s.write_all(&(0x8000_0000 | m.len() as u32).to_be_bytes())
        .await
        .unwrap();
    s.write_all(&m).await.unwrap();
    let len = s.read_u32().await.unwrap() & 0x7fff_ffff;
    let mut reply = vec![0; len as usize];
    s.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[..4], xid.to_be_bytes());
    assert_eq!(reply[4..12], [0, 0, 0, 1, 0, 0, 0, 0], "accepted");
    reply.split_off(24)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_server_says_what_is_on_the_disk() {
    let mut fx = Fx::new(&[]).await;
    let fs = fx.open().await;
    let id = save(&fs, "/", "f", b"").await;
    let marked = |fs: &MountFs| fs.st.lock().unwrap().ov.unsynced().len();
    fs.settle_all().unwrap();
    let server = NFSTcpListener::bind("127.0.0.1:0", NfsFs(fs.clone()))
        .await
        .unwrap();
    let port = server.get_listen_port();
    tokio::spawn(async move { server.handle_forever().await });
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let handle = NfsFs(fs.clone()).id_to_fh(id).data;
    let mut file = (handle.len() as u32).to_be_bytes().to_vec();
    file.extend(&handle);
    file.resize(file.len().next_multiple_of(4), 0);
    let write = |at: u64, stable: u32| {
        let mut a = file.clone();
        a.extend(at.to_be_bytes());
        a.extend(4u32.to_be_bytes());
        a.extend(stable.to_be_bytes());
        a.extend(4u32.to_be_bytes());
        a.extend(b"data");
        a
    };
    // The end of a WRITE reply: count, committed, verifier.
    let committed = |r: &[u8]| u32::from_be_bytes(r[r.len() - 12..r.len() - 8].try_into().unwrap());
    let r = call(&mut s, 7, &write(0, 0)).await;
    assert_eq!((r[..4].to_vec(), committed(&r)), (vec![0; 4], 0));
    assert_eq!(marked(&fs), 1, "called unstable, and it is");
    let verifier = r[r.len() - 8..].to_vec();
    let mut a = file.clone();
    a.extend([0u8; 12]);
    let r = call(&mut s, 21, &a).await;
    assert_eq!(r[..4], [0; 4], "COMMIT works");
    assert_eq!(r[r.len() - 8..], verifier[..], "the same server");
    assert_eq!(marked(&fs), 0, "called stable, and it is");
    // Asked to be stable at once.
    let r = call(&mut s, 7, &write(4, 2)).await;
    assert_eq!((r[..4].to_vec(), committed(&r)), (vec![0; 4], 2));
    assert_eq!(marked(&fs), 0);
    assert_eq!(read(&fs, "/f").await.unwrap(), b"datadata");
}
