//! The third review of 2026-12-23, replayed on the mount: an edit made before an upgrade never
//! reaches an unrelated item (R1), and an edit that was cut off is never published (R2). The
//! vault in `locktight-core/tests/fixtures/dc6ac3c` was made by that version, with changes staged.

use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::crypto::KdfParams;
use locktight_core::error::Error;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_mount::commit::{Prepared, WAITS_EMPTY};
use locktight_mount::fs::MountFs;
use locktight_mount::mount::{CommitReport, MountOptions, build_fs, commit_staged, preview};
use locktight_mount::stage::{HELD_CONFLICT, HELD_UPGRADE};
use nfsserve::nfs::{filename3, nfsstat3, sattr3, set_size3};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

fn n(s: &str) -> filename3 {
    s.as_bytes().to_vec().into()
}

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        upload_chunk: 256 * 1024,
        slice_size: 128 * 1024,
        ..Default::default()
    }
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let to = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &to);
        } else {
            std::fs::copy(e.path(), &to).unwrap();
        }
    }
}

struct Fx {
    tmp: tempfile::TempDir,
    v: Vault,
}

impl Fx {
    /// A vault of this version that holds `files` (path, contents).
    async fn new(files: &[(&str, &[u8])]) -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        let drive = tmp.path().join("drive");
        let (v, seed) = Vault::create(
            &Home::new(tmp.path().join("home")).unwrap(),
            BackendSpec::Local {
                path: drive.clone(),
            },
            Arc::new(LocalBackend::new(&drive)) as DynBackend,
            new_vault_id(),
            b"pass",
            Geometry::new(256 * 1024).unwrap(),
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap();
        let mut fx = Fx { tmp, v };
        fx.v.confirm_recovery_kit(&seed.to_words()).await.unwrap();
        for (path, data) in files {
            fx.put(path, data).await;
        }
        fx
    }

    /// The vault that version dc6ac3c made, opened by this one. Its owner has shown the words.
    async fn made_by_the_older_version() -> Fx {
        let kept =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../locktight-core/tests/fixtures/dc6ac3c");
        let tmp = tempfile::tempdir().unwrap();
        copy_dir(&kept, tmp.path());
        let id = std::fs::read_to_string(kept.join("vault_id.txt")).unwrap();
        let words = std::fs::read_to_string(kept.join("words.txt")).unwrap();
        let mut v = Vault::unlock(
            &Home::new(tmp.path().join("home")).unwrap(),
            hex::decode(id.trim()).unwrap().try_into().unwrap(),
            Arc::new(LocalBackend::new(&tmp.path().join("drive"))),
            b"pass",
            settings(),
        )
        .await
        .unwrap();
        v.confirm_recovery_kit(&words).await.unwrap();
        Fx { tmp, v }
    }

    /// Without the staged changes that came with it.
    async fn made_by_the_older_version_with_nothing_staged() -> Fx {
        let fx = Fx::made_by_the_older_version().await;
        std::fs::remove_dir_all(fx.v.dir().join("stage")).unwrap();
        fx
    }

    /// `locktight put`, while nothing is mounted.
    async fn put(&mut self, path: &str, data: &[u8]) {
        let f = self.tmp.path().join("src");
        std::fs::write(&f, data).unwrap();
        let plan = self
            .v
            .plan_put_files(&[(f, path.to_string())], "test")
            .unwrap();
        self.v.execute_put(plan).await.unwrap();
    }

    /// Delete everything and clean up, so that all numbers are free again.
    async fn empty_for_good(&mut self) {
        let top = self.v.list("/", false).unwrap();
        let paths: Vec<String> = top.iter().map(|n| format!("/{}", n.name)).collect();
        let plan = self.v.plan_rm(&paths, true).unwrap();
        self.v.execute_rm(plan).await.unwrap();
        let plan = self.v.plan_gc(None).await.unwrap();
        self.v.execute_gc(plan).await.unwrap();
    }

    fn number(&self, path: &str) -> i64 {
        self.v.catalog().resolve(path).unwrap().unwrap().node_id
    }

    async fn open(&mut self) -> Arc<MountFs> {
        let opts = MountOptions {
            mountpoint: self.tmp.path().join("unused"),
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

    /// Publish: by hand (with the preview's token), or on schedule, a while after the last save.
    async fn commit(&mut self, fs: &Arc<MountFs>, by_hand: bool) -> Result<CommitReport, Error> {
        let work = self.tmp.path().join("work");
        let token = by_hand.then(|| preview(fs).unwrap().token);
        fs.st.lock().unwrap().ov.pretend_quiet();
        let limit = (!by_hand).then_some(50);
        commit_staged(&mut self.v, fs.clone(), work, token, limit).await
    }

    async fn has(&mut self, path: &str) -> Option<Vec<u8>> {
        self.v.read_to_memory(path).await.ok()
    }

    /// Everything in the vault, by path.
    async fn all(&mut self) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        for (path, node) in self.v.catalog().subtree(1, false).unwrap() {
            if !node.is_dir() {
                out.push((path.clone(), self.v.read_to_memory(&path).await.unwrap()));
            } else if path != "/" {
                out.push((format!("{path}/"), Vec::new()));
            }
        }
        out.sort();
        out
    }
}

async fn ino(fs: &MountFs, path: &str) -> Result<u64, nfsstat3> {
    let mut i = 1;
    for p in path.split('/').filter(|x| !x.is_empty()) {
        i = fs.op_lookup(i, &n(p)).await?;
    }
    Ok(i)
}

/// Save a file the way most programs do: empty it (or create it), write all of it, and close it.
async fn save(fs: &MountFs, dir: &str, name: &str, data: &[u8]) -> u64 {
    let id = write(fs, dir, name, data).await;
    fs.op_commit(id).await.unwrap();
    id
}

/// The same, but it is not closed yet.
async fn write(fs: &MountFs, dir: &str, name: &str, data: &[u8]) -> u64 {
    let d = ino(fs, dir).await.unwrap();
    let empty = sattr3 {
        size: set_size3::size(0),
        ..Default::default()
    };
    let id = fs.op_create(d, &n(name), Some(empty)).await.unwrap().0;
    if !data.is_empty() {
        fs.op_write(id, 0, data).await.unwrap();
    }
    id
}

async fn read(fs: &MountFs, path: &str) -> Result<Vec<u8>, nfsstat3> {
    let id = ino(fs, path).await?;
    fs.op_read(id, 0, 1 << 20).await.map(|r| r.0)
}

async fn names(fs: &MountFs, dir: &str) -> Vec<String> {
    let d = ino(fs, dir).await.unwrap();
    let l = fs.op_readdir(d, 0, 1000).await.unwrap().entries;
    let mut l: Vec<String> = l
        .iter()
        .map(|e| String::from_utf8(e.name.0.clone()).unwrap())
        .collect();
    l.sort();
    l
}

fn held(p: &Prepared) -> Vec<(&str, &str)> {
    let mut l: Vec<_> = p
        .changes
        .incomplete
        .iter()
        .map(|f| (f.path.as_str(), f.reason.as_str()))
        .collect();
    l.sort_unstable();
    l
}

const EDIT: &[u8] = b"twenty-one bytes here";

// ------------------------------------------------------------ R1: edits from before an upgrade

/// The review's sequence: an edit of a file that the older version stored waits, the file is
/// removed for good, and an unrelated file gets its number.
#[tokio::test(flavor = "multi_thread")]
async fn a_waiting_edit_of_an_older_vaults_file_never_reaches_an_unrelated_one() {
    for by_hand in [true, false] {
        let mut fx = Fx::made_by_the_older_version_with_nothing_staged().await;
        let (file, folder) = (fx.number("/example.txt"), fx.number("/folder"));
        let fs = fx.open().await;
        save(&fs, "/", "example.txt", EDIT).await;
        save(&fs, "/folder", "added.txt", b"added").await;
        fs.op_rename(1, &n("old folder"), 1, &n("new folder"))
            .await
            .unwrap();
        fs.settle_all().unwrap();
        fs.all_closed().unwrap(); // as a lock does
        drop(fs);
        fx.empty_for_good().await;
        let mut taken = Vec::new();
        for i in 0..6 {
            fx.put(&format!("/unrelated {i}.txt"), b"sixteen bytes ok")
                .await;
            taken.push(fx.number(&format!("/unrelated {i}.txt")));
            fx.v.mkdir(&format!("/other {i}")).await.unwrap();
            taken.push(fx.number(&format!("/other {i}")));
        }
        assert!(taken.contains(&file) && taken.contains(&folder));
        let before = fx.all().await;

        let fs = fx.open().await;
        let p = preview(&fs).unwrap();
        assert!(p.changes.renamed.is_empty(), "{:?}", p.changes.renamed);
        assert!(p.changes.overwritten.is_empty());
        assert!(p.changes.deleted.is_empty());
        fx.commit(&fs, by_hand).await.unwrap();
        for (path, data) in before {
            if !path.ends_with('/') {
                assert_eq!(fx.has(&path).await.as_ref(), Some(&data), "{path}");
            } else {
                assert!(fx.v.list(&path, false).unwrap().is_empty(), "{path}");
            }
        }
        // The edit is not lost either: it is a file of its own where it was made.
        assert_eq!(fx.has("/example.txt").await.unwrap(), EDIT);
        assert_eq!(fx.has("/added.txt").await.unwrap(), b"added");
        assert_eq!(fx.has("/new folder").await, None);
    }
}

/// The changes that the older version left staged, with nothing else done in between.
#[tokio::test(flavor = "multi_thread")]
async fn changes_staged_by_the_older_version_wait_for_the_person() {
    for by_hand in [true, false] {
        let mut fx = Fx::made_by_the_older_version().await;
        let before = fx.all().await;
        let fs = fx.open().await;
        // Every byte is there and can be read, but nothing is sent.
        for _ in 0..2 {
            let p = preview(&fs).unwrap();
            assert_eq!(
                held(&p),
                [
                    ("/example.txt", HELD_UPGRADE),
                    ("/folder/added.txt", HELD_UPGRADE),
                    ("/folder/inside.txt", HELD_UPGRADE),
                    ("/safe.txt", HELD_UPGRADE),
                ]
            );
            for (path, data) in [
                ("/example.txt", EDIT),
                ("/folder/inside.txt", b"edited inside"),
                ("/folder/added.txt", b"added to the folder"),
                ("/safe.txt", b"safe, second version"),
            ] {
                assert_eq!(read(&fs, path).await.unwrap(), data, "{path}");
            }
            assert!(p.changes.overwritten.is_empty());
            assert!(p.changes.deleted.is_empty());
            assert!(p.changes.renamed.is_empty());
            fx.commit(&fs, by_hand).await.unwrap();
            for (path, data) in &before {
                if !path.ends_with('/') {
                    assert_eq!(fx.has(path).await.as_ref(), Some(data), "{path}");
                }
            }
            // A new file at the top depends on no number.
            assert_eq!(fx.has("/top.txt").await.unwrap(), b"new at the top");
        }
        assert_eq!(fx.all().await.len(), before.len() + 1);
        // Finder shows one item per name, and the deletion and the new names are undone.
        assert_eq!(
            names(&fs, "/").await,
            [
                "deleted.txt",
                "example.txt",
                "folder",
                "kept.txt",
                "old folder",
                "renamed.txt",
                "safe.txt",
                "top.txt"
            ]
        );
        assert_eq!(names(&fs, "/folder").await, ["added.txt", "inside.txt"]);
        // The person is told, also after another start.
        drop(fs);
        let fs = fx.open().await;
        let notes = fs.st.lock().unwrap().ov.notes().join("\n");
        for name in ["deleted.txt", "new name.txt", "new folder"] {
            assert!(notes.contains(name), "{name} is not in: {notes}");
        }
        assert!(!notes.contains("safe.txt"), "{notes}");

        // The person decides: these two belong there, that one does not.
        assert_eq!(held(&preview(&fs).unwrap()).len(), 4);
        assert_eq!(
            fs.keep_incomplete("/example.txt").unwrap(),
            EDIT.len() as u64
        );
        fs.keep_incomplete("/folder/added.txt").unwrap();
        fs.discard(Some("/folder/inside.txt")).unwrap();
        // Saving it again says what is in it, but not that it may replace the vault's.
        save(&fs, "/", "safe.txt", b"saved again").await;
        assert_eq!(held(&preview(&fs).unwrap()), [("/safe.txt", HELD_CONFLICT)]);
        fs.keep_incomplete("/safe.txt").unwrap();
        assert!(held(&preview(&fs).unwrap()).is_empty());
        fx.commit(&fs, by_hand).await.unwrap();
        assert_eq!(fx.has("/example.txt").await.unwrap(), EDIT);
        assert_eq!(
            fx.has("/folder/added.txt").await.unwrap(),
            b"added to the folder"
        );
        assert_eq!(
            fx.has("/folder/inside.txt").await.unwrap(),
            b"inside the folder"
        );
        assert_eq!(fx.has("/safe.txt").await.unwrap(), b"saved again");
        assert_eq!(read(&fs, "/safe.txt").await.unwrap(), b"saved again");
        assert!(preview(&fs).unwrap().is_empty());
    }
}

/// The same, but their numbers were given to other items before this version first looked.
#[tokio::test(flavor = "multi_thread")]
async fn changes_staged_by_the_older_version_never_reach_items_with_reused_numbers() {
    for by_hand in [true, false] {
        let mut fx = Fx::made_by_the_older_version().await;
        let old: Vec<i64> = ["/example.txt", "/renamed.txt", "/deleted.txt", "/folder"]
            .iter()
            .map(|p| fx.number(p))
            .collect();
        fx.empty_for_good().await;
        // Enough of each kind that some get the numbers of files and of folders.
        let mut taken = Vec::new();
        for i in 0..5 {
            fx.v.mkdir(&format!("/other {i}")).await.unwrap();
            fx.put(&format!("/unrelated {i}.txt"), b"sixteen bytes ok")
                .await;
            taken.push(fx.number(&format!("/other {i}")));
            taken.push(fx.number(&format!("/unrelated {i}.txt")));
        }
        assert!(old.iter().all(|o| taken.contains(o)), "{old:?} {taken:?}");
        let before = fx.all().await;
        let fs = fx.open().await;
        fx.commit(&fs, by_hand).await.unwrap();
        let mut after = fx.all().await;
        // Two files that are new at the top, where nothing is in their way now.
        after.retain(|(p, d)| {
            !(p == "/top.txt" && d == b"new at the top"
                || p == "/safe.txt" && d == b"safe, second version")
        });
        assert_eq!(after, before, "nothing else was changed");
        // Every edit is still on this Mac.
        let texts: Vec<Vec<u8>> = {
            let p = preview(&fs).unwrap();
            let mut t = Vec::new();
            for (path, why) in held(&p) {
                assert_eq!(why, HELD_UPGRADE);
                t.push(read(&fs, path).await.unwrap());
            }
            t
        };
        for data in [EDIT, b"edited inside", b"added to the folder"] {
            assert!(texts.iter().any(|t| t == data));
        }
    }
}

/// A move of an item that is identified still works after an upgrade, and across a restart.
#[tokio::test(flavor = "multi_thread")]
async fn a_real_rename_of_an_older_vaults_file_still_works() {
    for by_hand in [true, false] {
        let mut fx = Fx::made_by_the_older_version_with_nothing_staged().await;
        let fs = fx.open().await;
        fs.op_rename(1, &n("example.txt"), 1, &n("named again.txt"))
            .await
            .unwrap();
        save(&fs, "/", "named again.txt", EDIT).await;
        fs.op_rename(1, &n("folder"), 1, &n("moved folder"))
            .await
            .unwrap();
        fs.op_remove(1, &n("deleted.txt")).await.unwrap();
        fs.settle_all().unwrap();
        fs.all_closed().unwrap(); // as a lock does
        drop(fs);
        let fs = fx.open().await;
        let p = preview(&fs).unwrap();
        assert!(held(&p).is_empty(), "{:?}", held(&p));
        assert_eq!((p.changes.renamed.len(), p.changes.deleted.len()), (2, 1));
        fx.commit(&fs, by_hand).await.unwrap();
        assert_eq!(fx.has("/named again.txt").await.unwrap(), EDIT);
        assert_eq!(fx.has("/example.txt").await, None);
        assert_eq!(fx.has("/deleted.txt").await, None);
        assert_eq!(
            fx.has("/moved folder/inside.txt").await.unwrap(),
            b"inside the folder"
        );
        assert!(fs.st.lock().unwrap().ov.notes().is_empty());
    }
}

/// What is made in a held folder waits with it, and nothing from the vault can get lost in it.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_folder_holds_what_is_in_it() {
    let mut fx = Fx::new(&[("/a.txt", b"a"), ("/b.txt", b"b")]).await;
    let fs = fx.open().await;
    let dir = fs.op_mkdir(1, &n("new")).await.unwrap().0;
    save(&fs, "/new", "in.txt", b"in").await;
    let key = fs.st.lock().unwrap().canon(dir);
    let hold = |on: bool| {
        let mut st = fs.st.lock().unwrap();
        match on {
            true => st.ov.set_incomplete(key, HELD_UPGRADE.into()).unwrap(),
            false => st.ov.clear_incomplete(key).unwrap(),
        }
    };
    hold(true);
    // Not into it: until it is made, the file would be nowhere.
    let r = fs.op_rename(1, &n("a.txt"), dir, &n("a.txt")).await;
    assert!(matches!(r, Err(nfsstat3::NFS3ERR_ACCES)), "{r:?}");
    let other = fs.op_mkdir(1, &n("other")).await.unwrap().0;
    fs.op_rename(1, &n("b.txt"), other, &n("b.txt"))
        .await
        .unwrap();
    let r = fs.op_rename(1, &n("other"), dir, &n("other")).await;
    assert!(matches!(r, Err(nfsstat3::NFS3ERR_ACCES)), "{r:?}");
    // One that was put there before is not lost: it stays where the vault has it.
    hold(false);
    fs.op_rename(1, &n("a.txt"), dir, &n("a.txt"))
        .await
        .unwrap();
    hold(true);
    let p = preview(&fs).unwrap();
    assert_eq!(held(&p), [("/new", HELD_UPGRADE)]);
    fx.commit(&fs, false).await.unwrap();
    assert_eq!(fx.has("/a.txt").await.unwrap(), b"a");
    assert_eq!(fx.has("/other/b.txt").await.unwrap(), b"b");
    assert_eq!(fx.has("/new/in.txt").await, None);
    fs.keep_incomplete("/new").unwrap();
    fx.commit(&fs, false).await.unwrap();
    assert_eq!(fx.has("/new/in.txt").await.unwrap(), b"in");
    assert_eq!(fx.has("/new/a.txt").await.unwrap(), b"a");
    assert_eq!(fx.has("/a.txt").await, None);
}

// ---------------------------------------------------------------- R2: edits that were cut off

#[derive(Clone, Copy, Debug, PartialEq)]
enum Loss {
    Nothing,
    Missing,
    Shorter,
    Zero,
}

/// 7 stored bytes, a 21-byte edit, and LockTight or the Mac stops. Whatever is left of the edit,
/// the 7 bytes stay, and what is left stays on this Mac.
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_that_was_cut_off_is_never_published() {
    for settled in [true, false] {
        for restarted in [true, false] {
            for loss in [Loss::Nothing, Loss::Missing, Loss::Shorter, Loss::Zero] {
                let case = format!("settled {settled}, restarted {restarted}, {loss:?}");
                let mut fx = Fx::new(&[("/a.txt", b"seven b"), ("/b.txt", b"other")]).await;
                let fs = fx.open().await;
                let id = write(&fs, "/", "a.txt", EDIT).await;
                if settled {
                    fs.op_commit(id).await.unwrap();
                }
                fs.st.lock().unwrap().ov.flush().unwrap();
                drop(fs);
                let stage = fx.v.dir().join("stage");
                let data = stage.join("data").join(fx.number("/a.txt").to_string());
                assert_eq!(std::fs::read(&data).unwrap(), EDIT);
                match loss {
                    Loss::Nothing => {}
                    Loss::Missing => std::fs::remove_file(&data).unwrap(),
                    Loss::Shorter => std::fs::write(&data, &EDIT[..9]).unwrap(),
                    Loss::Zero => std::fs::write(&data, b"").unwrap(),
                }
                let left = std::fs::read(&data).ok();
                if restarted {
                    // As if the Mac had started again since.
                    rusqlite::Connection::open(stage.join("stage.db"))
                        .unwrap()
                        .execute("UPDATE boot SET id = 'before'", [])
                        .unwrap();
                }
                for by_hand in [true, false] {
                    let fs = fx.open().await;
                    if settled && loss == Loss::Nothing {
                        assert!(held(&preview(&fs).unwrap()).is_empty(), "{case}");
                        continue;
                    }
                    assert_eq!(held(&preview(&fs).unwrap()).len(), 1, "{case}");
                    fx.commit(&fs, by_hand).await.unwrap();
                    assert_eq!(fx.has("/a.txt").await.unwrap(), b"seven b", "{case}");
                    assert_eq!(std::fs::read(&data).ok(), left, "{case}");
                }
            }
        }
    }
}

/// An empty file that someone meant to save goes up, also after a stop. Whether someone did is
/// not for a scheduled upload to say.
#[tokio::test(flavor = "multi_thread")]
async fn an_empty_file_that_was_saved_on_purpose_is_published() {
    for by_hand in [true, false] {
        for stop in [true, false] {
            let mut fx = Fx::new(&[("/a.txt", b"seven b"), ("/c.txt", b"seven c")]).await;
            let mut fs = fx.open().await;
            save(&fs, "/", "a.txt", b"").await;
            // Written, and then emptied again.
            save(&fs, "/", "c.txt", EDIT).await;
            save(&fs, "/", "c.txt", b"").await;
            // One that is new replaces nothing.
            save(&fs, "/", "new.txt", b"").await;
            if stop {
                drop(fs);
                fs = fx.open().await;
            }
            assert!(held(&preview(&fs).unwrap()).is_empty());
            let r = fx.commit(&fs, by_hand).await.unwrap();
            assert_eq!(fx.has("/new.txt").await.unwrap(), b"");
            if by_hand {
                assert_eq!(fx.has("/a.txt").await.unwrap(), b"");
                assert_eq!(fx.has("/c.txt").await.unwrap(), b"");
            } else {
                assert_eq!(fx.has("/a.txt").await.unwrap(), b"seven b");
                assert_eq!(fx.has("/c.txt").await.unwrap(), b"seven c");
                let why: Vec<&str> = r.waiting.iter().map(|w| w.reason.as_str()).collect();
                assert_eq!(why, [WAITS_EMPTY; 2]);
            }
        }
    }
}

/// Settling and writing at the same time: what is called safe is exactly as long as its record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_during_a_sync_is_not_called_safe() {
    let mut fx = Fx::new(&[]).await;
    let fs = fx.open().await;
    let id = save(&fs, "/", "log", b"").await;
    let writer = {
        let fs = fs.clone();
        tokio::spawn(async move {
            for i in 0..3000u64 {
                fs.op_write(id, i * 4, b"line").await.unwrap();
            }
        })
    };
    let key = fs.st.lock().unwrap().canon(id);
    while !writer.is_finished() {
        fs.settle(&[key]).unwrap();
        let _still = fs.hold_writes();
        let st = fs.st.lock().unwrap();
        if !st.ov.unsynced().contains(&key) {
            let on_disk = std::fs::metadata(st.ov.data_path(key)).unwrap().len();
            assert_eq!(on_disk, st.ov.get(key).unwrap().size);
        }
    }
    writer.await.unwrap();
}

// ------------------------------------------------------- R6: one approval belongs to one preview

/// Two previews that read the same (one name, one size) are two previews.
#[tokio::test(flavor = "multi_thread")]
async fn an_older_preview_cannot_be_approved() {
    let mut fx = Fx::new(&[("/kept.txt", b"kept")]).await;
    let shown = locktight_mount::approval::Preview::default();
    let mut previews = Vec::new();
    for (dir, data) in [("a", b"contents A"), ("b", b"contents B")] {
        let d = fx.tmp.path().join(dir);
        std::fs::create_dir(&d).unwrap();
        std::fs::write(d.join("new.txt"), data).unwrap();
        let mut plan = fx.v.plan_put(&[d.join("new.txt")], "/").unwrap();
        // The times and places differ here; the text on the screen may not.
        plan.changes.notes.clear();
        let text = plan.changes.render(200);
        previews.push((shown.show(plan), text));
    }
    let [(a, text_a), (b, text_b)] = &previews[..] else {
        unreachable!()
    };
    assert_eq!(text_a, text_b);
    let (version, before) = (fx.v.version(), fx.all().await);
    assert!(matches!(shown.approve(*a), Err(Error::Stale(_))));
    assert_eq!((fx.v.version(), fx.all().await), (version, before));
    let plan = shown.approve(*b).unwrap();
    fx.v.execute_put(plan).await.unwrap();
    assert_eq!(fx.has("/new.txt").await.unwrap(), b"contents B");
    assert!(shown.approve(*b).is_err());
}
