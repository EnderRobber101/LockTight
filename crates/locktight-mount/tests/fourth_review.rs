//! The fourth review of 2026-12-23, replayed on the mount: a refused move costs nothing (A1), an
//! edit never replaces a version of the file it was not made from (A2), automatic uploads leave a
//! save that is not finished alone (A3), a held move does not stop the rest (A10), and an approval
//! is for the bytes that were there (A13).

use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::crypto::KdfParams;
use locktight_core::error::Error;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_mount::commit::{Prepared, WAITS_OPEN, WAITS_SAVING, WAITS_UNFINISHED};
use locktight_mount::fs::MountFs;
use locktight_mount::mount::{
    CommitReport, MountOptions, build_fs, commit_staged, preview, preview_for, refresh,
};
use locktight_mount::stage::HELD_UPGRADE;
use nfsserve::nfs::{filename3, nfsstat3, sattr3, set_size3};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
        open_files(&fs, &[]);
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

    async fn there(&mut self, path: &str) -> bool {
        let cat = self.v.catalog_copy().unwrap();
        cat.resolve(path).unwrap().is_some()
    }

    async fn has(&mut self, path: &str) -> Option<Vec<u8>> {
        self.v.read_to_memory(path).await.ok()
    }
}

/// What macOS says when it is asked which files on the mount are open for writing.
fn open_files(fs: &MountFs, ids: &[u64]) {
    let l: HashMap<u64, String> = ids.iter().map(|i| (*i, "Pages".to_string())).collect();
    fs.ask_about_writers(Arc::new(move || Ok(l.clone())));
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

/// Every staged file and row, to compare before and after something that must change nothing.
fn staged(fs: &MountFs) -> Vec<(u64, String, Option<Vec<u8>>)> {
    let st = fs.st.lock().unwrap();
    let mut l: Vec<_> = st
        .ov
        .rows()
        .map(|r| {
            let mut plain = r.clone();
            plain.version = 0;
            (
                r.key,
                format!("{plain:?}"),
                std::fs::read(st.ov.data_path(r.key)).ok(),
            )
        })
        .collect();
    l.sort();
    l
}

fn hold(fs: &MountFs, id: u64, on: bool) {
    let mut st = fs.st.lock().unwrap();
    let key = st.canon(id);
    match on {
        true => st.ov.set_incomplete(key, HELD_UPGRADE.into()).unwrap(),
        false => st.ov.clear_incomplete(key).unwrap(),
    }
}

fn paths(l: &[locktight_core::preflight::FileChange]) -> Vec<&str> {
    l.iter().map(|f| f.path.as_str()).collect()
}

// ------------------------------------------------------------------- A1: a move that is refused

/// Moving a vault file or folder onto something in a held folder is refused, and both stay
/// exactly as they were: at once, after a restart and after the next upload.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_move_changes_nothing() {
    for folder in [false, true] {
        let mut fx = Fx::new(&[("/a.txt", b"stored a"), ("/dir/in.txt", b"stored in")]).await;
        let mut fs = fx.open().await;
        let held_dir = fs.op_mkdir(1, &n("held")).await.unwrap().0;
        save(&fs, "/held", "draft", b"nineteen bytes here").await;
        fs.op_mkdir(held_dir, &n("sub")).await.unwrap();
        fs.settle_all().unwrap();
        hold(&fs, held_dir, true);
        let before = staged(&fs);
        let (from, to) = if folder {
            ("dir", "sub")
        } else {
            ("a.txt", "draft")
        };
        let r = fs.op_rename(1, &n(from), held_dir, &n(to)).await;
        assert!(matches!(r, Err(nfsstat3::NFS3ERR_ACCES)), "{r:?}");
        assert_eq!(staged(&fs), before);
        assert_eq!(
            read(&fs, "/held/draft").await.unwrap(),
            b"nineteen bytes here"
        );
        drop(fs);
        fs = fx.open().await;
        assert_eq!(staged(&fs), before);
        fx.commit(&fs, false).await.unwrap();
        assert_eq!(staged(&fs), before);
        assert_eq!(fx.has("/a.txt").await.unwrap(), b"stored a");
        assert_eq!(fx.has("/dir/in.txt").await.unwrap(), b"stored in");
    }
}

/// When a move cannot be written down, neither of the two files changes.
#[tokio::test(flavor = "multi_thread")]
async fn a_move_that_cannot_be_saved_changes_nothing() {
    for onto_a_vault_file in [false, true] {
        let mut fx = Fx::new(&[("/b.txt", b"stored b")]).await;
        let mut fs = fx.open().await;
        save(&fs, "/", "tmp", b"new contents").await;
        let dst = if onto_a_vault_file { "b.txt" } else { "draft" };
        save(&fs, "/", dst, b"unsent draft").await;
        fs.settle_all().unwrap();
        let before = staged(&fs);
        let db = rusqlite::Connection::open(fx.v.dir().join("stage/stage.db")).unwrap();
        db.execute_batch(&format!(
            "CREATE TRIGGER no BEFORE INSERT ON rows WHEN NEW.name = '{dst}' AND NEW.deleted = 0
             BEGIN SELECT RAISE(ABORT, 'disk full'); END"
        ))
        .unwrap();
        fs.op_rename(1, &n("tmp"), 1, &n(dst)).await.unwrap_err();
        assert_eq!(staged(&fs), before);
        assert_eq!(read(&fs, "/tmp").await.unwrap(), b"new contents");
        assert_eq!(read(&fs, dst).await.unwrap(), b"unsent draft");
        db.execute_batch("DROP TRIGGER no").unwrap();
        drop(fs);
        fs = fx.open().await;
        assert_eq!(staged(&fs), before);
        fs.op_rename(1, &n("tmp"), 1, &n(dst)).await.unwrap();
        assert_eq!(read(&fs, dst).await.unwrap(), b"new contents");
        assert!(read(&fs, "/tmp").await.is_err());
    }
}

// ------------------------------------------------------ A2: a newer version of the same file

/// The review's sequence, and its neighbours: an edit waits, and the vault gets another version of
/// the file. Neither a scheduled upload nor a preview from before replaces it.
#[tokio::test(flavor = "multi_thread")]
async fn a_waiting_edit_never_replaces_a_newer_version() {
    for newer in [&b"fourteen bytes"[..], b"seven n"] {
        for how in ["put", "delete and put", "put twice"] {
            let case = format!("{how}, {} bytes", newer.len());
            let mut fx = Fx::new(&[("/a.txt", b"stored first")]).await;
            let mut fs = fx.open().await;
            save(&fs, "/", "a.txt", b"seven e").await;
            fs.settle_all().unwrap();
            let old = preview(&fs).unwrap();
            assert_eq!(old.changes.overwritten.len(), 1, "{case}");
            drop(fs);
            if how == "delete and put" {
                let plan = fx.v.plan_rm(&["/a.txt".into()], false).unwrap();
                fx.v.execute_rm(plan).await.unwrap();
            }
            if how == "put twice" {
                fx.put("/a.txt", b"stored second").await;
            }
            fx.put("/a.txt", newer).await;
            fs = fx.open().await;
            let work = fx.tmp.path().join("work");
            let e = commit_staged(&mut fx.v, fs.clone(), work, Some(old.token), None).await;
            assert!(matches!(e, Err(Error::Stale(_))), "{case}: {e:?}");
            for _ in 0..2 {
                let p = preview(&fs).unwrap();
                assert_eq!(held(&p).len(), 1, "{case}: {:?}", p.changes);
                assert!(p.changes.overwritten.is_empty(), "{case}");
                fx.commit(&fs, false).await.unwrap();
                fx.commit(&fs, true).await.unwrap();
                assert_eq!(fx.has("/a.txt").await.unwrap(), newer, "{case}");
                assert_eq!(read(&fs, "/a.txt").await.unwrap(), b"seven e", "{case}");
                drop(fs);
                fs = fx.open().await;
            }
            // Only when the person says so.
            fs.keep_incomplete("/a.txt").unwrap();
            let p = preview(&fs).unwrap();
            assert!(held(&p).is_empty(), "{case}: {:?}", held(&p));
            assert_eq!(p.changes.overwritten.len(), 1, "{case}");
            fx.commit(&fs, true).await.unwrap();
            assert_eq!(fx.has("/a.txt").await.unwrap(), b"seven e", "{case}");
        }
    }
}

/// A new file whose name the vault got too in the meantime waits as well, and so does a move to
/// such a name. The choice is for the version that was there: a later one is asked about again.
#[tokio::test(flavor = "multi_thread")]
async fn a_name_that_was_taken_meanwhile_is_not_replaced() {
    let mut fx = Fx::new(&[("/a.txt", b"stored a"), ("/dir/x", b"x")]).await;
    let fs = fx.open().await;
    save(&fs, "/", "new.txt", b"mine").await;
    save(&fs, "/dir", "in.txt", b"mine in").await;
    fs.op_rename(1, &n("a.txt"), 1, &n("b.txt")).await.unwrap();
    // A renamed folder does not hide it.
    fs.op_rename(1, &n("dir"), 1, &n("dir2")).await.unwrap();
    fs.settle_all().unwrap();
    drop(fs);
    fx.put("/new.txt", b"theirs").await;
    fx.put("/b.txt", b"their b").await;
    fx.put("/dir/in.txt", b"their in").await;
    let fs = fx.open().await;
    save(&fs, "/", "other.txt", b"other").await;
    fs.settle_all().unwrap();
    let p = preview(&fs).unwrap();
    let l: Vec<&str> = held(&p).iter().map(|h| h.0).collect();
    assert_eq!(l, ["/b.txt", "/dir2/in.txt", "/new.txt"]);
    fx.commit(&fs, true).await.unwrap();
    for (path, data) in [
        ("/new.txt", &b"theirs"[..]),
        ("/b.txt", b"their b"),
        ("/dir2/in.txt", b"their in"),
        ("/a.txt", b"stored a"),
        ("/other.txt", b"other"),
        ("/dir2/x", b"x"),
    ] {
        assert_eq!(fx.has(path).await.as_deref(), Some(data), "{path}");
    }
    assert_eq!(read(&fs, "/new.txt").await.unwrap(), b"mine");
    assert_eq!(read(&fs, "/b.txt").await.unwrap(), b"stored a");
    // Another version after the choice was made.
    fs.keep_incomplete("/new.txt").unwrap();
    assert_eq!(held(&preview(&fs).unwrap()).len(), 2);
    drop(fs);
    fx.put("/new.txt", b"theirs, again").await;
    let fs = fx.open().await;
    assert_eq!(held(&preview(&fs).unwrap()).len(), 3);
    // Another name settles it, and so does throwing the own version away.
    fs.op_rename(1, &n("new.txt"), 1, &n("mine.txt"))
        .await
        .unwrap();
    assert_eq!(read(&fs, "/new.txt").await.unwrap(), b"theirs, again");
    fs.discard(Some("/dir2/in.txt")).unwrap();
    // The move, with what is in its way.
    fs.keep_incomplete("/b.txt").unwrap();
    assert!(held(&preview(&fs).unwrap()).is_empty());
    fx.commit(&fs, true).await.unwrap();
    for (path, data) in [
        ("/new.txt", &b"theirs, again"[..]),
        ("/mine.txt", b"mine"),
        ("/b.txt", b"stored a"),
        ("/dir2/in.txt", b"their in"),
    ] {
        assert_eq!(fx.has(path).await.as_deref(), Some(data), "{path}");
    }
    assert_eq!(fx.has("/a.txt").await, None);
}

/// Saving a held file again, in place or through a temporary file, is no answer to the question.
#[tokio::test(flavor = "multi_thread")]
async fn saving_again_does_not_settle_a_conflict() {
    for in_place in [true, false] {
        let mut fx = Fx::new(&[("/a.txt", b"stored first")]).await;
        let fs = fx.open().await;
        save(&fs, "/", "a.txt", b"mine").await;
        fs.settle_all().unwrap();
        drop(fs);
        fx.put("/a.txt", b"theirs").await;
        let fs = fx.open().await;
        assert_eq!(held(&preview(&fs).unwrap()).len(), 1);
        if in_place {
            save(&fs, "/", "a.txt", b"mine, again").await;
        } else {
            save(&fs, "/", ".tmp", b"mine, again").await;
            fs.op_rename(1, &n(".tmp"), 1, &n("a.txt")).await.unwrap();
        }
        fs.settle_all().unwrap();
        assert_eq!(held(&preview(&fs).unwrap()).len(), 1, "{in_place}");
        fx.commit(&fs, true).await.unwrap();
        assert_eq!(fx.has("/a.txt").await.unwrap(), b"theirs");
        assert_eq!(read(&fs, "/a.txt").await.unwrap(), b"mine, again");
        // Deleting it in Finder shows the vault's version again.
        fs.op_remove(1, &n("a.txt")).await.unwrap();
        assert_eq!(read(&fs, "/a.txt").await.unwrap(), b"theirs");
    }
}

/// An edit goes with its file when that got another place, and an ordinary save through a
/// temporary file is no conflict.
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_of_the_same_version_still_goes_up() {
    let mut fx = Fx::new(&[("/dir/a.txt", b"stored a"), ("/b.txt", b"stored b")]).await;
    let fs = fx.open().await;
    save(&fs, "/dir", "a.txt", b"edit a").await;
    save(&fs, "/", ".tmp", b"edit b").await;
    fs.op_rename(1, &n(".tmp"), 1, &n("b.txt")).await.unwrap();
    fs.settle_all().unwrap();
    drop(fs);
    fx.v.mv("/dir", "/moved").await.unwrap();
    // Deleted and brought back: the same version as before.
    let plan = fx.v.plan_rm(&["/b.txt".into()], false).unwrap();
    fx.v.execute_rm(plan).await.unwrap();
    fx.v.undelete("/b.txt").await.unwrap();
    let fs = fx.open().await;
    assert!(held(&preview(&fs).unwrap()).is_empty());
    fx.commit(&fs, true).await.unwrap();
    assert_eq!(fx.has("/moved/a.txt").await.unwrap(), b"edit a");
    assert_eq!(fx.has("/b.txt").await.unwrap(), b"edit b");
}

// ------------------------------------------------------------- A3: a save that is not finished

/// The review's sequence: an app has emptied a file to write it again when the scheduled upload
/// starts.
#[tokio::test(flavor = "multi_thread")]
async fn a_scheduled_upload_never_empties_a_file() {
    let mut fx = Fx::new(&[("/a.txt", b"fourteen bytes")]).await;
    let fs = fx.open().await;
    let id = write(&fs, "/", "a.txt", b"").await;
    open_files(&fs, &[id]);
    fx.commit(&fs, false).await.unwrap();
    assert_eq!(fx.has("/a.txt").await.unwrap(), b"fourteen bytes");
    // Also when the app closed it like that, and it stays so for a while.
    open_files(&fs, &[]);
    fs.settle_all().unwrap();
    fx.commit(&fs, false).await.unwrap();
    assert_eq!(fx.has("/a.txt").await.unwrap(), b"fourteen bytes");
    // The app goes on, and stops in the middle.
    open_files(&fs, &[id]);
    fs.op_write(id, 0, b"first half").await.unwrap();
    for settled in [false, true] {
        if settled {
            fs.settle_all().unwrap();
        }
        fx.commit(&fs, false).await.unwrap();
        assert_eq!(fx.has("/a.txt").await.unwrap(), b"fourteen bytes");
    }
}

fn waits(r: CommitReport) -> Vec<(String, String)> {
    let l = r.waiting.into_iter().map(|w| (w.path, w.reason));
    l.collect()
}

/// Stopped at every step of a save: a scheduled upload takes the file only when the app has closed
/// it and nothing was written for a while. The same through a temporary file, and after a restart.
#[tokio::test(flavor = "multi_thread")]
async fn a_scheduled_upload_waits_for_the_end_of_a_save() {
    for through_a_temporary_file in [false, true] {
        for restart in [false, true] {
            let case = format!("{through_a_temporary_file} {restart}");
            let mut fx = Fx::new(&[("/a.txt", b"fourteen bytes")]).await;
            let mut fs = fx.open().await;
            let name = if through_a_temporary_file {
                ".tmp"
            } else {
                "a.txt"
            };
            let id = write(&fs, "/", name, b"one, ").await;
            if through_a_temporary_file {
                fs.op_rename(1, &n(".tmp"), 1, &n("a.txt")).await.unwrap();
            }
            let is = |why: &str| vec![("/a.txt".to_string(), why.to_string())];
            let open = format!("Pages {WAITS_OPEN}");
            open_files(&fs, &[id]);
            assert_eq!(
                waits(fx.commit(&fs, false).await.unwrap()),
                is(WAITS_SAVING),
                "{case}"
            );
            // Everything is on the disk, and still only the app knows whether it is all.
            fs.settle_all().unwrap();
            let mut id = id;
            if restart {
                drop(fs);
                fs = fx.open().await;
                id = ino(&fs, "/a.txt").await.unwrap();
            }
            let r = fx.commit(&fs, false).await.unwrap();
            let why = if restart { WAITS_UNFINISHED } else { &open };
            assert_eq!(waits(r), is(why), "{case}");
            assert_eq!(fx.has("/a.txt").await.unwrap(), b"fourteen bytes", "{case}");
            // A person who looks at it is told.
            let p = preview(&fs).unwrap();
            assert!(
                p.changes.notes.iter().any(|n| n.contains("/a.txt")),
                "{:?}",
                p.changes.notes
            );
            // A flush says nothing about the end, however often it comes and however long ago.
            open_files(&fs, &[id]);
            for (at, part) in [(5, &b"t"[..]), (6, b"w")] {
                fs.op_write(id, at, part).await.unwrap();
                fs.op_commit(id).await.unwrap();
                let r = fx.commit(&fs, false).await.unwrap();
                assert_eq!(waits(r), is(&open), "{case}");
                assert_eq!(fx.has("/a.txt").await.unwrap(), b"fourteen bytes", "{case}");
            }
            // Closed, but a moment ago.
            fs.op_write(id, 7, b"o").await.unwrap();
            fs.op_commit(id).await.unwrap();
            open_files(&fs, &[]);
            let work = fx.tmp.path().join("work");
            let r = commit_staged(&mut fx.v, fs.clone(), work, None, Some(50)).await;
            assert_eq!(waits(r.unwrap()), is(WAITS_SAVING), "{case}");
            assert_eq!(fx.has("/a.txt").await.unwrap(), b"fourteen bytes", "{case}");
            let r = fx.commit(&fs, false).await.unwrap();
            assert!(waits(r).is_empty(), "{case}");
            assert_eq!(fx.has("/a.txt").await.unwrap(), b"one, two", "{case}");
        }
    }
}

// ----------------------------------------------------------------- A10: a held move and the rest

/// Only somebody who saw that a file was closed can say that it is finished: not a new start of
/// LockTight, and not macOS when it gives no answer. The person can always say it.
#[tokio::test(flavor = "multi_thread")]
async fn a_save_that_nobody_saw_end_waits_for_the_person() {
    let mut fx = Fx::new(&[("/a.txt", b"fourteen bytes")]).await;
    let mut fs = fx.open().await;
    let id = write(&fs, "/", "a.txt", b"part one").await;
    fs.op_commit(id).await.unwrap();
    fs.ask_about_writers(Arc::new(|| Err(std::io::ErrorKind::TimedOut.into())));
    for restarted in [false, true] {
        if restarted {
            drop(fs);
            fs = fx.open().await; // now macOS answers, but the app may have ended meanwhile
        }
        fs.note_closed().unwrap();
        let r = fx.commit(&fs, false).await.unwrap();
        assert_eq!(waits(r)[0].1, WAITS_UNFINISHED);
        assert_eq!(fx.has("/a.txt").await.unwrap(), b"fourteen bytes");
    }
    let notes = preview(&fs).unwrap().changes.notes;
    assert!(notes.iter().any(|n| n.contains("/a.txt")), "{notes:?}");
    fx.commit(&fs, true).await.unwrap();
    assert_eq!(fx.has("/a.txt").await.unwrap(), b"part one");

    // Closed before LockTight stops: that is remembered.
    let id = write(&fs, "/", "a.txt", b"part one and two").await;
    open_files(&fs, &[id]);
    fs.note_closed().unwrap();
    open_files(&fs, &[]);
    fs.note_closed().unwrap();
    drop(fs);
    let fs = fx.open().await;
    fs.ask_about_writers(Arc::new(|| Err(std::io::ErrorKind::TimedOut.into())));
    let r = fx.commit(&fs, false).await.unwrap();
    assert!(waits(r).is_empty());
    assert_eq!(fx.has("/a.txt").await.unwrap(), b"part one and two");

    // A write after macOS was asked, and before the answer is used, counts.
    let id = write(&fs, "/", "a.txt", b"next").await;
    let writer = Arc::downgrade(&fs);
    fs.ask_about_writers(Arc::new(move || {
        let fs = writer.upgrade().unwrap();
        futures::executor::block_on(fs.op_write(id, 4, b" one")).unwrap();
        Ok(HashMap::new())
    }));
    fs.note_closed().unwrap();
    fs.settle_all().unwrap();
    fs.ask_about_writers(Arc::new(|| Err(std::io::ErrorKind::TimedOut.into())));
    let r = fx.commit(&fs, false).await.unwrap();
    assert_eq!(waits(r)[0].1, WAITS_UNFINISHED);
    // A volume that macOS let go of has no open files.
    fs.all_closed().unwrap();
    let r = fx.commit(&fs, false).await.unwrap();
    assert!(waits(r).is_empty());
    assert_eq!(fx.has("/a.txt").await.unwrap(), b"next one");
}

/// The regular check and the preview of an upload can ask at the same time. macOS is asked for one
/// after the other, and neither may take "somebody else is asking" for "macOS does not know".
#[tokio::test(flavor = "multi_thread")]
async fn two_that_ask_at_the_same_time_both_get_an_answer() {
    let mut fx = Fx::new(&[("/a.txt", b"fourteen bytes")]).await;
    let fs = fx.open().await;
    let id = write(&fs, "/", "a.txt", b"part one").await;
    fs.settle_all().unwrap();
    fs.st.lock().unwrap().ov.pretend_quiet();
    let (busy, asked) = (AtomicBool::new(false), Arc::new(AtomicUsize::new(0)));
    let (begun, begins) = std::sync::mpsc::channel();
    let count = asked.clone();
    fs.ask_about_writers(Arc::new(move || {
        if busy.swap(true, Ordering::SeqCst) {
            return Err(std::io::ErrorKind::TimedOut.into()); // as the real one does
        }
        count.fetch_add(1, Ordering::SeqCst);
        begun.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        busy.store(false, Ordering::SeqCst);
        Ok(HashMap::from([(id, "Pages".to_string())]))
    }));
    let open = format!("Pages {WAITS_OPEN}");
    for preview_first in [false, true] {
        asked.store(0, Ordering::SeqCst);
        let ask = |a_preview: bool| {
            let fs = fs.clone();
            std::thread::spawn(move || match a_preview {
                true => preview_for(&fs, true).unwrap().waiting,
                false => fs.note_closed().map(|()| Vec::new()).unwrap(),
            })
        };
        let first = ask(preview_first);
        begins.recv().unwrap();
        let second = ask(!preview_first);
        let (a, b) = (first.join().unwrap(), second.join().unwrap());
        let seen: Vec<String> = a.into_iter().chain(b).map(|w| w.reason).collect();
        assert_eq!(
            seen,
            [open.as_str()],
            "the preview came first: {preview_first}"
        );
        // Each has asked for itself: an answer from before its question is too old.
        assert_eq!(asked.load(Ordering::SeqCst), 2);
        assert_eq!(fs.st.lock().unwrap().open_in.len(), 1);
        while begins.try_recv().is_ok() {}
    }
}

// ------------------------------------------------- A2: what a deleted folder would take along

/// Delete everything below `path` the way Finder does: what is in a folder before the folder.
async fn delete_all(fs: &MountFs, path: &str) {
    let id = ino(fs, path).await.unwrap();
    let names: Vec<String> = {
        let st = fs.st.lock().unwrap();
        let l = st.children(st.canon(id));
        l.iter().map(|v| v.name().to_string()).collect()
    };
    for name in names {
        let at = format!("{path}/{name}");
        let id = ino(fs, &at).await.unwrap();
        let dir = fs.op_getattr(id).await.unwrap().ftype;
        if matches!(dir, nfsserve::nfs::ftype3::NF3DIR) {
            Box::pin(delete_all(fs, &at)).await;
        } else {
            let up = ino(fs, path).await.unwrap();
            fs.op_remove(up, &n(&name)).await.unwrap();
        }
    }
    let (up, name) = path.rsplit_once('/').unwrap();
    fs.op_remove(ino(fs, up).await.unwrap(), &n(name))
        .await
        .unwrap();
}

/// A folder was deleted in Finder and LockTight was locked. Then the vault got something in it.
#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_folder_never_takes_along_what_came_later() {
    const LATER: &[u8] = b"completely new file";
    // Where the new file goes, and which folders are there after that.
    let cases: [(Option<&str>, &[&str], &[&str]); 5] = [
        (None, &[], &["/inbox", "/inbox/old", "/inbox/old/deep"]),
        (
            Some("/inbox/later.txt"),
            &["/inbox"],
            &["/inbox/old", "/inbox/old/deep"],
        ),
        (
            Some("/inbox/old/deep/er/later.txt"),
            &[
                "/inbox",
                "/inbox/old",
                "/inbox/old/deep",
                "/inbox/old/deep/er",
            ],
            &[],
        ),
        // Another version of a file that was deleted with the folder.
        (Some("/inbox/a.txt"), &["/inbox"], &["/inbox/old"]),
        (Some("/elsewhere.txt"), &[], &["/inbox"]),
    ];
    for by_hand in [false, true] {
        for reopen in [false, true] {
            for (later, stay, go) in cases {
                let case = format!("{by_hand} {reopen} {later:?}");
                let mut fx = Fx::new(&[
                    ("/inbox/a.txt", b"old item"),
                    ("/inbox/old/b.txt", b"old item"),
                    ("/inbox/old/deep/c.txt", b"old item"),
                    ("/keep.txt", b"kept"),
                ])
                .await;
                let mut open = Some(fx.open().await);
                delete_all(open.as_ref().unwrap(), "/inbox").await;
                if reopen {
                    open = None;
                }
                if let Some(p) = later {
                    fx.put(p, LATER).await;
                }
                let fs = match open {
                    Some(fs) => {
                        refresh(&mut fx.v, &fs, true).await.unwrap();
                        fs
                    }
                    None => fx.open().await,
                };
                let p = preview(&fs).unwrap();
                let gone = |p: &Prepared, path: &str| {
                    p.changes.deleted.iter().any(|f| f.path == path)
                        || p.changes.dirs_deleted.iter().any(|d| d == path)
                };
                for path in later.iter().chain(stay) {
                    assert!(!gone(&p, path), "{case}: {path}");
                }
                for path in go {
                    assert!(gone(&p, path), "{case}: {path}");
                }
                let notes = fs.st.lock().unwrap().ov.notes().to_vec();
                assert_eq!(notes.len(), !stay.is_empty() as usize, "{case}: {notes:?}");
                if let Some(l) = later.filter(|_| !stay.is_empty()) {
                    assert!(notes[0].contains("/inbox was not deleted"), "{notes:?}");
                    assert!(
                        notes[0].contains(l.split("/er/").next().unwrap()),
                        "{notes:?}"
                    );
                    // Finder shows it.
                    assert_eq!(read(&fs, l).await.unwrap(), LATER, "{case}");
                }
                fx.commit(&fs, by_hand).await.unwrap();
                if let Some(p) = later {
                    assert_eq!(fx.has(p).await.unwrap(), LATER, "{case}");
                }
                for path in go
                    .iter()
                    .chain(&["/inbox/old/b.txt", "/inbox/old/deep/c.txt"])
                {
                    assert!(!fx.there(path).await, "{case}: {path}");
                }
                for path in stay {
                    assert!(fx.there(path).await, "{case}: {path}");
                }
                assert_eq!(fx.has("/keep.txt").await.unwrap(), b"kept");
                // Now that it was seen, it can be deleted.
                if !stay.is_empty() {
                    delete_all(&fs, "/inbox").await;
                    fx.commit(&fs, by_hand).await.unwrap();
                    assert!(!fx.there("/inbox").await, "{case}");
                }
            }
        }
    }
}

/// The same when the folder made way for a new one, or for a file, with its name.
#[tokio::test(flavor = "multi_thread")]
async fn a_folder_that_was_replaced_keeps_what_came_later() {
    for with_a_file in [false, true] {
        let mut fx = Fx::new(&[("/inbox/a.txt", b"old item")]).await;
        let fs = fx.open().await;
        delete_all(&fs, "/inbox").await;
        if with_a_file {
            save(&fs, "/", "inbox", b"a file now").await;
        } else {
            fs.op_mkdir(1, &n("inbox")).await.unwrap();
            save(&fs, "/inbox", "mine.txt", b"mine").await;
        }
        fx.put("/inbox/later.txt", b"new").await;
        refresh(&mut fx.v, &fs, true).await.unwrap();
        fx.commit(&fs, false).await.unwrap();
        assert_eq!(fx.has("/inbox/later.txt").await.unwrap(), b"new");
        assert!(fx.has("/inbox/a.txt").await.is_none());
        if !with_a_file {
            assert_eq!(fx.has("/inbox/mine.txt").await.unwrap(), b"mine");
            continue;
        }
        // The person decides, about what is in the folder at that time.
        assert_eq!(held(&preview(&fs).unwrap())[0].0, "/inbox");
        fs.keep_incomplete("/inbox").unwrap();
        fx.put("/inbox/even later.txt", b"newer").await;
        refresh(&mut fx.v, &fs, true).await.unwrap();
        fx.commit(&fs, false).await.unwrap();
        assert_eq!(fx.has("/inbox/even later.txt").await.unwrap(), b"newer");
        fs.keep_incomplete("/inbox").unwrap();
        fx.commit(&fs, true).await.unwrap();
        assert_eq!(fx.has("/inbox").await.unwrap(), b"a file now");
    }
}

/// A file was moved out of a folder that was then deleted, and the move waits. The folder must not
/// go first: the vault still has the file in there.
#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_folder_waits_for_what_was_moved_out_of_it() {
    for edited in [false, true] {
        let mut fx = Fx::new(&[
            ("/box/in/f.txt", b"the only copy"),
            ("/box/g.txt", b"deleted"),
            ("/there.txt", b"in the way"),
        ])
        .await;
        let fs = fx.open().await;
        let dir = ino(&fs, "/box/in").await.unwrap();
        let to = if edited { "f.txt" } else { "later.txt" };
        fs.op_rename(dir, &n("f.txt"), 1, &n(to)).await.unwrap();
        if edited {
            let id = write(&fs, "/", "f.txt", b"half").await;
            open_files(&fs, &[id]);
        }
        delete_all(&fs, "/box").await;
        if !edited {
            fx.put("/later.txt", b"something else").await;
            refresh(&mut fx.v, &fs, true).await.unwrap();
        }
        fx.commit(&fs, false).await.unwrap();
        assert_eq!(fx.has("/box/in/f.txt").await.unwrap(), b"the only copy");
        assert!(fx.has("/box/g.txt").await.is_none());
        // Then all of it.
        open_files(&fs, &[]);
        if !edited {
            fs.keep_incomplete("/later.txt").unwrap();
        }
        fx.commit(&fs, true).await.unwrap();
        let now: &[u8] = if edited { b"half" } else { b"the only copy" };
        assert_eq!(fx.has(&format!("/{to}")).await.unwrap(), now);
        assert!(!fx.there("/box").await);
    }
}

/// A file was edited and moved over another one, and LockTight stopped in the middle. What has
/// nothing to do with it goes up, and both originals stay until the person decides.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_move_does_not_stop_the_rest() {
    for keep in [true, false] {
        let mut fx = Fx::new(&[("/a.txt", b"stored a"), ("/b.txt", b"stored b")]).await;
        let fs = fx.open().await;
        write(&fs, "/", "a.txt", b"edited a").await;
        fs.op_rename(1, &n("a.txt"), 1, &n("b.txt")).await.unwrap();
        fs.st.lock().unwrap().ov.flush().unwrap();
        drop(fs);
        let fs = fx.open().await;
        let p = preview(&fs).unwrap();
        assert_eq!(held(&p).len(), 1);
        assert!(p.changes.renamed.is_empty(), "{:?}", p.changes.renamed);
        assert!(paths(&p.changes.deleted).is_empty());
        save(&fs, "/", "other.txt", b"other").await;
        // Something new in the place that the held file left waits too.
        save(&fs, "/", "a.txt", b"new a").await;
        fs.settle_all().unwrap();
        fx.commit(&fs, true).await.unwrap();
        assert_eq!(fx.has("/other.txt").await.unwrap(), b"other");
        assert_eq!(fx.has("/a.txt").await.unwrap(), b"stored a");
        assert_eq!(fx.has("/b.txt").await.unwrap(), b"stored b");
        if keep {
            fs.keep_incomplete("/b.txt").unwrap();
        } else {
            fs.discard(Some("/b.txt")).unwrap();
            fs.discard(Some("/a.txt")).unwrap();
        }
        let mut fs = fs;
        for _ in 0..2 {
            drop(fs);
            fs = fx.open().await;
            let p = preview(&fs).unwrap();
            assert!(held(&p).is_empty(), "{keep}: {:?}", held(&p));
            assert_eq!(p.is_empty(), !keep);
        }
        fx.commit(&fs, true).await.unwrap();
        let (a, b) = if keep {
            (&b"new a"[..], &b"edited a"[..])
        } else {
            (&b"stored a"[..], &b"stored b"[..])
        };
        assert_eq!(fx.has("/a.txt").await.unwrap(), a);
        assert_eq!(fx.has("/b.txt").await.unwrap(), b);
    }
}

/// Two files that swapped their names, and one of them is held: neither goes, both stay whole.
#[tokio::test(flavor = "multi_thread")]
async fn a_swap_goes_as_a_whole_or_not_at_all() {
    for first in [true, false] {
        for by_hand in [true, false] {
            let case = format!("{first} {by_hand}");
            let mut fx = Fx::new(&[("/a.txt", b"stored a"), ("/b.txt", b"stored b")]).await;
            let mut fs = fx.open().await;
            let (a, b) = (
                ino(&fs, "/a.txt").await.unwrap(),
                ino(&fs, "/b.txt").await.unwrap(),
            );
            for (from, to) in [("a.txt", "x"), ("b.txt", "a.txt"), ("x", "b.txt")] {
                fs.op_rename(1, &n(from), 1, &n(to)).await.unwrap();
            }
            save(&fs, "/", "other.txt", b"other").await;
            hold(&fs, if first { a } else { b }, true);
            fs.settle_all().unwrap();
            for _ in 0..2 {
                fx.commit(&fs, by_hand).await.unwrap();
                assert_eq!(fx.has("/a.txt").await.unwrap(), b"stored a", "{case}");
                assert_eq!(fx.has("/b.txt").await.unwrap(), b"stored b", "{case}");
                assert_eq!(fx.has("/other.txt").await.unwrap(), b"other", "{case}");
                // Finder still shows the swap.
                assert_eq!(read(&fs, "/a.txt").await.unwrap(), b"stored b", "{case}");
                assert_eq!(read(&fs, "/b.txt").await.unwrap(), b"stored a", "{case}");
                drop(fs);
                fs = fx.open().await;
            }
            let (a, b) = (
                ino(&fs, "/a.txt").await.unwrap(),
                ino(&fs, "/b.txt").await.unwrap(),
            );
            hold(&fs, a, false);
            hold(&fs, b, false);
            fx.commit(&fs, by_hand).await.unwrap();
            assert_eq!(fx.has("/a.txt").await.unwrap(), b"stored b", "{case}");
            assert_eq!(fx.has("/b.txt").await.unwrap(), b"stored a", "{case}");
        }
    }
}

/// A folder moves although a file in it is held: the file goes along with its last stored version.
#[tokio::test(flavor = "multi_thread")]
async fn a_folder_moves_with_the_stored_version_of_a_held_file() {
    let mut fx = Fx::new(&[("/dir/in.txt", b"stored in"), ("/dir/b.txt", b"stored b")]).await;
    let mut fs = fx.open().await;
    let id = save(&fs, "/dir", "in.txt", b"edited in").await;
    hold(&fs, id, true);
    fs.op_rename(1, &n("dir"), 1, &n("moved")).await.unwrap();
    fs.settle_all().unwrap();
    for _ in 0..2 {
        fx.commit(&fs, true).await.unwrap();
        assert_eq!(fx.has("/moved/in.txt").await.unwrap(), b"stored in");
        assert_eq!(fx.has("/moved/b.txt").await.unwrap(), b"stored b");
        assert_eq!(fx.has("/dir/in.txt").await, None);
        assert_eq!(read(&fs, "/moved/in.txt").await.unwrap(), b"edited in");
        assert_eq!(held(&preview(&fs).unwrap()).len(), 1);
        drop(fs);
        fs = fx.open().await;
    }
    fs.keep_incomplete("/moved/in.txt").unwrap();
    fx.commit(&fs, true).await.unwrap();
    assert_eq!(fx.has("/moved/in.txt").await.unwrap(), b"edited in");
}

/// A folder was deleted and made again, and what is in the new one is held: what the vault has
/// there is not deleted.
#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_folder_is_not_deleted_for_a_held_file() {
    let mut fx = Fx::new(&[("/dir/in.txt", b"stored in"), ("/z.txt", b"stored z")]).await;
    let mut fs = fx.open().await;
    let d = ino(&fs, "/dir").await.unwrap();
    fs.op_remove(d, &n("in.txt")).await.unwrap();
    fs.op_remove(1, &n("dir")).await.unwrap();
    fs.op_mkdir(1, &n("dir")).await.unwrap();
    let id = save(&fs, "/dir", "in.txt", b"made again").await;
    hold(&fs, id, true);
    fs.op_remove(1, &n("z.txt")).await.unwrap();
    fs.settle_all().unwrap();
    for _ in 0..2 {
        fx.commit(&fs, true).await.unwrap();
        assert_eq!(fx.has("/dir/in.txt").await.unwrap(), b"stored in");
        assert_eq!(fx.has("/z.txt").await, None, "an unrelated deletion goes");
        assert_eq!(read(&fs, "/dir/in.txt").await.unwrap(), b"made again");
        drop(fs);
        fs = fx.open().await;
    }
    fs.keep_incomplete("/dir/in.txt").unwrap();
    fx.commit(&fs, true).await.unwrap();
    assert_eq!(fx.has("/dir/in.txt").await.unwrap(), b"made again");
    assert!(preview(&fs).unwrap().is_empty());
}

// --------------------------------------------------- A13: the bytes that were approved go up

/// The preview counts what is deleted: folders too, and nothing that was moved out before.
#[tokio::test(flavor = "multi_thread")]
async fn the_preview_of_a_deleted_folder_leaves_out_what_was_moved() {
    let files: [(&str, &[u8]); 3] = [
        ("/a/b/deep/keep.txt", b"keep"),
        ("/a/c/gone.txt", b"gone"),
        ("/z.txt", b"z"),
    ];
    let mut fx = Fx::new(&files).await;
    let fs = fx.open().await;
    let a = ino(&fs, "/a").await.unwrap();
    let c = ino(&fs, "/a/c").await.unwrap();
    fs.op_rename(a, &n("b"), 1, &n("b")).await.unwrap();
    fs.op_remove(c, &n("gone.txt")).await.unwrap();
    fs.op_remove(a, &n("c")).await.unwrap();
    fs.op_remove(1, &n("a")).await.unwrap();
    let p = preview(&fs).unwrap();
    assert_eq!(paths(&p.changes.deleted), ["/a/c/gone.txt"]);
    let mut dirs = p.changes.dirs_deleted.clone();
    dirs.sort();
    assert_eq!(dirs, ["/a", "/a/c"]);
    assert_eq!(p.changes.renamed.len(), 1);
    assert!(p.changes.notes.is_empty(), "{:?}", p.changes.notes);
    fx.commit(&fs, true).await.unwrap();
    assert_eq!(fx.has("/b/deep/keep.txt").await.unwrap(), b"keep");
    assert_eq!(fx.has("/a/c/gone.txt").await, None);
}

/// Something else on this Mac swaps the staged bytes for others of the same length.
#[tokio::test(flavor = "multi_thread")]
async fn an_approval_is_for_the_bytes_that_were_there() {
    for reopened in [false, true] {
        let mut fx = Fx::new(&[("/a.txt", b"stored a")]).await;
        let mut fs = fx.open().await;
        let id = save(&fs, "/", "a.txt", b"approved").await;
        let p = preview(&fs).unwrap();
        let data = {
            let st = fs.st.lock().unwrap();
            st.ov.data_path(st.canon(id))
        };
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(&data, b"replaced").unwrap();
        if reopened {
            drop(fs);
            fs = fx.open().await;
        }
        let work = fx.tmp.path().join("work");
        let e = commit_staged(&mut fx.v, fs.clone(), work, Some(p.token), None).await;
        assert!(matches!(e, Err(Error::Stale(_))), "{reopened}: {e:?}");
        // Nor does a scheduled upload take what nobody has seen.
        fx.commit(&fs, false).await.unwrap();
        assert_eq!(fx.has("/a.txt").await.unwrap(), b"stored a", "{reopened}");
        assert_eq!(held(&preview(&fs).unwrap()).len(), 1);
        fs.keep_incomplete("/a.txt").unwrap();
        fx.commit(&fs, true).await.unwrap();
        assert_eq!(fx.has("/a.txt").await.unwrap(), b"replaced");
    }
}

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let to = to.join(e.file_name());
        match e.file_type().unwrap().is_dir() {
            true => copy_dir(&e.path(), &to),
            false => drop(std::fs::copy(e.path(), to).unwrap()),
        }
    }
}

/// The power fails, or the vault's process is ended, right after the vault got an upload and before
/// this Mac noted that. The waiting files are the uploaded ones then, and no conflict.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_cut_off_at_its_very_end_is_finished() {
    let mut fx = Fx::new(&[
        ("/memo.txt", b"stored"),
        ("/old.txt", b"to be deleted"),
        ("/name.txt", b"to be renamed"),
    ])
    .await;
    let fs = fx.open().await;
    save(&fs, "/", "memo.txt", b"edited").await;
    save(&fs, "/", "new.txt", b"new here").await;
    fs.op_mkdir(1, &n("dir")).await.unwrap();
    save(&fs, "/dir", "in.txt", b"new in a new folder").await;
    fs.op_symlink(1, &n("link"), &b"memo.txt".to_vec().into())
        .await
        .unwrap();
    save(&fs, "/", "later.txt", b"first").await;
    fs.op_remove(1, &n("old.txt")).await.unwrap();
    fs.op_rename(1, &n("name.txt"), 1, &n("renamed.txt"))
        .await
        .unwrap();
    fs.settle_all().unwrap();
    let (stage, kept) = (fx.v.dir().join("stage"), fx.tmp.path().join("kept"));
    copy_dir(&stage, &kept);
    fx.commit(&fs, true).await.unwrap();
    let version = fx.v.version();
    drop(fs);
    std::fs::remove_dir_all(&stage).unwrap();
    copy_dir(&kept, &stage);

    let fs = fx.open().await;
    let p = preview(&fs).unwrap();
    assert_eq!(held(&p), []);
    assert!(p.is_empty(), "{:?}", p.changes);
    assert_eq!(fs.st.lock().unwrap().ov.notes(), [""; 0]);
    for (path, data) in [
        ("/memo.txt", "edited"),
        ("/new.txt", "new here"),
        ("/dir/in.txt", "new in a new folder"),
        ("/later.txt", "first"),
        ("/renamed.txt", "to be renamed"),
    ] {
        assert_eq!(read(&fs, path).await.unwrap(), data.as_bytes(), "{path}");
    }
    assert!(ino(&fs, "/old.txt").await.is_err());
    // Another edit is based on what the vault has now.
    save(&fs, "/", "memo.txt", b"edited again").await;
    fx.commit(&fs, true).await.unwrap();
    assert_eq!(fx.has("/memo.txt").await.unwrap(), b"edited again");
    drop(fs);

    // A file with other contents, of the same size too, is still a conflict.
    std::fs::remove_dir_all(&stage).unwrap();
    copy_dir(&kept, &stage);
    let v = fx.v.version();
    assert!(v > version);
    fx.put("/later.txt", b"other").await;
    let fs = fx.open().await;
    let p = preview(&fs).unwrap();
    let l: Vec<&str> = held(&p).into_iter().map(|h| h.0).collect();
    assert_eq!(l, ["/later.txt", "/memo.txt"]);
    assert_eq!(read(&fs, "/later.txt").await.unwrap(), b"first");
}
