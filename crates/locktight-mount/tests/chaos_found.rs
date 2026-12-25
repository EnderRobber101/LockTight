//! What the random test of the Finder folder (`chaos_mount.rs`) found on 2026-12-24, as small tests.

use locktight_core::backend::faulty::FaultyBackend;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, ObjectKind, RetryPolicy};
use locktight_core::crypto::KdfParams;
use locktight_core::error::Error;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_mount::fs::MountFs;
use locktight_mount::mount::{
    CommitReport, MountOptions, build_fs, commit_staged, preview, refresh,
};
use nfsserve::nfs::{filename3, nfsstat3, sattr3, set_size3};
use std::collections::HashMap;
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

struct Fx {
    tmp: tempfile::TempDir,
    v: Vault,
    storage: Arc<FaultyBackend>,
    words: String,
}

impl Fx {
    /// A vault of this version that holds `files` (path, contents).
    async fn new(files: &[(&str, &[u8])]) -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        let drive = tmp.path().join("drive");
        let local: DynBackend = Arc::new(LocalBackend::new(&drive));
        let storage = Arc::new(FaultyBackend::new(local, 0.0, 1));
        let (v, seed) = Vault::create(
            &Home::new(tmp.path().join("home")).unwrap(),
            BackendSpec::Local {
                path: drive.clone(),
            },
            storage.clone(),
            new_vault_id(),
            b"pass",
            Geometry::new(256 * 1024).unwrap(),
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap();
        let words = seed.to_words().to_string();
        let mut fx = Fx {
            tmp,
            v,
            storage,
            words,
        };
        fx.v.confirm_recovery_kit(&fx.words).await.unwrap();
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

/// A stored folder was deleted, and a new one got its old name. A file in there is not finished, so
/// it waits, and the two folders become one. That holds too if the old one was moved before it was
/// deleted, and for folders in it.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_folder_with_the_name_of_a_deleted_one_stays() {
    for moved_first in [false, true] {
        let mut fx = Fx::new(&[
            ("/e/x.txt", b"old"),
            ("/e/in/x.txt", b"old"),
            ("/other/y.txt", b"y"),
        ])
        .await;
        let fs = fx.open().await;
        let (mut at, mut name) = (1, "e");
        if moved_first {
            let other = ino(&fs, "/other").await.unwrap();
            fs.op_rename(1, &n("e"), other, &n("moved")).await.unwrap();
            (at, name) = (other, "moved");
        }
        let e = fs.op_lookup(at, &n(name)).await.unwrap();
        let inner = fs.op_lookup(e, &n("in")).await.unwrap();
        fs.op_remove(inner, &n("x.txt")).await.unwrap();
        fs.op_remove(e, &n("in")).await.unwrap();
        fs.op_remove(e, &n("x.txt")).await.unwrap();
        fs.op_remove(at, &n(name)).await.unwrap();

        fs.op_mkdir(1, &n("e")).await.unwrap();
        let e = ino(&fs, "/e").await.unwrap();
        fs.op_mkdir(e, &n("in")).await.unwrap();
        save(&fs, "/e", "done.txt", b"new").await;
        let id = save(&fs, "/e/in", "open.txt", b"new").await;
        open_files(&fs, &[id]);
        let r = fx.commit(&fs, false).await.unwrap();
        assert_eq!(r.waiting.len(), 1, "{:?}", r.waiting);

        for path in ["/e/done.txt", "/e/in/open.txt"] {
            let got = read(&fs, path).await;
            assert_eq!(got.expect(path), b"new", "moved first: {moved_first}");
        }
        for path in ["/e/x.txt", "/e/in/x.txt"] {
            assert!(ino(&fs, path).await.is_err(), "{path}");
        }
        open_files(&fs, &[]);
        fx.commit(&fs, true).await.unwrap();
        assert_eq!(fx.has("/e/in/open.txt").await.unwrap(), b"new");
        assert_eq!(fx.has("/e/done.txt").await.unwrap(), b"new");
        assert!(!fx.there("/e/x.txt").await && !fx.there("/e/in/x.txt").await);
        assert!(!fx.there("/other/moved").await);
        assert!(preview(&fs).unwrap().is_empty());
    }
}

impl Fx {
    /// An upload that is cut off when this Mac has the new version and storage does not.
    async fn cut_off(&mut self, fs: &Arc<MountFs>) {
        let version = self.v.version();
        self.storage.set_fail_put_kind(Some(ObjectKind::Catalog));
        assert!(self.commit(fs, true).await.is_err());
        self.storage.set_fail_put_kind(None);
        assert_eq!(self.v.version(), version + 1);
        assert!(!self.v.is_published());
    }

    /// Resume Upload, and then what still waits.
    async fn resume(&mut self, fs: &Arc<MountFs>) {
        let plan = self.v.plan_resume().await.unwrap();
        self.v.execute_resume(plan.token).await.unwrap();
        refresh(&mut self.v, fs, false).await.unwrap();
    }

    /// Another Mac adds `path`.
    async fn elsewhere(&self, path: &str, data: &[u8]) {
        let dir = self.tmp.path().join("other-mac");
        let mut v = Vault::recover(
            &Home::new(dir.clone()).unwrap(),
            BackendSpec::Local {
                path: self.tmp.path().join("drive"),
            },
            self.storage.clone(),
            &self.words,
            b"pass",
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap();
        let t = v.plan_takeover().await.unwrap();
        v.take_over_writer(t.token, true).await.unwrap();
        let f = dir.join("src");
        std::fs::write(&f, data).unwrap();
        let plan = v.plan_put_files(&[(f, path.to_string())], "test").unwrap();
        v.execute_put(plan).await.unwrap();
        v.release().await.unwrap();
    }
}

fn nothing_is_held(fs: &MountFs) {
    let p = preview(fs).unwrap();
    assert!(
        p.changes.incomplete.is_empty(),
        "{:?}",
        p.changes.incomplete
    );
    assert_eq!(fs.st.lock().unwrap().ov.notes(), [""; 0]);
}

/// Another Mac uses a name that was given to something new here too, in its other spelling (`é` as
/// one letter, or as `e` and an accent). For both Macs that is the same name.
#[tokio::test(flavor = "multi_thread")]
async fn a_name_that_another_mac_spells_in_another_way() {
    let (one, two) = ("caf\u{e9}", "cafe\u{301}");
    for (here, there) in [(one, two), (two, one)] {
        let mut fx = Fx::new(&[("/x", b"x")]).await;
        let fs = fx.open().await;
        save(&fs, "/", here, b"here").await;
        fs.op_mkdir(1, &n(&format!("{here} 2"))).await.unwrap();
        save(&fs, &format!("/{here} 2"), "a", b"a").await;
        save(&fs, &format!("/{here} 2"), "both", b"here").await;
        fx.elsewhere(&format!("/{there}"), b"there").await;
        fx.elsewhere(&format!("/{there} 2/b"), b"b").await;
        fx.elsewhere(&format!("/{there} 2/both"), b"there").await;
        let t = fx.v.plan_takeover().await.unwrap();
        fx.v.take_over_writer(t.token, true).await.unwrap();
        refresh(&mut fx.v, &fs, true).await.unwrap();

        // Nothing is replaced, and nothing is there twice.
        for by_hand in [false, true] {
            fx.commit(&fs, by_hand).await.unwrap();
            assert_eq!(fx.has(&format!("/{here}")).await.unwrap(), b"there");
            assert_eq!(fx.has(&format!("/{here} 2/both")).await.unwrap(), b"there");
            assert_eq!(fx.has(&format!("/{here} 2/a")).await.unwrap(), b"a");
            assert_eq!(fx.v.catalog().subtree(1, false).unwrap().len(), 7);
        }
        let p = preview(&fs).unwrap();
        assert_eq!(p.changes.incomplete.len(), 2, "{:?}", p.changes.incomplete);
        // In Finder there is one of each: this Mac's, until the person decides.
        for name in [here, there] {
            assert_eq!(read(&fs, &format!("/{name}")).await.unwrap(), b"here");
            assert_eq!(
                read(&fs, &format!("/{name} 2/both")).await.unwrap(),
                b"here"
            );
            assert_eq!(read(&fs, &format!("/{name} 2/b")).await.unwrap(), b"b");
        }
        assert_eq!(fs.op_readdir(1, 0, 100).await.unwrap().entries.len(), 3);

        let held: Vec<String> = p
            .changes
            .incomplete
            .iter()
            .map(|h| h.path.clone())
            .collect();
        for path in &held {
            fs.keep_incomplete(path).unwrap();
        }
        fx.commit(&fs, true).await.unwrap();
        nothing_is_held(&fs);
        assert_eq!(fx.has(&format!("/{there}")).await.unwrap(), b"here");
        assert_eq!(fx.has(&format!("/{there} 2/both")).await.unwrap(), b"here");
        assert_eq!(fx.v.catalog().subtree(1, false).unwrap().len(), 7);
    }
}

/// An upload is cut off just before storage has the new version. What the person does with those
/// files before it is resumed is about those very files: an edit is no conflict, a file that was
/// moved is not there twice, and a deleted one does not come back.
#[tokio::test(flavor = "multi_thread")]
async fn files_of_an_unfinished_upload_can_be_used() {
    for restart in [false, true] {
        let mut fx = Fx::new(&[("/stored.txt", b"one"), ("/gone.txt", b"x")]).await;
        let mut fs = fx.open().await;
        fs.op_mkdir(1, &n("d")).await.unwrap();
        for name in ["edit.txt", "move.txt", "delete.txt", "same.txt"] {
            save(&fs, "/d", name, name.as_bytes()).await;
        }
        save(&fs, "/", "stored.txt", b"two").await;
        fs.op_symlink(1, &n("link"), &b"d".to_vec().into())
            .await
            .unwrap();
        fs.op_remove(1, &n("gone.txt")).await.unwrap();
        fx.cut_off(&fs).await;
        if restart {
            drop(fs);
            fs = fx.open().await;
        }
        nothing_is_held(&fs);

        save(&fs, "/d", "edit.txt", b"edited after that").await;
        save(&fs, "/", "stored.txt", b"three").await;
        let d = ino(&fs, "/d").await.unwrap();
        fs.op_rename(d, &n("move.txt"), 1, &n("moved.txt"))
            .await
            .unwrap();
        fs.op_remove(d, &n("delete.txt")).await.unwrap();
        for part in ["before", "after"] {
            if part == "after" {
                fx.resume(&fs).await;
            }
            nothing_is_held(&fs);
            for (path, data) in [
                ("/d/edit.txt", "edited after that"),
                ("/d/same.txt", "same.txt"),
                ("/moved.txt", "move.txt"),
                ("/stored.txt", "three"),
            ] {
                assert_eq!(read(&fs, path).await.unwrap(), data.as_bytes(), "{path}");
            }
            for path in ["/d/move.txt", "/d/delete.txt", "/gone.txt"] {
                assert!(ino(&fs, path).await.is_err(), "{path} {part} it is resumed");
            }
        }
        // Only what changed after that is left to do.
        let c = preview(&fs).unwrap().changes;
        let mut l: Vec<&str> = c.overwritten.iter().map(|f| f.path.as_str()).collect();
        l.sort_unstable();
        assert_eq!(l, ["/d/edit.txt", "/moved.txt", "/stored.txt"]);
        assert_eq!((c.added.len(), c.renamed.len(), c.deleted.len()), (0, 1, 1));
        fx.commit(&fs, true).await.unwrap();
        assert_eq!(fx.has("/d/edit.txt").await.unwrap(), b"edited after that");
        assert_eq!(fx.has("/moved.txt").await.unwrap(), b"move.txt");
        assert_eq!(fx.has("/stored.txt").await.unwrap(), b"three");
        assert!(!fx.there("/d/move.txt").await && !fx.there("/d/delete.txt").await);
        assert!(fx.there("/link").await);
        assert!(preview(&fs).unwrap().is_empty());
    }
}

/// The same, but another Mac publishes a version first, so this Mac's unfinished one is dropped.
/// All of its files, folders and links are still here, and go up with the next upload.
#[tokio::test(flavor = "multi_thread")]
async fn files_of_a_dropped_upload_are_all_still_here() {
    for restart in [false, true] {
        let mut fx = Fx::new(&[("/stored.txt", b"one"), ("/name.txt", b"n")]).await;
        let mut fs = fx.open().await;
        fs.op_mkdir(1, &n("d")).await.unwrap();
        save(&fs, "/d", "new.txt", b"new").await;
        save(&fs, "/", "edit.txt", b"first").await;
        save(&fs, "/", "stored.txt", b"two").await;
        fs.op_rename(1, &n("name.txt"), 1, &n("renamed.txt"))
            .await
            .unwrap();
        fs.op_symlink(1, &n("link"), &b"d".to_vec().into())
            .await
            .unwrap();
        fx.cut_off(&fs).await;
        save(&fs, "/", "edit.txt", b"second").await;
        fx.elsewhere("/theirs.txt", b"theirs").await;
        if restart {
            drop(fs);
            fs = fx.open().await;
        } else {
            fx.v.sync_down(false).await.unwrap();
            refresh(&mut fx.v, &fs, true).await.unwrap();
        }
        assert!(fx.there("/theirs.txt").await && !fx.there("/edit.txt").await);
        for step in ["dropped", "uploaded again"] {
            if step == "uploaded again" {
                let t = fx.v.plan_takeover().await.unwrap();
                fx.v.take_over_writer(t.token, true).await.unwrap();
                refresh(&mut fx.v, &fs, true).await.unwrap();
                fx.commit(&fs, true).await.unwrap();
                assert!(preview(&fs).unwrap().is_empty());
            }
            nothing_is_held(&fs);
            for (path, data) in [
                ("/d/new.txt", "new"),
                ("/edit.txt", "second"),
                ("/stored.txt", "two"),
                ("/renamed.txt", "n"),
                ("/theirs.txt", "theirs"),
            ] {
                let got = read(&fs, path).await;
                assert_eq!(got.expect(path), data.as_bytes(), "{path} {step}");
            }
            assert!(ino(&fs, "/link").await.is_ok(), "the link, {step}");
            assert!(ino(&fs, "/name.txt").await.is_err());
        }
        assert_eq!(fx.has("/d/new.txt").await.unwrap(), b"new");
        assert_eq!(fx.has("/stored.txt").await.unwrap(), b"two");
    }
}

/// Some programs save by moving the old version into `.TemporaryItems` first, where nothing is
/// uploaded from. An upload at that moment must not cost the old version: the program may want it
/// back.
#[tokio::test(flavor = "multi_thread")]
async fn a_stored_file_among_helper_files_is_not_lost() {
    let mut fx = Fx::new(&[("/doc.pages", b"old"), ("/edited.pages", b"stored")]).await;
    let fs = fx.open().await;
    fs.op_mkdir(1, &n(".TemporaryItems")).await.unwrap();
    let t = ino(&fs, "/.TemporaryItems").await.unwrap();
    save(&fs, "/", "edited.pages", b"edited here").await;
    for name in ["doc.pages", "edited.pages"] {
        fs.op_rename(1, &n(name), t, &n(name)).await.unwrap();
    }
    fx.commit(&fs, false).await.unwrap();
    // Nothing took their places, so the vault still has them.
    assert_eq!(fx.has("/doc.pages").await.unwrap(), b"old");
    assert_eq!(fx.has("/edited.pages").await.unwrap(), b"stored");
    assert_eq!(
        read(&fs, "/.TemporaryItems/doc.pages").await.unwrap(),
        b"old"
    );
    // Saving failed: the program takes one back.
    fs.op_rename(t, &n("doc.pages"), 1, &n("doc.pages"))
        .await
        .unwrap();
    assert!(
        !preview(&fs)
            .unwrap()
            .changes
            .renamed
            .iter()
            .any(|r| r.from != r.to)
    );
    fx.commit(&fs, true).await.unwrap();
    assert_eq!(fx.has("/doc.pages").await.unwrap(), b"old");
    // The other one is saved again. The version with the edit stays on this Mac.
    save(&fs, "/", "edited.pages", b"newest").await;
    fx.commit(&fs, true).await.unwrap();
    assert_eq!(fx.has("/edited.pages").await.unwrap(), b"newest");
    assert!(!fx.there("/.TemporaryItems").await);
    assert_eq!(
        read(&fs, "/.TemporaryItems/edited.pages").await.unwrap(),
        b"edited here"
    );
    assert!(preview(&fs).unwrap().is_empty());
}

/// A file is saved while an upload runs, which gives it another number at the end. The process
/// ends right after that: the file was saved, so it is not held back. One that a program was still
/// writing is.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_saved_during_an_upload_counts_as_saved() {
    let mut fx = Fx::new(&[]).await;
    let fs = fx.open().await;
    save(&fs, "/", "a.txt", b"first").await;
    save(&fs, "/", "b.txt", b"first").await;
    let p = preview(&fs).unwrap();
    // What the upload has is the first version, and it notes that at its end.
    save(&fs, "/", "a.txt", b"second").await;
    let b = ino(&fs, "/b.txt").await.unwrap();
    fs.op_write(b, 0, b"half of").await.unwrap();
    fx.put("/a.txt", b"first").await;
    fx.put("/b.txt", b"first").await;
    let cat = fx.v.catalog_copy().unwrap();
    locktight_mount::commit::finish(&mut fs.st.lock().unwrap(), &p.covered, cat, true).unwrap();
    refresh(&mut fx.v, &fs, false).await.unwrap();
    assert_eq!(fs.st.lock().unwrap().ov.unsynced().len(), 1);
    drop(fs);
    let fs = fx.open().await;
    let held = preview(&fs).unwrap().changes.incomplete;
    let held: Vec<&str> = held.iter().map(|h| h.path.as_str()).collect();
    assert_eq!(held, ["/b.txt"]);
    assert_eq!(read(&fs, "/a.txt").await.unwrap(), b"second");
}

/// A file got another name, place or date while it was uploaded. The vault has its contents then,
/// so they are not sent a second time. Those of a file that was written to are.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_renamed_during_an_upload_is_sent_once() {
    let mut fx = Fx::new(&[("/stored.txt", b"stored"), ("/dir/x.txt", b"x")]).await;
    let fs = fx.open().await;
    let names = ["renamed", "moved", "dated", "written", "both", "same"];
    for name in names {
        save(&fs, "/", name, b"first").await;
    }
    save(&fs, "/", "stored.txt", b"edited").await;
    let p = preview(&fs).unwrap();
    // The upload runs, and the person goes on.
    let dir = ino(&fs, "/dir").await.unwrap();
    for (from, to, name) in [
        ("renamed", 1, "renamed 2"),
        ("moved", dir, "moved"),
        ("both", 1, "both 2"),
        ("stored.txt", 1, "stored 2.txt"),
    ] {
        fs.op_rename(1, &n(from), to, &n(name)).await.unwrap();
    }
    let dated = ino(&fs, "/dated").await.unwrap();
    let mode = nfsserve::nfs::sattr3 {
        mode: nfsserve::nfs::set_mode3::mode(0o600),
        ..Default::default()
    };
    fs.op_setattr(dated, mode).await.unwrap();
    save(&fs, "/", "written", b"other").await;
    let both = ino(&fs, "/both 2").await.unwrap();
    fs.op_write(both, 0, b"other").await.unwrap();
    fs.op_commit(both).await.unwrap();
    for name in names {
        fx.put(&format!("/{name}"), b"first").await;
    }
    fx.put("/stored.txt", b"edited").await;
    let cat = fx.v.catalog_copy().unwrap();
    locktight_mount::commit::finish(&mut fs.st.lock().unwrap(), &p.covered, cat, true).unwrap();
    refresh(&mut fx.v, &fs, false).await.unwrap();

    let want: [(&str, &[u8]); 7] = [
        ("/renamed 2", b"first"),
        ("/dir/moved", b"first"),
        ("/dated", b"first"),
        ("/written", b"other"),
        ("/both 2", b"other"),
        ("/same", b"first"),
        ("/stored 2.txt", b"edited"),
    ];
    let c = preview(&fs).unwrap().changes;
    let mut sent: Vec<&str> = c.overwritten.iter().map(|o| o.path.as_str()).collect();
    sent.sort();
    assert_eq!(sent, ["/both 2", "/written"], "{c:?}");
    assert_eq!((c.renamed.len(), c.added.len()), (4, 0), "{c:?}");
    for again in [false, true] {
        for (path, data) in want {
            assert_eq!(read(&fs, path).await.unwrap(), data, "{path}");
        }
        if !again {
            fx.commit(&fs, true).await.unwrap();
        }
    }
    for (path, data) in want {
        assert_eq!(fx.has(path).await.unwrap(), data, "{path}");
    }
    assert_eq!(ino(&fs, "/dated").await.unwrap(), dated);
    assert!(preview(&fs).unwrap().is_empty());
}

/// A stored folder was moved to where a stored file was, and a new folder got its old name. A file
/// in the moved one is not finished, so the move waits, and what took its old place waits with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_folder_in_the_place_of_one_that_waits_to_move_stays() {
    let mut fx = Fx::new(&[("/c/x.txt", b"stored"), ("/f", b"a file")]).await;
    let fs = fx.open().await;
    fs.op_remove(1, &n("f")).await.unwrap();
    fs.op_rename(1, &n("c"), 1, &n("f")).await.unwrap();
    let id = save(&fs, "/f", "open.txt", b"open").await;
    open_files(&fs, &[id]);
    fs.op_mkdir(1, &n("c")).await.unwrap();
    save(&fs, "/c", "new.txt", b"new").await;
    for by_hand in [false, true] {
        if by_hand {
            open_files(&fs, &[]);
        }
        fx.commit(&fs, by_hand).await.unwrap();
        for (path, data) in [
            ("/c/new.txt", "new"),
            ("/f/open.txt", "open"),
            ("/f/x.txt", "stored"),
        ] {
            let got = read(&fs, path).await;
            assert_eq!(
                got.expect(path),
                data.as_bytes(),
                "{path}, by hand: {by_hand}"
            );
        }
        assert!(ino(&fs, "/c/x.txt").await.is_err());
        assert!(ino(&fs, "/f/new.txt").await.is_err());
    }
    assert_eq!(fx.has("/c/new.txt").await.unwrap(), b"new");
    assert_eq!(fx.has("/f/open.txt").await.unwrap(), b"open");
    assert_eq!(fx.has("/f/x.txt").await.unwrap(), b"stored");
    assert!(!fx.there("/c/x.txt").await);
    assert!(preview(&fs).unwrap().is_empty());
}

/// An unfinished version is dropped for another Mac's, whose new files get the same numbers in the
/// vault. An app still has files of this Mac open. What it reads and writes is never one of the
/// other Mac's files.
#[tokio::test(flavor = "multi_thread")]
async fn an_open_file_never_becomes_another_macs() {
    for restart in [false, true] {
        let mut fx = Fx::new(&[("/stored.txt", b"stored")]).await;
        let mut fs = fx.open().await;
        for name in ["a.txt", "b.txt", "c.txt"] {
            save(&fs, "/", name, name.as_bytes()).await;
        }
        fx.cut_off(&fs).await;
        if restart {
            // The unfinished version is what macOS sees from the start.
            drop(fs);
            fs = fx.open().await;
        }
        let mut open = Vec::new();
        for name in ["a.txt", "b.txt", "c.txt", "stored.txt"] {
            open.push((name, ino(&fs, name).await.unwrap()));
        }
        fx.elsewhere("/theirs.txt", b"from the other Mac").await;
        fx.v.sync_down(false).await.unwrap();
        refresh(&mut fx.v, &fs, true).await.unwrap();

        let theirs = ino(&fs, "/theirs.txt").await.unwrap();
        for (name, id) in &open {
            assert_ne!(*id, theirs, "{name}");
            let got = fs.op_read(*id, 0, 100).await.unwrap().0;
            let want = if *name == "stored.txt" {
                "stored"
            } else {
                name
            };
            assert_eq!(got, want.as_bytes(), "{name}, restarted: {restart}");
            assert_eq!(fs.op_getattr(*id).await.unwrap().size, want.len() as u64);
            fs.op_write(*id, 0, b"MINE").await.unwrap();
            fs.op_commit(*id).await.unwrap();
        }
        fs.op_write(theirs, 0, b"FROM").await.unwrap();
        fs.op_commit(theirs).await.unwrap();
        for step in ["waits", "uploaded"] {
            if step == "uploaded" {
                let t = fx.v.plan_takeover().await.unwrap();
                fx.v.take_over_writer(t.token, true).await.unwrap();
                refresh(&mut fx.v, &fs, true).await.unwrap();
                fx.commit(&fs, true).await.unwrap();
            }
            for (path, want) in [
                ("/a.txt", "MINEt"),
                ("/b.txt", "MINEt"),
                ("/c.txt", "MINEt"),
                ("/stored.txt", "MINEed"),
                ("/theirs.txt", "FROM the other Mac"),
            ] {
                assert_eq!(
                    read(&fs, path).await.unwrap(),
                    want.as_bytes(),
                    "{path} {step}"
                );
            }
            for (name, id) in &open {
                let got = fs.op_read(*id, 0, 4).await.unwrap().0;
                assert_eq!(got, b"MINE", "{name} {step}");
            }
        }
    }
}

/// LockTight starts again, and compares what waits with the vault. A folder was moved to where
/// another one was in the vault, and has a new folder in it with the same name as one in there.
/// They are not the same folder.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_folder_is_not_taken_for_one_that_was_moved_away() {
    let mut fx = Fx::new(&[("/a/d/x.txt", b"stored"), ("/b/y.txt", b"y")]).await;
    let fs = fx.open().await;
    fs.op_rename(1, &n("a"), 1, &n("moved")).await.unwrap();
    fs.op_rename(1, &n("b"), 1, &n("a")).await.unwrap();
    let a = ino(&fs, "/a").await.unwrap();
    fs.op_mkdir(a, &n("d")).await.unwrap();
    save(&fs, "/a/d", "new.txt", b"new").await;
    save(&fs, "/a/d", "x.txt", b"stored").await;
    drop(fs);
    let fs = fx.open().await;
    for step in ["started again", "uploaded"] {
        if step == "uploaded" {
            fx.commit(&fs, true).await.unwrap();
            assert!(preview(&fs).unwrap().is_empty());
        }
        nothing_is_held(&fs);
        for (path, want) in [
            ("/moved/d/x.txt", "stored"),
            ("/a/y.txt", "y"),
            ("/a/d/new.txt", "new"),
            ("/a/d/x.txt", "stored"),
        ] {
            let got = read(&fs, path).await;
            assert_eq!(got.expect(path), want.as_bytes(), "{path} {step}");
        }
        assert!(ino(&fs, "/moved/d/new.txt").await.is_err(), "{step}");
    }
    assert_eq!(fx.has("/a/d/new.txt").await.unwrap(), b"new");
    assert_eq!(fx.has("/moved/d/x.txt").await.unwrap(), b"stored");
}

/// The same as `a_new_folder_with_the_name_of_a_deleted_one_stays`, in a folder that was renamed.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_folder_stays_when_the_one_around_it_was_renamed() {
    let mut fx = Fx::new(&[("/top/sub/x.txt", b"old"), ("/top/y.txt", b"y")]).await;
    let fs = fx.open().await;
    let top = ino(&fs, "/top").await.unwrap();
    let sub = ino(&fs, "/top/sub").await.unwrap();
    fs.op_remove(sub, &n("x.txt")).await.unwrap();
    fs.op_remove(top, &n("sub")).await.unwrap();
    fs.op_rename(1, &n("top"), 1, &n("renamed")).await.unwrap();
    fs.op_mkdir(top, &n("sub")).await.unwrap();
    let id = save(&fs, "/renamed/sub", "open.txt", b"new").await;
    save(&fs, "/renamed/sub", "done.txt", b"new").await;
    open_files(&fs, &[id]);
    for by_hand in [false, true] {
        if by_hand {
            open_files(&fs, &[]);
        }
        fx.commit(&fs, by_hand).await.unwrap();
        for name in ["open.txt", "done.txt"] {
            let got = read(&fs, &format!("/renamed/sub/{name}")).await;
            assert_eq!(got.expect(name), b"new", "by hand: {by_hand}");
        }
        assert!(ino(&fs, "/renamed/sub/x.txt").await.is_err());
        assert!(ino(&fs, "/open.txt").await.is_err());
    }
    assert_eq!(fx.has("/renamed/sub/open.txt").await.unwrap(), b"new");
    assert!(!fx.there("/renamed/sub/x.txt").await && !fx.there("/top").await);
    assert!(preview(&fs).unwrap().is_empty());
}

/// A folder was deleted and made again, and something in the new one has the place of a stored
/// file that stays in the vault for now. It waits too, and the rest of the upload goes on.
#[tokio::test(flavor = "multi_thread")]
async fn what_needs_a_place_in_a_folder_that_stays_waits() {
    for moved in [false, true] {
        let mut fx = Fx::new(&[("/d/f", b"stored"), ("/d/g", b"stored too")]).await;
        let fs = fx.open().await;
        let d = ino(&fs, "/d").await.unwrap();
        let id = if moved {
            // The stored file goes elsewhere, and an app has it open there.
            fs.op_rename(d, &n("f"), 1, &n("open.txt")).await.unwrap();
            write(&fs, "/", "open.txt", b"open").await
        } else {
            fs.op_remove(d, &n("f")).await.unwrap();
            0
        };
        fs.op_remove(d, &n("g")).await.unwrap();
        fs.op_remove(1, &n("d")).await.unwrap();
        let d = fs.op_mkdir(1, &n("d")).await.unwrap().0;
        let (open, done) = match moved {
            true => ("/open.txt", "/d/f"),
            false => ("/d/f/open.txt", "/d/f/done.txt"),
        };
        let id = if moved {
            save(&fs, "/d", "f", b"done").await;
            id
        } else {
            fs.op_mkdir(d, &n("f")).await.unwrap();
            save(&fs, "/d/f", "done.txt", b"done").await;
            save(&fs, "/d/f", "open.txt", b"open").await
        };
        save(&fs, "/", "other.txt", b"other").await;
        open_files(&fs, &[id]);
        for by_hand in [false, true] {
            if by_hand {
                open_files(&fs, &[]);
            }
            fx.commit(&fs, by_hand).await.unwrap();
            let case = format!("moved: {moved}, by hand: {by_hand}");
            for (path, data) in [(open, "open"), (done, "done"), ("/other.txt", "other")] {
                let got = read(&fs, path).await;
                assert_eq!(got.expect(path), data.as_bytes(), "{path}, {case}");
            }
            assert!(ino(&fs, "/d/g").await.is_err(), "{case}");
            assert_eq!(fx.has("/other.txt").await.unwrap(), b"other", "{case}");
            let f = fx.has("/d/f").await;
            assert_eq!(f.as_deref() == Some(b"stored"), !by_hand, "{case}");
        }
        assert_eq!(fx.has(open).await.unwrap(), b"open");
        assert_eq!(fx.has(done).await.unwrap(), b"done");
        assert!(preview(&fs).unwrap().is_empty());
    }
}

/// A folder was deleted and made again here, and then another Mac put a file into the old one. If
/// a file of this Mac has the same name, the person decides which one stays.
#[tokio::test(flavor = "multi_thread")]
async fn another_macs_file_in_a_folder_that_was_made_again_is_not_replaced_unasked() {
    for same_name in [false, true] {
        let mut fx = Fx::new(&[("/d/a.txt", b"stored")]).await;
        let fs = fx.open().await;
        let d = ino(&fs, "/d").await.unwrap();
        fs.op_remove(d, &n("a.txt")).await.unwrap();
        fs.op_remove(1, &n("d")).await.unwrap();
        fs.op_mkdir(1, &n("d")).await.unwrap();
        let name = if same_name { "new.txt" } else { "mine.txt" };
        save(&fs, "/d", name, b"mine").await;
        fx.put("/d/new.txt", b"theirs").await;
        locktight_mount::mount::refresh(&mut fx.v, &fs, true)
            .await
            .unwrap();
        let r = fx.commit(&fs, false).await;
        assert_eq!(fx.has("/d/new.txt").await.unwrap(), b"theirs", "{r:?}");
        assert_eq!(read(&fs, &format!("/d/{name}")).await.unwrap(), b"mine");
        if !same_name {
            assert_eq!(fx.has("/d/mine.txt").await.unwrap(), b"mine");
            assert_eq!(read(&fs, "/d/new.txt").await.unwrap(), b"theirs");
        }
    }
}
