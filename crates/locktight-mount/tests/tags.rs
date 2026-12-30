//! Finder tags through the mount. macOS keeps them in `._name` companion files on a network
//! disk; the vault stores them with the item. And pausing and stopping an upload of Finder
//! changes.

use locktight_core::Error;
use locktight_core::attrs::Attrs;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::catalog::CatalogOp;
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::progress::Progress;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_mount::commit::{self, Prepared};
use locktight_mount::fs::MountFs;
use locktight_mount::mount::{CommitReport, MountOptions, build_fs, commit_staged};
use nfsserve::nfs::{filename3, nfsstat3, sattr3};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const TAGS: &str = "com.apple.metadata:_kMDItemUserTags";

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        upload_chunk: 256 * 1024,
        upload_concurrency: 1,
        ..Default::default()
    }
}

struct Fx {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    backend: DynBackend,
    words: String,
    v: Vault,
}

impl Fx {
    async fn new() -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let backend: DynBackend = Arc::new(LocalBackend::new(&root.join("drive")));
        let (mut v, seed) = Vault::create(
            &Home::new(root.join("home")).unwrap(),
            BackendSpec::Local {
                path: root.join("drive"),
            },
            backend.clone(),
            new_vault_id(),
            b"pw",
            Geometry::new(1024 * 1024).unwrap(),
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap();
        v.confirm_recovery_kit(&seed.to_words()).await.unwrap();
        let src = root.join("src");
        std::fs::create_dir_all(src.join("docs")).unwrap();
        for f in ["a.txt", "b.txt", "c.txt"] {
            std::fs::write(src.join("docs").join(f), f.as_bytes()).unwrap();
        }
        let plan = v.plan_put(&[src.join("docs")], "/").unwrap();
        v.execute_put(plan).await.unwrap();
        Fx {
            _tmp: tmp,
            root,
            backend,
            words: seed.to_words().to_string(),
            v,
        }
    }

    async fn mount(&mut self) -> Arc<MountFs> {
        mount(&mut self.v, &self.root).await
    }

    async fn commit(
        &mut self,
        fs: &Arc<MountFs>,
        token: Option<u64>,
    ) -> Result<CommitReport, Error> {
        commit_staged(&mut self.v, fs.clone(), self.root.join("work"), token, None).await
    }

    fn saved(&self, path: &str) -> Attrs {
        let c = self.v.catalog();
        c.attrs_of(c.resolve(path).unwrap().unwrap().node_id)
            .unwrap()
    }
}

async fn mount(v: &mut Vault, root: &Path) -> Arc<MountFs> {
    let o = MountOptions {
        mountpoint: root.join("unused-mountpoint"),
        ssd_cap: 1 << 30,
        ram_cap: 64 << 20,
        speed: locktight_mount::speed::Speed::Normal,
        zip_folders: true,
        nobrowse: true,
    };
    let fs = build_fs(v, &o).await.unwrap();
    // Nothing is open.
    fs.ask_about_writers(std::sync::Arc::new(|| Ok(Default::default())));
    fs
}

fn n(s: &str) -> filename3 {
    s.as_bytes().to_vec().into()
}

async fn ino(fs: &MountFs, path: &str) -> Result<u64, nfsstat3> {
    let mut i = 1;
    for p in path.split('/').filter(|x| !x.is_empty()) {
        i = fs.op_lookup(i, &n(p)).await?;
    }
    Ok(i)
}

async fn write(fs: &MountFs, path: &str, data: &[u8]) {
    let (dir, name) = path.rsplit_once('/').unwrap();
    let d = ino(fs, dir).await.unwrap();
    let sa = sattr3 {
        size: nfsserve::nfs::set_size3::size(0),
        ..Default::default()
    };
    let (id, _) = fs.op_create(d, &n(name), Some(sa)).await.unwrap();
    for (i, c) in data.chunks(1 << 20).enumerate() {
        fs.op_write(id, (i << 20) as u64, c).await.unwrap();
    }
}

async fn remove(fs: &MountFs, path: &str) {
    let (dir, name) = path.rsplit_once('/').unwrap();
    let d = ino(fs, dir).await.unwrap();
    fs.op_remove(d, &n(name)).await.unwrap();
}

async fn rename(fs: &MountFs, dir: &str, from: &str, to: &str) {
    let d = ino(fs, dir).await.unwrap();
    fs.op_rename(d, &n(from), d, &n(to)).await.unwrap();
}

fn tag(v: &str) -> Attrs {
    let mut a = Attrs::default();
    assert!(a.insert(TAGS, v.as_bytes().to_vec()));
    a
}

/// What macOS gets when it asks for the tags of `dir/name` (`None`: no companion file).
async fn seen(fs: &MountFs, dir: &str, name: &str) -> Option<Attrs> {
    let id = ino(fs, &format!("{dir}/._{name}")).await.ok()?;
    let (b, eof) = fs.op_read(id, 0, 1 << 20).await.unwrap();
    assert!(eof);
    Some(Attrs::from_apple_double(&b).unwrap())
}

fn prep(fs: &MountFs) -> Prepared {
    commit::prepare(&fs.st.lock().unwrap()).unwrap()
}

#[tokio::test]
async fn finder_tags_are_saved_with_their_items() {
    let mut fx = Fx::new().await;
    let fs = fx.mount().await;
    assert_eq!(seen(&fs, "/docs", "a.txt").await, None);

    // A file still being written, and one that says nothing: no change.
    write(&fs, "/docs/._a.txt", b"").await;
    write(&fs, "/docs/._b.txt", &Attrs::default().to_apple_double()).await;
    assert!(prep(&fs).is_empty());

    // Tag a file, a folder, a new file and a new folder.
    write(&fs, "/docs/._a.txt", &tag("red").to_apple_double()).await;
    write(&fs, "/._docs", &tag("blue").to_apple_double()).await;
    write(&fs, "/docs/new.txt", b"new").await;
    write(&fs, "/docs/._new.txt", &tag("green").to_apple_double()).await;
    fs.op_mkdir(1, &n("folder")).await.unwrap();
    write(&fs, "/._folder", &tag("grey").to_apple_double()).await;
    write(&fs, "/docs/.DS_Store", b"junk").await;
    let p = prep(&fs);
    assert_eq!(p.changes.attrs_changed, ["/docs", "/docs/a.txt"]);
    assert_eq!((p.puts.len(), p.local_only), (1, 1), "{:?}", p.changes);

    // Finder's own helper files do not make a preview stale; a changed tag does.
    write(&fs, "/docs/.DS_Store", b"more junk").await;
    assert_eq!(prep(&fs).token, p.token);
    write(&fs, "/docs/._a.txt", &tag("orange").to_apple_double()).await;
    let e = fx.commit(&fs, Some(p.token)).await.unwrap_err();
    assert!(matches!(e, Error::Stale(_)), "{e}");
    let t = prep(&fs).token;
    let r = fx.commit(&fs, Some(t)).await.unwrap();
    assert_eq!(r.files_uploaded, 1);
    for (path, color) in [
        ("/docs/a.txt", "orange"),
        ("/docs", "blue"),
        ("/docs/new.txt", "green"),
        ("/folder", "grey"),
    ] {
        assert_eq!(fx.saved(path), tag(color), "{path}");
    }
    assert!(prep(&fs).is_empty(), "{:?}", prep(&fs).changes);

    // On another Mac macOS finds them.
    let mut b = Vault::recover(
        &Home::new(fx.root.join("home-b")).unwrap(),
        BackendSpec::Local {
            path: fx.root.join("drive"),
        },
        fx.backend.clone(),
        &fx.words,
        b"pw-b",
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    let fsb = mount(&mut b, &fx.root).await;
    assert_eq!(seen(&fsb, "/docs", "a.txt").await, Some(tag("orange")));
    assert_eq!(seen(&fsb, "", "folder").await, Some(tag("grey")));
    assert_eq!(seen(&fsb, "/docs", "c.txt").await, None);
    assert!(prep(&fsb).is_empty(), "looking is not a change");

    // There, a file is edited, renamed, and saved the way many apps do (a new file renamed over
    // the old one, its tags copied first).
    write(&fsb, "/docs/a.txt", b"edited").await;
    // (macOS looks for the companion file, renames the item, then renames the companion.)
    assert_eq!(seen(&fsb, "/docs", "new.txt").await, Some(tag("green")));
    rename(&fsb, "/docs", "new.txt", "renamed.txt").await;
    rename(&fsb, "/docs", "._new.txt", "._renamed.txt").await;
    write(&fsb, "/docs/tmp", b"b, saved again").await;
    write(&fsb, "/docs/._tmp", &tag("pink").to_apple_double()).await;
    rename(&fsb, "/docs", "tmp", "b.txt").await;
    rename(&fsb, "/docs", "._tmp", "._b.txt").await;
    let t = b.plan_takeover().await.unwrap();
    b.take_over_writer(t.token, true).await.unwrap();
    let p = prep(&fsb);
    assert!(p.changes.attrs_changed.is_empty(), "{:?}", p.changes);
    commit_staged(&mut b, fsb.clone(), fx.root.join("work-b"), None, None)
        .await
        .unwrap();
    // And one is only retagged.
    write(&fsb, "/._docs", &tag("black").to_apple_double()).await;
    commit_staged(&mut b, fsb.clone(), fx.root.join("work-b"), None, None)
        .await
        .unwrap();
    assert!(prep(&fsb).is_empty());

    // Back on the first Mac: the companion files it already had follow the vault.
    fx.v.sync_down(false).await.unwrap();
    let e = fx.commit(&fs, None).await;
    assert!(e.is_err() || e.unwrap().files_uploaded == 0);
    let fs = fx.mount().await;
    for (path, color) in [
        ("/docs/a.txt", "orange"),
        ("/docs/renamed.txt", "green"),
        ("/docs/b.txt", "pink"),
        ("/docs", "black"),
    ] {
        assert_eq!(fx.saved(path), tag(color), "{path}");
    }
    assert_eq!(seen(&fs, "/docs", "b.txt").await, Some(tag("pink")));
}

#[tokio::test]
async fn companion_files_follow_the_vault_unless_changed_here() {
    let mut fx = Fx::new().await;
    let set = |path: &str, a: Attrs| CatalogOp::SetAttrs {
        path: path.into(),
        attrs: a,
    };
    let all = ["/docs/a.txt", "/docs/b.txt", "/docs/c.txt"];
    let ops: Vec<_> = all.iter().map(|p| set(p, tag("red"))).collect();
    fx.v.apply_catalog_ops(&ops).await.unwrap();
    let fs = fx.mount().await;
    for f in ["a.txt", "b.txt", "c.txt"] {
        assert_eq!(seen(&fs, "/docs", f).await, Some(tag("red")));
    }
    // This Mac retags b; the vault (as after another Mac's commit) changes all three.
    write(&fs, "/docs/._b.txt", &tag("mine").to_apple_double()).await;
    let ops = [
        set("/docs/a.txt", tag("theirs")),
        set("/docs/b.txt", tag("theirs")),
        set("/docs/c.txt", Attrs::default()),
    ];
    fx.v.apply_catalog_ops(&ops).await.unwrap();
    let id = ino(&fs, "/docs/._a.txt").await.unwrap();
    fs.st
        .lock()
        .unwrap()
        .follow_vault(fx.v.catalog_copy().unwrap(), true, true)
        .unwrap();
    assert_eq!(seen(&fs, "/docs", "a.txt").await, Some(tag("theirs")));
    assert_eq!(ino(&fs, "/docs/._a.txt").await.unwrap(), id, "same file");
    assert_eq!(seen(&fs, "/docs", "b.txt").await, Some(tag("mine")));
    assert_eq!(seen(&fs, "/docs", "c.txt").await, None);
    assert_eq!(prep(&fs).changes.attrs_changed, ["/docs/b.txt"]);
}

/// `é` can be one letter, or `e` and an accent. macOS asks for the companion file in one of the two
/// forms, whatever the file's own name has.
#[tokio::test]
async fn tags_of_a_name_in_another_spelling() {
    let (one, two) = ("caf\u{e9}.txt", "cafe\u{301}.txt");
    for (stored, asked) in [(one, two), (two, one)] {
        let mut fx = Fx::new().await;
        let at = format!("/docs/{stored}");
        let companion = |name: &str| format!("/docs/._{name}");
        let fs = fx.mount().await;
        write(&fs, &at, b"x").await;
        fx.commit(&fs, None).await.unwrap();
        write(&fs, &companion(asked), &tag("red").to_apple_double()).await;
        let p = prep(&fs);
        assert_eq!(p.changes.attrs_changed, std::slice::from_ref(&at));
        fx.commit(&fs, Some(p.token)).await.unwrap();
        assert_eq!(fx.saved(&at), tag("red"));
        drop(fs);

        // LockTight makes the companion file for whatever name macOS asks first.
        let fs = fx.mount().await;
        for name in [asked, stored] {
            assert_eq!(seen(&fs, "/docs", name).await, Some(tag("red")));
        }
        assert!(prep(&fs).is_empty());
        let one_file = ino(&fs, &companion(asked)).await.unwrap();
        assert_eq!(ino(&fs, &companion(stored)).await.unwrap(), one_file);
        write(&fs, &companion(stored), &tag("blue").to_apple_double()).await;
        assert_eq!(seen(&fs, "/docs", asked).await, Some(tag("blue")));

        // It goes along when the file gets another name, and when the last tag is removed.
        rename(&fs, "/docs", asked, "plain.txt").await;
        rename(&fs, "/docs", &format!("._{asked}"), "._plain.txt").await;
        rename(&fs, "/docs", "plain.txt", asked).await;
        rename(&fs, "/docs", "._plain.txt", &format!("._{asked}")).await;
        fx.commit(&fs, None).await.unwrap();
        assert_eq!(fx.saved(&at), tag("blue"));
        remove(&fs, &companion(stored)).await;
        assert_eq!(seen(&fs, "/docs", asked).await, None);
        fx.commit(&fs, None).await.unwrap();
        assert_eq!(fx.saved(&at), Attrs::default());
        let docs = fx.v.catalog().resolve("/docs").unwrap().unwrap().node_id;
        assert_eq!(fx.v.catalog().children(docs, false).unwrap().len(), 4);
    }
}

#[tokio::test]
async fn removing_the_last_tag_is_a_change_too() {
    let mut fx = Fx::new().await;
    let ops: Vec<_> = ["/docs/a.txt", "/docs/b.txt", "/docs/c.txt"]
        .iter()
        .map(|p| CatalogOp::SetAttrs {
            path: p.to_string(),
            attrs: tag("red"),
        })
        .collect();
    fx.v.apply_catalog_ops(&ops).await.unwrap();
    let fs = fx.mount().await;
    // macOS deletes the companion file with the last tag.
    for f in ["a.txt", "b.txt", "c.txt"] {
        assert!(seen(&fs, "/docs", f).await.is_some());
        remove(&fs, &format!("/docs/._{f}")).await;
        assert_eq!(seen(&fs, "/docs", f).await, None);
    }
    // It survives a restart, a rename and an edit.
    drop(fs);
    let fs = fx.mount().await;
    assert_eq!(seen(&fs, "/docs", "a.txt").await, None);
    rename(&fs, "/docs", "a.txt", "a2.txt").await;
    assert_eq!(seen(&fs, "/docs", "a2.txt").await, None);
    write(&fs, "/docs/b.txt", b"edited").await;
    let p = prep(&fs);
    assert_eq!(p.changes.attrs_changed, ["/docs/a2.txt", "/docs/c.txt"]);
    // Discarding brings the tag back.
    assert_eq!(fs.discard(Some("/docs/c.txt")).unwrap(), 1);
    assert_eq!(seen(&fs, "/docs", "c.txt").await, Some(tag("red")));
    fx.commit(&fs, None).await.unwrap();
    assert!(fx.saved("/docs/a2.txt").is_empty());
    assert!(fx.saved("/docs/b.txt").is_empty());
    assert_eq!(fx.saved("/docs/c.txt"), tag("red"));
    let st = fs.st.lock().unwrap();
    assert!(st.ov.cleared().is_empty());
    assert!(commit::prepare(&st).unwrap().is_empty());
}

/// The file loses its tags, and then it is deleted. When it comes back, it has them again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_file_comes_back_with_its_tags() {
    let mut fx = Fx::new().await;
    let set = |p: &str| CatalogOp::SetAttrs {
        path: p.to_string(),
        attrs: tag("red"),
    };
    let ops = [set("/docs/b.txt"), set("/docs/c.txt")];
    fx.v.apply_catalog_ops(&ops).await.unwrap();
    let fs = fx.mount().await;
    for f in ["b.txt", "c.txt"] {
        assert!(seen(&fs, "/docs", f).await.is_some());
        remove(&fs, &format!("/docs/._{f}")).await;
        remove(&fs, &format!("/docs/{f}")).await;
    }
    assert_eq!(fs.discard(Some("/docs/c.txt")).unwrap(), 1);
    assert_eq!(seen(&fs, "/docs", "c.txt").await, Some(tag("red")));
    let p = prep(&fs);
    assert!(p.changes.attrs_changed.is_empty(), "{:?}", p.changes);
    // The other one is still deleted, until its folder is brought back.
    assert!(ino(&fs, "/docs/b.txt").await.is_err());
    fs.discard(Some("/docs")).unwrap();
    assert_eq!(seen(&fs, "/docs", "b.txt").await, Some(tag("red")));
    let st = fs.st.lock().unwrap();
    assert!(st.ov.cleared().is_empty());
    assert!(commit::prepare(&st).unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_upload_keeps_the_changes_staged() {
    let mut fx = Fx::new().await;
    let fs = fx.mount().await;
    let mut data = vec![0u8; 40 << 20];
    locktight_core::crypto::fill_random(&mut data);
    write(&fs, "/docs/big.bin", &data).await;
    rename(&fs, "/docs", "a.txt", "moved.txt").await;
    let before = std::fs::read_dir(fx.root.join("drive/LockTight"))
        .unwrap()
        .count();
    let p = fx.v.progress.clone();
    p.reset();
    p.control.open();
    let (r, ()) = tokio::join!(
        commit_staged(&mut fx.v, fs.clone(), fx.root.join("work"), None, None),
        async {
            while Progress::get(&p.bytes_uploaded) < 1 << 20 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            assert!(p.control.pause());
            while !p.control.is_paused() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            let at = Progress::get(&p.bytes_uploaded);
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(Progress::get(&p.bytes_uploaded), at);
            assert!(p.control.stop());
        }
    );
    p.control.end();
    assert!(matches!(r, Err(Error::Cancelled)), "{r:?}");
    // Nothing was published, not even the rename. All of it is still staged.
    assert!(fx.v.catalog().resolve("/docs/a.txt").unwrap().is_some());
    assert!(fx.v.catalog().resolve("/docs/moved.txt").unwrap().is_none());
    assert!(fx.v.catalog().resolve("/docs/big.bin").unwrap().is_none());
    let left = prep(&fs);
    assert_eq!((left.puts.len(), left.changes.renamed.len()), (1, 1));
    // No catalog and no blobs left behind.
    let after = std::fs::read_dir(fx.root.join("drive/LockTight"))
        .unwrap()
        .count();
    assert_eq!(after, before);
    assert!(!fx.root.join("work").exists());
    // Uploading again works.
    fx.commit(&fs, None).await.unwrap();
    assert!(fx.v.read_to_memory("/docs/big.bin").await.unwrap() == data);
    assert!(fx.v.catalog().resolve("/docs/moved.txt").unwrap().is_some());
    let r = fx.v.verify(true).await.unwrap();
    assert!(r.is_clean() && r.orphan_blobs.is_empty(), "{r:?}");
}
