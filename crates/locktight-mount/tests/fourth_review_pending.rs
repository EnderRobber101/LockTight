//! What Delete Vault must not lose (developer audit of 322c135, finding A14): the inventory of
//! changes that are only on this Mac.

use locktight_core::backend::RetryPolicy;
use locktight_core::backend::local::LocalBackend;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault};
use locktight_mount::fs::MountFs;
use locktight_mount::mount::{MountOptions, build_fs, commit_staged};
use locktight_mount::pending::{self, LIST_NAME, Pending, What};
use nfsserve::nfs::{filename3, sattr3, set_size3};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

fn n(s: &str) -> filename3 {
    s.as_bytes().to_vec().into()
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

/// Every byte in the staging area (SQLite's own empty helper files aside).
fn bytes(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(bytes(&p));
        } else if !p.to_string_lossy().ends_with("-shm") {
            let d = std::fs::read(&p).unwrap();
            if !(d.is_empty() && p.to_string_lossy().ends_with("-wal")) {
                out.insert(p, d);
            }
        }
    }
    out
}

struct Fx {
    tmp: tempfile::TempDir,
    v: Vault,
}

impl Fx {
    /// The vault that version dc6ac3c made, with changes staged by that version.
    async fn new() -> Fx {
        let kept =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../locktight-core/tests/fixtures/dc6ac3c");
        let tmp = tempfile::tempdir().unwrap();
        copy_dir(&kept, tmp.path());
        let id = std::fs::read_to_string(kept.join("vault_id.txt")).unwrap();
        let words = std::fs::read_to_string(kept.join("words.txt")).unwrap();
        let settings = Settings {
            retry: RetryPolicy::fast(),
            lease_settle: Duration::ZERO,
            ..Default::default()
        };
        let mut v = Vault::unlock(
            &Home::new(tmp.path().join("home")).unwrap(),
            hex::decode(id.trim()).unwrap().try_into().unwrap(),
            Arc::new(LocalBackend::new(&tmp.path().join("drive"))),
            b"pass",
            settings,
        )
        .await
        .unwrap();
        v.confirm_recovery_kit(&words).await.unwrap();
        Fx { tmp, v }
    }

    fn stage(&self) -> PathBuf {
        self.v.dir().join("stage")
    }

    fn unsent(&self) -> Pending {
        pending::inventory(self.v.dir(), self.v.catalog()).unwrap()
    }

    async fn open(&mut self) -> Arc<MountFs> {
        let opts = MountOptions {
            mountpoint: self.tmp.path().join("unused"),
            ssd_cap: 64 << 20,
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
}

async fn save(fs: &MountFs, dir: u64, name: &str, data: &[u8]) -> u64 {
    let empty = sattr3 {
        size: set_size3::size(0),
        ..Default::default()
    };
    let id = fs.op_create(dir, &n(name), Some(empty)).await.unwrap().0;
    if !data.is_empty() {
        fs.op_write(id, 0, data).await.unwrap();
    }
    fs.op_commit(id).await.unwrap();
    id
}

fn lines(p: &Pending) -> Vec<String> {
    p.items.iter().map(|i| i.describe()).collect()
}

/// The review's case. All of it is listed as that version left it, and looking changes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn what_an_older_version_left_is_listed_and_untouched() {
    let fx = Fx::new().await;
    let before = bytes(&fx.stage());
    let p = fx.unsent();
    assert_eq!(
        lines(&p),
        [
            "/deleted.txt (deleted in Finder, still in the vault)",
            "/example.txt (edited, 21 B)",
            "/folder/added.txt (new file, 19 B)",
            "/folder/inside.txt (edited, 13 B)",
            "/new folder (moved or renamed; the vault has it as /old folder)",
            "/new name.txt (moved or renamed; the vault has it as /renamed.txt)",
            "/safe.txt (edited, 20 B)",
            "/top.txt (new file, 14 B)",
        ]
    );
    assert_eq!(p.bytes, 87);
    assert_eq!(pending::count(fx.v.dir()), 9);
    assert_eq!(bytes(&fx.stage()), before);
}

/// The copies are what was staged, and nothing that is there is replaced.
#[tokio::test(flavor = "multi_thread")]
async fn the_copies_are_complete_and_checked() {
    let fx = Fx::new().await;
    let p = fx.unsent();
    let before = bytes(&fx.stage());
    let to = fx.tmp.path().join("saved");
    assert_eq!(p.save_to(&to, fx.v.dir()).unwrap(), 5);
    for (path, data) in [
        ("top.txt", &b"new at the top"[..]),
        ("folder/added.txt", b"added to the folder"),
        ("folder/inside.txt", b"edited inside"),
        ("safe.txt", b"safe, second version"),
    ] {
        assert_eq!(std::fs::read(to.join(path)).unwrap(), data, "{path}");
    }
    let list = std::fs::read_to_string(to.join(LIST_NAME)).unwrap();
    for l in lines(&p) {
        assert!(list.contains(&l), "{l}");
    }
    // A folder with something in it, or one that is deleted with the vault, is refused.
    assert!(p.save_to(&to, fx.v.dir()).is_err());
    let inside = fx.v.dir().join("saved");
    assert!(p.save_to(&inside, fx.v.dir()).is_err());
    assert!(!inside.exists());
    assert_eq!(bytes(&fx.stage()), before);
}

/// New work, held work, tags, and contents that lost their entry or are gone.
#[tokio::test(flavor = "multi_thread")]
async fn everything_that_is_only_here_is_listed() {
    let mut fx = Fx::new().await;
    std::fs::remove_dir_all(fx.stage()).unwrap();
    assert!(fx.unsent().is_empty(), "there is no staging area");
    let fs = fx.open().await;
    assert!(fx.unsent().is_empty(), "nothing is staged");

    save(&fs, 1, "example.txt", b"edited here").await;
    save(&fs, 1, "empty.txt", b"").await;
    save(&fs, 1, ".DS_Store", b"Finder's own").await;
    let lost = save(&fs, 1, "lost.txt", b"will be gone").await;
    let d = fs.op_mkdir(1, &n("made here")).await.unwrap().0;
    save(&fs, d, "inside.txt", b"in a new folder").await;
    fs.op_symlink(d, &n("link"), &n("inside.txt"))
        .await
        .unwrap();
    // A tag on a file of the vault: Finder writes a companion file.
    let mut tag = locktight_core::attrs::Attrs::default();
    assert!(tag.insert("com.apple.metadata:_kMDItemUserTags", b"bplist00".to_vec()));
    save(&fs, 1, "._kept.txt", &tag.to_apple_double()).await;
    fs.settle_all().unwrap();
    let work = fx.tmp.path().join("work");
    drop(fs);
    std::fs::remove_file(fx.stage().join(format!("data/{lost}"))).unwrap();
    std::fs::write(fx.stage().join("data/9007199254740991"), b"whose?").unwrap();

    let l = lines(&fx.unsent());
    assert_eq!(
        l,
        [
            "/Files without a name/9007199254740991 (contents without a name, 6 B; nothing says \
             where it belongs)",
            "/empty.txt (new file, empty)",
            "/example.txt (edited, 11 B)",
            "/kept.txt (new tags, date or permissions)",
            "/lost.txt (new file, empty; its contents are missing on this Mac)",
            "/made here (new folder)",
            "/made here/inside.txt (new file, 15 B)",
            "/made here/link (new link)",
        ]
    );
    let to = fx.tmp.path().join("saved");
    assert_eq!(fx.unsent().save_to(&to, fx.v.dir()).unwrap(), 4);
    assert_eq!(
        std::fs::read_link(to.join("made here/link")).unwrap(),
        Path::new("inside.txt")
    );

    // A mount holds the damaged one back. It is still listed, and the rest is not after an upload.
    let fs = fx.open().await;
    commit_staged(&mut fx.v, fs.clone(), work, None, None)
        .await
        .unwrap();
    drop(fs);
    // What had no name is in a folder that is held back, too.
    let left = fx.unsent();
    assert_eq!(left.items.len(), 3, "{:?}", lines(&left));
    let [folder, found, lost] = &left.items[..] else {
        unreachable!()
    };
    assert!(folder.path.starts_with("/Recovered Files ") && folder.note.is_some());
    assert_eq!((found.what, found.size), (What::New, 6));
    assert_eq!(found.path, format!("{}/File 1", folder.path));
    assert_eq!((lost.path.as_str(), lost.what), ("/lost.txt", What::New));
    assert!(lost.note.is_some());
}

/// "I cannot tell" is never "nothing is waiting".
#[tokio::test(flavor = "multi_thread")]
async fn a_list_that_cannot_be_read_is_an_error() {
    let fx = Fx::new().await;
    let db = fx.stage().join("stage.db");
    let whole = std::fs::read(&db).unwrap();
    let damaged = [
        b"not a database at all, but long enough to look at".to_vec(),
        whole[..whole.len() / 2].to_vec(),
        Vec::new(),
    ];
    for (i, d) in damaged.into_iter().enumerate() {
        std::fs::write(&db, d).unwrap();
        let e = pending::inventory(fx.v.dir(), fx.v.catalog());
        assert!(e.is_err(), "{i}: {:?}", e.unwrap().items);
    }
    std::fs::write(&db, whole).unwrap();
    assert!(!fx.unsent().is_empty());
}

/// Nobody can change something in Finder while a vault is being deleted.
#[tokio::test(flavor = "multi_thread")]
async fn only_one_has_the_vault() {
    let fx = Fx::new().await;
    let held = pending::hold(fx.v.dir()).unwrap();
    assert!(pending::hold(fx.v.dir()).is_err());
    drop(held);
    pending::hold(fx.v.dir()).unwrap();
}
