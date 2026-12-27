//! A vault whose storage is gone for good. What of it is still on this Mac is found without its
//! keys, and saved with them.

use locktight_core::Error;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::catalog::Catalog;
use locktight_core::crypto::KdfParams;
use locktight_core::format::{Geometry, blob_name};
use locktight_core::gone::Known;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_core::writer::UnlockWith;
use locktight_mount::fs::MountFs;
use locktight_mount::leave::{self, CHANGES, EVERYTHING, FILES, Saved};
use locktight_mount::mount::{MountOptions, build_fs};
use locktight_mount::pending::{self, LIST_NAME, Pending};
use nfsserve::nfs::{filename3, sattr3, set_size3};
use rand::rngs::StdRng;
use rand::{Rng, RngExt, SeedableRng};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const PW: &[u8] = b"pass";

fn n(s: &str) -> filename3 {
    s.as_bytes().to_vec().into()
}

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        ..Default::default()
    }
}

type Files = BTreeMap<String, Vec<u8>>;

/// Every file in a folder. SQLite's own helper files do not count.
fn tree(dir: &Path) -> Files {
    fn walk(root: &Path, dir: &Path, out: &mut Files) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let rel = format!("/{}", p.strip_prefix(root).unwrap().display());
            if p.is_symlink() {
                let to = std::fs::read_link(&p).unwrap();
                out.insert(rel, format!("-> {}", to.display()).into_bytes());
            } else if p.is_dir() {
                out.insert(format!("{rel}/"), Vec::new());
                walk(root, &p, out);
            } else if !rel.ends_with("-shm") && !rel.ends_with("-wal") {
                out.insert(rel, std::fs::read(&p).unwrap());
            }
        }
    }
    let mut out = Files::new();
    walk(dir, dir, &mut out);
    out
}

struct Fx {
    tmp: tempfile::TempDir,
    v: Option<Vault>,
    fs: Option<Arc<MountFs>>,
    dir: PathBuf,
    id: [u8; 16],
    /// Everything that was put into the vault.
    all: Files,
}

impl Fx {
    async fn new(blob: u64) -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        let disk = tmp.path().join("disk");
        std::fs::create_dir(&disk).unwrap();
        let backend: DynBackend = Arc::new(LocalBackend::new(&disk));
        let (mut v, words) = Vault::create(
            &Home::new(tmp.path().join("home")).unwrap(),
            BackendSpec::Local { path: disk },
            backend,
            new_vault_id(),
            PW,
            Geometry::new(blob).unwrap(),
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap();
        v.confirm_recovery_kit(&words.to_words()).await.unwrap();
        Fx {
            dir: v.dir().to_path_buf(),
            id: v.vault_id(),
            tmp,
            v: Some(v),
            fs: None,
            all: Files::new(),
        }
    }

    fn at(&self, p: &str) -> PathBuf {
        self.tmp.path().join(p)
    }

    /// Upload a folder with these files to `/`.
    async fn put(&mut self, top: &str, files: &[(&str, Vec<u8>)]) {
        let from = self.at("in").join(top);
        std::fs::create_dir_all(&from).unwrap();
        for (name, data) in files {
            let p = from.join(name);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            match data.strip_prefix(b"-> ") {
                Some(to) => {
                    std::os::unix::fs::symlink(std::str::from_utf8(to).unwrap(), p).unwrap()
                }
                None => std::fs::write(p, data).unwrap(),
            }
            self.all.insert(format!("/{top}/{name}"), data.clone());
        }
        let v = self.v.as_mut().unwrap();
        let plan = v.plan_put(&[from], "/").unwrap();
        v.execute_put(plan).await.unwrap();
    }

    async fn open(&mut self) -> Arc<MountFs> {
        let opts = MountOptions {
            mountpoint: self.at("unused"),
            ssd_cap: 1 << 30,
            ram_cap: 64 << 20,
            speed: locktight_mount::speed::Speed::Normal,
            zip_folders: false,
            nobrowse: true,
        };
        let fs = build_fs(self.v.as_mut().unwrap(), &opts).await.unwrap();
        fs.ask_about_writers(Arc::new(|| Ok(Default::default())));
        self.fs = Some(fs.clone());
        fs
    }

    /// The file as Finder reads it, if all of it can be read.
    async fn read(&self, path: &str) -> Option<Vec<u8>> {
        let fs = self.fs.as_ref().unwrap();
        let mut id = 1;
        for p in path.split('/').filter(|p| !p.is_empty()) {
            id = fs.op_lookup(id, &n(p)).await.ok()?;
        }
        let mut out = Vec::new();
        loop {
            let (d, end) = fs.op_read(id, out.len() as u64, 65536).await.ok()?;
            out.extend(d);
            if end {
                return Some(out);
            }
        }
    }

    async fn save(&self, dir: u64, name: &str, data: &[u8]) {
        let fs = self.fs.as_ref().unwrap();
        let empty = sattr3 {
            size: set_size3::size(0),
            ..Default::default()
        };
        let id = fs.op_create(dir, &n(name), Some(empty)).await.unwrap().0;
        if !data.is_empty() {
            fs.op_write(id, 0, data).await.unwrap();
        }
        fs.op_commit(id).await.unwrap();
    }

    /// The disk is gone, and nothing has the vault open any more.
    async fn lose(&mut self) {
        self.v = None;
        // What it still does in the background ends first, as before another program may have it.
        while self.fs.as_ref().is_some_and(|f| Arc::strong_count(f) > 1) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        self.fs = None;
        let disk = self.at("disk");
        if disk.exists() {
            std::fs::rename(&disk, self.at("lost")).unwrap();
        }
    }

    fn known(&self) -> Known {
        Known::read(&self.dir).unwrap()
    }

    fn vault(&self) -> Vault {
        let home = Home::new(self.at("home")).unwrap();
        let key = UnlockWith::Passphrase(PW);
        Vault::open_here(&home, self.id, leave::Pages::none(), key, settings()).unwrap()
    }

    fn changes(&self) -> Pending {
        pending::inventory_at_last(&self.dir, self.known().list.as_ref().unwrap()).unwrap()
    }

    /// Save all that is found. Nothing in the vault's folder changes by that.
    async fn save_all(&self, to: &str) -> locktight_core::Result<Saved> {
        let mut v = self.vault();
        let here = leave::find(&self.dir, &self.known(), None)?;
        let before = tree(&self.dir);
        let r = leave::save(
            &self.at(to),
            &self.changes(),
            &here,
            Some(&mut v),
            &self.dir,
        )
        .await;
        same(&before, &tree(&self.dir));
        r
    }
}

fn same(before: &Files, after: &Files) {
    let names: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    let other: Vec<_> = names
        .into_iter()
        .filter(|n| before.get(*n) != after.get(*n))
        .collect();
    assert!(other.is_empty(), "{other:?}");
}

fn paths(here: &leave::Here) -> BTreeSet<String> {
    here.files.iter().map(|(p, _)| p.clone()).collect()
}

fn some_data(rng: &mut StdRng) -> Vec<u8> {
    let sizes = [0, 1, 500, 70_000, 900_000, 1_100_000, 2_500_000, 6_000_000];
    let mut d = vec![0; sizes[rng.random_range(0..sizes.len())]];
    if rng.random_bool(0.7) {
        rng.fill_bytes(&mut d);
    } else {
        let word = rng.random_range(0..1000);
        let text = format!("line {word} of a file that is easy to compress\n");
        for (d, t) in d.iter_mut().zip(text.bytes().cycle()) {
            *d = t;
        }
    }
    d
}

/// Against the Finder folder without its disk, which is another way to tell what is here: a file
/// is found exactly if all of it can be read there. `SEEDS=100` tries more.
async fn as_finder_reads_it(seed: u64) {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut fx = Fx::new([1 << 20, 4 << 20, 9 << 20][rng.random_range(0..3)]).await;
    for b in 0..rng.random_range(1..4) {
        let mut files = vec![("docs/link", b"-> a file".to_vec())];
        let names = ["x", "docs/a", "docs/b", "docs/deep/c", "docs/deep/d", "e/f"];
        for name in names {
            if rng.random_bool(0.7) {
                files.push((name, some_data(&mut rng)));
            }
        }
        fx.put(&format!("set {b}"), &files).await;
    }
    let contents = |f: &Files| -> Files {
        let real = |d: &[u8]| !d.is_empty() && !d.starts_with(b"-> ");
        let f = f.iter().filter(|(_, d)| real(d));
        f.map(|(p, d)| (p.clone(), d.clone())).collect()
    };
    let with_data = contents(&fx.all);
    // A deleted file is still in the list.
    if let Some(p) = with_data.keys().find(|_| rng.random_bool(0.2)) {
        let v = fx.v.as_mut().unwrap();
        let plan = v.plan_rm(std::slice::from_ref(p), false).unwrap();
        v.execute_rm(plan).await.unwrap();
        fx.all.remove(p);
    }
    let fs = fx.open().await;
    if rng.random_bool(0.5) {
        fs.pin("/set 0/docs").await.unwrap();
    }
    for p in with_data.keys() {
        match rng.random_range(0..3) {
            0 => drop(fx.read(p).await),
            1 => {
                let mut id = 1;
                for x in p.split('/').filter(|x| !x.is_empty()) {
                    let Ok(i) = fs.op_lookup(id, &n(x)).await else {
                        break;
                    };
                    id = i;
                }
                let at = rng.random_range(0..with_data[p].len() as u64);
                let _ = fs.op_read(id, at, 65536).await;
            }
            _ => {}
        }
    }
    std::fs::rename(fx.at("disk"), fx.at("lost")).unwrap();
    fs.store.ram.clear();
    let mut here = Files::new();
    for (p, data) in contents(&fx.all) {
        if let Some(d) = fx.read(&p).await {
            assert!(d == data, "seed {seed}: {p}");
            here.insert(p, d);
        }
    }
    // Changes that wait are of no matter for what the vault has.
    fx.save(1, "new.txt", b"never uploaded").await;
    drop(fs);
    fx.lose().await;

    let found = leave::find(&fx.dir, &fx.known(), None).unwrap();
    let want: BTreeSet<String> = here.keys().cloned().collect();
    assert_eq!(paths(&found), want, "seed {seed}");
    let size: usize = here.values().map(|d| d.len()).sum();
    assert_eq!(found.bytes, size as u64, "seed {seed}");

    let r = fx.save_all("out").await.unwrap();
    assert!(r.failed.is_empty(), "seed {seed}: {:?}", r.failed);
    assert_eq!(r.changes, 1, "seed {seed}");
    if here.is_empty() {
        // Only the change, and right there.
        assert_eq!(tree(&fx.at("out"))["/new.txt"], b"never uploaded");
        return;
    }
    let saved = tree(&fx.at("out").join(FILES));
    assert!(contents(&saved) == here, "seed {seed}: {:?}", saved.keys());
    let changed = tree(&fx.at("out").join(CHANGES));
    assert_eq!(changed["/new.txt"], b"never uploaded", "seed {seed}");
    let list = std::fs::read_to_string(fx.at("out").join(EVERYTHING)).unwrap();
    for p in fx.all.keys() {
        let line = list
            .lines()
            .find(|l| {
                l.get(1..)
                    .is_some_and(|l| l.starts_with(&format!(" {p}  (")))
            })
            .unwrap_or_else(|| panic!("seed {seed}: {p} is not in\n{list}"));
        let there = saved.contains_key(p);
        assert_eq!(line.starts_with('+'), there, "seed {seed}: {line}");
    }
}

#[test]
fn what_is_whole_here_is_found_and_saved() {
    let number = |name, or| std::env::var(name).map_or(or, |s| s.parse().unwrap());
    let (from, many) = (number("FROM", 0), number("SEEDS", 8));
    std::thread::scope(|threads| {
        for i in 0..4 {
            threads.spawn(move || {
                let rt = tokio::runtime::Runtime::new().unwrap();
                for seed in (from..from + many).skip(i).step_by(4) {
                    rt.block_on(as_finder_reads_it(seed));
                }
            });
        }
    });
}

fn random(len: usize, seed: u64) -> Vec<u8> {
    let mut d = vec![0; len];
    StdRng::seed_from_u64(seed).fill_bytes(&mut d);
    d
}

/// `/set/a` to `/set/c` with 2.5 MB each, all kept offline, and `/set/last` in the newest blob.
async fn kept_offline() -> Fx {
    let mut fx = Fx::new(1 << 20).await;
    let files = [("a", 1), ("b", 2), ("c", 3)].map(|(f, seed)| (f, random(2_500_000, seed)));
    fx.put("set", &files).await;
    fx.put("later", &[("last", b"the newest file".to_vec())])
        .await;
    fx.open().await.pin("/").await.unwrap();
    fx.lose().await;
    fx
}

fn a_page_of(fx: &Fx, path: &str) -> PathBuf {
    let known = fx.known();
    let list = known.list.as_ref().unwrap();
    let node = list.resolve_required(path).unwrap();
    let e = list.extents_of(node.node_id).unwrap();
    let blob = hex::encode(e[1].blob_id);
    let dir = fx.dir.join("cache/pages").join(&blob[..2]);
    dir.join(format!("{blob}-0"))
}

/// A page that is not as it was: the file is named, nothing wrong is saved, and the rest is.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_page_costs_its_file_only() {
    let mut fx = kept_offline().await;
    let page = a_page_of(&fx, "/set/b");
    let mut d = std::fs::read(&page).unwrap();
    let mid = d.len() / 2;
    d[mid] ^= 1;
    std::fs::write(&page, d).unwrap();
    let r = fx.save_all("out").await.unwrap();
    assert_eq!(r.failed.len(), 1, "{:?}", r.failed);
    assert!(r.failed[0].0.contains("b"), "{:?}", r.failed);
    let saved = tree(&fx.at("out").join(FILES));
    for p in ["/set/a", "/set/c", "/later/last"] {
        assert!(saved[p] == fx.all[p], "{p}");
    }
    assert!(!saved.contains_key("/set/b"), "{:?}", saved.keys());
    let list = std::fs::read_to_string(fx.at("out").join(EVERYTHING)).unwrap();
    assert!(list.contains("\n  /set/b  ("), "{list}");
    assert!(list.contains("\n+ /set/a  ("), "{list}");

    // A page that is too short, or gone, is known before.
    let d = std::fs::read(&page).unwrap();
    std::fs::write(&page, &d[..d.len() - 1]).unwrap();
    let found = |fx: &Fx| paths(&leave::find(&fx.dir, &fx.known(), None).unwrap());
    let rest: BTreeSet<String> = ["/later/last", "/set/a", "/set/c"].map(String::from).into();
    assert_eq!(found(&fx), rest);
    std::fs::remove_file(&page).unwrap();
    assert_eq!(found(&fx), rest);
    let r = fx.save_all("again").await.unwrap();
    assert!(r.failed.is_empty(), "{:?}", r.failed);
    fx.all.remove("/set/b");
    let mut saved = tree(&fx.at("again").join(FILES));
    saved.retain(|p, _| !p.ends_with('/'));
    assert!(saved == fx.all, "{:?}", saved.keys());
}

/// With the storage there and some of its blobs lost: only the files with a part in those.
#[tokio::test(flavor = "multi_thread")]
async fn only_what_storage_lost_counts_when_the_rest_is_there() {
    let fx = kept_offline().await;
    let known = fx.known();
    let list = known.list.as_ref().unwrap();
    let node = list.resolve_required("/set/b").unwrap();
    let blob = list.extents_of(node.node_id).unwrap()[1].blob_id;
    let lost = HashSet::from([blob]);
    let mut want = BTreeSet::new();
    for p in fx.all.keys() {
        let n = list.resolve_required(p).unwrap().node_id;
        if list
            .extents_of(n)
            .unwrap()
            .iter()
            .any(|e| e.blob_id == blob)
        {
            want.insert(p.clone());
        }
    }
    let found = leave::find(&fx.dir, &known, Some(&lost)).unwrap();
    assert_eq!(paths(&found), want);
    assert!(want.contains("/set/b") && want.len() < fx.all.len());
    assert!(std::fs::exists(fx.at("lost/LockTight")).unwrap());
    assert!(!blob_name(&blob).is_empty());
}

/// The newest blob does not count when this Mac's copy of it is not what the list says.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_copy_of_the_newest_blob_does_not_count() {
    let mut fx = Fx::new(1 << 20).await;
    fx.put("set", &[("last", b"the newest file".to_vec())])
        .await;
    fx.lose().await;
    let found = || leave::find(&fx.dir, &fx.known(), None).unwrap();
    assert_eq!(paths(&found()), BTreeSet::from(["/set/last".to_string()]));
    let tail = fx.dir.join("tail.bin");
    let good = std::fs::read(&tail).unwrap();
    let mut bad = good.clone();
    bad[3] ^= 1;
    for d in [Some(&bad[..]), Some(&good[..good.len() - 1]), None] {
        let _ = std::fs::remove_file(&tail);
        if let Some(d) = d {
            std::fs::write(&tail, d).unwrap();
        }
        assert!(found().is_empty());
    }
}

/// Where the files go: a folder that is new or empty, outside the vault's own, with enough room.
#[tokio::test(flavor = "multi_thread")]
async fn the_folder_must_be_new_or_empty_and_outside_the_vault() {
    let fx = kept_offline().await;
    std::fs::create_dir(fx.at("used")).unwrap();
    std::fs::write(fx.at("used/mine.txt"), "mine").unwrap();
    let e = fx.save_all("used").await.unwrap_err();
    assert!(e.to_string().contains("not empty"), "{e}");
    assert_eq!(tree(&fx.at("used")).len(), 1);
    let inside = fx.dir.join("new folder");
    let e = fx.save_all(inside.to_str().unwrap()).await.unwrap_err();
    assert!(e.to_string().contains("inside the vault's own"), "{e}");
    assert!(!inside.exists());
    std::fs::create_dir(fx.at("empty")).unwrap();
    fx.save_all("empty").await.unwrap();
    fx.save_all("a/new/one").await.unwrap();
    assert!(tree(&fx.at("empty")) == tree(&fx.at("a/new/one")));
}

/// Folders in which nothing is missing come with what is in them, and others only as the way to
/// a file.
#[tokio::test(flavor = "multi_thread")]
async fn empty_files_and_folders_come_with_their_folder() {
    let mut fx = Fx::new(1 << 20).await;
    let big = random(2_500_000, 1);
    let files = [
        ("whole/a", big.clone()),
        ("whole/none", vec![]),
        ("whole/link", b"-> a".to_vec()),
        ("whole/sub/none", vec![]),
        ("part/b", random(2_500_000, 2)),
        ("part/none", vec![]),
        ("part/sub/c", random(2_500_000, 3)),
        ("away/d", random(2_500_000, 4)),
        ("away/none", vec![]),
        ("nothing/none", vec![]),
    ];
    std::fs::create_dir_all(fx.at("in/set/whole/empty")).unwrap();
    std::fs::create_dir_all(fx.at("in/set/away/empty")).unwrap();
    fx.put("set", &files).await;
    let fs = fx.open().await;
    fs.pin("/set/whole").await.unwrap();
    fs.pin("/set/part/b").await.unwrap();
    drop(fs);
    fx.lose().await;
    fx.save_all("out").await.unwrap();
    let saved: Vec<String> = tree(&fx.at("out").join(FILES)).into_keys().collect();
    let want = [
        "/set/",
        "/set/nothing/",
        "/set/nothing/none",
        "/set/part/",
        "/set/part/b",
        "/set/part/none",
        "/set/whole/",
        "/set/whole/a",
        "/set/whole/empty/",
        "/set/whole/link",
        "/set/whole/none",
        "/set/whole/sub/",
        "/set/whole/sub/none",
    ];
    assert_eq!(saved, want);
}

/// This Mac's list of the changes is damaged. There is no unlock any more that would repair it.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_list_of_changes_is_mended_for_the_last_look() {
    let mut fx = Fx::new(1 << 20).await;
    fx.put("set", &[("a", random(300_000, 1))]).await;
    fx.open().await;
    fx.save(1, "new.txt", b"never uploaded").await;
    fx.save(1, "more.txt", b"nor was this").await;
    fx.lose().await;
    let db = fx.dir.join("stage/stage.db");
    for f in ["stage.db-wal", "stage.db-shm"] {
        let _ = std::fs::remove_file(fx.dir.join("stage").join(f));
    }
    std::fs::write(&db, vec![7u8; 20_000]).unwrap();
    let known = fx.known();
    let list = known.list.as_ref().unwrap();
    assert!(pending::inventory(&fx.dir, list).is_err());
    let p = pending::inventory_at_last(&fx.dir, list).unwrap();
    let n = pending::inventory_at_last(&fx.dir, list).unwrap();
    assert_eq!(p.items.len(), n.items.len());
    p.save_to(&fx.at("out"), &fx.dir).unwrap();
    let saved = tree(&fx.at("out"));
    let all: Vec<&[u8]> = saved.values().map(|d| &d[..]).collect();
    for want in [&b"never uploaded"[..], b"nor was this"] {
        assert!(all.contains(&want), "{:?}", saved.keys());
    }
    assert!(saved.contains_key(&format!("/{LIST_NAME}")));
    // Without the vault's list too.
    let none = Catalog::open_in_memory().unwrap();
    let p = pending::inventory_at_last(&fx.dir, &none).unwrap();
    assert_eq!(p.items.len(), n.items.len());
}

/// The vault opened here cannot be changed: it reads from this Mac's cache and nowhere else.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_can_be_written_to_what_is_left() {
    let mut fx = Fx::new(1 << 20).await;
    fx.put("set", &[("a", b"text".to_vec())]).await;
    fx.lose().await;
    let mut v = fx.vault();
    let before = tree(&fx.dir);
    let e = v.mkdir("/new").await.unwrap_err();
    assert!(!matches!(e, Error::Io(_)), "{e}");
    assert!(tree(&fx.dir) == before);
}
