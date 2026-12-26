//! Regression tests for the backup findings of the fourth developer review (December 2026): A4, A8,
//! A9, A15, A16, A17 and A18, each with the controls that must go on working.

use locktight_core::backend::faulty::FaultyBackend;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{
    Backend, BackendSpec, BlobUpload, DynBackend, ObjectInfo, ObjectKind, RetryPolicy,
};
use locktight_core::backup::key::BackupKey;
use locktight_core::backup::restore::{RestoreOptions, RestoreReport, Source, VersionSel};
use locktight_core::backup::{self, Backup, BackupParams, InitOptions, RunOptions, RunReport};
use locktight_core::error::{Error, Result};
use locktight_core::home::Home;
use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const MIB: u64 = 1024 * 1024;

fn params() -> BackupParams {
    BackupParams {
        blob_size: MIB,
        piece_size: 256 * 1024,
        zstd_level: 3,
        check_fraction: 1.0,
        keep_versions: 2,
        upload_chunk: 256 * 1024,
        upload_concurrency: 2,
        slice_size: 256 * 1024,
        retry: RetryPolicy::fast(),
    }
}

fn rnd(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn write(p: &Path, data: &[u8]) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, data).unwrap();
}

fn local(p: &Path) -> BackendSpec {
    BackendSpec::Local {
        path: p.to_path_buf(),
    }
}

fn at(p: &Path) -> DynBackend {
    Arc::new(LocalBackend::new(p))
}

fn options(folders: &[&Path], key: Option<BackupKey>, usb: &Path) -> InitOptions {
    InitOptions {
        folders: folders.iter().map(|f| f.to_path_buf()).collect(),
        excludes: None,
        existing_key: key,
        key_dir: Some(usb.to_path_buf()),
        passphrase: None,
        allow_synced: false,
        params: params(),
    }
}

/// Every file and folder under `dir` with its contents.
fn tree(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(base: &Path, d: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            let p = e.path();
            let rel = p.strip_prefix(base).unwrap().to_string_lossy().into_owned();
            if e.file_type().unwrap().is_dir() {
                out.insert(format!("{rel}/"), vec![]);
                walk(base, &p, out);
            } else {
                out.insert(rel, std::fs::read(&p).unwrap_or_default());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

/// A Mac with a folder to back up, a USB drive for keys and one backup set up on it.
struct Mac {
    tmp: tempfile::TempDir,
    home: Home,
    docs: PathBuf,
    usb: PathBuf,
}

impl Mac {
    fn new() -> Mac {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let docs = root.join("Docs");
        write(&docs.join("a.txt"), b"one");
        Mac {
            home: Home::new(root.join("home")).unwrap(),
            usb: root.join("usb"),
            docs,
            tmp,
        }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.tmp.path().canonicalize().unwrap().join(rel)
    }

    /// Another Mac that shares nothing with this one but the storage and the key.
    fn other_home(&self) -> Home {
        let n = hex::encode(locktight_core::crypto::random_array::<4>());
        Home::new(self.path(&format!("home-{n}"))).unwrap()
    }

    async fn init(&self, set: &str, target: &Path) -> (Backup, BackupKey) {
        let (mut b, rep) = Backup::init(
            &self.home,
            set,
            local(target),
            at(target),
            options(&[&self.docs], None, &self.usb),
        )
        .await
        .unwrap();
        let key = key_in(&rep.key_file.unwrap());
        b.verify_key(&key, None).unwrap();
        (b, key)
    }

    /// The set as a later start of LockTight opens it, from the place it has on record.
    fn open(&self, set: &str) -> Backup {
        let BackendSpec::Local { path } = backup::load_state(&self.home, set).unwrap().target
        else {
            panic!("not a local target");
        };
        Backup::open(&self.home, set, at(&path), params()).unwrap()
    }

    async fn run(&self, set: &str) -> Result<RunReport> {
        self.open(set).run().await
    }

    /// Change the set's record on this Mac by hand, as an older version would have written it.
    fn edit_state(&self, set: &str, f: impl FnOnce(&mut serde_json::Value)) {
        let p = backup::backups_dir(&self.home)
            .join(set)
            .join("backup.json");
        let mut v = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        f(&mut v);
        std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    }
}

fn key_in(file: &str) -> BackupKey {
    BackupKey::parse(&std::fs::read_to_string(file).unwrap(), None).unwrap()
}

/// What a Mac that has only the key file finds at `target`.
async fn versions(target: &Path, key: &BackupKey) -> Vec<u64> {
    match Source::open(at(target), key).await {
        Ok(s) => s.versions().await.iter().map(|v| v.version).collect(),
        Err(_) => vec![],
    }
}

async fn restore(
    target: &Path,
    key: &BackupKey,
    sel: VersionSel,
    dest: &Path,
    paths: &[&str],
    overwrite: bool,
) -> Result<RestoreReport> {
    let paths: Vec<String> = paths.iter().map(|p| p.to_string()).collect();
    Source::open(at(target), key)
        .await?
        .restore(sel, dest, &paths, overwrite)
        .await
}

/// The files of the backup's folder itself, without its trash.
fn stored(target: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut t = tree(&target.join("LockTight"));
    t.retain(|k, _| !k.starts_with("Trash"));
    t
}

// ------------------------------------------------------------------------------------------ A4

/// A key that has a backup at the target already never gets a second set of settings there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a4_a_reused_key_never_takes_over_the_backup_that_is_there() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (mut b, key) = mac.init("main", &disk).await;
    b.run().await.unwrap();
    let before = tree(&disk);

    // The same folder by its own name, through a link, and with a detour in its path.
    std::os::unix::fs::symlink(&disk, mac.path("link")).unwrap();
    let spellings = [disk.clone(), mac.path("link"), mac.path("Docs/../disk/.")];
    for place in &spellings {
        for home in [&mac.other_home(), &mac.home] {
            let e = Backup::init(
                home,
                "second",
                local(place),
                at(place),
                options(&[&mac.docs], Some(key_of(&key)), &mac.usb),
            )
            .await
            .err()
            .expect("a second set took the place of the first");
            assert!(matches!(e, Error::Exists(_)), "{e}");
            let said = e.to_string();
            assert!(
                said.contains("another folder") && said.contains("restore"),
                "{said}"
            );
            assert!(!backup::list_sets(home).unwrap().contains(&"second".into()));
        }
    }
    assert_eq!(tree(&disk), before, "something in the folder changed");
    let out = mac.path("out");
    let r = restore(&disk, &key, VersionSel::Latest, &out, &[], false).await;
    assert_eq!(r.unwrap().version, 1);
    assert_eq!(std::fs::read(out.join("Docs/a.txt")).unwrap(), b"one");

    // Another place with the same key works, and leaves this one alone.
    let other = mac.path("other-disk");
    let (mut b2, _) = Backup::init(
        &mac.home,
        "second",
        local(&other),
        at(&other),
        options(&[&mac.docs], Some(key_of(&key)), &mac.usb),
    )
    .await
    .unwrap();
    b2.run().await.unwrap();
    assert_eq!(versions(&other, &key).await, [1]);
    assert_eq!(tree(&disk), before);
}

/// `BackupKey` has no copy; its words make one.
fn key_of(k: &BackupKey) -> BackupKey {
    BackupKey::parse(&k.to_words(), None).unwrap()
}

/// Damaged settings are still somebody's: they are not replaced either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a4_damaged_settings_are_not_replaced() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (mut b, key) = mac.init("main", &disk).await;
    let settings = stored(&disk).into_keys().next().unwrap();
    b.run().await.unwrap();
    for damage in [b"".as_slice(), b"not settings".as_slice()] {
        std::fs::write(disk.join("LockTight").join(&settings), damage).unwrap();
        let before = tree(&disk);
        let r = Backup::init(
            &mac.other_home(),
            "main",
            local(&disk),
            at(&disk),
            options(&[&mac.docs], Some(key_of(&key)), &mac.usb),
        )
        .await;
        assert!(matches!(r.err(), Some(Error::Exists(_))));
        assert_eq!(tree(&disk), before);
    }
}

/// Settings that did not arrive as they were sent: no set, no key file, nothing left behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a4_a_setup_that_fails_leaves_nothing() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    write(&disk.join("LockTight/mine.txt"), b"mine");
    let before = stored(&disk);
    let faulty = Arc::new(FaultyBackend::new(at(&disk), 0.0, 5));
    faulty.set_damage_created(true);
    let r = Backup::init(
        &mac.home,
        "main",
        local(&disk),
        faulty.clone(),
        options(&[&mac.docs], None, &mac.usb),
    )
    .await;
    assert!(r.is_err(), "damaged settings were taken for good ones");
    assert_eq!(stored(&disk), before);
    assert!(tree(&mac.usb).is_empty(), "a key file for no backup");
    assert!(backup::list_sets(&mac.home).unwrap().is_empty());
    // The key file cannot be saved: the settings go again.
    faulty.set_damage_created(false);
    std::fs::write(&mac.usb, b"in the way").unwrap();
    let r = Backup::init(
        &mac.home,
        "main",
        local(&disk),
        faulty,
        options(&[&mac.docs], None, &mac.usb),
    )
    .await;
    assert!(r.is_err());
    assert_eq!(stored(&disk), before);
}

/// Storage whose first listing is from before the other Mac's settings arrived.
struct Late {
    inner: DynBackend,
    asked: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl Backend for Late {
    fn describe(&self) -> String {
        self.inner.describe()
    }
    async fn prepare(&self) -> Result<()> {
        self.inner.prepare().await
    }
    async fn put_named(&self, k: ObjectKind, name: &str, data: bytes::Bytes) -> Result<String> {
        self.inner.put_named(k, name, data).await
    }
    async fn create_named(&self, k: ObjectKind, name: &str, data: bytes::Bytes) -> Result<String> {
        self.inner.create_named(k, name, data).await
    }
    async fn get_named(&self, k: ObjectKind, name: &str) -> Result<Option<bytes::Bytes>> {
        self.inner.get_named(k, name).await
    }
    async fn list(&self) -> Result<Vec<ObjectInfo>> {
        if !self.asked.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return Ok(vec![]);
        }
        self.inner.list().await
    }
    async fn begin_blob(&self, id: &[u8; 16], total: u64) -> Result<Box<dyn BlobUpload>> {
        self.inner.begin_blob(id, total).await
    }
    async fn read_range(&self, id: &str, offset: u64, len: u64) -> Result<bytes::Bytes> {
        self.inner.read_range(id, offset, len).await
    }
    async fn delete(&self, id: &str) -> Result<()> {
        self.inner.delete(id).await
    }
    async fn trash(&self, id: &str) -> Result<()> {
        self.inner.trash(id).await
    }
    async fn space(&self) -> Result<Option<locktight_core::storage::Space>> {
        self.inner.space().await
    }
}

/// Two Macs that set up the same key in the same place at the same time: the second one sees the
/// first one's settings only after it has made its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a4_settings_that_arrive_during_the_setup_are_not_replaced() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (mut b, key) = mac.init("main", &disk).await;
    b.run().await.unwrap();
    let before = tree(&disk);
    let late = Arc::new(Late {
        inner: at(&disk),
        asked: Default::default(),
    });
    let home = mac.other_home();
    let r = Backup::init(
        &home,
        "main",
        local(&disk),
        late,
        options(&[&mac.docs], Some(key_of(&key)), &mac.usb),
    )
    .await;
    assert!(matches!(r.err(), Some(Error::Exists(_))));
    assert_eq!(tree(&disk), before);
    assert!(backup::list_sets(&home).unwrap().is_empty());
}

/// New objects with one name, made at once in a local folder, never replace each other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a4_objects_made_at_once_are_all_kept() {
    let mac = Mac::new();
    let b = at(&mac.path("disk"));
    b.prepare().await.unwrap();
    let made = futures_join(20, |i| {
        let b = b.clone();
        async move {
            let data = bytes::Bytes::from(vec![i as u8; 5000]);
            b.create_named(ObjectKind::VaultConfig, "same", data).await
        }
    })
    .await;
    let mut kept: Vec<Vec<u8>> = Vec::new();
    for id in &made {
        kept.push(b.read_range(id, 0, 5000).await.unwrap().to_vec());
    }
    kept.sort();
    kept.dedup();
    assert_eq!(kept.len(), 20, "{made:?}");
    assert_eq!(b.list().await.unwrap().len(), 20);
}

async fn futures_join<F, Fut>(n: usize, f: F) -> Vec<String>
where
    F: Fn(usize) -> Fut,
    Fut: std::future::Future<Output = Result<String>> + Send + 'static,
{
    let tasks: Vec<_> = (0..n).map(|i| tokio::spawn(f(i))).collect();
    let mut out = Vec::new();
    for t in tasks {
        out.push(t.await.unwrap().unwrap());
    }
    out
}

// ------------------------------------------------------------------------------------------ A8

/// A place inside a folder that is backed up is refused, however it is written, and before
/// anything is made there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a8_a_target_inside_a_source_is_refused_at_setup() {
    let mac = Mac::new();
    std::fs::create_dir_all(mac.docs.join("there")).unwrap();
    std::os::unix::fs::symlink(mac.docs.join("there"), mac.path("way-in")).unwrap();
    std::os::unix::fs::symlink(&mac.docs, mac.path("docs-link")).unwrap();
    // The LockTight folder itself may be a link into the source.
    std::fs::create_dir_all(mac.path("aside")).unwrap();
    std::os::unix::fs::symlink(mac.docs.join("there"), mac.path("aside/LockTight")).unwrap();
    let before = tree(&mac.docs);
    let mut places = vec![
        mac.docs.clone(),
        mac.docs.join("there"),
        mac.docs.join("not/there/yet"),
        mac.path("way-in"),
        mac.path("way-in/new"),
        mac.path("usb/../Docs/new"),
        mac.path("aside"),
    ];
    if mac.path("dOCS").exists() {
        places.push(mac.path("dOCS/new")); // a disk that ignores capital letters
    }
    std::fs::create_dir_all(&mac.usb).unwrap();
    for source in [mac.docs.clone(), mac.path("docs-link")] {
        for place in &places {
            let r = Backup::init(
                &mac.home,
                "main",
                local(place),
                at(place),
                options(&[&source], None, &mac.usb),
            )
            .await;
            let e = r
                .err()
                .unwrap_or_else(|| panic!("{} was taken", place.display()));
            assert!(matches!(e, Error::Invalid(_)), "{e}");
            assert!(e.to_string().contains("Docs"), "{e}");
            assert_eq!(tree(&mac.docs), before, "{}", place.display());
        }
    }
    assert!(tree(&mac.usb).is_empty());

    // The other way around: a source inside the backup's own folder.
    let own = mac.path("disk/LockTight/sub");
    std::fs::create_dir_all(&own).unwrap();
    let r = Backup::init(
        &mac.home,
        "main",
        local(&mac.path("disk")),
        at(&mac.path("disk")),
        options(&[&own], None, &mac.usb),
    )
    .await;
    assert!(matches!(r.err(), Some(Error::Invalid(_))));

    // Next to the source, also where the folder's name starts the same, is fine.
    let (mut b, key) = mac.init("main", &mac.path("Docs backup")).await;
    b.run().await.unwrap();
    assert_eq!(versions(&mac.path("Docs backup"), &key).await, [1]);
    // A folder that holds the target cannot be added later either.
    let folders = b.state.folders.clone();
    let e = b
        .set_folders(vec![mac.docs.clone(), mac.path("")])
        .unwrap_err();
    assert!(matches!(e, Error::Invalid(_)), "{e}");
    assert_eq!(b.state.folders, folders);
    assert_eq!(
        backup::load_state(&mac.home, "main").unwrap().folders,
        folders
    );
}

/// A set from before the check: its runs skip the backup's own folder, and say so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a8_a_run_never_reads_the_backups_own_folder() {
    let mac = Mac::new();
    // Nothing in the names says what the folders are.
    let disk = mac.docs.join("stuff");
    let (_, key) = mac.init("main", &mac.path("disk")).await;
    std::fs::rename(mac.path("disk"), &disk).unwrap();
    mac.edit_state("main", |s| s["target"]["path"] = disk.to_str().into());
    let mut sizes = Vec::new();
    for _ in 0..4 {
        let r = mac.run("main").await.unwrap();
        assert_eq!(r.files_total, 1, "{r:?}");
        let said = r.warnings.iter().filter(|w| w.contains("stuff")).count();
        assert_eq!(said, 1, "{:?}", r.warnings);
        sizes.push(stored(&disk).len());
    }
    assert!(
        sizes[1..].iter().all(|n| *n == sizes[1]),
        "it grows: {sizes:?}"
    );
    let out = mac.path("out");
    restore(&disk, &key, VersionSel::Latest, &out, &[], false)
        .await
        .unwrap();
    let names: Vec<String> = tree(&out).into_keys().collect();
    assert_eq!(names, ["Docs/", "Docs/a.txt", "Docs/stuff/"]);
    // Its folders can still be edited; another one that holds the backup is refused.
    std::fs::create_dir_all(mac.path("More")).unwrap();
    let mut b = mac.open("main");
    b.set_folders(vec![mac.docs.clone(), mac.path("More")])
        .unwrap();
    assert!(b.set_folders(vec![mac.docs.clone(), disk.clone()]).is_err());
}

/// LockTight's own files (file lists, caches, a backup's record and clones) are no part of a
/// backup. A run says so if their folder itself was chosen.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a8_the_work_folder_is_not_read() {
    let mac = Mac::new();
    let (mut b, key) = mac.init("main", &mac.path("disk")).await;
    b.set_folders(vec![mac.docs.clone(), mac.home.root.clone()])
        .unwrap();
    for _ in 0..2 {
        let rep = b.run().await.unwrap();
        assert!(rep.warnings[0].contains("its own working files"), "{rep:?}");
    }
    let out = mac.path("out");
    restore(
        &mac.path("disk"),
        &key,
        VersionSel::Latest,
        &out,
        &[],
        false,
    )
    .await
    .unwrap();
    let names: Vec<String> = tree(&out).into_keys().collect();
    assert_eq!(names, ["Docs/", "Docs/a.txt"]);
}

/// A key file next to the backup, or inside a folder that is backed up, is accepted and named.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a8_a_key_file_in_the_wrong_place_is_named() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let init = |set: &'static str, usb: PathBuf| {
        let (home, docs, disk) = (&mac.home, &mac.docs, &disk);
        async move {
            let o = options(&[docs], None, &usb);
            let (b, rep) = Backup::init(home, set, local(disk), at(disk), o)
                .await
                .unwrap();
            (b, rep)
        }
    };
    let (mut b, rep) = init("main", mac.usb.clone()).await;
    assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
    let saved = PathBuf::from(rep.key_file.unwrap());
    let key = key_in(saved.to_str().unwrap());
    let good = b.verify_key(&key, Some(&saved)).unwrap();
    assert!(good.warnings.is_empty(), "{:?}", good.warnings);

    // Through a link, too: the folders are compared, not their names.
    std::os::unix::fs::symlink(&disk, mac.path("link")).unwrap();
    for (to, what) in [
        (disk.join("keys/k.txt"), "same place as the backup"),
        (mac.path("link/LockTight/k.txt"), "same place as the backup"),
        (mac.docs.join("k.txt"), "which is backed up"),
    ] {
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(&saved, &to).unwrap();
        let w = b.verify_key(&key, Some(&to)).unwrap().warnings;
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains(what), "{w:?}");
    }
    let (_, rep) = init("second", disk.join("keys")).await;
    assert_eq!(rep.warnings.len(), 1, "{:?}", rep.warnings);
    let (_, rep) = init("third", mac.docs.clone()).await;
    assert_eq!(rep.warnings.len(), 1, "{:?}", rep.warnings);
}

// ------------------------------------------------------------------------------------------ A9

/// Put other bytes of the same length into `p` and give it its old modification time back.
fn change_quietly(p: &Path, data: &[u8], in_place: bool) {
    let m = std::fs::metadata(p).unwrap();
    assert_eq!(m.len(), data.len() as u64);
    if in_place {
        use std::os::unix::fs::FileExt;
        let f = std::fs::File::options().write(true).open(p).unwrap();
        f.write_all_at(data, 0).unwrap();
        f.set_modified(m.modified().unwrap()).unwrap();
    } else {
        let new = p.with_extension("new");
        std::fs::write(&new, data).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&new)
            .unwrap()
            .set_modified(m.modified().unwrap())
            .unwrap();
        std::fs::rename(&new, p).unwrap();
    }
    let now = std::fs::metadata(p).unwrap();
    assert_eq!(
        (now.mtime(), now.mtime_nsec()),
        (m.mtime(), m.mtime_nsec()),
        "the test did not keep the time"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a9_a_change_under_the_same_size_and_time_is_found() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (mut b, key) = mac.init("main", &disk).await;
    // It fills most of one blob: a run that empties a sparse blob reads the file for that.
    let (first, second, third) = (rnd(900_000, 1), rnd(900_000, 2), rnd(900_000, 3));
    let p = mac.docs.join("data.bin");
    write(&p, &first);
    b.run().await.unwrap();
    for (i, (data, in_place)) in [(&second, false), (&third, true)].into_iter().enumerate() {
        change_quietly(&p, data, in_place);
        let r = b.run().await.unwrap();
        assert_eq!(r.files_uploaded, 1, "{r:?}");
        let out = mac.path(&format!("out{i}"));
        restore(&disk, &key, VersionSel::Latest, &out, &[], false)
            .await
            .unwrap();
        assert!(
            std::fs::read(out.join("Docs/data.bin")).unwrap() == *data,
            "the older contents came back"
        );
    }
}

fn index_db(mac: &Mac, set: &str) -> rusqlite::Connection {
    let dir = backup::backups_dir(&mac.home).join(set);
    rusqlite::Connection::open(dir.join("index.db")).unwrap()
}

/// Files that nothing happened to are not read again. Where only the change time or the identity
/// differs, or none is on record, they are read once and nothing is uploaded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a9_unchanged_files_are_not_uploaded_again() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let p = mac.docs.join("data.bin");
    write(&p, &rnd(900_000, 1));
    write(&mac.docs.join("empty"), b"");
    let (mut b, _) = mac.init("main", &disk).await;
    b.run().await.unwrap();
    let nothing_stored = |r: &RunReport| {
        assert_eq!(
            (
                r.files_unchanged,
                r.files_uploaded,
                r.bytes_read,
                r.bytes_stored,
                r.blobs_written
            ),
            (3, 0, 0, 0, 0),
            "{r:?}"
        );
    };
    let r = b.run().await.unwrap();
    nothing_stored(&r);
    assert_eq!(r.files_compared, 0, "read although nothing changed: {r:?}");

    // A changed mode moves the change time.
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
    let r = b.run().await.unwrap();
    nothing_stored(&r);
    assert_eq!((r.files_compared, r.bytes_compared), (1, 900_000));
    assert_eq!(b.run().await.unwrap().files_compared, 0, "once is enough");

    // The same contents in another file under the same name.
    change_quietly(&p, &rnd(900_000, 1), false);
    let r = b.run().await.unwrap();
    nothing_stored(&r);
    assert_eq!(r.files_compared, 1);

    // The index of an older version, which has no such notes, with an older LockTight's run on top.
    for old in ["DROP TABLE seen", "UPDATE seen SET version = version - 1"] {
        drop(b);
        // It has no checksum either.
        index_db(&mac, "main")
            .execute_batch(&format!("{old}; UPDATE kept SET sum = NULL"))
            .unwrap();
        b = mac.open("main");
        let r = b.run().await.unwrap();
        nothing_stored(&r);
        assert_eq!(r.files_compared, 2, "all but the empty one");
        assert_eq!(b.run().await.unwrap().files_compared, 0);
    }
}

/// What the fast way cannot see, the full comparison finds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a9_every_file_can_be_compared() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let p = mac.docs.join("data.bin");
    write(&p, &rnd(900_000, 1));
    let (mut b, key) = mac.init("main", &disk).await;
    b.run().await.unwrap();
    // As if the disk had changed the bytes by itself: everything it says about the file is the same.
    change_quietly(&p, &rnd(900_000, 2), true);
    let m = std::fs::metadata(&p).unwrap();
    index_db(&mac, "main")
        .execute(
            "UPDATE seen SET ctime_ns = ?1 WHERE path = 'Docs/data.bin'",
            [m.ctime() * 1_000_000_000 + m.ctime_nsec()],
        )
        .unwrap();
    let r = b.run().await.unwrap();
    assert_eq!((r.files_compared, r.files_uploaded), (0, 0), "{r:?}");
    let all = RunOptions {
        compare_contents: true,
    };
    let r = b.run_with(all).await.unwrap();
    assert_eq!((r.files_compared, r.files_uploaded), (2, 1), "{r:?}");
    assert_eq!(r.files_unchanged + r.files_repacked, 1, "{r:?}");
    let out = mac.path("out");
    restore(&disk, &key, VersionSel::Latest, &out, &[], false)
        .await
        .unwrap();
    assert!(std::fs::read(out.join("Docs/data.bin")).unwrap() == rnd(900_000, 2));
    let r = b.run_with(all).await.unwrap();
    assert_eq!((r.files_compared, r.files_uploaded), (2, 0), "{r:?}");
}

/// A file that cannot be compared keeps its last copy, and is looked at again the next time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a9_a_file_that_cannot_be_read_keeps_its_last_copy() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let p = mac.docs.join("data.bin");
    write(&p, &rnd(900_000, 1));
    let (mut b, key) = mac.init("main", &disk).await;
    b.run().await.unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
    for _ in 0..2 {
        let r = b.run().await.unwrap();
        assert!(
            r.warnings.iter().any(|w| w.contains("kept the copy")),
            "{r:?}"
        );
        assert_eq!((r.files_total, r.files_uploaded), (2, 0), "{r:?}");
    }
    let out = mac.path("out");
    restore(&disk, &key, VersionSel::Latest, &out, &[], false)
        .await
        .unwrap();
    assert!(std::fs::read(out.join("Docs/data.bin")).unwrap() == rnd(900_000, 1));
}

// ----------------------------------------------------------------------------------------- A15

/// The file of version `n`'s index, found by what goes missing without it.
async fn index_of(target: &Path, key: &BackupKey, n: u64) -> PathBuf {
    for name in stored(target).into_keys() {
        let p = target.join("LockTight").join(&name);
        let aside = target.join(&name);
        std::fs::rename(&p, &aside).unwrap();
        let left = versions(target, key).await;
        std::fs::rename(&aside, &p).unwrap();
        if !left.is_empty() && !left.contains(&n) {
            return p;
        }
    }
    panic!("no index of version {n}");
}

fn set_readable(p: &Path, on: bool) {
    let mode = if on { 0o600 } else { 0 };
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Contents of the file in each version: version n has n letters.
async fn three_versions(mac: &Mac, disk: &Path) -> BackupKey {
    let (mut b, key) = mac.init("main", disk).await;
    for n in 1..=3 {
        write(&mac.docs.join("a.txt"), "x".repeat(n).as_bytes());
        b.run().await.unwrap();
        if n == 1 {
            b.pin(Some(1)).unwrap();
        }
    }
    assert_eq!(versions(disk, &key).await, [3, 2, 1]);
    key
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a15_latest_and_previous_never_become_an_older_version() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let key = three_versions(&mac, &disk).await;
    for (sel, n, older) in [
        (VersionSel::Latest, 3, vec![2, 1]),
        (VersionSel::Previous, 2, vec![1]),
    ] {
        let index = index_of(&disk, &key, n).await;
        set_readable(&index, false);
        for overwrite in [true, false] {
            let full = mac.path(&format!("full-{n}-{overwrite}"));
            write(&full.join("Docs/a.txt"), b"mine");
            let empty = mac.path(&format!("empty-{n}-{overwrite}"));
            for dest in [&full, &empty] {
                let before = tree(dest);
                let e = restore(&disk, &key, sel, dest, &[], overwrite)
                    .await
                    .expect_err("another version was restored");
                let said = e.to_string();
                assert!(said.contains(&format!("version {n}")), "{said}");
                let offered = said.split("by number").nth(1).unwrap_or("");
                for o in &older {
                    assert!(offered.contains(&format!("{o} (")), "{o}: {said}");
                }
                assert!(!offered.contains(&format!("{n} (")), "{said}");
                assert_eq!(tree(dest), before);
            }
            assert!(!empty.exists());
            // An older one on request.
            let r = restore(&disk, &key, VersionSel::Number(1), &empty, &[], overwrite).await;
            assert_eq!(r.unwrap().version, 1);
        }
        set_readable(&index, true);
        let out = mac.path(&format!("again-{n}"));
        let r = restore(&disk, &key, sel, &out, &[], false).await.unwrap();
        assert_eq!(r.version, n);
        assert_eq!(
            std::fs::read(out.join("Docs/a.txt")).unwrap().len(),
            n as usize
        );
    }
    // An unreadable newest version does not change which one is the previous.
    let index = index_of(&disk, &key, 3).await;
    set_readable(&index, false);
    let out = mac.path("previous");
    let r = restore(&disk, &key, VersionSel::Previous, &out, &[], false).await;
    set_readable(&index, true);
    assert_eq!(r.unwrap().version, 2);
}

/// One that is not in the folder at all is another case than one that does not open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a15_there_may_be_no_previous_version() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (mut b, key) = mac.init("main", &disk).await;
    let out = mac.path("out");
    for sel in [VersionSel::Latest, VersionSel::Previous] {
        let e = restore(&disk, &key, sel, &out, &[], false)
            .await
            .unwrap_err();
        assert!(matches!(e, Error::NotFound(_)), "{e}");
    }
    b.run().await.unwrap();
    let e = restore(&disk, &key, VersionSel::Previous, &out, &[], false)
        .await
        .unwrap_err();
    assert!(
        matches!(&e, Error::NotFound(m) if m.contains("version 1")),
        "{e}"
    );
    assert!(!out.exists());
}

// ----------------------------------------------------------------------------------------- A16

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a16_a_missing_target_is_no_finished_delete() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (mut b, key) = mac.init("main", &disk).await;
    b.run().await.unwrap();
    drop(b);
    let aside = mac.path("aside");
    std::fs::rename(&disk, &aside).unwrap();
    let before = tree(&aside);
    // Gone, and replaced by an empty folder.
    for replaced in [false, true] {
        if replaced {
            std::fs::create_dir_all(disk.join("LockTight")).unwrap();
        }
        let e = mac
            .open("main")
            .delete_remote(&mac.home)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("forget"), "{e}");
        assert_eq!(backup::list_sets(&mac.home).unwrap(), ["main"]);
        assert_eq!(disk.exists(), replaced, "the delete made a folder");
    }
    assert_eq!(tree(&aside), before);
    assert_eq!(versions(&aside, &key).await, [1]);
    // Back in its place, the same delete goes through.
    std::fs::remove_dir_all(&disk).unwrap();
    std::fs::rename(&aside, &disk).unwrap();
    let r = mac.open("main").delete_remote(&mac.home).await.unwrap();
    assert_eq!(r.files, 4, "the settings twice, a list and a blob");
    assert!(stored(&disk).is_empty());
    assert!(backup::list_sets(&mac.home).unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a16_a_delete_covers_the_files_of_earlier_keys() {
    for changes in [1, 2] {
        let mac = Mac::new();
        let disk = mac.path("disk");
        // Neighbours in the same folder: another backup, and a file of the person's.
        let (mut n, neighbour) = mac.init("neighbour", &disk).await;
        n.run().await.unwrap();
        write(&disk.join("LockTight/my notes.txt"), b"mine");
        let before = stored(&disk);
        let (mut b, first) = mac.init("main", &disk).await;
        b.run().await.unwrap();
        for _ in 0..changes {
            b.new_key(Some(mac.usb.clone()), None, false).await.unwrap();
        }
        let ours = stored(&disk).len() - before.len();
        assert_eq!(
            versions(&disk, &first).await,
            [1],
            "kept until the next run"
        );
        let r = b.delete_remote(&mac.home).await.unwrap();
        assert_eq!(r.files as usize, ours);
        assert_eq!(stored(&disk), before, "exactly this backup's files left");
        assert_eq!(tree(&disk.join("LockTight/Trash")).len(), ours);
        assert!(Source::open(at(&disk), &first).await.is_err());
        assert_eq!(versions(&disk, &neighbour).await, [1]);
        assert_eq!(backup::list_sets(&mac.home).unwrap(), ["neighbour"]);
    }
}

/// A delete that breaks off can be run again, and until then nothing is backed up anew.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a16_an_interrupted_delete_is_finished_later() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (mut b, key) = mac.init("main", &disk).await;
    write(&mac.docs.join("big.bin"), &rnd(3_000_000, 6));
    b.run().await.unwrap();
    let all = stored(&disk).len();
    drop(b);
    let faulty = Arc::new(FaultyBackend::new(at(&disk), 0.0, 6));
    let b = Backup::open(&mac.home, "main", faulty.clone(), params()).unwrap();
    faulty.set_crash_after(Some(4));
    assert!(b.delete_remote(&mac.home).await.is_err());
    let left = stored(&disk).len();
    assert!(left > 0 && left < all, "{left} of {all}");
    assert_eq!(backup::list_sets(&mac.home).unwrap(), ["main"]);
    // A run in between would bring back what the person wants gone.
    assert!(mac.run("main").await.is_err());
    assert_eq!(stored(&disk).len(), left);
    let r = mac.open("main").delete_remote(&mac.home).await.unwrap();
    assert_eq!(r.files as usize, all, "counts both tries");
    assert!(stored(&disk).is_empty());
    assert_eq!(tree(&disk.join("LockTight/Trash")).len(), all);
    assert!(Source::open(at(&disk), &key).await.is_err());
    assert!(backup::list_sets(&mac.home).unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a16_the_report_counts_each_key() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (mut b, _) = mac.init("main", &disk).await;
    let first = b.state.backup_id.clone();
    b.run().await.unwrap();
    b.run().await.unwrap();
    b.new_key(Some(mac.usb.clone()), None, false).await.unwrap();
    let second = b.state.backup_id.clone();
    let r = b.delete_remote(&mac.home).await.unwrap();
    let parts: Vec<_> = (r.generations.iter())
        .map(|g| {
            let id = g.backup_id.clone().unwrap();
            (id, g.current, g.files, g.versions.clone())
        })
        .collect();
    // Settings only; and the settings twice, a blob and two versions.
    assert_eq!(
        parts,
        [(second, true, 1, vec![]), (first, false, 5, vec![2, 1])]
    );
    assert_eq!(r.bytes, r.generations.iter().map(|g| g.bytes).sum::<u64>());
    assert!(r.notes.is_empty());
}

/// Killed at any moment, even just before this Mac's record goes: the next delete finishes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a16_a_delete_that_was_killed_is_finished_later() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (mut b, _) = mac.init("main", &disk).await;
    b.run().await.unwrap();
    drop(b);
    // Nothing moved yet, but the list of what is to go is on record.
    let faulty = Arc::new(FaultyBackend::new(at(&disk), 0.0, 6));
    faulty.set_crash_after(Some(3));
    let b = Backup::open(&mac.home, "main", faulty, params()).unwrap();
    assert!(b.delete_remote(&mac.home).await.is_err());
    assert!(mac.open("main").status().unwrap().delete_pending);
    let dir = backup::backups_dir(&mac.home).join("main");
    let copy = mac.path("copy");
    // Not with cp: a process that starts holds the locks of the other tests for a moment.
    fn cp(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap() {
            let (e, to) = (
                e.as_ref().unwrap(),
                to.join(e.as_ref().unwrap().file_name()),
            );
            match e.file_type().unwrap().is_dir() {
                true => cp(&e.path(), &to),
                false => drop(std::fs::copy(e.path(), to).unwrap()),
            }
        }
    }
    cp(&dir, &copy);
    let all = mac.open("main").delete_remote(&mac.home).await.unwrap();
    assert_eq!(all.files, 4);
    // Everything is in the trash, and the record is as it was before.
    cp(&copy, &dir);
    // Another folder in its place could hide the files.
    let aside = mac.path("aside");
    std::fs::rename(&disk, &aside).unwrap();
    std::fs::create_dir_all(disk.join("LockTight")).unwrap();
    let e = mac.open("main").delete_remote(&mac.home).await;
    assert!(matches!(e, Err(Error::NotFound(_))), "{e:?}");
    assert!(mac.open("main").status().unwrap().delete_pending);
    std::fs::remove_dir_all(&disk).unwrap();
    std::fs::rename(&aside, &disk).unwrap();
    let r = mac.open("main").delete_remote(&mac.home).await.unwrap();
    assert_eq!((r.files, r.bytes), (all.files, all.bytes));
    assert!(backup::list_sets(&mac.home).unwrap().is_empty());
}

/// Each way in which a delete can fail keeps this Mac's record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a16_a_failed_listing_or_move_keeps_the_record() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (mut b, key) = mac.init("main", &disk).await;
    b.run().await.unwrap();
    drop(b);
    let before = stored(&disk);
    // The listing, the look at both copies of the settings, and the first move.
    for calls in 0..4 {
        let faulty = Arc::new(FaultyBackend::new(at(&disk), 0.0, 6));
        faulty.set_crash_after(Some(calls));
        let b = Backup::open(&mac.home, "main", faulty, params()).unwrap();
        assert!(b.delete_remote(&mac.home).await.is_err());
        assert_eq!(stored(&disk), before);
        assert_eq!(backup::list_sets(&mac.home).unwrap(), ["main"]);
    }
    assert_eq!(versions(&disk, &key).await, [1], "still a whole backup");
    // Forget is a separate thing: it touches nothing in the folder.
    Backup::forget(&mac.home, "main").unwrap();
    assert_eq!(stored(&disk), before);
}

/// Settings under this backup's name that this Mac did not write are another backup's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a16_settings_of_another_backup_with_the_same_key_stay() {
    let mac = Mac::new();
    let (disk, other) = (mac.path("disk"), mac.path("other"));
    let (mut b, key) = mac.init("main", &disk).await;
    b.run().await.unwrap();
    let (mut b2, _) = Backup::init(
        &mac.home,
        "second",
        local(&other),
        at(&other),
        options(&[&mac.docs], Some(key_of(&key)), &mac.usb),
    )
    .await
    .unwrap();
    b2.run().await.unwrap();
    // What the old way of setting up did: the second backup's settings over the first one's.
    let mine = stored(&disk);
    for (name, data) in stored(&other) {
        std::fs::write(disk.join("LockTight").join(name), data).unwrap();
    }
    assert_eq!(versions(&disk, &key).await, [1]);
    let r = b.delete_remote(&mac.home).await.unwrap();
    assert_eq!(r.files as usize, mine.len() - 2, "all but the settings");
    assert_eq!(r.notes.len(), 1, "{r:?}");
    assert_eq!(stored(&disk), stored(&other), "the second backup is whole");

    // The same with a record from before LockTight noted what it wrote.
    let (b3, _) = mac.init("third", &other).await;
    drop(b3);
    mac.edit_state("third", |s| {
        s.as_object_mut().unwrap().remove("settings_sums");
    });
    let r = mac.open("third").delete_remote(&mac.home).await.unwrap();
    assert_eq!(r.files, 1);
    assert_eq!(versions(&other, &key).await, [1]);
}

/// Part of the backup is in another folder (an older version began a second one when the first
/// was not there): the delete says so, and takes both when it is shown the other one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a16_versions_in_another_folder_are_not_forgotten() {
    let mac = Mac::new();
    let (first, second) = (mac.path("first"), mac.path("second"));
    let (mut b, key) = mac.init("main", &first).await;
    b.run().await.unwrap();
    b.run().await.unwrap();
    std::fs::create_dir_all(second.join("LockTight")).unwrap();
    let index = index_of(&first, &key, 1).await;
    std::fs::rename(
        &index,
        second.join("LockTight").join(index.file_name().unwrap()),
    )
    .unwrap();
    let e = b.delete_remote(&mac.home).await.unwrap_err().to_string();
    assert!(e.contains("version 1") && e.contains("set-target"), "{e}");
    assert!(stored(&first).is_empty());
    assert_eq!(stored(&second).len(), 1);
    let mut b = Backup::open(&mac.home, "main", at(&second), params()).unwrap();
    b.set_target(&local(&second)).await.unwrap();
    let r = b.delete_remote(&mac.home).await.unwrap();
    assert_eq!(r.generations[0].versions, [2, 1]);
    assert!(stored(&second).is_empty());
}

/// Pointing a half-deleted backup at one folder does not forget what is in a third one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a16_a_half_deleted_backup_accounts_for_every_version() {
    let mac = Mac::new();
    let (first, second, third) = (mac.path("first"), mac.path("second"), mac.path("third"));
    let (mut b, key) = mac.init("main", &first).await;
    b.run().await.unwrap();
    b.pin(Some(1)).unwrap();
    b.run().await.unwrap();
    b.run().await.unwrap();
    for (n, to) in [(2, &second), (1, &third)] {
        let index = index_of(&first, &key, n).await;
        std::fs::create_dir_all(to.join("LockTight")).unwrap();
        std::fs::rename(
            &index,
            to.join("LockTight").join(index.file_name().unwrap()),
        )
        .unwrap();
    }
    let e = b.delete_remote(&mac.home).await.unwrap_err().to_string();
    assert!(e.contains("version 1, 2"), "{e}");
    let mut b = Backup::open(&mac.home, "main", at(&second), params()).unwrap();
    b.set_target(&local(&second)).await.unwrap();
    let e = b.delete_remote(&mac.home).await.unwrap_err().to_string();
    assert!(e.contains("version 1 "), "{e}");
    assert_eq!(stored(&third).len(), 1);
    let mut b = Backup::open(&mac.home, "main", at(&third), params()).unwrap();
    b.set_target(&local(&third)).await.unwrap();
    let r = b.delete_remote(&mac.home).await.unwrap();
    assert_eq!(r.generations[0].versions, [3, 2, 1]);
    assert!(stored(&third).is_empty());
}

// ----------------------------------------------------------------------------------------- A17

/// The person says where the moved folder is: checked, and nothing is uploaded again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a17_a_backup_can_be_pointed_to_its_moved_folder() {
    let mac = Mac::new();
    let (disk, moved) = (mac.path("disk"), mac.path("moved/here"));
    let (mut b, key) = mac.init("main", &disk).await;
    let problem = |mac: &Mac| mac.open("main").status().unwrap().target_problem;
    assert_eq!(problem(&mac), None, "nothing is lost before the first run");
    b.run().await.unwrap();
    drop(b);
    assert_eq!(problem(&mac), None);
    std::fs::create_dir_all(mac.path("moved")).unwrap();
    std::fs::rename(&disk, &moved).unwrap();
    assert_eq!(problem(&mac), Some("missing"));
    std::fs::create_dir_all(disk.join("LockTight")).unwrap();
    assert_eq!(problem(&mac), Some("empty"));

    // Neither an empty place, nor another backup's, nor one inside a source is taken.
    mac.init("neighbour", &mac.path("theirs")).await;
    write(&mac.docs.join("in/LockTight/x"), b"x");
    for wrong in [
        disk.clone(),
        mac.path("nowhere"),
        mac.path("theirs"),
        mac.docs.join("in"),
    ] {
        let before = tree(&mac.path(""));
        let mut b = Backup::open(&mac.home, "main", at(&wrong), params()).unwrap();
        assert!(b.set_target(&local(&wrong)).await.is_err());
        assert_eq!(
            backup::load_state(&mac.home, "main").unwrap().target,
            local(&disk)
        );
        let mut after = tree(&mac.path(""));
        after.retain(|k, _| !k.starts_with("home/"));
        assert!(after.iter().all(|(k, v)| before.get(k) == Some(v)));
        assert!(!mac.path("nowhere").exists());
    }
    std::fs::remove_dir_all(mac.docs.join("in")).unwrap();

    let mut b = Backup::open(&mac.home, "main", at(&moved), params()).unwrap();
    let r = b.set_target(&local(&relative(&moved))).await.unwrap();
    assert_eq!(r.target, format!("local:{}", moved.display()));
    assert_eq!((r.versions, r.versions_missing), (vec![1], vec![]));
    assert!(!r.started_again);
    drop(b);
    assert_eq!(problem(&mac), None);
    let r = mac.run("main").await.unwrap();
    assert_eq!((r.version, r.files_uploaded), (2, 0), "{r:?}");
    assert!(r.damaged_blobs.is_empty() && r.warnings.is_empty(), "{r:?}");
    assert_eq!(versions(&moved, &key).await, [2, 1]);

    // A folder chosen by its LockTight folder means the one around it.
    use locktight_core::backup::target::resolve_existing;
    for chosen in [&moved, &moved.join("LockTight")] {
        assert_eq!(resolve_existing(&local(chosen)).unwrap(), local(&moved));
    }
}

/// Beginning again is a choice of its own, and only in a place without files of this backup.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a17_a_backup_can_be_started_again_on_purpose() {
    let mac = Mac::new();
    let (old, new) = (mac.path("old"), mac.path("new"));
    let (mut b, key) = mac.init("main", &old).await;
    b.run().await.unwrap();
    b.run().await.unwrap();
    b.pin(Some(1)).unwrap();
    let before = tree(&old);
    let e = b.start_again(&local(&old)).await.unwrap_err();
    assert!(matches!(e, Error::Exists(_)), "{e}");
    drop(b);
    // Nor where another backup with this key is.
    let theirs = mac.path("theirs");
    Backup::init(
        &mac.other_home(),
        "main",
        local(&theirs),
        at(&theirs),
        options(&[&mac.docs], Some(key_of(&key)), &mac.usb),
    )
    .await
    .unwrap();
    let mut b = Backup::open(&mac.home, "main", at(&theirs), params()).unwrap();
    assert!(b.start_again(&local(&theirs)).await.is_err());
    assert_eq!(b.state.target, local(&old));
    drop(b);

    let mut b = Backup::open(&mac.home, "main", at(&new), params()).unwrap();
    let r = b.start_again(&local(&new)).await.unwrap();
    assert!(r.started_again && r.versions.is_empty());
    drop(b);
    let s = mac.open("main").status().unwrap();
    assert_eq!((s.target_problem, s.versions.len()), (None, 0));
    assert!(!s.needs_key_check, "it is the same key");
    let r = mac.run("main").await.unwrap();
    assert_eq!((r.version, r.files_uploaded), (3, 1), "numbers go on");
    assert_eq!(versions(&new, &key).await, [3]);
    assert_eq!(tree(&old), before, "the old place is as it was");
    // The old one is still this backup's: the person may go back to it.
    let mut b = Backup::open(&mac.home, "main", at(&old), params()).unwrap();
    let r = b.set_target(&local(&old)).await.unwrap();
    assert_eq!((r.versions, r.versions_missing), (vec![2, 1], vec![3]));
    // What is not there does not count as one of the two versions to keep.
    let r = b.run().await.unwrap();
    assert!(r.damaged_blobs.is_empty(), "{r:?}");
    assert_eq!(versions(&old, &key).await, [4, 2, 1]);
    b.run().await.unwrap();
    assert_eq!(versions(&old, &key).await, [5, 4]);
}

/// A folder that goes away while a backup is written gets no substitute.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a17_storage_for_a_backup_makes_no_folder_by_itself() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let b = LocalBackend::new(&disk);
    let data = || bytes::Bytes::from_static(b"x");
    let kind = ObjectKind::Catalog;
    assert!(b.put_named(kind, "a", data()).await.is_err());
    assert!(b.create_named(kind, "a", data()).await.is_err());
    assert!(b.begin_blob(&[1; 16], 10).await.is_err());
    assert!(b.trash("a").await.is_err());
    assert!(b.delete("a").await.is_err());
    let e = b.list().await.unwrap_err();
    assert!(matches!(e, Error::StorageGone(_)), "{e}");
    assert!(!disk.exists());
    b.prepare().await.unwrap();
    b.put_named(kind, "a", data()).await.unwrap();
    b.trash("a").await.unwrap();
    // Looking for a backup makes nothing either.
    let key = BackupKey::generate();
    assert!(Source::open(at(&mac.path("typo")), &key).await.is_err());
    assert!(!mac.path("typo").exists());
}

/// A backup that has run before never starts over in a folder that is not its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a17_a_moved_target_gets_no_substitute() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (mut b, key) = mac.init("main", &disk).await;
    b.run().await.unwrap();
    let aside = mac.path("aside");
    std::fs::rename(&disk, &aside).unwrap();
    write(&mac.docs.join("b.txt"), b"another");
    let kept = tree(&aside);
    let e = mac.run("main").await.unwrap_err();
    assert!(matches!(e, Error::NotFound(_)), "{e}");
    assert!(!disk.exists(), "a substitute was made");
    // An empty folder in its place (a disk that is not mounted, for one) is not it either.
    for made in [disk.clone(), disk.join("LockTight")] {
        std::fs::create_dir_all(&made).unwrap();
        let before = tree(&disk);
        assert!(mac.run("main").await.is_err());
        assert!(
            mac.open("main")
                .new_key(Some(mac.usb.clone()), None, false)
                .await
                .is_err()
        );
        assert_eq!(tree(&disk), before);
    }
    // Nor is one with somebody else's files.
    let (mut n, _) = mac.init("neighbour", &disk).await;
    n.run().await.unwrap();
    let before = tree(&disk);
    assert!(mac.run("main").await.is_err());
    assert_eq!(tree(&disk), before);
    assert_eq!(tree(&aside), kept);

    // Connected again: both versions are in one place.
    std::fs::remove_dir_all(&disk).unwrap();
    std::fs::rename(&aside, &disk).unwrap();
    let r = mac.run("main").await.unwrap();
    assert_eq!((r.version, r.versions_kept.clone()), (2, vec![2, 1]));
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    assert_eq!(versions(&disk, &key).await, [2, 1]);
}

/// `p` as seen from the folder the tests run in.
fn relative(p: &Path) -> PathBuf {
    let here = std::env::current_dir().unwrap().canonicalize().unwrap();
    let mut out: PathBuf = here.components().skip(1).map(|_| "..").collect();
    out.extend(p.components().skip(1));
    assert!(out.is_relative() && out.parent().unwrap().exists());
    out
}

/// A place given as seen from the working folder is saved as what it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a17_a_target_is_saved_as_a_full_path() {
    let mac = Mac::new();
    std::fs::create_dir_all(mac.path("real")).unwrap();
    std::os::unix::fs::symlink(mac.path("real"), mac.path("link")).unwrap();
    for (i, (given, saved)) in [
        (relative(&mac.path("new")), mac.path("new")),
        (mac.path("link/x/../y"), mac.path("real/y")),
        (mac.path("link"), mac.path("real")),
    ]
    .into_iter()
    .enumerate()
    {
        let set = format!("set{i}");
        let (mut b, key) = mac.init(&set, &given).await;
        assert_eq!(b.state.target, local(&saved));
        assert_eq!(
            backup::load_state(&mac.home, &set).unwrap().target,
            local(&saved)
        );
        b.run().await.unwrap();
        assert_eq!(versions(&saved, &key).await, [1]);
    }
    let r = Backup::init(
        &mac.home,
        "none",
        local(Path::new("")),
        at(&mac.path("none")),
        options(&[&mac.docs], None, &mac.usb),
    )
    .await;
    assert!(matches!(r.err(), Some(Error::Invalid(_))));
}

/// An older version saved the path as it was typed. It could mean any folder now.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a17_a_saved_relative_path_waits_for_the_person() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (mut b, _) = mac.init("main", &disk).await;
    b.run().await.unwrap();
    drop(b);
    let typed = relative(&disk);
    mac.edit_state("main", |s| s["target"]["path"] = typed.to_str().into());
    let before = tree(&disk);
    for e in [
        mac.run("main").await.err(),
        mac.open("main").delete_remote(&mac.home).await.err(),
        (mac.open("main"))
            .new_key(Some(mac.usb.clone()), None, false)
            .await
            .err(),
    ] {
        let e = e.expect("a relative path was used").to_string();
        assert!(e.contains("set-target"), "{e}");
    }
    assert_eq!(tree(&disk), before);
    assert_eq!(backup::list_sets(&mac.home).unwrap(), ["main"]);
}

/// Only the settings are gone: this Mac still writes them again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a17_missing_settings_next_to_the_backup_are_repaired() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (mut b, key) = mac.init("main", &disk).await;
    let settings = stored(&disk).into_keys().next().unwrap();
    b.run().await.unwrap();
    // Without one of the two copies nothing is wrong.
    for copy in [settings.clone(), format!("{settings}~2")] {
        assert_eq!(versions(&disk, &key).await, [1]);
        std::fs::remove_file(disk.join("LockTight").join(copy)).unwrap();
    }
    assert!(versions(&disk, &key).await.is_empty());
    let r = mac.run("main").await.unwrap();
    assert!(r.warnings.iter().any(|w| w.contains("settings")));
    assert_eq!(versions(&disk, &key).await, [2, 1]);
}

/// Google Drive, as far as a listing tells: another account shows none of the backup's files.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a17_an_empty_drive_is_not_the_backups_place() {
    let mac = Mac::new();
    let (mine, other) = (mac.path("my-account"), mac.path("other-account"));
    at(&other).prepare().await.unwrap();
    let (mut b, _) = Backup::init(
        &mac.home,
        "main",
        BackendSpec::Drive,
        at(&mine),
        options(&[&mac.docs], None, &mac.usb),
    )
    .await
    .unwrap();
    let key = key_in(&b.state.key_saved_path.clone().unwrap().to_string_lossy());
    b.verify_key(&key, None).unwrap();
    b.run().await.unwrap();
    drop(b);
    let on = |p: &Path| Backup::open(&mac.home, "main", at(p), params()).unwrap();
    assert_eq!(on(&mine).status().unwrap().target_problem, None);
    let e = on(&other).run().await.unwrap_err();
    assert!(e.to_string().contains("Google account"), "{e}");
    assert!(stored(&other).is_empty());
    assert_eq!(on(&other).status().unwrap().target_problem, Some("empty"));
    assert!(on(&other).delete_remote(&mac.home).await.is_err());
    assert_eq!(on(&mine).run().await.unwrap().versions_kept, [2, 1]);
    assert_eq!(on(&mine).status().unwrap().target_problem, None);
}

// ----------------------------------------------------------------------------------------- A18

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a18_paths_that_match_nothing_are_named_before_anything_is_written() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    write(&mac.docs.join("sub/b.txt"), b"two");
    std::fs::create_dir_all(mac.docs.join("empty")).unwrap();
    let (mut b, key) = mac.init("main", &disk).await;
    b.run().await.unwrap();
    let out = mac.path("out");
    let get = |paths: &'static [&'static str]| {
        let (disk, key, out) = (&disk, &key, &out);
        async move { restore(disk, key, VersionSel::Latest, out, paths, false).await }
    };
    let e = get(&["Docs/a.txt", "Docs/no.txt", "Docs/su", "Docs/no.txt"])
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("Docs/no.txt") && e.contains("Docs/su"), "{e}");
    assert!(!e.contains("Docs/a.txt"), "{e}");
    assert_eq!(e.matches("no.txt").count(), 1, "{e}");
    assert!(!out.exists(), "something was written");
    // The same file asked for twice, and through its folder, counts once.
    let r = get(&[
        "Docs/sub/b.txt",
        "Docs/sub/",
        "/Docs/sub/b.txt",
        "Docs/empty",
    ])
    .await
    .unwrap();
    assert_eq!(r.files_restored, 1, "{r:?}");
    assert!(r.skipped_existing.is_empty(), "{r:?}");
    let names: Vec<String> = tree(&out).into_keys().collect();
    assert_eq!(
        names,
        ["Docs/", "Docs/empty/", "Docs/sub/", "Docs/sub/b.txt"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a18_the_rest_is_restored_on_request() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    write(&mac.docs.join("b.txt"), b"two");
    let (mut b, key) = mac.init("main", &disk).await;
    b.run().await.unwrap();
    let src = Source::open(at(&disk), &key).await.unwrap();
    let out = mac.path("out");
    let opts = |paths: &[&str]| RestoreOptions {
        paths: paths.iter().map(|p| p.to_string()).collect(),
        partial: true,
        ..Default::default()
    };
    // Nothing of it is there: that is no partial restore.
    let e = src
        .restore_with(VersionSel::Latest, &out, &opts(&["no", "Docs/no"]))
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("no, Docs/no") && !e.contains("--partial"), "{e}");
    assert!(!out.exists());
    let r = src
        .restore_with(
            VersionSel::Latest,
            &out,
            &opts(&["Docs/a.txt", "Docs/no", "/Docs/no/"]),
        )
        .await
        .unwrap();
    assert_eq!(
        (r.files_restored, r.missing.clone()),
        (1, vec!["Docs/no".into()])
    );
    assert_eq!(serde_json::to_value(&r).unwrap()["missing"][0], "Docs/no");
    let names: Vec<String> = tree(&out).into_keys().collect();
    assert_eq!(names, ["Docs/", "Docs/a.txt"]);
}
