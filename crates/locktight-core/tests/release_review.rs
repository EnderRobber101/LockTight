//! Regression tests for the backup part of the release review of 24 December 2026: a backup that
//! could not read everything never costs the last good copy.

use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::backup::key::BackupKey;
use locktight_core::backup::restore::{RestoreReport, Source, VersionSel};
use locktight_core::backup::{self, Backup, BackupParams, InitOptions, RunReport};
use locktight_core::error::{Error, Result};
use locktight_core::home::Home;
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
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
}

fn key_in(file: &str) -> BackupKey {
    BackupKey::parse(&std::fs::read_to_string(file).unwrap(), None).unwrap()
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

fn set_readable(p: &Path, on: bool) {
    let mode = if on { 0o755 } else { 0o000 };
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

impl Mac {
    /// A backup of Docs and Other with one version, each with a file that is only there.
    async fn two_folders(&self, disk: &Path) -> (BackupKey, PathBuf) {
        let other = self.path("Other");
        write(&other.join("b.txt"), b"two");
        let (mut b, rep) = Backup::init(
            &self.home,
            "main",
            local(disk),
            at(disk),
            options(&[&self.docs, &other], None, &self.usb),
        )
        .await
        .unwrap();
        let key = key_in(&rep.key_file.unwrap());
        b.verify_key(&key, None).unwrap();
        b.run().await.unwrap();
        (key, other)
    }

    async fn open_new(&self, disk: &Path, folder: &Path) -> Backup {
        let (mut b, rep) = Backup::init(
            &self.home,
            "main",
            local(disk),
            at(disk),
            options(&[folder], None, &self.usb),
        )
        .await
        .unwrap();
        b.verify_key(&key_in(&rep.key_file.unwrap()), None).unwrap();
        b
    }

    async fn new_key(&self, set: &str) -> BackupKey {
        let mut b = self.open(set);
        let rep = b
            .new_key(Some(self.usb.clone()), None, false)
            .await
            .unwrap();
        let key = key_in(&rep.key_file.unwrap());
        b.verify_key(&key, None).unwrap();
        key
    }

    /// Whether `key` still gets `path` back with these contents, on a Mac that has only the key.
    async fn restores(&self, disk: &Path, key: &BackupKey, path: &str, data: &[u8]) -> bool {
        let n = hex::encode(locktight_core::crypto::random_array::<4>());
        let dest = self.path(&format!("restored-{n}"));
        restore(disk, key, VersionSel::Latest, &dest, &[path], false)
            .await
            .is_ok_and(|r| r.problems.is_empty())
            && std::fs::read(dest.join(path)).is_ok_and(|b| b == data)
    }
}

// ------------------------------------------------------------------------------ a new backup key

/// The only folder is not there: no version is made, and the old key goes on restoring.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_key_without_its_only_folder_keeps_the_old_backup() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (mut b, old) = mac.init("main", &disk).await;
    b.run().await.unwrap();
    drop(b);
    let new = mac.new_key("main").await;
    let away = mac.path("away");
    std::fs::rename(&mac.docs, &away).unwrap();
    let before = stored(&disk);

    for _ in 0..3 {
        let e = mac
            .run("main")
            .await
            .expect_err("there was nothing to back up");
        assert!(e.to_string().contains("Docs"), "{e}");
        assert_eq!(stored(&disk), before);
        assert!(mac.restores(&disk, &old, "Docs/a.txt", b"one").await);
    }
    // An empty folder in its place is what a disk leaves that is not connected.
    std::fs::create_dir(&mac.docs).unwrap();
    mac.run("main").await.expect_err("the folder is empty");
    assert!(mac.restores(&disk, &old, "Docs/a.txt", b"one").await);
    std::fs::remove_dir(&mac.docs).unwrap();

    // It is back: the new backup is complete, and then the old one goes, to the trash.
    std::fs::rename(&away, &mac.docs).unwrap();
    mac.run("main").await.unwrap();
    assert!(mac.restores(&disk, &new, "Docs/a.txt", b"one").await);
    assert!(Source::open(at(&disk), &old).await.is_err());
    let trash = tree(&disk.join("LockTight/Trash"));
    for name in before.keys() {
        let kept = stored(&disk).contains_key(name) || trash.contains_key(name);
        assert!(kept, "{name} was deleted for good");
    }
}

/// One of two folders is not there: the other one is backed up, and nothing is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_key_without_one_of_two_folders_keeps_the_old_backup() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (old, _) = mac.two_folders(&disk).await;
    let new = mac.new_key("main").await;
    let away = mac.path("away");
    std::fs::rename(&mac.docs, &away).unwrap();

    // However often it runs, and also after LockTight was started again.
    for _ in 0..4 {
        mac.run("main").await.unwrap();
        assert!(mac.restores(&disk, &old, "Docs/a.txt", b"one").await);
        assert!(mac.restores(&disk, &old, "Other/b.txt", b"two").await);
        assert!(mac.restores(&disk, &new, "Other/b.txt", b"two").await);
        assert!(!mac.restores(&disk, &new, "Docs/a.txt", b"one").await);
    }
    std::fs::rename(&away, &mac.docs).unwrap();
    mac.run("main").await.unwrap();
    assert!(mac.restores(&disk, &new, "Docs/a.txt", b"one").await);
    assert!(mac.restores(&disk, &new, "Other/b.txt", b"two").await);
    assert!(Source::open(at(&disk), &old).await.is_err());
}

/// A folder inside, or one file, that cannot be read counts as much as a whole folder.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_key_with_something_unreadable_keeps_the_old_backup() {
    for one_file in [false, true] {
        let mac = Mac::new();
        let disk = mac.path("disk");
        write(&mac.docs.join("in/deep/c.txt"), b"three");
        let (mut b, old) = mac.init("main", &disk).await;
        b.run().await.unwrap();
        drop(b);
        let new = mac.new_key("main").await;
        let shut = if one_file {
            mac.docs.join("in/deep/c.txt")
        } else {
            mac.docs.join("in/deep")
        };
        set_readable(&shut, false);
        for _ in 0..3 {
            mac.run("main").await.unwrap();
            assert!(mac.restores(&disk, &new, "Docs/a.txt", b"one").await);
            assert!(
                mac.restores(&disk, &old, "Docs/in/deep/c.txt", b"three")
                    .await
            );
        }
        set_readable(&shut, true);
        mac.run("main").await.unwrap();
        assert!(
            mac.restores(&disk, &new, "Docs/in/deep/c.txt", b"three")
                .await
        );
        assert!(Source::open(at(&disk), &old).await.is_err());
    }
}

// ------------------------------------------------------------------------------ ordinary backups

/// A folder that is not there keeps its last copy in every version, however long that lasts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_folder_keeps_its_last_copy() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (key, other) = mac.two_folders(&disk).await;
    let away = mac.path("away");
    std::fs::rename(&mac.docs, &away).unwrap();
    for i in 0..5 {
        write(&other.join("b.txt"), format!("edit {i}").as_bytes());
        let r = mac.run("main").await.unwrap();
        assert!(r.warnings.iter().any(|w| w.contains("Docs")), "{r:?}");
        assert!(mac.restores(&disk, &key, "Docs/a.txt", b"one").await, "{i}");
        let now = format!("edit {i}");
        assert!(
            mac.restores(&disk, &key, "Other/b.txt", now.as_bytes())
                .await
        );
    }
    // Back, with a change under the same size and time: the contents decide.
    std::fs::rename(&away, &mac.docs).unwrap();
    let t = std::fs::metadata(mac.docs.join("a.txt"))
        .unwrap()
        .modified()
        .unwrap();
    write(&mac.docs.join("a.txt"), b"uno");
    let f = std::fs::File::options()
        .write(true)
        .open(mac.docs.join("a.txt"))
        .unwrap();
    f.set_modified(t).unwrap();
    drop(f);
    let r = mac.run("main").await.unwrap();
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    assert!(mac.restores(&disk, &key, "Docs/a.txt", b"uno").await);
}

/// Folders inside that cannot be read, and a folder that is empty all at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_or_empty_folder_keeps_its_last_copy() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    write(&mac.docs.join("in/c.txt"), b"three");
    let (key, other) = mac.two_folders(&disk).await;
    set_readable(&mac.docs.join("in"), false);
    let away = mac.path("away");
    std::fs::rename(&other, &away).unwrap();
    std::fs::create_dir(&other).unwrap();
    for _ in 0..4 {
        write(&mac.docs.join("new.txt"), b"new");
        let r = mac.run("main").await.unwrap();
        assert_eq!(r.warnings.len(), 2, "{:?}", r.warnings);
        assert!(mac.restores(&disk, &key, "Docs/in/c.txt", b"three").await);
        assert!(mac.restores(&disk, &key, "Other/b.txt", b"two").await);
        assert!(mac.restores(&disk, &key, "Docs/new.txt", b"new").await);
    }
    set_readable(&mac.docs.join("in"), true);
    // Files that the person deleted still go, as they always did.
    std::fs::remove_file(mac.docs.join("in/c.txt")).unwrap();
    std::fs::remove_dir(&other).unwrap();
    std::fs::rename(&away, &other).unwrap();
    let r = mac.run("main").await.unwrap();
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    assert!(!mac.restores(&disk, &key, "Docs/in/c.txt", b"three").await);
}

/// A changed file that cannot be read keeps its last copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_file_that_cannot_be_read_keeps_its_last_copy() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (key, _) = mac.two_folders(&disk).await;
    let a = mac.docs.join("a.txt");
    write(&a, b"changed and longer");
    set_readable(&a, false);
    for _ in 0..4 {
        let r = mac.run("main").await.unwrap();
        assert!(r.warnings.iter().any(|w| w.contains("a.txt")), "{r:?}");
        assert!(mac.restores(&disk, &key, "Docs/a.txt", b"one").await);
    }
    set_readable(&a, true);
    mac.run("main").await.unwrap();
    assert!(
        mac.restores(&disk, &key, "Docs/a.txt", b"changed and longer")
            .await
    );
}

/// Two folders of one name: the one that is there never takes the other one's place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folders_of_one_name_keep_their_names() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let second = mac.path("deeper/Docs");
    write(&second.join("a.txt"), b"another");
    let (mut b, rep) = Backup::init(
        &mac.home,
        "main",
        local(&disk),
        at(&disk),
        options(&[&mac.docs, &second], None, &mac.usb),
    )
    .await
    .unwrap();
    let key = key_in(&rep.key_file.unwrap());
    b.verify_key(&key, None).unwrap();
    b.run().await.unwrap();
    drop(b);
    std::fs::rename(&mac.docs, mac.path("away")).unwrap();
    for _ in 0..4 {
        mac.run("main").await.unwrap();
        assert!(mac.restores(&disk, &key, "Docs/a.txt", b"one").await);
        assert!(
            mac.restores(&disk, &key, "Docs (2)/a.txt", b"another")
                .await
        );
    }
}

// ------------------------------------------------------------- what only the old backup has

fn record(mac: &Mac) -> rusqlite::Connection {
    let dir = backup::backups_dir(&mac.home).join("main");
    rusqlite::Connection::open(dir.join("index.db")).unwrap()
}

/// A folder taken off the list, or a name skipped from now on, after the key was changed: the
/// person is shown what is only in the old backup, and only they give it up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_only_the_old_backup_has_goes_only_on_request() {
    for skip_a_name in [false, true] {
        let mac = Mac::new();
        let disk = mac.path("disk");
        write(&mac.docs.join("draft.old"), b"draft");
        let (old, other) = mac.two_folders(&disk).await;
        let new = mac.new_key("main").await;
        assert!(
            mac.open("main").status().unwrap().old_backups[0]
                .only_there
                .is_none()
        );
        let now = mac.open("main").old_backups_now().unwrap();
        assert_eq!((now.len(), now[0].only_there), (1, Some(3)), "{now:?}");

        let mut b = mac.open("main");
        let lost = if skip_a_name {
            b.set_excludes(vec!["*.old".into()]).unwrap();
            mac.docs.join("draft.old")
        } else {
            b.set_folders(vec![mac.docs.clone()]).unwrap();
            other.join("b.txt")
        };
        drop(b);
        for _ in 0..3 {
            let r = mac.run("main").await.unwrap();
            assert_eq!(r.old_backups.len(), 1, "{r:?}");
            assert_eq!(r.old_files_trashed, 0);
            let said = &mac.open("main").status().unwrap().old_backups[0];
            assert_eq!(said.only_there, Some(1), "{said:?}");
            assert_eq!(said.examples, [lost.to_string_lossy().into_owned()]);
            assert_eq!(said.versions.len(), 1);
            assert!(mac.restores(&disk, &old, "Other/b.txt", b"two").await);
        }
        let before = stored(&disk);
        let r = mac.open("main").delete_old_backups().await.unwrap();
        assert!(r.old_files_trashed >= 3, "{r:?}");
        assert!(Source::open(at(&disk), &old).await.is_err());
        assert!(mac.restores(&disk, &new, "Docs/a.txt", b"one").await);
        assert!(mac.open("main").status().unwrap().old_backups.is_empty());
        let trash = tree(&disk.join("LockTight/Trash"));
        let now = stored(&disk);
        assert!(
            before
                .keys()
                .all(|n| now.contains_key(n) || trash.contains_key(n))
        );
        let left: Vec<_> = std::fs::read_dir(backup::backups_dir(&mac.home).join("main"))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("earlier-"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
        // From the trash, the old backup is whole again.
        for name in trash.keys() {
            let to = disk.join("LockTight").join(name);
            std::fs::rename(disk.join("LockTight/Trash").join(name), to).unwrap();
        }
        assert!(mac.restores(&disk, &old, "Other/b.txt", b"two").await);
    }
}

/// Before somebody gives up the old backup, they are told all that goes with it: also a file that
/// was deleted on this Mac, and the version that they pinned.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn giving_up_an_old_backup_names_deleted_files_and_the_pinned_version() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let gone = mac.docs.join("gone.txt");
    write(&gone, b"only in the old backup");
    let (_, other) = mac.two_folders(&disk).await;
    mac.open("main").pin(Some(1)).unwrap();
    mac.new_key("main").await;
    std::fs::remove_file(&gone).unwrap();
    mac.run("main").await.unwrap();
    let b = mac.open("main");
    let now = b.old_backups_now().unwrap();
    assert_eq!(now, b.status().unwrap().old_backups);
    let o = &now[0];
    assert_eq!((o.only_there, o.deleted, o.pinned), (Some(1), 1, Some(1)));
    assert_eq!(o.examples, [gone.to_string_lossy()]);
    assert!(o.why.contains("which you pinned"), "{o:?}");
    drop(b);
    // Files that keep it come first.
    let away = mac.path("away");
    std::fs::rename(&other, &away).unwrap();
    mac.open("main")
        .set_folders(vec![mac.docs.clone()])
        .unwrap();
    mac.run("main").await.unwrap();
    let o = mac.open("main").old_backups_now().unwrap().remove(0);
    assert_eq!((o.only_there, o.deleted), (Some(2), 1));
    let lost = [other.join("b.txt"), gone].map(|p| p.to_string_lossy().into_owned());
    assert_eq!(o.examples, lost);
    assert!(o.why.starts_with("1 file is only in it"), "{o:?}");
}

/// A folder inside another one on the list needs no line of its own, and a file that the person
/// deleted holds nothing back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_backup_goes_when_everything_is_accounted_for() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    write(&mac.path("all/Docs/a.txt"), b"one");
    write(&mac.path("all/Docs/gone.txt"), b"deleted later");
    let mut b = mac.open_new(&disk, &mac.path("all/Docs")).await;
    b.run().await.unwrap();
    drop(b);
    mac.new_key("main").await;
    std::fs::remove_file(mac.path("all/Docs/gone.txt")).unwrap();
    mac.open("main").set_folders(vec![mac.path("all")]).unwrap();
    let r = mac.run("main").await.unwrap();
    assert!(
        r.old_backups.is_empty() && r.old_files_trashed >= 3,
        "{r:?}"
    );
}

/// The version that the person pinned stays until they say otherwise.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pinned_version_of_the_old_key_stays() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (mut b, old) = mac.init("main", &disk).await;
    b.run().await.unwrap();
    b.pin(Some(1)).unwrap();
    drop(b);
    mac.new_key("main").await;
    let r = mac.run("main").await.unwrap();
    assert!(r.old_backups[0].why.contains("pinned"), "{r:?}");
    assert!(mac.restores(&disk, &old, "Docs/a.txt", b"one").await);
}

/// Without a new backup that is really there, the old one stays: here its list of files is
/// swapped for something else right after it was written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_backup_that_is_not_whole_replaces_nothing() {
    use locktight_core::backend::{Backend, BlobUpload, ObjectInfo, ObjectKind};
    struct Cut(LocalBackend, &'static str);
    #[async_trait::async_trait]
    impl Backend for Cut {
        fn describe(&self) -> String {
            self.0.describe()
        }
        async fn prepare(&self) -> Result<()> {
            self.0.prepare().await
        }
        async fn put_named(&self, k: ObjectKind, n: &str, d: bytes::Bytes) -> Result<String> {
            let mut d = d.to_vec();
            if self.1 == "list" {
                let half = d.len() / 2;
                d[half] ^= 1;
            }
            self.0.put_named(k, n, d.into()).await
        }
        async fn create_named(&self, k: ObjectKind, n: &str, d: bytes::Bytes) -> Result<String> {
            self.0.create_named(k, n, d).await
        }
        async fn get_named(&self, k: ObjectKind, n: &str) -> Result<Option<bytes::Bytes>> {
            self.0.get_named(k, n).await
        }
        async fn list(&self) -> Result<Vec<ObjectInfo>> {
            let mut l = self.0.list().await?;
            if self.1 == "blob" {
                l.iter_mut()
                    .filter(|o| o.size == MIB)
                    .for_each(|o| o.size -= 1);
            }
            Ok(l)
        }
        async fn begin_blob(&self, id: &[u8; 16], total: u64) -> Result<Box<dyn BlobUpload>> {
            self.0.begin_blob(id, total).await
        }
        async fn read_range(&self, id: &str, o: u64, n: u64) -> Result<bytes::Bytes> {
            self.0.read_range(id, o, n).await
        }
        async fn delete(&self, id: &str) -> Result<()> {
            self.0.delete(id).await
        }
        async fn trash(&self, id: &str) -> Result<()> {
            self.0.trash(id).await
        }
    }
    for what in ["list", "blob"] {
        let mac = Mac::new();
        let disk = mac.path("disk");
        let (mut b, old) = mac.init("main", &disk).await;
        b.run().await.unwrap();
        drop(b);
        let new = mac.new_key("main").await;
        let cut: DynBackend = Arc::new(Cut(LocalBackend::new(&disk), what));
        let mut b = Backup::open(&mac.home, "main", cut, params()).unwrap();
        let r = b.run().await.unwrap();
        assert!(
            r.old_backups[0].why.contains("could not be checked"),
            "{r:?}"
        );
        assert!(mac.restores(&disk, &old, "Docs/a.txt", b"one").await);
        drop(b);
        mac.run("main").await.unwrap();
        assert!(mac.restores(&disk, &new, "Docs/a.txt", b"one").await);
        assert!(Source::open(at(&disk), &old).await.is_err());
    }
}

/// The run that would replace the old backup is stopped, or its computer is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_run_after_a_new_key_loses_nothing() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (old, _) = mac.two_folders(&disk).await;
    let new = mac.new_key("main").await;
    let mut b = mac.open("main");
    b.progress.control.open();
    b.progress.control.stop();
    assert!(matches!(b.run().await, Err(Error::Cancelled)));
    b.progress.control.end();
    drop(b);
    assert!(mac.restores(&disk, &old, "Docs/a.txt", b"one").await);
    mac.run("main").await.unwrap();
    assert!(mac.restores(&disk, &new, "Docs/a.txt", b"one").await);
}

/// The power failed after the new key was saved and before this Mac's record was started over.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_of_the_old_key_is_not_taken_for_the_new_one() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (mut b, _) = mac.init("main", &disk).await;
    b.run().await.unwrap();
    drop(b);
    let dir = backup::backups_dir(&mac.home).join("main");
    let copy = mac.path("copy.db");
    record(&mac)
        .execute("VACUUM INTO ?1", [copy.to_str().unwrap()])
        .unwrap();
    let new = mac.new_key("main").await;
    for end in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(dir.join(format!("index.db{end}")));
    }
    std::fs::rename(&copy, dir.join("index.db")).unwrap();
    assert!(mac.open("main").status().unwrap().versions.is_empty());
    let r = mac.run("main").await.unwrap();
    assert!(r.damaged_blobs.is_empty() && r.warnings.is_empty(), "{r:?}");
    assert_eq!((r.version, r.old_backups.len()), (1, 0));
    assert!(mac.restores(&disk, &new, "Docs/a.txt", b"one").await);
}

/// Records written by the version of LockTight before this one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn records_of_an_older_locktight_are_understood() {
    let older = |mac: &Mac| {
        record(mac)
            .execute_batch("DELETE FROM about; DELETE FROM meta;")
            .unwrap();
        let p = backup::backups_dir(&mac.home).join("main/backup.json");
        let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        v.as_object_mut().unwrap().remove("record");
        for r in v["retired"].as_array_mut().unwrap() {
            for k in ["folders", "index", "pinned", "kept"] {
                r.as_object_mut().unwrap().remove(k);
            }
        }
        std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    };
    // An ordinary backup with a folder that is not there.
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (key, _) = mac.two_folders(&disk).await;
    older(&mac);
    std::fs::rename(&mac.docs, mac.path("away")).unwrap();
    for _ in 0..3 {
        mac.run("main").await.unwrap();
        assert!(mac.restores(&disk, &key, "Docs/a.txt", b"one").await);
    }
    // A key that was changed, and then the same.
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (old, _) = mac.two_folders(&disk).await;
    let new = mac.new_key("main").await;
    older(&mac);
    std::fs::rename(&mac.docs, mac.path("away")).unwrap();
    for _ in 0..3 {
        let r = mac.run("main").await.unwrap();
        assert_eq!(r.old_backups[0].only_there, None);
        assert!(mac.restores(&disk, &old, "Docs/a.txt", b"one").await);
    }
    std::fs::rename(mac.path("away"), &mac.docs).unwrap();
    mac.run("main").await.unwrap();
    assert!(mac.restores(&disk, &new, "Docs/a.txt", b"one").await);
    assert!(Source::open(at(&disk), &old).await.is_err());
}

/// This Mac's record is lost, and a folder is not there: what the versions in storage have is not
/// known, so none of them goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_record_and_a_missing_folder_remove_nothing() {
    for empty in [false, true] {
        let mac = Mac::new();
        let disk = mac.path("disk");
        let (key, _) = mac.two_folders(&disk).await;
        let dir = backup::backups_dir(&mac.home).join("main");
        for f in ["index.db", "index.db-wal", "index.db-shm", "index.copy"] {
            let _ = std::fs::remove_file(dir.join(f));
        }
        std::fs::rename(&mac.docs, mac.path("away")).unwrap();
        if empty {
            std::fs::create_dir(&mac.docs).unwrap();
        }
        for _ in 0..4 {
            mac.run("main").await.unwrap();
            let dest = mac.path("one");
            let _ = std::fs::remove_dir_all(&dest);
            restore(&disk, &key, VersionSel::Number(1), &dest, &[], false)
                .await
                .unwrap();
            assert_eq!(std::fs::read(dest.join("Docs/a.txt")).unwrap(), b"one");
        }
        let _ = std::fs::remove_dir(&mac.docs);
        std::fs::rename(mac.path("away"), &mac.docs).unwrap();
        for _ in 0..2 {
            mac.run("main").await.unwrap();
        }
        assert!(mac.restores(&disk, &key, "Docs/a.txt", b"one").await);
        assert_eq!(mac.open("main").status().unwrap().versions.len(), 2);
    }
}

/// The last copy of a missing folder is damaged on the backup's disk. An older version has a
/// whole one, so that version stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_whole_copy_outlives_a_damaged_one() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (key, _) = mac.two_folders(&disk).await;
    let first: Vec<String> = stored(&disk).into_keys().collect();
    write(&mac.docs.join("a.txt"), b"second one");
    mac.run("main").await.unwrap();
    // The blob of version 2.
    for (name, data) in stored(&disk) {
        if !first.contains(&name) && data.len() as u64 == MIB {
            let mut data = data;
            data[5000..9000].fill(7);
            data[..4000].fill(7);
            write(&disk.join("LockTight").join(name), &data);
        }
    }
    std::fs::rename(&mac.docs, mac.path("away")).unwrap();
    for _ in 0..4 {
        let r = mac.run("main").await.unwrap();
        assert!(r.versions_kept.contains(&1), "{r:?}");
        let dest = mac.path("one");
        let _ = std::fs::remove_dir_all(&dest);
        restore(&disk, &key, VersionSel::Number(1), &dest, &[], false)
            .await
            .unwrap();
        assert_eq!(std::fs::read(dest.join("Docs/a.txt")).unwrap(), b"one");
    }
    std::fs::rename(mac.path("away"), &mac.docs).unwrap();
    for _ in 0..2 {
        mac.run("main").await.unwrap();
    }
    assert!(mac.restores(&disk, &key, "Docs/a.txt", b"second one").await);
    assert_eq!(mac.open("main").status().unwrap().versions.len(), 2);
}

/// A folder that is away can be taken off the list, also while another one is away.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_list_can_be_changed_while_folders_are_away() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (_, other) = mac.two_folders(&disk).await;
    std::fs::rename(&mac.docs, mac.path("away")).unwrap();
    std::fs::rename(&other, mac.path("away2")).unwrap();
    let mut b = mac.open("main");
    b.set_folders(vec![other.clone()]).unwrap();
    assert_eq!(b.state.folders, [other]);
    assert!(b.set_folders(vec![mac.path("nowhere")]).is_err());
}

// ------------------------------------------------------------------------- "latest" and overwrite

/// What a Mac that has only the key file finds at `target`.
async fn versions(target: &Path, key: &BackupKey) -> Vec<u64> {
    match Source::open(at(target), key).await {
        Ok(s) => s.versions().await.iter().map(|v| v.version).collect(),
        Err(_) => vec![],
    }
}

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

/// "latest" is the newest version in the list. Whether a newer one is missing from it, only this
/// Mac's own record can tell. Without that, nothing is replaced until the person names a version.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn latest_never_replaces_files_with_an_older_version() {
    let mac = Mac::new();
    let disk = mac.path("disk");
    let (key, _) = mac.two_folders(&disk).await;
    write(&mac.docs.join("a.txt"), b"updated version two");
    mac.run("main").await.unwrap();
    let list = index_of(&disk, &key, 2).await;
    let (away, dest) = (mac.path("not-listed"), mac.path("dest"));
    let known = backup::last_made(&mac.home, &mac.open("main").state.backup_id, &local(&disk));
    assert_eq!(known, Some(2));
    let get = async |here: bool, sel, overwrite| {
        let mut s = Source::open(at(&disk), &key).await.unwrap();
        s.last_made = known.filter(|_| here);
        s.restore(sel, &dest, &[], overwrite).await
    };
    let now = || std::fs::read(dest.join("Docs/a.txt")).unwrap();
    use VersionSel::*;
    assert_eq!(get(false, Latest, false).await.unwrap().version, 2);
    assert_eq!(now(), b"updated version two");

    // Everything is there. This Mac knows that, another one does not.
    assert_eq!(get(true, Latest, true).await.unwrap().version, 2);
    let e = get(false, Latest, true).await.unwrap_err().to_string();
    assert!(e.contains("--version 2") && !e.contains("data file"), "{e}");
    assert_eq!(get(false, Number(2), true).await.unwrap().version, 2);

    // The list of version 2 is gone.
    std::fs::rename(&list, &away).unwrap();
    for sel in [Latest, Previous] {
        for overwrite in [true, false] {
            let e = get(true, sel, overwrite).await.unwrap_err().to_string();
            assert!(e.contains("version 2") && e.contains("by number: 1"), "{e}");
        }
    }
    let e = get(false, Latest, true).await.unwrap_err().to_string();
    assert!(e.contains("--version 1") && e.contains("data file"), "{e}");
    assert!(get(false, Number(2), true).await.is_err());
    assert_eq!(now(), b"updated version two");
    // Asked for by its number, or into an empty place, it says which one it was.
    assert_eq!(get(false, Number(1), true).await.unwrap().version, 1);
    assert_eq!(now(), b"one");
    std::fs::remove_dir_all(&dest).unwrap();
    assert_eq!(get(false, Latest, false).await.unwrap().version, 1);

    // It is there but damaged: that was refused before, and still is.
    let whole = std::fs::read(&away).unwrap();
    let mut bad = whole.clone();
    bad[5000] ^= 1;
    write(&list, &bad);
    for here in [true, false] {
        assert!(get(here, Latest, true).await.is_err());
    }
    assert_eq!(now(), b"one");
    write(&list, &whole);
    assert_eq!(get(true, Latest, true).await.unwrap().version, 2);
    assert_eq!(now(), b"updated version two");
}
