//! A vault whose storage is gone for good: telling it from one that has lost a part, taking it off
//! this Mac, and finishing a Delete Vault that was cut off.

use fake::{random, write};
use locktight_core::Error;
use locktight_core::backend::{DynBackend, RetryPolicy};
use locktight_core::crypto::KdfParams;
use locktight_core::error::Result;
use locktight_core::format::Geometry;
use locktight_core::gone::{Found, Known};
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_core::writer::UnlockWith;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use storage::{End, Kind, Storage};

mod fake;
mod one_key;
mod storage;

const PASS: &[u8] = b"Gone for good 1!";
const BOTH: [Kind; 2] = [Kind::Folder, Kind::Drive];

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        upload_chunk: 512 * 1024,
        ..Default::default()
    }
}

struct Fx {
    tmp: tempfile::TempDir,
    store: Storage,
    id: [u8; 16],
    words: String,
}

async fn create(home: &Home, store: &Storage) -> (Vault, String) {
    let (mut v, words) = Vault::create(
        home,
        store.spec(),
        store.open(),
        new_vault_id(),
        PASS,
        Geometry::new(1 << 20).unwrap(),
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    let words = words.to_words().to_string();
    v.confirm_recovery_kit(&words).await.unwrap();
    (v, words)
}

async fn put(v: &mut Vault, tmp: &Path, name: &str, len: usize) {
    write(&tmp.join(name), &random(len, len as u8));
    let plan = v.plan_put(&[tmp.join(name)], "/").unwrap();
    v.execute_put(plan).await.unwrap();
}

impl Fx {
    /// A vault with 2.5 MB in two files.
    async fn new(kind: Kind) -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        let store = Storage::new(kind, tmp.path(), 7).await;
        let home = Home::new(tmp.path().join("home")).unwrap();
        let (mut v, words) = create(&home, &store).await;
        put(&mut v, tmp.path(), "a", 2_000_000).await;
        put(&mut v, tmp.path(), "b", 500_000).await;
        Fx {
            id: v.vault_id(),
            tmp,
            store,
            words,
        }
    }

    fn home(&self) -> Home {
        Home::new(self.tmp.path().join("home")).unwrap()
    }

    fn dir(&self) -> PathBuf {
        self.home().vault_dir(&self.id)
    }

    fn vaults(&self) -> Vec<String> {
        let c = self.home().load_config().unwrap();
        c.vaults.into_keys().collect()
    }

    async fn unlock(&self) -> Result<Vault> {
        Vault::unlock(&self.home(), self.id, self.store.open(), PASS, settings()).await
    }

    async fn open_to_delete(&self) -> Result<(Vault, Option<Error>)> {
        let key = UnlockWith::Passphrase(PASS);
        Vault::open_to_delete(&self.home(), self.id, self.store.open(), key, settings()).await
    }

    async fn recover(&self, name: &str) -> Result<Vault> {
        Vault::recover(
            &Home::new(self.tmp.path().join(name)).unwrap(),
            self.store.spec(),
            self.store.open_elsewhere(),
            &self.words,
            PASS,
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
    }

    /// The ids of the stored file lists.
    async fn lists(&self) -> Vec<String> {
        let v = self.unlock().await.unwrap();
        let all = v.inspect_remote().await.unwrap();
        let lists = all.into_iter().filter(|(_, what)| is(what, "catalog"));
        let lists: Vec<String> = lists.map(|(o, _)| o.id).collect();
        assert!(!lists.is_empty());
        lists
    }

    fn known(&self) -> Known {
        Known::read(&self.dir()).unwrap()
    }

    async fn look(&self) -> Result<Found> {
        let at: DynBackend = self.store.open();
        self.known().look(&at, &RetryPolicy::fast()).await
    }
}

/// What LockTight says that a stored file is.
fn is(what: &Option<String>, kind: &str) -> bool {
    what.as_ref().is_some_and(|w| w.contains(kind))
}

fn bytes(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(bytes(&p));
        } else if !p.to_string_lossy().contains("catalog.db-") {
            out.insert(p.clone(), std::fs::read(&p).unwrap());
        }
    }
    out
}

/// Everything is gone: that is said as it is, nothing is written there, nothing changes here, and
/// the vault opens again when its files are back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unlock_says_that_the_vault_is_gone() {
    for kind in BOTH {
        let fx = Fx::new(kind).await;
        drop(fx.unlock().await.unwrap());
        let before = bytes(&fx.dir());
        let files: Vec<(String, Vec<u8>)> = (fx.store.files().into_iter())
            .map(|(id, _)| (id.clone(), fx.store.read(&id)))
            .collect();
        for (id, _) in &files {
            fx.store.remove(id);
        }
        for _ in 0..2 {
            let e = fx.unlock().await.map(drop).unwrap_err();
            assert!(matches!(e, Error::VaultGone(_)), "{e:?}");
            let another = e.to_string().contains("another Google account");
            assert_eq!(another, matches!(kind, Kind::Drive), "{e}");
            let e = fx.open_to_delete().await.map(drop).unwrap_err();
            assert!(matches!(e, Error::VaultGone(_)), "{e:?}");
        }
        assert!(fx.store.files().is_empty());
        assert!(bytes(&fx.dir()) == before);
        if matches!(kind, Kind::Folder) {
            for (id, data) in files {
                fx.store.write(&id, data);
            }
            let v = fx.unlock().await.unwrap();
            assert_eq!(v.catalog().live_file_count().unwrap().0, 2);
        }
    }
}

/// With anything of the vault still there, it is not gone, and an unlock says what is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vault_without_its_list_is_not_gone() {
    for kind in BOTH {
        let fx = Fx::new(kind).await;
        for id in fx.lists().await {
            fx.store.remove(&id);
        }
        let e = fx.unlock().await.map(drop).unwrap_err();
        assert!(matches!(e, Error::Rollback(_)), "{e:?}");
        // To delete it, that is a question for the person.
        let (v, no_list) = fx.open_to_delete().await.unwrap();
        assert!(matches!(no_list, Some(Error::Rollback(_))), "{no_list:?}");
        assert!(!v.deletion_began());
        let plan = v.destroy_plan().await.unwrap();
        assert_eq!(plan.len(), fx.store.files().len());
        v.destroy(&fx.home(), &plan).await.unwrap();
        assert!(fx.store.files().is_empty());
        assert!(fx.vaults().is_empty() && !fx.dir().exists());
    }
}

/// Several at once: `test` with every number from 1 on, until it says that it is enough.
fn for_each_number<F: Future<Output = bool>>(test: impl Fn(u64) -> F + Sync) {
    std::thread::scope(|threads| {
        for i in 1..=5 {
            let test = &test;
            threads.spawn(move || {
                let rt = tokio::runtime::Runtime::new().unwrap();
                for n in (i..).step_by(5) {
                    if rt.block_on(test(n)) {
                        return;
                    }
                }
            });
        }
    });
}

/// Delete Vault is cut off after every number of calls. The next one finishes it without another
/// question, and everything is in the trash.
fn cut_off_at_every_call(kind: Kind, how: End) {
    let half = AtomicUsize::new(0);
    for_each_number(async |n| {
        let fx = Fx::new(kind).await;
        // Another vault is in the same folder.
        let other = Home::new(fx.tmp.path().join("other")).unwrap();
        let before = fx.store.files().len();
        let (v2, _) = create(&other, &fx.store).await;
        let id2 = v2.vault_id();
        drop(v2);
        let others = fx.store.files().len() - before;

        let (v, no_list) = fx.open_to_delete().await.unwrap();
        assert!(no_list.is_none());
        let plan = v.destroy_plan().await.unwrap();
        assert_eq!(plan.len(), before);
        fx.store.end_after(n, how);
        let r = v.destroy(&fx.home(), &plan).await;
        fx.store.back();
        if r.is_ok() {
            return true;
        }
        let trashed = fx.store.trashed();
        if trashed > 0 && trashed < plan.len() {
            half.fetch_add(1, Ordering::Relaxed);
        }

        let (v, no_list) = fx.open_to_delete().await.unwrap();
        assert!(no_list.is_none(), "after {n} calls: {no_list:?}");
        assert!(v.deletion_began() || trashed == 0, "after {n} calls");
        let plan = v.destroy_plan().await.unwrap();
        v.destroy(&fx.home(), &plan).await.unwrap();
        assert_eq!(fx.store.files().len(), others, "after {n} calls");
        assert!(fx.store.trashed() >= before, "after {n} calls");
        assert!(fx.vaults().is_empty() && !fx.dir().exists());
        let v2 = Vault::unlock(&other, id2, fx.store.open(), PASS, settings()).await;
        drop(v2.unwrap());
        false
    });
    let half = half.into_inner();
    assert!(half > 5, "{kind:?}: only {half} were cut off in the middle");
}

#[test]
fn a_deletion_cut_off_on_a_disk_is_finished() {
    cut_off_at_every_call(Kind::Folder, End::Dead);
}

#[test]
fn a_deletion_cut_off_on_drive_is_finished() {
    cut_off_at_every_call(Kind::Drive, End::Dead);
}

#[test]
fn a_deletion_is_finished_after_a_new_sign_in() {
    cut_off_at_every_call(Kind::Drive, End::SignedOut);
}

/// Whoever opens the vault after a deletion that was cut off keeps it. What is lost after that was
/// not lost by the deletion.
#[test]
fn a_vault_that_is_used_again_is_not_being_deleted() {
    let tried = AtomicUsize::new(0);
    for_each_number(async |n| {
        let fx = Fx::new(Kind::Folder).await;
        let (v, _) = fx.open_to_delete().await.unwrap();
        let plan = v.destroy_plan().await.unwrap();
        fx.store.end_after(n, End::Dead);
        let r = v.destroy(&fx.home(), &plan).await;
        fx.store.back();
        if r.is_ok() {
            return true;
        }
        if fx.store.trashed() == 0 || fx.unlock().await.is_err() {
            return false;
        }
        tried.fetch_add(1, Ordering::Relaxed);
        for id in fx.lists().await {
            fx.store.remove(&id);
        }
        let (v, no_list) = fx.open_to_delete().await.unwrap();
        assert!(!v.deletion_began() && no_list.is_some(), "after {n} calls");
        false
    });
    assert!(tried.into_inner() > 0);
}

/// What can be told without the passphrase, and what with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whose_files_are_there() {
    for kind in BOTH {
        let fx = Fx::new(kind).await;
        let at: DynBackend = fx.store.open();
        let mut v = fx.unlock().await.unwrap();
        assert_eq!(fx.look().await.unwrap(), Found::Files);
        assert!(v.has_files_in(&at).await.unwrap());

        // Each kind of file is enough, except the lock: a Mac that wants to upload makes that first,
        // also when everything else is gone. Without the keys it looks like any other file, and so
        // does a file list.
        // (The pretend Drive cannot put a file back under its id.)
        let ids = fx.store.files().into_iter().map(|(id, _)| id);
        let all: Vec<_> = ids.map(|id| (id.clone(), fx.store.read(&id))).collect();
        let entries = v.inspect_remote().await.unwrap();
        for (id, _) in all.iter().filter(|_| kind == Kind::Folder) {
            for (other, _) in all.iter().filter(|(other, _)| other != id) {
                fx.store.remove(other);
            }
            let what = &entries.iter().find(|(o, _)| o.id == *id).unwrap().1;
            let want = match is(what, "catalog") || is(what, "lease") {
                true => Found::Unsure,
                false => Found::Files,
            };
            assert_eq!(fx.look().await.unwrap(), want, "{what:?}");
            let there = v.has_files_in(&at).await.unwrap();
            assert_eq!(there, !is(what, "lease"), "{what:?}");
            for (id, data) in &all {
                fx.store.write(id, data.clone());
            }
        }

        // Another Mac became the writer, and nothing that this Mac knows is left.
        let mut other = fx.recover("mac 2").await.unwrap();
        let plan = other.plan_takeover().await.unwrap();
        other.take_over_writer(plan.token, true).await.unwrap();
        let plan = other.plan_rm(&["/a".into(), "/b".into()], false).unwrap();
        other.execute_rm(plan).await.unwrap();
        let plan = other.plan_gc(Some(0)).await.unwrap();
        other.execute_gc(plan).await.unwrap();
        put(&mut other, fx.tmp.path(), "c", 700_000).await;
        assert_eq!(fx.look().await.unwrap(), Found::Files);
        for (o, _) in
            (v.inspect_remote().await.unwrap().into_iter()).filter(|(_, what)| is(what, "config"))
        {
            fx.store.remove(&o.id);
        }
        assert_eq!(fx.look().await.unwrap(), Found::Unsure);
        assert!(v.has_files_in(&at).await.unwrap());

        // Only another vault is there.
        for (id, _) in fx.store.files() {
            fx.store.remove(&id);
        }
        assert_eq!(fx.look().await.unwrap(), Found::Nothing);
        assert!(!v.has_files_in(&at).await.unwrap());
        let home = Home::new(fx.tmp.path().join("other")).unwrap();
        let _other = create(&home, &fx.store).await;
        assert_eq!(fx.look().await.unwrap(), Found::Unsure);
        assert!(!v.has_files_in(&at).await.unwrap());
        // An upload leaves its lock there, and the vault still counts as gone.
        for _ in 0..2 {
            let e = v.mkdir("/new").await.unwrap_err();
            assert!(matches!(e, Error::VaultGone(_)), "{e:?}");
            let e = fx.unlock().await.map(drop).unwrap_err();
            assert!(matches!(e, Error::VaultGone(_)), "{e:?}");
            assert!(!v.has_files_in(&at).await.unwrap());
        }
    }
}

/// The records on this Mac are damaged one by one. What is left still finds the vault's files, and
/// none of it is an error.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn damaged_records_still_find_the_files() {
    let fx = Fx::new(Kind::Folder).await;
    drop(fx.unlock().await.unwrap());
    let dir = fx.dir();
    let good = bytes(&dir);
    let harm: [fn(&Path); 3] = [
        |p| std::fs::remove_file(p).unwrap(),
        |p| std::fs::write(p, b"").unwrap(),
        |p| {
            let d = std::fs::read(p).unwrap();
            std::fs::write(p, vec![b'x'; d.len()]).unwrap();
        },
    ];
    let one = |f: &str| dir.join(f);
    for harm in harm {
        for (what, want) in [
            (&["catalog.db"][..], Found::Files),
            (&["vault.json"], Found::Files),
            (&["state.json"], Found::Files),
            (&["catalog.db", "state.json"], Found::Files),
            (&["catalog.db", "vault.json", "state.json"], Found::Unsure),
        ] {
            for f in ["catalog.db-wal", "catalog.db-shm"] {
                let _ = std::fs::remove_file(one(f));
            }
            what.iter().for_each(|f| harm(&one(f)));
            assert_eq!(fx.look().await.unwrap(), want, "{what:?}");
            let list = fx.known().list;
            assert_eq!(list.is_none(), what[0] == "catalog.db", "{what:?}");
            drop(list);
            for (p, d) in &good {
                std::fs::write(p, d).unwrap();
            }
        }
    }
    // The disk is not there at all.
    let gone = Storage::new(Kind::Folder, &fx.tmp.path().join("nowhere"), 1).await;
    let e = fx.known().look(&gone.open(), &RetryPolicy::fast()).await;
    assert!(matches!(e, Err(Error::StorageGone(_))), "{e:?}");
}

/// Only the folder of a vault that LockTight renamed counts as one that has to go. An empty name
/// would be the folder of all vaults.
#[tokio::test]
async fn other_names_are_no_removal() {
    let fx = Fx::new(Kind::Folder).await;
    let vaults = fx.tmp.path().join("home/vaults");
    for name in [".removed", "..removed", "notes.removed", "0a.removed"] {
        write(&vaults.join(name).join("a"), b"x");
    }
    let before = bytes(&vaults);
    let c = fx.home().load_config().unwrap();
    assert_eq!(c.vaults.len(), 1);
    assert!(bytes(&vaults) == before);
}

/// A removal from this Mac is cut off at each step. The next start of LockTight does the rest, and
/// the other vault stays as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_that_was_cut_off_is_finished_at_the_next_start() {
    for step in 0..5 {
        let fx = Fx::new(Kind::Folder).await;
        let home = fx.home();
        let (v2, _) = create(&home, &fx.store).await;
        let (dir2, id2) = (v2.dir().to_path_buf(), hex::encode(v2.vault_id()));
        drop(v2);
        let id = hex::encode(fx.id);
        assert_eq!(home.load_config().unwrap().default_vault, Some(id.clone()));
        let (dir, gone) = (fx.dir(), fx.dir().with_extension("removed"));
        let config_file = fx.tmp.path().join("home/config.json");
        let before = bytes(&dir2);
        let config = std::fs::read(&config_file).unwrap();
        // Finder changes that nobody wants any more.
        write(&dir.join("stage/data/1"), b"readable");
        match step {
            0 => home.forget_vault(&fx.id).unwrap(),
            // Just before the entry is removed.
            1 => std::fs::rename(&dir, &gone).unwrap(),
            // Some of it is deleted.
            2 => {
                std::fs::rename(&dir, &gone).unwrap();
                std::fs::remove_file(gone.join("keyfile.json")).unwrap();
                std::fs::remove_file(gone.join("place.json")).unwrap();
            }
            // The entry is gone, and the folder is not.
            3 => {
                home.forget_vault(&fx.id).unwrap();
                write(&gone.join("catalog.db"), b"names");
            }
            // The list of vaults did not get its new contents, and a command that still ran has
            // saved something.
            _ => {
                home.forget_vault(&fx.id).unwrap();
                std::fs::write(&config_file, &config).unwrap();
                write(&gone.join("catalog.db"), b"names");
                write(&dir.join("state.json"), b"{}");
            }
        }
        let c = fx.home().load_config().unwrap();
        assert_eq!(c.vaults.keys().collect::<Vec<_>>(), [&id2], "step {step}");
        assert_eq!(c.default_vault, Some(id2.clone()), "step {step}");
        let mut left: Vec<_> = std::fs::read_dir(fx.tmp.path().join("home/vaults"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, std::slice::from_ref(&id2), "step {step}");
        assert!(bytes(&dir2) == before, "step {step}");
        // Its files are where they were, and the words open them, also here.
        let v = Vault::recover(
            &home,
            fx.store.spec(),
            fx.store.open(),
            &fx.words,
            PASS,
            KdfParams::INSECURE_FAST,
            settings(),
        );
        let v = v.await.unwrap();
        assert_eq!(v.catalog().live_file_count().unwrap().0, 2);
        drop(v);
        assert_eq!(home.load_config().unwrap().vaults.len(), 2);
        // A folder that was left from the first time does not take the new one with it.
        write(&gone.join("catalog.db"), b"names");
        let c = fx.home().load_config().unwrap();
        assert_eq!(c.vaults.len(), 2, "step {step}");
        assert!(!gone.exists() && dir.join("keyfile.json").exists());
    }
}
