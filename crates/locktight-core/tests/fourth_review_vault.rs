//! The fourth review of 2026-12-23, replayed on the core: earlier recovery words stop working even
//! if this Mac's record is lost (A5), a restore brings back exactly the chosen item (A7), Clean Up
//! repacks what its preview shows (A11), an upload with two things for one place is refused (A12),
//! permissions and dates go both ways (A19), changes to the file list can be reviewed (A20), and
//! folders count when they are deleted (A21).

mod copies;

use locktight_core::backend::faulty::FaultyBackend;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{
    Backend, BackendSpec, BlobUpload, DynBackend, ObjectInfo, ObjectKind, RetryPolicy,
};
use locktight_core::consts::SMALL_OBJECT_SIZE;
use locktight_core::crypto::{KdfParams, fill_random, random_array};
use locktight_core::error::{Error, Result};
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::kit::{EarlierWords, KitState, write_private_file};
use locktight_core::names::config_name;
use locktight_core::vault::{DeletedId, GetReport, Settings, Vault, new_vault_id};
use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

const PASS: &[u8] = b"pass";
const BLOB: u64 = 256 * 1024;

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        upload_chunk: 256 * 1024,
        slice_size: 128 * 1024,
        ..Default::default()
    }
}

/// A Mac with a vault on a local folder. `v` is taken out and put back to close and open it.
struct Fx {
    tmp: tempfile::TempDir,
    id: [u8; 16],
    v: Vault,
}

fn local(path: &Path) -> DynBackend {
    Arc::new(LocalBackend::new(path))
}

async fn unlock(tmp: &Path, id: [u8; 16], backend: DynBackend) -> Result<Vault> {
    let home = Home::new(tmp.join("home")).unwrap();
    Vault::unlock(&home, id, backend, PASS, settings()).await
}

impl Fx {
    /// A vault whose words nobody has shown yet.
    async fn raw() -> (Fx, String) {
        let tmp = tempfile::tempdir().unwrap();
        let drive = tmp.path().join("drive");
        let (v, seed) = Vault::create(
            &Home::new(tmp.path().join("home")).unwrap(),
            BackendSpec::Local {
                path: drive.clone(),
            },
            local(&drive),
            new_vault_id(),
            PASS,
            Geometry::new(BLOB).unwrap(),
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap();
        let id = v.vault_id();
        (Fx { tmp, id, v }, seed.to_words().to_string())
    }

    async fn with_words() -> (Fx, String) {
        let (mut fx, words) = Self::raw().await;
        let earlier = fx.v.confirm_recovery_kit(&words).await.unwrap();
        assert_eq!(earlier, EarlierWords::None);
        (fx, words)
    }

    async fn new() -> Fx {
        Self::with_words().await.0
    }

    /// The vault that version dc6ac3c made. That version kept no list of the kits.
    async fn older() -> (Fx, String) {
        let kept = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/dc6ac3c");
        let tmp = tempfile::tempdir().unwrap();
        copy_dir(&kept, tmp.path());
        let read = |f: &str| std::fs::read_to_string(kept.join(f)).unwrap();
        let id = hex::decode(read("vault_id.txt").trim()).unwrap();
        let id = id.try_into().unwrap();
        let v = unlock(tmp.path(), id, local(&tmp.path().join("drive")))
            .await
            .unwrap();
        (Fx { tmp, id, v }, read("words.txt").trim().to_string())
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.tmp.path().join(rel)
    }

    fn drive(&self) -> PathBuf {
        self.p("drive")
    }

    fn state(&self) -> PathBuf {
        let vaults = self.p("home/vaults").join(hex::encode(self.id));
        vaults.join("state.json")
    }

    /// As after a restart of LockTight.
    async fn restart(self) -> Fx {
        let Fx { tmp, id, v } = self;
        drop(v);
        let v = unlock(tmp.path(), id, local(&tmp.path().join("drive")))
            .await
            .unwrap();
        Fx { tmp, id, v }
    }

    /// The same, after something happened to this Mac's own record.
    async fn restart_with(self, record: Record) -> Fx {
        record.happens_to(&self.state());
        self.restart().await
    }

    fn write(&self, rel: &str, data: impl AsRef<[u8]>) -> PathBuf {
        let p = self.p(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, data).unwrap();
        p
    }

    async fn put(&mut self, src: &[PathBuf], to: &str) {
        let plan = self.v.plan_put(src, to).unwrap();
        self.v.execute_put(plan).await.unwrap();
    }

    async fn get(&mut self, path: &str, to: &str) -> GetReport {
        let to = self.p(to);
        self.v.get(path, &to, false).await.unwrap()
    }

    async fn text(&mut self, path: &str) -> String {
        String::from_utf8(self.v.read_to_memory(path).await.unwrap()).unwrap()
    }

    /// Everything in the LockTight folder, except for the trash.
    fn stored(&self) -> BTreeMap<std::ffi::OsString, Vec<u8>> {
        stored(&self.drive())
    }

    async fn clean(&mut self) {
        let r = self.v.verify(true).await.unwrap();
        assert!(r.is_clean(), "{r:?}");
    }

    /// The names of all live items, sorted.
    fn paths(&self) -> Vec<String> {
        let mut all: Vec<String> = Vec::new();
        let mut dirs = vec![String::new()];
        while let Some(d) = dirs.pop() {
            let at = if d.is_empty() { "/" } else { &d };
            for n in self.v.list(at, false).unwrap() {
                let p = format!("{d}/{}", n.name);
                if n.is_dir() {
                    dirs.push(p.clone());
                }
                all.push(p);
            }
        }
        all.sort();
        all
    }
}

/// Another Mac, with nothing but the words.
async fn new_mac(drive: &Path, words: &str) -> Result<(tempfile::TempDir, Vault)> {
    let clean = tempfile::tempdir().unwrap();
    let v = Vault::recover(
        &Home::new(clean.path().join("home")).unwrap(),
        BackendSpec::Local { path: drive.into() },
        local(drive),
        words,
        PASS,
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await?;
    Ok((clean, v))
}

fn stored(drive: &Path) -> BTreeMap<std::ffi::OsString, Vec<u8>> {
    std::fs::read_dir(drive.join("LockTight"))
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.file_type().unwrap().is_file())
        .map(|e| (e.file_name(), std::fs::read(e.path()).unwrap()))
        .collect()
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let to = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &to);
        } else {
            std::fs::copy(e.path(), to).unwrap();
        }
    }
}

/// Give a file or folder its permissions and its date.
fn stamp(p: &Path, mode: u32, secs: u64) {
    let f = std::fs::File::open(p).unwrap();
    let t = UNIX_EPOCH + Duration::from_secs(secs);
    f.set_times(std::fs::FileTimes::new().set_modified(t))
        .unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn stamp_of(p: &Path) -> (u32, i64) {
    let m = std::fs::symlink_metadata(p).unwrap();
    (m.mode() & 0o7777, m.mtime())
}

fn random(n: usize) -> Vec<u8> {
    let mut v = vec![0; n];
    fill_random(&mut v);
    v
}

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

// ------------------------------------------------------------------ A5: earlier recovery words

/// What can happen to this Mac's own record (`state.json`).
#[derive(Clone, Copy, Debug)]
enum Record {
    Intact,
    Lost,
    Damaged,
}

const RECORDS: [Record; 3] = [Record::Intact, Record::Lost, Record::Damaged];

impl Record {
    fn happens_to(self, state: &Path) {
        match self {
            Record::Intact => {}
            Record::Lost => std::fs::remove_file(state).unwrap(),
            Record::Damaged => {
                let b = std::fs::read(state).unwrap();
                std::fs::write(state, &b[..b.len() / 2]).unwrap();
            }
        }
    }
}

/// Things in the LockTight folder that are not this vault's: a file of the person, and one that
/// looks exactly like the settings of another vault.
fn strangers(drive: &Path) -> [(PathBuf, Vec<u8>); 2] {
    let folder = drive.join("LockTight");
    let id = uuid::Uuid::from_bytes(random_array()).to_string();
    let all = [
        (folder.join("my notes.txt"), b"mine".to_vec()),
        (folder.join(id), random(SMALL_OBJECT_SIZE as usize)),
    ];
    for (p, data) in &all {
        std::fs::write(p, data).unwrap();
    }
    all
}

#[tokio::test(flavor = "multi_thread")]
async fn a5_earlier_words_stop_whatever_happens_to_this_macs_record() {
    for before in RECORDS {
        for after in RECORDS {
            let case = format!("{before:?} before, {after:?} after");
            let (mut fx, old) = Fx::with_words().await;
            let f = fx.write("a.txt", "kept");
            fx.put(&[f], "/").await;
            let strangers = strangers(&fx.drive());
            // A confirmed kit cannot be replaced, so in each case the record of that is gone.
            Record::Lost.happens_to(&fx.state());
            let mut fx = fx.restart_with(Record::Intact).await;
            // The first of the new words are lost as well.
            let lost = fx.v.new_recovery_kit(true).await.unwrap().to_words();
            let mut fx = fx.restart_with(before).await;
            assert!(fx.v.kit_pending(), "{case}");
            let new = fx.v.new_recovery_kit(true).await.unwrap().to_words();
            let mut fx = fx.restart_with(after).await;
            assert!(fx.v.kit_pending(), "{case}");
            assert!(new_mac(&fx.drive(), &old).await.is_ok(), "{case}");

            let earlier = fx.v.confirm_recovery_kit(&new).await.unwrap();
            assert_eq!(earlier, EarlierWords::Stopped, "{case}");
            assert_eq!(fx.v.kit_state(), KitState::Confirmed);
            for given_up in [old.as_str(), &lost] {
                assert!(new_mac(&fx.drive(), given_up).await.is_err(), "{case}");
            }
            let (_other, mut v) = new_mac(&fx.drive(), &new).await.unwrap();
            assert_eq!(v.read_to_memory("/a.txt").await.unwrap(), b"kept");
            for (p, data) in &strangers {
                assert!(
                    std::fs::read(p).unwrap() == *data,
                    "{case}: {}",
                    p.display()
                );
            }
            // Once more says the same, and the vault goes on.
            let again = fx.v.confirm_recovery_kit(&new).await.unwrap();
            assert_eq!(again, EarlierWords::Stopped, "{case}");
            let f = fx.write("b.txt", "more");
            fx.put(&[f], "/").await;
            fx.clean().await;
        }
    }
}

/// LockTight ends in the middle of making or confirming new words, at every call to storage, and
/// the record on this Mac is there or not when it starts again.
#[tokio::test(flavor = "multi_thread")]
async fn a5_a_replacement_can_be_cut_off_anywhere() {
    for record in RECORDS {
        for confirming in [false, true] {
            let mut finished = false;
            for cut in 0..60 {
                let case = format!("{record:?}, confirming: {confirming}, cut {cut}");
                let (fx, old) = Fx::raw().await;
                let strangers = strangers(&fx.drive()).len();
                let Fx { tmp, id, v } = fx;
                drop(v);
                let drive = tmp.path().join("drive");
                let faulty = Arc::new(FaultyBackend::new(local(&drive), 0.0, 1));
                let mut v = unlock(tmp.path(), id, faulty.clone()).await.unwrap();
                let mut words = vec![old.clone()];
                if confirming {
                    let w = v.new_recovery_kit(true).await.unwrap().to_words();
                    words.push(w.to_string());
                }
                faulty.set_crash_after(Some(cut));
                if confirming {
                    finished = v.confirm_recovery_kit(&words[1]).await.is_ok();
                } else if let Ok(w) = v.new_recovery_kit(true).await {
                    finished = true;
                    words.push(w.to_words().to_string());
                }
                // Until some words are confirmed, those that someone may have still work.
                if !finished {
                    let shown = words.last().unwrap();
                    assert!(new_mac(&drive, shown).await.is_ok(), "{case}");
                }
                let fx = Fx { tmp, id, v };
                let mut fx = fx.restart_with(record).await;

                // Given up and tried again, unless the words were confirmed already.
                if !confirming {
                    let w = fx.v.new_recovery_kit(true).await.unwrap().to_words();
                    words.push(w.to_string());
                }
                let shown = words.pop().unwrap();
                let earlier = fx.v.confirm_recovery_kit(&shown).await.unwrap();
                assert_eq!(earlier, EarlierWords::Stopped, "{case}");
                for w in &words {
                    assert!(
                        new_mac(&drive, w).await.is_err(),
                        "{case}: earlier words work"
                    );
                }
                let f = fx.write("a.txt", "a");
                fx.put(&[f], "/").await;
                fx.clean().await;
                let (_other, mut v) = new_mac(&drive, &shown).await.unwrap();
                assert_eq!(v.read_to_memory("/a.txt").await.unwrap(), b"a", "{case}");
                // No settings file for other words is left over, whoever has seen those or not.
                let small = copies::small_files(&fx.v, fx.v.backend()).await;
                assert_eq!(small.settings, 2, "{case}");
                assert_eq!(small.others, strangers, "{case}");
                if finished {
                    break;
                }
            }
            assert!(
                finished,
                "{record:?}, confirming: {confirming}: never got to its end"
            );
        }
    }
}

/// The person looks at the new words, decides against them and shows the earlier ones.
#[tokio::test(flavor = "multi_thread")]
async fn a5_the_earlier_words_can_be_kept() {
    for record in RECORDS {
        let (mut fx, old) = Fx::raw().await;
        let new = fx.v.new_recovery_kit(false).await.unwrap().to_words();
        let mut fx = fx.restart_with(record).await;
        let earlier = fx.v.confirm_recovery_kit(&old).await.unwrap();
        assert_eq!(earlier, EarlierWords::Stopped, "{record:?}");
        assert!(new_mac(&fx.drive(), &new).await.is_err(), "{record:?}");
        assert!(new_mac(&fx.drive(), &old).await.is_ok(), "{record:?}");
        assert!(fx.v.new_recovery_kit(true).await.is_err());
    }
}

/// A vault from before there was a list. What nobody knows is said, and not guessed.
#[tokio::test(flavor = "multi_thread")]
async fn a5_what_cannot_be_known_is_said() {
    // Nothing in the folder could be the settings of another kit.
    let (mut fx, words) = Fx::older().await;
    let before = fx.stored();
    let r = fx.v.confirm_recovery_kit(&words).await.unwrap();
    assert_eq!(r, EarlierWords::None);
    assert!(fx.stored() == before);

    // Something could. It stays, and the words are confirmed.
    let (mut fx, words) = Fx::older().await;
    strangers(&fx.drive());
    let before = fx.stored();
    let r = fx.v.confirm_recovery_kit(&words).await.unwrap();
    assert_eq!(r, EarlierWords::Unconfirmed);
    assert_eq!(fx.v.kit_state(), KitState::Confirmed);
    assert!(fx.stored() == before);

    // The same with new words: the known ones stop, the answer is still open.
    let (mut fx, old) = Fx::older().await;
    let odd = strangers(&fx.drive());
    let new = fx.v.new_recovery_kit(true).await.unwrap().to_words();
    let mut fx = fx.restart_with(Record::Lost).await;
    let r = fx.v.confirm_recovery_kit(&new).await.unwrap();
    assert_eq!(r, EarlierWords::Unconfirmed);
    assert!(new_mac(&fx.drive(), &old).await.is_err());
    assert!(new_mac(&fx.drive(), &new).await.is_ok());
    for (p, data) in &odd {
        assert!(std::fs::read(p).unwrap() == *data);
    }

    // Without it, it is known.
    let (mut fx, old) = Fx::older().await;
    let new = fx.v.new_recovery_kit(true).await.unwrap().to_words();
    let mut fx = fx.restart_with(Record::Lost).await;
    let r = fx.v.confirm_recovery_kit(&new).await.unwrap();
    assert_eq!(r, EarlierWords::Stopped);
    assert!(new_mac(&fx.drive(), &old).await.is_err());
}

/// Only the Mac that may write removes something.
#[tokio::test(flavor = "multi_thread")]
async fn a5_a_mac_that_only_reads_removes_nothing() {
    let (mut fx, old) = Fx::raw().await;
    let new = fx.v.new_recovery_kit(false).await.unwrap().to_words();
    let (_tmp, mut other) = new_mac(&fx.drive(), &old).await.unwrap();
    let plan = other.plan_takeover().await.unwrap();
    other.take_over_writer(plan.token, true).await.unwrap();

    let before = fx.stored();
    let r = fx.v.confirm_recovery_kit(&new).await.unwrap();
    assert_eq!(r, EarlierWords::Unconfirmed);
    let kits = |s: &BTreeMap<std::ffi::OsString, Vec<u8>>| {
        s.values()
            .filter(|b| b.len() as u64 == SMALL_OBJECT_SIZE)
            .count()
    };
    assert_eq!(kits(&fx.stored()), kits(&before));
    assert!(new_mac(&fx.drive(), &old).await.is_ok());

    let r = other.confirm_recovery_kit(&new).await.unwrap();
    assert_eq!(r, EarlierWords::Stopped);
    assert!(new_mac(&fx.drive(), &old).await.is_err());
}

/// An unfinished upload waits for a review. New words neither publish it nor wait for it.
#[tokio::test(flavor = "multi_thread")]
async fn a5_new_words_leave_an_unfinished_upload_alone() {
    let (mut fx, old) = Fx::with_words().await;
    let f = fx.write("a.txt", "a");
    fx.put(&[f], "/").await;
    let Fx { tmp, id, v } = fx;
    drop(v);
    let drive = tmp.path().join("drive");
    let faulty = Arc::new(FaultyBackend::new(local(&drive), 0.0, 1));
    let mut v = unlock(tmp.path(), id, faulty.clone()).await.unwrap();
    std::fs::write(tmp.path().join("b.txt"), "b").unwrap();
    let plan = v.plan_put(&[tmp.path().join("b.txt")], "/").unwrap();
    faulty.set_fail_put_kind(Some(ObjectKind::Catalog));
    v.execute_put(plan).await.unwrap_err();
    let mut fx = Fx { tmp, id, v }.restart_with(Record::Lost).await;

    let waiting = fx.v.pending_work().unwrap().publish_version;
    assert!(waiting.is_some());
    let new = fx.v.new_recovery_kit(true).await.unwrap().to_words();
    assert_eq!(fx.v.pending_work().unwrap().publish_version, waiting);
    let mut fx = fx.restart().await;
    let r = fx.v.confirm_recovery_kit(&new).await.unwrap();
    assert_eq!(r, EarlierWords::Stopped);
    assert!(new_mac(&fx.drive(), &old).await.is_err());
    let plan = fx.v.plan_resume().await.unwrap();
    assert_eq!(plan.changes.added.len(), 1);
    fx.v.execute_resume(plan.token).await.unwrap();
    assert_eq!(fx.text("/b.txt").await, "b");
    fx.clean().await;
}

/// Deleting the vault takes the settings of every kit with it, also of those that only the
/// vault's own list names.
#[tokio::test(flavor = "multi_thread")]
async fn a5_a_deleted_vault_leaves_no_settings_behind() {
    let (mut fx, old) = Fx::raw().await;
    let first = config_name(&fx.v.config.recovery_public);
    fx.v.new_recovery_kit(false).await.unwrap();
    let fx = fx.restart_with(Record::Lost).await;
    let plan = fx.v.destroy_plan().await.unwrap();
    assert!(plan.iter().any(|o| o.name == first));
    assert!(new_mac(&fx.drive(), &old).await.is_ok());
}

// ------------------------------------------------------------------------ A7: exactly this item

#[tokio::test(flavor = "multi_thread")]
async fn a7_each_row_restores_its_own_version() {
    let versions = [
        ("first", 0o600, 1),
        ("second", 0o640, 2),
        ("third", 0o755, 3),
    ];
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let mut fx = Fx::new().await;
        for (text, mode, day) in versions {
            let f = fx.write("story", text);
            stamp(&f, mode, 1_600_000_000 + day * 86_400);
            fx.put(&[f], "/").await;
        }
        let f = fx.write("story", "now");
        fx.put(&[f], "/").await;
        // Newest first, all at the same path.
        let mut items = fx.v.deleted_items(10).unwrap();
        items.reverse();
        assert_eq!(items.len(), 3);
        assert!(
            items
                .iter()
                .all(|i| i.path == "/story" && i.restore_first.is_none())
        );
        for i in order {
            let (text, mode, day) = versions[i];
            let at = fx.v.restore(items[i].id(), false).await.unwrap();
            assert_ne!(at, "/story", "nothing is replaced");
            assert_eq!(fx.text(&at).await, text, "{order:?}");
            fx.get(&at, &format!("out-{i}")).await;
            let got = stamp_of(&fx.p(&format!("out-{i}")));
            assert_eq!(got, (mode, 1_600_000_000 + day as i64 * 86_400));
        }
        assert_eq!(fx.text("/story").await, "now");
        assert_eq!(fx.paths().len(), 4);
        fx.clean().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a7_an_item_that_is_gone_is_refused() {
    let mut fx = Fx::new().await;
    for text in ["first", "second", "third"] {
        let f = fx.write("story", text);
        fx.put(&[f], "/").await;
    }
    let items = fx.v.deleted_items(10).unwrap();
    let stale = |e: Error| match e {
        Error::Stale(m) => assert!(m.contains("no longer in Recently Deleted"), "{m}"),
        e => panic!("{e:?}"),
    };
    // Restored already, and then deleted again: that is another deletion.
    fx.v.restore(items[0].id(), false).await.unwrap();
    let before = fx.stored();
    stale(fx.v.restore(items[0].id(), false).await.unwrap_err());
    // (A deletion in the same second could get the same stamp. It would be the same item.)
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let rm = fx.v.list("/", false).unwrap();
    let again = rm.iter().find(|n| n.name.contains("restored")).unwrap();
    let plan = fx.v.plan_rm(&[format!("/{}", again.name)], false).unwrap();
    fx.v.execute_rm(plan).await.unwrap();
    stale(fx.v.restore(items[0].id(), false).await.unwrap_err());
    // Another stamp with the same identity, another identity with the same stamp.
    let id = items[1].id();
    let odd = [
        DeletedId {
            uid: id.uid ^ 1,
            ..id
        },
        DeletedId {
            deleted_at: id.deleted_at + 1,
            ..id
        },
    ];
    for id in odd {
        stale(fx.v.restore(id, true).await.unwrap_err());
    }
    // Removed for good. New items get the numbers of the old ones in the catalog.
    let gc = fx.v.plan_gc(None).await.unwrap();
    fx.v.execute_gc(gc).await.unwrap();
    for i in 0..5 {
        let f = fx.write("story", format!("new {i}"));
        fx.put(&[f], "/").await;
    }
    for i in &items {
        stale(fx.v.restore(i.id(), false).await.unwrap_err());
        stale(fx.v.restore(i.id(), true).await.unwrap_err());
    }
    assert_eq!(fx.text("/story").await, "new 4");
    assert!(fx.stored() != before);
    fx.clean().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a7_an_item_in_a_deleted_folder_names_the_folder() {
    for to_top in [false, true] {
        let mut fx = Fx::new().await;
        for text in ["one", "two"] {
            let f = fx.write("work/plans/a.txt", text);
            let _ = f;
            let dir = fx.p("work");
            fx.put(&[dir], "/").await;
        }
        for p in ["/work/plans", "/work"] {
            let plan = fx.v.plan_rm(&[p.into()], true).unwrap();
            fx.v.execute_rm(plan).await.unwrap();
        }
        let items = fx.v.deleted_items(10).unwrap();
        let paths: Vec<_> = items.iter().map(|i| i.path.as_str()).collect();
        assert_eq!(paths, ["/work", "/work/plans", "/work/plans/a.txt"]);
        let [work, plans, a] = &items[..] else {
            unreachable!()
        };
        assert!(work.restore_first.is_none());
        for i in [plans, a] {
            let first = i.restore_first.as_ref().unwrap();
            assert_eq!((first.path.as_str(), first.id), ("/work", work.id()));
        }
        let before = fx.stored();
        let e = fx.v.restore(a.id(), false).await.unwrap_err();
        assert!(matches!(e, Error::Refused(_)), "{e:?}");
        assert!(e.to_string().contains("/work is deleted too"), "{e}");
        assert!(fx.stored().len() == before.len());

        if to_top {
            // A file with this name is there already: it stays.
            let f = fx.write("a.txt", "here");
            fx.put(&[f], "/").await;
            let at = fx.v.restore(a.id(), true).await.unwrap();
            assert!(at.starts_with("/a.txt (restored "), "{at}");
            assert_eq!(fx.text(&at).await, "one");
            assert_eq!(fx.text("/a.txt").await, "here");
            // The folder comes back without it, and with what was in it when it was deleted.
            assert_eq!(fx.v.restore(plans.id(), true).await.unwrap(), "/plans");
            assert_eq!(fx.text("/plans/a.txt").await, "two");
        } else {
            assert_eq!(fx.v.restore(work.id(), false).await.unwrap(), "/work");
            let now = fx.v.deleted_items(10).unwrap();
            let first = now[1].restore_first.as_ref().unwrap();
            assert_eq!(first.path, "/work/plans");
            fx.v.restore(plans.id(), false).await.unwrap();
            let at = fx.v.restore(a.id(), false).await.unwrap();
            assert_eq!(fx.text(&at).await, "one");
            assert_eq!(fx.text("/work/plans/a.txt").await, "two");
        }
        fx.clean().await;
    }
}

/// A folder of the same name was made since. The old one's items do not land in it.
#[tokio::test(flavor = "multi_thread")]
async fn a7_a_new_folder_of_the_same_name_is_not_the_old_one() {
    let mut fx = Fx::new().await;
    fx.write("work/a.txt", "old");
    let dir = fx.p("work");
    fx.put(&[dir], "/").await;
    let plan = fx.v.plan_rm(&["/work/a.txt".into()], false).unwrap();
    fx.v.execute_rm(plan).await.unwrap();
    let plan = fx.v.plan_rm(&["/work".into()], false).unwrap();
    fx.v.execute_rm(plan).await.unwrap();
    fx.v.mkdir("/work").await.unwrap();
    let items = fx.v.deleted_items(10).unwrap();
    assert!(fx.v.restore(items[1].id(), false).await.is_err());
    let at = fx.v.restore(items[0].id(), false).await.unwrap();
    assert!(at.starts_with("/work (restored "), "{at}");
    fx.v.restore(items[1].id(), false).await.unwrap();
    assert_eq!(fx.text(&format!("{at}/a.txt")).await, "old");
    assert!(fx.v.list("/work", false).unwrap().is_empty());
}

/// A path alone means the most recent one, as documented.
#[tokio::test(flavor = "multi_thread")]
async fn a7_a_path_restores_the_most_recent_one() {
    let mut fx = Fx::new().await;
    for text in ["first", "second", "third"] {
        let f = fx.write("story", text);
        fx.put(&[f], "/").await;
    }
    let at = fx.v.undelete("/story").await.unwrap();
    assert_eq!(fx.text(&at).await, "second");
    let at = fx.v.undelete("/story").await.unwrap();
    assert_eq!(fx.text(&at).await, "first");
    let e = fx.v.undelete("/story").await.unwrap_err();
    assert!(matches!(e, Error::NotFound(_)), "{e:?}");
}

// ----------------------------------------------------------- A11: the repacking after the purge

const THRESHOLD: f64 = 0.2;

/// Files of random bytes in three folders; some of them are deleted.
async fn worn_vault(parity: Option<(usize, usize)>, round: usize) -> Fx {
    let mut fx = Fx::new().await;
    if let Some((k, m)) = parity {
        fx.v.set_parity(k, m).await.unwrap();
    }
    for batch in 0..3 {
        for i in 0..6 {
            let size = 20_000 + (i * 37_000 + batch * 11_000 + round * 5_000) % 130_000;
            fx.write(&format!("d{batch}/f{i}"), random(size));
        }
        let d = fx.p(&format!("d{batch}"));
        fx.put(&[d], "/").await;
    }
    let gone: Vec<String> = (0..3)
        .flat_map(|b| (0..6).map(move |i| (b, i)))
        .filter(|(b, i)| (b * 7 + i * 5 + round).is_multiple_of(3))
        .map(|(b, i)| format!("/d{b}/f{i}"))
        .collect();
    let plan = fx.v.plan_rm(&gone, false).unwrap();
    fx.v.execute_rm(plan).await.unwrap();
    fx
}

#[tokio::test(flavor = "multi_thread")]
async fn a11_the_preview_counts_the_repacking_after_the_purge() {
    let mut grew = 0;
    for parity in [None, Some((3, 1)), Some((4, 2))] {
        for round in 0..3 {
            let case = format!("parity {parity:?}, round {round}");
            let mut fx = worn_vault(parity, round).await;
            let gc = fx.v.plan_gc(None).await.unwrap();
            let before = (
                fx.v.commit_id().unwrap(),
                format!("{:?}", fx.v.status().unwrap()),
            );
            let files = fx.stored();
            let shown = fx.v.plan_defrag_after(&gc, THRESHOLD, None).unwrap();
            // A preview changes nothing, here or there.
            let after = (
                fx.v.commit_id().unwrap(),
                format!("{:?}", fx.v.status().unwrap()),
            );
            assert_eq!(before, after, "{case}");
            assert!(fx.stored() == files, "{case}");
            assert_eq!(fx.v.plan_gc(None).await.unwrap().purge, gc.purge);
            // What the preview used to say.
            grew += usize::from(fx.v.plan_defrag(THRESHOLD, None).unwrap().bytes != shown.bytes);

            let r =
                fx.v.execute_cleanup(gc, Some(shown.clone()), THRESHOLD)
                    .await
                    .unwrap();
            assert!(!r.repack_left_out, "{case}");
            assert_eq!(r.defrag.bytes_moved, shown.bytes, "{case}");
            assert_eq!(r.defrag.chunks_moved, shown.chunks.len(), "{case}");
            assert_eq!(r.defrag.blobs_freed, shown.freed.len(), "{case}");
            assert!(fx.v.deleted_items(10).unwrap().is_empty());
            fx.clean().await;
        }
    }
    assert!(grew > 0, "no case in which the purge makes more to repack");
}

/// The repacking turns out to be other work than what was approved: the approved deletion is
/// done, the repacking is not.
#[tokio::test(flavor = "multi_thread")]
async fn a11_other_repacking_than_approved_is_left_out() {
    let mut fx = Fx::new().await;
    for (name, size) in [
        ("a_drop", 120_000),
        ("b_keep", 120_000),
        ("c_fill", 200_000),
    ] {
        fx.write(&format!("d/{name}"), random(size));
    }
    let d = fx.p("d");
    fx.put(&[d], "/").await;
    let rm = fx.v.plan_rm(&["/d/a_drop".into()], false).unwrap();
    fx.v.execute_rm(rm).await.unwrap();
    let gc = fx.v.plan_gc(None).await.unwrap();
    // The plan as it was made before: from the state before the purge.
    let small = fx.v.plan_defrag(THRESHOLD, None).unwrap();
    assert_eq!((small.sources.len(), small.bytes), (0, 0));
    let real = fx.v.plan_defrag_after(&gc, THRESHOLD, None).unwrap();
    assert_eq!((real.sources.len(), real.bytes), (2, 320_000));

    let blobs = fx.v.status().unwrap().blobs_sealed;
    let r =
        fx.v.execute_cleanup(gc, Some(small), THRESHOLD)
            .await
            .unwrap();
    assert!(r.repack_left_out);
    assert_eq!((r.gc.purged_nodes, r.defrag.blobs_written), (1, 0));
    assert_eq!(fx.v.status().unwrap().blobs_sealed, blobs);
    assert!(fx.v.deleted_items(10).unwrap().is_empty());
    fx.clean().await;

    // The next preview shows it, and then it is done.
    let gc = fx.v.plan_gc(None).await.unwrap();
    let next = fx.v.plan_defrag_after(&gc, THRESHOLD, None).unwrap();
    assert_eq!(next.work(), real.work());
    let r =
        fx.v.execute_cleanup(gc, Some(next), THRESHOLD)
            .await
            .unwrap();
    assert!(!r.repack_left_out);
    assert_eq!(r.defrag.bytes_moved, 320_000);
    fx.clean().await;
}

// --------------------------------------------------------------- A12: one place for two things

/// The upload is refused, names the sources and changes nothing.
async fn refused(fx: &mut Fx, src: &[PathBuf], to: &str, names: &[&Path]) -> String {
    let before = fx.stored();
    let e = fx.v.plan_put(src, to).unwrap_err();
    assert!(matches!(e, Error::Refused(_)), "{e:?}");
    let text = e.to_string();
    for n in names {
        assert!(text.contains(&n.display().to_string()), "{text}");
    }
    assert!(fx.stored() == before);
    text
}

#[tokio::test(flavor = "multi_thread")]
async fn a12_two_sources_for_one_place_are_refused() {
    let mut fx = Fx::new().await;
    let a = fx.write("a/report.txt", "one");
    let b = fx.write("b/report.txt", "two");
    let c = fx.write("c/report.txt", "three");
    let all = [a.clone(), b.clone(), c.clone()];
    let text = refused(&mut fx, &all, "/", &[&a, &b, &c]).await;
    assert!(text.starts_with("Nothing was uploaded"), "{text}");
    assert!(text.contains("/report.txt from "), "{text}");
    // Even with the same contents: they are two files.
    std::fs::write(&b, "one").unwrap();
    refused(&mut fx, &all[..2], "/in/here", &[&a, &b]).await;
    // A file and a folder.
    let dir = fx.p("d/report.txt");
    std::fs::create_dir_all(&dir).unwrap();
    for src in [[a.clone(), dir.clone()], [dir.clone(), a.clone()]] {
        refused(&mut fx, &src, "/", &[&a, &dir]).await;
    }
    // Two folders with one name become one, but not two files inside them.
    fx.write("x/photos/one.jpg", "1");
    fx.write("x/photos/both.jpg", "x");
    fx.write("y/photos/two.jpg", "2");
    let clash = fx.write("y/photos/both.jpg", "y");
    let folders = [fx.p("x/photos"), fx.p("y/photos")];
    let first = fx.p("x/photos/both.jpg");
    refused(&mut fx, &folders, "/", &[&first, &clash]).await;
    std::fs::remove_file(&clash).unwrap();
    let plan = fx.v.plan_put(&folders, "/").unwrap();
    assert_eq!(plan.changes.dirs_created, ["/photos"]);
    fx.v.execute_put(plan).await.unwrap();
    // One by one it works, and the vault is healthy.
    fx.put(&[a], "/").await;
    fx.put(&[b], "/other").await;
    assert_eq!(
        fx.paths(),
        [
            "/other",
            "/other/report.txt",
            "/photos",
            "/photos/both.jpg",
            "/photos/one.jpg",
            "/photos/two.jpg",
            "/report.txt"
        ]
    );
    fx.clean().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a12_the_same_thing_twice_is_taken_once() {
    let mut fx = Fx::new().await;
    fx.write("work/sub/a.txt", "a");
    let b = fx.write("work/b.txt", "b");
    let (work, sub, a) = (fx.p("work"), fx.p("work/sub"), fx.p("work/sub/a.txt"));
    std::os::unix::fs::symlink(&work, fx.p("link")).unwrap();
    let through_link = fx.p("link/sub/a.txt");
    let dots = fx.p("work/sub/../b.txt");
    let want = ["/work", "/work/b.txt", "/work/sub", "/work/sub/a.txt"];
    for src in [
        vec![work.clone(), work.clone()],
        vec![work.clone(), a.clone()],
        vec![a.clone(), work.clone()],
        vec![a.clone(), sub.clone(), work.clone(), b.clone()],
        vec![through_link, work.clone(), dots],
    ] {
        let plan = fx.v.plan_put(&src, "/").unwrap();
        let mut got: Vec<_> = plan.entries.iter().map(|e| e.vault_path.as_str()).collect();
        got.sort();
        assert_eq!(got, want, "{src:?}");
        let note = plan.changes.notes.join("\n");
        assert!(note.contains("uploaded once"), "{note}");
        assert_eq!(plan.changes.added.len(), 2);
    }
    // One file by two names of its path.
    let plan =
        fx.v.plan_put(&[b.clone(), fx.p("link/b.txt")], "/")
            .unwrap();
    assert_eq!(plan.entries.len(), 1);
    // The link itself is another thing than what it leads to.
    let plan = fx.v.plan_put(&[work.clone(), fx.p("link")], "/").unwrap();
    assert_eq!(plan.changes.added.len(), 3);
    // Two hard links are two files, also for the check of their names.
    std::fs::hard_link(&b, fx.p("work/c.txt")).unwrap();
    let plan =
        fx.v.plan_put(&[b.clone(), fx.p("work/c.txt")], "/")
            .unwrap();
    assert_eq!(plan.changes.added.len(), 2);
    std::fs::create_dir_all(fx.p("else")).unwrap();
    std::fs::hard_link(&b, fx.p("else/b.txt")).unwrap();
    let other = fx.p("else/b.txt");
    refused(&mut fx, &[b.clone(), other.clone()], "/", &[&b, &other]).await;

    // Chosen by itself, it is uploaded even if its folder is passed over.
    let inside = fx.write("work/._old/letter.txt", "dear");
    let plan = fx.v.plan_put(&[work, inside], "/").unwrap();
    assert!(plan.changes.added.iter().any(|f| f.path == "/letter.txt"));
    fx.v.execute_put(plan).await.unwrap();
    assert_eq!(fx.text("/letter.txt").await, "dear");
    fx.clean().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a12_letters_that_look_the_same() {
    let mut fx = Fx::new().await;
    // "é" as one character, and as "e" with an accent.
    let one = fx.write("a/caf\u{e9}.txt", "one");
    let two = fx.write("b/cafe\u{301}.txt", "two");
    refused(&mut fx, &[one.clone(), two.clone()], "/", &[&one, &two]).await;
    // Folders too. What is inside them is not listed as well.
    fx.write("a/\u{e9}t\u{e9}/x", "1");
    fx.write("b/e\u{301}te\u{301}/x", "2");
    let dirs = [fx.p("a/\u{e9}t\u{e9}"), fx.p("b/e\u{301}te\u{301}")];
    let text = refused(&mut fx, &dirs, "/", &[&dirs[0], &dirs[1]]).await;
    assert_eq!(text.lines().count(), 2, "{text}");
    // Capital letters make another name, as everywhere in a vault.
    let up = fx.write("c/Report.txt", "up");
    let low = fx.write("d/report.txt", "low");
    fx.put(&[up, low], "/").await;
    assert_eq!(fx.text("/Report.txt").await, "up");
    assert_eq!(fx.text("/report.txt").await, "low");
    // On a disk that ignores them, this is one file.
    if fx.p("c/REPORT.TXT").exists() {
        let src = [fx.p("c/Report.txt"), fx.p("c/REPORT.TXT")];
        let plan = fx.v.plan_put(&src, "/one").unwrap();
        assert_eq!(plan.entries.len(), 1);
        let src = [fx.p("c/REPORT.TXT"), fx.p("C")];
        let plan = fx.v.plan_put(&src, "/one").unwrap();
        assert_eq!(plan.changes.added.len(), 1, "{:?}", plan.changes);
    }
    fx.clean().await;
}

/// The Finder's changes come with their places. Two for one place are refused here as well.
#[tokio::test(flavor = "multi_thread")]
async fn a12_named_places_are_checked_too() {
    let fx = Fx::new().await;
    let a = fx.write("a", "one");
    let b = fx.write("b", "two");
    let at = |p: &PathBuf, to: &str| (p.clone(), to.to_string());
    let e =
        fx.v.plan_put_files(&[at(&a, "/x"), at(&b, "/x")], "commit")
            .unwrap_err();
    assert!(matches!(e, Error::Refused(_)), "{e:?}");
    let plan =
        fx.v.plan_put_files(&[at(&a, "/x"), at(&a, "/x"), at(&b, "/y")], "commit")
            .unwrap();
    assert_eq!(plan.changes.added.len(), 2);
    // These names are taken as they are.
    let plan =
        fx.v.plan_put_files(&[at(&a, "/caf\u{e9}"), at(&b, "/cafe\u{301}")], "commit")
            .unwrap();
    assert_eq!(plan.changes.added.len(), 2);
}

// ------------------------------------------------------------------- A19: permissions and dates

#[tokio::test(flavor = "multi_thread")]
async fn a19_the_history_of_the_review() {
    let mut fx = Fx::new().await;
    let tool = fx.write("kit/tool", "#!/bin/sh\n");
    stamp(&tool, 0o644, 1_600_000_000);
    let kit = fx.p("kit");
    stamp(&kit, 0o750, 1_600_000_000);
    fx.put(std::slice::from_ref(&kit), "/").await;
    fx.get("/kit", "out-1").await;
    assert_eq!(stamp_of(&fx.p("out-1")), (0o750, 1_600_000_000));
    assert_eq!(stamp_of(&fx.p("out-1/tool")), (0o644, 1_600_000_000));

    // Add the right to run it and change its date, nothing else.
    stamp(&tool, 0o755, 1_610_000_000);
    let before = fx.stored();
    let plan = fx.v.plan_put(std::slice::from_ref(&kit), "/").unwrap();
    assert!(!plan.changes.is_empty());
    assert_eq!(plan.upload_bytes(), 0);
    let [m] = &plan.changes.meta_changed[..] else {
        panic!("{:?}", plan.changes)
    };
    assert_eq!((m.path.as_str(), m.folder), ("/kit/tool", false));
    assert_eq!((m.old_mode, m.new_mode), (0o644, 0o755));
    assert_eq!((m.old_mtime, m.new_mtime), (1_600_000_000, 1_610_000_000));
    assert!(plan.changes.unchanged.is_empty());
    assert!(plan.changes.overwritten.is_empty());
    let shown = plan.changes.render(40);
    assert!(
        shown.contains("permissions 644 → 755, date 2020-09-1"),
        "{shown}"
    );
    let r = fx.v.execute_put(plan).await.unwrap();
    assert_eq!((r.files, r.bytes_in, r.blobs_written), (0, 0, 0));
    // The contents were not sent again: every blob is as it was.
    let blobs = |s: BTreeMap<std::ffi::OsString, Vec<u8>>| {
        s.into_iter()
            .filter(|(_, b)| b.len() as u64 == BLOB)
            .collect::<Vec<_>>()
    };
    assert!(blobs(fx.stored()) == blobs(before));
    fx.get("/kit", "out-2").await;
    assert_eq!(stamp_of(&fx.p("out-2/tool")), (0o755, 1_610_000_000));

    // Taken away again, and the date alone, and the folder alone.
    for (mode, date, dir) in [
        (0o644, 1_610_000_000, 0o750),
        (0o644, 1_620_000_000, 0o750),
        (0o644, 1_620_000_000, 0o700),
    ] {
        stamp(&tool, mode, date);
        stamp(&kit, dir, 1_600_000_000);
        let plan = fx.v.plan_put(std::slice::from_ref(&kit), "/").unwrap();
        assert_eq!(plan.changes.meta_changed.len(), 1);
        assert_eq!(plan.changes.meta_changed[0].folder, dir == 0o700);
        fx.v.execute_put(plan).await.unwrap();
        let out = format!("out-{mode}-{date}-{dir}");
        fx.get("/kit", &out).await;
        assert_eq!(stamp_of(&fx.p(&out)), (dir, 1_600_000_000));
        assert_eq!(stamp_of(&fx.p(&out).join("tool")), (mode, date as i64));
        assert_eq!(
            std::fs::read(fx.p(&out).join("tool")).unwrap(),
            b"#!/bin/sh\n"
        );
    }
    // Nothing changed: nothing to do.
    let plan = fx.v.plan_put(&[kit], "/").unwrap();
    assert!(plan.changes.is_empty(), "{:?}", plan.changes);
    // Nobody deleted anything on the way.
    assert!(fx.v.deleted_items(10).unwrap().is_empty());
    fx.clean().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a19_folders_get_theirs_after_their_contents() {
    let mut fx = Fx::new().await;
    for f in ["top/one/two/deep.txt", "top/one/near.txt", "top/file"] {
        fx.write(f, f);
    }
    std::os::unix::fs::symlink("near.txt", fx.p("top/one/link")).unwrap();
    std::fs::create_dir(fx.p("top/empty")).unwrap();
    // From the inside out, or the writing changes the dates here already.
    let dirs = [
        ("top/one/two", 0o711, 1_500_000_001),
        ("top/one", 0o500, 1_500_000_002),
        ("top/empty", 0o1777, 1_500_000_003),
        ("top", 0o555, 1_500_000_004),
    ];
    for (d, mode, date) in dirs {
        stamp(&fx.p(d), mode, date);
    }
    let top = fx.p("top");
    fx.put(std::slice::from_ref(&top), "/").await;
    // A source that can only be read gives folders that its owner can still change.
    let want = |mode: u32| mode | 0o700;
    fx.get("/top", "out").await;
    for (d, mode, date) in dirs {
        let got = stamp_of(
            &fx.p("out")
                .join(d.strip_prefix("top").unwrap().trim_start_matches('/')),
        );
        assert_eq!(got, (want(mode), date as i64), "{d}");
    }
    assert_eq!(
        std::fs::read_to_string(fx.p("out/one/two/deep.txt")).unwrap(),
        "top/one/two/deep.txt"
    );
    let plan = fx.v.plan_put(&[top], "/").unwrap();
    assert!(plan.changes.is_empty(), "{:?}", plan.changes);
    for (d, _, _) in dirs {
        stamp(&fx.p(d), 0o755, 1_500_000_000); // so that it can be removed
    }

    // The whole vault: its own folder is one that the person made.
    let there = fx.p("all");
    std::fs::create_dir(&there).unwrap();
    stamp(&there, 0o711, 1_400_000_000);
    fx.get("/", "all").await;
    assert_eq!(stamp_of(&there).0, 0o711);
    assert_eq!(stamp_of(&fx.p("all/top/one")), (0o700, 1_500_000_002));
}

#[tokio::test(flavor = "multi_thread")]
async fn a19_folders_that_were_there_keep_theirs() {
    let mut fx = Fx::new().await;
    fx.write("top/sub/new.txt", "new");
    fx.write("top/fresh/x.txt", "x");
    for d in ["top/sub", "top/fresh", "top"] {
        stamp(&fx.p(d), 0o750, 1_500_000_000);
    }
    let top = fx.p("top");
    fx.put(&[top], "/").await;
    fx.write("dest/top/sub/mine.txt", "mine");
    for d in ["dest/top/sub", "dest/top"] {
        stamp(&fx.p(d), 0o711, 1_400_000_000);
    }
    fx.get("/top", "dest").await;
    assert_eq!(stamp_of(&fx.p("dest/top")).0, 0o711);
    assert_eq!(stamp_of(&fx.p("dest/top/sub")).0, 0o711);
    // Something was put into it now, so it does not get the recorded date either.
    assert_ne!(stamp_of(&fx.p("dest/top/sub")).1, 1_500_000_000);
    assert_eq!(stamp_of(&fx.p("dest/top/fresh")), (0o750, 1_500_000_000));
    assert_eq!(
        std::fs::read(fx.p("dest/top/sub/mine.txt")).unwrap(),
        b"mine"
    );
}

/// Finder tags and permissions can change together. Both are listed, and both arrive.
#[tokio::test(flavor = "multi_thread")]
async fn a19_tags_and_permissions_together() {
    let mut fx = Fx::new().await;
    let f = fx.write("a.txt", "a");
    fx.put(std::slice::from_ref(&f), "/").await;
    let name = c"com.example.note";
    let path = std::ffi::CString::new(f.to_str().unwrap()).unwrap();
    let r = unsafe { libc::setxattr(path.as_ptr(), name.as_ptr(), b"hi".as_ptr().cast(), 2, 0, 0) };
    assert_eq!(r, 0);
    stamp(&f, 0o600, 1_600_000_000);
    let plan = fx.v.plan_put(std::slice::from_ref(&f), "/").unwrap();
    assert_eq!(plan.changes.attrs_changed, ["/a.txt"]);
    assert_eq!(plan.changes.meta_changed.len(), 1);
    fx.v.execute_put(plan).await.unwrap();
    assert!(fx.v.plan_put(&[f], "/").unwrap().changes.is_empty());
}

// ----------------------------------------------------------------------- A20: reviewed changes

#[tokio::test(flavor = "multi_thread")]
async fn a20_a_preview_shows_the_change_and_makes_none() {
    let mut fx = Fx::new().await;
    fx.write("work/a.txt", "a");
    let work = fx.p("work");
    fx.put(&[work], "/").await;
    let rm = fx.v.plan_rm(&["/work/a.txt".into()], false).unwrap();
    fx.v.execute_rm(rm).await.unwrap();

    let (before, commit) = (fx.stored(), fx.v.commit_id().unwrap());
    let mkdir = fx.v.plan_mkdir("/new//deep/").unwrap();
    assert_eq!(mkdir.changes.dirs_created, ["/new", "/new/deep"]);
    let mv = fx.v.plan_mv("/work", "/office").unwrap();
    assert_eq!(mv.changes.renamed[0].from, "/work");
    assert_eq!(mv.changes.renamed[0].to, "/office");
    let back = fx.v.plan_undelete("/work/a.txt").unwrap();
    assert_eq!(back.changes.restored[0].path, "/work/a.txt");
    assert!(back.changes.summary().contains("1 restored (1 B)"));
    for p in [&mkdir, &mv, &back] {
        assert!(!p.changes.is_empty());
    }
    assert!(fx.stored() == before);
    assert_eq!(fx.v.commit_id().unwrap(), commit);

    // What cannot be done is said before anybody is asked.
    assert!(matches!(fx.v.plan_mkdir("/work"), Err(Error::Exists(_))));
    assert!(matches!(fx.v.plan_mv("/no", "/x"), Err(Error::NotFound(_))));
    assert!(matches!(fx.v.plan_undelete("/no"), Err(Error::NotFound(_))));
    assert!(matches!(
        fx.v.plan_undelete("/no/no"),
        Err(Error::NotFound(_))
    ));

    // Each one does what it showed, and only on the file list that it was made for.
    assert_eq!(fx.v.execute_edit(back).await.unwrap(), "/work/a.txt");
    let e = fx.v.execute_edit(mv).await.unwrap_err();
    assert!(e.to_string().contains("changed since"), "{e}");
    assert!(fx.v.execute_edit(mkdir).await.is_err());
    assert_eq!(fx.paths(), ["/work", "/work/a.txt"]);
    let mv = fx.v.plan_mv("/work", "/office").unwrap();
    assert_eq!(fx.v.execute_edit(mv).await.unwrap(), "/office");
    let mkdir = fx.v.plan_mkdir("/office/x/y").unwrap();
    assert_eq!(mkdir.changes.dirs_created, ["/office/x", "/office/x/y"]);
    assert_eq!(fx.v.execute_edit(mkdir).await.unwrap(), "/office/x/y");
    let e = fx.v.plan_mkdir("/office/a.txt/z").unwrap_err();
    assert!(matches!(e, Error::Exists(_)), "{e:?}");
    fx.clean().await;
}

/// A restored folder brings back what was deleted with it, and the preview lists that.
#[tokio::test(flavor = "multi_thread")]
async fn a20_the_preview_of_a_restore_lists_everything() {
    let mut fx = Fx::new().await;
    for f in ["work/a", "work/sub/b", "work/sub/early"] {
        fx.write(f, f);
    }
    let work = fx.p("work");
    fx.put(&[work], "/").await;
    for p in ["/work/sub/early", "/work"] {
        let rm = fx.v.plan_rm(&[p.into()], true).unwrap();
        fx.v.execute_rm(rm).await.unwrap();
    }
    fx.v.mkdir("/work").await.unwrap();
    let plan = fx.v.plan_undelete("/work").unwrap();
    let new = plan.changes.dirs_restored[0].clone();
    assert!(new.starts_with("/work (restored "), "{new}");
    assert_eq!(plan.changes.dirs_restored[1..], [format!("{new}/sub")]);
    let files: Vec<_> = plan.changes.restored.iter().map(|f| &f.path).collect();
    assert_eq!(files, [&format!("{new}/a"), &format!("{new}/sub/b")]);
    let mut want: Vec<String> = plan.changes.dirs_restored.clone();
    want.extend(plan.changes.restored.iter().map(|f| f.path.clone()));
    want.push("/work".into());
    want.sort();
    fx.v.execute_edit(plan).await.unwrap();
    assert_eq!(fx.paths(), want);
}

// ------------------------------------------------------------------------- A21: deleted folders

#[tokio::test(flavor = "multi_thread")]
async fn a21_folders_are_shown_and_deleted() {
    // (chosen, shown folders, shown files)
    let cases: [(&[&str], &[&str], &[&str]); 7] = [
        (&["/empty"], &["/empty"], &[]),
        (&["/nest"], &["/nest", "/nest/in", "/nest/in/most"], &[]),
        (&["/empty", "/f"], &["/empty"], &["/f"]),
        (&["/f", "/empty"], &["/empty"], &["/f"]),
        (
            &["/full", "/full/sub"],
            &["/full", "/full/sub"],
            &["/full/a", "/full/sub/b"],
        ),
        (
            &["/full/sub", "/full"],
            &["/full/sub", "/full"],
            &["/full/sub/b", "/full/a"],
        ),
        (&["/empty", "/empty", "/f", "/f"], &["/empty"], &["/f"]),
    ];
    for (chosen, folders, files) in cases {
        let mut fx = Fx::new().await;
        for f in ["all/f", "all/full/a", "all/full/sub/b"] {
            fx.write(f, f);
        }
        std::fs::create_dir_all(fx.p("all/empty")).unwrap();
        std::fs::create_dir_all(fx.p("all/nest/in/most")).unwrap();
        let src: Vec<PathBuf> = ["f", "full", "empty", "nest"]
            .iter()
            .map(|n| fx.p("all").join(n))
            .collect();
        fx.put(&src, "/").await;
        let before = fx.paths();

        let plan = fx.v.plan_rm(&strings(chosen), true).unwrap();
        assert_eq!(plan.changes.dirs_deleted, folders, "{chosen:?}");
        let shown: Vec<_> = plan.changes.deleted.iter().map(|f| &f.path).collect();
        assert_eq!(shown, files, "{chosen:?}");
        assert_eq!(plan.nodes.len(), folders.len() + files.len());
        assert!(!plan.changes.is_empty());
        let n = format!("{} folders deleted", folders.len());
        assert!(
            plan.changes.summary().contains(&n),
            "{}",
            plan.changes.summary()
        );
        for f in folders {
            assert!(plan.changes.render(40).contains(&format!("- {f}/")));
        }
        assert_eq!(fx.paths(), before, "a preview changes nothing");
        let gone: Vec<&str> = folders.iter().chain(files).copied().collect();
        let left: Vec<_> = before
            .iter()
            .filter(|p| !gone.contains(&p.as_str()))
            .collect();
        fx.v.execute_rm(plan).await.unwrap();
        assert_eq!(fx.paths().iter().collect::<Vec<_>>(), left, "{chosen:?}");

        // Restored, deleted again and purged: each time the same items.
        for i in fx.v.deleted_items(10).unwrap().iter().rev() {
            fx.v.restore(i.id(), false).await.unwrap();
        }
        assert_eq!(fx.paths(), before, "{chosen:?}");
        let plan = fx.v.plan_rm(&strings(chosen), true).unwrap();
        fx.v.execute_rm(plan).await.unwrap();
        let gc = fx.v.plan_gc(None).await.unwrap();
        assert!(!gc.changes.is_empty(), "{chosen:?}");
        let mut purged = gc.changes.dirs_purged.clone();
        purged.extend(gc.changes.purged.iter().map(|f| f.path.clone()));
        purged.sort();
        let mut want = strings(&gone);
        want.sort();
        assert_eq!(purged, want, "{chosen:?}");
        assert_eq!(gc.purge.len(), want.len());
        let r = fx.v.execute_gc(gc).await.unwrap();
        assert_eq!(r.purged_nodes, want.len());
        assert!(fx.v.deleted_items(10).unwrap().is_empty());
        assert_eq!(fx.paths().iter().collect::<Vec<_>>(), left, "{chosen:?}");
        fx.clean().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a21_a_full_folder_still_needs_the_flag() {
    let mut fx = Fx::new().await;
    fx.write("full/a", "a");
    let full = fx.p("full");
    fx.put(&[full], "/").await;
    fx.v.mkdir("/empty").await.unwrap();
    assert!(fx.v.plan_rm(&["/full".into()], false).is_err());
    let plan = fx.v.plan_rm(&["/empty".into()], false).unwrap();
    assert_eq!(plan.changes.dirs_deleted, ["/empty"]);
    // Without anything there is nothing.
    assert!(fx.v.plan_rm(&[], true).unwrap().changes.is_empty());
}

// ------------------------------------------------------------------------------ smaller points

#[tokio::test(flavor = "multi_thread")]
async fn names_that_are_passed_over_are_listed() {
    let mut fx = Fx::new().await;
    fx.write("work/plain.txt", "plain");
    let draft = fx.write("work/._draft", "words");
    fx.write("work/._subdir/chapter.txt", "work");
    let pipe = std::ffi::CString::new(fx.p("work/pipe").to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
    let work = fx.p("work");
    let plan = fx.v.plan_put(&[work], "/").unwrap();
    let got: Vec<_> = plan
        .changes
        .skipped
        .iter()
        .map(|s| (PathBuf::from(&s.path), s.folder))
        .collect();
    let want = [
        (draft.clone(), false),
        (fx.p("work/._subdir"), true),
        (fx.p("work/pipe"), false),
    ];
    assert_eq!(got, want);
    let text = plan.changes.render(40);
    assert!(text.contains("._subdir/  (whole folder: "), "{text}");
    assert!(text.contains("._draft  (macOS keeps"), "{text}");
    assert!(plan.changes.summary().contains("3 skipped"));
    fx.v.execute_put(plan).await.unwrap();
    assert_eq!(fx.paths(), ["/work", "/work/plain.txt"]);
    // Nothing else in it: there is nothing to do, and the list says why.
    let plan = fx.v.plan_put(&[draft], "/").unwrap();
    assert!(plan.changes.is_empty());
    assert_eq!(plan.changes.skipped.len(), 1);
}

/// A storage that does not say how much room it has.
struct NoAnswer(LocalBackend);

#[async_trait::async_trait]
impl Backend for NoAnswer {
    fn describe(&self) -> String {
        "The shelf".into()
    }
    async fn prepare(&self) -> Result<()> {
        self.0.prepare().await
    }
    async fn put_named(&self, k: ObjectKind, name: &str, data: bytes::Bytes) -> Result<String> {
        self.0.put_named(k, name, data).await
    }
    async fn get_named(&self, k: ObjectKind, name: &str) -> Result<Option<bytes::Bytes>> {
        self.0.get_named(k, name).await
    }
    async fn create_named(&self, k: ObjectKind, name: &str, data: bytes::Bytes) -> Result<String> {
        self.0.create_named(k, name, data).await
    }
    async fn list(&self) -> Result<Vec<ObjectInfo>> {
        self.0.list().await
    }
    async fn begin_blob(&self, id: &[u8; 16], total: u64) -> Result<Box<dyn BlobUpload>> {
        self.0.begin_blob(id, total).await
    }
    async fn read_range(&self, id: &str, offset: u64, len: u64) -> Result<bytes::Bytes> {
        self.0.read_range(id, offset, len).await
    }
    async fn delete(&self, id: &str) -> Result<()> {
        self.0.delete(id).await
    }
    async fn trash(&self, id: &str) -> Result<()> {
        self.0.trash(id).await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_preview_says_if_the_room_is_unknown() {
    let mut fx = Fx::new().await;
    let f = fx.write("a.txt", "a");
    let mut plan = fx.v.plan_put(std::slice::from_ref(&f), "/").unwrap();
    let bytes = plan.upload_bytes();
    fx.v.note_unknown_room(&mut plan.changes, bytes).await;
    assert!(plan.changes.notes.is_empty(), "{:?}", plan.changes.notes);

    let Fx { tmp, id, v } = fx;
    drop(v);
    let shelf = Arc::new(NoAnswer(LocalBackend::new(&tmp.path().join("drive"))));
    fx = Fx {
        v: unlock(tmp.path(), id, shelf).await.unwrap(),
        tmp,
        id,
    };
    fx.v.note_unknown_room(&mut plan.changes, 0).await;
    assert!(
        plan.changes.notes.is_empty(),
        "nothing to upload needs no room"
    );
    fx.v.note_unknown_room(&mut plan.changes, bytes).await;
    assert_eq!(
        plan.changes.notes,
        [
            "The shelf does not say how much room is left, so LockTight cannot check that this upload \
          fits"
        ]
    );
    // It is not refused.
    fx.v.execute_put(plan).await.unwrap();
    assert_eq!(fx.text("/a.txt").await, "a");
}

#[test]
fn a_kit_file_appears_whole_or_not_at_all() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("kit.txt");
    // Large, so that a reader has time to see a part of it.
    let text = "abandon ".repeat(1 << 20);
    let seen = std::thread::scope(|s| {
        let reader = s.spawn(|| {
            loop {
                if let Ok(b) = std::fs::read(&path) {
                    return (b.len(), std::fs::metadata(&path).unwrap().mode() & 0o777);
                }
                std::hint::spin_loop();
            }
        });
        write_private_file(&path, &text).unwrap();
        reader.join().unwrap()
    });
    assert_eq!(seen, (text.len(), 0o600));
    let e = write_private_file(&path, "other").unwrap_err();
    assert!(matches!(e, Error::Exists(_)), "{e:?}");
    assert_eq!(std::fs::read(&path).unwrap().len(), text.len());
    // A folder that is not there is not made, and a link is not followed.
    assert!(write_private_file(&d.path().join("no/kit.txt"), "x").is_err());
    std::os::unix::fs::symlink(d.path().join("target"), d.path().join("link")).unwrap();
    assert!(write_private_file(&d.path().join("link"), "x").is_err());
    let mut left: Vec<_> = std::fs::read_dir(d.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    left.sort();
    assert_eq!(left, ["kit.txt", "link"]);
}
