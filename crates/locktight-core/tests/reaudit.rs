//! The re-audit of 2026-12-23, replayed on the core: a lost file list is put back by a new
//! process (F2), a repair that is cut off at any point never leaves the vault worse (F8), and a
//! vault takes no files before someone shows that they have its recovery words (F3), an upload
//! sends the reviewed version of a file or none (F4), and a full verify reads storage (F5).

mod copies;

use copies::with_copies;
use locktight_core::Error;
use locktight_core::backend::faulty::FaultyBackend;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::kit::KitState;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_core::writer::{CatalogRecovery, UnlockWith};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const PASS: &[u8] = b"pw-a";

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        upload_chunk: 256 * 1024,
        slice_size: 128 * 1024,
        ..Default::default()
    }
}

/// One Mac and its storage. The vault is not kept open: each step is a new process.
struct Fx {
    tmp: tempfile::TempDir,
    id: [u8; 16],
    words: String,
}

impl Fx {
    /// A vault that holds `/one.txt`, `/two.bin` (over a blob long) and `/three.txt`, each
    /// published on its own.
    async fn new() -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        let id = new_vault_id();
        let fx = Fx {
            tmp,
            id,
            words: String::new(),
        };
        let (mut v, seed) = Vault::create(
            &fx.home(),
            fx.spec(),
            fx.storage(),
            id,
            PASS,
            Geometry::new(1024 * 1024).unwrap(),
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap();
        v.confirm_recovery_kit(&seed.to_words()).await.unwrap();
        for (name, data) in [
            ("one.txt", b"one".to_vec()),
            ("two.bin", pattern(1_500_000)),
            ("three.txt", b"three".to_vec()),
        ] {
            put(&mut v, fx.tmp.path(), name, &data).await.unwrap();
        }
        Fx {
            words: seed.to_words().to_string(),
            ..fx
        }
    }

    fn home(&self) -> Home {
        Home::new(self.tmp.path().join("mac")).unwrap()
    }
    fn local(&self) -> PathBuf {
        self.home().vault_dir(&self.id)
    }
    fn drive(&self) -> PathBuf {
        self.tmp.path().join("drive/LockTight")
    }
    fn spec(&self) -> BackendSpec {
        BackendSpec::Local {
            path: self.tmp.path().join("drive"),
        }
    }
    fn storage(&self) -> DynBackend {
        Arc::new(LocalBackend::new(&self.tmp.path().join("drive")))
    }
    fn faulty(&self) -> Arc<FaultyBackend> {
        Arc::new(FaultyBackend::new(self.storage(), 0.0, 1))
    }

    /// A new process unlocks the vault the ordinary way.
    async fn unlock(&self) -> locktight_core::Result<Vault> {
        Vault::unlock(&self.home(), self.id, self.storage(), PASS, settings()).await
    }

    /// A new process opens it only to put its file list back.
    fn recovery(&self, on: DynBackend) -> CatalogRecovery {
        let key = UnlockWith::Passphrase(PASS);
        CatalogRecovery::open(&self.home(), self.id, on, key, settings()).unwrap()
    }

    /// A new Mac that has only the recovery words.
    async fn new_mac(&self) -> locktight_core::Result<Vault> {
        let dir = tempfile::tempdir_in(self.tmp.path()).unwrap().keep();
        Vault::recover(
            &Home::new(dir).unwrap(),
            self.spec(),
            self.storage(),
            &self.words,
            b"pw-b",
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
    }

    /// Everything on storage, with its contents.
    fn stored(&self) -> BTreeMap<String, Vec<u8>> {
        std::fs::read_dir(self.drive())
            .unwrap()
            .map(|e| e.unwrap())
            .filter(|e| !e.file_name().to_string_lossy().starts_with('.') && e.path().is_file())
            .map(|e| {
                let name = e.file_name().to_string_lossy().to_string();
                (name, std::fs::read(e.path()).unwrap())
            })
            .collect()
    }

    /// The catalog snapshots on storage, oldest version first. There can be two copies of each,
    /// see [`with_copies`].
    fn snapshots(&self, v: &Vault) -> Vec<(u64, PathBuf)> {
        (1..=v.version())
            .map(|n| (n, self.drive().join(v.object_names().snapshot(n))))
            .filter(|(_, p)| p.exists())
            .collect()
    }
}

fn pattern(len: usize) -> Vec<u8> {
    let mut x = 7u32;
    (0..len)
        .map(|_| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (x >> 24) as u8
        })
        .collect()
}

async fn put(v: &mut Vault, dir: &Path, name: &str, data: &[u8]) -> locktight_core::Result<u64> {
    let src = tempfile::tempdir_in(dir).unwrap();
    let p = src.path().join(name);
    std::fs::write(&p, data).unwrap();
    let plan = v.plan_put(&[p], "/")?;
    Ok(v.execute_put(plan).await?.version)
}

fn flip(path: &Path) {
    let mut b = std::fs::read(path).unwrap();
    b[5000] ^= 0x40;
    std::fs::write(path, b).unwrap();
}

/// Every copy of it.
fn flip_all(path: &Path) {
    for f in with_copies(path) {
        flip(&f);
    }
}

fn remove_all(path: &Path) {
    for f in with_copies(path) {
        std::fs::remove_file(f).unwrap();
    }
}

async fn all_there(v: &mut Vault) {
    assert_eq!(v.read_to_memory("/one.txt").await.unwrap(), b"one");
    assert!(v.read_to_memory("/two.bin").await.unwrap() == pattern(1_500_000));
    assert_eq!(v.read_to_memory("/three.txt").await.unwrap(), b"three");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_process_puts_a_lost_file_list_back() {
    for case in ["newest missing", "all missing", "newest damaged"] {
        let fx = Fx::new().await;
        let v = fx.unlock().await.unwrap();
        let at = v.version();
        let snaps = fx.snapshots(&v);
        assert!(snaps.len() > 1);
        // The lock record changes with every write.
        let lock = v.object_names().lock();
        drop(v);
        let newest = snaps.last().unwrap().1.clone();
        let original = std::fs::read(&newest).unwrap();
        match case {
            "newest missing" => remove_all(&newest),
            "all missing" => snaps.iter().for_each(|(_, p)| remove_all(p)),
            _ => flip_all(&newest),
        }
        let before = fx.stored();
        // An ordinary unlock still refuses to go back in time.
        if case != "newest damaged" {
            assert!(
                matches!(fx.unlock().await, Err(Error::Rollback(_))),
                "{case}"
            );
        }
        let mut rec = fx.recovery(fx.storage());
        let plan = rec.plan().await.unwrap();
        assert!(plan.allowed && plan.signed_copy, "{case}: {}", plan.reason);
        assert_eq!((plan.local_version, plan.missing_blobs), (at, 0));
        assert_eq!(plan.remote_copy_damaged, case == "newest damaged");
        assert!(plan.affected_files.is_empty() && plan.missing_parity == 0);
        // Looking changes nothing, and neither does an answer to another preview.
        assert!(fx.stored() == before);
        assert!(matches!(
            rec.publish(plan.token ^ 1).await,
            Err(Error::Stale(_))
        ));
        assert_eq!(rec.publish(plan.token).await.unwrap(), at, "same version");
        drop(rec);
        // The very same file is back, and nothing else was touched.
        let now = fx.stored();
        assert!(now.values().any(|b| *b == original), "{case}");
        for (name, b) in &before {
            let replaced = case == "newest damaged" && newest.ends_with(name.replace("~2", ""));
            if *name != lock && !replaced {
                assert!(now.get(name) == Some(b), "{case}: {name}");
            }
        }
        // Another new process opens it, everything is there, and work goes on.
        let mut v = fx.unlock().await.unwrap();
        all_there(&mut v).await;
        assert!(v.verify(true).await.unwrap().is_clean(), "{case}");
        put(&mut v, fx.tmp.path(), "four.txt", b"four")
            .await
            .unwrap();
        all_there(&mut fx.new_mac().await.unwrap()).await;
        // And it is not offered any more.
        drop(v);
        assert!(!fx.recovery(fx.storage()).plan().await.unwrap().allowed);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn storage_that_cannot_be_read_is_not_called_damaged() {
    let fx = Fx::new().await;
    let before = fx.stored();
    let f = fx.faulty();
    f.set_transient_rate(1.0);
    let e = fx.recovery(f.clone()).plan().await.unwrap_err();
    assert!(e.is_transient(), "{e:?}");
    // It fails at every point of the look, never with a verdict.
    f.set_transient_rate(0.0);
    for n in 0..20 {
        f.set_crash_after(Some(n));
        match fx.recovery(f.clone()).plan().await {
            Err(Error::Backend(_)) => {}
            Ok(p) => {
                assert!(!p.allowed && !p.remote_copy_damaged, "{}", p.reason);
                assert!(n > 1);
                break;
            }
            Err(e) => panic!("{e:?}"),
        }
        assert!(n < 19);
    }
    // The same while the outage comes between the preview and the confirmation.
    let v = fx.unlock().await.unwrap();
    remove_all(&fx.snapshots(&v).last().unwrap().1);
    drop(v);
    f.set_crash_after(None);
    let mut rec = fx.recovery(f.clone());
    let plan = rec.plan().await.unwrap();
    f.set_crash_after(Some(4));
    assert!(rec.publish(plan.token).await.is_err());
    f.set_crash_after(None);
    let left: Vec<String> = fx.stored().into_keys().collect();
    assert!(left.iter().all(|n| before.contains_key(n)), "{left:?}");
    drop(rec);
    let mut rec = fx.recovery(fx.storage());
    let plan = rec.plan().await.unwrap();
    rec.publish(plan.token).await.unwrap();
    all_there(&mut fx.unlock().await.unwrap()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_newer_file_list_on_storage_always_wins() {
    let fx = Fx::new().await;
    // This Mac's files as they were, then another version is published.
    let old = fx.tmp.path().join("old");
    let copy = |from: &Path, to: &Path| {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_file() {
                std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
            }
        }
    };
    copy(&fx.local(), &old);
    let mut v = fx.unlock().await.unwrap();
    put(&mut v, fx.tmp.path(), "newer.txt", b"newer")
        .await
        .unwrap();
    drop(v);
    copy(&old, &fx.local());
    let mut rec = fx.recovery(fx.storage());
    let plan = rec.plan().await.unwrap();
    assert!(
        !plan.allowed && plan.reason.contains("newer"),
        "{}",
        plan.reason
    );
    assert!(matches!(
        rec.publish(plan.token).await,
        Err(Error::Invalid(_))
    ));
    drop(rec);
    let mut v = fx.unlock().await.unwrap();
    assert_eq!(v.read_to_memory("/newer.txt").await.unwrap(), b"newer");
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_checks_this_macs_copy_and_names_what_is_missing() {
    let fx = Fx::new().await;
    let v = fx.unlock().await.unwrap();
    let newest = fx.snapshots(&v).last().unwrap().1.clone();
    let blob = v.remote_blobs().await.unwrap();
    let two = v.catalog().resolve("/two.bin").unwrap().unwrap().node_id;
    let holds = |id: &[u8; 16]| {
        let e = v.catalog().extents_in_blob(id).unwrap();
        e.iter().any(|x| x.node_id == two)
    };
    let gone = blob
        .iter()
        .find(|(id, _)| holds(id))
        .unwrap()
        .1
        .name
        .clone();
    drop(v);
    remove_all(&newest);
    let aside = fx.tmp.path().join("aside");
    std::fs::rename(fx.drive().join(&gone), &aside).unwrap();
    let plan = fx.recovery(fx.storage()).plan().await.unwrap();
    assert!(plan.allowed);
    assert_eq!(plan.missing_blobs, 1);
    assert!(plan.affected_files.contains(&"/two.bin".to_string()));
    std::fs::rename(&aside, fx.drive().join(&gone)).unwrap();

    // The working file is damaged: the signed copy stands in, here too.
    let db = fx.local().join("catalog.db");
    let good = std::fs::read(&db).unwrap();
    let mut bad = good.clone();
    let at = bad.len() - 4096;
    bad[at..].fill(0xff);
    let signed = fx.local().join("snapshot.last");
    let kept = std::fs::read(&signed).unwrap();
    // Without the signed copy there is nothing to trust. One that was changed does not count.
    let mut tampered = kept.clone();
    tampered[9000] ^= 1;
    for other in [None, Some(&tampered)] {
        std::fs::write(&db, &bad).unwrap();
        match other {
            None => std::fs::remove_file(&signed).unwrap(),
            Some(t) => std::fs::write(&signed, t).unwrap(),
        }
        let plan = fx.recovery(fx.storage()).plan().await.unwrap();
        assert!(!plan.allowed, "{}", plan.reason);
    }
    std::fs::write(&db, &bad).unwrap();
    std::fs::write(&signed, &kept).unwrap();
    let mut rec = fx.recovery(fx.storage());
    let plan = rec.plan().await.unwrap();
    assert!(plan.allowed && plan.signed_copy, "{}", plan.reason);
    rec.publish(plan.token).await.unwrap();
    drop(rec);
    let mut v = fx.unlock().await.unwrap();
    all_there(&mut v).await;
    assert!(v.verify(true).await.unwrap().is_clean());
    drop(v);

    // Only the working file is left (as after an update from an older LockTight).
    remove_all(&newest);
    std::fs::remove_file(&signed).unwrap();
    let mut rec = fx.recovery(fx.storage());
    let plan = rec.plan().await.unwrap();
    assert!(plan.allowed && !plan.signed_copy, "{}", plan.reason);
    rec.publish(plan.token).await.unwrap();
    drop(rec);
    all_there(&mut fx.unlock().await.unwrap()).await;
    all_there(&mut fx.new_mac().await.unwrap()).await;
}

/// Both files a new Mac needs are damaged, in every copy, and the repair is cut off after every
/// possible number of storage calls. A damaged file never goes before a good one is there, and the
/// next process finishes the job.
#[tokio::test(flavor = "multi_thread")]
async fn a_repair_cut_off_at_any_point_can_be_finished() {
    let mut finished = false;
    let mut recoverable_when_cut_off = 0;
    for n in 0..80 {
        let fx = Fx::new().await;
        let v = fx.unlock().await.unwrap();
        let snap = fx.snapshots(&v).last().unwrap().1.clone();
        let mut config = None;
        for (o, what) in v.inspect_remote().await.unwrap() {
            if what.is_some_and(|w| w.contains("vault config")) {
                config = Some(fx.drive().join(o.name));
            }
        }
        let config = config.unwrap();
        drop(v);
        flip_all(&snap);
        flip_all(&config);
        let damaged = [
            std::fs::read(&snap).unwrap(),
            std::fs::read(&config).unwrap(),
        ];
        let f = fx.faulty();
        let on: DynBackend = f.clone();
        let mut v = Vault::unlock(&fx.home(), fx.id, on, PASS, settings())
            .await
            .unwrap();
        let plan = v.plan_repair().await.unwrap();
        assert_eq!(plan.control.len(), 2);
        f.set_crash_after(Some(n));
        let r = v.execute_repair(plan).await;
        drop(v);
        finished = r.is_ok();

        // As it was left. Each damaged file is still there, or a good one is.
        let now = fx.stored();
        let v = fx.unlock().await.unwrap();
        let left = v.check_control_files().await.unwrap();
        for (i, what) in ["Snapshot", "Config"].iter().enumerate() {
            let still = now.values().any(|b| *b == damaged[i]);
            let bad = left.iter().any(|p| {
                let p = format!("{p:?}");
                p.starts_with(what)
            });
            assert!(still || !bad, "after {n} calls: {left:?}");
        }
        drop(v);
        // A new Mac either says that the file is damaged, or has everything.
        match fx.new_mac().await {
            Ok(mut v) => {
                recoverable_when_cut_off += !finished as u32;
                all_there(&mut v).await;
            }
            Err(Error::Integrity(_)) => assert!(!left.is_empty()),
            Err(e) => panic!("after {n} calls: {e:?}"),
        }
        // A new process finishes it.
        let mut v = fx.unlock().await.unwrap();
        let plan = v.plan_repair().await.unwrap();
        assert!(plan.unrepairable.is_empty());
        v.execute_repair(plan).await.unwrap();
        assert!(v.check_control_files().await.unwrap().is_empty());
        assert!(v.verify(true).await.unwrap().is_clean(), "after {n} calls");
        drop(v);
        let copies = fx.stored().values().filter(|b| damaged.contains(b)).count();
        assert_eq!(copies, 0, "the damaged ones are in the trash");
        all_there(&mut fx.new_mac().await.unwrap()).await;
        if finished {
            break;
        }
    }
    assert!(finished, "the repair never got to its end");
    assert!(recoverable_when_cut_off > 0);
}

/// The replacement is damaged on its way: the file that was there stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_replacement_that_does_not_read_back_replaces_nothing() {
    for one_is_good in [false, true] {
        let fx = Fx::new().await;
        let v = fx.unlock().await.unwrap();
        let snap = fx.snapshots(&v).last().unwrap().1.clone();
        drop(v);
        match one_is_good {
            true => flip(&snap),
            false => flip_all(&snap),
        }
        let left = || -> Vec<_> {
            let all = with_copies(&snap).into_iter();
            all.map(|f| std::fs::read(f).unwrap()).collect()
        };
        let before = left();
        let f = fx.faulty();
        let mut v = Vault::unlock(&fx.home(), fx.id, f.clone(), PASS, settings())
            .await
            .unwrap();
        let plan = v.plan_repair().await.unwrap();
        f.set_damage_created(true);
        let e = v.execute_repair(plan).await.unwrap_err();
        assert!(matches!(e, Error::Integrity(_)), "{e:?}");
        assert!(left() == before);
        let problems = v.check_control_files().await.unwrap();
        assert_eq!(problems.len(), 1, "{problems:?}");
        f.set_damage_created(false);
        let plan = v.plan_repair().await.unwrap();
        v.execute_repair(plan).await.unwrap();
        assert!(v.verify(true).await.unwrap().is_clean());
        assert_eq!(left().len(), 2);
    }
}

// ---------------------------------------------------------------- F3: the recovery kit comes first

/// A vault as `create` leaves it, with nothing confirmed.
async fn unconfirmed() -> (Fx, String) {
    let fx = Fx {
        tmp: tempfile::tempdir().unwrap(),
        id: new_vault_id(),
        words: String::new(),
    };
    let (v, seed) = Vault::create(
        &fx.home(),
        fx.spec(),
        fx.storage(),
        fx.id,
        PASS,
        Geometry::new(1024 * 1024).unwrap(),
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    assert!(v.kit_pending());
    (fx, seed.to_words().to_string())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_vault_takes_no_files_before_its_recovery_kit_is_confirmed() {
    let (fx, words) = unconfirmed().await;
    let before = fx.stored();
    // The process that made it is gone. The next one still refuses files, on every path.
    let mut v = fx.unlock().await.unwrap();
    assert!(v.kit_pending());
    assert_eq!(Vault::kit_state_in(&fx.local()), KitState::Unfinished);
    let e = put(&mut v, fx.tmp.path(), "a.txt", b"a").await.unwrap_err();
    assert!(matches!(e, Error::KitPending), "{e:?}");
    let e = v.mkdir("/folder").await.unwrap_err();
    assert!(matches!(e, Error::KitPending), "{e:?}");
    assert!(fx.stored() == before, "something was uploaded");

    // Words of another vault, and words with a mistake, confirm nothing.
    let (_other, others) = unconfirmed().await;
    let e = v.confirm_recovery_kit(&others).await.unwrap_err();
    assert!(matches!(e, Error::BadRecoveryKit(_)), "{e:?}");
    let short = words.rsplit_once(' ').unwrap().0;
    assert!(v.confirm_recovery_kit(short).await.is_err());
    assert!(v.kit_pending());

    // The right words do, once storage shows that they work.
    v.confirm_recovery_kit(&words).await.unwrap();
    assert_eq!(Vault::kit_state_in(&fx.local()), KitState::Confirmed);
    put(&mut v, fx.tmp.path(), "a.txt", b"a").await.unwrap();
    drop(v);
    assert!(!fx.unlock().await.unwrap().kit_pending());
    let fx = Fx { words, ..fx };
    let there = fx.new_mac().await.unwrap();
    assert_eq!(there.list("/", false).unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn right_words_confirm_nothing_while_storage_does_not_open_with_them() {
    let (fx, words) = unconfirmed().await;
    let mut v = fx.unlock().await.unwrap();
    let name = locktight_core::names::config_name(&v.config.recovery_public);
    let file = fx.drive().join(&name);
    let good = std::fs::read(&file).unwrap();
    flip(&file);
    let e = v.confirm_recovery_kit(&words).await.unwrap_err();
    assert!(matches!(e, Error::Integrity(_)), "{e:?}");
    std::fs::remove_file(&file).unwrap();
    assert!(v.confirm_recovery_kit(&words).await.is_err());
    assert!(v.kit_pending());
    std::fs::write(&file, good).unwrap();
    v.confirm_recovery_kit(&words).await.unwrap();
}

/// Setup cut off after the words were made: they are stored nowhere, so new ones replace them.
/// The replacement itself is cut off at every storage call, and always finishes on the next try.
#[tokio::test(flavor = "multi_thread")]
async fn a_setup_that_was_cut_off_goes_on_with_new_words() {
    let mut finished = false;
    for cut in 0..40 {
        let (fx, lost) = unconfirmed().await;
        let files = fx.stored().len();
        for w in lost.split(' ').collect::<Vec<_>>().windows(2) {
            let pair = w.join(" ");
            for f in std::fs::read_dir(fx.local()).unwrap() {
                let f = f.unwrap().path();
                if f.is_file() {
                    let text = String::from_utf8_lossy(&std::fs::read(&f).unwrap()).to_string();
                    assert!(!text.contains(&pair), "words in {}", f.display());
                }
            }
        }
        let f = fx.faulty();
        let mut v = Vault::unlock(&fx.home(), fx.id, f.clone(), PASS, settings())
            .await
            .unwrap();
        f.set_crash_after(Some(cut));
        finished = v.new_recovery_kit(false).await.is_ok();
        drop(v);
        assert_eq!(Vault::kit_state_in(&fx.local()), KitState::Unfinished);

        // The next start: new words, one settings file, and only the last words open the vault.
        let mut v = fx.unlock().await.unwrap();
        let words = v.new_recovery_kit(false).await.unwrap().to_words();
        let words = words.to_string();
        v.confirm_recovery_kit(&words).await.unwrap();
        put(&mut v, fx.tmp.path(), "a.txt", b"a").await.unwrap();
        assert!(
            v.new_recovery_kit(true).await.is_err(),
            "confirmed words stay"
        );
        assert!(v.check_control_files().await.unwrap().is_empty());
        let configs = fx.storage().list().await.unwrap();
        let ours = locktight_core::names::config_name(&v.config.recovery_public);
        let names = v.object_names();
        let unknown: Vec<_> = configs
            .iter()
            .filter(|o| o.name != ours && names.decode(&o.name).is_none())
            .collect();
        assert!(unknown.is_empty(), "cut {cut}: left behind {unknown:?}");
        assert!(fx.stored().len() > files);
        drop(v);
        let fx = Fx { words: lost, ..fx };
        assert!(fx.new_mac().await.is_err(), "the lost words still work");
        let fx = Fx { words, ..fx };
        assert_eq!(
            fx.new_mac().await.unwrap().list("/", false).unwrap().len(),
            1
        );
        if finished {
            break;
        }
    }
    assert!(finished, "the replacement never got to its end");
}

#[test]
fn a_recovery_kit_file_that_cannot_be_saved_leaves_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kit.txt");
    // Never over a file that is there.
    std::fs::write(&path, "mine").unwrap();
    let e = locktight_core::kit::write_private_file(&path, "words").unwrap_err();
    assert!(matches!(e, Error::Exists(_)), "{e:?}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "mine");
    std::fs::remove_file(&path).unwrap();
    // A folder that takes no files.
    let set = |m| std::fs::set_permissions(dir.path(), PermissionsExt::from_mode(m)).unwrap();
    set(0o500);
    assert!(locktight_core::kit::write_private_file(&path, "words").is_err());
    set(0o700);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    locktight_core::kit::write_private_file(&path, "words").unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

// ------------------------------------------------------------------- F4: what was reviewed, or none

/// Change a file's contents and put its size and modification time back as they were.
fn edit_unseen(p: &Path, data: &[u8]) {
    use std::io::Write;
    let m = std::fs::metadata(p).unwrap();
    assert_eq!(m.len(), data.len() as u64);
    let mut f = std::fs::File::options().write(true).open(p).unwrap();
    f.write_all(data).unwrap();
    f.set_times(std::fs::FileTimes::new().set_modified(m.modified().unwrap()))
        .unwrap();
    drop(f);
    let after = std::fs::metadata(p).unwrap();
    assert_eq!(after.modified().unwrap(), m.modified().unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_sends_what_was_reviewed_or_leaves_it_out() {
    let fx = Fx::new().await;
    let mut v = fx.unlock().await.unwrap();
    let d = fx.tmp.path().join("New");
    std::fs::create_dir(&d).unwrap();
    let file = |n: &str| d.join(n);
    for n in [
        "edited", "replaced", "removed", "link", "pipe", "folder", "calm",
    ] {
        std::fs::write(file(n), format!("{n:>12}")).unwrap();
    }
    // Large enough to be cloned before it is read.
    let big = pattern(70 << 20);
    std::fs::write(file("big"), &big).unwrap();
    std::fs::write(file("big-edited"), &big).unwrap();

    let plan = v.plan_put(std::slice::from_ref(&d), "/").unwrap();
    assert_eq!(plan.changes.added.len(), 9);
    // Between the review and the upload:
    edit_unseen(&file("edited"), b"other, 12 by");
    std::fs::write(d.join("x"), "another file").unwrap();
    std::fs::rename(d.join("x"), file("replaced")).unwrap();
    std::fs::remove_file(file("removed")).unwrap();
    for n in ["link", "pipe", "folder"] {
        std::fs::remove_file(file(n)).unwrap();
    }
    std::os::unix::fs::symlink(file("calm"), file("link")).unwrap();
    let pipe = std::process::Command::new("mkfifo")
        .arg(file("pipe"))
        .status();
    assert!(pipe.unwrap().success());
    std::fs::create_dir(file("folder")).unwrap();
    let mut other = big.clone();
    other[40 << 20] ^= 1;
    edit_unseen(&file("big-edited"), &other);

    let r = v.execute_put(plan).await.unwrap();
    assert_eq!(r.files, 2, "{:?}", r.left_out);
    let mut left: Vec<_> = r
        .left_out
        .iter()
        .map(|l| l.path.rsplit('/').next().unwrap())
        .collect();
    left.sort_unstable();
    assert_eq!(
        left,
        [
            "big-edited",
            "edited",
            "folder",
            "link",
            "pipe",
            "removed",
            "replaced"
        ]
    );
    for l in &r.left_out {
        let why = if l.path.ends_with("removed") {
            "no longer there"
        } else {
            "after you reviewed it"
        };
        assert!(l.reason.contains(why), "{l:?}");
    }
    let there = v.list("/New", false).unwrap();
    assert_eq!(there.len(), 2);
    assert_eq!(
        v.read_to_memory("/New/calm").await.unwrap(),
        b"        calm"
    );
    assert!(v.read_to_memory("/New/big").await.unwrap() == big);
    // Reviewed again, the edited one goes up as it is now.
    let plan = v.plan_put(&[file("edited")], "/New").unwrap();
    v.execute_put(plan).await.unwrap();
    assert_eq!(
        v.read_to_memory("/New/edited").await.unwrap(),
        b"other, 12 by"
    );
    assert!(v.verify(true).await.unwrap().is_clean());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replacement_has_the_reviewed_contents_or_the_old_file_stays() {
    let fx = Fx::new().await;
    let mut v = fx.unlock().await.unwrap();
    let p = |n: &str| fx.tmp.path().join(n);
    // two.bin is several chunks long; three.txt is one.
    let new_two = pattern(1_600_000);
    std::fs::write(p("two.bin"), &new_two).unwrap();
    std::fs::write(p("three.txt"), "THREE").unwrap();
    std::fs::write(p("one.txt"), "ONE").unwrap();
    let from = [p("one.txt"), p("two.bin"), p("three.txt")];
    let plan = v.plan_put(&from, "/").unwrap();
    assert_eq!(plan.changes.overwritten.len(), 3);
    let shown = plan.changes.overwritten[0].new_sha512.clone().unwrap();
    let mut other = new_two.clone();
    other[1_599_999] ^= 1;
    edit_unseen(&p("two.bin"), &other);
    edit_unseen(&p("three.txt"), b"Three");
    // Only its date is new: the contents are the reviewed ones.
    let f = std::fs::File::options()
        .write(true)
        .open(p("one.txt"))
        .unwrap();
    f.set_times(std::fs::FileTimes::new().set_modified(std::time::SystemTime::now()))
        .unwrap();
    let before = v.version();
    let r = v.execute_put(plan).await.unwrap();
    assert_eq!((r.files, r.left_out.len()), (1, 2), "{r:?}");
    assert_eq!(v.version(), before + 1);
    assert_eq!(v.read_to_memory("/one.txt").await.unwrap(), b"ONE");
    let n = v.list("/one.txt", false).unwrap()[0].clone();
    assert_eq!(hex::encode(n.sha512.unwrap()), shown);
    assert!(v.read_to_memory("/two.bin").await.unwrap() == pattern(1_500_000));
    assert_eq!(v.read_to_memory("/three.txt").await.unwrap(), b"three");

    // When none is left, nothing is published and nothing stays on storage.
    let plan = v.plan_put(&[p("two.bin")], "/").unwrap();
    edit_unseen(&p("two.bin"), &new_two);
    let stored = fx.stored().len();
    let r = v.execute_put(plan).await.unwrap();
    assert_eq!((r.files, r.left_out.len(), r.version), (0, 1, before + 1));
    assert_eq!(fx.stored().len(), stored);
    assert!(v.verify(true).await.unwrap().is_clean());
}

// -------------------------------------------------------------- F5: a full verify reads storage

#[tokio::test(flavor = "multi_thread")]
async fn a_full_verify_reads_the_newest_blob_from_storage() {
    let fx = Fx::new().await;
    let mut v = fx.unlock().await.unwrap();
    assert!(v.verify(true).await.unwrap().is_clean());
    let tail = v.catalog().active_tail().unwrap().unwrap();
    let on_storage = fx
        .drive()
        .join(locktight_core::names::object_name(&tail.blob_id));
    flip(&on_storage);
    // This Mac has a good copy, and reading files uses it.
    assert!(v.ensure_tail_cache().await.unwrap().is_some());
    assert!(fx.local().join("tail.bin").exists());
    assert_eq!(v.read_to_memory("/three.txt").await.unwrap(), b"three");
    // The check says what is true for storage, with that copy ...
    let r = v.verify(true).await.unwrap();
    assert!(!r.is_clean() && !r.files_corrupt.is_empty(), "{r:?}");
    drop(v);
    let r = fx.unlock().await.unwrap().verify(true).await.unwrap();
    assert!(!r.is_clean(), "{r:?}");
    // ... and without it.
    std::fs::remove_file(fx.local().join("tail.bin")).unwrap();
    let r = fx.unlock().await.unwrap().verify(true).await.unwrap();
    assert!(!r.is_clean(), "{r:?}");
}
