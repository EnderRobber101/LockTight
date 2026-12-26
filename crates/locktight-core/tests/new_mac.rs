//! What a new Mac needs when this one is lost: the 24 words, the vault's settings file and the
//! newest file list.
//!
//! This Mac works from its own copies and never reads those two files, and parity does not cover
//! them. So one of them could be gone for months while every upload said that all is well.

use fake::{random, write};
use locktight_core::backend::RetryPolicy;
use locktight_core::backup::key::BackupKey;
use locktight_core::backup::restore::{Source, VersionSel};
use locktight_core::backup::{Backup, BackupParams, InitOptions};
use locktight_core::crypto::{KdfParams, RecoverySeed};
use locktight_core::error::{Error, Result};
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::kit::{EarlierWords, KitState};
use locktight_core::lease::Lease;
use locktight_core::names::config_name;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_core::vaultfile::VaultConfig;
use locktight_core::write_gate::WriteGate;
use locktight_core::writer::{CatalogRecovery, UnlockWith};
use std::path::Path;
use std::time::Duration;
use storage::{End, Kind, Storage};

mod fake;
mod one_key;
mod storage;

const PASS: &[u8] = b"New Mac tests 1!";
const BOTH: [Kind; 2] = [Kind::Folder, Kind::Drive];

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        upload_chunk: 512 * 1024,
        slice_size: 512 * 1024,
        ..Default::default()
    }
}

/// A Mac with a vault, and the storage that other Macs use as well.
struct Fx {
    tmp: tempfile::TempDir,
    store: Storage,
    id: [u8; 16],
    v: Vault,
    words: String,
    pass: &'static [u8],
    made: usize,
}

impl Fx {
    /// A vault whose words nobody has shown yet.
    async fn raw(kind: Kind) -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        let store = Storage::new(kind, tmp.path(), 7).await;
        let id = new_vault_id();
        let (v, words) = Vault::create(
            &Home::new(tmp.path().join("home")).unwrap(),
            store.spec(),
            store.open(),
            id,
            PASS,
            Geometry::new(1 << 20).unwrap(),
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap();
        let words = words.to_words().to_string();
        Fx {
            tmp,
            store,
            id,
            v,
            words,
            pass: PASS,
            made: 0,
        }
    }

    async fn new(kind: Kind) -> Fx {
        let mut fx = Self::raw(kind).await;
        fx.v.confirm_recovery_kit(&fx.words).await.unwrap();
        fx
    }

    /// Upload a small file. Returns what the person is told afterwards.
    async fn put(&mut self, name: &str) -> Vec<String> {
        self.try_put(name).await.unwrap();
        self.v.take_notes()
    }

    async fn try_put(&mut self, name: &str) -> Result<()> {
        put(self.tmp.path(), &mut self.v, name).await
    }

    /// As after a restart of LockTight.
    async fn restart(&mut self) -> Result<()> {
        self.v = self.second().await?;
        Ok(())
    }

    fn home(&self) -> Home {
        Home::new(self.tmp.path().join("home")).unwrap()
    }

    /// Another program on this Mac opens the vault as well.
    async fn second(&self) -> Result<Vault> {
        Vault::unlock(
            &self.home(),
            self.id,
            self.store.open(),
            self.pass,
            settings(),
        )
        .await
    }

    /// The day on which this Mac is gone: a new one, and the words.
    async fn new_mac(&mut self, words: &str) -> Result<Vault> {
        self.made += 1;
        let home = self.tmp.path().join(format!("mac {}", self.made));
        Vault::recover(
            &Home::new(home).unwrap(),
            self.store.spec(),
            self.store.open_elsewhere(),
            words,
            PASS,
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
    }

    async fn recovers(&mut self, files: &[&str]) {
        let words = self.words.clone();
        let mut v = self.new_mac(&words).await.unwrap();
        for f in files {
            assert_eq!(v.read_to_memory(&format!("/{f}")).await.unwrap(), text(f));
        }
        self.store.seen.assert_one_content_per_key();
    }

    /// The settings files for `words`, by their ids: how many there are, and how many open.
    fn settings_files(&self, words: &str) -> (Vec<String>, usize) {
        let seed = RecoverySeed::from_words(words).unwrap();
        let ids = (self.store).named(&config_name(&seed.kem_secret().public()));
        let opens = |id: &&String| {
            let data = self.store.read(id);
            VaultConfig::open_from_drive(&seed, &data).is_ok()
        };
        let good = ids.iter().filter(opens).count();
        (ids, good)
    }

    /// One wrong bit in it, or gone.
    fn harm(&self, id: &str, how: Harm) {
        match how {
            Harm::Gone => self.store.remove(id),
            Harm::OneBit => {
                let mut data = self.store.read(id);
                let at = data.len() / 2;
                data[at] = data[at].wrapping_add(1);
                self.store.write(id, data);
            }
        }
    }

    fn harm_settings(&self, how: Harm) {
        let (ids, good) = self.settings_files(&self.words);
        assert!(good > 0);
        ids.iter().for_each(|id| self.harm(id, how));
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Harm {
    Gone,
    OneBit,
}

const HARMS: [Harm; 2] = [Harm::Gone, Harm::OneBit];

fn text(name: &str) -> Vec<u8> {
    format!("what is in {name}").into_bytes()
}

async fn put(root: &Path, v: &mut Vault, name: &str) -> Result<()> {
    let p = root.join("src").join(name);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, text(name)).unwrap();
    let plan = v.plan_put(&[p], "/")?;
    v.execute_put(plan).await.map(|_| ())
}

async fn take_over(v: &mut Vault) {
    let plan = v.plan_takeover().await.unwrap();
    v.take_over_writer(plan.token, true).await.unwrap();
}

// ------------------------------------------------------------------------ the settings file

/// The next upload writes it again and says so. After that all is as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_writes_lost_settings_again() {
    for kind in BOTH {
        for how in HARMS {
            let mut fx = Fx::new(kind).await;
            assert!(fx.put("a.txt").await.is_empty());
            fx.harm_settings(how);
            let words = fx.words.clone();
            assert!(fx.new_mac(&words).await.is_err());

            let told = fx.put("b.txt").await;
            fx.recovers(&["a.txt", "b.txt"]).await;
            let what = if how == Harm::Gone {
                "missing"
            } else {
                "damaged"
            };
            assert_eq!(told.len(), 1, "{told:?}");
            assert!(
                told[0].contains(&format!("settings file was {what}")),
                "{told:?}"
            );
            assert_eq!(fx.settings_files(&words).1, 2);

            assert!(fx.put("c.txt").await.is_empty());
            assert_eq!(fx.settings_files(&words).1, 2);
            // An upload only adds. The damaged ones are for a repair to remove.
            let rep = fx.v.verify(true).await.unwrap();
            assert_eq!(rep.is_clean(), how == Harm::Gone, "{rep:?}");
            if how == Harm::OneBit {
                let plan = fx.v.plan_repair().await.unwrap();
                fx.v.execute_repair(plan).await.unwrap();
                assert!(fx.v.verify(true).await.unwrap().is_clean());
                assert_eq!(fx.settings_files(&words).0.len(), 2);
            }
            fx.recovers(&["a.txt", "b.txt", "c.txt"]).await;
        }
    }
}

/// There are two, so one can go wrong on the day after this Mac was lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_of_the_two_settings_files_is_enough() {
    for kind in BOTH {
        for how in HARMS {
            for which in 0..2 {
                let mut fx = Fx::new(kind).await;
                assert!(fx.put("a.txt").await.is_empty());
                let words = fx.words.clone();
                let (ids, good) = fx.settings_files(&words);
                assert_eq!((ids.len(), good), (2, 2));
                fx.harm(&ids[which], how);
                fx.recovers(&["a.txt"]).await;
                // Nothing was in danger, so there is nothing to say.
                assert!(fx.put("b.txt").await.is_empty());
                assert_eq!(fx.settings_files(&words).1, 2);
                fx.recovers(&["a.txt", "b.txt"]).await;
            }
        }
    }
}

/// Wherever the upload that writes it again is cut off, the one after it finishes the work.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn writing_the_settings_again_can_be_cut_off_anywhere() {
    for kind in BOTH {
        for how in HARMS {
            // Several at once: each waits for a connection that does not come back.
            let mut n = 0;
            loop {
                let cuts = (n..n + 10).map(|n| cut_off_after(n, kind, how));
                let finished = futures::future::join_all(cuts).await;
                if finished.contains(&true) {
                    break;
                }
                n += 10;
                assert!(n < 100, "the upload never got to its end");
            }
        }
    }
}

async fn cut_off_after(n: u64, kind: Kind, how: Harm) -> bool {
    let mut fx = Fx::new(kind).await;
    fx.put("a.txt").await;
    fx.harm_settings(how);
    fx.store.end_after(n, End::Dead);
    let finished = fx.try_put("b.txt").await.is_ok();
    fx.store.back();
    fx.restart().await.unwrap();
    if fx.v.pending_work().unwrap().publish_version.is_some() {
        let plan = fx.v.plan_resume().await.unwrap();
        fx.v.execute_resume(plan.token).await.unwrap();
    }
    fx.put("c.txt").await;
    let words = fx.words.clone();
    assert!(fx.settings_files(&words).1 >= 2, "cut after {n}");
    fx.recovers(&["a.txt", "c.txt"]).await;
    let plan = fx.v.plan_repair().await.unwrap();
    fx.v.execute_repair(plan).await.unwrap();
    let rep = fx.v.verify(true).await.unwrap();
    assert!(rep.is_clean(), "cut after {n}: {rep:?}");
    fx.recovers(&["a.txt", "c.txt"]).await;
    finished
}

/// Google's lists can be some seconds old. A file that was put there a moment ago is not lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_list_is_no_alarm() {
    for seed in 0..12 {
        let mut fx = Fx::raw(Kind::Drive).await;
        {
            let mut st = fx.store.fake().unwrap().0.lock().unwrap();
            st.rng = 0x9E37_79B9 * (seed + 1);
            st.rates.lag = 1.0;
        }
        let words = fx.words.clone();
        fx.v.confirm_recovery_kit(&words).await.unwrap();
        for f in ["a.txt", "b.txt", "c.txt"] {
            assert!(fx.put(f).await.is_empty(), "seed {seed}");
            fx.restart().await.unwrap();
            assert!(fx.v.take_notes().is_empty(), "seed {seed}");
        }
        fx.store.prompt(true);
        fx.recovers(&["a.txt", "b.txt", "c.txt"]).await;
        assert!(fx.v.verify(true).await.unwrap().is_clean());
    }
}

/// Another Mac cannot open the file. It learns from the file list which one is right.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn other_macs_know_the_settings_that_were_written_again() {
    for kind in BOTH {
        for by_repair in [true, false] {
            let mut fx = Fx::new(kind).await;
            fx.put("a.txt").await;
            let words = fx.words.clone();
            let mut other = fx.new_mac(&words).await.unwrap();
            assert!(other.verify(true).await.unwrap().is_clean());

            fx.harm_settings(Harm::Gone);
            if by_repair {
                let plan = fx.v.plan_repair().await.unwrap();
                assert_eq!(plan.control.len(), 1);
                fx.v.execute_repair(plan).await.unwrap();
            } else {
                fx.put("b.txt").await;
            }
            let rep = other.verify(true).await.unwrap();
            assert!(rep.is_clean(), "by repair: {by_repair}: {rep:?}");
            // It can look after the file as well, once it writes.
            take_over(&mut other).await;
            fx.harm_settings(Harm::Gone);
            put(fx.tmp.path(), &mut other, "c.txt").await.unwrap();
            assert_eq!(other.take_notes().len(), 1);
            fx.recovers(&["a.txt", "c.txt"]).await;
            fx.restart().await.unwrap();
            assert!(fx.v.verify(true).await.unwrap().is_clean());
        }
    }
}

// ------------------------------------------------------------------------- replaced words

/// Words that were replaced must never work again. Another Mac that joined with them would see
/// their settings file as lost, and must not write it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replaced_words_stay_replaced() {
    for kind in BOTH {
        // Has the main Mac uploaded since? Was the other one open all the time?
        for (uploaded, open) in [(false, false), (false, true), (true, false), (true, true)] {
            let case = format!("uploaded {uploaded}, open {open}");
            let mut fx = Fx::raw(kind).await;
            let old = fx.words.clone();
            let mut other = fx.new_mac(&old).await.unwrap();
            let home = fx.tmp.path().join(format!("mac {}", fx.made));
            assert_eq!(other.kit_state(), KitState::Confirmed);

            let new = fx.v.new_recovery_kit(false).await.unwrap().to_words();
            let new = new.to_string();
            let earlier = fx.v.confirm_recovery_kit(&new).await.unwrap();
            assert_eq!(earlier, EarlierWords::Stopped);
            fx.words = new.clone();
            if uploaded {
                fx.put("a.txt").await;
            }
            if !open {
                drop(other);
                let home = Home::new(home).unwrap();
                let storage = fx.store.open_elsewhere();
                other = Vault::unlock(&home, fx.id, storage, PASS, settings())
                    .await
                    .unwrap();
                let told = other.take_notes();
                assert!(told[0].contains("New recovery words"), "{case}: {told:?}");
            }

            // It has nothing to report, and nothing to repair.
            let rep = other.verify(true).await.unwrap();
            assert!(rep.is_clean(), "{case}: {rep:?}");
            assert!(other.plan_repair().await.unwrap().control.is_empty());
            // It becomes the writer, and takes no files before it knows the new words.
            take_over(&mut other).await;
            assert_eq!(other.kit_state(), KitState::Unknown, "{case}");
            let e = put(fx.tmp.path(), &mut other, "b.txt").await.unwrap_err();
            assert!(matches!(e, Error::KitPending), "{case}: {e}");
            assert!(fx.new_mac(&old).await.is_err(), "{case}");
            let e = other.confirm_recovery_kit(&old).await.unwrap_err();
            let known = e.to_string().contains("earlier recovery words");
            assert!(known, "{case}, {}: {e}", kind == Kind::Folder);
            let r = other.confirm_recovery_kit(&new).await;
            assert!(r.is_ok(), "{case}, {}: {r:?}", kind == Kind::Folder);
            put(fx.tmp.path(), &mut other, "b.txt").await.unwrap();
            assert!(other.take_notes().is_empty() || open, "{case}");
            assert!(fx.new_mac(&old).await.is_err(), "{case}");
            assert_eq!(fx.settings_files(&old).0.len(), 0, "{case}");
            fx.recovers(&["b.txt"]).await;
            assert!(other.verify(true).await.unwrap().is_clean());

            // From here on it writes the right file if that is lost.
            fx.harm_settings(Harm::Gone);
            put(fx.tmp.path(), &mut other, "c.txt").await.unwrap();
            fx.recovers(&["b.txt", "c.txt"]).await;
            assert!(fx.new_mac(&old).await.is_err(), "{case}");
            // And the first Mac still has the vault.
            fx.restart().await.unwrap();
            assert_eq!(fx.v.kit_state(), KitState::Confirmed);
            assert!(fx.v.verify(true).await.unwrap().is_clean());
        }
    }
}

/// While new words are not confirmed, both work, on every Mac.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_changes_before_new_words_are_confirmed() {
    for kind in BOTH {
        let mut fx = Fx::raw(kind).await;
        let old = fx.words.clone();
        let mut other = fx.new_mac(&old).await.unwrap();
        let new = fx.v.new_recovery_kit(false).await.unwrap().to_words();
        fx.restart().await.unwrap();
        assert!(other.verify(true).await.unwrap().is_clean());
        assert_eq!(other.kit_state(), KitState::Confirmed);
        assert!(fx.new_mac(&old).await.is_ok());
        assert!(fx.new_mac(&new).await.is_ok());
        assert!(fx.v.verify(true).await.unwrap().is_clean());
        // The person decides for the earlier ones after all.
        let earlier = fx.v.confirm_recovery_kit(&old).await.unwrap();
        assert_eq!(earlier, EarlierWords::Stopped);
        fx.put("a.txt").await;
        assert!(fx.new_mac(&new).await.is_err());
        fx.recovers(&["a.txt"]).await;
        assert!(other.verify(true).await.unwrap().is_clean());
        assert_eq!(other.kit_state(), KitState::Confirmed);
    }
}

/// The same again on the Mac that made them first, and with words that nobody has shown there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn words_can_be_replaced_again_and_again() {
    for kind in BOTH {
        let mut fx = Fx::raw(kind).await;
        let mut words = vec![fx.words.clone()];
        let first = words[0].clone();
        let mut other = fx.new_mac(&first).await.unwrap();
        for round in 0..4 {
            let v = [&mut fx.v, &mut other];
            let v = v.into_iter().nth(round % 2).unwrap();
            if round > 0 {
                take_over(v).await;
            }
            // Whoever made the last ones has confirmed them, and this Mac has not seen them.
            let state = if round == 0 {
                KitState::Unfinished
            } else {
                KitState::Unknown
            };
            assert_eq!(v.kit_state(), state, "round {round}");
            let new = v
                .new_recovery_kit(true)
                .await
                .unwrap()
                .to_words()
                .to_string();
            let earlier = v.confirm_recovery_kit(&new).await.unwrap();
            assert_eq!(earlier, EarlierWords::Stopped, "round {round}");
            put(fx.tmp.path(), v, &format!("{round}.txt"))
                .await
                .unwrap();
            for old in &words {
                assert!(fx.new_mac(old).await.is_err(), "round {round}");
            }
            words.push(new.clone());
            fx.words = new;
            fx.recovers(&[&format!("{round}.txt")]).await;
        }
        for v in [&mut fx.v, &mut other] {
            v.sync_down(false).await.unwrap();
            assert!(v.verify(true).await.unwrap().is_clean());
            assert!(v.plan_repair().await.unwrap().control.is_empty());
        }
    }
}

/// The app and a command in Terminal can have the vault open at once. What the person has shown to
/// one of them counts for both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_programs_on_one_mac_know_the_new_words() {
    for kind in BOTH {
        for same_mac in [true, false] {
            let mut fx = Fx::raw(kind).await;
            let (old, id) = (fx.words.clone(), fx.id);
            let mut one = fx.new_mac(&old).await.unwrap();
            let home = match same_mac {
                true => "home".to_string(),
                false => format!("mac {}", fx.made),
            };
            let home = Home::new(fx.tmp.path().join(home)).unwrap();
            let mut two = Vault::unlock(&home, id, fx.store.open(), PASS, settings())
                .await
                .unwrap();
            let new = fx.v.new_recovery_kit(false).await.unwrap().to_words();
            fx.v.confirm_recovery_kit(&new).await.unwrap();
            fx.words = new.to_string();
            if !same_mac {
                one.sync_down(false).await.unwrap();
                assert_eq!(one.kit_state(), KitState::Unknown);
                assert_eq!(one.take_notes().len(), 1);
                one.confirm_recovery_kit(&new).await.unwrap();
            }
            for _ in 0..2 {
                two.sync_down(false).await.unwrap();
                assert_eq!(two.kit_state(), KitState::Confirmed);
                assert!(two.take_notes().is_empty());
            }
            if !same_mac {
                take_over(&mut two).await;
            }
            put(fx.tmp.path(), &mut two, "a.txt").await.unwrap();
            assert!(two.take_notes().is_empty());
            fx.recovers(&["a.txt"]).await;
            assert!(fx.new_mac(&old).await.is_err());
        }
    }
}

// ---------------------------------------------------------------------- the newest file list

impl Fx {
    /// The files with the newest list.
    async fn newest_lists(&self) -> Vec<String> {
        let label = format!("catalog snapshot v{}", self.v.version());
        let seen = self.v.inspect_remote().await.unwrap();
        let lists = (seen.into_iter()).filter(|(_, what)| *what == Some(label.clone()));
        lists.map(|(o, _)| o.id).collect()
    }

    async fn repair(&mut self) {
        let plan = self.v.plan_repair().await.unwrap();
        self.v.execute_repair(plan).await.unwrap();
        let rep = self.v.verify(true).await.unwrap();
        assert!(rep.is_clean(), "{rep:?}");
    }
}

/// One of the two is enough. A repair makes it two again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_of_the_two_newest_lists_is_enough() {
    for kind in BOTH {
        for how in HARMS {
            for which in 0..2 {
                let mut fx = Fx::new(kind).await;
                let words = fx.words.clone();
                let mut other = fx.new_mac(&words).await.unwrap();
                fx.put("a.txt").await;
                let lists = fx.newest_lists().await;
                assert_eq!(lists.len(), 2);
                fx.harm(&lists[which], how);
                fx.recovers(&["a.txt"]).await;
                other.sync_down(false).await.unwrap();
                assert_eq!(other.version(), fx.v.version());

                let rep = fx.v.verify(true).await.unwrap();
                assert_eq!(rep.is_clean(), how == Harm::Gone, "{rep:?}");
                if how == Harm::OneBit {
                    let said = &rep.control_problems;
                    assert_eq!(said.len(), 1);
                    assert!(said[0].contains("is fine, but 1 damaged copy"), "{said:?}");
                    fx.repair().await;
                    let now = fx.newest_lists().await;
                    assert!(now.len() == 2 && !now.contains(&lists[which]));
                }
                assert!(fx.put("b.txt").await.is_empty());
                assert_eq!(fx.newest_lists().await.len(), 2);
                fx.recovers(&["a.txt", "b.txt"]).await;
            }
        }
    }
}

/// While this Mac is there, it puts both back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn this_mac_puts_both_newest_lists_back() {
    for kind in BOTH {
        let mut fx = Fx::new(kind).await;
        fx.put("a.txt").await;
        let words = fx.words.clone();
        for id in fx.newest_lists().await {
            fx.harm(&id, Harm::OneBit);
        }
        assert!(fx.new_mac(&words).await.is_err());
        fx.repair().await;
        assert_eq!(fx.newest_lists().await.len(), 2);
        fx.recovers(&["a.txt"]).await;

        // Without any, unlocking refuses, and the list can be put back from here.
        for id in fx.newest_lists().await {
            fx.harm(&id, Harm::Gone);
        }
        // A vault that is open already says so. A repair would be refused, so none is offered.
        let plan = fx.v.plan_repair().await.unwrap();
        assert!(plan.is_empty() && plan.unrepairable.len() == 1, "{plan:?}");
        let why = &plan.unrepairable[0].reason;
        assert!(why.contains("Restore File List"), "{why}");
        assert!(matches!(fx.restart().await, Err(Error::Rollback(_))));
        let home = Home::new(fx.tmp.path().join("home")).unwrap();
        let key = UnlockWith::Passphrase(PASS);
        let store = fx.store.open();
        let mut r = CatalogRecovery::open(&home, fx.id, store, key, settings()).unwrap();
        let plan = r.plan().await.unwrap();
        assert!(plan.allowed, "{plan:?}");
        r.publish(plan.token).await.unwrap();
        drop(r);
        fx.restart().await.unwrap();
        assert_eq!(fx.newest_lists().await.len(), 2);
        fx.recovers(&["a.txt"]).await;
        assert!(fx.put("b.txt").await.is_empty());
        fx.recovers(&["a.txt", "b.txt"]).await;
    }
}

/// Without that Mac an older list is never taken without asking. The message says how to do it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_damaged_newest_list_has_a_way_out() {
    for kind in BOTH {
        for left in [1, 2] {
            let mut fx = Fx::new(kind).await;
            // The first one is in blobs that are full. The end of the second shares the last blob
            // with the small ones, and each upload replaces that.
            let big = random(1_600_000, 3);
            let from = ["1.bin", "2.bin"].map(|n| fx.tmp.path().join("src").join(n));
            write(&from[0], &big);
            write(&from[1], &random(3_200_000, 4));
            let plan = fx.v.plan_put(&from, "/").unwrap();
            fx.v.execute_put(plan).await.unwrap();
            for f in ["a.txt", "b.txt", "c.txt"] {
                fx.put(f).await;
            }
            let words = fx.words.clone();
            let version = fx.v.version();
            let mut newest = fx.newest_lists().await;
            for id in newest.split_off(left) {
                fx.harm(&id, Harm::Gone);
            }
            for id in &newest {
                fx.harm(id, Harm::OneBit);
            }
            let e = fx.new_mac(&words).await.err().unwrap().to_string();
            assert!(
                e.contains(&format!("v{version} on storage is damaged")),
                "{e}"
            );
            assert!(
                e.contains(&format!("the list before it (v{})", version - 1)),
                "{e}"
            );
            let ask = ["move the file ", "move the 2 files whose names begin with "][left - 1];
            let name = e.split(ask).nth(1).unwrap_or_else(|| panic!("{e}"));
            let name = name.split(' ').next().unwrap();
            let mut named = fx.store.named(name);
            named.sort();
            newest.sort();
            assert_eq!(named, newest, "{e}");

            newest.iter().for_each(|id| fx.store.remove(id));
            let mut v = fx.new_mac(&words).await.unwrap();
            assert_eq!(v.version(), version - 1);
            assert_eq!(v.read_to_memory("/1.bin").await.unwrap(), big);
            assert!(v.read_to_memory("/c.txt").await.is_err());
            // A check names what is lost, and the vault goes on from there.
            let lost = ["/2.bin", "/a.txt", "/b.txt"];
            let names = |bad: &[String]| -> Vec<String> {
                let first = |s: &String| s.split(' ').next().unwrap().to_string();
                bad.iter().map(first).collect()
            };
            let rep = v.verify(true).await.unwrap();
            assert_eq!(names(&rep.files_corrupt), lost, "{rep:?}");
            take_over(&mut v).await;
            put(fx.tmp.path(), &mut v, "d.txt").await.unwrap();
            let rep = v.verify(true).await.unwrap();
            assert_eq!(names(&rep.files_corrupt), lost, "{rep:?}");
            assert_eq!(v.read_to_memory("/1.bin").await.unwrap(), big);
            assert_eq!(v.read_to_memory("/d.txt").await.unwrap(), text("d.txt"));
        }
    }
}

// ------------------------------------------------------------------------ an unfinished upload

/// The file lists in storage: their versions, and the ids of the newest.
fn lists_there(fx: &Fx) -> (Vec<u64>, Vec<String>) {
    let names = fx.v.object_names();
    let (mut versions, mut newest) = (Vec::new(), Vec::new());
    for v in 1..=fx.v.version() + 1 {
        let ids = fx.store.named(&names.snapshot(v));
        if !ids.is_empty() {
            versions.push(v);
            newest = ids;
        }
    }
    (versions, newest)
}

/// Cut off at any moment of an upload, and the newest list in storage is damaged or gone, whether
/// that is the one that was being uploaded or the one before. This Mac still has everything, so it
/// gets out of that, and nothing is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unfinished_upload_outlives_damaged_lists() {
    // Several at once: a list that is gone is looked for again for some seconds.
    let every_cut = |kind, how| async move {
        let (mut n, mut seen) = (0, Vec::new());
        while !seen.contains(&Cut::Finished) {
            let cuts = (n..n + 20).map(|n| cut_off_and_harmed(n, kind, how));
            seen.extend(futures::future::join_all(cuts).await);
            n += 20;
            assert!(n < 100, "the upload never got to its end");
        }
        for cut in [Cut::NoCommit, Cut::ListNotThere, Cut::ListThere] {
            assert!(seen.contains(&cut), "{kind:?}: never {cut:?} in {seen:?}");
        }
    };
    let all = BOTH
        .into_iter()
        .flat_map(|k| HARMS.map(|h| every_cut(k, h)));
    futures::future::join_all(all).await;
}

/// How far an upload got.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Cut {
    NoCommit,
    /// This Mac has a new list, and storage does not.
    ListNotThere,
    /// It arrived, and this Mac does not know that.
    ListThere,
    Finished,
}

async fn cut_off_and_harmed(n: u64, kind: Kind, how: Harm) -> Cut {
    let mut fx = Fx::new(kind).await;
    fx.put("a.txt").await;
    fx.store.end_after(n, End::Dead);
    let finished = fx.try_put("b.txt").await.is_ok();
    fx.store.back();
    let (versions, newest) = lists_there(&fx);
    let cut = match fx.v.is_published() {
        true if finished => Cut::Finished,
        true => Cut::NoCommit,
        false if versions.contains(&fx.v.version()) => Cut::ListThere,
        false => Cut::ListNotThere,
    };
    let at = format!("{kind:?}, {how:?}, cut after {n}, {cut:?}");
    newest.iter().for_each(|id| fx.harm(id, how));

    match fx.restart().await {
        Ok(()) => {}
        Err(Error::Rollback(_)) if how == Harm::Gone && fx.v.is_published() => {
            let home = Home::new(fx.tmp.path().join("home")).unwrap();
            let (key, store) = (UnlockWith::Passphrase(PASS), fx.store.open());
            let mut r = CatalogRecovery::open(&home, fx.id, store, key, settings()).unwrap();
            let plan = r.plan().await.unwrap();
            r.publish(plan.token).await.unwrap();
            drop(r);
            fx.restart().await.unwrap();
        }
        Err(e) => panic!("{at}: {e}"),
    }
    let waits = fx.v.pending_work().unwrap().publish_version.is_some();
    let was_cut = matches!(cut, Cut::ListNotThere | Cut::ListThere);
    assert_eq!(waits, was_cut, "{at}");
    if waits {
        // A repair does not come before that, and says so.
        let plan = fx.v.plan_repair().await.unwrap();
        assert!(plan.changes.blobs_rewritten.is_empty(), "{at}: {plan:?}");
        for u in &plan.unrepairable {
            assert!(u.reason.contains("Resume Upload"), "{at}: {plan:?}");
        }
        let plan =
            fx.v.plan_resume()
                .await
                .unwrap_or_else(|e| panic!("{at}: {e}"));
        let added: Vec<&str> = plan.changes.added.iter().map(|f| f.path.as_str()).collect();
        // Compared with the newest list that storage has.
        let lost_too = how == Harm::Gone && cut == Cut::ListNotThere;
        let new = [["/a.txt", "/b.txt"].as_slice(), &["/b.txt"]][usize::from(!lost_too)];
        assert_eq!(added, new, "{at}");
        let r = fx.v.execute_resume(plan.token).await;
        r.unwrap_or_else(|e| panic!("{at}: {e}"));
    }
    let mut files = vec!["a.txt"];
    if waits || finished {
        files.push("b.txt");
    }
    let words = fx.words.clone();
    if how == Harm::Gone || waits {
        // Before any repair.
        assert!(fx.new_mac(&words).await.is_ok(), "{at}");
    }
    fx.repair().await;
    fx.recovers(&files).await;
    fx.put("c.txt").await;
    files.push("c.txt");
    fx.recovers(&files).await;
    let rep = fx.v.verify(true).await.unwrap();
    assert!(rep.is_clean(), "{at}: {rep:?}");
    cut
}

/// While one program on this Mac uploads, its new list is not in storage yet. For another program
/// that is no unfinished upload: it has to wait, and there is nothing to resume.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_that_still_runs_is_not_unfinished() {
    let mut fx = Fx::new(Kind::Folder).await;
    fx.put("a.txt").await;
    cut_off_before_the_list_arrives(&mut fx).await;
    let home = Home::new(fx.tmp.path().join("home")).unwrap();
    let busy = WriteGate::try_acquire(&home.vault_dir(&fx.id)).unwrap();
    let said = fx.try_put("c.txt").await.unwrap_err().to_string();
    assert!(said.contains("another LockTight operation"), "{said}");
    assert!(fx.v.pending_work().unwrap().is_empty());
    drop(busy);
    assert!(fx.v.pending_work().unwrap().publish_version.is_some());
    let e = fx.try_put("c.txt").await.unwrap_err();
    assert!(matches!(e, Error::PendingUpload(_)), "{e}");
}

/// This Mac gets as far as its own new list, which does not arrive in storage.
async fn cut_off_before_the_list_arrives(fx: &mut Fx) {
    let before = fx.v.version();
    for n in 0.. {
        assert!(n < 100);
        fx.store.end_after(n, End::Dead);
        let r = fx.try_put("b.txt").await;
        fx.store.back();
        assert!(r.is_err(), "it was never cut off there");
        if !fx.v.is_published() {
            break;
        }
    }
    assert_eq!(lists_there(fx).0.last(), Some(&before));
}

/// The same with a list that another Mac published meanwhile under that number. If this Mac put its
/// own in its place, there would be two vaults, and each would undo what the other one uploads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_damaged_list_of_another_mac_is_not_replaced() {
    for kind in BOTH {
        let mut fx = Fx::new(kind).await;
        fx.put("a.txt").await;
        let words = fx.words.clone();
        let mut other = fx.new_mac(&words).await.unwrap();
        cut_off_before_the_list_arrives(&mut fx).await;
        // The person has looked at these on this Mac, and goes on with them much later.
        let takeover = fx.v.plan_takeover().await.unwrap();
        let second = fx.second().await.unwrap();
        let files = second.destroy_plan().await.unwrap();
        // An hour later: the lease of this Mac has run out.
        let (at, codec) = (fx.store.open_elsewhere(), other.lock_codec());
        let (none, fast) = (Duration::ZERO, RetryPolicy::fast());
        let lease = Lease::acquire(at, codec, "time", 900, none, true, fast).await;
        lease.unwrap().release().await.unwrap();
        let plan = other.plan_takeover().await.unwrap();
        let taken = other.take_over_writer(plan.token, true).await;
        assert_eq!(taken.unwrap(), fx.v.version());

        let there = lists_there(&fx).1;
        assert_eq!(there.len(), 2);
        there.iter().for_each(|id| fx.harm(id, Harm::OneBit));
        let kept: Vec<Vec<u8>> = there.iter().map(|id| fx.store.read(id)).collect();
        // Whoever takes the lock replaces the record of who wrote last. So these look before.
        let r = fx.v.take_over_writer(takeover.token, true).await;
        assert!(matches!(r, Err(Error::Integrity(_))), "{r:?}");
        let r = second.destroy(&fx.home(), &files).await;
        assert!(matches!(r, Err(Error::Invalid(_))), "{r:?}");
        // Being refused changes nothing, so the second time is no different.
        for _ in 0..2 {
            assert!(matches!(fx.v.plan_resume().await, Err(Error::Integrity(_))));
            assert!(fx.try_put("c.txt").await.is_err());
            let e = fx.restart().await.unwrap_err().to_string();
            assert!(e.contains("On a Mac that still has this vault"), "{e}");
        }
        let now = lists_there(&fx).1;
        assert_eq!(now, there);
        assert!(now.iter().map(|id| fx.store.read(id)).eq(kept));

        // The other Mac repairs it, and this one follows.
        let plan = other.plan_repair().await.unwrap();
        other.execute_repair(plan).await.unwrap();
        fx.restart().await.unwrap();
        assert!(fx.v.is_published());
        assert_eq!(fx.v.commit_id().unwrap(), other.commit_id().unwrap());
        assert!(matches!(fx.try_put("c.txt").await, Err(Error::ReadOnly(_))));
        fx.recovers(&["a.txt"]).await;
    }
}

// ------------------------------------------------------------ a vault of an earlier LockTight

/// There is one of each of its files. `noted`: this Mac knows what the settings file should be, as
/// it does since about that version.
async fn earlier(noted: bool) -> Fx {
    let kept = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/dc6ac3c");
    let tmp = tempfile::tempdir().unwrap();
    copy_dir(&kept, tmp.path());
    let read = |f: &str| std::fs::read_to_string(kept.join(f)).unwrap();
    let id = hex::decode(read("vault_id.txt").trim()).unwrap();
    let id: [u8; 16] = id.try_into().unwrap();
    if !noted {
        let at = tmp.path().join("home/vaults").join(hex::encode(id));
        let state = std::fs::read_to_string(at.join("state.json")).unwrap();
        let without = |l: &&str| !l.contains("config_sha512");
        let state: Vec<&str> = state.lines().filter(without).collect();
        std::fs::write(at.join("state.json"), state.join("\n")).unwrap();
    }
    let store = Storage::new(Kind::Folder, tmp.path(), 5).await;
    let home = Home::new(tmp.path().join("home")).unwrap();
    let pass = b"pass";
    let v = Vault::unlock(&home, id, store.open(), pass, settings())
        .await
        .unwrap();
    let words = read("words.txt").trim().to_string();
    Fx {
        tmp,
        store,
        id,
        v,
        words,
        pass,
        made: 0,
    }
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

/// From its first upload on there are two of each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_vault_gets_its_second_copies() {
    let mut fx = earlier(true).await;
    let words = fx.words.clone();
    assert_eq!(fx.settings_files(&words), (fx.settings_files(&words).0, 1));
    fx.v.confirm_recovery_kit(&words).await.unwrap();
    assert!(fx.put("a.txt").await.is_empty());
    assert_eq!(fx.settings_files(&words).1, 2);
    assert_eq!(fx.newest_lists().await.len(), 2);
    assert!(fx.v.verify(true).await.unwrap().is_clean());
    fx.recovers(&["a.txt"]).await;
}

/// Unlocking says it already. Only the Mac that can do something about it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unlocking_says_that_the_settings_are_missing() {
    let mut fx = earlier(true).await;
    let words = fx.words.clone();
    fx.v.confirm_recovery_kit(&words).await.unwrap();
    fx.restart().await.unwrap();
    assert!(fx.v.take_notes().is_empty());
    drop(fx.new_mac(&words).await.unwrap());

    fx.harm_settings(Harm::Gone);
    for _ in 0..2 {
        fx.restart().await.unwrap();
        let told = fx.v.take_notes();
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(told[0].contains("settings file is missing"), "{told:?}");
    }
    let home = Home::new(fx.tmp.path().join("mac 1")).unwrap();
    let mut other = Vault::unlock(&home, fx.id, fx.store.open_elsewhere(), PASS, settings())
        .await
        .unwrap();
    assert!(other.take_notes().is_empty());

    let told = fx.put("a.txt").await;
    assert!(told[0].contains("settings file was missing"), "{told:?}");
    fx.restart().await.unwrap();
    assert!(fx.v.take_notes().is_empty());
    fx.recovers(&["a.txt"]).await;
}

/// It cannot tell whether the file that is there is the right one, so it writes a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn settings_that_nobody_noted_are_written_again() {
    for how in [None, Some(Harm::OneBit), Some(Harm::Gone)] {
        let mut fx = earlier(false).await;
        let words = fx.words.clone();
        let (before, _) = fx.settings_files(&words);
        if let Some(how) = how {
            fx.harm(&before[0], how);
        }
        // Showing the words says what it should be. Only a repair does not wait for them.
        let newest = fx.newest_lists().await;
        fx.harm(&newest[0], Harm::OneBit);
        fx.repair().await;
        let (now, good) = fx.settings_files(&words);
        assert_eq!((now.len(), good), (2, 2));
        fx.v.confirm_recovery_kit(&words).await.unwrap();
        assert!(fx.put("a.txt").await.is_empty());
        assert!(fx.v.verify(true).await.unwrap().is_clean());
        fx.recovers(&["a.txt"]).await;
    }
}

// ------------------------------------------------------------------------------ backups

/// The same for a backup: without its settings file, the key file opens nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_has_its_settings_twice() {
    for kind in BOTH {
        for how in HARMS {
            let tmp = tempfile::tempdir().unwrap();
            let store = Storage::new(kind, tmp.path(), 11).await;
            let (src, keys) = (tmp.path().join("src"), tmp.path().join("usb"));
            std::fs::create_dir_all(&src).unwrap();
            std::fs::create_dir_all(&keys).unwrap();
            std::fs::write(src.join("a.txt"), text("a.txt")).unwrap();
            let opts = InitOptions {
                folders: vec![src.clone()],
                excludes: None,
                existing_key: None,
                key_dir: Some(keys),
                passphrase: None,
                allow_synced: false,
                params: BackupParams {
                    blob_size: 2 << 20,
                    piece_size: 256 * 1024,
                    zstd_level: 3,
                    check_fraction: 1.0,
                    keep_versions: 2,
                    upload_chunk: 256 * 1024,
                    upload_concurrency: 2,
                    slice_size: 256 * 1024,
                    retry: RetryPolicy::fast(),
                },
            };
            let home = Home::new(tmp.path().join("home")).unwrap();
            let (mut b, made) = Backup::init(&home, "main", store.spec(), store.open(), opts)
                .await
                .unwrap();
            let key = std::fs::read_to_string(made.key_file.unwrap()).unwrap();
            let key = BackupKey::parse(&key, None).unwrap();
            b.verify_key(&key, None).unwrap();
            let settings = store.name_of(&store.files()[0].0);
            assert_eq!(store.named(&settings).len(), 1);

            let restores = async |n: u32| {
                let from = Source::open(store.open_elsewhere(), &key).await?;
                let to = tmp.path().join(format!("restored {n}"));
                let r = from.restore(VersionSel::Latest, &to, &[], false).await?;
                assert!(r.problems.is_empty(), "{:?}", r.problems);
                Ok::<_, Error>(())
            };
            let harm = |id: &str| match how {
                Harm::Gone => store.remove(id),
                Harm::OneBit => {
                    let mut data = store.read(id);
                    data[300_000] = data[300_000].wrapping_add(1);
                    store.write(id, data);
                }
            };
            for which in 0..2 {
                let rep = b.run().await.unwrap();
                assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
                let ids = store.named(&settings);
                // A damaged one stays beside them: it could be of another backup.
                let whole = 2 + if how == Harm::OneBit { which } else { 0 };
                assert_eq!(ids.len(), whole, "{how:?} {which}");
                harm(&ids[which]);
                restores(which as u32).await.unwrap();
            }
            b.run().await.unwrap();
            for id in store.named(&settings) {
                harm(&id);
            }
            assert!(restores(3).await.is_err());
            let rep = b.run().await.unwrap();
            assert!(rep.warnings[0].contains("settings file was"), "{rep:?}");
            restores(4).await.unwrap();
            let rep = b.run().await.unwrap();
            assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);

            // Deleting the backup takes both along.
            b.delete_remote(&home).await.unwrap();
            let left = store.named(&settings).len();
            assert_eq!(left == 0, how == Harm::Gone, "{left} left");
        }
    }
}

// ----------------------------------------------------------------------- what else sees them

/// Everything that looks at the vault's files knows that both are its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_settings_files_are_the_vaults_own() {
    for kind in BOTH {
        let mut fx = Fx::new(kind).await;
        fx.put("a.txt").await;
        let words = fx.words.clone();
        let (ids, _) = fx.settings_files(&words);
        let seen = fx.v.inspect_entries().await.unwrap();
        let settings = seen.iter().filter(|e| e.kind == "recovery" && e.ours);
        assert_eq!(settings.count(), 2);
        let plan = fx.v.plan_gc(None).await.unwrap();
        assert!(
            plan.strays.is_empty() && plan.orphans.is_empty(),
            "{plan:?}"
        );
        fx.v.execute_gc(plan).await.unwrap();
        assert_eq!(fx.settings_files(&words).0, ids);

        let home = Home::new(fx.tmp.path().join("home")).unwrap();
        let plan = fx.v.destroy_plan().await.unwrap();
        assert_eq!(
            ids.iter()
                .filter(|i| plan.iter().any(|o| o.id == **i))
                .count(),
            2
        );
        fx.v.destroy(&home, &plan).await.unwrap();
        assert!(fx.store.files().is_empty(), "{:?}", fx.store.files());
    }
}
