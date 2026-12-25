//! The disk with the vault or the backup is unplugged at any moment, and connected again later.
//! A file on it that cannot be read then is not damaged, and an empty folder is not a loss. What
//! really is damaged costs no more downloads than it has to.

use locktight_core::Error;
use locktight_core::backend::faulty::FaultyBackend;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::backup::key::BackupKey;
use locktight_core::backup::restore::{Source, VersionSel};
use locktight_core::backup::{Backup, BackupParams, InitOptions};
use locktight_core::check::{CheckOptions, CheckOutcome};
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use small_disk::SmallDisk;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

mod small_disk;

const BLOB: u64 = 512 * 1024;

fn rnd(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E3779B97F4A7C15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// A disk in a folder. Unplugged, its folder is not there.
struct Disk {
    path: PathBuf,
    line: Arc<FaultyBackend>,
}

impl Disk {
    fn new(root: &Path) -> Disk {
        let path = root.join("Volumes/Disk");
        std::fs::create_dir_all(&path).unwrap();
        Disk::at(path)
    }

    fn at(path: PathBuf) -> Disk {
        let line = FaultyBackend::new(Arc::new(LocalBackend::new(&path)), 0.0, 1);
        Disk {
            path,
            line: Arc::new(line),
        }
    }

    fn spec(&self) -> BackendSpec {
        BackendSpec::Local {
            path: self.path.clone(),
        }
    }

    fn unplug_at(&self, call: i64) {
        let (from, to) = (self.path.clone(), self.path.with_extension("away"));
        self.line
            .at_call(call, move || std::fs::rename(from, to).unwrap());
    }

    /// Connect it again. Says if it was unplugged at all.
    fn plug_in(&self) -> bool {
        if self.line.clear_call() {
            return false;
        }
        // What was made in its place while it was away would hide it.
        assert!(
            !self.path.exists(),
            "something was made in the disk's place"
        );
        std::fs::rename(self.path.with_extension("away"), &self.path).unwrap();
        true
    }
}

struct Fx {
    tmp: tempfile::TempDir,
    disk: Disk,
    v: Vault,
    files: BTreeMap<String, Vec<u8>>,
}

async fn vault() -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let disk = Disk::new(tmp.path());
    vault_on(tmp, disk).await
}

async fn vault_on(tmp: tempfile::TempDir, disk: Disk) -> Fx {
    let home = Home::new(tmp.path().join("mac1")).unwrap();
    let settings = Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        upload_chunk: 256 * 1024,
        slice_size: 128 * 1024,
        ..Default::default()
    };
    let (mut v, kit) = Vault::create(
        &home,
        disk.spec(),
        disk.line.clone(),
        new_vault_id(),
        b"pw",
        Geometry::new(BLOB).unwrap(),
        KdfParams::INSECURE_FAST,
        settings,
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&kit.to_words()).await.unwrap();
    v.set_parity(3, 2).await.unwrap();
    let mut fx = Fx {
        tmp,
        disk,
        v,
        files: BTreeMap::new(),
    };
    for i in 0..5 {
        fx.put(i).await.unwrap();
    }
    fx
}

impl Fx {
    async fn put(&mut self, n: u64) -> Result<(), Error> {
        let src = self.tmp.path().join(format!("f{n}"));
        let data = rnd(300_000, n + 1);
        std::fs::write(&src, &data).unwrap();
        let plan = self.v.plan_put(&[src], "/")?;
        self.v.execute_put(plan).await?;
        self.files.insert(format!("/f{n}"), data);
        Ok(())
    }

    async fn rm(&mut self, n: u64) {
        let plan = self.v.plan_rm(&[format!("/f{n}")], false).unwrap();
        self.v.execute_rm(plan).await.unwrap();
        self.files.remove(&format!("/f{n}"));
    }

    async fn check(&mut self) -> Result<usize, Error> {
        let opts = CheckOptions {
            restart: true,
            ..Default::default()
        };
        let out = self.v.check(&opts, Arc::new(AtomicBool::new(false))).await;
        match out? {
            CheckOutcome::Finished(r) => Ok(r.damaged_blobs.len() + r.damaged_parity.len()),
            CheckOutcome::Paused(_) => panic!("the check did not finish"),
        }
    }

    /// Everything is there and whole, and nothing is taken for damaged.
    async fn all_well(&mut self, when: &str) {
        if let Some(r) = self.v.last_check_report() {
            assert!(r.damaged_blobs.is_empty(), "{when}: {r:?}");
            assert!(r.damaged_parity.is_empty(), "{when}: {r:?}");
        }
        (self.v.sync_down(true).await).unwrap_or_else(|e| panic!("{when}: sync: {e}"));
        for (p, data) in &self.files {
            let got = self.v.read_to_memory(p).await;
            let got = got.unwrap_or_else(|e| panic!("{when}: {p}: {e}"));
            assert!(got == *data, "{when}: {p} differs");
        }
        let damaged = self.check().await.unwrap();
        assert_eq!(damaged, 0, "{when}");
        let audit = self.v.audit_parity().await.unwrap();
        assert!(audit.problems.is_empty(), "{when}: {:?}", audit.problems);
    }
}

fn says_so(e: &Error, when: &str) {
    let text = e.to_string();
    assert!(
        !matches!(e, Error::Rollback(_) | Error::Integrity(_)),
        "{when}: {text}"
    );
}

/// Every moment at first, then only some of them.
fn moments() -> impl Iterator<Item = i64> {
    (0..25)
        .chain((25..100).step_by(7))
        .chain((100..).step_by(40))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unplugged_vault_disk_is_not_damage() {
    let mut fx = vault().await;
    let (mut n, mut repacked) = (100, 0);
    for what in [
        "check", "read", "put", "sync", "clean up", "repack", "repair", "verify",
    ] {
        for call in moments() {
            let when = format!("{what}, unplugged at request {call}");
            if what == "clean up" || what == "repack" {
                n += 1;
                fx.put(n).await.unwrap();
                fx.rm(n).await;
            }
            if what == "repack" {
                // Something was next to it that stays.
                let plan = fx.v.plan_gc(Some(0)).await.unwrap();
                fx.v.execute_gc(plan).await.unwrap();
            }
            fx.disk.unplug_at(call);
            let r: Result<(), Error> = async {
                match what {
                    "check" => assert_eq!(fx.check().await?, 0, "{when}"),
                    "read" => {
                        for p in fx.files.keys() {
                            fx.v.read_to_memory(p).await?;
                        }
                    }
                    "put" => {
                        n += 1;
                        fx.put(n).await?;
                    }
                    "sync" => {
                        fx.v.sync_down(true).await?;
                    }
                    "clean up" => {
                        let plan = fx.v.plan_gc(Some(0)).await?;
                        fx.v.execute_gc(plan).await?;
                    }
                    "repack" => {
                        let plan = fx.v.plan_defrag(0.1, None)?;
                        repacked += plan.sources.len();
                        fx.v.execute_defrag(plan).await?;
                    }
                    "repair" => {
                        let plan = fx.v.plan_repair().await?;
                        assert!(plan.stripes.is_empty(), "{when}: something to repair");
                    }
                    _ => {
                        let r = fx.v.verify(true).await?;
                        assert!(r.is_clean(), "{when}: {r:?}");
                    }
                }
                Ok(())
            }
            .await;
            let unplugged = fx.disk.plug_in();
            if let Err(e) = r {
                assert!(unplugged, "{when}: {e}");
                says_so(&e, &when);
            }
            fx.all_well(&when).await;
            if !unplugged {
                break;
            }
        }
    }
    assert!(repacked > 20, "{repacked}");
}

/// A real disk is pulled out in the middle of a request, with files on it open. `PULLS=48` does it
/// more often.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disk_that_is_pulled_out_is_not_damage() {
    let tmp = tempfile::tempdir().unwrap();
    let real = Arc::new(SmallDisk::new(tmp.path(), "disk", 1500));
    let disk = Disk::at(real.path().into());
    let mut fx = vault_on(tmp, disk).await;
    let mut out = 0;
    let pulls = std::env::var("PULLS").map_or(12, |n| n.parse().unwrap());
    for i in 0..pulls {
        let what = ["check", "read", "put", "verify"][i as usize % 4];
        // Early ones hit the beginning of an operation, late ones its end.
        let after = Duration::from_millis((i / 4) * (i / 4));
        let when = format!("{what}, pulled out after {after:?}");
        let d = real.clone();
        let puller = std::thread::spawn(move || {
            std::thread::sleep(after);
            d.unplug();
        });
        let mut r = Ok(());
        while r.is_ok() && !puller.is_finished() {
            r = match what {
                "check" => fx.check().await.map(|n| assert_eq!(n, 0, "{when}")),
                "read" => fx.v.read_to_memory("/f1").await.map(drop),
                "put" => fx.put(100 + i).await,
                _ => {
                    let r = fx.v.verify(true).await;
                    r.map(|r| assert!(r.is_clean(), "{when}: {r:?}"))
                }
            };
        }
        puller.join().unwrap();
        assert_eq!(std::fs::read_dir(real.path()).unwrap().count(), 0, "{when}");
        if let Err(e) = r {
            says_so(&e, &when);
            assert!(!e.is_disk_full(), "{when}: {e}");
            out += 1;
        }
        // Now it is not there from the start.
        let e = fx.v.verify(false).await.unwrap_err();
        assert!(matches!(e, Error::StorageGone(_)), "{when}: {e}");
        real.plug();
        fx.all_well(&when).await;
    }
    assert!(out > pulls / 3, "{out}");
}

fn params() -> BackupParams {
    BackupParams {
        retry: RetryPolicy::fast(),
        // Every blob is looked at in every run.
        check_fraction: 1.0,
        ..Default::default()
    }
}

struct Set {
    tmp: tempfile::TempDir,
    disk: Disk,
    home: Home,
    key: BackupKey,
    files: BTreeMap<String, Vec<u8>>,
}

async fn backup() -> Set {
    let tmp = tempfile::tempdir().unwrap();
    let disk = Disk::new(tmp.path());
    let home = Home::new(tmp.path().join("mac1")).unwrap();
    let src = tmp.path().join("Docs");
    std::fs::create_dir_all(&src).unwrap();
    let opts = InitOptions {
        folders: vec![src],
        excludes: None,
        existing_key: None,
        key_dir: Some(tmp.path().join("usb")),
        passphrase: None,
        allow_synced: false,
        params: BackupParams {
            blob_size: BLOB,
            piece_size: 128 * 1024,
            ..params()
        },
    };
    let line: DynBackend = disk.line.clone();
    let (mut b, rep) = Backup::init(&home, "main", disk.spec(), line, opts)
        .await
        .unwrap();
    let text = std::fs::read_to_string(rep.key_file.unwrap()).unwrap();
    let key = BackupKey::parse(&text, None).unwrap();
    b.verify_key(&key, None).unwrap();
    let mut s = Set {
        tmp,
        disk,
        home,
        key,
        files: BTreeMap::new(),
    };
    for i in 0..6 {
        s.write(i, 200_000);
    }
    for i in 6..12 {
        s.write(i, 20_000);
    }
    b.run().await.unwrap();
    s
}

impl Set {
    fn write(&mut self, n: u64, len: usize) {
        let data = rnd(len, n + 7);
        let rel = format!("f{n}");
        std::fs::write(self.tmp.path().join("Docs").join(&rel), &data).unwrap();
        self.files.insert(rel, data);
    }

    fn open(&self) -> Backup {
        Backup::open(&self.home, "main", self.disk.line.clone(), params()).unwrap()
    }

    /// Restore the newest version into `to`. Files that are there already are kept.
    async fn restore(&self, to: &Path) -> Result<u64, Error> {
        let mut src = Source::open(self.disk.line.clone(), &self.key).await?;
        src.retry = RetryPolicy::fast();
        let rep = src.restore(VersionSel::Latest, to, &[], false).await?;
        assert!(rep.problems.is_empty(), "{:?}", rep.problems);
        Ok(rep.files_restored)
    }

    fn is_all_there(&self, to: &Path, when: &str) {
        for (rel, data) in &self.files {
            let got = std::fs::read(to.join("Docs").join(rel));
            let got = got.unwrap_or_else(|e| panic!("{when}: {rel}: {e}"));
            assert!(got == *data, "{when}: {rel} differs");
        }
        let there = std::fs::read_dir(to.join("Docs")).unwrap().count();
        assert_eq!(there, self.files.len(), "{when}: something is left over");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unplugged_backup_disk_is_not_damage() {
    let mut s = backup().await;
    let mut n = 100;
    for call in moments() {
        let when = format!("run, unplugged at request {call}");
        n += 1;
        s.write(n, 30_000);
        s.write(n % 5, 200_000 + n as usize);
        let mut b = s.open();
        s.disk.unplug_at(call);
        let r = b.run().await;
        let unplugged = s.disk.plug_in();
        if let Err(e) = &r {
            assert!(unplugged, "{when}: {e}");
            says_so(e, &when);
        }
        // What the next run finds is whole, so nothing is written again for damage.
        let r = b.run().await;
        let r = r.unwrap_or_else(|e| panic!("{when}: the next run: {e}"));
        assert!(r.damaged_blobs.is_empty(), "{when}: {r:?}");
        assert!(r.warnings.is_empty(), "{when}: {:?}", r.warnings);
        let to = s.tmp.path().join("out");
        let _ = std::fs::remove_dir_all(&to);
        s.restore(&to).await.unwrap();
        s.is_all_there(&to, &when);
        if !unplugged {
            return;
        }
    }
}

/// What was restored before the disk went away stays, and the next restore goes on with the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_that_stops_is_continued() {
    let s = backup().await;
    let mut went_on = 0;
    for call in moments() {
        let when = format!("restore, unplugged at request {call}");
        let to = s.tmp.path().join(format!("out{call}"));
        s.disk.unplug_at(call);
        let r = s.restore(&to).await;
        let unplugged = s.disk.plug_in();
        if let Err(e) = &r {
            assert!(unplugged, "{when}: {e}");
            says_so(e, &when);
            let there = std::fs::read_dir(to.join("Docs")).map_or(0, |d| d.count());
            let more = s.restore(&to).await.unwrap() as usize;
            assert_eq!(there + more, s.files.len(), "{when}");
            went_on += usize::from(there > 0);
        }
        s.is_all_there(&to, &when);
        if !unplugged {
            assert!(went_on > 3, "{went_on}");
            return;
        }
    }
}

/// Small files share a piece of up to 64 MiB. If that is damaged, each of them fails, but it is
/// downloaded once and not for every file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_damaged_piece_is_downloaded_once() {
    let mut s = backup().await;
    for i in 100..160 {
        s.write(i, 1_500);
    }
    s.open().run().await.unwrap();
    let requests = async |to: &Path| {
        const MANY: i64 = 1_000_000;
        let mut src = Source::open(s.disk.line.clone(), &s.key).await.unwrap();
        src.retry = RetryPolicy::fast();
        s.disk.line.set_crash_after(Some(MANY));
        let rep = src.restore(VersionSel::Latest, to, &[], false).await;
        let n = MANY - s.disk.line.calls_left();
        s.disk.line.set_crash_after(None);
        (n, rep.unwrap())
    };
    let (healthy, rep) = requests(&s.tmp.path().join("healthy")).await;
    assert!(rep.problems.is_empty(), "{:?}", rep.problems);
    // Every file of blob size: one frame in the middle of each is damaged.
    for e in std::fs::read_dir(s.disk.path.join("LockTight")).unwrap() {
        let p = e.unwrap().path();
        let mut data = std::fs::read(&p).unwrap();
        if data.len() as u64 == BLOB {
            for at in (0..data.len()).step_by(60_000) {
                data[at] ^= 1;
            }
            std::fs::write(&p, data).unwrap();
        }
    }
    let (damaged, rep) = requests(&s.tmp.path().join("damaged")).await;
    assert_eq!(rep.problems.len(), s.files.len(), "{:?}", rep.problems);
    // Files left over from the first restore would hide it.
    assert_eq!(rep.files_restored, 0);
    assert!(
        damaged <= healthy + 2,
        "{damaged} requests, {healthy} before"
    );
}
