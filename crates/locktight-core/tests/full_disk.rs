//! Another program fills a disk of this Mac at any moment: the one with LockTight's own files, or
//! the one to restore to. Every operation says so in plain words or ends well. When there is room
//! again nothing is damaged, and the next try does the rest.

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
const PW: &[u8] = b"pw";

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

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        upload_chunk: 256 * 1024,
        slice_size: 128 * 1024,
        ..Default::default()
    }
}

/// Every moment at first, then only some of them.
fn moments() -> impl Iterator<Item = i64> {
    (0..12).chain((12..60).step_by(6)).chain((60..).step_by(30))
}

/// How many bytes are left, in turn.
const LEFT: [u64; 4] = [0, 24 << 10, 150 << 10, 700 << 10];

fn says_full(e: &Error, when: &str) {
    let text = e.to_string();
    // Before a restore begins, it also says how much is missing.
    let refused = matches!(e, Error::Invalid(_)) && text.contains("1 GiB must stay free");
    assert!(e.is_disk_full() || refused, "{when}: {e:?}");
    assert!(text.contains("Make room"), "{when}: {text}");
}

struct Fx {
    tmp: tempfile::TempDir,
    disk: Arc<SmallDisk>,
    line: Arc<FaultyBackend>,
    id: [u8; 16],
    v: Option<Vault>,
    files: BTreeMap<String, Vec<u8>>,
}

async fn vault() -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let disk = Arc::new(SmallDisk::new(tmp.path(), "mac", 80));
    let there = tmp.path().join("drive");
    let line = FaultyBackend::new(Arc::new(LocalBackend::new(&there)), 0.0, 1);
    let line = Arc::new(line);
    let id = new_vault_id();
    let (mut v, kit) = Vault::create(
        &Home::new(disk.path().join("home")).unwrap(),
        BackendSpec::Local { path: there },
        line.clone(),
        id,
        PW,
        Geometry::new(BLOB).unwrap(),
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&kit.to_words()).await.unwrap();
    v.set_parity(3, 2).await.unwrap();
    let mut fx = Fx {
        tmp,
        disk,
        line,
        id,
        v: Some(v),
        files: BTreeMap::new(),
    };
    for i in 0..5 {
        fx.put(i).await.unwrap();
    }
    fx
}

impl Fx {
    fn v(&mut self) -> &mut Vault {
        self.v.as_mut().unwrap()
    }

    async fn unlock(&mut self) -> Result<(), Error> {
        self.v = None;
        let home = Home::new(self.disk.path().join("home"))?;
        self.v = Some(Vault::unlock(&home, self.id, self.line.clone(), PW, settings()).await?);
        Ok(())
    }

    async fn put(&mut self, n: u64) -> Result<(), Error> {
        let src = self.tmp.path().join(format!("f{n}"));
        let data = rnd(300_000, n + 1);
        std::fs::write(&src, &data).unwrap();
        let plan = self.v().plan_put(&[src], "/")?;
        let r = self.v().execute_put(plan).await;
        // It may be in this Mac's list already when something after that fails.
        let has = self.v().catalog().resolve(&format!("/f{n}"));
        if r.is_ok() || has.is_ok_and(|f| f.is_some()) {
            self.files.insert(format!("/f{n}"), data);
        }
        r.map(drop)
    }

    async fn rm(&mut self, n: u64) -> Result<(), Error> {
        let path = format!("/f{n}");
        let plan = self.v().plan_rm(std::slice::from_ref(&path), false)?;
        let r = self.v().execute_rm(plan).await;
        let has = self.v().catalog().resolve(&path);
        if r.is_ok() || has.is_ok_and(|f| f.is_none()) {
            self.files.remove(&path);
        }
        r.map(drop)
    }

    async fn check(&mut self) -> Result<usize, Error> {
        let opts = CheckOptions {
            restart: true,
            ..Default::default()
        };
        let stop = Arc::new(AtomicBool::new(false));
        match self.v().check(&opts, stop).await? {
            CheckOutcome::Finished(r) => Ok(r.damaged_blobs.len() + r.damaged_parity.len()),
            CheckOutcome::Paused(_) => panic!("the check did not finish"),
        }
    }

    async fn repair(&mut self) -> Result<(), Error> {
        let plan = self.v().plan_repair().await?;
        self.v().execute_repair(plan).await.map(drop)
    }

    /// One wrong byte in a blob that has parity.
    async fn hurt_a_blob(&mut self) {
        let dir = self.tmp.path().join("drive/LockTight");
        let c = self.v().catalog();
        let blobs = c.stripe_members(c.stripes().unwrap()[0].stripe_id).unwrap();
        let p = dir.join(&c.blob(&blobs[0].1).unwrap().unwrap().drive_file_id);
        let mut data = std::fs::read(&p).unwrap();
        data[200_000] ^= 1;
        std::fs::write(p, data).unwrap();
        assert_eq!(self.check().await.unwrap(), 1);
    }

    /// Everything is there and whole, and nothing is taken for damaged.
    async fn all_well(&mut self, when: &str) {
        (self.v().sync_down(true).await).unwrap_or_else(|e| panic!("{when}: sync: {e}"));
        self.v().release().await.unwrap();
        let there: Vec<String> = (self.v().catalog().subtree(1, false).unwrap())
            .into_iter()
            .map(|(p, _)| p)
            .filter(|p| p != "/")
            .collect();
        assert_eq!(
            there,
            self.files.keys().cloned().collect::<Vec<_>>(),
            "{when}"
        );
        for (p, data) in self.files.clone() {
            let got = self.v().read_to_memory(&p).await;
            let got = got.unwrap_or_else(|e| panic!("{when}: {p}: {e}"));
            assert!(got == data, "{when}: {p} differs");
        }
        assert_eq!(self.check().await.unwrap(), 0, "{when}");
        let audit = self.v().audit_parity().await.unwrap();
        assert!(audit.problems.is_empty(), "{when}: {:?}", audit.problems);
    }

    async fn at_any_moment(&mut self, what: &str) {
        let (mut n, mut told) = (100, 0);
        for (i, call) in moments().enumerate() {
            let left = LEFT[i % LEFT.len()];
            let when = format!("{what}, {left} bytes left from request {call} on");
            n += 1;
            match what {
                "clean up" => {
                    self.put(n).await.unwrap();
                    self.rm(n).await.unwrap();
                }
                "repack" => {
                    // Something is next to it that stays.
                    self.put(n).await.unwrap();
                    self.put(n + 1000).await.unwrap();
                    self.rm(n).await.unwrap();
                    let plan = self.v().plan_gc(Some(0)).await.unwrap();
                    self.v().execute_gc(plan).await.unwrap();
                    if n > 103 {
                        self.rm(n + 997).await.unwrap();
                    }
                }
                "delete" => self.put(n).await.unwrap(),
                "repair" => self.hurt_a_blob().await,
                _ => {}
            }
            let disk = self.disk.clone();
            self.line.at_call(call, move || disk.fill(left));
            let r: Result<(), Error> = async {
                match what {
                    "check" => assert_eq!(self.check().await?, 0, "{when}"),
                    "read" => {
                        for p in self.files.keys().cloned().collect::<Vec<_>>() {
                            self.v().read_to_memory(&p).await?;
                        }
                    }
                    "put" => self.put(n).await?,
                    "delete" => self.rm(n).await?,
                    "clean up" => {
                        let plan = self.v().plan_gc(Some(0)).await?;
                        self.v().execute_gc(plan).await?;
                    }
                    "repack" => {
                        let plan = self.v().plan_defrag(0.1, None)?;
                        assert!(!plan.sources.is_empty(), "{when}: nothing to repack");
                        self.v().execute_defrag(plan).await?;
                    }
                    "repair" => self.repair().await?,
                    _ => {
                        let r = self.v().verify(true).await?;
                        assert!(r.is_clean(), "{when}: {r:?}");
                    }
                }
                Ok(())
            }
            .await;
            let never = self.line.clear_call();
            self.disk.make_room();
            if let Err(e) = r {
                assert!(!never, "{when}: {e}");
                says_full(&e, &when);
                told += 1;
            }
            if what == "repair" {
                (self.v().sync_down(true).await).unwrap_or_else(|e| panic!("{when}: {e}"));
                let r = self.repair().await;
                r.unwrap_or_else(|e| panic!("{when}: the next repair: {e}"));
            }
            self.all_well(&when).await;
            if never {
                break;
            }
        }
        // Reading needs no room.
        assert_eq!(
            told > 0,
            what != "read" && what != "verify",
            "{what}: {told}"
        );
    }
}

macro_rules! at_any_moment {
    ($($name:ident: $what:literal,)*) => {$(
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn $name() {
            vault().await.at_any_moment($what).await;
        }
    )*};
}

at_any_moment! {
    a_check_on_a_full_disk: "check",
    reading_on_a_full_disk: "read",
    an_upload_on_a_full_disk: "put",
    a_delete_on_a_full_disk: "delete",
    clean_up_on_a_full_disk: "clean up",
    repacking_on_a_full_disk: "repack",
    a_repair_on_a_full_disk: "repair",
    verifying_on_a_full_disk: "verify",
}

/// Opening the vault and the backup, for any small number of bytes that are left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn opening_on_a_full_disk() {
    let mut fx = vault().await;
    let mut told = 0;
    for left in (0..40).map(|n| n * 4096) {
        fx.v = None;
        fx.disk.fill(left);
        let when = format!("{left} bytes left");
        if let Err(e) = fx.unlock().await {
            says_full(&e, &when);
            told += 1;
        }
        fx.disk.make_room();
        fx.unlock().await.unwrap();
    }
    assert!(told > 0);
    fx.all_well("at the end").await;
}

/// The mount shows a copy of the vault's list that is in memory. What an upload has done can be
/// shown without any room on the disk, also if it is still in the database's journal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_list_can_be_copied_on_a_full_disk() {
    let mut fx = vault().await;
    let new = "INSERT INTO meta(key, value) VALUES ('new', hex(zeroblob(500000)))";
    fx.v().catalog().conn().execute(new, []).unwrap();
    for left in [0, 4096, 150 << 10, 10 << 20] {
        fx.disk.fill(left);
        let copy = fx.v().catalog_copy().unwrap();
        let there = copy.meta_get("new").unwrap().unwrap();
        assert_eq!(there.len(), 1_000_000, "{left} bytes left");
        assert_eq!(copy.children(1, false).unwrap().len(), 5);
        fx.disk.make_room();
    }
}

fn params() -> BackupParams {
    BackupParams {
        retry: RetryPolicy::fast(),
        check_fraction: 1.0,
        ..Default::default()
    }
}

struct Set {
    tmp: tempfile::TempDir,
    mac: Arc<SmallDisk>,
    line: Arc<FaultyBackend>,
    key: BackupKey,
    files: BTreeMap<String, Vec<u8>>,
}

async fn backup() -> Set {
    let tmp = tempfile::tempdir().unwrap();
    let mac = Arc::new(SmallDisk::new(tmp.path(), "mac", 60));
    let there = tmp.path().join("drive");
    let line = FaultyBackend::new(Arc::new(LocalBackend::new(&there)), 0.0, 1);
    let line = Arc::new(line);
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
    let home = Home::new(mac.path().join("home")).unwrap();
    let spec = BackendSpec::Local { path: there };
    let (mut b, rep) = Backup::init(&home, "main", spec, line.clone(), opts)
        .await
        .unwrap();
    let text = std::fs::read_to_string(rep.key_file.unwrap()).unwrap();
    let key = BackupKey::parse(&text, None).unwrap();
    b.verify_key(&key, None).unwrap();
    let mut s = Set {
        tmp,
        mac,
        line,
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

    fn open(&self) -> Result<Backup, Error> {
        let home = Home::new(self.mac.path().join("home"))?;
        let line: DynBackend = self.line.clone();
        Backup::open(&home, "main", line, params())
    }

    async fn restore(&self, to: &Path) -> Result<(), Error> {
        let mut src = Source::open(self.line.clone(), &self.key).await?;
        src.retry = RetryPolicy::fast();
        let rep = src.restore(VersionSel::Latest, to, &[], false).await?;
        assert_eq!(rep.problems, [""; 0]);
        Ok(())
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
async fn a_backup_on_a_full_disk() {
    let mut s = backup().await;
    let (mut n, mut told) = (100, 0);
    for (i, call) in moments().enumerate() {
        let left = LEFT[i % LEFT.len()];
        let when = format!("run, {left} bytes left from request {call} on");
        n += 1;
        s.write(n, 30_000);
        s.write(n % 5, 200_000 + n as usize);
        let mut b = s.open().unwrap();
        let disk = s.mac.clone();
        s.line.at_call(call, move || disk.fill(left));
        let r = b.run().await;
        let never = s.line.clear_call();
        // Opening it while there is no room.
        drop(b);
        if let Err(e) = s.open() {
            says_full(&e, &when);
        }
        s.mac.make_room();
        if let Err(e) = &r {
            assert!(!never, "{when}: {e}");
            says_full(e, &when);
            told += 1;
        }
        let r = s.open().unwrap().run().await;
        let r = r.unwrap_or_else(|e| panic!("{when}: the next run: {e}"));
        assert!(r.damaged_blobs.is_empty(), "{when}: {r:?}");
        assert!(r.warnings.is_empty(), "{when}: {:?}", r.warnings);
        let to = s.tmp.path().join("out");
        let _ = std::fs::remove_dir_all(&to);
        s.restore(&to).await.unwrap();
        s.is_all_there(&to, &when);
        if never {
            break;
        }
    }
    assert!(told > 0);
}

/// What was restored before the disk was full stays. The next restore does the rest, and nothing
/// unfinished is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_is_restored_to_a_full_disk() {
    let s = backup().await;
    let disk = Arc::new(SmallDisk::new(s.tmp.path(), "out", 1300));
    let mut told = 0;
    for (i, call) in moments().enumerate() {
        let left = LEFT[i % LEFT.len()];
        let when = format!("{left} bytes left from request {call} on");
        let to = disk.path().join(format!("{call}"));
        let d = disk.clone();
        s.line.at_call(call, move || d.fill(left));
        let r = s.restore(&to).await;
        let never = s.line.clear_call();
        no_leftovers(&to, &when);
        disk.make_room();
        if let Err(e) = r {
            assert!(!never, "{when}: {e}");
            says_full(&e, &when);
            told += 1;
            s.restore(&to).await.unwrap();
        }
        s.is_all_there(&to, &when);
        no_leftovers(&to, &when);
        std::fs::remove_dir_all(&to).unwrap();
        if never {
            break;
        }
    }
    assert!(told > 3, "{told}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_are_restored_to_a_full_disk() {
    let mut fx = vault().await;
    let disk = Arc::new(SmallDisk::new(fx.tmp.path(), "out", 1300));
    let mut told = 0;
    for (i, call) in moments().enumerate() {
        let left = LEFT[i % LEFT.len()];
        let when = format!("{left} bytes left from request {call} on");
        let to = disk.path().join(format!("{call}"));
        std::fs::create_dir(&to).unwrap();
        let d = disk.clone();
        fx.line.at_call(call, move || d.fill(left));
        let r = fx.v().get("/", &to, false).await;
        let never = fx.line.clear_call();
        no_leftovers(&to, &when);
        disk.make_room();
        let r = match r {
            Ok(r) => r,
            Err(e) => {
                assert!(!never, "{when}: {e}");
                says_full(&e, &when);
                told += 1;
                fx.v().get("/", &to, true).await.unwrap()
            }
        };
        assert_eq!((r.files, r.failed.len()), (5, 0), "{when}: {r:?}");
        for (p, data) in &fx.files {
            assert!(std::fs::read(to.join(&p[1..])).unwrap() == *data, "{when}");
        }
        no_leftovers(&to, &when);
        std::fs::remove_dir_all(&to).unwrap();
        if never {
            break;
        }
    }
    assert!(told > 3, "{told}");
}

/// Nothing hidden and nothing unfinished.
fn no_leftovers(at: &Path, when: &str) {
    let mut todo: Vec<PathBuf> = vec![at.into()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let name = e.file_name().into_string().unwrap();
            assert!(!name.starts_with('.') && name.len() < 8, "{when}: {name}");
            if e.file_type().unwrap().is_dir() {
                todo.push(e.path());
            }
        }
    }
}
