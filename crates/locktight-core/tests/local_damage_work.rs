//! What LockTight writes down on this Mac while it works, damaged, lost or cut off: how far a
//! check is, the parity of the open group, and the record of a repair.
//!
//! None of it is the only copy of anything. So whatever happens to it, the work goes on, nothing
//! is reported that is not so, and nothing is left behind.

mod copies;

use Damage::*;
use locktight_core::backend::faulty::FaultyBackend;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::catalog::{NodeType, ROOT_ID};
use locktight_core::check::{CheckOptions, CheckOutcome, CheckReport};
use locktight_core::crypto::KdfParams;
use locktight_core::format::{Geometry, blob_name};
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use std::collections::BTreeMap;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

const PW: &[u8] = b"Local damage 2!";
const BLOB: usize = 1024 * 1024;

type Model = BTreeMap<String, Vec<u8>>;

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        upload_chunk: 256 * 1024,
        slice_size: 128 * 1024,
        ..Default::default()
    }
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let dest = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &dest);
        } else {
            std::fs::copy(e.path(), dest).unwrap();
        }
    }
}

fn noise(rng: &mut StdRng, n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    rng.fill(&mut b[..]);
    b
}

/// Text that gets smaller, so its chunks are cut where a blob is full.
fn words(rng: &mut StdRng, n: usize) -> Vec<u8> {
    let l = ["alpha ", "bravo ", "charlie ", "delta ", "echo ", "golf\n"];
    let mut out = Vec::with_capacity(n + 8);
    while out.len() < n {
        out.extend_from_slice(l[rng.random_range(0..l.len())].as_bytes());
    }
    out.truncate(n);
    out
}

/// A vault on this Mac and its storage, in one folder.
struct Place {
    tmp: tempfile::TempDir,
    id: [u8; 16],
}

impl Place {
    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn dir(&self) -> PathBuf {
        self.root().join("home/vaults").join(hex::encode(self.id))
    }

    fn storage(&self) -> DynBackend {
        Arc::new(LocalBackend::new(&self.root().join("drive")))
    }

    fn blob(&self, id: &[u8; 16]) -> PathBuf {
        self.root().join("drive/LockTight").join(blob_name(id))
    }

    /// The same once more, to be damaged.
    fn again(&self) -> Place {
        let tmp = tempfile::tempdir().unwrap();
        for d in ["home", "drive"] {
            copy_dir(&self.root().join(d), &tmp.path().join(d));
        }
        // Where the storage is belongs to what is copied.
        let home = Home::new(tmp.path().join("home")).unwrap();
        let created = home.load_config().unwrap().vaults[&hex::encode(self.id)].created_at;
        let path = tmp.path().join("drive");
        home.register_vault(&self.id, BackendSpec::Local { path }, created)
            .unwrap();
        Place { tmp, id: self.id }
    }

    async fn open(&self) -> Vault {
        self.open_with(self.storage()).await
    }

    async fn open_with(&self, storage: DynBackend) -> Vault {
        let home = Home::new(self.root().join("home")).unwrap();
        Vault::unlock(&home, self.id, storage, PW, settings())
            .await
            .unwrap()
    }

    /// What is below the vault's folder `sub`, as paths below the vault's folder.
    fn files(&self, sub: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut todo = vec![sub.to_string()];
        while let Some(d) = todo.pop() {
            let Ok(l) = std::fs::read_dir(self.dir().join(&d)) else {
                continue;
            };
            for e in l.map(|e| e.unwrap()) {
                let p = format!("{d}/{}", e.file_name().to_string_lossy());
                match e.file_type().unwrap().is_dir() {
                    true => todo.push(p),
                    false => out.push(p),
                }
            }
        }
        out.sort();
        out
    }
}

/// A vault with groups of four blobs and two parity files each, and its files.
async fn prepare() -> (Place, Model) {
    let tmp = tempfile::tempdir().unwrap();
    let id = new_vault_id();
    let p = Place { tmp, id };
    let home = Home::new(p.root().join("home")).unwrap();
    let path = p.root().join("drive");
    let (mut v, kit) = Vault::create(
        &home,
        BackendSpec::Local { path },
        p.storage(),
        id,
        PW,
        Geometry::new(BLOB as u64).unwrap(),
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&kit.to_words()).await.unwrap();
    v.set_parity(4, 2).await.unwrap();
    let mut rng = StdRng::seed_from_u64(3);
    let mut model = Model::new();
    let mut files = vec![
        ("one.bin".to_string(), noise(&mut rng, 2 * BLOB + 12_345)),
        ("words.txt".to_string(), words(&mut rng, 8 * BLOB)),
        ("empty".to_string(), Vec::new()),
    ];
    for i in 0..20 {
        let len = 1000 + i * 1997;
        files.push((format!("small/{i}.bin"), noise(&mut rng, len)));
    }
    files.push(("two.bin".to_string(), noise(&mut rng, 2 * BLOB + 4242)));
    files.push(("more words.txt".to_string(), words(&mut rng, 9 * BLOB)));
    files.push(("three.bin".to_string(), noise(&mut rng, 3 * BLOB + 99)));
    let src = p.root().join("src/Docs");
    for (name, data) in files {
        let f = src.join(&name);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, &data).unwrap();
        model.insert(format!("/Docs/{name}"), data);
    }
    let plan = v.plan_put(&[src], "/").unwrap();
    v.execute_put(plan).await.unwrap();
    drop(v);
    (p, model)
}

async fn contents(v: &mut Vault) -> Model {
    let mut out = Model::new();
    for (p, n) in v.catalog().subtree(ROOT_ID, false).unwrap() {
        if n.node_type == NodeType::File {
            let data = v.read_to_memory(&p).await.unwrap();
            out.insert(p, data);
        }
    }
    out
}

/// Begin or continue a check. It goes to the end if nothing stops it.
async fn check(v: &mut Vault, restart: bool) -> locktight_core::Result<CheckReport> {
    let opts = CheckOptions {
        restart,
        ..Default::default()
    };
    match v.check(&opts, Arc::new(AtomicBool::new(false))).await? {
        CheckOutcome::Finished(r) => Ok(r),
        CheckOutcome::Paused(r) => panic!("paused by nobody: {r:?}"),
    }
}

/// Everything is fine with the vault, as a new check sees it.
async fn healthy(v: &mut Vault, want: &Model) {
    let r = check(v, true).await.unwrap();
    assert!(r.is_clean() && r.files_unverified == 0, "{r:?}");
    assert_eq!(r.files_verified as usize, want.len());
    let groups = v.catalog().stripes().unwrap().len() as u64;
    assert_eq!(r.stripes_compared, groups);
    assert!(contents(v).await == *want, "wrong contents");
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Damage {
    Gone,
    Empty,
    Cut,
    Bit,
    Zeros,
    /// It cannot be read, as with a broken place on the disk.
    Unreadable,
}

const KINDS: [Damage; 6] = [Gone, Empty, Cut, Bit, Zeros, Unreadable];

fn hurt(p: &Path, how: Damage, rng: &mut StdRng) {
    use std::os::unix::fs::PermissionsExt;
    let mut d = std::fs::read(p).unwrap();
    let n = d.len();
    match how {
        Gone => return std::fs::remove_file(p).unwrap(),
        Unreadable => {
            return std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        Empty => d.clear(),
        Cut => d.truncate(rng.random_range(0..n.max(1))),
        Bit if n > 0 => d[rng.random_range(0..n)] ^= 1 << rng.random_range(0..8),
        Zeros if n > 0 => {
            // A block in which there is something.
            let used = d.iter().position(|b| *b != 0).unwrap_or(0) / 4096 * 4096;
            let end = (used + 4096).min(n);
            d[used..end].fill(0);
        }
        _ => {}
    }
    std::fs::write(p, d).unwrap();
}

/// Run `f` for every case, six at a time, and say which ones failed.
fn all<T: std::fmt::Debug + Sync>(cases: &[T], f: impl Fn(&T, &mut StdRng) + Sync) {
    let next = AtomicUsize::new(0);
    let failed = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..6 {
            s.spawn(|| {
                while let Some((i, c)) = {
                    let i = next.fetch_add(1, SeqCst);
                    cases.get(i).map(|c| (i, c))
                } {
                    let mut rng = StdRng::seed_from_u64(i as u64);
                    if std::panic::catch_unwind(AssertUnwindSafe(|| f(c, &mut rng))).is_err() {
                        failed.lock().unwrap().push(format!("{c:?}"));
                    }
                }
            });
        }
    });
    let mut failed = failed.into_inner().unwrap();
    failed.sort();
    let n = failed.len();
    assert!(failed.is_empty(), "{n} of {}: {failed:#?}", cases.len());
}

fn block_on<T>(f: impl Future<Output = T>) -> T {
    tokio::runtime::Runtime::new().unwrap().block_on(f)
}

/// A check that was paused, and one that lost its connection, after about `calls` calls.
async fn stopped(from: &Place, calls: i64, paused: bool) -> Place {
    let p = from.again();
    let faulty = Arc::new(FaultyBackend::new(p.storage(), 0.0, 1));
    let mut v = p.open_with(faulty.clone()).await;
    let cancel = Arc::new(AtomicBool::new(false));
    if paused {
        const MANY: i64 = 1_000_000;
        faulty.set_crash_after(Some(MANY));
        let (c, f) = (cancel.clone(), faulty.clone());
        std::thread::spawn(move || {
            while Arc::strong_count(&c) > 1 && MANY - f.calls_left() < calls {
                std::thread::sleep(Duration::from_micros(200));
            }
            c.store(true, SeqCst);
        });
    } else {
        faulty.set_crash_after(Some(calls));
    }
    let opts = CheckOptions {
        // Slow enough to stop it where it should.
        max_rate: paused.then_some(60 << 20),
        ..Default::default()
    };
    match v.check(&opts, cancel).await {
        Ok(CheckOutcome::Paused(r)) if paused => assert!(!r.complete),
        Err(_) if !paused => {}
        r => panic!("{r:?}"),
    }
    drop(v);
    p
}

/// Wherever a check stops, the rest of it finds the same as a whole one.
#[test]
fn a_check_goes_on_where_it_stopped() {
    let (base, model) = block_on(prepare());
    let whole = {
        let p = base.again();
        let faulty = Arc::new(FaultyBackend::new(p.storage(), 0.0, 1));
        block_on(async {
            let mut v = p.open_with(faulty.clone()).await;
            faulty.set_crash_after(Some(1_000_000));
            healthy(&mut v, &model).await;
        });
        // The rest are the calls that read the files.
        (1_000_000 - faulty.calls_left()) / 2
    };
    assert!(whole > 60, "{whole}");
    let mut cases = Vec::new();
    for at in 0..24 {
        cases.extend([true, false].map(|paused| (6 + at * (whole - 20) / 24, paused)));
    }
    all(&cases, |(calls, paused), _| {
        block_on(async {
            let p = stopped(&base, *calls, *paused).await;
            let mut v = p.open().await;
            let r = check(&mut v, false).await.unwrap();
            assert!(r.is_clean() && r.files_unverified == 0, "{r:?}");
            assert_eq!(r.files_verified as usize, model.len(), "{r:?}");
            let groups = v.catalog().stripes().unwrap().len() as u64;
            assert_eq!(r.stripes_compared, groups, "{r:?}");
        });
    });
}

/// How far a check is may be damaged. Then some of it is done again or left out, and that is all.
#[test]
fn a_damaged_note_of_a_check_raises_no_alarm() {
    let (base, model) = block_on(prepare());
    let mut places = Vec::new();
    // In the middle of a group, one that has pieces of files that wait for the next blob.
    for paused in [true, false] {
        let mut all = (15..120).step_by(5).map(|calls| {
            let p = block_on(stopped(&base, calls, paused));
            (calls, p)
        });
        let waits = |p: &Place| !p.files("check/pieces").is_empty();
        let group = |p: &Place| !p.files("check/stripe").is_empty();
        places.push(all.find(|(_, p)| group(p) && !waits(p)).unwrap());
        places.push(all.find(|(_, p)| group(p) && waits(p)).unwrap());
        places.push(all.find(|(_, p)| group(p)).unwrap());
    }
    // One that is over: its report says what a repair is for.
    let over = base.again();
    block_on(async { check(&mut over.open().await, false).await.unwrap() });
    places.push((0, over));
    let mut cases = Vec::new();
    for (i, (calls, p)) in places.iter().enumerate() {
        for f in p.files("check") {
            cases.extend(KINDS.map(|how| (i, *calls, f.clone(), how)));
        }
    }
    all(&cases, |(i, _, file, how), rng| {
        let p = places[*i].1.again();
        hurt(&p.dir().join(file), *how, rng);
        block_on(async {
            let mut v = p.open().await;
            if let Some(r) = v.last_check_report() {
                assert!(r.is_clean(), "{r:?}");
            }
            assert!(v.last_check().is_none_or(|c| c.clean));
            let r = check(&mut v, false).await.unwrap();
            assert!(r.is_clean(), "{r:?}");
            assert!(v.plan_repair().await.unwrap().is_empty());
            healthy(&mut v, &model).await;
        });
    });
}

/// Runs in a process of its own, which [`killed`] ends.
#[test]
#[ignore = "a part of other tests"]
fn work_in_a_process() {
    let Some(root) = std::env::var_os("WORK_ROOT").map(PathBuf::from) else {
        return;
    };
    let home = Home::new(root.join("home")).unwrap();
    let id = home.select_vault(None).unwrap().0;
    let storage = Arc::new(LocalBackend::new(&root.join("drive")));
    block_on(async {
        let mut v = Vault::unlock(&home, id, storage, PW, settings())
            .await
            .unwrap();
        println!("begins");
        match std::env::var("WORK").unwrap().as_str() {
            "check" => drop(check(&mut v, false).await.unwrap()),
            _ => {
                let plan = v.plan_repair().await.unwrap();
                v.execute_repair(plan).await.unwrap();
            }
        }
        println!("is over");
    });
}

/// Begin `work` in another process and end that within `ms` milliseconds, without any warning.
/// True if it was in time.
fn killed(p: &Place, work: &str, ms: u64, rng: &mut StdRng) -> bool {
    use std::io::{BufRead, BufReader};
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["work_in_a_process", "--exact", "--ignored", "--nocapture"])
        .env("WORK_ROOT", p.root())
        .env("WORK", work)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = BufReader::new(child.stdout.take().unwrap()).lines();
    assert!(said.any(|l| l.unwrap().contains("begins")), "{work}");
    std::thread::sleep(Duration::from_micros(rng.random_range(0..ms * 1000)));
    let _ = child.kill();
    let left = said.map_while(|l| l.ok()).any(|l| l.contains("is over"));
    child.wait().unwrap();
    !left
}

/// `KILL_ROUNDS` does it more often.
fn rounds() -> Vec<usize> {
    let n = std::env::var("KILL_ROUNDS").map_or(36, |s| s.parse().unwrap());
    (0..n).collect()
}

/// The process ends in the middle of a check, a few times, without any warning.
#[test]
fn a_killed_check_raises_no_alarm() {
    let (base, model) = block_on(prepare());
    let kills = AtomicUsize::new(0);
    all(&rounds(), |_, rng| {
        let p = base.again();
        let (mut ms, mut n) = (90, 0);
        while killed(&p, "check", ms, rng) {
            kills.fetch_add(1, SeqCst);
            // On a slow or busy Mac no check would ever be done in that time.
            n += 1;
            if n % 8 == 0 {
                ms *= 2;
            }
        }
        block_on(async {
            let mut v = p.open().await;
            // What the last one said, and what a new one finds.
            let r = v.last_check_report().unwrap();
            assert!(r.is_clean() && r.complete, "{r:?}");
            assert_eq!(r.files_unverified, 0, "{r:?}");
            assert_eq!(r.files_verified as usize, model.len(), "{r:?}");
            healthy(&mut v, &model).await;
        });
    });
    let kills = kills.into_inner();
    assert!(kills > rounds().len(), "{kills}");
}

/// The parity of the open group is kept here so that nothing has to be downloaded for it. Without
/// it the next blobs open a group of their own.
#[test]
fn damaged_parity_on_this_mac_is_not_used() {
    let (base, model) = block_on(prepare());
    let files = base.files("parity");
    assert!(files.len() >= 2, "{files:?}");
    let mut cases = Vec::new();
    for f in &files {
        cases.extend(KINDS.map(|how| (f.clone(), how)));
    }
    all(&cases, |(file, how), rng| {
        let p = base.again();
        hurt(&p.dir().join(file), *how, rng);
        block_on(async {
            let mut v = p.open().await;
            let mut want = model.clone();
            for name in ["new 1.bin", "new 2.bin"] {
                let data = noise(rng, BLOB + 1000);
                let f = p.root().join("src").join(name);
                std::fs::create_dir_all(f.parent().unwrap()).unwrap();
                std::fs::write(&f, &data).unwrap();
                let plan = v.plan_put(&[f], "/").unwrap();
                v.execute_put(plan).await.unwrap();
                want.insert(format!("/{name}"), data);
            }
            healthy(&mut v, &want).await;
        });
    });
}

/// Damage in two groups: one blob is missing, and one has a wrong byte.
async fn damage_two(p: &Place) -> Vault {
    let v = p.open().await;
    let groups = v.catalog().stripes().unwrap();
    assert!(groups.len() > 1, "{groups:?}");
    let member = |g: usize| v.catalog().stripe_members(groups[g].stripe_id).unwrap()[1].1;
    let (missing, wrong) = (member(0), member(1));
    std::fs::remove_file(p.blob(&missing)).unwrap();
    let mut b = std::fs::read(p.blob(&wrong)).unwrap();
    b[500_000] ^= 4;
    std::fs::write(p.blob(&wrong), b).unwrap();
    v
}

/// Damage is found, the check is paused, and a repair mends it. That is not damage any more, and
/// the rest of the check looks at the new copies.
#[test]
fn a_repair_while_a_check_is_paused_counts() {
    let (base, model) = block_on(prepare());
    let p = base.again();
    block_on(async { damage_two(&p).await });
    let mut seen = 0;
    for calls in [40, 60, 80, 100] {
        block_on(async {
            let p = stopped(&p, calls, true).await;
            let mut v = p.open().await;
            let found = v.last_check_report().unwrap().damaged_blobs.len();
            seen += found;
            let plan = v.plan_repair().await.unwrap();
            assert_eq!(plan.stripes.len(), found.max(1), "{plan:?}");
            v.execute_repair(plan).await.unwrap();
            let plan = v.plan_repair().await.unwrap();
            assert!(plan.is_empty(), "{plan:?}");
            let r = check(&mut v, false).await.unwrap();
            // The one that the first part had not come to yet is found now.
            assert_eq!(r.damaged_blobs.len(), 2 - found.max(1), "{r:?}");
            let told = r.files_verified + r.files_unverified + r.files_affected.len() as u64;
            assert_eq!(told as usize, model.len(), "{r:?}");
            let plan = v.plan_repair().await.unwrap();
            v.execute_repair(plan).await.unwrap();
            healthy(&mut v, &model).await;
        });
    }
    assert!(seen > 3, "{seen}");
}

/// A repair writes down what it uploads. When it is cut off and that note is damaged, the next
/// repair still ends well, and what is left on storage is found by Clean Up.
#[test]
fn the_record_of_a_repair_can_be_damaged() {
    let (base, model) = block_on(prepare());
    let broken = base.again();
    block_on(async {
        let mut v = damage_two(&broken).await;
        let r = check(&mut v, false).await.unwrap();
        assert_eq!(r.damaged_blobs.len(), 2, "{r:?}");
    });
    let repair = |p: &Place, stop: Option<i64>| {
        let faulty = Arc::new(FaultyBackend::new(p.storage(), 0.0, 1));
        block_on(async {
            let mut v = p.open_with(faulty.clone()).await;
            let plan = v.plan_repair().await.unwrap();
            faulty.set_crash_after(Some(stop.unwrap_or(1_000_000)));
            let r = v.execute_repair(plan).await;
            assert_eq!(r.is_ok(), stop.is_none(), "{r:?}");
        });
        1_000_000 - faulty.calls_left()
    };
    let calls = repair(&broken.again(), None);
    // Cut off at places where there is a record.
    let places = std::sync::Mutex::new(Vec::new());
    all(&(0..calls).collect::<Vec<_>>(), |at, _| {
        let p = broken.again();
        repair(&p, Some(*at));
        if p.dir().join("repair-journal.json").exists() {
            places.lock().unwrap().push((*at, p));
        }
    });
    let mut places = places.into_inner().unwrap();
    places.sort_by_key(|p| p.0);
    let at: Vec<i64> = places.iter().map(|p| p.0).collect();
    println!("of {calls} calls, a record is left after {at:?}");
    assert!(places.len() > 5, "{} of {calls}", places.len());
    let mut cases = Vec::new();
    for (i, (at, _)) in places.iter().enumerate() {
        cases.push((i, *at, None));
        cases.extend(KINDS.map(|how| (i, *at, Some(how))));
    }
    let version = block_on(broken.open()).version();
    let published = AtomicUsize::new(0);
    all(&cases, |(i, _, how), rng| {
        let p = places[*i].1.again();
        if let Some(how) = how {
            hurt(&p.dir().join("repair-journal.json"), *how, rng);
        }
        block_on(async {
            let mut v = p.open().await;
            // Once the vault has the new copies, nothing is downloaded again.
            if how.is_none() && v.version() > version {
                let plan = v.plan_repair().await.unwrap();
                assert!(plan.stripes.is_empty() && plan.interrupted, "{plan:?}");
                published.fetch_add(1, SeqCst);
            }
            repaired(&p, &mut v, &model).await;
        });
    });
    assert!(published.into_inner() > 0);
}

/// How many large objects are on storage besides the blobs and parity the vault knows. All of them
/// must be there.
fn every_blob_once(p: &Place, v: &Vault) {
    let c = v.catalog();
    let blobs = c.blobs().unwrap().into_iter().map(|b| b.blob_id);
    let mut known: Vec<String> = blobs.map(|id| blob_name(&id)).collect();
    known.extend(
        c.all_parity()
            .unwrap()
            .iter()
            .map(|r| blob_name(&r.object_id)),
    );
    let large = std::fs::read_dir(p.root().join("drive/LockTight"))
        .unwrap()
        .map(|f| f.unwrap())
        .filter(|f| f.metadata().unwrap().len() == BLOB as u64)
        .map(|f| f.file_name().to_string_lossy().into_owned())
        // A file that was being written when the process was killed is removed a week later.
        .filter(|n| !n.starts_with('.'));
    let ours: Vec<_> = large.filter(|n| known.contains(n)).collect();
    assert_eq!(ours.len(), known.len());
}

/// The next repair after one that was cut off. Afterwards nothing is on storage that the vault
/// does not know, and nothing twice.
async fn repaired(p: &Place, v: &mut Vault, want: &Model) {
    // As the app does it: what waits is published first, then comes the repair.
    if v.pending_work().unwrap().publish_version.is_some() {
        let plan = v.plan_resume().await.unwrap();
        v.execute_resume(plan.token).await.unwrap();
    }
    let plan = v.plan_repair().await.unwrap();
    v.execute_repair(plan).await.unwrap();
    let left = v.pending_work().unwrap();
    assert!(left.is_empty(), "{left:?}");
    let plan = v.plan_gc(None).await.unwrap();
    v.execute_gc(plan).await.unwrap();
    healthy(v, want).await;
    let plan = v.plan_gc(None).await.unwrap();
    assert!(plan.changes.is_empty(), "{:?}", plan.changes);
    every_blob_once(p, v);
    let small = copies::small_files(v, &p.storage()).await;
    assert_eq!(
        (small.settings, small.newest_list, small.others),
        (2, 2, 0),
        "{small:?}"
    );
    // The process can have been killed before it wrote the second one.
    assert!((1..=2).contains(&small.earlier_lists), "{small:?}");
    // The next write of any kind removes what a killed repair left on this Mac.
    v.mkdir("/one more").await.unwrap();
    assert!(p.files("repair").is_empty());
}

/// The process ends in the middle of a repair, without any warning.
#[test]
fn a_killed_repair_ends_well_the_next_time() {
    let (base, model) = block_on(prepare());
    let broken = base.again();
    block_on(async {
        let mut v = damage_two(&broken).await;
        check(&mut v, false).await.unwrap();
    });
    // How long it takes when nothing else runs, and with six at once.
    let from = std::time::Instant::now();
    let p = broken.again();
    block_on(async {
        let mut v = p.open().await;
        let plan = v.plan_repair().await.unwrap();
        v.execute_repair(plan).await.unwrap();
    });
    let mut ms = from.elapsed().as_millis() as u64 * 2;
    let (kills, noted) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let too_few = || noted.load(SeqCst) <= rounds().len() / 6;
    for _ in 0..5 {
        all(&rounds(), |_, rng| {
            let p = broken.again();
            for _ in 0..3 {
                if !killed(&p, "repair", ms, rng) {
                    break;
                }
                kills.fetch_add(1, SeqCst);
                noted.fetch_add(
                    p.dir().join("repair-journal.json").exists() as usize,
                    SeqCst,
                );
            }
            block_on(async {
                let mut v = p.open().await;
                repaired(&p, &mut v, &model).await;
            });
        });
        println!("{kills:?} kills within {ms} ms, {noted:?} of them during the uploads");
        if !too_few() {
            break;
        }
        // Most repairs were over before that. The next kills come sooner.
        ms /= 2;
    }
    assert!(!too_few(), "{kills:?} {noted:?}");
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Work {
    /// New files, and new contents for files that were there.
    Upload,
    Delete,
    /// Of deleted files, with repacking.
    CleanUp,
    Repair,
}

async fn work_on(v: &mut Vault, src: &Path, work: Work) -> locktight_core::Result<()> {
    match work {
        Work::Upload => {
            let plan = v.plan_put(&[src.to_path_buf()], "/")?;
            v.execute_put(plan).await?;
        }
        Work::Delete => {
            let plan = v.plan_rm(&["/Docs/small".into(), "/Docs/one.bin".into()], true)?;
            v.execute_rm(plan).await?;
        }
        Work::CleanUp => {
            let gc = v.plan_gc(Some(0)).await?;
            let repack = v.plan_defrag_after(&gc, 0.9, None)?;
            v.execute_cleanup(gc, Some(repack), 0.9).await?;
        }
        Work::Repair => {
            let plan = v.plan_repair().await?;
            v.execute_repair(plan).await?;
        }
    }
    Ok(())
}

/// The connection ends at any request: before it arrives, or after it did its work and before the
/// answer. The vault then has the files from before or from after the work. Nothing is reported as
/// damaged that is not, the work can be done again, and nothing is left over.
#[test]
fn work_can_be_cut_off_at_any_request() {
    let (base, before) = block_on(prepare());
    let mut rng = StdRng::seed_from_u64(8);
    let mut uploaded = before.clone();
    let src = base.root().join("src2/Docs");
    let new = [
        ("new/a.bin", noise(&mut rng, BLOB + 777)),
        ("new/b.txt", words(&mut rng, 40_000)),
        ("one.bin", noise(&mut rng, BLOB + 5)),
        ("small/3.bin", noise(&mut rng, 5000)),
    ];
    for (name, data) in new {
        let f = src.join(name);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, &data).unwrap();
        uploaded.insert(format!("/Docs/{name}"), data);
    }
    let mut fewer = before.clone();
    fewer.retain(|p, _| !p.starts_with("/Docs/small/") && p != "/Docs/one.bin");
    let emptier = base.again();
    block_on(async { work_on(&mut emptier.open().await, &src, Work::Delete).await }).unwrap();
    let broken = base.again();
    block_on(async {
        let mut v = damage_two(&broken).await;
        check(&mut v, false).await.unwrap();
    });
    let of = |w: Work| match w {
        Work::Upload => (&base, &before, &uploaded),
        Work::Delete => (&base, &before, &fewer),
        Work::CleanUp => (&emptier, &fewer, &fewer),
        Work::Repair => (&broken, &before, &before),
    };
    const MANY: i64 = 1_000_000;
    let run = |p: &Place, w: Work, stop: i64, arrives: bool| {
        let faulty = Arc::new(FaultyBackend::new(p.storage(), 0.0, 1));
        block_on(async {
            let mut v = p.open_with(faulty.clone()).await;
            faulty.set_crash_after(Some(stop));
            faulty.set_last_arrives(arrives);
            let r = work_on(&mut v, &src, w).await;
            assert!(r.is_ok() || stop < MANY, "{r:?}");
        });
        stop - faulty.calls_left()
    };
    let mut cases = Vec::new();
    for w in [Work::Upload, Work::Delete, Work::CleanUp, Work::Repair] {
        let calls = run(&of(w).0.again(), w, MANY, false) as usize;
        println!("{w:?}: {calls} requests");
        // All of them take a minute and a half.
        let step = if std::env::var_os("EVERY_CUT").is_some() {
            1
        } else {
            9
        };
        let from = rng.random_range(0..step);
        cases.extend(
            (from..calls * 2)
                .step_by(step)
                .map(|n| (w, n as i64 / 2, n % 2 == 1)),
        );
    }
    all(&cases, |(w, n, arrives), _| {
        let (from, old, new) = of(*w);
        let p = from.again();
        run(&p, *w, *n, *arrives);
        block_on(async {
            let mut v = p.open().await;
            if *w != Work::Repair {
                let now = contents(&mut v).await;
                assert!(now == *old || now == *new, "neither old nor new");
                let r = check(&mut v, true).await.unwrap();
                assert!(r.is_clean() && r.files_unverified == 0, "{r:?}");
            }
            let left = v.pending_work().unwrap();
            if left.publish_version.is_some() || left.cleanup_objects > 0 {
                let plan = v.plan_resume().await.unwrap();
                v.execute_resume(plan.token).await.unwrap();
            }
            if *w == Work::Repair || contents(&mut v).await != *new {
                work_on(&mut v, &src, *w).await.unwrap();
            }
            repaired(&p, &mut v, new).await;
        });
    });
}
