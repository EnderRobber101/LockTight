//! Randomized test of backups.
//!
//! Files on the Mac change at random (new, rewritten, longer, shorter, renamed, moved, deleted),
//! stored files are damaged or lost, and runs are cut off by a storage that fails from a random
//! point on. After every run the backup is restored with nothing but the key file and compared
//! with what the Mac held. A cut-off run must leave the last version, or the whole new one. What
//! was damaged may be reported as lost in an older version, but never comes back wrong.
//!
//! Reproduce a failure with:
//!   CHAOS_SEED=<seed> CHAOS_OPS=<n> cargo test -p locktight-core --test chaos_backup -- --nocapture

use locktight_core::backend::faulty::FaultyBackend;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::backup::key::BackupKey;
use locktight_core::backup::restore::{Source, VersionSel};
use locktight_core::backup::{Backup, BackupParams, InitOptions};
use locktight_core::home::Home;
use rand::rngs::StdRng;
use rand::{Rng, RngExt, SeedableRng};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

mod one_key;

/// Relative path (folders end with "/") -> contents.
type Tree = BTreeMap<String, Vec<u8>>;

const BLOB: u64 = 2 * 1024 * 1024;
const KEEP: &str = "keep.txt";

fn params() -> BackupParams {
    BackupParams {
        blob_size: BLOB,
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

fn tree(dir: &Path) -> Tree {
    fn walk(base: &Path, d: &Path, out: &mut Tree) {
        for e in std::fs::read_dir(d).unwrap().flatten() {
            let p = e.path();
            let rel = p.strip_prefix(base).unwrap().to_str().unwrap().to_string();
            if p.is_dir() {
                out.insert(format!("{rel}/"), vec![]);
                walk(base, &p, out);
            } else {
                out.insert(rel, std::fs::read(&p).unwrap());
            }
        }
    }
    let mut out = Tree::new();
    walk(dir, dir, &mut out);
    out
}

struct World {
    seed: u64,
    rng: StdRng,
    tmp: tempfile::TempDir,
    home: Home,
    faulty: Arc<FaultyBackend>,
    backend: DynBackend,
    seen: Arc<one_key::Seen>,
    b: Backup,
    key: BackupKey,
    src: PathBuf,
    /// What each version held.
    versions: BTreeMap<u64, Tree>,
    /// Good runs since something stored was damaged or lost. With two of them, both kept versions
    /// were made after it.
    good_runs: u32,
    next: u64,
    restores: u64,
    log: Vec<String>,
    crashes: u32,
    damages: u32,
}

impl World {
    async fn new(seed: u64) -> World {
        let tmp = tempfile::tempdir().unwrap();
        let home = Home::new(tmp.path().join("home")).unwrap();
        let drive = tmp.path().join("drive");
        let faulty = Arc::new(FaultyBackend::new(
            Arc::new(LocalBackend::new(&drive)),
            0.0,
            seed | 1,
        ));
        let (backend, seen) = one_key::Watch::over(faulty.clone());
        let src = tmp.path().join("Documents");
        std::fs::create_dir_all(&src).unwrap();
        // This one always stays: a folder that is suddenly empty is not backed up.
        std::fs::write(src.join(KEEP), b"always here").unwrap();
        let usb = tmp.path().join("usb");
        let (mut b, rep) = Backup::init(
            &home,
            "main",
            BackendSpec::Local { path: drive },
            backend.clone(),
            InitOptions {
                folders: vec![src.clone()],
                excludes: None,
                existing_key: None,
                key_dir: Some(usb),
                passphrase: None,
                allow_synced: false,
                params: params(),
            },
        )
        .await
        .unwrap();
        let text = std::fs::read_to_string(rep.key_file.unwrap()).unwrap();
        let key = BackupKey::parse(&text, None).unwrap();
        b.verify_key(&key, None).unwrap();
        faulty.set_transient_rate(0.03);
        World {
            seed,
            rng: StdRng::seed_from_u64(seed),
            tmp,
            home,
            faulty,
            backend,
            seen,
            b,
            key,
            src,
            versions: BTreeMap::new(),
            good_runs: 2,
            next: 0,
            restores: 0,
            log: Vec::new(),
            crashes: 0,
            damages: 0,
        }
    }

    fn fail(&self, msg: &str) -> String {
        let last: Vec<&str> = self.log.iter().rev().take(14).map(|s| s.as_str()).collect();
        let last: Vec<&str> = last.into_iter().rev().collect();
        format!(
            "{msg}\nseed {}: reproduce with CHAOS_SEED\nlast steps:\n  {}",
            self.seed,
            last.join("\n  ")
        )
    }

    fn some(&mut self, dirs: bool) -> Option<PathBuf> {
        let t: Vec<String> = tree(&self.src)
            .into_keys()
            .filter(|k| k.ends_with('/') == dirs && k != KEEP)
            .collect();
        (!t.is_empty()).then(|| {
            let i = self.rng.random_range(0..t.len());
            self.src.join(t[i].trim_end_matches('/'))
        })
    }

    fn data(&mut self) -> Vec<u8> {
        let n = match self.rng.random_range(0..10) {
            0 => 0,
            1..7 => self.rng.random_range(1..60_000),
            7..9 => self.rng.random_range(60_000..700_000),
            _ => self.rng.random_range(700_000..3_000_000),
        };
        let mut v = vec![0u8; n];
        if self.rng.random_bool(0.5) {
            self.rng.fill_bytes(&mut v);
        } else {
            let w = format!("line {} of the text\n", self.rng.random_range(0..99u32));
            v = w.bytes().cycle().take(n).collect();
        }
        v
    }

    fn new_path(&mut self) -> PathBuf {
        self.next += 1;
        let dir = match self.some(true) {
            Some(d) if self.rng.random_bool(0.6) => d,
            _ if self.rng.random_bool(0.4) => self.src.join(format!("d{}", self.next)),
            _ => self.src.clone(),
        };
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(format!("f{}", self.next))
    }

    fn edit(&mut self) {
        let which = self.rng.random_range(0..100);
        let file = self.some(false);
        let said = match (which, file) {
            (40..55, Some(f)) => {
                let d = self.data();
                std::fs::write(&f, d).unwrap();
                format!("rewrite {}", f.display())
            }
            (55..65, Some(f)) => {
                // The same size, other bytes.
                let mut d = std::fs::read(&f).unwrap();
                if !d.is_empty() {
                    let i = self.rng.random_range(0..d.len());
                    d[i] ^= 0x5a;
                }
                std::fs::write(&f, d).unwrap();
                format!("change one byte of {}", f.display())
            }
            (65..72, Some(f)) => {
                let mut d = std::fs::read(&f).unwrap();
                let more = self.data();
                if self.rng.random_bool(0.5) {
                    d.extend(more);
                } else {
                    d.truncate(d.len() / 2);
                }
                std::fs::write(&f, d).unwrap();
                format!("make {} longer or shorter", f.display())
            }
            (72..82, Some(f)) => {
                std::fs::remove_file(&f).unwrap();
                format!("delete {}", f.display())
            }
            (82..90, Some(f)) => {
                let to = self.new_path();
                std::fs::rename(&f, &to).unwrap();
                format!("move {} to {}", f.display(), to.display())
            }
            (90..94, Some(f)) => {
                let to = self.new_path();
                std::fs::copy(&f, &to).unwrap();
                format!("copy {} to {}", f.display(), to.display())
            }
            (94..97, _) => match self.some(true) {
                Some(d) => {
                    self.next += 1;
                    let to = self.src.join(format!("moved{}", self.next));
                    std::fs::rename(&d, &to).unwrap();
                    format!("rename folder {}", d.display())
                }
                None => return,
            },
            (97.., _) => match self.some(true) {
                Some(d) => {
                    std::fs::remove_dir_all(&d).unwrap();
                    format!("delete folder {}", d.display())
                }
                None => return,
            },
            _ => {
                let p = self.new_path();
                let d = self.data();
                let n = d.len();
                std::fs::write(&p, d).unwrap();
                format!("new {} ({n} bytes)", p.display())
            }
        };
        let base = format!("{}/", self.src.display());
        self.log.push(said.replace(&base, ""));
    }

    fn blobs(&self) -> Vec<PathBuf> {
        let d = self.tmp.path().join("drive/LockTight");
        let mut v: Vec<PathBuf> = std::fs::read_dir(d)
            .unwrap()
            .flatten()
            .filter(|e| e.metadata().is_ok_and(|m| m.is_file() && m.len() == BLOB))
            .map(|e| e.path())
            .collect();
        v.sort();
        v
    }

    fn damage(&mut self) {
        let blobs = self.blobs();
        if blobs.is_empty() {
            return;
        }
        let p = &blobs[self.rng.random_range(0..blobs.len())];
        if self.rng.random_bool(0.5) {
            std::fs::remove_file(p).unwrap();
            self.log.push("DAMAGE: a blob is gone".into());
        } else {
            let mut d = std::fs::read(p).unwrap();
            let i = self.rng.random_range(0..d.len());
            d[i] ^= 1;
            std::fs::write(p, d).unwrap();
            self.log.push("DAMAGE: a byte of a blob is wrong".into());
        }
        self.good_runs = 0;
        self.damages += 1;
    }

    /// Restore a version as a new Mac would, and compare it with what that version held.
    async fn check(&mut self, sel: VersionSel, now: &Tree, perfect: bool) -> u64 {
        self.restores += 1;
        let dest = self.tmp.path().join(format!("restore{}", self.restores));
        let src = Source::open(self.backend.clone(), &self.key).await.unwrap();
        let rep = src.restore(sel, &dest, &[], false).await.unwrap();
        let mut got = tree(&dest);
        let _ = std::fs::remove_dir_all(&dest);
        // Everything is below the name of the folder that is backed up.
        got.remove("Documents/");
        let got: Tree = got
            .into_iter()
            .map(|(k, v)| (k.strip_prefix("Documents/").unwrap().to_string(), v))
            .collect();
        let want = self.versions.get(&rep.version).unwrap_or(now);
        let wrong: Vec<&String> = got
            .iter()
            .filter(|(k, v)| want.get(*k) != Some(v))
            .map(|(k, _)| k)
            .collect();
        let lost: Vec<&String> = want.keys().filter(|k| !got.contains_key(*k)).collect();
        let what = format!("version {} ({sel:?})", rep.version);
        assert!(
            wrong.is_empty(),
            "{}",
            self.fail(&format!("{what} has wrong {wrong:?}"))
        );
        if perfect {
            assert!(
                lost.is_empty() && rep.problems.is_empty(),
                "{}",
                self.fail(&format!("{what} lost {lost:?}; {:?}", rep.problems))
            );
        } else {
            // Whatever is missing is said, by name.
            for l in lost {
                assert!(
                    rep.problems
                        .iter()
                        .any(|p| p.contains(l.trim_end_matches('/'))),
                    "{}",
                    self.fail(&format!(
                        "{what} lost {l} without a word: {:?}",
                        rep.problems
                    ))
                );
            }
        }
        rep.version
    }

    /// A new process.
    fn reopen(&mut self) {
        self.b = Backup::open(&self.home, "main", self.backend.clone(), params()).unwrap();
    }
}

async fn run_chaos(seed: u64, rounds: usize) {
    let mut w = World::new(seed).await;
    for _ in 0..4 {
        w.edit();
    }
    for round in 0..rounds {
        for _ in 0..w.rng.random_range(0..6) {
            w.edit();
        }
        let harm = w.rng.random_bool(0.2);
        if harm {
            w.damage();
        }
        let now = tree(&w.src);
        let crash = w.rng.random_bool(0.35);
        if crash {
            let n = w.rng.random_range(0..70);
            w.faulty.set_crash_after(Some(n));
        }
        let r = w.b.run().await;
        w.faulty.set_crash_after(None);
        w.log.push(format!(
            "#{round} run{}: {}",
            if crash { " [storage fails]" } else { "" },
            match &r {
                Ok(r) => format!(
                    "version {}, {} uploaded, {} damaged, {} deleted",
                    r.version,
                    r.files_uploaded,
                    r.damaged_blobs.len(),
                    r.blobs_deleted
                ),
                Err(e) => format!("failed: {e}"),
            }
        ));
        match r {
            Ok(rep) => {
                assert!(
                    rep.unfixable.is_empty(),
                    "{}",
                    w.fail("the Mac has every file")
                );
                assert!(rep.unread.is_empty(), "{:?}", rep.unread);
                w.versions.insert(rep.version, now.clone());
                w.good_runs += 1;
                let v = w.check(VersionSel::Latest, &now, true).await;
                assert_eq!(v, rep.version, "{}", w.fail("not the newest version"));
                if w.versions.len() > 1 {
                    let perfect = w.good_runs >= 2;
                    w.check(VersionSel::Previous, &now, perfect).await;
                }
                if !crash {
                    // A lost blob stays on the list while an older version needs it.
                    let (kept, there) = (w.b.status().unwrap().blobs, w.blobs().len());
                    assert!(
                        there == kept || (there < kept && w.good_runs < 2),
                        "{}",
                        w.fail(&format!("{there} blobs there, {kept} on the list"))
                    );
                }
            }
            Err(e) => {
                assert!(crash, "{}", w.fail(&format!("a run failed by itself: {e}")));
                w.crashes += 1;
                w.reopen();
                if !w.versions.is_empty() {
                    let perfect = w.good_runs >= 2;
                    let v = w.check(VersionSel::Latest, &now, perfect).await;
                    // The new version may have arrived before the storage failed.
                    w.versions.entry(v).or_insert(now);
                }
            }
        }
        if w.rng.random_bool(0.1) {
            w.reopen();
        }
    }
    w.faulty.set_transient_rate(0.0);
    // Two good runs later nothing damaged is in use any more.
    for _ in 0..2 {
        w.edit();
        let now = tree(&w.src);
        let rep = w.b.run().await.unwrap();
        w.versions.insert(rep.version, now.clone());
        w.check(VersionSel::Latest, &now, true).await;
    }
    let now = tree(&w.src);
    w.check(VersionSel::Previous, &now, true).await;
    assert_eq!(w.blobs().len(), w.b.status().unwrap().blobs);
    eprintln!(
        "backup chaos seed {seed}: {rounds} rounds, {} versions, {} crashes, {} times damaged, {} restores; one content per key in {}",
        w.versions.len(),
        w.crashes,
        w.damages,
        w.restores,
        w.seen.assert_one_content_per_key()
    );
}

fn rounds() -> usize {
    std::env::var("CHAOS_OPS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(25)
}

macro_rules! seeds {
    ($($name:ident: $seed:expr),*) => {$(
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn $name() {
            match std::env::var("CHAOS_SEED") {
                Ok(s) if stringify!($name) == "backup_seed_1" => {
                    run_chaos(s.parse().unwrap(), rounds()).await
                }
                Ok(_) => {}
                Err(_) => run_chaos($seed, rounds()).await,
            }
        }
    )*};
}

seeds!(backup_seed_1: 1, backup_seed_2: 2, backup_seed_3: 3, backup_seed_4: 4);
