//! Randomized test of backups.
//!
//! Files on the Mac change at random (new, rewritten, longer, shorter, renamed, moved, deleted),
//! stored files of every kind are damaged or lost, and runs are cut off by a storage that fails from a random
//! point on. What the backup notes on this Mac is damaged too, or set back to an earlier state.
//! After every run the backup is restored with nothing but the key file and compared with what the
//! Mac held. A cut-off run must leave the last version, or the whole new one. What was damaged may
//! be reported as lost in an older version, but never comes back wrong. In every fourth history
//! nothing is damaged: there no run may say so, or move anything to the trash. The storage is a
//! folder, or a fake Google Drive behind the real client.
//!
//! Reproduce a failure with:
//!   CHAOS_SEED=<seed> CHAOS_OPS=<n> cargo test -p locktight-core --test chaos_backup -- --nocapture backup_seed_1
//! and with `drive_seed_1` for one over the fake Google Drive, `full_mac_1` for one in which
//! another program fills this Mac's disk now and then, or `full_storage_1` for the storage's disk.

use locktight_core::backend::RetryPolicy;
use locktight_core::backup::key::BackupKey;
use locktight_core::backup::restore::{Source, VersionSel};
use locktight_core::backup::{Backup, BackupParams, BackupState, InitOptions, backups_dir};
use locktight_core::error::Result;
use locktight_core::home::Home;
use rand::rngs::StdRng;
use rand::{Rng, RngExt, SeedableRng};
use small_disk::{SmallDisk, Tight};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use storage::{End, Kind, Storage};

mod fake;
mod one_key;
mod small_disk;
mod storage;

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

fn copy_dir(from: &Path, to: &Path) {
    let _ = std::fs::remove_dir_all(to);
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let (p, t) = (e.path(), to.join(e.file_name()));
        if p.is_dir() {
            copy_dir(&p, &t);
        } else {
            std::fs::copy(&p, &t).unwrap();
        }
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
    disk: Option<SmallDisk>,
    seed: u64,
    rng: StdRng,
    tmp: tempfile::TempDir,
    home: Home,
    storage: Storage,
    b: Backup,
    key: BackupKey,
    src: PathBuf,
    /// What each version held.
    versions: BTreeMap<u64, Tree>,
    /// What the Mac held in runs that failed: a version may have been made all the same.
    maybe: Vec<Tree>,
    /// The settings, or a version's list, were damaged after the last complete run. Only the next
    /// one mends that.
    settings_hurt: bool,
    list_hurt: bool,
    /// The version whose list arrived with a wrong byte.
    wrong_list: Option<u64>,
    settings_name: String,
    /// The first version made after something stored was damaged or lost. From here on they are
    /// all complete.
    whole_from: u64,
    next: u64,
    restores: u64,
    log: Vec<String>,
    crashes: u32,
    damages: u32,
    /// Damaged or set back on this Mac.
    local: u32,
    saved: bool,
    /// Only the connection fails here, nothing is damaged.
    peace: bool,
    /// Restores that were cut off.
    cut: u32,
}

impl World {
    async fn new(seed: u64, kind: Kind, tight: Tight) -> World {
        let tmp = tempfile::tempdir().unwrap();
        let disk = (tight != Tight::No).then(|| SmallDisk::new(tmp.path(), "small", 400));
        let at = |which: Tight| match &disk {
            Some(d) if tight == which => d.path().to_path_buf(),
            _ => tmp.path().to_path_buf(),
        };
        let home = Home::new(at(Tight::Mac).join("home")).unwrap();
        let storage = Storage::new(kind, &at(Tight::Storage), seed).await;
        // LockTight leaves 1 GiB of such a disk alone, which is more than there is.
        let quiet = &storage.seen.keeps_quiet;
        quiet.store(
            tight == Tight::Storage,
            std::sync::atomic::Ordering::Relaxed,
        );
        let src = tmp.path().join("Documents");
        std::fs::create_dir_all(&src).unwrap();
        // This one always stays: a folder that is suddenly empty is not backed up.
        std::fs::write(src.join(KEEP), b"always here").unwrap();
        let usb = tmp.path().join("usb");
        let (mut b, rep) = Backup::init(
            &home,
            "main",
            storage.spec(),
            storage.open(),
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
        // The first file that a backup makes.
        let settings_name = storage.open().list().await.unwrap()[0].name.clone();
        storage.trouble(true);
        World {
            disk,
            seed,
            rng: StdRng::seed_from_u64(seed),
            tmp,
            home,
            storage,
            b,
            key,
            src,
            versions: BTreeMap::new(),
            maybe: vec![],
            settings_hurt: false,
            list_hurt: false,
            wrong_list: None,
            settings_name,
            whole_from: 0,
            next: 0,
            restores: 0,
            log: Vec::new(),
            crashes: 0,
            damages: 0,
            local: 0,
            saved: false,
            peace: seed.is_multiple_of(4),
            cut: 0,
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

    fn blobs(&self) -> Vec<String> {
        let l = self.storage.files().into_iter();
        l.filter(|(_, n)| *n == BLOB).map(|(id, _)| id).collect()
    }

    /// Damage or lose a stored blob or the list of a version.
    async fn damage(&mut self) {
        let settings = self.settings();
        let files = self.storage.files();
        let lists = self.rng.random_bool(0.4);
        let all: Vec<String> = (files.into_iter())
            .filter(|(id, n)| !settings.contains(id) && n.is_power_of_two())
            .filter(|(_, n)| (*n == BLOB) != lists)
            .map(|(id, _)| id)
            .collect();
        if all.is_empty() {
            return;
        }
        let last = self.there().await.first().copied();
        self.whole_from = self.whole_from.max(last.unwrap_or(0) + 1);
        self.list_hurt |= lists;
        let id = all[self.rng.random_range(0..all.len())].clone();
        self.harm(&id, if lists { "a list" } else { "a blob" });
    }

    fn settings(&self) -> Vec<String> {
        self.storage.named(&self.settings_name)
    }

    /// Without its settings no version can be opened. One whole copy of them is enough.
    async fn damage_settings(&mut self) {
        let mut all = self.settings();
        let mut rng = StdRng::seed_from_u64(self.seed << 32 | self.log.len() as u64);
        if all.len() > 1 && rng.random_bool(0.5) {
            all = vec![all.swap_remove(rng.random_range(0..all.len()))];
        }
        for id in all {
            self.harm(&id, "a settings file");
        }
        self.storage.prompt(true);
        self.settings_hurt = self.open().await.is_err();
        self.storage.prompt(false);
    }

    fn harm(&mut self, id: &str, what: &str) {
        let said = if self.rng.random_bool(0.5) {
            self.storage.remove(id);
            "gone"
        } else {
            let mut d = self.storage.read(id);
            let i = self.rng.random_range(0..d.len());
            d[i] ^= 1;
            self.storage.write(id, d);
            "wrong by one byte"
        };
        self.log.push(format!("DAMAGE: {what} is {said}"));
        self.damages += 1;
    }

    /// The backup as a new Mac sees it.
    async fn open(&self) -> Result<Source> {
        let mut src = Source::open(self.storage.open_elsewhere(), &self.key).await?;
        src.retry = RetryPolicy::fast();
        Ok(src)
    }

    /// Restore a version as a new Mac would, and compare it with what that version held.
    async fn check(&mut self, sel: VersionSel, now: &Tree) -> u64 {
        self.restores += 1;
        let dest = self.tmp.path().join(format!("restore{}", self.restores));
        self.storage.prompt(true);
        let mut src = self.open().await.unwrap();
        // Now and then it is cut off first. The next one into the same folder goes on with it. For
        // a disk that is unplugged, unplugged.rs tries every request.
        let mut rng = StdRng::seed_from_u64(self.seed << 32 | self.restores);
        if self.storage.fake().is_some() && rng.random_bool(0.2) {
            let end = [End::Dead, End::SignedOut][rng.random_range(0..2)];
            self.storage.end_after(rng.random_range(0..60), end);
            let cut = src.restore(sel, &dest, &[], false).await;
            self.storage.back();
            if let Err(e) = cut {
                let there = if dest.exists() { tree(&dest).len() } else { 0 };
                assert!(
                    e.is_out_of_reach(),
                    "{}",
                    self.fail(&format!("{end:?}: {e}"))
                );
                self.log
                    .push(format!("a restore is cut off ({end:?}) with {there} there"));
                self.cut += 1;
            }
            if end == End::SignedOut {
                src = self.open().await.unwrap();
            }
        }
        let rep = src.restore(sel, &dest, &[], false).await;
        self.storage.prompt(false);
        let rep = rep.unwrap_or_else(|e| panic!("{}", self.fail(&format!("{sel:?}: {e}"))));
        let mut got = tree(&dest);
        let _ = std::fs::remove_dir_all(&dest);
        // Everything is below the name of the folder that is backed up.
        got.remove("Documents/");
        let got: Tree = got
            .into_iter()
            .map(|(k, v)| (k.strip_prefix("Documents/").unwrap().to_string(), v))
            .collect();
        let want = match self.versions.get(&rep.version) {
            Some(t) => t.clone(),
            None => (self.maybe.iter().find(|t| **t == got))
                .unwrap_or(now)
                .clone(),
        };
        self.versions.insert(rep.version, want.clone());
        let wrong: Vec<&String> = got
            .iter()
            .filter(|(k, v)| want.get(*k) != Some(v))
            .map(|(k, _)| k)
            .collect();
        let lost: Vec<&String> = want.keys().filter(|k| !got.contains_key(*k)).collect();
        let what = format!("version {} ({sel:?})", rep.version);
        let perfect = rep.version >= self.whole_from;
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

    /// Something happens to the files on this Mac while LockTight does not run. Says if they are
    /// from an earlier time now.
    fn local(&mut self) -> bool {
        let dir = backups_dir(&self.home).join("main");
        let saved = self.tmp.path().join("saved");
        let mut earlier = false;
        match self.rng.random_range(0..10) {
            0..3 => {
                copy_dir(&dir, &saved);
                self.saved = true;
                return false;
            }
            3..5 if self.saved => {
                copy_dir(&saved, &dir);
                self.log.push("LOCAL: set back to an earlier state".into());
                earlier = true;
            }
            n => {
                let files = [
                    &["index.db", "index.copy", "backup.json", "backup.copy"][..],
                    &["index.db", "index.copy"],
                ];
                let files = files[(n == 9) as usize];
                let hurt: Vec<&str> = match n {
                    9 => files.to_vec(),
                    _ => vec![files[self.rng.random_range(0..files.len())]],
                };
                // Runs renew the two copies of the settings, if there is room for that.
                let bytes = |f: &str| std::fs::read(dir.join(f)).ok();
                if hurt[0].starts_with("backup.") && bytes("backup.json") != bytes("backup.copy") {
                    return false;
                }
                for f in &hurt {
                    self.hurt(&dir.join(f));
                }
                if hurt.contains(&"index.db") {
                    for x in ["index.db-wal", "index.db-shm"] {
                        let _ = std::fs::remove_file(dir.join(x));
                    }
                }
                self.log.push(format!("LOCAL: {hurt:?} damaged"));
            }
        }
        self.local += 1;
        self.reopen();
        earlier
    }

    fn hurt(&mut self, p: &Path) {
        // Before the first run there is no second copy of the record.
        let Ok(mut d) = std::fs::read(p) else { return };
        match self.rng.random_range(0..4) {
            0 => return std::fs::remove_file(p).unwrap(),
            1 => d.truncate(d.len() / 2),
            2 => {
                let i = self.rng.random_range(0..d.len());
                d[i] ^= 1 << self.rng.random_range(0..8);
            }
            _ => {
                let i = self.rng.random_range(0..d.len());
                let end = (i + 4096).min(d.len());
                d[i..end].fill(0);
            }
        }
        std::fs::write(p, d).unwrap();
    }

    /// Every version that is on the storage, the newest first, and whether it can be opened.
    async fn versions_there(&self) -> Vec<(u64, bool)> {
        self.storage.prompt(true);
        let src = self.open().await;
        let src = src.unwrap_or_else(|e| panic!("{}", self.fail(&format!("does not open: {e}"))));
        let all = src.versions().await.into_iter();
        self.storage.prompt(false);
        all.map(|v| (v.version, v.problem.is_none())).collect()
    }

    /// The newest version cannot be opened. Nothing is restored in its place unasked. The answer
    /// names the one before it, and that one can be restored.
    async fn latest_is_refused(&mut self, older: u64, now: &Tree) {
        let dest = self.tmp.path().join("refused");
        self.storage.prompt(true);
        let src = self.open().await.unwrap();
        let r = src.restore(VersionSel::Latest, &dest, &[], false).await;
        self.storage.prompt(false);
        let said = r.err().map_or("restored".into(), |e| e.to_string());
        let named = format!(
            "Nothing was restored. Older versions that can be asked for by number: {older} ("
        );
        let nothing = !dest.exists() || tree(&dest).is_empty();
        assert!(said.contains(&named) && nothing, "{}", self.fail(&said));
        self.check(VersionSel::Number(older), now).await;
    }

    /// The ones that can be opened.
    async fn there(&self) -> Vec<u64> {
        let all = self.versions_there().await.into_iter();
        all.filter(|v| v.1).map(|v| v.0).collect()
    }

    /// The versions on this Mac's record.
    fn known(&self) -> Vec<u64> {
        let status = self.b.status().unwrap();
        status.versions.iter().map(|v| v.version).collect()
    }

    /// The backup is set back, so what later runs have made is unknown to it. It stays.
    async fn kept(&mut self, before: &[u64], now: &Tree) {
        let there = self.there().await;
        for n in before {
            assert!(
                there.contains(n),
                "{}",
                self.fail(&format!("version {n} is gone, {there:?} are there"))
            );
            self.check(VersionSel::Number(*n), now).await;
        }
    }

    /// Versions that this Mac does not know stay for a month. That is over now.
    fn month_later(&mut self) {
        let f = backups_dir(&self.home).join("main/backup.json");
        let mut state: BackupState = locktight_core::home::load(&f).unwrap();
        for seen in state.unknown.values_mut() {
            *seen -= 31 * 86_400;
        }
        for f in ["backup.json", "backup.copy"] {
            let f = backups_dir(&self.home).join("main").join(f);
            locktight_core::home::save(&f, &state).unwrap();
        }
        self.reopen();
    }

    /// A new process.
    fn reopen(&mut self) {
        self.b = Backup::open(&self.home, "main", self.storage.open(), params())
            .unwrap_or_else(|e| panic!("{}", self.fail(&format!("does not open: {e:?}"))));
    }
}

async fn run_chaos(seed: u64, rounds: usize, kind: Kind, tight: Tight) {
    let mut w = World::new(seed, kind, tight).await;
    for _ in 0..4 {
        w.edit();
    }
    for round in 0..rounds {
        for _ in 0..w.rng.random_range(0..6) {
            w.edit();
        }
        // Without the settings the test cannot tell what is there.
        if !w.peace && !w.settings_hurt && w.rng.random_bool(0.2) {
            w.damage().await;
        }
        let now = tree(&w.src);
        // What later runs than the last one that this Mac knows have made.
        let mut newer = vec![];
        if !w.peace && !w.settings_hurt && w.rng.random_bool(0.25) && w.local() {
            let last = w.b.status().unwrap().versions.first().map(|v| v.version);
            newer = w.there().await;
            newer.retain(|n| Some(*n) > last);
        }
        if w.rng.random_bool(0.1)
            && let Some(what) = w.storage.owner(w.next)
        {
            w.log.push(what);
        }
        if !w.peace && w.rng.random_bool(0.08) {
            w.damage_settings().await;
        }
        let crash = w.rng.random_bool(0.35);
        let mut how = None;
        if crash {
            let n = w.rng.random_range(0..70);
            // One call is several requests on Google Drive.
            let n = if kind == Kind::Drive { n * 2 } else { n };
            let end = [End::Dead, End::Dead, End::SignedOut, End::Full][w.rng.random_range(0..4)];
            w.storage.end_after(n, end);
            how = Some(end);
        }
        // Another program leaves 4 KiB to 8 MiB.
        let left = (w.disk.is_some() && w.rng.random_bool(0.5))
            .then(|| 1u64 << w.rng.random_range(12..24));
        if let (Some(d), Some(left)) = (&w.disk, left) {
            d.fill(left);
        }
        let (late, garbled) = (w.storage.late_lists(), w.storage.garbled());
        let r = w.b.run().await;
        let late = w.storage.late_lists() > late;
        w.storage.back();
        if let Some(d) = &w.disk {
            d.make_room();
        }
        if how == Some(End::SignedOut) {
            // A new sign-in is for a new process. This one knows that Google refused the old.
            w.reopen();
        }
        w.log.push(format!(
            "#{round} run{}{}: {}",
            how.map_or(String::new(), |h| format!(" [storage fails: {h:?}]")),
            left.map_or(String::new(), |l| format!(" [{} KiB left]", l >> 10)),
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
                if w.peace {
                    let calm = rep.damaged_blobs.is_empty() && w.storage.trashed() == 0;
                    let told = format!("{:?}", rep.warnings);
                    assert!(
                        calm && (crash || left.is_some() || rep.warnings.is_empty()),
                        "{}",
                        w.fail(&format!("a false alarm: {told}, {:?}", rep.damaged_blobs))
                    );
                }
                w.versions.insert(rep.version, now.clone());
                (w.settings_hurt, w.list_hurt) = (false, false);
                let v = w.check(VersionSel::Latest, &now).await;
                assert_eq!(v, rep.version, "{}", w.fail("not the newest version"));
                let there = w.versions_there().await;
                let known = w.known();
                match there.get(1) {
                    Some((_, true)) => {
                        w.check(VersionSel::Previous, &now).await;
                    }
                    // This Mac can write a list again only for a version that it knows.
                    Some((n, false)) => {
                        assert!(!known.contains(n), "{}", w.fail(&format!("{n} is damaged")))
                    }
                    None => {}
                }
                w.kept(&newer, &now).await;
                if !crash && left.is_none() {
                    // A lost blob stays on the list while an older version needs it.
                    // One that is not on the list may be part of a version that this Mac does not
                    // know. Or a run that failed left it, and Google's list was late: the next run
                    // removes it.
                    let status = w.b.status().unwrap();
                    let versions = there;
                    let (kept, there) = (status.blobs, w.blobs().len());
                    let unknown = w
                        .versions_there()
                        .await
                        .iter()
                        .any(|v| !known.contains(&v.0));
                    let hurt = known.iter().any(|v| *v < w.whole_from);
                    assert!(
                        there == kept
                            || (there < kept && hurt)
                            || (there > kept && (unknown || late)),
                        "{}",
                        w.fail(&format!(
                            "{there} blobs there, {kept} on the list; versions {versions:?}, known {known:?}"
                        ))
                    );
                }
            }
            Err(e) => {
                let full = e.is_disk_full() || matches!(e, locktight_core::Error::NoRoom(_));
                assert!(
                    crash || (left.is_some() && full),
                    "{}",
                    w.fail(&format!("a run failed by itself: {e} ({e:?})"))
                );
                w.crashes += 1;
                // With room again, the same process can go on.
                if crash || w.rng.random_bool(0.5) {
                    w.reopen();
                }
                // The new version may have arrived before the storage failed.
                w.maybe.push(now.clone());
                if !w.versions.is_empty() && !w.settings_hurt && !w.list_hurt {
                    let there = w.versions_there().await;
                    match there[..] {
                        // The new list got a wrong byte on its way, and the storage failed before
                        // LockTight could send it again. The next run that ends well does.
                        [(n, false), (older, true), ..]
                            if w.wrong_list == Some(n) || w.storage.garbled() > garbled =>
                        {
                            w.wrong_list = Some(n);
                            w.log
                                .push(format!("the list of version {n} arrived damaged"));
                            w.latest_is_refused(older, &now).await;
                        }
                        _ => {
                            w.check(VersionSel::Latest, &now).await;
                        }
                    }
                }
            }
        }
        if w.rng.random_bool(0.1) {
            w.reopen();
        }
    }
    w.storage.trouble(false);
    // The first good run notes the versions that this Mac does not know. Two good runs after they
    // are too old, nothing damaged is in use any more.
    for i in 0..3 {
        if i == 1 {
            w.month_later();
        }
        w.edit();
        let now = tree(&w.src);
        let rep = w.b.run().await.unwrap();
        w.versions.insert(rep.version, now.clone());
        assert!(rep.version >= w.whole_from);
        w.check(VersionSel::Latest, &now).await;
    }
    let now = tree(&w.src);
    w.check(VersionSel::Previous, &now).await;
    assert_eq!(w.there().await.len(), 2, "{}", w.fail("only two versions"));
    assert_eq!(w.blobs().len(), w.b.status().unwrap().blobs);
    eprintln!(
        "backup chaos seed {seed}: {rounds} rounds, {} versions, {} crashes, {} times damaged, {} times on this Mac, {} restores, {} of them cut off, {}; one content per key in {}",
        w.versions.len(),
        w.crashes,
        w.damages,
        w.local,
        w.restores,
        w.cut,
        w.storage.failures(),
        w.storage.seen.assert_one_content_per_key()
    );
}

fn rounds() -> usize {
    std::env::var("CHAOS_OPS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(25)
}

macro_rules! seeds {
    ($kind:expr, $first:ident $(, $name:ident: $seed:expr)*) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn $first() {
            let seed = std::env::var("CHAOS_SEED").map_or(1, |s| s.parse().unwrap());
            run_chaos(seed, rounds(), $kind, Tight::No).await;
        }
        $(
            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn $name() {
                if std::env::var_os("CHAOS_SEED").is_none() {
                    run_chaos($seed, rounds(), $kind, Tight::No).await;
                }
            }
        )*
    };
}

seeds!(Kind::Folder, backup_seed_1, backup_seed_2: 2, backup_seed_3: 3, backup_seed_4: 4);
seeds!(Kind::Drive, drive_seed_1, drive_seed_2: 2, drive_seed_3: 3);

/// Another program fills a disk now and then: this Mac's own, or the one that holds the backup.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_mac_1() {
    let seed = std::env::var("CHAOS_SEED").map_or(1, |s| s.parse().unwrap());
    run_chaos(seed, rounds(), Kind::Folder, Tight::Mac).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_storage_1() {
    let seed = std::env::var("CHAOS_SEED").map_or(1, |s| s.parse().unwrap());
    run_chaos(seed, rounds(), Kind::Folder, Tight::Storage).await;
}
