//! Randomized chaos test.
//!
//! Random operations (add, overwrite, delete, undelete, move, GC, defrag, reopen) run against a
//! fault-injecting mock Drive. A model of the expected vault contents is checked bit-for-bit
//! after every step. Simulated crashes (every backend call failing from a random point on) must
//! leave the vault in exactly the before- or the after-state, never anything in between, and the
//! next operation must recover cleanly. Now and then stored objects are lost or damaged, as many
//! as the parity can rebuild, and a repair (cut off too, at times) must bring them back. So are the
//! settings and the newest file list, in one copy or in all of them. At the end, GC must leave no
//! orphaned blobs and a fresh Mac must recover everything from the 24 words alone.
//!
//! Reproduce a failure with:
//!   CHAOS_SEED=<seed> CHAOS_OPS=<n> cargo test -p locktight-core --test chaos -- --nocapture chaos_seed_1
//! and with `drive_seed_1` for one over the fake Google Drive, `full_mac_1` for one in which
//! another program fills this Mac's disk now and then, or `full_storage_1` for the storage's disk.

use locktight_core::backend::RetryPolicy;
use locktight_core::catalog::{BlobState, NodeType, ROOT_ID};
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::names::config_name;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_core::writer::{CatalogRecovery, UnlockWith};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use sha2::{Digest, Sha256};
use small_disk::{SmallDisk, Tight};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;
use storage::{End, Kind, Storage};

mod fake;
mod one_key;
mod small_disk;
mod storage;

/// Vault path of every live regular file -> expected content.
type Model = BTreeMap<String, Vec<u8>>;

const PW: &[u8] = b"chaos passphrase";

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        upload_chunk: 256 * 1024,
        slice_size: 256 * 1024,
        upload_concurrency: 3,
        download_concurrency: 4,
        ..Default::default()
    }
}

fn sum(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn under(path: &str, prefix: &str) -> bool {
    path == prefix || path.starts_with(&format!("{prefix}/"))
}

fn parent(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &path[..i],
    }
}

/// All regular files below `root`, keyed by `/`-joined path relative to it.
fn walk_files(root: &Path, rel: &str, out: &mut Model) {
    let Ok(rd) = std::fs::read_dir(root) else {
        return;
    };
    for e in rd {
        let e = e.unwrap();
        let name = e.file_name().into_string().unwrap();
        let p = e.path();
        let r = format!("{rel}/{name}");
        let ft = std::fs::symlink_metadata(&p).unwrap().file_type();
        if ft.is_dir() {
            walk_files(&p, &r, out);
        } else if ft.is_file() {
            out.insert(r, std::fs::read(&p).unwrap());
        }
    }
}

struct World {
    disk: Option<SmallDisk>,
    seed: u64,
    rng: StdRng,
    tmp: PathBuf,
    home: Home,
    id: [u8; 16],
    storage: Storage,
    words: String,
    vault: Option<Vault>,
    /// Local working tree: `src/<path>` mirrors the vault path `/<path>` we intend to upload.
    src: PathBuf,
    model: Model,
    /// Undo stack of `rm` batches: (vault path removed, files it took with it).
    deleted: Vec<(String, Model)>,
    counter: u64,
    may_have_orphans: bool,
    log: Vec<String>,
    crashes: u32,
    repairs: u32,
    /// How often the settings or the newest file list were harmed.
    harms: u32,
    /// Uploads that could not see that no copy of the settings was good.
    hidden: u32,
    /// How often that happened while an upload was unfinished.
    unfinished: u32,
    /// Since the last repair.
    harmed: bool,
    /// What harm left behind. A copy of a small file is good if it is none of these.
    spoiled: HashSet<String>,
    crash_before: u32,
    crash_after: u32,
    // Bookkeeping applied only once we know whether the op took effect.
    pending_undo: Option<(String, Model)>,
    pending_undelete: bool,
    pending_mv: Option<(String, String)>,
}

impl World {
    async fn new(seed: u64, tmp: &Path, kind: Kind, tight: Tight) -> World {
        let disk = (tight != Tight::No).then(|| SmallDisk::new(tmp, "small", 400));
        let at = |which: Tight| match &disk {
            Some(d) if tight == which => d.path().to_path_buf(),
            _ => tmp.to_path_buf(),
        };
        let home = Home::new(at(Tight::Mac).join("home")).unwrap();
        let id = new_vault_id();
        let storage = Storage::new(kind, &at(Tight::Storage), seed).await;
        // LockTight leaves 1 GiB of such a disk alone, which is more than there is.
        storage.seen.keeps_quiet.store(
            tight == Tight::Storage,
            std::sync::atomic::Ordering::Relaxed,
        );
        let (mut vault, words) = Vault::create(
            &home,
            storage.spec(),
            storage.open(),
            id,
            PW,
            Geometry::new(1024 * 1024).unwrap(),
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap();
        vault.confirm_recovery_kit(&words.to_words()).await.unwrap();
        // Narrow stripes in most runs so stripes fill, close and roll over often.
        let (k, m) = match seed % 4 {
            0 => (3, 2),
            1 => (4, 1),
            2 => (40, 2),
            _ => (3, 1),
        };
        let mut vault = vault;
        vault.set_parity(k, m).await.unwrap();
        storage.trouble(true);
        let src = tmp.join("src");
        std::fs::create_dir_all(&src).unwrap();
        World {
            disk,
            seed,
            rng: StdRng::seed_from_u64(seed),
            tmp: tmp.to_path_buf(),
            home,
            id,
            storage,
            words: words.to_words().to_string(),
            vault: Some(vault),
            src,
            model: Model::new(),
            deleted: vec![],
            counter: 0,
            may_have_orphans: false,
            log: vec![],
            crashes: 0,
            repairs: 0,
            harms: 0,
            hidden: 0,
            unfinished: 0,
            harmed: false,
            spoiled: HashSet::new(),
            crash_before: 0,
            crash_after: 0,
            pending_undo: None,
            pending_undelete: false,
            pending_mv: None,
        }
    }

    fn v(&mut self) -> &mut Vault {
        self.vault.as_mut().unwrap()
    }

    fn next(&mut self, prefix: &str) -> String {
        self.counter += 1;
        format!("{prefix}{}", self.counter)
    }

    fn src_path(&self, vault_path: &str) -> PathBuf {
        self.src.join(vault_path.trim_start_matches('/'))
    }

    fn content(&mut self) -> Vec<u8> {
        let roll = self.rng.random_range(0..100);
        let len = match roll {
            0..5 => 0,
            5..60 => self.rng.random_range(1..20_000),
            60..88 => self.rng.random_range(20_000..300_000),
            _ => self.rng.random_range(800_000..2_600_000),
        };
        if self.rng.random_bool(0.5) {
            // Compressible: repeated text with a random twist.
            let word = format!(
                "line {} of chaos seed {} ",
                self.rng.random_range(0..1000),
                self.seed
            );
            word.as_bytes().iter().copied().cycle().take(len).collect()
        } else {
            let mut b = vec![0u8; len];
            self.rng.fill(&mut b[..]);
            b
        }
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> Option<&'a T> {
        if items.is_empty() {
            None
        } else {
            Some(&items[self.rng.random_range(0..items.len())])
        }
    }

    /// Model after uploading `src/<top>`: every local file there replaces the vault copy.
    fn model_after_put(&self, top: &str) -> Model {
        let mut m = self.model.clone();
        let mut local = Model::new();
        let p = self.src_path(top);
        if p.is_file() {
            local.insert(top.to_string(), std::fs::read(&p).unwrap());
        } else {
            walk_files(&p, top, &mut local);
        }
        m.extend(local);
        m
    }

    async fn put_top(&mut self, top: &str) -> locktight_core::Result<Model> {
        let after = self.model_after_put(top);
        let src = self.src_path(top);
        let dest = parent(top).to_string();
        let v = self.v();
        let plan = v.plan_put(&[src], &dest)?;
        v.execute_put(plan).await?;
        Ok(after)
    }

    // ------------------------------------------------------------------------------ operations

    /// Returns (description, expected model if the op succeeds, the op's result).
    async fn op_put_new(&mut self) -> (String, Option<Model>, locktight_core::Result<()>) {
        let tops: Vec<String> = self.top_dirs();
        let top = match self.rng.random_bool(0.6) {
            true => self.pick(&tops).cloned(),
            false => None,
        }
        .unwrap_or_else(|| format!("/{}", self.next("t")));
        let n = self.rng.random_range(1..10);
        let mut dirs = vec![top.clone()];
        for _ in 0..n {
            let d = if self.rng.random_bool(0.3) {
                let base = self.pick(&dirs).unwrap().clone();
                let nd = format!("{base}/{}", self.next("d"));
                dirs.push(nd.clone());
                nd
            } else {
                self.pick(&dirs).unwrap().clone()
            };
            let f = format!(
                "{d}/{}.{}",
                self.next("f"),
                ["txt", "bin", "jpg", "log"][self.rng.random_range(0..4)]
            );
            let data = self.content();
            let p = self.src_path(&f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, &data).unwrap();
        }
        let r = self.put_top(&top).await;
        let desc = format!("put {n} new files into {top}");
        match r {
            Ok(m) => (desc, Some(m), Ok(())),
            Err(e) => {
                let m = self.model_after_put(&top);
                (desc, Some(m), Err(e))
            }
        }
    }

    async fn op_modify(&mut self) -> (String, Option<Model>, locktight_core::Result<()>) {
        let files: Vec<String> = self.model.keys().cloned().collect();
        let Some(f) = self.pick(&files).cloned() else {
            return self.op_put_new().await;
        };
        let top = format!("/{}", f.trim_start_matches('/').split('/').next().unwrap());
        let k = self.rng.random_range(1..4);
        for _ in 0..k {
            let target = if self.rng.random_bool(0.7) {
                f.clone()
            } else {
                self.pick(&files).cloned().unwrap()
            };
            if !under(&target, &top) {
                continue;
            }
            let data = self.content();
            let p = self.src_path(&target);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, &data).unwrap();
        }
        let after = self.model_after_put(&top);
        let r = self.put_top(&top).await.map(|_| ());
        (format!("modify files under {top}"), Some(after), r)
    }

    async fn op_rm(&mut self) -> (String, Option<Model>, locktight_core::Result<()>) {
        let files: Vec<String> = self.model.keys().cloned().collect();
        let Some(f) = self.pick(&files).cloned() else {
            return self.op_put_new().await;
        };
        // The file itself or one of its ancestor folders.
        let mut target = f.clone();
        while self.rng.random_bool(0.35) && parent(&target) != "/" {
            target = parent(&target).to_string();
        }
        let removed: Model = self
            .model
            .iter()
            .filter(|(k, _)| under(k, &target))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mut after = self.model.clone();
        after.retain(|k, _| !under(k, &target));
        let v = self.v();
        let r = async {
            let plan = v.plan_rm(&[target.clone()], true)?;
            v.execute_rm(plan).await.map(|_| ())
        }
        .await;
        self.pending_undo = Some((target.clone(), removed));
        (format!("rm -r {target}"), Some(after), r)
    }

    async fn op_undelete(&mut self) -> (String, Option<Model>, locktight_core::Result<()>) {
        let Some((path, files)) = self.deleted.last().cloned() else {
            return self.op_rm().await;
        };
        if self.model.keys().any(|k| under(k, &path))
            || self.v().catalog().resolve(&path).unwrap().is_some()
        {
            self.deleted.clear();
            return self.op_rm().await;
        }
        let mut after = self.model.clone();
        after.extend(files.clone());
        let r = self.v().undelete(&path).await.map(|_| ());
        self.pending_undelete = true;
        (format!("undelete {path}"), Some(after), r)
    }

    async fn op_mv(&mut self) -> (String, Option<Model>, locktight_core::Result<()>) {
        let files: Vec<String> = self.model.keys().cloned().collect();
        let Some(f) = self.pick(&files).cloned() else {
            return self.op_put_new().await;
        };
        let mut srcp = f.clone();
        while self.rng.random_bool(0.4) && parent(&srcp) != "/" {
            srcp = parent(&srcp).to_string();
        }
        let name = self.next("m");
        let dst = if self.rng.random_bool(0.3) {
            format!("/{name}")
        } else {
            let p = parent(&srcp);
            if p == "/" {
                format!("/{name}")
            } else {
                format!("{p}/{name}")
            }
        };
        let after: Model = self
            .model
            .iter()
            .map(|(k, v)| {
                if under(k, &srcp) {
                    (format!("{dst}{}", &k[srcp.len()..]), v.clone())
                } else {
                    (k.clone(), v.clone())
                }
            })
            .collect();
        let r = self.v().mv(&srcp, &dst).await.map(|_| ());
        self.pending_mv = Some((srcp.clone(), dst.clone()));
        (format!("mv {srcp} {dst}"), Some(after), r)
    }

    async fn op_gc(&mut self) -> (String, Option<Model>, locktight_core::Result<()>) {
        let v = self.v();
        let r = async {
            let plan = v.plan_gc(None).await?;
            v.execute_gc(plan).await.map(|_| ())
        }
        .await;
        ("gc".into(), None, r)
    }

    async fn op_defrag(&mut self) -> (String, Option<Model>, locktight_core::Result<()>) {
        let threshold = self.rng.random_range(0.0..0.5);
        let tops = self.top_dirs();
        let path = if self.rng.random_bool(0.3) {
            self.pick(&tops).cloned()
        } else {
            None
        };
        let v = self.v();
        let r = async {
            let plan = v.plan_defrag(threshold, path.as_deref())?;
            v.execute_defrag(plan).await.map(|_| ())
        }
        .await;
        (
            format!("defrag threshold={threshold:.2} path={path:?}"),
            None,
            r,
        )
    }

    fn top_dirs(&self) -> Vec<String> {
        let mut t: Vec<String> = self
            .model
            .keys()
            .map(|k| format!("/{}", k.trim_start_matches('/').split('/').next().unwrap()))
            .collect();
        t.dedup();
        t.retain(|p| self.model.keys().any(|k| k != p && under(k, p)));
        t
    }

    async fn reopen(&mut self) {
        self.try_reopen().await.unwrap();
    }

    /// Fails while storage does.
    async fn try_reopen(&mut self) -> locktight_core::Result<()> {
        self.vault = None;
        let storage = self.storage.open();
        self.vault = Some(Vault::unlock(&self.home, self.id, storage, PW, settings()).await?);
        Ok(())
    }

    // ------------------------------------------------------------------------------ checks

    /// Read every live file back through the streaming reader.
    async fn vault_contents(&mut self) -> Model {
        let out = self.tmp.join("out");
        let _ = std::fs::remove_dir_all(&out);
        std::fs::create_dir_all(&out).unwrap();
        let v = self.vault.as_mut().unwrap();
        let mut got = Model::new();
        for n in v.list("/", false).unwrap() {
            let p = format!("/{}", n.name);
            if n.node_type == NodeType::File {
                got.insert(p.clone(), v.read_to_memory(&p).await.unwrap());
            } else if n.node_type == NodeType::Dir {
                v.get(&p, &out, false).await.unwrap();
            }
        }
        walk_files(&out, "", &mut got);
        // Cross-check the catalog's own idea of the live file set.
        let cat: Vec<String> = v
            .catalog()
            .subtree(ROOT_ID, false)
            .unwrap()
            .into_iter()
            .filter(|(_, n)| n.node_type == NodeType::File)
            .map(|(p, _)| p)
            .collect();
        let got_keys: Vec<String> = got.keys().cloned().collect();
        let mut cat_sorted = cat.clone();
        cat_sorted.sort();
        assert_eq!(
            cat_sorted, got_keys,
            "catalog file list differs from what was read back"
        );
        got
    }

    /// Which Mac is changing the vault, by the storage, and until when that counts.
    async fn lease(&mut self) -> Option<(String, i64)> {
        let v = self.vault.as_ref().unwrap();
        let (codec, policy) = (v.lock_codec(), RetryPolicy::fast());
        locktight_core::lease::current_holder(v.backend(), &codec, 900, &policy)
            .await
            .unwrap()
    }

    async fn check_invariants(&mut self, full: bool) {
        let may_orphan = self.may_have_orphans;
        let v = self.vault.as_mut().unwrap();
        let tails = v.catalog().blobs_in_state(BlobState::ActiveTail).unwrap();
        assert!(
            tails.len() <= 1,
            "more than one active tail: {}",
            tails.len()
        );
        let rep = v.verify(full).await.unwrap();
        assert!(
            rep.missing_blobs.is_empty(),
            "missing blobs {:?}",
            rep.missing_blobs
        );
        assert!(
            rep.wrong_size_blobs.is_empty(),
            "wrong-size blobs {:?}",
            rep.wrong_size_blobs
        );
        assert!(
            rep.catalog_errors.is_empty(),
            "catalog errors {:?}",
            rep.catalog_errors
        );
        assert!(
            rep.files_corrupt.is_empty(),
            "corrupt files {:?}",
            rep.files_corrupt
        );
        assert!(
            self.harmed || rep.control_problems.is_empty(),
            "{}",
            self.describe_failure(&format!("{:?}", rep.control_problems))
        );
        let v = self.vault.as_mut().unwrap();
        if !may_orphan && !rep.orphan_blobs.is_empty() {
            // A late list can still have a file that was deleted. One that is up to date has not.
            self.storage.prompt(true);
            let left = v.verify(false).await.unwrap().orphan_blobs;
            self.storage.prompt(false);
            let said = format!("orphans without a crash: {left:?}");
            assert!(left.is_empty(), "{}", self.describe_failure(&said));
        }
        if full {
            let audit = v.audit_parity().await.unwrap();
            assert!(
                audit.problems.is_empty(),
                "parity problems: {:?}",
                audit.problems
            );
            assert_eq!(
                audit.unprotected_sealed,
                0,
                "{}",
                self.describe_failure("sealed blobs not covered by parity")
            );
        }
    }

    /// Lose or damage as many objects of one parity group as it can rebuild, then repair.
    async fn damage_and_repair(&mut self) {
        let c = self.vault.as_ref().unwrap().catalog();
        let stripes = c.stripes().unwrap();
        if stripes.is_empty() {
            return;
        }
        let st = &stripes[self.rng.random_range(0..stripes.len())];
        let mut objects: Vec<String> = c
            .stripe_members(st.stripe_id)
            .unwrap()
            .iter()
            .map(|(_, b)| c.blob(b).unwrap().unwrap().drive_file_id)
            .collect();
        objects.extend(
            c.parity_of(st.stripe_id)
                .unwrap()
                .into_iter()
                .map(|p| p.drive_file_id),
        );
        let mut said = Vec::new();
        for _ in 0..self.rng.random_range(1..=st.m) {
            let o = objects.swap_remove(self.rng.random_range(0..objects.len()));
            let mut d = self.storage.read(&o);
            let i = self.rng.random_range(0..d.len());
            said.push(match self.rng.random_range(0..3) {
                0 => {
                    self.storage.remove(&o);
                    "lost"
                }
                1 => {
                    d[i] ^= 1 << self.rng.random_range(0..8);
                    self.storage.write(&o, d);
                    "changed"
                }
                _ => {
                    d.truncate(i);
                    self.storage.write(&o, d);
                    "cut short"
                }
            });
        }
        let crash = self.rng.random_bool(0.4);
        if crash {
            self.crash_within(200);
        }
        self.log.push(format!(
            "   DAMAGE to group {}: {}{}",
            st.stripe_id,
            said.join(", "),
            if crash { " [crash armed]" } else { "" }
        ));
        let mut r = self.repair().await;
        self.storage.back();
        if crash && let Err(e) = &r {
            self.log.push(format!("   repair crashed: {e}"));
            self.may_have_orphans = true;
            self.crashes += 1;
            self.reopen().await;
            r = self.repair().await;
        }
        if let Err(e) = r {
            panic!("{}", self.describe_failure(&format!("not repaired: {e}")));
        }
        self.repairs += 1;
        self.harmed = false;
    }

    /// The recovery words alone must open the vault on another Mac, with all that is in it. Without
    /// the newest list that Mac cannot know that there was one, and has what an earlier one says.
    async fn opens_on_a_new_mac(&mut self) -> locktight_core::Result<()> {
        self.storage.trouble(false);
        self.storage.prompt(true);
        let name = self.next("new-mac");
        let dir = self.tmp.join(name);
        let r = Vault::recover(
            &Home::new(&dir).unwrap(),
            self.storage.spec(),
            self.storage.open_elsewhere(),
            &self.words,
            b"other mac",
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await;
        self.storage.prompt(false);
        self.storage.trouble(true);
        let _ = std::fs::remove_dir_all(dir);
        let (there, here) = (r?, self.v().version());
        if there.version() < here {
            let said = format!("it has version {} instead of {here}", there.version());
            return Err(locktight_core::Error::Rollback(said));
        }
        let all = there.catalog().subtree(ROOT_ID, false).unwrap();
        let mut files: Vec<String> = (all.into_iter())
            .filter(|(_, n)| n.node_type == NodeType::File)
            .map(|(p, _)| p)
            .collect();
        files.sort();
        assert!(files.iter().eq(self.model.keys()), "a new Mac has others");
        Ok(())
    }

    /// Lose or damage the settings or the newest file list: one copy of it, or every one.
    ///
    /// One is enough for a new Mac. Without any, only this Mac can put the file back: the settings
    /// with its next upload, and the list when the person asks for it.
    async fn harm_small_files(&mut self) {
        let v = self.vault.as_ref().unwrap();
        let (list, settings) = (
            v.object_names().snapshot(v.version()),
            config_name(&v.config.recovery_public),
        );
        let is_list = self.rng.random_bool(0.5);
        let name = if is_list { &list } else { &settings };
        let ids = self.storage.named(name);
        if ids.is_empty() {
            return;
        }
        self.harm(ids, if is_list { "file lists" } else { "settings" });
        // Copies that were harmed earlier may be among those that are left.
        let lists = self.good_copies(&list);
        let opens = self.opens_on_a_new_mac().await;
        match opens {
            Ok(()) => assert!(lists > 0 && !self.no_settings(), "it opens without them"),
            Err(e) if lists > 0 && !self.no_settings() => {
                let said = format!("one good copy is not enough: {e}");
                panic!("{}", self.describe_failure(&said));
            }
            Err(_) => {}
        }
        if lists == 0 {
            self.put_list_back().await;
        }
    }

    /// This Mac was cut off before it had published its newest list, or before it knew that it had.
    /// Now harm is done to the newest list that storage has, or to the settings. This Mac still has
    /// everything, so it opens the vault and goes on with the upload.
    async fn harm_an_unfinished_upload(&mut self) {
        let v = self.vault.as_ref().unwrap();
        let (names, settings) = (v.object_names(), config_name(&v.config.recovery_public));
        let is_list = self.rng.random_bool(0.8);
        let lists = (1..=v.version()).rev().map(|n| names.snapshot(n));
        let ids = match is_list {
            true => lists
                .map(|n| self.storage.named(&n))
                .find(|l| !l.is_empty()),
            false => Some(self.storage.named(&settings)),
        };
        let Some(ids) = ids.filter(|l| !l.is_empty()) else {
            return;
        };
        self.harm(ids, if is_list { "file lists" } else { "settings" });
        if self.rng.random_bool(0.7) {
            self.reopen().await;
        }
        // One good copy is enough to see that the upload was finished.
        let newest = names.snapshot(self.v().version());
        assert!(
            !self.v().is_published() || self.good_copies(&newest) > 0,
            "{}",
            self.describe_failure("it counts as published, and no copy is good")
        );
    }

    /// Lose or damage one of these files, or all.
    fn harm(&mut self, mut ids: Vec<String>, what: &str) {
        let there = ids.len();
        if self.rng.random_bool(0.5) {
            ids = vec![ids.swap_remove(self.rng.random_range(0..there))];
        }
        let mut said = Vec::new();
        for id in &ids {
            let mut d = self.storage.read(id);
            let i = self.rng.random_range(0..d.len());
            said.push(match self.rng.random_range(0..3) {
                0 => {
                    self.storage.remove(id);
                    "lost"
                }
                1 => {
                    d[i] ^= 1 << self.rng.random_range(0..8);
                    self.spoiled.insert(sum(&d));
                    self.storage.write(id, d);
                    "changed"
                }
                _ => {
                    d.truncate(i);
                    self.spoiled.insert(sum(&d));
                    self.storage.write(id, d);
                    "cut short"
                }
            });
        }
        self.log.push(format!(
            "   HARM to {} of the {there} {what}: {}",
            ids.len(),
            said.join(", ")
        ));
        self.harms += 1;
        self.harmed = true;
    }

    /// How many copies of a small file there are in storage that no harm was done to.
    fn good_copies(&self, name: &str) -> usize {
        let ids = self.storage.named(name);
        let good = |id: &&String| !self.spoiled.contains(&sum(&self.storage.read(id)));
        ids.iter().filter(good).count()
    }

    /// No copy of the settings is good, so no new Mac can open the vault.
    fn no_settings(&self) -> bool {
        let config = &self.vault.as_ref().unwrap().config;
        self.good_copies(&config_name(&config.recovery_public)) == 0
    }

    /// Opening never publishes: an unfinished upload waits for a reviewed resume, which is what the
    /// person does next.
    async fn resume(&mut self) {
        let v = self.vault.as_mut().unwrap();
        if !v.pending_work().unwrap().is_empty() {
            let plan = v.plan_resume().await.unwrap();
            if !plan.is_empty() {
                v.execute_resume(plan.token).await.unwrap();
                self.log.push("   resumed the unfinished upload".into());
            }
        }
    }

    /// Storage has no good copy of the newest list. The same process repairs that, or another one.
    async fn put_list_back(&mut self) {
        let again = self.rng.random_bool(0.5);
        let crash = self.rng.random_bool(0.4);
        if crash {
            self.crash_within(40);
        }
        let mut r = Err(locktight_core::Error::Invalid("another process".into()));
        if !again {
            r = self.repair().await;
        }
        self.storage.back();
        if let Err(e) = r {
            self.log.push(format!("   the list is not back: {e}"));
            // Without any list a repair refers to this second way.
            let second = e.to_string().contains("Restore File List");
            let said = self.describe_failure("not repaired");
            assert!(again || crash || second, "{said}");
            self.vault = None;
            let key = UnlockWith::Passphrase(PW);
            let storage = self.storage.open();
            self.storage.prompt(true);
            let mut rec =
                CatalogRecovery::open(&self.home, self.id, storage, key, settings()).unwrap();
            let plan = rec.plan().await.unwrap();
            if plan.allowed {
                rec.publish(plan.token).await.unwrap();
                self.log.push("   put back from this Mac".into());
            }
            drop(rec);
            self.storage.prompt(false);
            self.reopen().await;
            self.may_have_orphans = true;
            // A Mac whose disk was full could not note that the upload was done. Then it is still to
            // do, and the plan above says so.
            self.resume().await;
        }
        if let Err(e) = self.opens_on_a_new_mac().await
            && !self.no_settings()
        {
            panic!("{}", self.describe_failure(&format!("a new Mac: {e}")));
        }
    }

    /// The storage fails for good within that many calls.
    fn crash_within(&mut self, calls: u64) -> End {
        let n = self.rng.random_range(0..calls);
        // One call is several requests on Google Drive.
        let n = if self.storage.fake().is_some() {
            n * 3
        } else {
            n
        };
        let how = [End::Dead, End::Dead, End::SignedOut, End::Full][self.rng.random_range(0..4)];
        self.storage.end_after(n, how);
        how
    }

    async fn repair(&mut self) -> locktight_core::Result<()> {
        use locktight_core::check::CheckOptions;
        let v = self.vault.as_mut().unwrap();
        let options = CheckOptions {
            restart: true,
            ..Default::default()
        };
        v.check(&options, Default::default()).await?;
        let plan = v.plan_repair().await?;
        let lost = format!("{:?}", plan.unrepairable);
        let rep = v.execute_repair(plan).await?;
        if lost != "[]" || !rep.failed.is_empty() {
            return Err(locktight_core::Error::Integrity(format!(
                "{lost} {:?}",
                rep.failed
            )));
        }
        Ok(())
    }

    fn describe_failure(&self, msg: &str) -> String {
        let tail: Vec<&String> = self
            .log
            .iter()
            .rev()
            .take(15)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!(
            "{msg}\nseed {} — reproduce with CHAOS_SEED={} CHAOS_OPS={}\nlast ops:\n  {}",
            self.seed,
            self.seed,
            self.log.len(),
            tail.iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join("\n  ")
        )
    }
}

impl World {
    fn reset_pending(&mut self) {
        self.pending_undo = None;
        self.pending_undelete = false;
        self.pending_mv = None;
    }
}

impl World {
    fn apply_bookkeeping(&mut self, took_effect: bool, desc: &str) {
        if took_effect {
            if let Some((path, files)) = self.pending_undo.take() {
                self.deleted.push((path.clone(), files));
                let p = self.src_path(&path);
                if p.is_dir() {
                    std::fs::remove_dir_all(&p).unwrap();
                } else {
                    let _ = std::fs::remove_file(&p);
                }
            }
            if self.pending_undelete
                && let Some((_, files)) = self.deleted.pop()
            {
                for (k, v) in files {
                    let p = self.src_path(&k);
                    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                    std::fs::write(p, v).unwrap();
                }
            }
            if let Some((from, to)) = self.pending_mv.take() {
                let (a, b) = (self.src_path(&from), self.src_path(&to));
                if a.exists() {
                    std::fs::create_dir_all(b.parent().unwrap()).unwrap();
                    std::fs::rename(a, b).unwrap();
                }
                self.deleted.clear();
            }
            if desc.starts_with("put") || desc.starts_with("modify") || desc == "gc" {
                // Overwrites create deletions of their own and GC purges: the stack is stale.
                self.deleted.clear();
            }
        }
        self.reset_pending();
    }
}

async fn run_chaos(seed: u64, ops: usize, kind: Kind, tight: Tight) {
    let tmp = tempfile::tempdir().unwrap();
    let mut w = World::new(seed, tmp.path(), kind, tight).await;
    for step in 0..ops {
        if w.rng.random_bool(0.08)
            && let Some(what) = w.storage.owner(w.counter)
        {
            w.log.push(format!("   {what}"));
        }
        let crash = w.rng.random_bool(0.15);
        let lease = w.lease().await;
        let how = crash.then(|| w.crash_within(80));
        // Another program leaves 4 KiB to 8 MiB.
        let left = (w.disk.is_some() && w.rng.random_bool(0.4))
            .then(|| 1u64 << w.rng.random_range(12..24));
        if let (Some(d), Some(left)) = (&w.disk, left) {
            d.fill(left);
        }
        let before = w.model.clone();
        let late = w.storage.late_lists();
        let version = w.v().version();
        let (no_settings, unfinished) = (w.no_settings(), w.unfinished);
        let which = w.rng.random_range(0..100);
        let (desc, expected, result) = match which {
            0..30 => w.op_put_new().await,
            30..45 => w.op_modify().await,
            45..60 => w.op_rm().await,
            60..70 => w.op_undelete().await,
            70..80 => w.op_mv().await,
            80..86 => w.op_gc().await,
            86..95 => w.op_defrag().await,
            _ => ("reopen".into(), None, w.try_reopen().await),
        };
        let expected = expected.unwrap_or_else(|| before.clone());
        w.log.push(format!(
            "#{step} {desc}{}",
            how.map_or(String::new(), |h| format!(" [crash armed: {h:?}]"))
                + &left.map_or(String::new(), |l| format!(" [{} KiB left]", l >> 10))
        ));
        w.storage.back();
        if let Some(d) = &w.disk {
            d.make_room();
        }
        if result.is_ok() && !crash && left.is_none() {
            // Only a crash leaves the lease behind, for the 15 minutes until it runs out.
            let now = w.lease().await;
            assert!(
                now.is_none() || now == lease,
                "{}",
                w.describe_failure("done, and the lease is still taken")
            );
        }
        if let Err(e) = &result {
            let full = e.is_disk_full() || matches!(e, locktight_core::Error::NoRoom(_));
            if !crash && !(left.is_some() && full) {
                panic!(
                    "{}",
                    w.describe_failure(&format!(
                        "operation failed without an injected crash: {e} ({e:?})"
                    ))
                );
            }
            w.crashes += 1;
            w.may_have_orphans = true;
            w.log.push(format!("   crashed: {e}"));
            // A restart: a new process opens the vault from disk. With room again, the same one can
            // go on too.
            if crash || w.vault.is_none() || w.rng.random_bool(0.5) {
                w.reopen().await;
            } else {
                w.log.push("   the same process goes on".into());
            }
            if !w.v().is_published() && w.rng.random_bool(0.4) {
                w.harm_an_unfinished_upload().await;
                w.unfinished += 1;
            }
            w.resume().await;
            // What they say is for the step in which it happened.
            w.v().take_notes();
        }
        let got = w.vault_contents().await;
        let took_effect = if got == expected {
            true
        } else if result.is_err() && got == before {
            false
        } else {
            let missing: Vec<&String> = expected
                .keys()
                .filter(|k| !got.contains_key(*k))
                .take(5)
                .collect();
            let extra: Vec<&String> = got
                .keys()
                .filter(|k| !expected.contains_key(*k))
                .take(5)
                .collect();
            let differ: Vec<&String> = expected
                .iter()
                .filter(|(k, v)| got.get(*k).is_some_and(|g| g != *v))
                .map(|(k, _)| k)
                .take(5)
                .collect();
            panic!(
                "{}",
                w.describe_failure(&format!(
                    "vault contents match neither the expected after-state nor the before-state\n missing {missing:?}\n extra {extra:?}\n content differs {differ:?}"
                ))
            );
        };
        if result.is_err() {
            if took_effect {
                w.crash_after += 1
            } else {
                w.crash_before += 1
            }
        }
        w.model = if took_effect { expected } else { before };
        w.apply_bookkeeping(took_effect, &desc);
        // What a late list does not show is left for the next Clean Up.
        if desc == "gc" && result.is_ok() && w.storage.late_lists() == late {
            w.may_have_orphans = false;
        }
        // Every upload looks after the settings, and says so. One that was cut off can have done it.
        if no_settings {
            let uploaded = result.is_ok() && w.v().version() > version;
            let notes = w.v().take_notes();
            let said = notes.iter().any(|n| n.contains("LockTight wrote it again"));
            // The harm is not in a late list, and the next upload sees it.
            let hidden = w.storage.late_lists() > late;
            let fixed = !w.no_settings();
            assert!(
                !uploaded || (fixed && said) || (!fixed && hidden),
                "{}",
                w.describe_failure(&format!(
                    "the settings were not there: fixed {fixed}, late list {hidden}, {notes:?}"
                ))
            );
            if fixed && let Err(e) = w.opens_on_a_new_mac().await {
                panic!("{}", w.describe_failure(&format!("a new Mac: {e}")));
            }
            w.hidden += u32::from(uploaded && !fixed);
        }
        if w.unfinished > unfinished
            && !w.no_settings()
            && let Err(e) = w.opens_on_a_new_mac().await
        {
            panic!("{}", w.describe_failure(&format!("a new Mac: {e}")));
        }
        // CHAOS_FULL=1 checks parity after every step, which names the step at fault.
        let full = step % 10 == 9 || std::env::var_os("CHAOS_FULL").is_some();
        w.check_invariants(full).await;
        if w.rng.random_bool(0.06) {
            w.damage_and_repair().await;
            w.check_invariants(true).await;
            let now = w.vault_contents().await;
            assert!(
                now == w.model,
                "{}",
                w.describe_failure("the repair changed what the vault holds")
            );
        }
        if w.rng.random_bool(0.06) {
            w.harm_small_files().await;
            w.check_invariants(true).await;
            assert!(w.vault_contents().await == w.model);
        }
    }

    // Final: GC everything, then there must be no orphans and nothing pending. A damaged copy next to
    // a good one stays until a repair.
    w.storage.trouble(false);
    if w.harmed {
        w.repair().await.unwrap();
        w.harmed = false;
    }
    let v = w.v();
    let plan = v.plan_gc(None).await.unwrap();
    v.execute_gc(plan).await.unwrap();
    w.may_have_orphans = false;
    w.check_invariants(true).await;
    let catalog_blobs = w.v().catalog().blobs().unwrap();
    assert!(
        catalog_blobs
            .iter()
            .all(|b| b.state != BlobState::PendingGc),
        "blobs left pending deletion"
    );
    let on_drive = w.v().remote_blobs().await.unwrap();
    assert_eq!(
        on_drive.len(),
        catalog_blobs.len(),
        "Drive holds blobs the catalog does not know"
    );
    let parity_on_drive = w.v().remote_parity().await.unwrap();
    let parity_known = w.v().catalog().all_parity().unwrap();
    assert_eq!(
        parity_on_drive.len(),
        parity_known.len(),
        "Drive holds parity objects the catalog does not record"
    );
    let audit = w.v().audit_parity().await.unwrap();
    eprintln!(
        "chaos seed {seed}: {} stripes, {} protected blobs, {} parity objects",
        audit.stripes,
        audit.members,
        parity_known.len()
    );
    let got = w.vault_contents().await;
    assert!(
        got == w.model,
        "{}",
        w.describe_failure("final contents differ")
    );

    // A crash may have left the lease. The next change by the same Mac gives it back, so that
    // another Mac need not wait.
    w.v().hold_write().await.unwrap();
    w.v().end_hold().await.unwrap();
    assert_eq!(w.lease().await, None);

    // A brand-new Mac recovers everything from the 24 words.
    w.vault = None;
    w.storage.prompt(true);
    let home2 = Home::new(w.tmp.join("home2")).unwrap();
    let mut v2 = Vault::recover(
        &home2,
        w.storage.spec(),
        w.storage.open_elsewhere(),
        &w.words,
        b"other mac",
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    for (k, data) in &w.model {
        assert_eq!(
            &v2.read_to_memory(k).await.unwrap(),
            data,
            "recovered {k} differs"
        );
    }
    assert!(v2.verify(true).await.unwrap().is_clean());
    // The new Mac has no copy of the open stripe's parity: it opens a stripe of its own, and
    // parity stays exact.
    let extra = w.tmp.join("v2src");
    std::fs::create_dir_all(&extra).unwrap();
    std::fs::write(extra.join("big.bin"), vec![7u8; 3 * 1024 * 1024]).unwrap();
    // A Mac that joined with the recovery kit starts read-only until it is made the writer.
    let plan = v2.plan_put(&[extra.join("big.bin")], "/v2").unwrap();
    let refused = v2.execute_put(plan).await.map(|_| ());
    assert!(
        matches!(refused, Err(locktight_core::Error::ReadOnly(_))),
        "{refused:?}"
    );
    let t = v2.plan_takeover().await.unwrap();
    v2.take_over_writer(t.token, true).await.unwrap();
    let plan = v2.plan_put(&[extra.join("big.bin")], "/v2").unwrap();
    v2.execute_put(plan).await.unwrap();
    let audit = v2.audit_parity().await.unwrap();
    assert!(
        audit.problems.is_empty(),
        "parity after recovery: {:?}",
        audit.problems
    );
    assert_eq!(audit.unprotected_sealed, 0);
    eprintln!(
        "chaos seed {seed}: one content per key in {}",
        w.storage.seen.assert_one_content_per_key()
    );
    eprintln!(
        "chaos seed {seed}: {ops} ops, {} files ({} bytes), {} crashes ({} rolled back, {} took effect), {}, {} repairs, {} harms to small files ({} not in a late list, {} in an unfinished upload)",
        w.model.len(),
        w.model.values().map(|v| v.len()).sum::<usize>(),
        w.crashes,
        w.crash_before,
        w.crash_after,
        w.storage.failures(),
        w.repairs,
        w.harms,
        w.hidden,
        w.unfinished
    );
}

fn ops() -> usize {
    std::env::var("CHAOS_OPS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(120)
}

macro_rules! chaos_seeds {
    ($kind:expr, $first:ident = $one:expr $(, $name:ident = $seed:expr)*) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn $first() {
            let seed = std::env::var("CHAOS_SEED").map_or($one, |s| s.parse().unwrap());
            run_chaos(seed, ops(), $kind, Tight::No).await;
        }
        $(
            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn $name() {
                if std::env::var_os("CHAOS_SEED").is_none() {
                    run_chaos($seed, ops(), $kind, Tight::No).await;
                }
            }
        )*
    };
}

chaos_seeds!(
    Kind::Folder,
    chaos_seed_1 = 1,
    chaos_seed_2 = 0xC0FFEE,
    chaos_seed_3 = 20261216,
    chaos_seed_4 = 7_777_777
);

// The same, over the real client for Google Drive.
chaos_seeds!(
    Kind::Drive,
    drive_seed_1 = 1,
    drive_seed_2 = 2,
    drive_seed_3 = 3
);

/// Another program fills a disk now and then: this Mac's own, or the one that holds the vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_mac_1() {
    let seed = std::env::var("CHAOS_SEED").map_or(1, |s| s.parse().unwrap());
    run_chaos(seed, ops(), Kind::Folder, Tight::Mac).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_storage_1() {
    let seed = std::env::var("CHAOS_SEED").map_or(1, |s| s.parse().unwrap());
    run_chaos(seed, ops(), Kind::Folder, Tight::Storage).await;
}
