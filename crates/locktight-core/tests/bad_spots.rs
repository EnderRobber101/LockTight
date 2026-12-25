//! Stored files that cannot be read, or are damaged beyond what parity can rebuild. Everything
//! else in the vault must stay usable: checks go on, repair rebuilds what it can, healthy files
//! come back, and new ones can be uploaded.

use locktight_core::Error;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::check::{CheckOptions, CheckOutcome, CheckReport};
use locktight_core::crypto::KdfParams;
use locktight_core::format::{Geometry, blob_name};
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

const BLOB: u64 = 1024 * 1024;

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        upload_chunk: 256 * 1024,
        slice_size: 128 * 1024,
        ..Default::default()
    }
}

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

struct Fx {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    v: Vault,
    files: BTreeMap<String, Vec<u8>>,
    words: String,
    backend: DynBackend,
}

/// Eight files of 0.8 blobs each and a few small ones, in groups of `k`.
async fn fixture(k: usize) -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let backend: DynBackend = Arc::new(LocalBackend::new(&root.join("drive")));
    let spec = BackendSpec::Local {
        path: root.join("drive"),
    };
    let home = Home::new(root.join("mac1")).unwrap();
    let (mut v, kit) = Vault::create(
        &home,
        spec,
        backend.clone(),
        new_vault_id(),
        b"pw",
        Geometry::new(BLOB).unwrap(),
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&kit.to_words()).await.unwrap();
    v.set_parity(k, 2).await.unwrap();
    let mut files = BTreeMap::new();
    for i in 0..8 {
        files.insert(format!("/D/big{i}"), rnd(800_000, i + 1));
    }
    for i in 0..4 {
        files.insert(format!("/D/small{i}"), rnd(30_000, i + 100));
    }
    let src = root.join("src/D");
    std::fs::create_dir_all(&src).unwrap();
    for (p, data) in &files {
        std::fs::write(root.join(format!("src{p}")), data).unwrap();
    }
    let plan = v.plan_put(&[src], "/").unwrap();
    v.execute_put(plan).await.unwrap();
    Fx {
        _tmp: tmp,
        root,
        v,
        files,
        words: kit.to_words().to_string(),
        backend,
    }
}

impl Fx {
    fn blob_path(&self, id: &[u8; 16]) -> PathBuf {
        self.root.join("drive/LockTight").join(blob_name(id))
    }

    /// The blobs of the group with the most of them, in order.
    fn group(&self) -> Vec<[u8; 16]> {
        let c = self.v.catalog();
        let of = |s: i64| c.stripe_members(s).unwrap();
        let all = c.stripes().unwrap().into_iter().map(|s| of(s.stripe_id));
        let most = all.max_by_key(|m| m.len()).unwrap();
        most.into_iter().map(|(_, b)| b).collect()
    }

    async fn full_check(&mut self) -> CheckReport {
        let opts = CheckOptions {
            restart: true,
            ..Default::default()
        };
        let out = self.v.check(&opts, Arc::new(AtomicBool::new(false))).await;
        match out.unwrap() {
            CheckOutcome::Finished(r) => r,
            CheckOutcome::Paused(_) => panic!("the check did not finish"),
        }
    }

    /// Paths of the files with bytes in one of these blobs.
    fn files_in(&self, blobs: &[[u8; 16]]) -> Vec<String> {
        let c = self.v.catalog();
        let mut out = Vec::new();
        for p in self.files.keys() {
            let n = c.resolve(p).unwrap().unwrap();
            let ext = c.extents_of(n.node_id).unwrap();
            if ext.iter().any(|e| blobs.contains(&e.blob_id)) {
                out.push(p.clone());
            }
        }
        out
    }

    fn files_with_bytes_in_the_first_frame_of(&self, blobs: &[[u8; 16]]) -> Vec<String> {
        let c = self.v.catalog();
        let hurt = |p: &&String| {
            let n = c.resolve(p).unwrap().unwrap();
            let ext = c.extents_of(n.node_id).unwrap();
            ext.iter()
                .any(|e| blobs.contains(&e.blob_id) && e.blob_offset < 64 * 1024)
        };
        self.files.keys().filter(hurt).cloned().collect()
    }

    async fn new_mac(&self) -> Vault {
        let home = Home::new(self.root.join("mac2")).unwrap();
        Vault::recover(
            &home,
            BackendSpec::Local {
                path: self.root.join("drive"),
            },
            self.backend.clone(),
            &self.words,
            b"pw2",
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap()
    }

    /// Flip a byte in the first frame of a stored blob.
    fn flip(&self, id: &[u8; 16]) {
        let p = self.blob_path(id);
        let mut d = std::fs::read(&p).unwrap();
        d[5000] ^= 1;
        std::fs::write(&p, d).unwrap();
    }
}

fn lock(p: &PathBuf, locked: bool) {
    let mode = if locked { 0o000 } else { 0o644 };
    std::fs::set_permissions(p, PermissionsExt::from_mode(mode)).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_that_cannot_be_read_are_found_and_rebuilt() {
    let mut fx = fixture(4).await;
    let group = fx.group();
    let c = fx.v.catalog();
    let sid = c.member_of(&group[1]).unwrap().unwrap().0;
    let parity = c.parity_of(sid).unwrap()[0].object_id;
    let bad = [fx.blob_path(&group[1]), fx.blob_path(&parity)];
    for p in &bad {
        lock(p, true);
    }
    let rep = fx.full_check().await;
    assert_eq!(rep.damaged_blobs.len(), 1, "{rep:?}");
    assert_eq!(rep.damaged_parity.len(), 1, "{rep:?}");
    let plan = fx.v.plan_repair().await.unwrap();
    assert!(plan.unrepairable.is_empty(), "{:?}", plan.unrepairable);
    let done = fx.v.execute_repair(plan).await.unwrap();
    assert_eq!((done.blobs_rebuilt, done.parity_rebuilt), (1, 1));
    assert!(fx.full_check().await.is_clean());
    for (p, data) in fx.files.clone() {
        assert!(fx.v.read_to_memory(&p).await.unwrap() == data, "{p}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repair_rebuilds_what_it_can_next_to_what_it_cannot() {
    let mut fx = fixture(4).await;
    // Three of one group are lost for good. One of another group can be rebuilt, and a file has
    // bytes in both.
    let c = fx.v.catalog();
    let groups: Vec<Vec<[u8; 16]>> = (c.stripes().unwrap().iter())
        .map(|s| c.stripe_members(s.stripe_id).unwrap())
        .map(|m| m.into_iter().map(|(_, b)| b).collect())
        .collect();
    assert!(groups.len() >= 2 && groups[0].len() >= 4, "{groups:?}");
    let gone = &groups[0][1..4];
    let one = groups[1][0];
    let shared: Vec<String> = (fx.files_in(gone).into_iter())
        .filter(|p| fx.files_in(&[one]).contains(p))
        .collect();
    assert!(!shared.is_empty(), "no file has bytes in both");
    for b in gone.iter().chain([&one]) {
        std::fs::remove_file(fx.blob_path(b)).unwrap();
    }
    fx.full_check().await;
    let plan = fx.v.plan_repair().await.unwrap();
    assert_eq!(plan.unrepairable.len(), 3);
    let done = fx.v.execute_repair(plan).await.unwrap();
    assert_eq!(done.blobs_rebuilt, 1);
    let hurt = fx.files_in(gone);
    for (p, data) in fx.files.clone() {
        if !hurt.contains(&p) {
            assert!(fx.v.read_to_memory(&p).await.unwrap() == data, "{p}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_damaged_last_blob_does_not_close_the_vault_on_a_new_mac() {
    for how in ["wrong byte", "gone", "unreadable"] {
        let fx = fixture(4).await;
        let tail = fx.v.catalog().active_tail().unwrap().unwrap().blob_id;
        let hurt = fx.files_in(&[tail]);
        assert!(!hurt.is_empty() && hurt.len() < fx.files.len());
        match how {
            "gone" => std::fs::remove_file(fx.blob_path(&tail)).unwrap(),
            "unreadable" => lock(&fx.blob_path(&tail), true),
            _ => fx.flip(&tail),
        }
        let mut v2 = fx.new_mac().await;
        // What is somewhere else can be read.
        for (p, data) in &fx.files {
            if !hurt.contains(p) {
                let got = v2.read_to_memory(p).await;
                assert!(got.unwrap_or_else(|e| panic!("{how}: {p}: {e}")) == *data);
            }
        }
        // And new files can be added. An empty one has no data, so it changes no blob.
        let t = v2.plan_takeover().await.unwrap();
        v2.take_over_writer(t.token, true).await.unwrap();
        put_empty(&mut v2, &fx.root).await;
        assert_eq!(v2.catalog().active_tail().unwrap().unwrap().blob_id, tail);
        for n in 0..2 {
            let new = fx.root.join(format!("new{n}"));
            std::fs::write(&new, rnd(50_000, 7 + n)).unwrap();
            let plan = v2.plan_put(&[new], "/").unwrap();
            let r = v2.execute_put(plan).await;
            r.unwrap_or_else(|e| panic!("{how}: a new file cannot be uploaded: {e}"));
            let got = v2.read_to_memory(&format!("/new{n}")).await.unwrap();
            assert!(got == rnd(50_000, 7 + n));
        }
        // Once the damaged files are deleted, nothing damaged is left.
        lock_all_open(&fx);
        let plan = v2.plan_rm(&hurt, false).unwrap();
        v2.execute_rm(plan).await.unwrap();
        let plan = v2.plan_gc(Some(0)).await.unwrap();
        v2.execute_gc(plan).await.unwrap();
        let rep = v2.verify(true).await.unwrap();
        assert!(rep.is_clean(), "{how}: {rep:?}");
    }
}

async fn put_empty(v: &mut Vault, root: &Path) {
    let new = root.join("empty");
    std::fs::write(&new, "").unwrap();
    let plan = v.plan_put(&[new], "/").unwrap();
    v.execute_put(plan).await.unwrap();
}

#[tokio::test]
async fn empty_files_leave_the_last_blob_as_it_is() {
    let mut fx = fixture(4).await;
    let tail = fx.v.catalog().active_tail().unwrap().unwrap().blob_id;
    put_empty(&mut fx.v, &fx.root).await;
    assert_eq!(fx.v.catalog().active_tail().unwrap().unwrap().blob_id, tail);
    assert_eq!(fx.v.audit_parity().await.unwrap().unprotected_sealed, 0);
}

fn lock_all_open(fx: &Fx) {
    for e in std::fs::read_dir(fx.root.join("drive/LockTight")).unwrap() {
        let p = e.unwrap().path();
        if p.is_file() {
            lock(&p, false);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_folder_comes_back_without_its_damaged_files() {
    let mut fx = fixture(4).await;
    let gone = fx.group()[1];
    let hurt = fx.files_in(&[gone]);
    std::fs::remove_file(fx.blob_path(&gone)).unwrap();
    let out = fx.root.join("out");
    std::fs::create_dir_all(&out).unwrap();
    let r = fx.v.get("/D", &out, false).await;
    for (p, data) in &fx.files {
        let to = out.join(&p[1..]);
        if hurt.contains(p) {
            assert!(!to.exists(), "{p} came back, but it is damaged");
        } else {
            assert!(std::fs::read(&to).is_ok_and(|d| d == *data), "{p}: {r:?}");
        }
    }
    // A damaged file that was asked for by its name is an error.
    let r = fx.v.get(&hurt[0], &out, false).await;
    assert!(matches!(r, Err(Error::Integrity(_) | Error::NotFound(_))));
}

/// After a loss that parity cannot make good, the person deletes the files that are gone for
/// good. Then the vault has to be whole again, with parity for everything in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_lost_can_be_deleted_and_the_rest_is_protected_again() {
    for damaged_only in [false, true] {
        let mut fx = fixture(4).await;
        let lost = &fx.group()[1..4];
        for b in lost {
            match damaged_only {
                true => fx.flip(b),
                false => std::fs::remove_file(fx.blob_path(b)).unwrap(),
            }
        }
        let hurt = match damaged_only {
            // Only the first frame of each is damaged, so other files in them are fine.
            true => fx.files_with_bytes_in_the_first_frame_of(lost),
            false => fx.files_in(lost),
        };
        assert!(!hurt.is_empty() && hurt.len() < fx.files.len());
        let rep = fx.full_check().await;
        assert_eq!(rep.damaged_blobs.len(), 3);
        let plan = fx.v.plan_rm(&hurt, false).unwrap();
        fx.v.execute_rm(plan).await.unwrap();
        let gc = fx.v.plan_gc(Some(0)).await.unwrap();
        let r = fx.v.execute_gc(gc).await;
        r.unwrap_or_else(|e| panic!("only damaged: {damaged_only}: Clean Up: {e}"));
        let plan = fx.v.plan_defrag(0.25, None).unwrap();
        let r = fx.v.execute_defrag(plan).await;
        r.unwrap_or_else(|e| panic!("only damaged: {damaged_only}: repacking: {e}"));
        let audit = fx.v.audit_parity().await.unwrap();
        assert!(audit.problems.is_empty(), "{:?}", audit.problems);
        assert_eq!(audit.unprotected_sealed, 0);
        assert!(fx.full_check().await.is_clean());
        for (p, data) in fx.files.clone() {
            if !hurt.contains(&p) {
                assert!(fx.v.read_to_memory(&p).await.unwrap() == data, "{p}");
            }
        }
    }
}

/// Repacking reads what it moves. If that is damaged, nothing is changed and nothing is left
/// behind in storage. After a repair it works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repacking_next_to_damage_changes_nothing() {
    let mut fx = fixture(4).await;
    let gone: Vec<String> = (0..8).step_by(2).map(|i| format!("/D/big{i}")).collect();
    let plan = fx.v.plan_rm(&gone, false).unwrap();
    fx.v.execute_rm(plan).await.unwrap();
    fx.files.retain(|p, _| !gone.contains(p));
    let gc = fx.v.plan_gc(Some(0)).await.unwrap();
    fx.v.execute_gc(gc).await.unwrap();
    let plan = fx.v.plan_defrag(0.25, None).unwrap();
    let hurt = (plan.sources.iter())
        .find(|b| !fx.files_with_bytes_in_the_first_frame_of(&[**b]).is_empty())
        .expect("a file would be moved");
    fx.flip(hurt);
    let there = |fx: &Fx| -> Vec<std::ffi::OsString> {
        let all = std::fs::read_dir(fx.root.join("drive/LockTight")).unwrap();
        let mut l: Vec<_> = all.map(|e| e.unwrap().file_name()).collect();
        l.sort();
        l
    };
    let (before, version) = (there(&fx), fx.v.version());
    let e = fx.v.execute_defrag(plan).await.unwrap_err();
    assert!(e.to_string().contains("Nothing was changed"), "{e}");
    assert_eq!((there(&fx), fx.v.version()), (before, version));
    assert_eq!(fx.full_check().await.damaged_blobs.len(), 1);
    let plan = fx.v.plan_repair().await.unwrap();
    fx.v.execute_repair(plan).await.unwrap();
    let plan = fx.v.plan_defrag(0.25, None).unwrap();
    assert!(!plan.sources.is_empty());
    fx.v.execute_defrag(plan).await.unwrap();
    assert!(fx.full_check().await.is_clean());
    for (p, data) in fx.files.clone() {
        assert!(fx.v.read_to_memory(&p).await.unwrap() == data, "{p}");
    }
}
