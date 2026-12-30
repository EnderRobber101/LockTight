//! Phase 2.5: parity, `locktight repair` and the resumable `locktight check`, with real damage
//! done to a local mock Drive.

use locktight_core::backend::faulty::FaultyBackend;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::catalog::{BlobState, NodeType, ROOT_ID};
use locktight_core::check::{CheckOptions, CheckOutcome};
use locktight_core::crypto::KdfParams;
use locktight_core::format::{Geometry, blob_name};
use locktight_core::home::Home;
use locktight_core::parity::ParityIdx;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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

/// Compressible text, so zstd chunks get split across blobs.
fn text(n: usize, seed: u64) -> Vec<u8> {
    let words = [
        "alpha ", "bravo ", "charlie ", "delta ", "echo ", "foxtrot ", "golf\n",
    ];
    let r = rnd(n / 4 + 8, seed);
    let mut out = Vec::with_capacity(n);
    let mut i = 0;
    while out.len() < n {
        out.extend_from_slice(words[r[i % r.len()] as usize % words.len()].as_bytes());
        i += 1;
    }
    out.truncate(n);
    out
}

mod one_key;

struct Fx {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    v: Vault,
    files: BTreeMap<String, Vec<u8>>,
    faulty: Arc<FaultyBackend>,
    backend: DynBackend,
    seen: Arc<one_key::Seen>,
    home: Home,
    id: [u8; 16],
}

impl Fx {
    /// A restart: a fresh process opens the vault from disk.
    async fn reopen(&mut self) {
        let v = Vault::unlock(&self.home, self.id, self.backend.clone(), b"pw", settings())
            .await
            .unwrap();
        self.v = v;
    }

    fn drive_dir(&self) -> PathBuf {
        self.root.join("drive/LockTight")
    }

    async fn read_all(&mut self) {
        for (p, data) in self.files.clone() {
            let got = self.v.read_to_memory(&p).await.unwrap();
            assert!(got == data, "{p} differs after repair");
        }
    }

    fn blob_path(&self, id: &[u8; 16]) -> PathBuf {
        self.drive_dir().join(blob_name(id))
    }

    /// Members of the first stripe that has at least `n` of them, by position.
    fn stripe_with(&self, n: usize) -> (i64, Vec<[u8; 16]>) {
        for s in self.v.catalog().stripes().unwrap() {
            let m = self.v.catalog().stripe_members(s.stripe_id).unwrap();
            if m.len() >= n {
                return (s.stripe_id, m.into_iter().map(|(_, b)| b).collect());
            }
        }
        panic!("no stripe with {n} members");
    }

    async fn full_check(&mut self) -> locktight_core::check::CheckReport {
        let opts = CheckOptions {
            restart: true,
            ..Default::default()
        };
        match self
            .v
            .check(&opts, Arc::new(AtomicBool::new(false)))
            .await
            .unwrap()
        {
            CheckOutcome::Finished(r) => r,
            CheckOutcome::Paused(_) => panic!("check paused unexpectedly"),
        }
    }

    async fn assert_healthy(&mut self) {
        let audit = self.v.audit_parity().await.unwrap();
        assert!(audit.problems.is_empty(), "parity: {:?}", audit.problems);
        assert_eq!(audit.unprotected_sealed, 0);
        let rep = self.v.verify(true).await.unwrap();
        assert!(rep.is_clean(), "verify: {rep:?}");
        self.read_all().await;
        self.seen.assert_one_content_per_key();
    }
}

async fn fixture(k: usize, m: usize) -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let drive = root.join("drive");
    let home = Home::new(root.join("home")).unwrap();
    let faulty = Arc::new(FaultyBackend::new(
        Arc::new(LocalBackend::new(&drive)),
        0.0,
        7,
    ));
    let (backend, seen) = one_key::Watch::over(faulty.clone());
    let id = new_vault_id();
    let (mut v, seed) = Vault::create(
        &home,
        BackendSpec::Local {
            path: drive.clone(),
        },
        backend.clone(),
        id,
        b"pw",
        Geometry::new(BLOB).unwrap(),
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&seed.to_words()).await.unwrap();
    v.set_parity(k, m).await.unwrap();
    let src = root.join("data");
    let mut files = BTreeMap::new();
    // About 9.5 blobs of data: random files, a compressible one spanning blobs, small ones.
    let mut put = |name: &str, data: Vec<u8>| {
        let p = src.join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, &data).unwrap();
        files.insert(format!("/data/{name}"), data);
    };
    put("big1.bin", rnd(3 * BLOB as usize + 12345, 1));
    put("big2.bin", rnd(2 * BLOB as usize + 777, 2));
    put("notes.txt", text(9 * BLOB as usize, 3));
    for i in 0..40 {
        put(
            &format!("small/f{i}.dat"),
            rnd(1000 + i * 997, 100 + i as u64),
        );
    }
    put("empty.txt", Vec::new());
    put("big3.bin", rnd(2 * BLOB as usize + 4242, 4));
    let plan = v.plan_put(std::slice::from_ref(&src), "/").unwrap();
    v.execute_put(plan).await.unwrap();
    let listed: Vec<String> = v
        .catalog()
        .subtree(ROOT_ID, false)
        .unwrap()
        .into_iter()
        .filter(|(_, n)| n.node_type == NodeType::File)
        .map(|(p, _)| p)
        .collect();
    assert_eq!(listed.len(), files.len(), "{listed:?}");
    for p in &listed {
        assert!(files.contains_key(p), "unexpected path {p}");
    }
    Fx {
        _tmp: tmp,
        root,
        v,
        files,
        faulty,
        backend,
        seen,
        home,
        id,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_interrupted_repair_keeps_the_old_references_or_a_verified_replacement() {
    // How many storage calls does repairing one missing blob make?
    let calls = {
        let mut fx = fixture(4, 2).await;
        let (_, members) = fx.stripe_with(4);
        std::fs::remove_file(fx.blob_path(&members[1])).unwrap();
        let plan = fx.v.plan_repair().await.unwrap();
        fx.faulty.set_crash_after(Some(1_000_000));
        fx.v.execute_repair(plan).await.unwrap();
        1_000_000 - fx.faulty.calls_left()
    };
    assert!(calls > 10, "{calls}");
    let step = (calls / 24).max(1);
    let mut interrupted = 0;
    for n in (0..calls).step_by(step as usize) {
        let mut fx = fixture(4, 2).await;
        let (_, members) = fx.stripe_with(4);
        let victim = members[1];
        std::fs::remove_file(fx.blob_path(&victim)).unwrap();
        let plan = fx.v.plan_repair().await.unwrap();
        fx.faulty.set_crash_after(Some(n));
        let r = fx.v.execute_repair(plan).await;
        fx.faulty.set_crash_after(None);
        interrupted += r.is_err() as usize;
        fx.reopen().await;
        // Either the catalog still uses the old reference (the victim is still missing and
        // nothing else is) or it uses a replacement that verifies.
        let rep = fx.v.verify(true).await.unwrap();
        if !rep.is_clean() {
            assert_eq!(
                rep.missing_blobs,
                vec![blob_name(&victim)],
                "interrupted after {n} calls: {rep:?}"
            );
        }
        // The next repair finishes (or undoes) the interrupted one and leaves a healthy vault.
        let plan = fx.v.plan_repair().await.unwrap();
        if r.is_err() && plan.interrupted {
            assert!(!plan.is_empty());
        }
        fx.v.execute_repair(plan).await.unwrap();
        let pending = fx.v.pending_work().unwrap();
        assert!(pending.is_empty(), "after {n} calls: {pending:?}");
        fx.assert_healthy().await;
    }
    assert!(
        interrupted > 10,
        "{interrupted} of the runs were interrupted"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parity_covers_every_sealed_blob_and_check_is_clean() {
    let mut fx = fixture(4, 2).await;
    let st = fx.v.parity_status().unwrap();
    assert!(st.stripes >= 2, "{st:?}");
    assert_eq!(st.unprotected_sealed, 0);
    assert_eq!(st.parity_objects as usize, st.stripes * 2);
    fx.assert_healthy().await;
    let rep = fx.full_check().await;
    assert!(rep.is_clean(), "{rep:?}");
    assert_eq!(rep.files_verified as usize, fx.files.len());
    assert_eq!(rep.stripes_compared as usize, st.stripes);
    assert_eq!(rep.files_unverified, 0);
}

/// A defrag that takes every blob of the open group apart writes blobs that join that same group.
/// The group used to be deleted with its old members, and the new blobs had no parity.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blobs_that_a_defrag_writes_keep_their_parity_when_all_older_ones_leave() {
    for m in [1, 2] {
        let mut fx = fixture(40, m).await;
        let open = fx.v.catalog().open_stripe().unwrap().unwrap().stripe_id;
        let before = fx.v.catalog().stripe_members(open).unwrap().len();
        assert_eq!(fx.v.catalog().stripes().unwrap().len(), 1);
        // Every blob, however full.
        let plan = fx.v.plan_defrag(-1.0, None).unwrap();
        assert_eq!(plan.sources.len(), before + 1, "and the tail");
        assert_eq!(plan.parity.download_bytes, 0);
        let bytes = plan.bytes;
        fx.v.execute_defrag(plan).await.unwrap();
        let read = fx.v.progress.bytes_downloaded.load(Ordering::Relaxed);
        // Once to move it and once to check it. Nothing more for the parity.
        assert!(read <= 2 * bytes + BLOB, "{read} read to move {bytes}");
        fx.assert_healthy().await;
        assert!(fx.full_check().await.is_clean());
        // And the parity is of use.
        let (_, members) = fx.stripe_with(3);
        std::fs::remove_file(fx.blob_path(&members[1])).unwrap();
        let plan = fx.v.plan_repair().await.unwrap();
        assert!(plan.unrepairable.is_empty(), "{:?}", plan.unrepairable);
        fx.v.execute_repair(plan).await.unwrap();
        fx.assert_healthy().await;
        // The parity kept on this Mac is right too: the next upload builds on it.
        let more = fx.root.join("more.bin");
        std::fs::write(&more, rnd(3 * BLOB as usize, 77)).unwrap();
        let plan = fx.v.plan_put(&[more], "/").unwrap();
        fx.v.execute_put(plan).await.unwrap();
        fx.assert_healthy().await;
        assert!(fx.full_check().await.is_clean());
    }
}

/// Blobs without parity (from before it was turned on, or from the defrag above in an older
/// version) are written again by a defrag, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_defrag_covers_blobs_that_have_no_parity() {
    let mut fx = fixture(4, 0).await;
    let bare = fx.v.parity_status().unwrap().unprotected_sealed;
    assert!(bare > 5, "{bare}");
    // While parity is off, there is nothing to do for them.
    let off = fx.v.plan_defrag(0.99, None).unwrap();
    assert!(off.changes.is_empty(), "{:?}", off.changes);
    fx.v.set_parity(4, 2).await.unwrap();
    let plan = fx.v.plan_defrag(0.99, None).unwrap();
    assert_eq!(plan.sources.len() as u64, bare + 1, "and the tail");
    fx.v.execute_defrag(plan).await.unwrap();
    fx.assert_healthy().await;
    assert!(fx.full_check().await.is_clean());
    let again = fx.v.plan_defrag(0.99, None).unwrap();
    assert!(again.changes.is_empty(), "{:?}", again.changes);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_or_two_missing_blobs_per_stripe_are_rebuilt() {
    let mut fx = fixture(4, 2).await;
    let (_, members) = fx.stripe_with(4);
    // One missing blob.
    std::fs::remove_file(fx.blob_path(&members[1])).unwrap();
    let plan = fx.v.plan_repair().await.unwrap();
    assert_eq!(plan.stripes.len(), 1);
    assert!(plan.unrepairable.is_empty());
    assert_eq!(plan.download_bytes, 3 * BLOB + BLOB, "3 members + P");
    let rep = fx.v.execute_repair(plan).await.unwrap();
    assert_eq!(rep.blobs_rebuilt, 1);
    fx.assert_healthy().await;
    // Two missing blobs of the same stripe.
    std::fs::remove_file(fx.blob_path(&members[0])).unwrap();
    std::fs::remove_file(fx.blob_path(&members[3])).unwrap();
    let plan = fx.v.plan_repair().await.unwrap();
    assert!(plan.unrepairable.is_empty());
    assert_eq!(
        plan.download_bytes,
        2 * BLOB + 2 * BLOB,
        "2 members + P + Q"
    );
    let rep = fx.v.execute_repair(plan).await.unwrap();
    assert_eq!(rep.blobs_rebuilt, 2);
    assert!(rep.files_verified > 0);
    fx.assert_healthy().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_losses_in_one_stripe_are_reported_not_guessed() {
    let mut fx = fixture(4, 2).await;
    let (_, members) = fx.stripe_with(4);
    for b in &members[..3] {
        std::fs::remove_file(fx.blob_path(b)).unwrap();
    }
    let version = fx.v.version();
    let plan = fx.v.plan_repair().await.unwrap();
    assert!(plan.stripes.is_empty());
    assert_eq!(plan.unrepairable.len(), 3);
    let named = plan.unrepairable.iter().flat_map(|u| u.files.clone());
    let lost: std::collections::BTreeSet<String> = named.collect();
    assert!(!lost.is_empty() && lost.len() < fx.files.len());
    let rep = fx.v.execute_repair(plan).await.unwrap();
    assert_eq!(rep.blobs_rebuilt, 0);
    assert_eq!(fx.v.version(), version, "nothing changed");
    // Files elsewhere are still readable, and exactly the others are named.
    for (p, data) in &fx.files.clone() {
        let read = fx.v.read_to_memory(p).await;
        assert_eq!(
            read.as_ref().ok(),
            (!lost.contains(p)).then_some(data),
            "{p}"
        );
    }
}

/// A repair reads the group of a lost blob. Damage there that no check has seen used to end it with
/// "more damage than its parity covers", also when the parity did cover it. Now the repair notes
/// it, changes nothing, and the next preview has all of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repair_notes_damage_that_no_check_has_seen() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Also {
        Blob,
        Header,
        Parity,
        /// In the frame that the check found damaged in another blob.
        SameFrame,
    }
    let cases = [
        (2, Also::Blob),
        (2, Also::Header),
        (2, Also::Parity),
        (2, Also::SameFrame),
        (1, Also::Blob),
    ];
    for (m, also) in cases {
        let mut fx = fixture(4, m).await;
        let (sid, members) = fx.stripe_with(4);
        let flip = |path: &Path, at: usize| {
            let mut b = std::fs::read(path).unwrap();
            b[at] ^= 0x20;
            std::fs::write(path, b).unwrap();
        };
        let frame3 = 64 + 3 * 65552 + 99;
        if also == Also::SameFrame {
            flip(&fx.blob_path(&members[1]), frame3);
            assert_eq!(fx.full_check().await.damaged_blobs.len(), 1);
        } else {
            std::fs::remove_file(fx.blob_path(&members[1])).unwrap();
        }
        let at = if also == Also::Header { 9 } else { frame3 };
        if also == Also::Parity {
            let p = fx.v.catalog().parity_of(sid).unwrap();
            let p = p.iter().find(|r| r.idx == ParityIdx::P).unwrap();
            flip(&fx.blob_path(&p.object_id), at);
        } else {
            flip(&fx.blob_path(&members[2]), at);
        }

        let dir = fx.drive_dir();
        let stored = || -> std::collections::BTreeSet<_> {
            let files = std::fs::read_dir(&dir).unwrap();
            files.map(|e| e.unwrap().file_name()).collect()
        };
        let (version, before) = (fx.v.version(), stored());
        let plan = fx.v.plan_repair().await.unwrap();
        assert!(plan.unrepairable.is_empty(), "{also:?}: {plan:?}");
        let rep = fx.v.execute_repair(plan).await.unwrap();
        assert_eq!((rep.blobs_rebuilt, rep.parity_rebuilt), (0, 0), "{also:?}");
        assert_eq!(rep.failed.len(), 1, "{also:?}: {rep:?}");
        assert_eq!(rep.failed[0].object, blob_name(&members[1]));
        assert!(rep.failed[0].reason.contains("next preview"), "{rep:?}");
        assert_eq!((fx.v.version(), rep.version), (version, version));
        assert_eq!(stored(), before, "{also:?}: nothing was changed");

        // It knows that after a restart, too.
        fx.reopen().await;
        let plan = fx.v.plan_repair().await.unwrap();
        if m == 1 {
            assert!(plan.stripes.is_empty());
            let lost: Vec<_> = plan.unrepairable.iter().map(|u| u.object.clone()).collect();
            assert_eq!(lost.len(), 2, "{plan:?}");
            assert!(plan.unrepairable.iter().any(|u| !u.files.is_empty()));
            continue;
        }
        assert!(plan.unrepairable.is_empty(), "{also:?}: {plan:?}");
        let rep = fx.v.execute_repair(plan).await.unwrap();
        assert!(rep.failed.is_empty(), "{also:?}: {rep:?}");
        assert_eq!(rep.blobs_rebuilt + rep.parity_rebuilt, 2, "{also:?}");
        fx.assert_healthy().await;
        assert!(fx.v.plan_repair().await.unwrap().is_empty(), "{also:?}");
        assert!(fx.full_check().await.is_clean(), "{also:?}");
    }
}

/// What a repair came across is forgotten when a full check has looked at everything since.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_check_replaces_what_a_repair_noted() {
    let mut fx = fixture(4, 2).await;
    let (_, members) = fx.stripe_with(4);
    let (gone, bad) = (fx.blob_path(&members[0]), fx.blob_path(&members[2]));
    let (good_gone, good_bad) = (std::fs::read(&gone).unwrap(), std::fs::read(&bad).unwrap());
    std::fs::remove_file(&gone).unwrap();
    let mut b = good_bad.clone();
    b[70_000] ^= 1;
    std::fs::write(&bad, b).unwrap();
    let plan = fx.v.plan_repair().await.unwrap();
    assert_eq!(fx.v.execute_repair(plan).await.unwrap().failed.len(), 1);
    // Somebody puts both back, for example out of a backup of the disk.
    std::fs::write(&gone, good_gone).unwrap();
    std::fs::write(&bad, good_bad).unwrap();
    assert!(!fx.v.plan_repair().await.unwrap().is_empty());
    assert!(fx.full_check().await.is_clean());
    assert!(fx.v.plan_repair().await.unwrap().is_empty());
}

/// A new check begins without the last report. Damage from it that a quick check does not look at
/// used to be forgotten, and then "nothing needs repair".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quick_check_forgets_no_damage() {
    let mut fx = fixture(4, 2).await;
    let (_, members) = fx.stripe_with(4);
    let path = fx.blob_path(&members[1]);
    let good = std::fs::read(&path).unwrap();
    let mut b = good.clone();
    b[70_000] ^= 1;
    std::fs::write(&path, b).unwrap();
    assert_eq!(fx.full_check().await.damaged_blobs.len(), 1);
    let mut unseen = 0;
    for _ in 0..12 {
        let opts = CheckOptions {
            sample: Some(0.05),
            restart: true,
            ..Default::default()
        };
        let run = fx.v.check(&opts, Arc::new(AtomicBool::new(false)));
        let CheckOutcome::Finished(rep) = run.await.unwrap() else {
            panic!("paused")
        };
        unseen += rep.damaged_blobs.is_empty() as usize;
        let plan = fx.v.plan_repair().await.unwrap();
        assert_eq!(plan.stripes.len(), 1, "after {rep:?}");
    }
    assert!(unseen > 0, "one of the quick checks looked at other blobs");
    let plan = fx.v.plan_repair().await.unwrap();
    assert_eq!(fx.v.execute_repair(plan).await.unwrap().blobs_rebuilt, 1);
    assert_eq!(std::fs::read(&path).unwrap(), good);
    assert!(fx.v.plan_repair().await.unwrap().is_empty());
}

/// The watch that the other tests rely on does notice a key that is used twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_that_is_used_twice_is_noticed() {
    use locktight_core::backend::ObjectKind::Catalog;
    use locktight_core::crypto::{SecretKey32, VaultKeys};
    use locktight_core::format::BlobBuilder;
    let tmp = tempfile::tempdir().unwrap();
    let watch = || one_key::Watch::over(Arc::new(LocalBackend::new(&tmp.path().join("drive"))));
    let noticed = |seen: &one_key::Seen| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            seen.assert_one_content_per_key()
        }))
        .is_err()
    };
    let (b, seen) = watch();
    b.prepare().await.unwrap();
    b.put_named(Catalog, "a", rnd(100, 1).into()).await.unwrap();
    b.put_named(Catalog, "b", rnd(100, 1).into()).await.unwrap();
    b.put_named(Catalog, "c", rnd(100, 2).into()).await.unwrap();
    assert!(!noticed(&seen));
    let mut other = rnd(100, 2);
    other[99] ^= 1;
    b.put_named(Catalog, "d", other.into()).await.unwrap();
    assert!(noticed(&seen));

    let keys = VaultKeys::new(SecretKey32::random(), [7; 16]);
    let geometry = Geometry::new(BLOB).unwrap();
    let (b, seen) = watch();
    let id = keys.names().new_blob_id();
    for (text, twice) in [("one", false), ("one", false), ("two", true)] {
        let mut blob = BlobBuilder::with_id(&keys, geometry, 256 * 1024, id);
        blob.append(text.as_bytes());
        let mut up = b.begin_blob(&id, BLOB).await.unwrap();
        for c in blob.seal() {
            up.put_chunk(&c).await.unwrap();
        }
        up.abort().await;
        assert_eq!(noticed(&seen), twice, "{text}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn check_finds_flipped_bytes_and_repair_fixes_only_those_frames() {
    let mut fx = fixture(4, 2).await;
    let (_, members) = fx.stripe_with(4);
    let victim = members[2];
    let path = fx.blob_path(&victim);
    let mut bytes = std::fs::read(&path).unwrap();
    let good = bytes.clone();
    bytes[64 + 1000] ^= 0x55; // frame 0
    bytes[64 + 3 * 65552 + 17] ^= 0x01; // frame 3
    std::fs::write(&path, &bytes).unwrap();
    // A plain read fails on the damaged frames...
    let rep = fx.full_check().await;
    assert_eq!(rep.damaged_blobs.len(), 1, "{rep:?}");
    assert_eq!(rep.damaged_blobs[0].bad_frames, vec![0, 3]);
    assert!(!rep.files_affected.is_empty());
    assert!(rep.files_bad.is_empty());
    // ...and repair rebuilds just those two frames from the rest of the stripe.
    let plan = fx.v.plan_repair().await.unwrap();
    assert_eq!(plan.stripes.len(), 1);
    let sr = &plan.stripes[0];
    assert!(!sr.data[0].whole);
    assert_eq!(sr.ranges.len(), 2);
    assert!(
        plan.download_bytes < 2 * BLOB,
        "only frames are read: {}",
        plan.download_bytes
    );
    fx.v.execute_repair(plan).await.unwrap();
    assert_eq!(
        std::fs::read(&path).unwrap(),
        good,
        "bytes restored exactly"
    );
    // The damaged copy is in the trash, not deleted.
    let trashed = fx.drive_dir().join("Trash").join(blob_name(&victim));
    assert_eq!(std::fs::read(trashed).unwrap(), bytes);
    fx.assert_healthy().await;
    assert!(fx.full_check().await.is_clean());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn damaged_and_missing_parity_are_detected_and_recomputed() {
    let mut fx = fixture(4, 2).await;
    let rows = fx.v.catalog().all_parity().unwrap();
    let p0 = &rows[0];
    let q1 = rows
        .iter()
        .find(|r| r.stripe_id != p0.stripe_id && r.idx as u8 == 1)
        .unwrap();
    let path = fx.drive_dir().join(blob_name(&p0.object_id));
    let mut b = std::fs::read(&path).unwrap();
    b[500_000] ^= 0xFF;
    std::fs::write(&path, &b).unwrap();
    std::fs::remove_file(fx.drive_dir().join(blob_name(&q1.object_id))).unwrap();
    let rep = fx.full_check().await;
    assert_eq!(rep.damaged_parity.len(), 2, "{rep:?}");
    assert!(rep.damaged_parity.iter().any(|d| d.bad_hash));
    assert!(rep.damaged_parity.iter().any(|d| d.missing));
    assert!(rep.damaged_blobs.is_empty() && rep.files_affected.is_empty());
    let plan = fx.v.plan_repair().await.unwrap();
    assert_eq!(plan.stripes.len(), 2);
    let r = fx.v.execute_repair(plan).await.unwrap();
    assert_eq!(r.parity_rebuilt, 2);
    fx.assert_healthy().await;
    let on_drive = fx.v.remote_parity().await.unwrap().len();
    assert_eq!(on_drive, fx.v.catalog().all_parity().unwrap().len());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_active_tail_is_restored_from_this_macs_copy() {
    let mut fx = fixture(4, 2).await;
    let tail = fx.v.catalog().active_tail().unwrap().unwrap();
    std::fs::remove_file(fx.blob_path(&tail.blob_id)).unwrap();
    let plan = fx.v.plan_repair().await.unwrap();
    assert_eq!(plan.tail, Some(tail.blob_id));
    assert_eq!(plan.download_bytes, 0);
    fx.v.execute_repair(plan).await.unwrap();
    fx.assert_healthy().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn check_pauses_and_resumes_without_downloading_again() {
    let mut fx = fixture(4, 2).await;
    let objects =
        fx.v.catalog()
            .blobs()
            .unwrap()
            .iter()
            .filter(|b| b.state != BlobState::PendingGc)
            .count()
            + fx.v.catalog().all_parity().unwrap().len();
    let plan = fx.v.plan_check(&CheckOptions::default()).unwrap();
    assert!(!plan.resuming);
    assert_eq!(plan.objects_remaining, objects);
    assert_eq!(plan.bytes_remaining, objects as u64 * BLOB);
    assert!(plan.notice().contains("downloads about"));
    // Pause once about 40% has been downloaded.
    let cancel = Arc::new(AtomicBool::new(false));
    let progress = fx.v.progress.clone();
    let c2 = cancel.clone();
    let watcher = tokio::spawn(async move {
        loop {
            if locktight_core::progress::Progress::get(&progress.bytes_downloaded)
                > objects as u64 * BLOB * 2 / 5
            {
                c2.store(true, Ordering::Relaxed);
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    });
    let first = fx.v.check(&CheckOptions::default(), cancel).await.unwrap();
    watcher.abort();
    let paused = match first {
        CheckOutcome::Paused(r) => r,
        CheckOutcome::Finished(_) => panic!("expected a pause"),
    };
    assert!(paused.objects_checked > 0 && (paused.objects_checked as usize) < objects);
    // Continue: only the rest is downloaded (plus at most the object interrupted halfway).
    let plan = fx.v.plan_check(&CheckOptions::default()).unwrap();
    assert!(plan.resuming);
    assert_eq!(
        plan.objects_remaining,
        objects - paused.objects_checked as usize
    );
    // To look at what another check would do changes nothing.
    for (sample, restart) in [(Some(0.05), false), (None, true)] {
        let opts = CheckOptions {
            sample,
            restart,
            ..Default::default()
        };
        let other = fx.v.plan_check(&opts).unwrap();
        assert_eq!(other.discards, Some(paused.objects_checked as usize));
        assert!(!other.resuming && other.notice().contains("cannot be continued"));
        let again = fx.v.plan_check(&CheckOptions::default()).unwrap();
        assert!(again.resuming && again.discards.is_none());
        assert_eq!(again.objects_remaining, plan.objects_remaining);
    }
    let second =
        fx.v.check(&CheckOptions::default(), Arc::new(AtomicBool::new(false)))
            .await
            .unwrap();
    let done = match second {
        CheckOutcome::Finished(r) => r,
        CheckOutcome::Paused(_) => panic!("expected to finish"),
    };
    assert_eq!(done.objects_checked as usize, objects);
    assert!(done.bytes_downloaded <= (objects as u64 + 1) * BLOB);
    assert!(done.is_clean(), "{done:?}");
    assert_eq!(done.files_verified as usize, fx.files.len(), "{done:?}");
    assert_eq!(done.files_unverified, 0);
    // A change while paused: new blobs are added to the remaining list.
    let cancel = Arc::new(AtomicBool::new(true));
    let r =
        fx.v.check(
            &CheckOptions {
                restart: true,
                ..Default::default()
            },
            cancel,
        )
        .await
        .unwrap();
    assert!(matches!(r, CheckOutcome::Paused(_)));
    let extra = fx.root.join("extra.bin");
    std::fs::write(&extra, rnd(2 * BLOB as usize, 99)).unwrap();
    let plan = fx.v.plan_put(&[extra], "/later").unwrap();
    fx.v.execute_put(plan).await.unwrap();
    let after = fx.v.plan_check(&CheckOptions::default()).unwrap();
    assert!(after.resuming);
    let objects2 =
        fx.v.catalog()
            .blobs()
            .unwrap()
            .iter()
            .filter(|b| b.state != BlobState::PendingGc)
            .count()
            + fx.v.catalog().all_parity().unwrap().len();
    assert_eq!(after.objects_remaining, objects2);
    match fx
        .v
        .check(&CheckOptions::default(), Arc::new(AtomicBool::new(false)))
        .await
        .unwrap()
    {
        CheckOutcome::Finished(r) => assert!(r.is_clean(), "{r:?}"),
        CheckOutcome::Paused(_) => panic!("expected to finish"),
    }
}

/// Two Macs can both make a version with the same number, and only one of them stays. A check that
/// was paused with the other one goes on with what is there now.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_paused_check_follows_another_list_of_the_same_number() {
    let mut fx = fixture(3, 1).await;
    let stopped = Arc::new(AtomicBool::new(true));
    let r = fx.v.check(&CheckOptions::default(), stopped).await.unwrap();
    assert!(matches!(r, CheckOutcome::Paused(_)));
    let p = (fx.home.vault_dir(&fx.id)).join("check/state.json");
    let mut st: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    let version = st["catalog_version"].clone();
    let own = st["queue"].as_array().unwrap().clone();
    let theirs = serde_json::json!({"Blob": {"id": "00112233445566778899aabbccddeeff"}});
    st["queue"] = [vec![theirs], own[1..].to_vec()].concat().into();
    st["commit"] = "another".into();
    st.as_object_mut().unwrap().remove("sum");
    std::fs::write(&p, st.to_string()).unwrap();
    let options = CheckOptions::default();
    let goes_on = fx.v.check(&options, Arc::default());
    let r = tokio::time::timeout(Duration::from_secs(60), goes_on).await;
    let CheckOutcome::Finished(r) = r.expect("it never ends").unwrap() else {
        panic!("paused");
    };
    assert_eq!(serde_json::json!(fx.v.version()), version);
    assert!(r.is_clean() && r.files_unverified == 0, "{r:?}");
    assert_eq!(r.files_verified as usize, fx.files.len());
    assert_eq!(r.objects_checked as usize, own.len());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sample_checks_a_fraction() {
    let mut fx = fixture(4, 2).await;
    let opts = CheckOptions {
        sample: Some(0.25),
        restart: true,
        ..Default::default()
    };
    let plan = fx.v.plan_check(&opts).unwrap();
    let all =
        fx.v.plan_check(&CheckOptions {
            restart: true,
            ..Default::default()
        })
        .unwrap();
    assert!(plan.objects_remaining < all.objects_remaining);
    assert!(plan.objects_remaining >= 1);
    match fx
        .v
        .check(&opts, Arc::new(AtomicBool::new(false)))
        .await
        .unwrap()
    {
        CheckOutcome::Finished(r) => {
            assert!(r.is_clean(), "{r:?}");
            assert_eq!(r.objects_checked as usize, plan.objects_remaining);
        }
        CheckOutcome::Paused(_) => panic!(),
    }
    // Who asks for a check and gets the rest of a paused quick one is told.
    let stopped = Arc::new(AtomicBool::new(true));
    fx.v.check(&opts, stopped).await.unwrap();
    let plan = fx.v.plan_check(&CheckOptions::default()).unwrap();
    assert!(plan.resuming && plan.notice().contains("paused quick check"));
    assert!(!all.notice().contains("quick"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_parity_rebuilds_one_loss() {
    let mut fx = fixture(5, 1).await;
    let (_, members) = fx.stripe_with(3);
    std::fs::remove_file(fx.blob_path(&members[0])).unwrap();
    let plan = fx.v.plan_repair().await.unwrap();
    assert!(plan.unrepairable.is_empty(), "{:?}", plan.unrepairable);
    fx.v.execute_repair(plan).await.unwrap();
    fx.assert_healthy().await;
    std::fs::remove_file(fx.blob_path(&members[0])).unwrap();
    std::fs::remove_file(fx.blob_path(&members[1])).unwrap();
    let plan = fx.v.plan_repair().await.unwrap();
    assert_eq!(plan.unrepairable.len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_can_keep_dead_blobs_instead_of_downloading() {
    let mut fx = fixture(4, 1).await;
    // big1.bin fills whole blobs that share parity groups with live blobs.
    let plan = fx.v.plan_rm(&["/data/big1.bin".into()], false).unwrap();
    fx.v.execute_rm(plan).await.unwrap();
    fx.files.remove("/data/big1.bin");
    let normal = fx.v.plan_gc(None).await.unwrap();
    assert!(
        normal.parity.download_bytes > 0,
        "the default folds blobs out"
    );
    let plan = fx.v.plan_gc_with(None, true).await.unwrap();
    assert_eq!(plan.parity.download_bytes, 0, "nothing downloaded");
    assert_eq!(plan.parity.stripes_updated, 0);
    assert!(
        plan.changes
            .notes
            .iter()
            .any(|n| n.contains("stay on Drive")),
        "{:?}",
        plan.changes.notes
    );
    let before = std::fs::read_dir(fx.drive_dir()).unwrap().count();
    fx.v.execute_gc(plan).await.unwrap();
    assert_eq!(std::fs::read_dir(fx.drive_dir()).unwrap().count(), before);
    fx.assert_healthy().await;
    // Once every file is gone, whole groups are empty and go without any download.
    let all: Vec<String> = fx.files.keys().cloned().collect();
    let plan = fx.v.plan_rm(&all, false).unwrap();
    fx.v.execute_rm(plan).await.unwrap();
    fx.files.clear();
    let plan = fx.v.plan_gc_with(None, true).await.unwrap();
    assert_eq!(plan.parity.download_bytes, 0);
    assert!(plan.parity.stripes_dropped > 0);
    assert!(
        !plan
            .changes
            .notes
            .iter()
            .any(|n| n.contains("stay on Drive"))
    );
    fx.v.execute_gc(plan).await.unwrap();
    fx.assert_healthy().await;
    assert_eq!(fx.v.catalog().stripes().unwrap().len(), 0);
}

fn _unused(_: &Path) {}
