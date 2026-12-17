//! Two Macs sharing one vault: lease exclusion and recovery from a commit that never reached
//! Drive while the other Mac published its own.

use locktight_core::Error;
use locktight_core::backend::faulty::FaultyBackend;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, ObjectKind, RetryPolicy};
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::lease::Lease;
use locktight_core::vault::{Settings, SyncOutcome, Vault, new_vault_id};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

fn settings() -> Settings {
    Settings { retry: RetryPolicy::fast(), lease_settle: Duration::ZERO, upload_chunk: 256 * 1024, ..Default::default() }
}

async fn put_file(v: &mut Vault, dir: &Path, name: &str, data: &[u8]) -> locktight_core::Result<u64> {
    let p = dir.join(name);
    std::fs::write(&p, data).unwrap();
    let plan = v.plan_put(&[p], "/")?;
    Ok(v.execute_put(plan).await?.version)
}

fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

struct Two {
    tmp: tempfile::TempDir,
    files: std::path::PathBuf,
    a: Vault,
    b: Vault,
    fa: Arc<FaultyBackend>,
    home_b: Home,
    id: [u8; 16],
    backend_b: DynBackend,
}

async fn two_macs() -> Two {
    let tmp = tempfile::tempdir().unwrap();
    let drive = tmp.path().join("drive");
    let files = tmp.path().join("files");
    std::fs::create_dir_all(&files).unwrap();
    let id = new_vault_id();
    let spec = BackendSpec::Local { path: drive.clone() };
    let fa = Arc::new(FaultyBackend::new(Arc::new(LocalBackend::new(&drive, &id)), 0.0, 1));
    let backend_a: DynBackend = fa.clone();
    let backend_b: DynBackend = Arc::new(LocalBackend::new(&drive, &id));
    let home_a = Home::new(tmp.path().join("mac-a")).unwrap();
    let home_b = Home::new(tmp.path().join("mac-b")).unwrap();
    let (mut a, seed) = Vault::create(
        &home_a,
        spec.clone(),
        backend_a,
        id,
        b"pw-a",
        Geometry::new(1024 * 1024).unwrap(),
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    put_file(&mut a, &files, "x.bin", &pattern(1, 300_000)).await.unwrap();
    let b = Vault::recover(&home_b, spec, backend_b.clone(), id, &seed.to_words(), b"pw-b", KdfParams::INSECURE_FAST, settings())
        .await
        .unwrap();
    Two { tmp, files, a, b, fa, home_b, id, backend_b }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lease_excludes_other_mac_until_forced() {
    let mut t = two_macs().await;
    // Mac A holds the lease (e.g. a long upload in progress).
    let holder_a = "mac-a-install";
    let lease = Lease::acquire(t.a.backend().clone(), holder_a, 900, Duration::ZERO, false, RetryPolicy::fast())
        .await
        .unwrap();
    let err = put_file(&mut t.b, &t.files, "y.bin", b"from b").await.unwrap_err();
    assert!(matches!(err, Error::Locked(_)), "{err:?}");
    // Reading never needs the lease.
    assert_eq!(t.b.read_to_memory("/x.bin").await.unwrap(), pattern(1, 300_000));
    // An explicit takeover works (the user confirms the other Mac is gone).
    drop(t.b);
    let s = Settings { force_unlock: true, ..settings() };
    let mut b = Vault::unlock(&t.home_b, t.id, t.backend_b.clone(), b"pw-b", s).await.unwrap();
    put_file(&mut b, &t.files, "y.bin", b"from b").await.unwrap();
    drop(lease);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unpublished_commit_loses_to_the_other_macs_snapshot() {
    let mut t = two_macs().await;
    // Mac A commits locally, but the snapshot upload never happens (crash / network loss).
    t.fa.set_fail_put_kind(Some(ObjectKind::Catalog));
    let v_before = t.a.version();
    assert!(put_file(&mut t.a, &t.files, "y.bin", &pattern(2, 500_000)).await.is_err());
    assert_eq!(t.a.version(), v_before + 1, "A's commit exists only locally");
    t.fa.set_fail_put_kind(None);

    // Meanwhile Mac B publishes its own change with the same version number.
    let vb = put_file(&mut t.b, &t.files, "z.bin", &pattern(3, 700_000)).await.unwrap();
    assert_eq!(vb, t.a.version(), "both Macs produced the same version number");

    // Mac A comes back: it must notice the snapshot on Drive is not its own and adopt it,
    // instead of building on its unpublished catalog (which would drop z.bin).
    put_file(&mut t.a, &t.files, "w.bin", b"after reconnect").await.unwrap();
    assert!(t.a.catalog().resolve("/y.bin").unwrap().is_none(), "A's unpublished file must be gone");
    assert_eq!(t.a.read_to_memory("/z.bin").await.unwrap(), pattern(3, 700_000));
    assert_eq!(t.a.read_to_memory("/x.bin").await.unwrap(), pattern(1, 300_000));

    // GC removes the blobs A uploaded for y.bin, and nothing B still needs.
    let plan = t.a.plan_gc(None).await.unwrap();
    assert!(!plan.orphans.is_empty(), "y.bin's blob should be an orphan");
    t.a.execute_gc(plan).await.unwrap();
    let rep = t.a.verify(true).await.unwrap();
    assert!(rep.is_clean() && rep.orphan_blobs.is_empty(), "{rep:?}");

    // Mac B sees the same final state.
    t.b.sync_down(false).await.unwrap();
    assert_eq!(t.b.read_to_memory("/z.bin").await.unwrap(), pattern(3, 700_000));
    assert_eq!(t.b.read_to_memory("/w.bin").await.unwrap(), b"after reconnect");
    assert!(t.b.verify(true).await.unwrap().is_clean());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_commit_is_published_by_next_write() {
    let mut t = two_macs().await;
    // A's commit never reached Drive; nobody else wrote. A's next write publishes it first.
    t.fa.set_fail_put_kind(Some(ObjectKind::Catalog));
    assert!(put_file(&mut t.a, &t.files, "y.bin", b"only on A").await.is_err());
    t.fa.set_fail_put_kind(None);
    // The next write on A publishes the pending commit before doing its own work.
    put_file(&mut t.a, &t.files, "w.bin", b"second").await.unwrap();
    assert_eq!(t.a.read_to_memory("/y.bin").await.unwrap(), b"only on A");
    t.b.sync_down(false).await.unwrap();
    assert_eq!(t.b.read_to_memory("/y.bin").await.unwrap(), b"only on A");
    assert_eq!(t.b.read_to_memory("/w.bin").await.unwrap(), b"second");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uploaded_but_unrecorded_snapshot_is_recognised_as_own() {
    let mut t = two_macs().await;
    let v = put_file(&mut t.a, &t.files, "y.bin", b"uploaded").await.unwrap();
    // Simulate a crash right after the snapshot upload, before state.json recorded it.
    drop(t.a);
    let home_a = Home::new(t.tmp.path().join("mac-a")).unwrap();
    let state_path = home_a.vault_dir(&t.id).join("state.json");
    let state = std::fs::read_to_string(&state_path).unwrap();
    let edited = state.replace(&format!("\"uploaded_version\": {v}"), &format!("\"uploaded_version\": {}", v - 1));
    assert_ne!(state, edited, "state.json format changed: {state}");
    std::fs::write(&state_path, edited).unwrap();
    let mut a = Vault::unlock(&home_a, t.id, t.fa.clone(), b"pw-a", settings()).await.unwrap();
    // Drive's snapshot has the same version and the same commit id: it is ours, no download.
    assert_eq!(a.sync_down(true).await.unwrap(), SyncOutcome::UpToDate);
    assert_eq!(a.read_to_memory("/y.bin").await.unwrap(), b"uploaded");
    put_file(&mut a, &t.files, "w.bin", b"next").await.unwrap();
    assert!(a.verify(true).await.unwrap().is_clean());
}
