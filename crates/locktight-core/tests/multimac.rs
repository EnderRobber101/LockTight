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
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        upload_chunk: 256 * 1024,
        ..Default::default()
    }
}

async fn put_file(
    v: &mut Vault,
    dir: &Path,
    name: &str,
    data: &[u8],
) -> locktight_core::Result<u64> {
    let p = dir.join(name);
    std::fs::write(&p, data).unwrap();
    let plan = v.plan_put(&[p], "/")?;
    Ok(v.execute_put(plan).await?.version)
}

fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

struct Two {
    tmp: tempfile::TempDir,
    files: std::path::PathBuf,
    a: Vault,
    b: Vault,
    fa: Arc<FaultyBackend>,
    _home_b: Home,
    id: [u8; 16],
    backend_b: DynBackend,
}

async fn two_macs() -> Two {
    let tmp = tempfile::tempdir().unwrap();
    let drive = tmp.path().join("drive");
    let files = tmp.path().join("files");
    std::fs::create_dir_all(&files).unwrap();
    let id = new_vault_id();
    let spec = BackendSpec::Local {
        path: drive.clone(),
    };
    let fa = Arc::new(FaultyBackend::new(
        Arc::new(LocalBackend::new(&drive)),
        0.0,
        1,
    ));
    let backend_a: DynBackend = fa.clone();
    let backend_b: DynBackend = Arc::new(LocalBackend::new(&drive));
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
    put_file(&mut a, &files, "x.bin", &pattern(1, 300_000))
        .await
        .unwrap();
    let b = Vault::recover(
        &home_b,
        spec,
        backend_b.clone(),
        &seed.to_words(),
        b"pw-b",
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    Two {
        tmp,
        files,
        a,
        b,
        fa,
        _home_b: home_b,
        id,
        backend_b,
    }
}

async fn listing(b: &DynBackend) -> Vec<(String, u64)> {
    let mut v: Vec<(String, u64)> = b
        .list()
        .await
        .unwrap()
        .into_iter()
        .map(|o| (o.name, o.size))
        .collect();
    v.sort();
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovered_mac_is_read_only_until_it_takes_over_from_a_stopped_writer() {
    let mut t = two_macs().await;
    // B joined with the recovery kit: it reads, but cannot write.
    assert!(!t.b.writer_status().unwrap().this_mac_writes);
    assert_eq!(
        t.b.read_to_memory("/x.bin").await.unwrap(),
        pattern(1, 300_000)
    );
    let before = listing(&t.backend_b).await;
    let err = put_file(&mut t.b, &t.files, "y.bin", b"from b")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::ReadOnly(_)), "{err:?}");
    assert_eq!(
        listing(&t.backend_b).await,
        before,
        "a refused write writes nothing"
    );

    // While A is working (its lease is live), B cannot take over, even with --force-unlock.
    let lease = Lease::acquire(
        t.a.backend().clone(),
        t.a.lock_codec(),
        "mac-a-install",
        900,
        Duration::ZERO,
        false,
        RetryPolicy::fast(),
    )
    .await
    .unwrap();
    let plan = t.b.plan_takeover().await.unwrap();
    assert!(plan.other_busy_until.is_some());
    assert!(!plan.this_mac_writes);
    t.b.settings.force_unlock = true;
    let err = t.b.take_over_writer(plan.token, true).await.unwrap_err();
    assert!(matches!(err, Error::Locked(_)), "{err:?}");
    t.b.settings.force_unlock = false;
    // The person must confirm the other Mac has stopped.
    lease.release().await.unwrap();
    let plan = t.b.plan_takeover().await.unwrap();
    assert!(plan.other_busy_until.is_none());
    assert!(matches!(
        t.b.take_over_writer(plan.token, false).await,
        Err(Error::Invalid(_))
    ));
    // A token from before a change is refused.
    put_file(&mut t.a, &t.files, "a2.bin", b"a again")
        .await
        .unwrap();
    assert!(matches!(
        t.b.take_over_writer(plan.token, true).await,
        Err(Error::Stale(_))
    ));
    let plan = t.b.plan_takeover().await.unwrap();
    t.b.take_over_writer(plan.token, true).await.unwrap();
    assert!(t.b.writer_status().unwrap().this_mac_writes);
    put_file(&mut t.b, &t.files, "y.bin", b"from b")
        .await
        .unwrap();

    // A lost its write access: it refuses before writing, and still reads.
    let before = listing(&t.backend_b).await;
    let err = put_file(&mut t.a, &t.files, "z.bin", b"from a")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::ReadOnly(_)), "{err:?}");
    assert_eq!(listing(&t.backend_b).await, before);
    assert_eq!(t.a.read_to_memory("/y.bin").await.unwrap(), b"from b");
    assert!(!t.a.writer_status().unwrap().this_mac_writes);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_operation_on_the_same_mac_fails_before_writing() {
    let mut t = two_macs().await;
    let home_a = Home::new(t.tmp.path().join("mac-a")).unwrap();
    // A second handle on the same vault and Mac (the app's mount and a Terminal command).
    let mut a2 = Vault::unlock(&home_a, t.id, t.fa.clone(), b"pw-a", settings())
        .await
        .unwrap();
    let commit = t.a.hold_write().await.unwrap();
    assert!(commit.is_some());
    let before = listing(&t.backend_b).await;
    let err = put_file(&mut a2, &t.files, "y.bin", b"second")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Busy(_)), "{err:?}");
    let plan = a2.plan_rm(&["/x.bin".to_string()], false).unwrap();
    assert!(matches!(a2.execute_rm(plan).await, Err(Error::Busy(_))));
    assert_eq!(listing(&t.backend_b).await, before, "nothing was written");
    t.a.end_hold().await.unwrap();
    put_file(&mut a2, &t.files, "y.bin", b"second")
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_lease_never_overwrites_another_holder() {
    let t = two_macs().await;
    let b = t.a.backend().clone();
    let x = Lease::acquire(
        b.clone(),
        t.a.lock_codec(),
        "install-x",
        3,
        Duration::ZERO,
        false,
        RetryPolicy::fast(),
    )
    .await
    .unwrap();
    // Y takes over explicitly (the person confirmed X is gone).
    let y = Lease::acquire(
        b.clone(),
        t.a.lock_codec(),
        "install-y",
        900,
        Duration::ZERO,
        true,
        RetryPolicy::fast(),
    )
    .await
    .unwrap();
    // X's refresher notices within a refresh period and stops; X cannot publish.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(matches!(x.confirm().await, Err(Error::Locked(_))));
    // Releasing X leaves Y's record alone.
    x.release().await.unwrap();
    let holder = locktight_core::lease::current_holder(&b, &t.a.lock_codec(), &RetryPolicy::fast())
        .await
        .unwrap();
    assert_eq!(holder.map(|h| h.0).as_deref(), Some("install-y"));
    y.confirm().await.unwrap();
    y.release().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unpublished_commit_waits_for_a_reviewed_resume() {
    let mut t = two_macs().await;
    let published = t.a.version();
    t.fa.set_fail_put_kind(Some(ObjectKind::Catalog));
    assert!(
        put_file(&mut t.a, &t.files, "y.bin", b"only on A")
            .await
            .is_err()
    );
    t.fa.set_fail_put_kind(None);
    let pending = t.a.pending_work().unwrap();
    assert_eq!(pending.publish_version, Some(published + 1));

    // Another write refuses before writing anything.
    let before = listing(&t.backend_b).await;
    let err = put_file(&mut t.a, &t.files, "w.bin", b"second")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::PendingUpload(_)), "{err:?}");
    assert_eq!(listing(&t.backend_b).await, before);
    // Opening and syncing do not publish it either.
    drop(t.a);
    let home_a = Home::new(t.tmp.path().join("mac-a")).unwrap();
    let mut a = Vault::unlock(&home_a, t.id, t.fa.clone(), b"pw-a", settings())
        .await
        .unwrap();
    assert_eq!(
        a.sync_down(false).await.unwrap(),
        SyncOutcome::LocalAheadReadOnly(published + 1)
    );
    assert_eq!(listing(&t.backend_b).await, before);
    t.b.sync_down(false).await.unwrap();
    assert!(t.b.catalog().resolve("/y.bin").unwrap().is_none());

    // Resume shows what it will publish; a stale token writes nothing; the right one publishes.
    let plan = a.plan_resume().await.unwrap();
    assert_eq!(plan.publish_version, Some(published + 1));
    assert_eq!(plan.remote_version, published);
    assert_eq!(plan.changes.added.len(), 1);
    assert_eq!(plan.changes.added[0].path, "/y.bin");
    assert!(matches!(
        a.execute_resume(plan.token ^ 1).await,
        Err(Error::Stale(_))
    ));
    assert_eq!(listing(&t.backend_b).await, before);
    let rep = a.execute_resume(plan.token).await.unwrap();
    assert_eq!(rep.published, Some(published + 1));
    assert!(a.pending_work().unwrap().is_empty());
    t.b.sync_down(false).await.unwrap();
    assert_eq!(t.b.read_to_memory("/y.bin").await.unwrap(), b"only on A");
    put_file(&mut a, &t.files, "w.bin", b"second")
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unpublished_commit_loses_to_the_new_writers_catalog() {
    let mut t = two_macs().await;
    // A commits locally, but the snapshot upload never happens; then A stops.
    t.fa.set_fail_put_kind(Some(ObjectKind::Catalog));
    assert!(
        put_file(&mut t.a, &t.files, "y.bin", &pattern(2, 500_000))
            .await
            .is_err()
    );
    t.fa.set_fail_put_kind(None);
    // B takes over and publishes its own change.
    let plan = t.b.plan_takeover().await.unwrap();
    t.b.take_over_writer(plan.token, true).await.unwrap();
    put_file(&mut t.b, &t.files, "z.bin", &pattern(3, 700_000))
        .await
        .unwrap();
    // A comes back: it adopts B's catalog (dropping its unpublished one) and is read-only.
    assert!(matches!(
        t.a.sync_down(false).await.unwrap(),
        SyncOutcome::Downloaded(_)
    ));
    assert!(t.a.catalog().resolve("/y.bin").unwrap().is_none());
    assert_eq!(
        t.a.read_to_memory("/z.bin").await.unwrap(),
        pattern(3, 700_000)
    );
    assert!(matches!(
        put_file(&mut t.a, &t.files, "w.bin", b"x").await,
        Err(Error::ReadOnly(_))
    ));
    // The writer's Clean Up removes the blob A uploaded for y.bin.
    let plan = t.b.plan_gc(None).await.unwrap();
    assert!(!plan.orphans.is_empty(), "y.bin's blob should be an orphan");
    t.b.execute_gc(plan).await.unwrap();
    let rep = t.b.verify(true).await.unwrap();
    assert!(rep.is_clean() && rep.orphan_blobs.is_empty(), "{rep:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_current_catalog_is_recovered_from_this_macs_copy() {
    let mut t = two_macs().await;
    let v = put_file(&mut t.a, &t.files, "y.bin", b"latest")
        .await
        .unwrap();
    // The newest catalog snapshot disappears from storage.
    let name = t.a.object_names().snapshot(v);
    let drive = t.tmp.path().join("drive/LockTight");
    std::fs::remove_file(drive.join(&name)).unwrap();
    // Ordinary rollback checks stop every write.
    let err = put_file(&mut t.a, &t.files, "w.bin", b"x")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Rollback(_)), "{err:?}");
    // The recovery flow shows this Mac's copy and what storage holds.
    let plan = t.a.plan_catalog_recovery().await.unwrap();
    assert!(plan.allowed, "{}", plan.reason);
    assert_eq!(plan.local_version, v);
    assert!(plan.local_created.is_some());
    assert_eq!(plan.remote_versions.last().copied(), Some(v - 1));
    assert_eq!(plan.missing_blobs, 0);
    assert!(matches!(
        t.a.recover_catalog_from_local(plan.token ^ 1).await,
        Err(Error::Stale(_))
    ));
    assert_eq!(t.a.recover_catalog_from_local(plan.token).await.unwrap(), v);
    assert!(drive.join(&name).exists());
    put_file(&mut t.a, &t.files, "w.bin", b"x").await.unwrap();
    t.b.sync_down(false).await.unwrap();
    assert_eq!(t.b.read_to_memory("/y.bin").await.unwrap(), b"latest");
    // With storage's copy present, recovery is not offered.
    let plan = t.a.plan_catalog_recovery().await.unwrap();
    assert!(!plan.allowed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uploaded_but_unrecorded_snapshot_is_recognised_as_own() {
    let mut t = two_macs().await;
    let v = put_file(&mut t.a, &t.files, "y.bin", b"uploaded")
        .await
        .unwrap();
    // Simulate a crash right after the snapshot upload, before state.json recorded it.
    drop(t.a);
    let home_a = Home::new(t.tmp.path().join("mac-a")).unwrap();
    let state_path = home_a.vault_dir(&t.id).join("state.json");
    let state = std::fs::read_to_string(&state_path).unwrap();
    let edited = state.replace(
        &format!("\"uploaded_version\": {v}"),
        &format!("\"uploaded_version\": {}", v - 1),
    );
    assert_ne!(state, edited, "state.json format changed: {state}");
    std::fs::write(&state_path, edited).unwrap();
    let mut a = Vault::unlock(&home_a, t.id, t.fa.clone(), b"pw-a", settings())
        .await
        .unwrap();
    // Drive's snapshot has the same version and the same commit id: it is ours, no download.
    assert_eq!(a.sync_down(false).await.unwrap(), SyncOutcome::UpToDate);
    assert_eq!(a.read_to_memory("/y.bin").await.unwrap(), b"uploaded");
    put_file(&mut a, &t.files, "w.bin", b"next").await.unwrap();
    assert!(a.verify(true).await.unwrap().is_clean());
}
