//! End-to-end smoke test against the local (mock Drive) backend.

use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

fn settings() -> Settings {
    Settings { retry: RetryPolicy::fast(), lease_settle: Duration::ZERO, upload_chunk: 256 * 1024, ..Default::default() }
}

fn write(p: &Path, data: &[u8]) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, data).unwrap();
}

fn tree_eq(a: &Path, b: &Path) {
    let mut ea: Vec<_> = std::fs::read_dir(a).unwrap().map(|e| e.unwrap().file_name()).collect();
    let mut eb: Vec<_> = std::fs::read_dir(b).unwrap().map(|e| e.unwrap().file_name()).collect();
    ea.sort();
    eb.sort();
    assert_eq!(ea, eb, "entries differ in {}", a.display());
    for n in ea {
        let (pa, pb) = (a.join(&n), b.join(&n));
        if pa.is_dir() {
            tree_eq(&pa, &pb);
        } else {
            assert_eq!(std::fs::read(&pa).unwrap(), std::fs::read(&pb).unwrap(), "{}", pa.display());
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn put_get_rm_undelete_recover() {
    let tmp = tempfile::tempdir().unwrap();
    let drive = tmp.path().join("drive");
    let home = Home::new(tmp.path().join("home")).unwrap();
    let src = tmp.path().join("src/Project");
    write(&src.join("a.txt"), b"hello world");
    write(&src.join("empty"), b"");
    write(&src.join("sub/deep/b.log"), &b"log line\n".repeat(200_000));
    let mut rnd = vec![0u8; 3_000_000];
    locktight_core::crypto::fill_random(&mut rnd);
    write(&src.join("sub/random.bin"), &rnd);
    write(&src.join(".DS_Store"), b"junk");
    std::os::unix::fs::symlink("a.txt", src.join("link")).unwrap();

    let id = new_vault_id();
    let backend: DynBackend = Arc::new(LocalBackend::new(&drive, &id));
    let geometry = Geometry::new(1024 * 1024).unwrap();
    let (mut v, seed) = Vault::create(
        &home,
        BackendSpec::Local { path: drive.clone() },
        backend.clone(),
        id,
        b"pw",
        geometry,
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();

    let plan = v.plan_put(std::slice::from_ref(&src), "/").unwrap();
    assert_eq!(plan.changes.added.len(), 5, "{}", plan.changes.render(50));
    assert!(plan.changes.notes.iter().any(|n| n.contains("skipped")));
    let rep = v.execute_put(plan).await.unwrap();
    assert!(rep.bytes_stored < rep.bytes_in, "log file should compress");
    assert!(rep.blobs_written >= 3);

    let out = tmp.path().join("out");
    std::fs::create_dir_all(&out).unwrap();
    v.get("/Project", &out, false).await.unwrap();
    std::fs::remove_file(src.join(".DS_Store")).unwrap();
    tree_eq(&src, &out.join("Project"));
    assert_eq!(std::fs::read_link(out.join("Project/link")).unwrap().to_str().unwrap(), "a.txt");

    // Re-putting identical content is a no-op; modified content is an overwrite.
    let plan = v.plan_put(std::slice::from_ref(&src), "/").unwrap();
    assert!(plan.changes.is_empty(), "{}", plan.changes.render(50));
    write(&src.join("a.txt"), b"hello again");
    let plan = v.plan_put(std::slice::from_ref(&src), "/").unwrap();
    assert_eq!(plan.changes.overwritten.len(), 1);
    v.execute_put(plan).await.unwrap();
    assert_eq!(v.read_to_memory("/Project/a.txt").await.unwrap(), b"hello again");

    // Soft delete + undelete.
    let plan = v.plan_rm(&["/Project/sub".into()], true).unwrap();
    assert_eq!(plan.changes.deleted.len(), 2);
    v.execute_rm(plan).await.unwrap();
    assert!(v.catalog().resolve("/Project/sub/random.bin").unwrap().is_none());
    v.undelete("/Project/sub").await.unwrap();
    assert_eq!(v.read_to_memory("/Project/sub/random.bin").await.unwrap(), rnd);

    let rep = v.verify(true).await.unwrap();
    assert!(rep.is_clean(), "{rep:?}");
    assert!(rep.orphan_blobs.is_empty(), "{rep:?}");
    drop(v);

    // Unlock with the passphrase; a wrong passphrase fails.
    assert!(Vault::unlock(&home, id, backend.clone(), b"nope", settings()).await.is_err());
    let mut v = Vault::unlock(&home, id, backend.clone(), b"pw", settings()).await.unwrap();
    assert_eq!(v.read_to_memory("/Project/a.txt").await.unwrap(), b"hello again");
    drop(v);

    // A brand-new Mac recovers with only the 24 words.
    let home2 = Home::new(tmp.path().join("home2")).unwrap();
    let mut v2 = Vault::recover(
        &home2,
        BackendSpec::Local { path: drive.clone() },
        backend.clone(),
        id,
        &seed.to_words(),
        b"new pw",
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    let out2 = tmp.path().join("out2");
    std::fs::create_dir_all(&out2).unwrap();
    v2.get("/Project", &out2, false).await.unwrap();
    tree_eq(&src, &out2.join("Project"));
}
