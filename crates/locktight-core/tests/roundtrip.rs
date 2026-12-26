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
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        upload_chunk: 256 * 1024,
        ..Default::default()
    }
}

fn write(p: &Path, data: &[u8]) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, data).unwrap();
}

fn tree_eq(a: &Path, b: &Path) {
    let mut ea: Vec<_> = std::fs::read_dir(a)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    let mut eb: Vec<_> = std::fs::read_dir(b)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    ea.sort();
    eb.sort();
    assert_eq!(ea, eb, "entries differ in {}", a.display());
    for n in ea {
        let (pa, pb) = (a.join(&n), b.join(&n));
        if pa.is_dir() {
            tree_eq(&pa, &pb);
        } else {
            assert_eq!(
                std::fs::read(&pa).unwrap(),
                std::fs::read(&pb).unwrap(),
                "{}",
                pa.display()
            );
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
    let backend: DynBackend = Arc::new(LocalBackend::new(&drive));
    let geometry = Geometry::new(1024 * 1024).unwrap();
    let (mut v, seed) = Vault::create(
        &home,
        BackendSpec::Local {
            path: drive.clone(),
        },
        backend.clone(),
        id,
        b"pw",
        geometry,
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&seed.to_words()).await.unwrap();

    let plan = v.plan_put(std::slice::from_ref(&src), "/").unwrap();
    assert_eq!(plan.changes.added.len(), 5, "{}", plan.changes.render(50));
    let skipped: Vec<_> = plan.changes.skipped.iter().map(|s| &s.path).collect();
    assert_eq!(skipped, [&src.join(".DS_Store").display().to_string()]);
    let rep = v.execute_put(plan).await.unwrap();
    assert!(rep.bytes_stored < rep.bytes_in, "log file should compress");
    assert!(rep.blobs_written >= 3);

    let out = tmp.path().join("out");
    std::fs::create_dir_all(&out).unwrap();
    v.get("/Project", &out, false).await.unwrap();
    // Without it the folder is as it was, and that includes its date.
    let date = std::fs::metadata(&src).unwrap().modified().unwrap();
    std::fs::remove_file(src.join(".DS_Store")).unwrap();
    std::fs::File::open(&src)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(date))
        .unwrap();
    tree_eq(&src, &out.join("Project"));
    assert_eq!(
        std::fs::read_link(out.join("Project/link"))
            .unwrap()
            .to_str()
            .unwrap(),
        "a.txt"
    );

    // Re-putting identical content is a no-op; modified content is an overwrite.
    let plan = v.plan_put(std::slice::from_ref(&src), "/").unwrap();
    assert!(plan.changes.is_empty(), "{}", plan.changes.render(50));
    write(&src.join("a.txt"), b"hello again");
    let plan = v.plan_put(std::slice::from_ref(&src), "/").unwrap();
    assert_eq!(plan.changes.overwritten.len(), 1);
    v.execute_put(plan).await.unwrap();
    assert_eq!(
        v.read_to_memory("/Project/a.txt").await.unwrap(),
        b"hello again"
    );

    // Soft delete + undelete.
    let plan = v.plan_rm(&["/Project/sub".into()], true).unwrap();
    assert_eq!(plan.changes.deleted.len(), 2);
    v.execute_rm(plan).await.unwrap();
    assert!(
        v.catalog()
            .resolve("/Project/sub/random.bin")
            .unwrap()
            .is_none()
    );
    v.undelete("/Project/sub").await.unwrap();
    assert_eq!(
        v.read_to_memory("/Project/sub/random.bin").await.unwrap(),
        rnd
    );

    let rep = v.verify(true).await.unwrap();
    assert!(rep.is_clean(), "{rep:?}");
    assert!(rep.orphan_blobs.is_empty(), "{rep:?}");
    drop(v);

    // Unlock with the passphrase; a wrong passphrase fails.
    assert!(
        Vault::unlock(&home, id, backend.clone(), b"nope", settings())
            .await
            .is_err()
    );
    let mut v = Vault::unlock(&home, id, backend.clone(), b"pw", settings())
        .await
        .unwrap();
    assert_eq!(
        v.read_to_memory("/Project/a.txt").await.unwrap(),
        b"hello again"
    );
    drop(v);

    // A brand-new Mac recovers with only the 24 words.
    let home2 = Home::new(tmp.path().join("home2")).unwrap();
    let mut v2 = Vault::recover(
        &home2,
        BackendSpec::Local {
            path: drive.clone(),
        },
        backend.clone(),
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

async fn new_vault(home: &Home, drive: &std::path::Path, pw: &[u8]) -> (Vault, String) {
    let backend: DynBackend = Arc::new(LocalBackend::new(drive));
    let (mut v, seed) = Vault::create(
        home,
        BackendSpec::Local {
            path: drive.to_path_buf(),
        },
        backend,
        new_vault_id(),
        pw,
        Geometry::new(1024 * 1024).unwrap(),
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&seed.to_words()).await.unwrap();
    (v, seed.to_words().to_string())
}

/// The `local:` backend (e.g. a folder synced by Google Drive for desktop) keeps everything in one
/// flat `LockTight/` folder and leaves everything else alone: other files in the drive, stray
/// files inside `LockTight/` (even a UUID-named, exactly blob-sized one), and other vaults sharing
/// the folder.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_backend_leaves_other_files_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let drive = tmp.path().join("drive");
    let lt = drive.join("LockTight");
    write(
        &drive.join("Documents/report.docx"),
        b"ordinary unencrypted file",
    );
    let decoy = lt.join(uuid::Uuid::new_v4().to_string());
    let strays = [
        lt.join("readme.txt"),
        lt.join("vault-0123/blobs/00/old.bin"),
        decoy.clone(),
    ];
    for p in &strays[..2] {
        write(p, b"not a LockTight object of this vault");
    }
    write(&decoy, &vec![0x42u8; 1024 * 1024]);

    let (mut a, _) = new_vault(&Home::new(tmp.path().join("home-a")).unwrap(), &drive, b"a").await;
    let (mut b, words_b) =
        new_vault(&Home::new(tmp.path().join("home-b")).unwrap(), &drive, b"b").await;
    let src = tmp.path().join("src");
    write(&src.join("A/x.bin"), &vec![7u8; 1_300_000]);
    write(&src.join("B/y.bin"), &vec![9u8; 700_000]);
    let plan = a.plan_put(&[src.join("A")], "/").unwrap();
    a.execute_put(plan).await.unwrap();
    let plan = b.plan_put(&[src.join("B")], "/").unwrap();
    b.execute_put(plan).await.unwrap();

    // Vault A deletes its file and collects garbage: nothing of B's or the user's is touched.
    let plan = a.plan_rm(&["/A/x.bin".into()], false).unwrap();
    a.execute_rm(plan).await.unwrap();
    let plan = a.plan_gc(None).await.unwrap();
    assert!(plan.orphans.is_empty(), "{:?}", plan.orphans);
    a.execute_gc(plan).await.unwrap();
    let rep = a.verify(true).await.unwrap();
    assert!(rep.is_clean() && rep.orphan_blobs.is_empty(), "{rep:?}");
    let plan = b.plan_gc(None).await.unwrap();
    assert!(
        plan.orphans.is_empty() && plan.blobs.is_empty(),
        "B must not see A's objects as its own"
    );
    let rep = b.verify(true).await.unwrap();
    assert!(rep.is_clean() && rep.orphan_blobs.is_empty(), "{rep:?}");
    assert_eq!(
        b.read_to_memory("/B/y.bin").await.unwrap(),
        vec![9u8; 700_000]
    );
    drop(b);

    assert_eq!(
        std::fs::read(drive.join("Documents/report.docx")).unwrap(),
        b"ordinary unencrypted file"
    );
    for p in &strays {
        assert!(p.exists(), "{} was deleted", p.display());
    }
    // One folder: LockTight wrote nothing outside `LockTight/` and created no subfolders there.
    assert_eq!(
        std::fs::read_dir(&drive).unwrap().count(),
        2,
        "only Documents/ and LockTight/ at the top"
    );
    let dirs: Vec<_> = std::fs::read_dir(&lt)
        .unwrap()
        .filter(|e| e.as_ref().unwrap().path().is_dir())
        .collect();
    assert_eq!(dirs.len(), 1, "only the user's own old folder");
    // Each vault's recovery words find their own vault in the shared folder.
    let home_b2 = Home::new(tmp.path().join("home-b2")).unwrap();
    let mut b2 = Vault::recover(
        &home_b2,
        BackendSpec::Local {
            path: drive.clone(),
        },
        Arc::new(LocalBackend::new(&drive)),
        &words_b,
        b"b2",
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    assert_eq!(
        b2.read_to_memory("/B/y.bin").await.unwrap(),
        vec![9u8; 700_000]
    );
    assert!(b2.catalog().resolve("/A").unwrap().is_none());
}

fn regular_files(dir: &Path) -> std::collections::BTreeSet<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.file_type().unwrap().is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect()
}

/// `locktight destroy` moves exactly one vault's files to the trash (`LockTight/Trash` here),
/// forgets it on this Mac, leaves the other vault and stray files alone, and is undone by
/// restoring the trash and running `recover` with the recovery kit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn destroy_trashes_one_vault_and_can_be_undone() {
    let tmp = tempfile::tempdir().unwrap();
    let drive = tmp.path().join("drive");
    let lt = drive.join("LockTight");
    let spec = BackendSpec::Local {
        path: drive.clone(),
    };
    let backend = || -> DynBackend { Arc::new(LocalBackend::new(&drive)) };
    let home = Home::new(tmp.path().join("home")).unwrap();
    let (mut a, words_a) = new_vault(&home, &drive, b"a").await;
    let (mut b, _) = new_vault(&home, &drive, b"b").await;
    let (a_id, b_id) = (a.vault_id(), b.vault_id());
    let data: Vec<u8> = (0..700_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let src = tmp.path().join("src");
    write(&src.join("A/x.bin"), &data);
    write(&src.join("B/y.txt"), b"vault B stays");
    let plan = a.plan_put(&[src.join("A")], "/").unwrap();
    a.execute_put(plan).await.unwrap();
    let plan = b.plan_put(&[src.join("B")], "/").unwrap();
    b.execute_put(plan).await.unwrap();
    b.release().await.unwrap();
    drop(b);
    std::fs::write(lt.join("stray.txt"), b"mine").unwrap();
    let a_files: std::collections::BTreeSet<String> = a
        .inspect_remote()
        .await
        .unwrap()
        .into_iter()
        .filter(|(_, w)| w.is_some())
        .map(|(o, _)| o.id)
        .collect();
    assert!(
        a_files.len() >= 6,
        "config, lease, snapshot(s) and a blob: {a_files:?}"
    );
    let before = regular_files(&lt);

    let plan = a.destroy_plan().await.unwrap();
    let r = a.destroy(&home, &plan).await.unwrap();
    assert_eq!(r.files as usize, a_files.len());
    assert_eq!(
        regular_files(&lt.join("Trash")),
        a_files,
        "exactly A's files are in the trash"
    );
    assert_eq!(
        regular_files(&lt),
        before.difference(&a_files).cloned().collect(),
        "nothing else moved"
    );
    assert!(lt.join("stray.txt").exists());

    // This Mac forgot A; B is now the default and intact.
    let c = home.load_config().unwrap();
    assert!(!c.vaults.contains_key(&hex::encode(a_id)));
    assert_eq!(c.default_vault, Some(hex::encode(b_id)));
    assert!(!home.vault_dir(&a_id).exists());
    let mut b = Vault::unlock(&home, b_id, backend(), b"b", settings())
        .await
        .unwrap();
    assert!(b.verify(true).await.unwrap().is_clean());
    assert_eq!(
        b.read_to_memory("/B/y.txt").await.unwrap(),
        b"vault B stays"
    );

    // A's words find nothing while it is in the trash ...
    let gone = Vault::recover(
        &Home::new(tmp.path().join("home2")).unwrap(),
        spec.clone(),
        backend(),
        &words_a,
        b"a2",
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await;
    assert!(gone.is_err(), "a trashed vault must not be found");
    // ... and everything is back after restoring it from the trash.
    for name in &a_files {
        std::fs::rename(lt.join("Trash").join(name), lt.join(name)).unwrap();
    }
    let mut a2 = Vault::recover(
        &Home::new(tmp.path().join("home3")).unwrap(),
        spec,
        backend(),
        &words_a,
        b"a3",
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    assert_eq!(a2.vault_id(), a_id);
    assert_eq!(a2.read_to_memory("/A/x.bin").await.unwrap(), data);
    assert!(a2.verify(true).await.unwrap().is_clean());
}

/// The files on storage that `inspect_remote` describes with `what`.
async fn objects_named(v: &Vault, what: &str) -> Vec<String> {
    (v.inspect_remote().await.unwrap().into_iter())
        .filter(|(_, d)| d.as_deref().is_some_and(|d| d.contains(what)))
        .map(|(o, _)| o.id)
        .collect()
}

fn flip(path: &Path, off: u64) {
    use std::os::unix::fs::FileExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let mut b = [0u8; 1];
    f.read_exact_at(&mut b, off).unwrap();
    f.write_all_at(&[b[0] ^ 1], off).unwrap();
}

async fn recover_on(home: &Home, drive: &Path, words: &str) -> locktight_core::Result<Vault> {
    Vault::recover(
        home,
        BackendSpec::Local {
            path: drive.to_path_buf(),
        },
        Arc::new(LocalBackend::new(drive)),
        words,
        b"pw2",
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
}

/// Damage to one 64 KiB frame affects only the files with bytes in that frame: `check` and
/// `verify --full` name exactly those, and every other file still reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn damage_is_attributed_to_exactly_the_files_it_touches() {
    let tmp = tempfile::tempdir().unwrap();
    let drive = tmp.path().join("drive");
    let home = Home::new(tmp.path().join("home")).unwrap();
    let (mut v, _) = new_vault(&home, &drive, b"pw").await;
    let src = tmp.path().join("src");
    write(
        &src.join("a-small.txt"),
        b"small file at the start of the blob",
    );
    // Incompressible, and big enough that its first blob is sealed (not the Active Tail, which
    // reads come from this Mac's copy of).
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let big: Vec<u8> = (0..2_500_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    write(&src.join("b-big.bin"), &big);
    let plan = v
        .plan_put(&[src.join("a-small.txt"), src.join("b-big.bin")], "/")
        .unwrap();
    v.execute_put(plan).await.unwrap();
    // The first blob holds the small file in frame 0, then the big file. Damage frame 7.
    let ext = v
        .catalog()
        .extents_of(v.catalog().resolve("/b-big.bin").unwrap().unwrap().node_id)
        .unwrap();
    let blob = locktight_core::format::blob_name(&ext[0].blob_id);
    flip(
        &drive.join("LockTight").join(&blob),
        64 + 7 * (64 * 1024 + 16) + 100,
    );
    let rep = v.verify(true).await.unwrap();
    assert_eq!(rep.files_corrupt.len(), 1, "{:?}", rep.files_corrupt);
    assert!(rep.files_corrupt[0].starts_with("/b-big.bin (unreadable"));
    assert_eq!(rep.files_verified, 1);
    let opts = locktight_core::check::CheckOptions {
        restart: true,
        ..Default::default()
    };
    let r = match v
        .check(&opts, Arc::new(std::sync::atomic::AtomicBool::new(false)))
        .await
        .unwrap()
    {
        locktight_core::check::CheckOutcome::Finished(r) => r,
        _ => panic!("paused"),
    };
    assert_eq!(r.files_affected, ["/b-big.bin"]);
    assert_eq!(r.files_verified, 1);
    assert_eq!(
        v.read_to_memory("/a-small.txt").await.unwrap(),
        b"small file at the start of the blob"
    );
    assert!(v.read_to_memory("/b-big.bin").await.is_err());
}

/// The vault settings file and the newest catalog snapshot, both copies of them: damage is noticed
/// by this Mac (which works from its own copies), a new Mac refuses with a clear message and leaves
/// nothing half set up, and `repair` uploads fresh copies from this Mac so recovery works again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn damaged_settings_and_catalog_are_detected_and_reuploaded() {
    let tmp = tempfile::tempdir().unwrap();
    let drive = tmp.path().join("drive");
    let lt = drive.join("LockTight");
    let home = Home::new(tmp.path().join("home")).unwrap();
    let (mut v, words) = new_vault(&home, &drive, b"pw").await;
    let src = tmp.path().join("src");
    write(&src.join("notes.txt"), b"keep me");
    let plan = v.plan_put(&[src.join("notes.txt")], "/").unwrap();
    v.execute_put(plan).await.unwrap();

    for (what, damage) in [
        ("vault config", "flip"),
        ("vault config", "delete"),
        ("catalog snapshot", "flip"),
    ] {
        // Settings that were made again are in a newer list: the other Macs know them by it.
        let what = match what {
            "catalog snapshot" => format!("{what} v{}", v.version()),
            _ => what.to_string(),
        };
        let both = objects_named(&v, &what).await;
        assert_eq!(both.len(), 2, "{what}");
        for name in both {
            if damage == "flip" {
                flip(&lt.join(&name), 5000);
            } else {
                std::fs::remove_file(lt.join(&name)).unwrap();
            }
        }
        let rep = v.verify(false).await.unwrap();
        assert_eq!(rep.control_problems.len(), 1, "{what} {damage}: {rep:?}");
        assert!(!rep.is_clean());
        // A new Mac cannot recover, says why, and leaves no half-made vault behind.
        let home2 = Home::new(tmp.path().join(format!("home2-{damage}-{}", what.len()))).unwrap();
        let err = recover_on(&home2, &drive, &words)
            .await
            .err()
            .expect("recovery must fail");
        let msg = err.to_string();
        if damage == "flip" {
            assert!(msg.contains("locktight repair"), "{msg}");
        }
        let id = hex::decode(v.config.vault_id.clone()).unwrap();
        let id: [u8; 16] = id.try_into().unwrap();
        assert!(!home2.vault_dir(&id).join("keyfile.json").exists());
        // Repair uploads a fresh copy from this Mac; then recovery works.
        let plan = v.plan_repair().await.unwrap();
        assert_eq!(plan.control.len(), 1);
        let r = v.execute_repair(plan).await.unwrap();
        assert_eq!(r.control_fixed, 1);
        assert!(v.verify(false).await.unwrap().is_clean());
        let mut v2 = recover_on(&home2, &drive, &words).await.unwrap();
        assert_eq!(v2.read_to_memory("/notes.txt").await.unwrap(), b"keep me");
        drop(v2);
    }
    // Damaged copies went to the trash, not deleted.
    assert_eq!(std::fs::read_dir(lt.join("Trash")).unwrap().count(), 4);
}

/// "Recently Deleted" in the app: each deleted file or folder appears once (not everything inside
/// a deleted folder), newest first, with the files it took along; restoring brings it back and
/// takes it off the list. A passphrase change checks the current passphrase and the rule.
#[tokio::test]
async fn recently_deleted_and_checked_passphrase_change() {
    let tmp = tempfile::tempdir().unwrap();
    let home = Home::new(tmp.path().join("home")).unwrap();
    let drive = tmp.path().join("drive");
    let (mut v, _) = new_vault(&home, &drive, b"Old-Pass-1!").await;
    let src = tmp.path().join("src");
    write(&src.join("Docs/a.txt"), b"aaa");
    write(&src.join("Docs/sub/b.txt"), b"bbbb");
    write(&src.join("c.txt"), b"cc");
    let plan = v
        .plan_put(&[src.join("Docs"), src.join("c.txt")], "/")
        .unwrap();
    v.execute_put(plan).await.unwrap();
    assert!(v.deleted_items(100).unwrap().is_empty());

    let plan = v.plan_rm(&["/c.txt".into()], false).unwrap();
    v.execute_rm(plan).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let plan = v.plan_rm(&["/Docs".into()], true).unwrap();
    v.execute_rm(plan).await.unwrap();
    let d = v.deleted_items(100).unwrap();
    assert_eq!(d.len(), 2, "{d:?}");
    assert_eq!(
        (d[0].path.as_str(), d[0].folder, d[0].files, d[0].bytes),
        ("/Docs", true, 2, 7)
    );
    assert_eq!(
        (d[1].path.as_str(), d[1].folder, d[1].files, d[1].bytes),
        ("/c.txt", false, 1, 2)
    );
    assert!(d[0].deleted_at >= d[1].deleted_at);

    assert_eq!(v.undelete("/Docs").await.unwrap(), "/Docs");
    assert_eq!(v.read_to_memory("/Docs/sub/b.txt").await.unwrap(), b"bbbb");
    let d = v.deleted_items(100).unwrap();
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].path, "/c.txt");

    assert!(
        v.change_passphrase_checked(b"wrong", "New-Pass-2!")
            .is_err()
    );
    assert!(
        v.change_passphrase_checked(b"Old-Pass-1!", "weakpass")
            .is_err()
    );
    v.change_passphrase_checked(b"Old-Pass-1!", "New-Pass-2!")
        .unwrap();
    let id = v.vault_id();
    let backend: DynBackend = Arc::new(LocalBackend::new(&drive));
    v.release().await.unwrap();
    drop(v);
    assert!(
        Vault::unlock(&home, id, backend.clone(), b"Old-Pass-1!", settings())
            .await
            .is_err()
    );
    Vault::unlock(&home, id, backend, b"New-Pass-2!", settings())
        .await
        .unwrap();
}
