//! Developer handoff fix 2: exports and backup restores stay inside the chosen folder, never
//! replace an existing file unless asked, and leave no partial plaintext when they fail.

use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::backup::key::BackupKey;
use locktight_core::backup::restore::{Source, VersionSel};
use locktight_core::backup::{Backup, BackupParams, InitOptions};
use locktight_core::crypto::KdfParams;
use locktight_core::error::Error;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::safe_write::TEMP_PREFIX;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use std::path::{Path, PathBuf};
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

fn rnd(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// Every path under `d` (not following links).
fn all_paths(d: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(d) {
        for e in rd.flatten() {
            let p = e.path();
            if e.file_type().unwrap().is_dir() {
                out.extend(all_paths(&p));
            }
            out.push(p);
        }
    }
    out
}

fn assert_no_temp_files(d: &Path) {
    let left: Vec<_> = all_paths(d)
        .into_iter()
        .filter(|p| {
            let n = p.file_name().unwrap().to_string_lossy();
            n.starts_with(TEMP_PREFIX)
                || n.contains("locktight-partial")
                || n.contains("locktight-restore")
        })
        .collect();
    assert!(left.is_empty(), "temp files left: {left:?}");
}

async fn vault(root: &Path) -> Vault {
    let drive = root.join("drive");
    let home = Home::new(root.join("home")).unwrap();
    let backend: DynBackend = Arc::new(LocalBackend::new(&drive));
    let (mut v, seed) = Vault::create(
        &home,
        BackendSpec::Local {
            path: drive.clone(),
        },
        backend,
        new_vault_id(),
        b"pw",
        Geometry::new(1024 * 1024).unwrap(),
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&seed.to_words()).await.unwrap();
    let src = root.join("src/Project");
    write(&src.join("a.txt"), b"vault a");
    write(&src.join("sub/b.bin"), &rnd(2_500_000, 1));
    std::os::unix::fs::symlink("a.txt", src.join("link")).unwrap();
    let plan = v.plan_put(&[src], "/").unwrap();
    v.execute_put(plan).await.unwrap();
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_export_never_follows_links_or_replaces_files_it_was_not_asked_to() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut v = vault(root).await;
    let outside = root.join("outside");
    std::fs::create_dir_all(&outside).unwrap();

    // A link where the exported folder goes: refused, nothing written through it.
    let out = root.join("out1");
    std::fs::create_dir_all(&out).unwrap();
    std::os::unix::fs::symlink(&outside, out.join("Project")).unwrap();
    let err = v.get("/Project", &out, true).await.unwrap_err();
    assert!(err.to_string().contains("symbolic link"), "{err}");
    assert!(
        all_paths(&outside).is_empty(),
        "wrote outside: {:?}",
        all_paths(&outside)
    );

    // An existing file stays intact without overwrite.
    let out = root.join("out2");
    write(&out.join("Project/a.txt"), b"mine");
    let err = v.get("/Project", &out, false).await.unwrap_err();
    assert!(matches!(err, Error::Exists(_)), "{err:?}");
    assert_eq!(std::fs::read(out.join("Project/a.txt")).unwrap(), b"mine");

    // With overwrite, a link at a file's place is replaced itself; its target is untouched.
    let out = root.join("out3");
    let victim = root.join("victim.txt");
    std::fs::write(&victim, b"keep me").unwrap();
    std::fs::create_dir_all(out.join("Project")).unwrap();
    std::os::unix::fs::symlink(&victim, out.join("Project/a.txt")).unwrap();
    v.get("/Project", &out, true).await.unwrap();
    assert_eq!(std::fs::read(&victim).unwrap(), b"keep me");
    assert!(
        std::fs::symlink_metadata(out.join("Project/a.txt"))
            .unwrap()
            .is_file()
    );
    assert_eq!(
        std::fs::read(out.join("Project/a.txt")).unwrap(),
        b"vault a"
    );
    assert_eq!(
        std::fs::read(out.join("Project/sub/b.bin")).unwrap(),
        rnd(2_500_000, 1)
    );
    assert_eq!(
        std::fs::read_link(out.join("Project/link")).unwrap(),
        Path::new("a.txt")
    );
    for d in ["out1", "out2", "out3"] {
        assert_no_temp_files(&root.join(d));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_export_leaves_no_partial_plaintext() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut v = vault(root).await;
    // Damage every data blob on the mock Drive.
    let drive = root.join("drive/LockTight");
    for b in v.catalog().blobs().unwrap() {
        let p = drive.join(locktight_core::format::blob_name(&b.blob_id));
        if let Ok(mut data) = std::fs::read(&p) {
            let n = data.len();
            data[n / 2] ^= 0x10;
            std::fs::write(&p, data).unwrap();
        }
    }
    // b.bin spans sealed blobs (read from storage); the newest blob's copy on this Mac is not
    // needed to show the failure.
    let out = root.join("out");
    let r = v.get("/Project/sub/b.bin", &out.join("b.bin"), false).await;
    assert!(r.is_err(), "a damaged blob must not export");
    assert!(!out.join("b.bin").exists());
    assert_no_temp_files(&out);
}

fn params() -> BackupParams {
    BackupParams {
        blob_size: 1024 * 1024,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_restore_stays_inside_the_folder_and_keeps_existing_files() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let home = Home::new(root.join("home")).unwrap();
    let backend: DynBackend = Arc::new(LocalBackend::new(&root.join("drive")));
    let src = root.join("Documents");
    write(&src.join("notes/todo.txt"), b"buy milk\n");
    write(&src.join("photos/cat.jpg"), &rnd(300_000, 2));
    write(&src.join("projects/data.bin"), &rnd(700_000, 3));
    let (mut b, rep) = Backup::init(
        &home,
        "main",
        BackendSpec::Local {
            path: root.join("drive"),
        },
        backend.clone(),
        InitOptions {
            folders: vec![src.clone()],
            excludes: None,
            existing_key: None,
            key_dir: Some(root.join("usb")),
            passphrase: None,
            allow_synced: false,
            params: params(),
        },
    )
    .await
    .unwrap();
    let key_text = std::fs::read_to_string(rep.key_file.unwrap()).unwrap();
    let key = BackupKey::parse(&key_text, None).unwrap();
    b.verify_key(&key, None).unwrap();
    b.run().await.unwrap();
    let source = Source::open(backend.clone(), &key).await.unwrap();
    let outside = root.join("outside");
    std::fs::create_dir_all(&outside).unwrap();

    // A link where a restored folder goes: nothing is written through it.
    let dest = root.join("r1");
    std::fs::create_dir_all(&dest).unwrap();
    std::os::unix::fs::symlink(&outside, dest.join("Documents")).unwrap();
    let rep = source
        .restore(VersionSel::Number(1), &dest, &[], true)
        .await
        .unwrap();
    assert!(!rep.problems.is_empty());
    assert!(
        rep.problems.iter().all(|p| p.contains("symbolic link")),
        "{:?}",
        rep.problems
    );
    assert_eq!(rep.files_restored, 0);
    assert!(
        all_paths(&outside).is_empty(),
        "wrote outside: {:?}",
        all_paths(&outside)
    );

    // Existing files are kept without overwrite; folders that existed keep their times.
    let dest = root.join("r2");
    write(&dest.join("Documents/notes/todo.txt"), b"mine");
    let old_folder = dest.join("Documents/notes");
    let t = std::time::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    std::fs::File::open(&old_folder)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(t))
        .unwrap();
    let rep = source
        .restore(VersionSel::Latest, &dest, &[], false)
        .await
        .unwrap();
    assert!(rep.problems.is_empty(), "{:?}", rep.problems);
    assert_eq!(rep.skipped_existing, ["Documents/notes/todo.txt"]);
    assert_eq!(
        std::fs::read(dest.join("Documents/notes/todo.txt")).unwrap(),
        b"mine"
    );
    assert_eq!(
        std::fs::metadata(&old_folder).unwrap().modified().unwrap(),
        t
    );
    assert_eq!(
        std::fs::read(dest.join("Documents/photos/cat.jpg")).unwrap(),
        rnd(300_000, 2)
    );

    // With overwrite, a link at a file's place is replaced itself; its target is untouched.
    let dest = root.join("r3");
    let victim = root.join("victim.txt");
    std::fs::write(&victim, b"keep me").unwrap();
    std::fs::create_dir_all(dest.join("Documents/photos")).unwrap();
    std::os::unix::fs::symlink(&victim, dest.join("Documents/photos/cat.jpg")).unwrap();
    let rep = source
        .restore(VersionSel::Number(1), &dest, &[], true)
        .await
        .unwrap();
    assert!(rep.problems.is_empty(), "{:?}", rep.problems);
    assert_eq!(std::fs::read(&victim).unwrap(), b"keep me");
    assert_eq!(
        std::fs::read(dest.join("Documents/photos/cat.jpg")).unwrap(),
        rnd(300_000, 2)
    );
    for d in ["r1", "r2", "r3"] {
        assert_no_temp_files(&root.join(d));
    }
}
