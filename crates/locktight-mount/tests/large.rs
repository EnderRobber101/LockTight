//! Files of more than 4 GiB, where a number that is too small for them would show: uploaded,
//! read, changed, made and cut in the Finder folder, downloaded, backed up and restored. Most of
//! each file is empty, so this takes about a minute and 20 GB of the disk for a moment:
//!
//!   cargo test --release -p locktight-mount --test large -- --ignored --nocapture

use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::backup::key::BackupKey;
use locktight_core::backup::restore::{Source, VersionSel};
use locktight_core::backup::{Backup, InitOptions};
use locktight_core::crypto::{KdfParams, fill_random};
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_mount::mount::{MountOptions, build_fs, commit_staged, preview};
use nfsserve::nfs::{sattr3, set_size3};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

const FOUR: u64 = 4 << 30;
const SIZE: u64 = FOUR + (1 << 30) + 12_345;

/// Where there is something in the files: at the start, on both sides of 2 and of 4 GiB, and at
/// the end.
fn places(size: u64) -> Vec<u64> {
    let around = |at: u64| at - 50_000;
    [0, around(1 << 31), around(FOUR), size - 100_000].to_vec()
}

fn some() -> Vec<u8> {
    let mut b = vec![0; 100_000];
    fill_random(&mut b);
    b
}

/// Both files hold the same.
fn same(a: &Path, b: &Path) {
    let (fa, fb) = (
        std::fs::File::open(a).unwrap(),
        std::fs::File::open(b).unwrap(),
    );
    let size = fa.metadata().unwrap().len();
    assert_eq!(size, fb.metadata().unwrap().len());
    let (mut x, mut y) = (vec![0; 16 << 20], vec![0; 16 << 20]);
    let mut at = 0;
    while at < size {
        let n = (size - at).min(16 << 20) as usize;
        fa.read_exact_at(&mut x[..n], at).unwrap();
        fb.read_exact_at(&mut y[..n], at).unwrap();
        assert!(x[..n] == y[..n], "different after {at}");
        at += n as u64;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs 20 GB of the disk; run explicitly"]
async fn files_of_more_than_4_gib() {
    let start = std::time::Instant::now();
    let step = |what: &str| eprintln!("{:5.1} s  {what}", start.elapsed().as_secs_f64());
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let docs = root.join("docs");
    std::fs::create_dir_all(&docs).unwrap();
    let src = docs.join("movie.mov");
    let f = std::fs::File::create_new(&src).unwrap();
    f.set_len(SIZE).unwrap();
    for at in places(SIZE) {
        f.write_all_at(&some(), at).unwrap();
    }
    let drive: DynBackend = Arc::new(LocalBackend::new(&root.join("drive")));
    let spec = BackendSpec::Local {
        path: root.join("drive"),
    };
    let home = Home::new(root.join("home")).unwrap();
    let (mut v, words) = Vault::create(
        &home,
        spec.clone(),
        drive.clone(),
        new_vault_id(),
        b"pw",
        Geometry::new(16 << 20).unwrap(),
        KdfParams::INSECURE_FAST,
        Settings {
            retry: RetryPolicy::fast(),
            lease_settle: Duration::ZERO,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&words.to_words()).await.unwrap();
    let plan = v.plan_put(std::slice::from_ref(&src), "/").unwrap();
    v.execute_put(plan).await.unwrap();
    step("uploaded");

    let fs = build_fs(
        &mut v,
        &MountOptions {
            mountpoint: root.join("unused"),
            ssd_cap: 1 << 30,
            ram_cap: 64 << 20,
            speed: locktight_mount::speed::Speed::Normal,
            zip_folders: false,
            nobrowse: true,
        },
    )
    .await
    .unwrap();
    fs.ask_about_writers(Arc::new(|| Ok(Default::default())));
    let name = |n: &str| n.as_bytes().to_vec().into();
    let size = |n: u64| sattr3 {
        size: set_size3::size(n),
        ..Default::default()
    };
    let movie = fs.op_lookup(1, &name("movie.mov")).await.unwrap();
    assert_eq!(fs.op_getattr(movie).await.unwrap().size, SIZE);
    let mut want = vec![0; 100_000];
    for at in places(SIZE) {
        f.read_exact_at(&mut want, at).unwrap();
        let (got, end) = fs.op_read(movie, at, 100_000).await.unwrap();
        assert!(got == want, "read at {at}");
        assert_eq!(end, at + 100_000 == SIZE);
    }
    step("read in the Finder folder");

    // Changed behind 4 GiB, and longer.
    for at in [FOUR + 777, SIZE - 10] {
        let b = some();
        fs.op_write(movie, at, &b).await.unwrap();
        f.write_all_at(&b, at).unwrap();
    }
    // A new one, which gets its length first, as some programs do it, and is cut at the end.
    let (new, _) = fs.op_create(1, &name("new.bin"), None).await.unwrap();
    fs.op_setattr(new, size(SIZE)).await.unwrap();
    let copy = docs.join("new.bin");
    let g = std::fs::File::create(&copy).unwrap();
    g.set_len(SIZE).unwrap();
    for at in places(SIZE) {
        let b = some();
        fs.op_write(new, at, &b).await.unwrap();
        g.write_all_at(&b, at).unwrap();
    }
    fs.op_setattr(new, size(FOUR + 5)).await.unwrap();
    g.set_len(FOUR + 5).unwrap();
    let (tail, end) = fs.op_read(new, FOUR - 10, 100).await.unwrap();
    assert_eq!((tail.len(), end), (15, true));
    fs.op_commit(movie).await.unwrap();
    fs.op_commit(new).await.unwrap();
    step("changed in the Finder folder");
    let token = Some(preview(&fs).unwrap().token);
    commit_staged(&mut v, fs.clone(), root.join("work"), token, None)
        .await
        .unwrap();
    step("uploaded what changed");
    for (n, of) in [("movie.mov", &src), ("new.bin", &copy)] {
        let to = root.join("got");
        v.get(&format!("/{n}"), &to, false).await.unwrap();
        same(of, &to);
        std::fs::remove_file(&to).unwrap();
        step(&format!("downloaded {n}"));
    }
    let rep = v.verify(true).await.unwrap();
    assert!(rep.is_clean(), "{rep:?}");
    drop((fs, v));

    let keys = root.join("keys");
    std::fs::create_dir_all(&keys).unwrap();
    let (mut b, made) = Backup::init(
        &home,
        "Big",
        spec,
        drive.clone(),
        InitOptions {
            folders: vec![docs.clone()],
            excludes: None,
            existing_key: None,
            key_dir: Some(keys),
            passphrase: None,
            allow_synced: false,
            params: Default::default(),
        },
    )
    .await
    .unwrap();
    let key = std::fs::read_to_string(made.key_file.unwrap()).unwrap();
    let key = BackupKey::parse(&key, None).unwrap();
    b.verify_key(&key, None).unwrap();
    b.run().await.unwrap();
    step("backed up");
    let back = root.join("back");
    let from = Source::open(drive, &key).await.unwrap();
    from.restore(VersionSel::Latest, &back, &[], false)
        .await
        .unwrap();
    for (n, of) in [("movie.mov", &src), ("new.bin", &copy)] {
        same(of, &back.join("docs").join(n));
    }
    step("restored");
}
