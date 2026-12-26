//! Phase 5: encrypted backups, end to end against a local stand-in for Google Drive.

use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::backup::key::BackupKey;
use locktight_core::backup::restore::{Source, VersionSel};
use locktight_core::backup::{self, Backup, BackupParams, InitOptions};
use locktight_core::crypto::KdfParams;
use locktight_core::error::Error;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Backup blobs in tests: 2 MiB, so they're told apart from the 1 MiB small objects.
const BLOB: u64 = 2 * 1024 * 1024;
const VAULT_BLOB: u64 = 1024 * 1024;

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

fn text(n: usize, seed: u64) -> Vec<u8> {
    let words = ["alpha ", "beta ", "gamma ", "delta ", "epsilon\n", "zeta "];
    let mut out = Vec::with_capacity(n);
    let mut i = seed as usize;
    while out.len() < n {
        out.extend_from_slice(words[i % words.len()].as_bytes());
        i = i.wrapping_mul(31).wrapping_add(7);
    }
    out.truncate(n);
    out
}

mod one_key;

struct Fx {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    home: Home,
    backend: DynBackend,
    seen: Arc<one_key::Seen>,
    src: PathBuf,
    b: Backup,
    key_text: String,
}

impl Fx {
    fn drive(&self) -> PathBuf {
        self.root.join("drive/LockTight")
    }

    fn key(&self) -> BackupKey {
        BackupKey::parse(&self.key_text, None).unwrap()
    }

    fn write(&self, rel: &str, data: &[u8]) {
        let p = self.src.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    }

    async fn restore(
        &self,
        sel: VersionSel,
        paths: &[String],
    ) -> (PathBuf, locktight_core::backup::restore::RestoreReport) {
        let dest = self.root.join(format!("restore-{}", rand_suffix()));
        let src = Source::open(self.backend.clone(), &self.key())
            .await
            .unwrap();
        let rep = src.restore(sel, &dest, paths, false).await.unwrap();
        assert!(rep.problems.is_empty(), "{:?}", rep.problems);
        self.seen.assert_one_content_per_key();
        (dest, rep)
    }
}

fn rand_suffix() -> String {
    hex::encode(locktight_core::crypto::random_array::<4>())
}

/// Every file under `dir` (relative path → contents; symlinks as "-> target").
fn tree(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(base: &Path, d: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for e in std::fs::read_dir(d).unwrap().flatten() {
            let p = e.path();
            let rel = p.strip_prefix(base).unwrap().to_string_lossy().into_owned();
            let m = std::fs::symlink_metadata(&p).unwrap();
            if m.file_type().is_symlink() {
                let t = std::fs::read_link(&p).unwrap();
                out.insert(rel, format!("-> {}", t.display()).into_bytes());
            } else if m.is_dir() {
                out.insert(format!("{rel}/"), vec![]);
                walk(base, &p, out);
            } else {
                out.insert(rel, std::fs::read(&p).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

/// The source as a backup should hold it (exclusions applied).
fn expected(src: &Path) -> BTreeMap<String, Vec<u8>> {
    let name = src.file_name().unwrap().to_string_lossy().into_owned();
    tree(src)
        .into_iter()
        .filter(|(k, _)| {
            !k.split('/')
                .any(|c| c == "node_modules" || c == ".DS_Store" || c.ends_with(".tmp"))
        })
        .map(|(k, v)| (format!("{name}/{k}"), v))
        .chain([(format!("{name}/"), vec![])])
        .collect()
}

async fn fixture() -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let home = Home::new(root.join("home")).unwrap();
    let (backend, seen) = one_key::Watch::over(Arc::new(LocalBackend::new(&root.join("drive"))));
    let src = root.join("Documents");
    std::fs::create_dir_all(&src).unwrap();
    let fx_write = |rel: &str, data: &[u8]| {
        let p = src.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    };
    fx_write("notes/todo.txt", b"buy milk\n");
    fx_write("notes/big.log", &text(900_000, 1));
    fx_write("photos/cat.jpg", &rnd(300_000, 2));
    fx_write("projects/data.bin", &rnd(700_000, 3));
    fx_write("projects/clip.mov", &rnd(2_600_000, 4));
    fx_write("empty.txt", b"");
    for i in 0..30 {
        fx_write(
            &format!("small/s{i}.txt"),
            &text(500 + i * 37, 10 + i as u64),
        );
    }
    fx_write("projects/app/node_modules/lib.js", b"excluded");
    fx_write(".DS_Store", b"clutter");
    fx_write("draft.tmp", b"excluded too");
    std::os::unix::fs::symlink("notes/todo.txt", src.join("link-to-todo")).unwrap();
    std::fs::create_dir_all(src.join("empty-folder")).unwrap();

    let keys = root.join("usb");
    let (b, rep) = Backup::init(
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
            key_dir: Some(keys.clone()),
            passphrase: None,
            allow_synced: false,
            params: params(),
        },
    )
    .await
    .unwrap();
    let key_path = PathBuf::from(rep.key_file.clone().unwrap());
    assert!(key_path.starts_with(&keys));
    assert!(!rep.verified);
    let key_text = std::fs::read_to_string(&key_path).unwrap();
    Fx {
        _tmp: tmp,
        root,
        home,
        backend,
        seen,
        src,
        b,
        key_text,
    }
}

/// What Google sees: UUID-like names, blob-sized or power-of-two objects, nothing readable.
fn assert_opaque(drive: &Path, needles: &[&str]) {
    for e in std::fs::read_dir(drive).unwrap().flatten() {
        if e.file_type().unwrap().is_dir() {
            continue;
        }
        let name = e.file_name().to_string_lossy().into_owned();
        // On a disk a second file cannot have the same name.
        let id = name.strip_suffix("~2").unwrap_or(&name);
        assert_eq!(id.len(), 36, "name {name}");
        assert!(uuid::Uuid::parse_str(id).is_ok(), "name {name}");
        let data = std::fs::read(e.path()).unwrap();
        let n = data.len() as u64;
        assert!(
            n == BLOB || (n >= 1024 * 1024 && n.is_power_of_two()),
            "{name}: size {n}"
        );
        for needle in needles {
            assert!(
                !data.windows(needle.len()).any(|w| w == needle.as_bytes()),
                "{name} contains {needle:?}"
            );
        }
        // Byte histogram close to uniform (encrypted data).
        let mut hist = [0u64; 256];
        for b in &data {
            hist[*b as usize] += 1;
        }
        let exp = n as f64 / 256.0;
        let chi: f64 = hist.iter().map(|&c| (c as f64 - exp).powi(2) / exp).sum();
        assert!(chi < 400.0, "{name}: chi-square {chi}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backup_restore_round_trip_and_incremental_runs() {
    let mut fx = fixture().await;
    // No backup before the key file is checked.
    let e = fx.b.run().await.unwrap_err();
    assert!(e.to_string().contains("verify-key"), "{e}");
    let other = BackupKey::generate();
    assert!(matches!(
        fx.b.verify_key(&other, None),
        Err(Error::BadRecoveryKit(_))
    ));
    let v = fx.b.verify_key(&fx.key(), None).unwrap();
    assert_eq!(v.backup_id, fx.b.state.backup_id);

    let r1 = fx.b.run().await.unwrap();
    assert_eq!(r1.version, 1);
    assert_eq!(r1.files_total, 36, "{r1:?}");
    assert_eq!(r1.files_uploaded, 36, "{r1:?}");
    assert!(r1.blobs_checked >= r1.blobs_written && r1.damaged_blobs.is_empty());
    assert!(r1.bytes_stored < r1.bytes_read, "text compresses: {r1:?}");
    assert_opaque(
        &fx.drive(),
        &["buy milk", "todo.txt", "Documents", "alpha", "LockTight"],
    );

    let (dest, rep) = fx.restore(VersionSel::Latest, &[]).await;
    assert_eq!(rep.version, 1);
    assert_eq!(tree(&dest), expected(&fx.src));

    // Nothing changed: only the half-empty last blob is written again (the active tail).
    let r2 = fx.b.run().await.unwrap();
    assert_eq!(r2.version, 2);
    assert!(r2.files_unchanged > 0);
    assert!(r2.blobs_written <= 1, "{r2:?}");
    assert_eq!(
        r2.files_uploaded, 0,
        "nothing changed, even if files moved out of the tail: {r2:?}"
    );

    // Change, add, delete and move.
    fx.write("notes/todo.txt", b"buy milk and eggs\n");
    fx.write("new/hello.txt", b"hello");
    std::fs::remove_file(fx.src.join("small/s3.txt")).unwrap();
    std::fs::create_dir_all(fx.src.join("archive")).unwrap();
    std::fs::rename(
        fx.src.join("projects/data.bin"),
        fx.src.join("archive/data-moved.bin"),
    )
    .unwrap();
    let r3 = fx.b.run().await.unwrap();
    assert_eq!(r3.version, 3);
    assert_eq!(
        r3.files_deduplicated, 1,
        "the move reuses stored data: {r3:?}"
    );
    assert_eq!(r3.versions_kept, vec![3, 2]);
    assert_eq!(r3.versions_removed, 1);
    let (latest, _) = fx.restore(VersionSel::Latest, &[]).await;
    assert_eq!(tree(&latest), expected(&fx.src));
    let (prev, rep) = fx.restore(VersionSel::Previous, &[]).await;
    assert_eq!(rep.version, 2);
    let old = tree(&prev);
    assert_eq!(old["Documents/notes/todo.txt"], b"buy milk\n");
    assert!(old.contains_key("Documents/small/s3.txt"));
    assert!(old.contains_key("Documents/projects/data.bin"));
    // Version 1 is gone, so is anything only it used.
    let src = Source::open(fx.backend.clone(), &fx.key()).await.unwrap();
    let versions = src.versions().await;
    assert_eq!(
        versions.iter().map(|v| v.version).collect::<Vec<_>>(),
        vec![3, 2]
    );
    assert!(versions.iter().all(|v| v.problem.is_none()));

    // Some paths only; existing files are kept.
    let dest = fx.root.join("partial");
    let rep = src
        .restore(
            VersionSel::Latest,
            &dest,
            &["Documents/notes".into()],
            false,
        )
        .await
        .unwrap();
    assert_eq!(rep.files_restored, 2);
    let again = src
        .restore(
            VersionSel::Latest,
            &dest,
            &["Documents/notes".into()],
            false,
        )
        .await
        .unwrap();
    assert_eq!(again.skipped_existing.len(), 2);

    let st = fx.b.status().unwrap();
    assert_eq!(st.versions.len(), 2);
    assert!(!st.needs_key_check && !st.key_check_due);
    assert!(
        st.key_copy_in_downloads.is_some(),
        "the key file wasn't moved"
    );
    assert_opaque(&fx.drive(), &["buy milk", "hello.txt", "Documents"]);
}

fn blob_files(drive: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(drive)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file() && std::fs::metadata(p).unwrap().len() == BLOB)
        .collect();
    v.sort();
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn damage_is_found_and_written_again_from_this_mac() {
    let mut fx = fixture().await;
    fx.b.verify_key(&fx.key(), None).unwrap();
    fx.b.run().await.unwrap();
    let blobs = blob_files(&fx.drive());
    assert!(blobs.len() >= 2, "{blobs:?}");
    // A flipped byte: the spot check finds it and the files using it are written again.
    let mut data = std::fs::read(&blobs[0]).unwrap();
    data[5000] ^= 0x40;
    std::fs::write(&blobs[0], data).unwrap();
    let r = fx.b.run().await.unwrap();
    assert_eq!(r.damaged_blobs.len(), 1, "{r:?}");
    assert!(r.files_rewritten_after_damage > 0, "{r:?}");
    assert!(r.unfixable.is_empty());
    let (dest, _) = fx.restore(VersionSel::Latest, &[]).await;
    assert_eq!(tree(&dest), expected(&fx.src));
    // The previous version still uses the damaged blob: restoring it reports the damage and
    // never returns wrong data.
    let src = Source::open(fx.backend.clone(), &fx.key()).await.unwrap();
    let dest = fx.root.join("old");
    let rep = src
        .restore(VersionSel::Previous, &dest, &[], false)
        .await
        .unwrap();
    assert!(!rep.problems.is_empty());
    let want = expected(&fx.src);
    for (path, data) in tree(&dest) {
        if let Some(w) = want.get(&path) {
            assert_eq!(&data, w, "{path} restored with wrong data");
        }
    }
    // A deleted blob is noticed when the folder is listed.
    let gone = blob_files(&fx.drive())
        .into_iter()
        .find(|p| *p != blobs[0])
        .unwrap();
    std::fs::remove_file(&gone).unwrap();
    let r = fx.b.run().await.unwrap();
    assert_eq!(r.damaged_blobs.len(), 1, "{r:?}");
    assert!(r.files_uploaded > 0);
    let (dest, _) = fx.restore(VersionSel::Latest, &[]).await;
    assert_eq!(tree(&dest), expected(&fx.src));
    // The first damaged blob is used by no kept version any more: it went to the trash.
    let trash = fx.drive().join("Trash");
    assert!(trash.exists() && std::fs::read_dir(&trash).unwrap().count() >= 1);
}

/// Damage to data that only the older version has: this Mac cannot write it again, and says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_lost_from_the_older_version_are_named() {
    let mut fx = fixture().await;
    fx.write("old/only then.bin", &rnd(700_000, 77));
    fx.b.verify_key(&fx.key(), None).unwrap();
    fx.b.run().await.unwrap();
    std::fs::remove_file(fx.src.join("old/only then.bin")).unwrap();
    for b in blob_files(&fx.drive()) {
        std::fs::remove_file(b).unwrap();
    }
    let r = fx.b.run().await.unwrap();
    assert!(r.files_uploaded > 0 && r.unfixable.is_empty(), "{r:?}");
    let named: Vec<_> = (r.warnings.iter())
        .filter(|w| w.starts_with("damaged on the backup"))
        .collect();
    assert_eq!(named.len(), 1, "{:?}", r.warnings);
    assert!(
        named[0].contains("1 file(s)") && named[0].contains("only then.bin"),
        "{named:?}"
    );
    let (dest, _) = fx.restore(VersionSel::Latest, &[]).await;
    assert_eq!(tree(&dest), expected(&fx.src));
    // Said once, when it is found.
    let r = fx.b.run().await.unwrap();
    assert!(!r.warnings.iter().any(|w| w.contains("only then.bin")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn swapped_or_changed_versions_are_refused() {
    let mut fx = fixture().await;
    fx.b.verify_key(&fx.key(), None).unwrap();
    fx.b.run().await.unwrap();
    fx.write("notes/todo.txt", b"v2\n");
    fx.b.run().await.unwrap();
    let small: Vec<PathBuf> = std::fs::read_dir(fx.drive())
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file() && std::fs::metadata(p).unwrap().len() != BLOB)
        .collect();
    let src = Source::open(fx.backend.clone(), &fx.key()).await.unwrap();
    let names: Vec<u64> = src.versions().await.iter().map(|v| v.version).collect();
    assert_eq!(names, vec![2, 1]);
    // Find the two version objects (the other small ones are the settings, twice) and swap
    // their contents: each name now holds the other version.
    let twice = |p: &Path| {
        let name = p.to_str().unwrap();
        name.ends_with("~2") || small.contains(&PathBuf::from(format!("{name}~2")))
    };
    let versions: Vec<(PathBuf, Vec<u8>)> = (small.iter().filter(|p| !twice(p)))
        .map(|p| (p.clone(), std::fs::read(p).unwrap()))
        .collect();
    assert_eq!((small.len(), versions.len()), (4, 2));
    std::fs::write(&versions[0].0, &versions[1].1).unwrap();
    std::fs::write(&versions[1].0, &versions[0].1).unwrap();
    let src = Source::open(fx.backend.clone(), &fx.key()).await.unwrap();
    let vs = src.versions().await;
    assert!(vs.iter().all(|v| v.problem.is_some()), "{vs:?}");
    let e = src
        .restore(VersionSel::Number(2), &fx.root.join("x"), &[], false)
        .await
        .unwrap_err();
    assert!(
        e.to_string().contains("swapped") || e.to_string().contains("does not"),
        "{e}"
    );
    // A flipped byte in a version is caught too.
    std::fs::write(&versions[0].0, &versions[0].1).unwrap();
    std::fs::write(&versions[1].0, &versions[1].1).unwrap();
    let mut d = versions[0].1.clone();
    let mid = d.len() / 3;
    d[mid] ^= 1;
    std::fs::write(&versions[0].0, d).unwrap();
    let src = Source::open(fx.backend.clone(), &fx.key()).await.unwrap();
    assert_eq!(
        src.versions()
            .await
            .iter()
            .filter(|v| v.problem.is_some())
            .count(),
        1
    );
    // A key that never made a backup here finds nothing.
    let e = Source::open(fx.backend.clone(), &BackupKey::generate())
        .await
        .err()
        .unwrap();
    assert!(
        e.to_string().contains("no backup made with this key"),
        "{e}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backups_and_a_vault_share_the_folder_without_touching_each_other() {
    let mut fx = fixture().await;
    let (mut v, seed) = Vault::create(
        &fx.home,
        BackendSpec::Local {
            path: fx.root.join("drive"),
        },
        fx.backend.clone(),
        new_vault_id(),
        b"pw",
        Geometry::new(VAULT_BLOB).unwrap(),
        KdfParams::INSECURE_FAST,
        Settings {
            retry: RetryPolicy::fast(),
            lease_settle: std::time::Duration::from_millis(1),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&seed.to_words()).await.unwrap();
    let vsrc = fx.root.join("vault-src");
    std::fs::create_dir_all(&vsrc).unwrap();
    std::fs::write(vsrc.join("a.bin"), rnd(2_500_000, 9)).unwrap();
    let plan = v.plan_put(std::slice::from_ref(&vsrc), "/").unwrap();
    v.execute_put(plan).await.unwrap();
    let vault_files: Vec<_> = std::fs::read_dir(fx.drive())
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();

    fx.b.verify_key(&fx.key(), None).unwrap();
    fx.b.run().await.unwrap();
    fx.write("notes/todo.txt", b"changed");
    fx.b.run().await.unwrap();
    fx.b.run().await.unwrap();
    for f in &vault_files {
        assert!(
            fx.drive().join(f).exists(),
            "the backup removed a vault file"
        );
    }
    // The vault's garbage collection and checks leave the backup alone.
    let plan = v.plan_gc(None).await.unwrap();
    assert!(
        plan.orphans.is_empty(),
        "backup files seen as vault orphans"
    );
    let rep = v.verify(true).await.unwrap();
    assert!(rep.is_clean(), "{rep:?}");
    let (dest, _) = fx.restore(VersionSel::Latest, &[]).await;
    assert_eq!(tree(&dest), expected(&fx.src));
    assert_eq!(
        v.read_to_memory("/vault-src/a.bin").await.unwrap(),
        rnd(2_500_000, 9)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_index_uploads_again_and_retires_old_versions_later() {
    let mut fx = fixture().await;
    fx.b.verify_key(&fx.key(), None).unwrap();
    fx.b.run().await.unwrap();
    fx.b.run().await.unwrap();
    // This Mac loses its index (but keeps its keys).
    for f in ["index.db", "index.db-wal", "index.db-shm", "index.copy"] {
        let _ = std::fs::remove_file(fx.b.dir.join(f));
    }
    let mut b = Backup::open(&fx.home, "main", fx.backend.clone(), params()).unwrap();
    let r = b.run().await.unwrap();
    assert_eq!(r.version, 3, "numbers continue after what's on Drive");
    assert_eq!(r.files_unchanged, 0, "everything uploaded again");
    assert_eq!(
        r.versions_removed, 0,
        "old versions stay until two new ones exist"
    );
    let r = b.run().await.unwrap();
    assert_eq!(r.version, 4);
    assert_eq!(r.versions_removed, 2, "{r:?}");
    let src = Source::open(fx.backend.clone(), &fx.key()).await.unwrap();
    assert_eq!(
        src.versions()
            .await
            .iter()
            .map(|v| v.version)
            .collect::<Vec<_>>(),
        vec![4, 3]
    );
    let (dest, _) = fx.restore(VersionSel::Latest, &[]).await;
    assert_eq!(tree(&dest), expected(&fx.src));
    // Nothing left over from before: every blob on the target is used by a kept version.
    let r = b.run().await.unwrap();
    assert_eq!(r.versions_kept, vec![5, 4]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_key_replaces_the_old_one_after_a_backup() {
    let mut fx = fixture().await;
    fx.b.verify_key(&fx.key(), None).unwrap();
    fx.b.run().await.unwrap();
    let old_key = fx.key();
    let rep =
        fx.b.new_key(Some(fx.root.join("usb2")), None, false)
            .await
            .unwrap();
    let new_text = std::fs::read_to_string(rep.key_file.unwrap()).unwrap();
    let new_key = BackupKey::parse(&new_text, None).unwrap();
    assert!(
        fx.b.run().await.is_err(),
        "the new key must be checked first"
    );
    fx.b.verify_key(&new_key, None).unwrap();
    // Until the first backup under the new key, the old one still restores.
    assert!(Source::open(fx.backend.clone(), &old_key).await.is_ok());
    fx.b.run().await.unwrap();
    assert!(Source::open(fx.backend.clone(), &old_key).await.is_err());
    fx.key_text = new_text;
    let (dest, _) = fx.restore(VersionSel::Latest, &[]).await;
    assert_eq!(tree(&dest), expected(&fx.src));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pinned_version_is_kept() {
    let mut fx = fixture().await;
    fx.b.verify_key(&fx.key(), None).unwrap();
    fx.b.run().await.unwrap();
    fx.b.pin(Some(1)).unwrap();
    for i in 0..3 {
        fx.write("notes/todo.txt", format!("edit {i}").as_bytes());
        fx.b.run().await.unwrap();
    }
    let st = fx.b.status().unwrap();
    let kept: Vec<u64> = st.versions.iter().map(|v| v.version).collect();
    assert_eq!(kept, vec![4, 3, 1]);
    assert!(st.versions.iter().any(|v| v.pinned && v.version == 1));
    let (dest, _) = fx.restore(VersionSel::Number(1), &[]).await;
    assert_eq!(tree(&dest)["Documents/notes/todo.txt"], b"buy milk\n");
}

/// A backup can run for hours. What a person changes in the app meanwhile is not undone when it
/// ends, and a version that they choose to keep is not removed by that very run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_chosen_while_a_backup_runs_stays() {
    let mut fx = fixture().await;
    fx.b.verify_key(&fx.key(), None).unwrap();
    for n in 0..2 {
        fx.write("note.txt", &[n; 100]);
        fx.b.run().await.unwrap();
    }
    let more = fx.root.join("More");
    std::fs::create_dir_all(&more).unwrap();
    std::fs::write(more.join("m.txt"), b"in the new folder").unwrap();
    let more = std::fs::canonicalize(more).unwrap();

    let (root, new) = (fx.root.clone(), more.clone());
    fx.seen.at_the_next_blob(move || {
        let home = Home::new(root.join("home")).unwrap();
        let open = || {
            let backend = Arc::new(LocalBackend::new(&root.join("drive")));
            Backup::open(&home, "main", backend, params()).unwrap()
        };
        let mut folders = open().state.folders.clone();
        folders.push(new);
        open().set_folders(folders).unwrap();
        open().set_schedule("daily").unwrap();
        open().set_excludes(vec!["skipped".into()]).unwrap();
        open().pin(Some(1)).unwrap();
        assert!(open().pin(Some(9)).is_err());
        assert!(Backup::forget(&home, "main").is_err(), "it is running");
    });
    fx.write("big.bin", &rnd(3_000_000, 5));
    let r = fx.b.run().await.unwrap();
    assert_eq!(r.versions_kept, [3, 2, 1], "version 1 was pinned meanwhile");

    let mut b = Backup::open(&fx.home, "main", fx.backend.clone(), params()).unwrap();
    assert_eq!(b.state.folders.last(), Some(&more));
    assert_eq!(b.state.schedule, "daily");
    assert_eq!(b.state.excludes, ["skipped"]);
    assert_eq!(b.state.pinned, Some(1));
    assert_eq!(b.state.last_run.as_ref().unwrap().version, Some(3));
    b.run().await.unwrap();
    let (dest, _) = fx.restore(VersionSel::Latest, &[]).await;
    assert_eq!(tree(&dest)["More/m.txt"], b"in the new folder");
    let (dest, _) = fx.restore(VersionSel::Number(1), &[]).await;
    assert_eq!(tree(&dest)["Documents/note.txt"], [0; 100]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_target_can_share_the_key() {
    let fx = fixture().await;
    let disk: DynBackend = Arc::new(LocalBackend::new(&fx.root.join("usb-disk")));
    let (mut b2, rep) = Backup::init(
        &fx.home,
        "disk",
        BackendSpec::Local {
            path: fx.root.join("usb-disk"),
        },
        disk.clone(),
        InitOptions {
            folders: vec![fx.src.clone()],
            excludes: None,
            existing_key: Some(fx.key()),
            key_dir: None,
            passphrase: None,
            allow_synced: false,
            params: params(),
        },
    )
    .await
    .unwrap();
    assert!(rep.verified && rep.key_file.is_none());
    assert_eq!(rep.backup_id, fx.b.state.backup_id);
    b2.run().await.unwrap();
    let src = Source::open(disk, &fx.key()).await.unwrap();
    let dest = fx.root.join("from-disk");
    src.restore(VersionSel::Latest, &dest, &[], false)
        .await
        .unwrap();
    assert_eq!(tree(&dest), expected(&fx.src));
    let mut sets = locktight_core::backup::list_sets(&fx.home).unwrap();
    sets.sort();
    assert_eq!(sets, vec!["disk".to_string(), "main".to_string()]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_interrupted_run_leaves_nothing_behind_and_flaky_networks_are_retried() {
    use locktight_core::backend::ObjectKind;
    use locktight_core::backend::faulty::FaultyBackend;
    let fx = fixture().await;
    let faulty = Arc::new(FaultyBackend::new(fx.backend.clone(), 0.0, 7));
    let mut b = Backup::open(&fx.home, "main", faulty.clone(), params()).unwrap();
    b.verify_key(&fx.key(), None).unwrap();
    // The version index never arrives: the run fails after its blobs were uploaded.
    faulty.set_fail_put_kind(Some(ObjectKind::Catalog));
    assert!(b.run().await.is_err());
    assert!(!b.state.last_run.as_ref().unwrap().ok);
    let leftovers = blob_files(&fx.drive()).len();
    assert!(leftovers > 0);
    faulty.set_fail_put_kind(None);
    // One in five requests fails for a moment; retries carry the run through.
    faulty.set_transient_rate(0.2);
    let r = b.run().await.unwrap();
    assert!(faulty.injected() > 0);
    assert_eq!(
        r.blobs_deleted as usize, leftovers,
        "the failed run's blobs are removed"
    );
    faulty.set_transient_rate(0.0);
    let (dest, _) = fx.restore(VersionSel::Latest, &[]).await;
    assert_eq!(tree(&dest), expected(&fx.src));
    let st = b.status().unwrap();
    assert!(st.last_run.unwrap().ok);
    assert_eq!(st.blobs, blob_files(&fx.drive()).len());
}

/// The last blob is mostly empty as a rule. That alone is no reason to send its files again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_without_changes_stores_nothing_again() {
    let mut fx = fixture().await;
    let dir = fx.root.join("Letters");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.bin"), rnd(200_000, 1)).unwrap();
    std::fs::write(dir.join("b.bin"), rnd(300_000, 2)).unwrap();
    fx.b.set_folders(vec![dir.clone()]).unwrap();
    fx.b.verify_key(&fx.key(), None).unwrap();
    assert_eq!(fx.b.run().await.unwrap().blobs_written, 1);
    let stored = blob_files(&fx.drive());
    for _ in 0..4 {
        let r = fx.b.run().await.unwrap();
        assert_eq!(
            (r.blobs_written, r.files_repacked, r.bytes_read),
            (0, 0, 0),
            "{r:?}"
        );
        assert_eq!(blob_files(&fx.drive()), stored);
    }
    let (dest, _) = fx.restore(VersionSel::Latest, &[]).await;
    assert!(tree(&dest)["Letters/b.bin"] == rnd(300_000, 2));

    // A file that cannot be read now keeps its copy in that blob, so nothing can empty it, and
    // nothing else is moved out of it in vain.
    let set = |mode| {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(dir.join("a.bin"), mode).unwrap()
    };
    set(0o000);
    for _ in 0..2 {
        let r = fx.b.run().await.unwrap();
        assert_eq!((r.files_total, r.unread.len()), (2, 1), "{r:?}");
        assert_eq!((r.blobs_written, r.files_repacked), (0, 0), "{r:?}");
    }
    for day in 0..3 {
        std::fs::write(dir.join("c.bin"), rnd(100_000, 3 + day)).unwrap();
        let r = fx.b.run().await.unwrap();
        assert_eq!((r.files_uploaded, r.files_repacked), (1, 0), "{r:?}");
    }
    set(0o600);
    let r = fx.b.run().await.unwrap();
    assert_eq!((r.files_uploaded, r.files_repacked), (0, 3), "{r:?}");
    fx.b.run().await.unwrap();
    assert_eq!(blob_files(&fx.drive()).len(), 1);
    let (dest, _) = fx.restore(VersionSel::Latest, &[]).await;
    for (name, data) in tree(&dir) {
        assert_eq!(tree(&dest)[&format!("Letters/{name}")], data, "{name}");
    }
}

/// A run that stores something anyway takes the few files of mostly unused blobs along, so a
/// small change a day does not leave a blob a day behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn small_changes_do_not_pile_up_blobs() {
    let mut fx = fixture().await;
    let dir = fx.root.join("Diary");
    std::fs::create_dir_all(&dir).unwrap();
    for i in 0..10 {
        std::fs::write(dir.join(format!("{i}.bin")), rnd(500_000, i)).unwrap();
    }
    fx.b.set_folders(vec![dir.clone()]).unwrap();
    fx.b.verify_key(&fx.key(), None).unwrap();
    fx.b.run().await.unwrap();
    // 5 MB need three blobs of 2 MiB.
    for day in 0..20u64 {
        let name = format!("{}.bin", day * 7 % 10);
        std::fs::write(dir.join(&name), rnd(500_000 + day as usize, 100 + day)).unwrap();
        let r = fx.b.run().await.unwrap();
        assert_eq!(r.files_uploaded, 1, "day {day}: {r:?}");
        assert!(r.blobs_written <= 1, "day {day}: {r:?}");
        let n = blob_files(&fx.drive()).len();
        // Two versions are kept: three blobs for each, and one mostly unused.
        assert!(n <= 7, "day {day}: {n} blobs");
        assert!(fx.b.run().await.unwrap().blobs_written <= 1);
        assert_eq!(fx.b.run().await.unwrap().blobs_written, 0, "day {day}");
    }
    let (dest, _) = fx.restore(VersionSel::Latest, &[]).await;
    for (name, data) in tree(&dir) {
        assert_eq!(tree(&dest)[&format!("Diary/{name}")], data, "{name}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn freeing_space_rewrites_only_the_pieces_of_a_big_file_that_need_it() {
    let mut fx = fixture().await;
    let dir = fx.root.join("Media");
    std::fs::create_dir_all(&dir).unwrap();
    // 9 pieces: the first blob fills up and the last pieces share the second blob with filler.
    let big = rnd(9 * 256 * 1024, 41);
    std::fs::write(dir.join("a-big.bin"), &big).unwrap();
    std::fs::write(dir.join("z-filler.bin"), rnd(1_500_000, 42)).unwrap();
    fx.b.set_folders(vec![dir.clone()]).unwrap();
    fx.b.verify_key(&fx.key(), None).unwrap();
    let r1 = fx.b.run().await.unwrap();
    assert_eq!(r1.files_total, 2);
    // Removing the filler leaves the second blob mostly empty. A new file needs a blob anyway, and
    // takes along what is left in that one.
    std::fs::remove_file(dir.join("z-filler.bin")).unwrap();
    std::fs::write(dir.join("new.bin"), rnd(1000, 43)).unwrap();
    let r2 = fx.b.run().await.unwrap();
    assert_eq!(r2.files_repacked, 1, "{r2:?}");
    assert_eq!((r2.files_uploaded, r2.blobs_written), (1, 1), "{r2:?}");
    assert!(
        r2.bytes_read <= 1000 + 2 * 256 * 1024,
        "only the pieces in that blob are read again, not {} bytes: {r2:?}",
        r2.bytes_read
    );
    let src = Source::open(fx.backend.clone(), &fx.key()).await.unwrap();
    let dest = fx.root.join("media-out");
    let rep = src
        .restore(VersionSel::Latest, &dest, &[], false)
        .await
        .unwrap();
    assert!(rep.problems.is_empty(), "{:?}", rep.problems);
    assert_eq!(std::fs::read(dest.join("Media/a-big.bin")).unwrap(), big);
    // A piece that changed without its size or time changing is caught by its hash, and the
    // whole file is stored again instead of a mix of old and new.
    let mut changed = big.clone();
    changed[9 * 256 * 1024 - 10] ^= 0xff;
    let mtime = std::fs::metadata(dir.join("a-big.bin"))
        .unwrap()
        .modified()
        .unwrap();
    std::fs::write(dir.join("a-big.bin"), &changed).unwrap();
    std::fs::File::options()
        .write(true)
        .open(dir.join("a-big.bin"))
        .unwrap()
        .set_modified(mtime)
        .unwrap();
    let r3 = fx.b.run().await.unwrap();
    assert!(r3.files_repacked == 1 || r3.files_uploaded == 1, "{r3:?}");
    let dest = fx.root.join("media-out-2");
    let src = Source::open(fx.backend.clone(), &fx.key()).await.unwrap();
    src.restore(VersionSel::Latest, &dest, &[], false)
        .await
        .unwrap();
    let got = std::fs::read(dest.join("Media/a-big.bin")).unwrap();
    assert!(
        got == changed,
        "the changed piece was caught and the whole file stored again"
    );
    assert!(r3.bytes_read >= changed.len() as u64, "{r3:?}");
}

/// Deleting a backup trashes exactly its own files: the vault in the same folder and a file the
/// user put there stay, and this Mac forgets the backup.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_backup_trashes_only_its_own_files() {
    let mut fx = fixture().await;
    let ls = |d: &Path| -> BTreeSet<String> {
        std::fs::read_dir(d)
            .unwrap()
            .flatten()
            .filter(|e| e.file_type().unwrap().is_file())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect()
    };
    let settings_file = ls(&fx.drive()); // `init` already uploaded the backup's settings
    assert_eq!(settings_file.len(), 1);
    let (mut v, seed) = Vault::create(
        &fx.home,
        BackendSpec::Local {
            path: fx.root.join("drive"),
        },
        fx.backend.clone(),
        new_vault_id(),
        b"pw",
        Geometry::new(VAULT_BLOB).unwrap(),
        KdfParams::INSECURE_FAST,
        Settings {
            retry: RetryPolicy::fast(),
            lease_settle: std::time::Duration::from_millis(1),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&seed.to_words()).await.unwrap();
    let vsrc = fx.root.join("vault-src");
    std::fs::create_dir_all(&vsrc).unwrap();
    std::fs::write(vsrc.join("a.bin"), rnd(1_500_000, 7)).unwrap();
    let plan = v.plan_put(std::slice::from_ref(&vsrc), "/").unwrap();
    v.execute_put(plan).await.unwrap();
    std::fs::write(fx.drive().join("my-notes.txt"), b"the user's own file").unwrap();
    let files = ls;
    let with_settings = files(&fx.drive());
    let before: BTreeSet<_> = with_settings.difference(&settings_file).cloned().collect();

    fx.b.verify_key(&fx.key(), None).unwrap();
    fx.b.run().await.unwrap();
    fx.write("notes/todo.txt", b"changed");
    fx.b.run().await.unwrap();
    let with_backup = files(&fx.drive());
    let backup_files: BTreeSet<_> = with_backup.difference(&before).cloned().collect();
    assert!(backup_files.is_superset(&settings_file));
    assert!(
        backup_files.len() >= 3,
        "settings, versions and blobs: {backup_files:?}"
    );

    let drive = fx.drive();
    let key = fx.key();
    let rep = fx.b.delete_remote(&fx.home).await.unwrap();
    assert_eq!(rep.files as usize, backup_files.len());
    assert_eq!(rep.failed, 0);
    assert_eq!(
        files(&drive),
        before,
        "exactly the backup's files left the folder"
    );
    assert_eq!(
        files(&drive.join("Trash")),
        backup_files,
        "and went to the trash"
    );
    assert!(
        backup::default_set(&fx.home).is_err(),
        "this Mac forgot the backup"
    );
    // The vault is untouched; the key file no longer finds a backup.
    assert!(v.verify(true).await.unwrap().is_clean());
    assert_eq!(
        v.read_to_memory("/vault-src/a.bin").await.unwrap(),
        rnd(1_500_000, 7)
    );
    let err = Source::open(fx.backend.clone(), &key)
        .await
        .err()
        .expect("no backup left to open");
    assert!(
        err.to_string().contains("no backup made with this key"),
        "{err}"
    );
}

/// A big file that never holds still is left out before any of it is packed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_that_is_left_out_leaves_nothing_in_the_backup() {
    let mut fx = fixture().await;
    fx.b.verify_key(&fx.key(), None).unwrap();
    fx.b.run().await.unwrap();
    // As for a file on another disk: no clones.
    let clones = fx.b.dir.join("clones");
    let _ = std::fs::remove_dir_all(&clones);
    std::fs::write(&clones, b"in the way").unwrap();
    fx.write("busy.bin", &rnd(66 << 20, 9));
    fx.write("calm.bin", &rnd(100_000, 8));
    let p = fx.src.join("busy.bin");
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer = {
        let (p, stop) = (p.clone(), stop.clone());
        std::thread::spawn(move || {
            use std::os::unix::fs::FileExt;
            let f = std::fs::File::options().write(true).open(p).unwrap();
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                f.write_all_at(b"changed", 1000).unwrap();
                std::thread::sleep(std::time::Duration::from_micros(200));
            }
        })
    };
    let before = blob_files(&fx.drive()).len();
    let rep = fx.b.run().await.unwrap();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    writer.join().unwrap();
    assert!(
        rep.warnings.iter().any(|w| w.contains("kept changing")),
        "{:?}",
        rep.warnings
    );
    // One blob for the small file; the big one would fill 33.
    let after = blob_files(&fx.drive()).len();
    assert!(after <= before + 1, "{before} blobs before, {after} after");
    // At rest it goes up whole.
    fx.b.run().await.unwrap();
    let (dest, _) = fx.restore(VersionSel::Latest, &[]).await;
    assert!(tree(&dest) == expected(&fx.src));
}
