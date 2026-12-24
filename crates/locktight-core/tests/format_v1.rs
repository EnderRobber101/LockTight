//! A vault and a backup that were written once and are kept in `tests/fixtures/v1`. Every later
//! LockTight must open them: with the recovery words, the passphrase, the quick-unlock key and
//! the backup key. The Mac app's tests open the same files with Apple's CryptoKit
//! (`app/Tests/LockTightKitTests/FormatTests.swift`), so two independent implementations agree
//! on the format.
//!
//! The secrets in `fixture.json` belong to these files only. To write a new set (for a new format,
//! next to this one, never instead of it):
//! `cargo test -p locktight-core --test format_v1 -- --ignored write_fixtures`

use locktight_core::Error;
use locktight_core::backend::{BackendSpec, DynBackend, local::LocalBackend};
use locktight_core::backup::key::BackupKey;
use locktight_core::backup::{Backup, BackupParams, InitOptions, restore};
use locktight_core::crypto::{KdfParams, SecretKey32};
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_core::vaultfile::KeyFile;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const PASSPHRASE: &str = "Fixture-Passphrase-1!";

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v1")
}

fn fixture() -> Value {
    serde_json::from_slice(&std::fs::read(dir().join("fixture.json")).unwrap()).unwrap()
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap()
}

fn settings() -> Settings {
    Settings {
        lease_settle: Duration::ZERO,
        ..Default::default()
    }
}

fn files() -> [(&'static str, Vec<u8>); 3] {
    [
        ("notes.txt", b"written once, read for ever\n".to_vec()),
        ("Fotos/\u{d55c}\u{ae00} caf\u{e9}.txt", vec![b'x'; 5000]),
        (
            "numbers.bin",
            (0..60_000u32).flat_map(u32::to_le_bytes).collect(),
        ),
    ]
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
    }
}

/// A copy of the kept storage folder `name`, so that a test never changes the original.
fn storage(tmp: &Path, name: &str) -> (BackendSpec, DynBackend) {
    let path = tmp.join(name);
    copy_dir(&dir().join(name), &path.join("LockTight"));
    (
        BackendSpec::Local { path: path.clone() },
        Arc::new(LocalBackend::new(&path)),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_vault_opens_with_its_recovery_words() {
    let f = fixture();
    let tmp = tempfile::tempdir().unwrap();
    let (spec, backend) = storage(tmp.path(), "vault");
    let mut v = Vault::recover(
        &Home::new(tmp.path().join("home")).unwrap(),
        spec,
        backend,
        text(&f["vault"]["recovery_words"]),
        b"Another-Passphrase-2!",
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    assert_eq!(hex::encode(v.vault_id()), text(&f["vault"]["id"]));
    assert_eq!(v.version(), f["vault"]["version"].as_u64().unwrap());
    for (name, data) in files() {
        let path = format!("/{name}");
        assert_eq!(v.read_to_memory(&path).await.unwrap(), data, "{name}");
    }
    let r = v.verify(true).await.unwrap();
    assert!(r.is_clean(), "{r:?}");
}

#[test]
fn a_kept_key_file_opens_and_other_suites_are_refused_by_name() {
    let f = fixture();
    let master = text(&f["vault"]["master_key"]);
    let kept = std::fs::read(dir().join("keyfile.json")).unwrap();
    let kf: KeyFile = serde_json::from_slice(&kept).unwrap();
    let quick: [u8; 32] = hex::decode(text(&f["vault"]["quick_key"]))
        .unwrap()
        .try_into()
        .unwrap();
    let quick = SecretKey32::from_bytes(&quick);
    // The real passphrase settings: 1 GiB, 3 passes, 4 lanes.
    assert_eq!(kf.kdf, KdfParams::INTERACTIVE);
    let by_passphrase = kf.unwrap(PASSPHRASE.as_bytes()).unwrap();
    assert_eq!(hex::encode(by_passphrase.master().expose()), master);
    let by_quick_key = kf.unwrap_quick(&quick).unwrap();
    assert_eq!(hex::encode(by_quick_key.master().expose()), master);

    // Algorithms this build does not know: said so, at once, and never "wrong passphrase".
    for suite in [0u16, 2, u16::MAX] {
        let mut other = kf.clone();
        other.suite = suite;
        let t = std::time::Instant::now();
        for r in [
            other.unwrap(PASSPHRASE.as_bytes()),
            other.unwrap_quick(&quick),
        ] {
            match r {
                Err(Error::Crypto(m)) => assert!(m.contains(&format!("suite {suite}")), "{m}"),
                Err(e) => panic!("suite {suite}: {e:?}"),
                Ok(_) => panic!("suite {suite} was accepted"),
            }
        }
        assert!(t.elapsed() < Duration::from_millis(300), "no key was tried");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_backup_opens_with_its_key_file() {
    let f = fixture();
    let tmp = tempfile::tempdir().unwrap();
    let (_, backend) = storage(tmp.path(), "backup");
    let key = BackupKey::parse(text(&f["backup"]["key_file"]), None).unwrap();
    let source = restore::Source::open(backend, &key).await.unwrap();
    assert_eq!(source.backup_id(), text(&f["backup"]["id"]));
    let versions = source.versions().await;
    assert_eq!(versions.len(), 1);
    assert!(versions[0].problem.is_none(), "{:?}", versions[0].problem);
    let to = tmp.path().join("restored");
    let r = source
        .restore(restore::VersionSel::Latest, &to, &[], false)
        .await
        .unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    for (name, data) in files() {
        assert_eq!(std::fs::read(to.join("Kept").join(name)).unwrap(), data);
    }
}

/// The JSON inside a backup's index file, step by step as `docs/ARCHITECTURE.md` gives them.
fn unpacked_index(data: &[u8], key: &BackupKey, backup_id: &str, run: u64) -> Vec<u8> {
    use locktight_core::consts::*;
    use locktight_core::crypto::{
        HYBRID_SIG_LEN, HybridEnvelope, MLKEM1024_CT_LEN, hkdf_key, hybrid_open, open_once, unpad,
    };
    let aad = [AAD_BACKUP_RUN, backup_id.as_bytes(), &run.to_be_bytes()].concat();
    let (envelope, sealed) = data.split_at(MLKEM1024_CT_LEN + 32 + 32 + TAG_LEN);
    let envelope = HybridEnvelope {
        suite: SUITE_V1,
        mlkem_ct: envelope[..MLKEM1024_CT_LEN].to_vec(),
        x25519_eph: envelope[MLKEM1024_CT_LEN..MLKEM1024_CT_LEN + 32].to_vec(),
        sealed: envelope[MLKEM1024_CT_LEN + 32..].to_vec(),
    };
    let run_key = hybrid_open(&key.kem_secret(), &envelope, &aad).unwrap();
    let index_key = hkdf_key(&run_key, &run.to_be_bytes(), &[KDF_BACKUP_INDEX]);
    let body = open_once(&index_key, &aad, sealed).unwrap();
    zstd::bulk::decompress(&unpad(&body).unwrap()[HYBRID_SIG_LEN..], 1 << 20).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "writes the kept files; see the top of this file"]
async fn write_fixtures() {
    use locktight_core::names::{self, ObjectName};
    let out = dir();
    assert!(!out.exists(), "{} is there already", out.display());
    std::fs::create_dir_all(&out).unwrap();
    // A folder whose name says nothing about this Mac: a backup stores it (encrypted).
    let tmp = tempfile::tempdir_in("/tmp").unwrap();
    let src = tmp.path().join("Kept");
    for (name, data) in files() {
        let p = src.join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    }
    let seed_of = |words: &str| {
        let m = bip39::Mnemonic::parse_in_normalized(bip39::Language::English, words).unwrap();
        hex::encode(m.to_entropy())
    };

    // The vault.
    let home = Home::new(tmp.path().join("home")).unwrap();
    let path = tmp.path().join("vault");
    let backend: DynBackend = Arc::new(LocalBackend::new(&path));
    let id = new_vault_id();
    let (mut v, seed) = Vault::create(
        &home,
        BackendSpec::Local { path: path.clone() },
        backend.clone(),
        id,
        PASSPHRASE.as_bytes(),
        Geometry::new(1 << 20).unwrap(),
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&seed.to_words()).await.unwrap();
    let mut sources: Vec<PathBuf> = std::fs::read_dir(&src)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    sources.sort();
    let plan = v.plan_put(&sources, "/").unwrap();
    let version = v.execute_put(plan).await.unwrap().version;
    v.release().await.unwrap();
    let words = seed.to_words();
    std::fs::create_dir(out.join("vault")).unwrap();
    let (mut config, mut snapshot) = (String::new(), String::new());
    for o in backend.list().await.unwrap() {
        match v.object_names().decode(&o.name) {
            Some(ObjectName::Lock) => continue,
            Some(ObjectName::Snapshot(n)) if n != version => continue,
            Some(ObjectName::Snapshot(_)) => snapshot = o.name.clone(),
            None => config = o.name.clone(),
            _ => {}
        }
        let from = path.join("LockTight").join(&o.name);
        std::fs::copy(from, out.join("vault").join(&o.name)).unwrap();
    }
    let local = home.vault_dir(&id).join("keyfile.json");
    let kf: KeyFile = serde_json::from_slice(&std::fs::read(local).unwrap()).unwrap();
    let keys = kf.unwrap(PASSPHRASE.as_bytes()).unwrap();
    let mut kf = KeyFile::wrap(&keys, PASSPHRASE.as_bytes(), KdfParams::INTERACTIVE).unwrap();
    let quick = kf.add_quick(&keys, 1);
    let kf = serde_json::to_vec_pretty(&kf).unwrap();
    std::fs::write(out.join("keyfile.json"), kf).unwrap();

    // The backup.
    let path = tmp.path().join("backup");
    let backend: DynBackend = Arc::new(LocalBackend::new(&path));
    let (mut b, report) = Backup::init(
        &Home::new(tmp.path().join("home-b")).unwrap(),
        "kept",
        BackendSpec::Local { path: path.clone() },
        backend,
        InitOptions {
            folders: vec![src],
            excludes: None,
            existing_key: None,
            key_dir: Some(tmp.path().to_path_buf()),
            passphrase: None,
            allow_synced: true,
            params: BackupParams {
                blob_size: 2 << 20,
                zstd_level: 3,
                ..Default::default()
            },
        },
    )
    .await
    .unwrap();
    let key_file = std::fs::read_to_string(report.key_file.unwrap()).unwrap();
    let key = BackupKey::parse(&key_file, None).unwrap();
    b.verify_key(&key, None).unwrap();
    b.run().await.unwrap();
    copy_dir(&path.join("LockTight"), &out.join("backup"));
    let backup_settings = names::for_public(
        &key.public(),
        locktight_core::consts::KDF_BACKUP_SETTINGS_NAME,
    )
    .config();
    let mib = 1 << 20;
    let index = std::fs::read_dir(out.join("backup"))
        .unwrap()
        .map(|e| e.unwrap())
        .find(|e| {
            e.metadata().unwrap().len() == mib && e.file_name().to_string_lossy() != backup_settings
        })
        .unwrap();

    // The backup's file list as it is signed, unpacked: macOS has no zstd for the app's test.
    let index_name = index.file_name().to_string_lossy().into_owned();
    let list = unpacked_index(
        &std::fs::read(index.path()).unwrap(),
        &key,
        &report.backup_id,
        1,
    );
    std::fs::write(out.join("backup-index.json"), list).unwrap();

    let f = json!({
        "note": "Throwaway secrets, made for these files only. See tests/format_v1.rs.",
        "vault": {
            "id": hex::encode(id),
            "recovery_words": words.as_str(),
            "recovery_seed": seed_of(&words),
            "master_key": hex::encode(keys.master().expose()),
            "quick_key": hex::encode(quick.expose()),
            "version": version,
            "settings_file": config,
            "snapshot_file": snapshot,
        },
        "backup": {
            "id": report.backup_id,
            "key_file": key_file,
            "key_seed": seed_of(&key.to_words()),
            "settings_file": backup_settings,
            "index_file": index_name,
            "version": 1,
        },
    });
    std::fs::write(
        out.join("fixture.json"),
        serde_json::to_vec_pretty(&f).unwrap(),
    )
    .unwrap();
}
