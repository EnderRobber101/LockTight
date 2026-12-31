//! The settings that an earlier version left on the Mac. `fixtures/README.md` says where they are from.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use locktight_share::tls::build_tls_acceptor;
use locktight_share::{
    AAD_SHARING_CONFIG, AclMode, LockBehavior, ShareMode, load_encrypted_config,
    save_encrypted_config,
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

const KEY: [u8; 32] = [0x11; 32];
const VAULT: [u8; 16] = [0x22; 16];

/// A copy of the settings of version 1.1.0, which can be changed.
fn of_1_1_0() -> (tempfile::TempDir, PathBuf) {
    let kept = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v1.1.0/sharing.enc");
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("sharing.enc");
    std::fs::copy(kept, &file).unwrap();
    (dir, file)
}

/// What is in such a file: the beginning, which is not encrypted, and the settings.
fn opened(file: &Path) -> (Vec<u8>, Value) {
    let raw = std::fs::read(file).unwrap();
    let aad = [AAD_SHARING_CONFIG, &VAULT].concat();
    let text = Aes256Gcm::new(&KEY.into())
        .decrypt(
            &Nonce::from(<[u8; 12]>::try_from(&raw[6..18]).unwrap()),
            Payload {
                msg: &raw[18..],
                aad: &aad,
            },
        )
        .unwrap();
    (raw[..6].to_vec(), serde_json::from_slice(&text).unwrap())
}

/// Somebody who goes back to 1.1.0 has the same shares there. That version refuses settings with
/// another version number, and it skips a field that it does not know.
/// (`scripts/upgrade-test.py` tries it with the real app.)
#[test]
fn version_1_1_0_can_read_what_is_saved_now() {
    let (_dir, file) = of_1_1_0();
    let (began, mut want) = opened(&file);
    let mut now = load_encrypted_config(&file, &KEY, &VAULT).unwrap();
    now.allow_tls12 = true;
    save_encrypted_config(&file, &KEY, &VAULT, &now).unwrap();
    want["allow_tls12"] = json!(true);
    assert_eq!(opened(&file), (began, want));
}

#[test]
fn an_update_from_1_1_0_keeps_every_setting_and_the_certificate() {
    let (_dir, file) = of_1_1_0();
    let old = load_encrypted_config(&file, &KEY, &VAULT).unwrap();

    assert!(old.enabled && old.prevent_idle_sleep && old.advertise_bonjour);
    assert_eq!(old.port, 8444);
    assert_eq!(old.lock_behavior, LockBehavior::StayOnWhenUnlocked);
    assert_eq!(old.idle_auto_off_minutes, None);
    assert_eq!(old.bind_interfaces, ["en0", "utun4"]);
    assert_eq!(old.acl.mode, AclMode::Allowlist);
    assert_eq!(
        old.acl.allowlist,
        ["192.168.1.31", "100.64.0.0/10", "fd7a:115c:a1e0::/48"]
    );
    assert_eq!(old.acl.blocklist, ["192.168.1.77"]);
    let shares: Vec<_> = (old.shares.iter())
        .map(|s| (s.slug.as_str(), s.root_path.as_str(), s.mode, s.enabled))
        .collect();
    assert_eq!(
        shares,
        [
            ("photos", "/Photos/2026", ShareMode::ReadOnly, true),
            ("work", "/Work", ShareMode::ReadWrite, true),
            ("inbox", "/Inbox", ShareMode::DropBox, false),
        ]
    );
    for s in &old.shares {
        assert_eq!(s.username, format!("{}-user", s.slug));
        assert_eq!(s.password, format!("Fixture password of {} ✓", s.slug));
    }
    assert_eq!(
        old.shares[2].disabled_reason.as_deref(),
        Some("Its folder was moved.")
    );

    // The one that the person's devices have accepted. It is still used.
    let tls = old.tls.as_ref().unwrap();
    assert_eq!(
        tls.fingerprint_sha256,
        "95:B2:0F:D8:57:1E:5E:11:DA:D2:04:86:2D:DF:31:AB:C4:D1:DE:B2:E0:80:CD:BC:81:89:D0:33:60:26:9A:EE"
    );
    build_tls_acceptor(tls, old.allow_tls12).unwrap();

    // It had TLS 1.3 only, and that does not change by an update.
    assert!(!old.allow_tls12);

    save_encrypted_config(&file, &KEY, &VAULT, &old).unwrap();
    assert_eq!(load_encrypted_config(&file, &KEY, &VAULT).unwrap(), old);
}
