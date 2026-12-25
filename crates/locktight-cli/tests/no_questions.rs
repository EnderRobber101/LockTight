//! The app starts `locktight` for everything it does and gives it the secrets through stdin. Nobody
//! sees a question that the command asks then, so a missing secret must be named in the answer.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const KEY_PASS: &str = "Key-File-Throwaway-1!";

/// Run the command as the app does. Returns its exit code and everything it printed.
fn as_the_app(home: &Path, args: &[&str], secrets: &[(&str, &str)]) -> (i32, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_locktight"))
        .args(["--stdin-secrets", "--json"])
        .args(args)
        .env("LOCKTIGHT_HOME", home)
        .env("LOCKTIGHT_INSECURE_FAST_KDF", "1")
        .env_remove("LOCKTIGHT_PASSPHRASE")
        .env_remove("LOCKTIGHT_KEY_PASSPHRASE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut to = c.stdin.take().unwrap();
    for (k, v) in secrets {
        writeln!(to, "{k}={v}").unwrap();
    }
    writeln!(to).unwrap();
    // The pipe stays open, as the app keeps it: a command that waits for more would never end.
    let end = Instant::now() + Duration::from_secs(60);
    while c.try_wait().unwrap().is_none() {
        if Instant::now() > end {
            c.kill().unwrap();
            panic!("{args:?} waits for an answer that nobody can give");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let o = c.wait_with_output().unwrap();
    let text = [o.stdout, o.stderr].map(|b| String::from_utf8(b).unwrap());
    (o.status.code().unwrap_or(-1), text.concat())
}

#[test]
fn a_key_file_with_a_passphrase_says_what_is_missing() {
    let dir = tempfile::tempdir().unwrap();
    let p = |s: &str| dir.path().join(s).display().to_string();
    let home = dir.path().join("home");
    for d in ["src", "key"] {
        std::fs::create_dir(dir.path().join(d)).unwrap();
    }
    std::fs::write(dir.path().join("src/a"), "hello").unwrap();
    let target = format!("local:{}", p("disk"));
    let (src, keys) = (p("src"), p("key"));
    let init = ["backup", "init", "--target", &target, "--folder", &src]
        .into_iter()
        .chain(["--key-folder", &keys, "--with-passphrase"])
        .collect::<Vec<_>>();

    // Without the passphrase for the new key file nothing is made.
    let (code, text) = as_the_app(&home, &init, &[]);
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("nobody is there to ask"), "{text}");
    let (code, text) = as_the_app(&home, &init, &[("KEY_PASSPHRASE", KEY_PASS)]);
    assert_eq!(code, 0, "{text}");
    let file = std::fs::read_dir(&keys).unwrap().next().unwrap().unwrap();
    let file = file.path().display().to_string();

    // The app has to learn that a passphrase is missing, not only that something failed.
    for args in [
        vec!["backup", "verify-key", &file],
        vec!["backup", "versions", "--key-file", &file],
    ] {
        let (code, text) = as_the_app(&home, &args, &[]);
        assert_eq!(code, 8, "{args:?}: {text}");
        assert!(text.contains("protected with a passphrase"), "{text}");
        let (code, text) = as_the_app(&home, &args, &[("KEY_PASSPHRASE", "Another-One-1!")]);
        assert_eq!(code, 1, "{args:?}: {text}");
        assert!(text.contains("wrong passphrase"), "{text}");
    }
    let (code, text) = as_the_app(
        &home,
        &["backup", "verify-key", &file],
        &[("KEY_PASSPHRASE", KEY_PASS)],
    );
    assert_eq!(code, 0, "{text}");
}

#[test]
fn a_missing_vault_passphrase_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let target = format!("local:{}", dir.path().join("drive").display());
    let mut args = vec!["init", "--backend", &target, "--blob-size", "1MiB"];
    args.extend(["--kdf-memory-mib", "8"]);
    let (code, text) = as_the_app(&home, &args, &[]);
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("nobody is there to ask"), "{text}");
    let pass = ("NEW_PASSPHRASE", "Throwaway-Passphrase-1!");
    let (code, text) = as_the_app(&home, &args, &[pass]);
    assert_eq!(code, 0, "{text}");
    let (code, text) = as_the_app(&home, &["ls", "/"], &[]);
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("nobody is there to ask"), "{text}");
}
