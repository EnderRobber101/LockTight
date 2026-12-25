//! Delete Vault as a person meets it (developer audit of 322c135, finding A14): `locktight destroy`
//! on a vault with changes that are only on this Mac.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const UNSENT: i32 = 7;
const NEW: &str = "New-Pass-Phrase!";

struct Fx {
    tmp: tempfile::TempDir,
}

fn kept() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../locktight-core/tests/fixtures/dc6ac3c")
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let to = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &to);
        } else {
            std::fs::copy(e.path(), &to).unwrap();
        }
    }
}

fn bytes(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(bytes(&p));
        } else if !p.to_string_lossy().contains("stage.db-") {
            out.insert(p.clone(), std::fs::read(&p).unwrap());
        }
    }
    out
}

impl Fx {
    /// The kept vault, with its storage folder where this copy of it is.
    fn new() -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        copy_dir(&kept(), tmp.path());
        let config = tmp.path().join("home/config.json");
        let mut c: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&config).unwrap()).unwrap();
        for (_, v) in c["vaults"].as_object_mut().unwrap() {
            v["backend"]["path"] = tmp.path().join("drive").to_str().unwrap().into();
        }
        std::fs::write(&config, c.to_string()).unwrap();
        Fx { tmp }
    }

    fn at(&self, p: &str) -> PathBuf {
        self.tmp.path().join(p)
    }

    fn vault(&self) -> PathBuf {
        let id = std::fs::read_to_string(kept().join("vault_id.txt")).unwrap();
        self.at("home/vaults").join(id.trim())
    }

    fn run_at(&self, home: &str, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_locktight"))
            .args(args)
            .env("LOCKTIGHT_HOME", self.at(home))
            .env(
                "LOCKTIGHT_PASSPHRASE",
                if home == "home" { "pass" } else { NEW },
            )
            .env("LOCKTIGHT_NEW_PASSPHRASE", NEW)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap()
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_at("home", args)
    }

    /// The storage's objects that are not in its trash.
    fn objects(&self) -> usize {
        let l = std::fs::read_dir(self.at("drive/LockTight")).unwrap();
        l.filter(|e| e.as_ref().unwrap().file_type().unwrap().is_file())
            .count()
    }

    /// Put everything back from the trash, and recover the vault as a new Mac would.
    fn recover(&self) -> Vec<String> {
        for e in std::fs::read_dir(self.at("drive/LockTight/Trash")).unwrap() {
            let e = e.unwrap();
            let to = self.at("drive/LockTight").join(e.file_name());
            std::fs::rename(e.path(), to).unwrap();
        }
        let words = std::fs::read_to_string(kept().join("words.txt")).unwrap();
        std::fs::write(self.at("kit.txt"), words).unwrap();
        let backend = format!("local:{}", self.at("drive").display());
        let kit = self.at("kit.txt");
        let o = self.run_at(
            "again",
            &[
                "recover",
                "--backend",
                &backend,
                "--kit-file",
                kit.to_str().unwrap(),
            ],
        );
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let mut l = Vec::new();
        for dir in ["/", "/folder"] {
            let o = self.run_at("again", &["ls", dir]);
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
            let text = String::from_utf8_lossy(&o.stdout).to_string();
            l.extend(text.lines().map(|l| l.trim().to_string()));
        }
        l
    }
}

/// An ordinary yes is not a yes to losing what the trash does not get.
#[test]
fn yes_alone_never_discards_unsent_changes() {
    let fx = Fx::new();
    let staged = bytes(&fx.vault().join("stage"));
    let stored = bytes(&fx.at("drive"));
    for args in [&["destroy", "--yes"][..], &["destroy"]] {
        let o = fx.run(args);
        let out = String::from_utf8_lossy(&o.stdout).to_string();
        assert_eq!(o.status.code(), Some(UNSENT), "{out}");
        assert!(out.contains("/top.txt (new file, 14 B)"), "{out}");
        assert!(out.contains("do not go to the trash"), "{out}");
    }
    let o = fx.run(&["--json", "destroy", "--yes"]);
    assert_eq!(o.status.code(), Some(UNSENT));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["items"].as_array().unwrap().len(), 8);
    assert_eq!(v["unfinished_upload"], false);
    assert_eq!(bytes(&fx.vault().join("stage")), staged);
    assert_eq!(bytes(&fx.at("drive")), stored);
}

/// What the warning says is what comes back: the vault without the changes, and the copies.
#[test]
fn saved_changes_and_the_trash_together_are_everything() {
    let fx = Fx::new();
    let to = fx.at("saved");
    let to = to.to_str().unwrap();
    let o = fx.run(&["destroy", "--yes", "--save-unsent-to", to]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!fx.vault().exists());
    assert_eq!(fx.objects(), 0);
    let copy = |p: &str| std::fs::read(fx.at("saved").join(p)).unwrap();
    assert_eq!(copy("top.txt"), b"new at the top");
    assert_eq!(copy("folder/added.txt"), b"added to the folder");
    let l = fx.recover().join("\n");
    assert!(
        l.contains("deleted.txt") && l.contains("renamed.txt"),
        "{l}"
    );
    assert!(!l.contains("top.txt") && !l.contains("added.txt"), "{l}");
}

/// Given up in so many words, they are gone, and the rest is in the trash.
#[test]
fn discarding_is_a_choice_of_its_own() {
    let fx = Fx::new();
    let o = fx.run(&["destroy", "--yes", "--discard-unsent"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!fx.vault().exists());
    assert!(!fx.recover().join("\n").contains("top.txt"));
}

/// Copies that cannot be made, or a list that cannot be read, stop everything.
#[test]
fn nothing_is_deleted_when_the_changes_are_not_safe() {
    let fx = Fx::new();
    let stored = bytes(&fx.at("drive"));
    std::fs::create_dir(fx.at("full")).unwrap();
    std::fs::write(fx.at("full/mine.txt"), b"mine").unwrap();
    let full = fx.at("full");
    let o = fx.run(&[
        "destroy",
        "--yes",
        "--save-unsent-to",
        full.to_str().unwrap(),
    ]);
    assert!(!o.status.success());
    assert_eq!(bytes(&full).len(), 1);
    assert_eq!(bytes(&fx.at("drive")), stored);

    let db = fx.vault().join("stage/stage.db");
    std::fs::write(&db, b"this is not a list of changes").unwrap();
    for args in [
        &["destroy", "--yes"][..],
        &["destroy", "--yes", "--discard-unsent"],
    ] {
        let o = fx.run(args);
        assert!(!o.status.success());
        let e = String::from_utf8_lossy(&o.stderr).to_string();
        assert!(e.contains("could not check"), "{e}");
    }
    assert!(db.exists());
    assert_eq!(bytes(&fx.at("drive")), stored);
}

/// An upload that stopped half-way is unsent work, too.
#[test]
fn an_upload_that_did_not_finish_counts() {
    let fx = Fx::new();
    std::fs::remove_dir_all(fx.vault().join("stage")).unwrap();
    // As it is after an upload that changed this Mac's list of files and stopped before the
    // storage got that list.
    assert!(fx.run(&["ls", "/"]).status.success());
    let o = Command::new("/usr/bin/sqlite3")
        .arg(fx.vault().join("catalog.db"))
        .arg(
            "INSERT INTO snapshots (version, created_at, parent_version) VALUES (3, 0, 2); \
             UPDATE meta SET value = '3' WHERE key = 'snapshot_version' AND value = '2'; \
             SELECT changes();",
        )
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "1");
    let o = fx.run(&["destroy", "--yes"]);
    let out = String::from_utf8_lossy(&o.stdout).to_string();
    let err = String::from_utf8_lossy(&o.stderr).to_string();
    assert_eq!(o.status.code(), Some(UNSENT), "{out}{err}");
    assert!(out.contains("stopped before it was finished"), "{out}");
    let o = fx.run(&["destroy", "--yes", "--discard-unsent"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}
