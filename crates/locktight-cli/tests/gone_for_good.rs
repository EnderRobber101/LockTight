//! `locktight forget` as a person meets it: the vault's disk was lost, another Mac deleted the
//! vault, or the Google account does not exist any more. The vault has changes that were never
//! uploaded, and all of its files are small enough to be in the newest blob, which this Mac has.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const REFUSED: i32 = 1;
const SIGNED_OUT: i32 = 3;
const LIST_LOST: i32 = 4;
const ONLY_HERE: i32 = 7;
const NEEDS_PASSPHRASE: i32 = 8;
const NOT_THERE: i32 = 9;
const GONE: i32 = 10;
const PASS: &str = "pass";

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

/// Every file in a folder, without SQLite's own helper files and the empty ones that are locked.
fn bytes(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(bytes(&p));
        } else if !p.to_string_lossy().contains(".db-") && p.extension().is_none_or(|x| x != "lock")
        {
            out.insert(p.clone(), std::fs::read(&p).unwrap());
        }
    }
    out
}

fn same(before: &BTreeMap<PathBuf, Vec<u8>>, now: &BTreeMap<PathBuf, Vec<u8>>) {
    let all = before.keys().chain(now.keys());
    let other: Vec<_> = all.filter(|p| before.get(*p) != now.get(*p)).collect();
    assert!(other.is_empty(), "{other:?}");
}

struct Said {
    code: Option<i32>,
    out: String,
    err: String,
}

impl Said {
    fn of(o: Output) -> Said {
        Said {
            code: o.status.code(),
            out: String::from_utf8(o.stdout).unwrap(),
            err: String::from_utf8(o.stderr).unwrap(),
        }
    }

    fn ok(self) -> Said {
        assert_eq!(self.code, Some(0), "{}{}", self.out, self.err);
        self
    }

    fn exit(self, code: i32) -> Said {
        assert_eq!(self.code, Some(code), "{}{}", self.out, self.err);
        self
    }

    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.out).unwrap_or_else(|e| panic!("{e}: {}", self.out))
    }
}

impl Fx {
    /// The kept vault, with its storage folder where this copy of it is, as after an unlock.
    fn new() -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        copy_dir(&kept(), tmp.path());
        let fx = Fx { tmp };
        let path = fx.at("drive").to_str().unwrap().to_string();
        fx.set_backend(serde_json::json!({ "type": "local", "path": path }));
        fx.with(PASS, &["ls", "/"]).ok();
        fx
    }

    fn set_backend(&self, to: serde_json::Value) {
        let config = self.at("home/config.json");
        let mut c: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&config).unwrap()).unwrap();
        c.as_object_mut().unwrap().remove("sum");
        for (_, v) in c["vaults"].as_object_mut().unwrap() {
            v["backend"] = to.clone();
        }
        std::fs::write(&config, c.to_string()).unwrap();
        let _ = std::fs::remove_file(self.vault().join("place.json"));
    }

    fn at(&self, p: &str) -> PathBuf {
        self.tmp.path().join(p)
    }

    fn vault(&self) -> PathBuf {
        let id = std::fs::read_to_string(kept().join("vault_id.txt")).unwrap();
        self.at("home/vaults").join(id.trim())
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_locktight"));
        c.args(args)
            .env("LOCKTIGHT_HOME", self.at("home"))
            .env("LOCKTIGHT_TOKEN_FILE", self.at("no token"))
            .env_remove("LOCKTIGHT_PASSPHRASE")
            .stdin(Stdio::null());
        c
    }

    /// Without the passphrase.
    fn run(&self, args: &[&str]) -> Said {
        Said::of(self.command(args).output().unwrap())
    }

    fn with(&self, pass: &str, args: &[&str]) -> Said {
        let mut c = self.command(args);
        Said::of(c.env("LOCKTIGHT_PASSPHRASE", pass).output().unwrap())
    }

    fn unplug(&self) {
        std::fs::rename(self.at("drive"), self.at("away")).unwrap();
    }

    /// Nothing is left of the vault on this Mac.
    fn is_removed(&self) -> bool {
        let said = self.run(&["vaults"]).ok();
        let left = std::fs::read_dir(self.at("home/vaults")).unwrap().count();
        let gone = said.out.contains("No vaults");
        assert_eq!(gone, left == 0, "{}", said.out);
        gone
    }

    fn copy(&self, p: &str) -> String {
        String::from_utf8(std::fs::read(self.at("saved").join(p)).unwrap()).unwrap()
    }

    fn saved(&self) -> Vec<String> {
        let root = self.at("saved");
        let names = bytes(&root).into_keys();
        names
            .map(|p| p.strip_prefix(&root).unwrap().display().to_string())
            .collect()
    }
}

/// While its files are there, this is not the way, whatever is asked for.
#[test]
fn a_vault_that_has_files_is_not_removed() {
    let fx = Fx::new();
    let (home, stored) = (bytes(&fx.vault()), bytes(&fx.at("drive")));
    for args in [
        &["forget", "--yes"][..],
        &["forget", "--yes", "--discard"],
        &["forget", "--yes", "--discard", "--no-passphrase"],
        &["forget", "--yes", "--save-to", "saved"],
    ] {
        let said = fx.run(args).exit(REFUSED);
        assert!(said.err.contains("`locktight destroy`"), "{}", said.err);
    }
    // One file of it is enough. The settings file is the one that a new Mac needs.
    let v = fx.with(PASS, &["inspect"]).ok().out;
    let settings = v.lines().find(|l| l.contains("vault config")).unwrap();
    let settings = settings.split_whitespace().next().unwrap().to_string();
    for p in stored.keys() {
        if !p.to_string_lossy().contains(&settings) {
            std::fs::remove_file(p).unwrap();
        }
    }
    fx.run(&["forget", "--yes", "--discard"]).exit(REFUSED);
    assert!(!fx.at("saved").exists() && !fx.is_removed());
    same(&home, &bytes(&fx.vault()));
}

/// Without its folder the vault cannot open. Nobody has to know the passphrase to hear that.
#[test]
fn a_missing_folder_is_said_before_the_passphrase() {
    let fx = Fx::new();
    fx.unplug();
    for args in [
        &["ls", "/"][..],
        &["destroy", "--yes"],
        &["repair", "--catalog-from-mac"],
    ] {
        for said in [fx.run(args), fx.with("Another-One-1!", args)] {
            let said = said.exit(NOT_THERE);
            assert!(said.err.contains("is not there"), "{args:?}: {}", said.err);
        }
    }
}

/// The disk is connected while LockTight waits for the last answer.
#[test]
fn the_disk_comes_back_before_the_answer() {
    for known in [true, false] {
        let fx = Fx::new();
        fx.unplug();
        let mut c = fx.command(&["forget", "--discard"]);
        let mut c = c
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut asked = Vec::new();
        let mut from = c.stderr.take().unwrap();
        while !asked.ends_with(b"[y/N] ") {
            let mut b = [0];
            assert_eq!(from.read(&mut b).unwrap(), 1, "it ended without a question");
            asked.push(b[0]);
        }
        std::fs::rename(fx.at("away"), fx.at("drive")).unwrap();
        if !known {
            // Files that this Mac has never seen.
            let store = fx.at("drive/LockTight");
            std::fs::remove_dir_all(&store).unwrap();
            std::fs::create_dir(&store).unwrap();
            let name = "0f0e0d0c-0b0a-0908-0706-050403020100";
            std::fs::write(store.join(name), [7; 5000]).unwrap();
        }
        c.stdin.take().unwrap().write_all(b"y\n").unwrap();
        let mut said = String::new();
        from.read_to_string(&mut said).unwrap();
        assert_eq!(c.wait().unwrap().code(), Some(REFUSED), "{said}");
        assert!(said.contains("nothing was removed"), "{said}");
        assert!(!fx.is_removed());
    }
}

/// An ordinary yes is not a yes to losing what nobody else has.
#[test]
fn what_is_only_here_is_shown_first() {
    let fx = Fx::new();
    fx.unplug();
    let said = fx.with(PASS, &["status"]).exit(NOT_THERE);
    assert!(said.err.contains("is not there"), "{}", said.err);
    let args = ["destroy", "--yes", "--discard-unsent", "--without-list"];
    fx.with(PASS, &args).exit(NOT_THERE);
    let (home, away) = (bytes(&fx.vault()), bytes(&fx.at("away")));
    for args in [&["forget", "--yes"][..], &["forget"]] {
        let said = fx.run(args).exit(ONLY_HERE);
        for want in [
            "It cannot be reached",
            "8 change(s) made in Finder were never uploaded",
            "/top.txt (new file, 14 B)",
            "this Mac still has all of their contents",
            "/deleted.txt (",
            "--save-to FOLDER",
        ] {
            assert!(said.out.contains(want), "{want}: {}", said.out);
        }
    }
    let v = fx
        .run(&["--json", "forget", "--yes"])
        .exit(ONLY_HERE)
        .json();
    assert_eq!(v["items"].as_array().unwrap().len(), 8);
    assert_eq!(v["file_count"], v["files"].as_array().unwrap().len());
    assert!(v["file_count"].as_u64().unwrap() >= 2, "{v}");
    assert_eq!(v["list_damaged"], false);
    same(&home, &bytes(&fx.vault()));

    // Given up in so many words, it is gone. The lost disk is not touched by that.
    let said = fx.run(&["forget", "--yes", "--discard"]).ok();
    assert!(said.out.contains("no longer on this Mac"), "{}", said.out);
    assert!(fx.is_removed());
    assert!(bytes(&fx.at("away")) == away && !fx.at("drive").exists());
}

#[test]
fn everything_is_saved_with_the_passphrase() {
    let fx = Fx::new();
    fx.unplug();
    let to = fx.at("saved").display().to_string();
    let save = ["--json", "forget", "--yes", "--save-to", &to];
    // A wrong one, or none: nothing happens.
    let said = fx.with("wrong", &save).exit(REFUSED);
    assert!(said.err.contains("wrong passphrase"), "{}", said.err);
    let said = fx.run(&save).exit(NEEDS_PASSPHRASE);
    assert!(said.err.contains("--no-passphrase"), "{}", said.err);
    assert!(!fx.at("saved").exists() && !fx.is_removed());

    let v = fx.with(PASS, &save).ok().json();
    assert_eq!(v["removed"], true);
    assert!(fx.is_removed());
    let saved = fx.saved();
    assert_eq!(
        v["files"].as_u64().unwrap() as usize,
        saved
            .iter()
            .filter(|p| p.starts_with("Files from the vault/"))
            .count(),
        "{saved:?}"
    );
    let changed = "Changes that were not uploaded";
    assert_eq!(fx.copy(&format!("{changed}/top.txt")), "new at the top");
    let text = fx.copy(&format!("{changed}/folder/added.txt"));
    assert_eq!(text, "added to the folder");
    // As it was in the vault, not as Finder showed it.
    assert!(saved.contains(&"Files from the vault/deleted.txt".to_string()));
    let list = fx.copy("Everything that was in the vault.txt");
    assert!(list.contains("\n+ /deleted.txt  ("), "{list}");
}

/// Whoever does not have the passphrase keeps the changes. The files of the vault are encrypted.
#[test]
fn the_changes_are_saved_without_the_passphrase() {
    let fx = Fx::new();
    fx.unplug();
    let to = fx.at("saved").display().to_string();
    let said = fx
        .run(&["forget", "--yes", "--no-passphrase", "--save-to", &to])
        .ok();
    assert!(said.out.contains("never uploaded"), "{}", said.out);
    assert_eq!(fx.copy("top.txt"), "new at the top");
    assert!(!fx.saved().iter().any(|p| p.contains("deleted.txt")));
    assert!(fx.is_removed());
}

#[test]
fn a_folder_that_cannot_be_used_stops_it() {
    let fx = Fx::new();
    fx.unplug();
    let home = bytes(&fx.vault());
    std::fs::create_dir(fx.at("saved")).unwrap();
    std::fs::write(fx.at("saved/mine.txt"), "mine").unwrap();
    let inside = fx.vault().join("new").display().to_string();
    let used = fx.at("saved").display().to_string();
    for to in [&used, &inside] {
        let said = fx.with(PASS, &["forget", "--yes", "--save-to", to]);
        said.exit(REFUSED);
    }
    assert_eq!(fx.saved(), ["mine.txt"]);
    same(&home, &bytes(&fx.vault()));
    assert!(!fx.is_removed());
}

/// Another Mac deleted the vault, and there are no other files.
#[test]
fn a_vault_that_another_mac_deleted_is_removed() {
    let fx = Fx::new();
    for f in std::fs::read_dir(fx.at("drive/LockTight")).unwrap() {
        std::fs::remove_file(f.unwrap().path()).unwrap();
    }
    for args in [
        &["status"][..],
        &["destroy", "--yes"],
        &["destroy", "--yes", "--discard-unsent", "--without-list"],
    ] {
        let said = fx.with(PASS, args).exit(GONE);
        assert!(
            said.err.contains("no file of this vault any more"),
            "{}",
            said.err
        );
    }
    let said = fx.run(&["forget", "--yes"]).exit(ONLY_HERE);
    assert!(said.out.contains("has no file of this vault any more"));
    fx.run(&["forget", "--yes", "--discard"]).ok();
    assert!(fx.is_removed());
}

/// There are files, and without its keys LockTight cannot tell whose they are.
#[test]
fn files_of_somebody_else_need_the_passphrase_or_a_clear_word() {
    for how in ["passphrase", "without"] {
        let fx = Fx::new();
        for f in std::fs::read_dir(fx.at("drive/LockTight")).unwrap() {
            std::fs::remove_file(f.unwrap().path()).unwrap();
        }
        let other = "0f0e0d0c-0b0a-0908-0706-050403020100";
        std::fs::write(fx.at("drive/LockTight").join(other), vec![7; 4096]).unwrap();
        let said = fx.run(&["forget", "--yes", "--discard"]);
        let said = said.exit(NEEDS_PASSPHRASE);
        assert!(said.err.contains("needs the passphrase"), "{}", said.err);
        assert!(said.err.contains("--no-passphrase"), "{}", said.err);
        assert!(!fx.is_removed());
        if how == "passphrase" {
            let said = fx.with("wrong", &["forget", "--yes", "--discard"]);
            said.exit(REFUSED);
            let said = fx.with(PASS, &["forget", "--yes", "--discard"]).ok();
            assert!(said.out.contains("has no file of this vault any more"));
        } else {
            let said = fx
                .run(&["forget", "--yes", "--discard", "--no-passphrase"])
                .ok();
            assert!(said.out.contains("no file that this Mac knows"));
        }
        assert!(fx.is_removed());
        assert!(fx.at("drive/LockTight").join(other).exists());
    }
}

/// The Google account is gone, or this Mac is not set up for Google Drive any more. Google also
/// signs a Mac out now and then, and then the vault is still there. So that has to be said.
#[test]
fn a_vault_on_drive_without_a_sign_in_is_removed() {
    for set_up in [false, true] {
        let fx = Fx::new();
        fx.set_backend(serde_json::json!({ "type": "drive" }));
        if set_up {
            std::fs::create_dir_all(fx.at("home/drive")).unwrap();
            let client = r#"{"installed":{"client_id":"id","client_secret":"no secret"}}"#;
            std::fs::write(fx.at("home/drive/oauth_client.json"), client).unwrap();
        }
        let why = match set_up {
            true => "not signed in to Google Drive",
            false => "Google Drive is not set up on this Mac",
        };
        let to = fx.at("saved").display().to_string();
        for more in [
            &[][..],
            &["--discard"],
            &["--no-passphrase", "--save-to", &to],
        ] {
            let args = [&["forget", "--yes"][..], more].concat();
            let said = fx.with(PASS, &args).exit(SIGNED_OUT);
            assert!(said.err.contains(why), "{}", said.err);
            assert!(said.err.contains("`--signed-out`"), "{}", said.err);
            let args = [&["--json"][..], &args].concat();
            let said = fx.with(PASS, &args).exit(SIGNED_OUT);
            assert!(said.err.contains("Nothing was removed"), "{}", said.err);
            assert!(
                !said.err.contains('`') && said.out.is_empty(),
                "{}",
                said.err
            );
        }
        assert!(!fx.at("saved").exists());
        // The question says it, and no answer is no yes.
        let said = fx.run(&["forget", "--discard"]).ok();
        assert!(said.out.contains(why), "{}", said.out);
        assert!(said.out.contains("sign in first"), "{}", said.out);
        assert!(!fx.is_removed());

        fx.run(&["forget", "--yes", "--signed-out"]).exit(ONLY_HERE);
        fx.run(&["forget", "--yes", "--signed-out", "--discard"])
            .ok();
        assert!(fx.is_removed());
    }
}

/// Somebody removed the vault's folder by hand. Its entry goes, too.
#[test]
fn an_entry_without_a_folder_is_removed() {
    let fx = Fx::new();
    fx.unplug();
    std::fs::remove_dir_all(fx.vault()).unwrap();
    let said = fx.run(&["vaults"]).ok();
    assert!(!said.out.contains("No vaults"), "{}", said.out);
    fx.run(&["forget", "--yes"]).ok();
    let said = fx.run(&["vaults"]).ok();
    assert!(said.out.contains("No vaults"), "{}", said.out);
}

/// Records that are damaged do not keep the vault here for good.
#[test]
fn a_vault_with_damaged_records_is_removed() {
    for harm in ["list", "list and changes", "all"] {
        let fx = Fx::new();
        fx.unplug();
        let spoil = |f: &str| {
            for f in [format!("{f}-wal"), format!("{f}-shm")] {
                let _ = std::fs::remove_file(fx.vault().join(f));
            }
            std::fs::write(fx.vault().join(f), vec![b'x'; 9000]).unwrap();
        };
        spoil("catalog.db");
        if harm != "list" {
            spoil("stage/stage.db");
        }
        if harm == "all" {
            for f in ["keyfile.json", "state.json", "vault.json", "tail.bin"] {
                spoil(f);
            }
        }
        let v = fx.run(&["--json", "forget", "--yes"]).exit(ONLY_HERE);
        let v = v.json();
        assert_eq!(v["list_damaged"], true, "{harm}: {v}");
        // With the passphrase the list is made good from this Mac's signed copy.
        if harm != "all" {
            let v = fx.with(PASS, &["--json", "forget", "--yes"]);
            let v = v.exit(ONLY_HERE).json();
            assert_eq!(v["list_damaged"], false, "{harm}: {v}");
            assert!(v["file_count"].as_u64().unwrap() >= 2, "{harm}: {v}");
        }
        let to = fx.at("saved").display().to_string();
        fx.run(&["forget", "--yes", "--no-passphrase", "--save-to", &to])
            .ok();
        let saved = bytes(&fx.at("saved"));
        let has = |t: &[u8]| saved.values().any(|d| d == t);
        assert!(has(b"new at the top"), "{harm}: {:?}", fx.saved());
        assert!(has(b"added to the folder"), "{harm}: {:?}", fx.saved());
        assert!(fx.is_removed(), "{harm}");
    }
}

/// A folder that is open in Finder, or a command that is changing the vault.
#[test]
fn a_vault_in_use_is_not_removed() {
    let fx = Fx::new();
    fx.unplug();
    let held = locktight_mount::pending::hold(&fx.vault()).unwrap();
    fx.run(&["forget", "--yes", "--discard"]).exit(REFUSED);
    drop(held);
    let gate = locktight_core::write_gate::WriteGate::try_acquire(&fx.vault()).unwrap();
    fx.run(&["forget", "--yes", "--discard"]).exit(REFUSED);
    drop(gate);
    assert!(!fx.is_removed());
    fx.run(&["forget", "--yes", "--discard"]).ok();
    assert!(fx.is_removed());
}

/// The app and several Terminal windows remove it at the same time. One of them does it, and what
/// was saved is saved once.
#[test]
fn many_removals_at_once() {
    let fx = Fx::new();
    fx.unplug();
    let to = fx.at("saved").display().to_string();
    let codes: Vec<i32> = std::thread::scope(|threads| {
        let all: Vec<_> = (0..8)
            .map(|_| {
                let args = ["forget", "--yes", "--save-to", &to];
                let mut c = fx.command(&args);
                c.env("LOCKTIGHT_PASSPHRASE", PASS);
                threads.spawn(move || c.output().unwrap())
            })
            .collect();
        let all = all.into_iter().map(|t| t.join().unwrap());
        all.map(|o| {
            let code = o.status.code().unwrap();
            println!("{code}: {}", String::from_utf8_lossy(&o.stderr).trim());
            code
        })
        .collect()
    });
    assert_eq!(codes.iter().filter(|c| **c == 0).count(), 1, "{codes:?}");
    assert!(codes.iter().all(|c| [0, REFUSED].contains(c)), "{codes:?}");
    assert!(fx.is_removed());
    let names = |p: &str| std::fs::read_dir(fx.at(p)).unwrap().count();
    assert_eq!(names("home/vaults"), 0);
    let saved = bytes(&fx.at("saved"));
    let has = |t: &[u8]| saved.values().filter(|d| *d == t).count();
    assert_eq!(has(b"new at the top"), 1, "{:?}", fx.saved());
}

/// The command is killed at any moment. Then the vault is there as it was, or it is gone.
#[test]
fn a_removal_that_is_killed_leaves_no_half() {
    let args = ["forget", "--yes", "--discard"];
    // How many were killed before the vault was removed, and how many after.
    let kill = |first: u32| {
        let fx = Fx::new();
        fx.unplug();
        let start = std::time::Instant::now();
        fx.run(&args).ok();
        let whole = start.elapsed();
        let mut n = (0, 0);
        for i in (first..40).step_by(8) {
            let fx = Fx::new();
            fx.unplug();
            let home = bytes(&fx.vault());
            let mut c = fx.command(&args);
            let mut c = c.stdout(Stdio::null()).stderr(Stdio::null()).spawn();
            let c = c.as_mut().unwrap();
            std::thread::sleep(whole * i / 32);
            let _ = c.kill();
            c.wait().unwrap();
            if fx.is_removed() {
                n.1 += 1;
            } else {
                n.0 += 1;
                same(&home, &bytes(&fx.vault()));
            }
        }
        n
    };
    let n = std::thread::scope(|threads| {
        let all: Vec<_> = (0..8).map(|i| threads.spawn(move || kill(i))).collect();
        let all = all.into_iter().map(|t| t.join().unwrap());
        all.fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1))
    });
    println!("killed before the vault was removed, and after: {n:?}");
    assert!(n.0 > 0 && n.1 > 0);
}

/// Delete Vault with the file list lost: only this Mac has it, so nobody could bring the files back
/// from the trash. A yes is not a yes to that.
#[test]
fn delete_vault_says_that_the_list_is_lost() {
    let fx = Fx::new();
    let v = fx.with(PASS, &["inspect"]).ok().out;
    for l in v.lines().filter(|l| l.contains("catalog snapshot")) {
        let name = l.split_whitespace().next().unwrap();
        for f in std::fs::read_dir(fx.at("drive/LockTight")).unwrap() {
            let f = f.unwrap().path();
            if f.is_file() && f.to_string_lossy().contains(name) {
                std::fs::remove_file(f).unwrap();
            }
        }
    }
    let stored = bytes(&fx.at("drive"));
    for args in [
        &["destroy", "--yes"][..],
        &["destroy", "--yes", "--discard-unsent"],
        &["--json", "destroy", "--yes", "--discard-unsent"],
    ] {
        let said = fx.with(PASS, args).exit(LIST_LOST);
        assert!(said.err.contains("--without-list"), "{}", said.err);
        assert!(said.err.contains("--catalog-from-mac"), "{}", said.err);
    }
    assert!(bytes(&fx.at("drive")) == stored);
    // The changes that were not uploaded are still a question of their own.
    let args = ["destroy", "--yes", "--without-list"];
    fx.with(PASS, &args).exit(ONLY_HERE);
    let args = ["destroy", "--yes", "--without-list", "--discard-unsent"];
    let said = fx.with(PASS, &args).ok();
    assert!(
        said.out.contains("nobody can bring the vault's files back"),
        "{}",
        said.out
    );
    assert!(fx.is_removed());
}

/// Delete Vault when storage has lost a blob: this Mac may be the only one that has its files.
#[test]
fn delete_vault_shows_files_that_storage_lost() {
    let fx = Fx::new();
    std::fs::remove_dir_all(fx.vault().join("stage")).unwrap();
    let v = fx.with(PASS, &["inspect"]).ok().out;
    let blob = v.lines().find(|l| l.contains("active tail")).unwrap();
    let blob = blob.split_whitespace().next().unwrap();
    std::fs::remove_file(fx.at("drive/LockTight").join(blob)).unwrap();
    let v = fx.with(PASS, &["--json", "destroy", "--yes"]);
    let v = v.exit(ONLY_HERE).json();
    assert_eq!(v["items"].as_array().unwrap().len(), 0);
    assert!(v["file_count"].as_u64().unwrap() >= 2, "{v}");
    let to = fx.at("saved").display().to_string();
    fx.with(PASS, &["destroy", "--yes", "--save-unsent-to", &to])
        .ok();
    let there = "Files from the vault/deleted.txt".to_string();
    assert!(fx.saved().contains(&there), "{:?}", fx.saved());
    assert!(fx.is_removed());
}
