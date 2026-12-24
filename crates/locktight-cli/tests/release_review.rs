//! The release review of 2026-12-24, replayed on the commands: a backup that could not read
//! everything never costs an older copy, and "latest" never replaces files with an older version
//! that nobody named. Every backup here is in a temporary folder.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

struct Mac {
    tmp: tempfile::TempDir,
}

struct Ran {
    code: i32,
    text: String,
}

impl Mac {
    /// Two folders, each with a file, and a backup of them that has run once.
    fn new() -> (Mac, String) {
        let m = Mac {
            tmp: tempfile::tempdir().unwrap(),
        };
        m.write("Documents/memo", "saved v1");
        m.write("Other/second", "unaffected");
        let (docs, other) = (m.s("Documents"), m.s("Other"));
        let mut args = vec!["init", "--folder", &docs, "--folder", &other];
        let (target, keys) = (m.target(), m.s("key 1"));
        std::fs::create_dir(&keys).unwrap();
        args.extend(["--target", &target, "--key-folder", &keys]);
        args.extend(["--blob-size", "1MiB"]);
        m.ok(&args);
        let key = m.only_file("key 1");
        m.ok(&["verify-key", &key]);
        m.ok(&["run"]);
        (m, key)
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.tmp.path().join(rel)
    }

    fn s(&self, rel: &str) -> String {
        self.p(rel).display().to_string()
    }

    fn target(&self) -> String {
        format!("local:{}", self.s("disk"))
    }

    fn write(&self, rel: &str, data: &str) {
        let p = self.p(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    }

    fn only_file(&self, dir: &str) -> String {
        let mut l = std::fs::read_dir(self.p(dir)).unwrap();
        l.next().unwrap().unwrap().path().display().to_string()
    }

    /// `locktight backup …` with nobody there to answer, on this Mac or on one that knows nothing.
    fn run_on(&self, home: &str, args: &[&str]) -> Ran {
        let o = Command::new(env!("CARGO_BIN_EXE_locktight"))
            .arg("backup")
            .args(args)
            .env("LOCKTIGHT_HOME", self.p(home))
            .env("HOME", self.tmp.path())
            .stdin(Stdio::null())
            .output()
            .unwrap();
        Ran {
            code: o.status.code().unwrap_or(-1),
            text: [o.stdout, o.stderr]
                .map(|b| String::from_utf8(b).unwrap())
                .concat(),
        }
    }

    fn run(&self, args: &[&str]) -> Ran {
        self.run_on("home", args)
    }

    fn ok(&self, args: &[&str]) -> String {
        let r = self.run(args);
        assert_eq!(r.code, 0, "{args:?}: {}", r.text);
        r.text
    }

    fn new_key(&self) -> String {
        std::fs::create_dir(self.p("key 2")).unwrap();
        self.ok(&["new-key", "--key-folder", &self.s("key 2"), "--yes"]);
        let key = self.only_file("key 2");
        self.ok(&["verify-key", &key]);
        key
    }

    /// Restore on a Mac that has nothing but the key file.
    fn restore(&self, key: &str, version: &str, to: &str, overwrite: bool) -> Ran {
        let (target, to) = (self.target(), self.s(to));
        let mut a = vec!["restore", "--target", &target, "--key-file", key];
        a.extend(["--to", &to, "--version", version]);
        a.extend(overwrite.then_some("--overwrite"));
        self.run_on("another mac", &a)
    }

    fn read(&self, rel: &str) -> Option<String> {
        std::fs::read_to_string(self.p(rel)).ok()
    }
}

fn move_to(from: &Path, to: &Path) {
    std::fs::rename(from, to).unwrap();
}

#[test]
fn a_new_key_never_costs_the_only_copy() {
    for both in [false, true] {
        let (m, old) = Mac::new();
        let new = m.new_key();
        // The disk with the folder is not connected.
        move_to(&m.p("Documents"), &m.p("away"));
        if both {
            move_to(&m.p("Other"), &m.p("away too"));
        }
        let r = m.run(&["run"]);
        assert_eq!(r.code != 0, both, "{}", r.text);
        let first = m.restore(&old, "latest", "by the old key", false);
        assert_eq!(first.code, 0, "{}", first.text);
        assert_eq!(m.read("by the old key/Documents/memo").unwrap(), "saved v1");
        let status = m.ok(&["status"]);
        assert!(status.contains("STILL KEPT"), "{status}");
        if !both {
            assert!(status.contains("Could not be read"), "{status}");
            assert!(status.contains("NOT in the newest backup"), "{status}");
            // Giving it up is possible, and says first what is lost.
            let ask = m.run(&["delete-old"]);
            assert!(ask.code != 0 && ask.text.contains("ONLY in this backup: 1"));
            assert!(ask.text.contains("/Documents/memo"), "{}", ask.text);
            assert_eq!(m.restore(&old, "latest", "still", false).code, 0);
        }
        // The disk is back.
        move_to(&m.p("away"), &m.p("Documents"));
        if both {
            move_to(&m.p("away too"), &m.p("Other"));
        }
        let run = m.ok(&["run"]);
        assert!(run.contains("moved to the trash"), "{run}");
        let status = m.ok(&["status"]);
        assert!(!status.contains("STILL KEPT") && !status.contains("Could not be read"));
        assert_ne!(m.restore(&old, "latest", "gone", false).code, 0);
        assert_eq!(m.restore(&new, "latest", "by the new key", false).code, 0);
        assert_eq!(m.read("by the new key/Documents/memo").unwrap(), "saved v1");
        assert_eq!(m.read("by the new key/Other/second").unwrap(), "unaffected");
        assert_ne!(m.run(&["delete-old", "--yes"]).code, 0, "nothing to delete");
    }
}

#[test]
fn a_person_can_give_up_the_old_backup() {
    let (m, old) = Mac::new();
    m.new_key();
    std::fs::remove_dir_all(m.p("Documents")).unwrap();
    m.ok(&["run"]);
    assert_eq!(m.restore(&old, "latest", "before", false).code, 0);
    let said = m.ok(&["delete-old", "--yes"]);
    assert!(said.contains("ONLY in this backup: 1"), "{said}");
    assert_ne!(m.restore(&old, "latest", "after", false).code, 0);
    assert!(!m.ok(&["status"]).contains("STILL KEPT"));
}

#[test]
fn latest_with_overwrite_needs_proof_or_a_number() {
    let (m, key) = Mac::new();
    let before: Vec<PathBuf> = files(&m.p("disk/LockTight"));
    m.write("Documents/memo", "saved v2, and longer");
    m.ok(&["run"]);
    // The list of version 2 is the new file that is not a full-size blob.
    let new = files(&m.p("disk/LockTight"));
    let mut lists = Vec::new();
    for f in new.iter().filter(|f| !before.contains(f)) {
        move_to(f, &m.p("aside"));
        let v = m.versions(&key);
        if v.contains("   1  ") && !v.contains("   2  ") {
            lists.push(f.clone());
        }
        move_to(&m.p("aside"), f);
    }
    assert_eq!(lists.len(), 1);

    m.write("work/Documents/memo", "newer than any backup");
    // On this Mac its own record proves which one is the last.
    let args = |v: &'static str| ["restore", "--overwrite", "--version", v];
    let here = |v: &'static str| {
        let (to, key) = (m.s("work"), key.clone());
        let mut a = args(v).to_vec();
        a.extend(["--key-file", &key, "--to", &to]);
        m.run(&a)
    };
    let r = m.restore(&key, "latest", "work", true);
    assert!(r.code != 0 && r.text.contains("--version 2"), "{}", r.text);
    assert_eq!(
        m.read("work/Documents/memo").unwrap(),
        "newer than any backup"
    );
    let r = here("latest");
    assert!(
        r.code == 0 && r.text.contains("Version 2, made "),
        "{}",
        r.text
    );
    assert_eq!(
        m.read("work/Documents/memo").unwrap(),
        "saved v2, and longer"
    );

    move_to(&lists[0], &m.p("aside"));
    let r = here("latest");
    assert!(
        r.code != 0 && r.text.contains("version 2, the last backup"),
        "{}",
        r.text
    );
    let r = m.restore(&key, "latest", "work", true);
    assert!(r.code != 0 && r.text.contains("--version 1"), "{}", r.text);
    assert_eq!(
        m.read("work/Documents/memo").unwrap(),
        "saved v2, and longer"
    );
    let list = m.versions(&key);
    assert!(list.contains("belong to none of these versions"), "{list}");
    let mine = m.ok(&["versions", "--key-file", &key]);
    assert!(mine.contains("NOT IN THE LIST: version 2"), "{mine}");
    // By its number it is the person's own choice.
    assert_eq!(m.restore(&key, "1", "work", true).code, 0);
    assert_eq!(m.read("work/Documents/memo").unwrap(), "saved v1");
}

impl Mac {
    fn versions(&self, key: &str) -> String {
        let a = ["versions", "--target", &self.target(), "--key-file", key];
        self.run_on("another mac", &a).text
    }
}

fn files(dir: &Path) -> Vec<PathBuf> {
    let l = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path());
    l.filter(|p| p.is_file()).collect()
}
