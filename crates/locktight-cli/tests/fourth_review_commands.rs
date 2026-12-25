//! The fourth review of 2026-12-23, replayed on the commands: whatever changes the vault's files
//! shows it first and asks (A20), a conflict is not called damage (A12), folders count when they
//! are deleted (A21), and nobody is promised that earlier words stopped working if that is not
//! known (A5). Every vault here is in a temporary folder.

use locktight_core::catalog::Catalog;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// A temporary folder with a vault on a local stand-in for Google Drive.
struct Vault {
    root: PathBuf,
}

impl Drop for Vault {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

struct Ran {
    code: i32,
    /// Everything it printed.
    text: String,
}

impl Vault {
    /// A new vault, with its recovery kit saved as `kit.txt` or only printed.
    fn new(save_kit: bool) -> (Vault, Ran) {
        let name = format!(
            "locktight-commands-{}-{}",
            std::process::id(),
            hex(&locktight_core::crypto::random_array::<6>())
        );
        let root = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&root).unwrap();
        let v = Vault {
            root: root.canonicalize().unwrap(),
        };
        let target = format!("local:{}", v.p("drive").display());
        let kit = v.p("kit.txt").display().to_string();
        let mut args = vec!["init", "--backend", &target, "--blob-size", "1MiB"];
        args.extend(["--kdf-memory-mib", "8"]);
        if save_kit {
            args.extend(["--save-kit", &kit]);
        }
        let r = v.run(&args, &[]);
        assert_eq!(r.code, 0, "{}", r.text);
        (v, r)
    }

    /// A vault that takes files.
    fn ready() -> Vault {
        Vault::new(true).0
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn write(&self, rel: &str, data: &str) -> String {
        let p = self.p(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, data).unwrap();
        p.display().to_string()
    }

    /// Run the command with nobody there to answer.
    fn run(&self, args: &[&str], env: &[(&str, &str)]) -> Ran {
        let mut c = Command::new(env!("CARGO_BIN_EXE_locktight"));
        c.args(args)
            .env("LOCKTIGHT_HOME", self.p("home"))
            .env("LOCKTIGHT_PASSPHRASE", "Throwaway-Passphrase-1!")
            .env("LOCKTIGHT_NEW_PASSPHRASE", "Throwaway-Passphrase-1!")
            .env_remove("LOCKTIGHT_RECOVERY_WORDS")
            .stdin(Stdio::null());
        for (k, v) in env {
            c.env(k, v);
        }
        let o = c.output().unwrap();
        Ran {
            code: o.status.code().unwrap_or(-1),
            text: [o.stdout, o.stderr]
                .map(|b| String::from_utf8(b).unwrap())
                .concat(),
        }
    }

    fn ok(&self, args: &[&str]) -> String {
        let r = self.run(args, &[]);
        assert_eq!(r.code, 0, "{args:?}: {}", r.text);
        r.text
    }

    fn vault_dir(&self) -> PathBuf {
        let mut all = std::fs::read_dir(self.p("home/vaults")).unwrap();
        all.next().unwrap().unwrap().path()
    }

    /// The vault on storage, and what this Mac has of it.
    fn everything(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut all = BTreeMap::new();
        for e in std::fs::read_dir(self.p("drive/LockTight")).unwrap() {
            let p = e.unwrap().path();
            if p.is_file() {
                all.insert(p.clone(), std::fs::read(p).unwrap());
            }
        }
        let dir = self.vault_dir();
        for f in ["state.json", "vault.json"] {
            all.insert(dir.join(f), std::fs::read(dir.join(f)).unwrap());
        }
        let c = Catalog::open(&dir.join("catalog.db")).unwrap();
        for k in ["commit_id", "snapshot_version"] {
            let v = c.meta_get(k).unwrap().unwrap();
            all.insert(PathBuf::from(k), v.into_bytes());
        }
        all
    }

    fn names(&self, dir: &str) -> Vec<String> {
        let mut n: Vec<_> = self.ok(&["ls", dir]).lines().map(String::from).collect();
        n.sort();
        n
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn words_of(text: &str) -> String {
    locktight_core::kit::words_from_text(text)
        .unwrap()
        .to_string()
}

/// Every command that changes the vault's files: the preview changes nothing, no answer changes
/// nothing, and `-y` does it.
#[test]
fn a20_nothing_changes_without_an_answer() {
    let v = Vault::ready();
    let docs = v.write("docs/a.txt", "a");
    v.write("docs/b.txt", "b");
    v.ok(&["put", "-y", &v.p("docs").display().to_string()]);
    v.ok(&["rm", "-y", "/docs/b.txt"]);
    let new = v.write("new.txt", "new");
    let commands: [(&[&str], &str); 9] = [
        (&["undelete", "/docs/b.txt"], "+ /docs/b.txt  (1 B)"),
        (&["mkdir", "/made/here"], "/made/here/"),
        (
            &["mv", "/docs/a.txt", "/made/c.txt"],
            "/docs/a.txt  →  /made/c.txt",
        ),
        (&["put", &new], "+ /new.txt"),
        (&["rm", "/new.txt"], "- /new.txt"),
        (&["rm", "/made/here"], "- /made/here/"),
        (&["rm", "-r", "/made"], "- /made/c.txt"),
        (&["gc"], "✗ /made/here/"),
        (
            &["defrag", "--threshold", "0", "--path", "/docs"],
            "repacked",
        ),
    ];
    for (args, shown) in commands {
        let before = v.everything();
        let with = |flag: &str| {
            let mut a = args.to_vec();
            a.push(flag);
            v.run(&a, &[])
        };
        let r = with("--dry-run");
        assert_eq!(r.code, 0, "{args:?}: {}", r.text);
        assert!(r.text.contains(shown), "{args:?}: {}", r.text);
        assert!(r.text.contains("(dry run: nothing changed)"), "{}", r.text);
        assert!(
            v.everything() == before,
            "{args:?} --dry-run changed something"
        );

        let r = v.run(args, &[]);
        assert_eq!(r.code, 1, "{args:?}: {}", r.text);
        assert!(r.text.contains(shown), "{args:?}: {}", r.text);
        assert!(r.text.contains("without confirmation"), "{}", r.text);
        assert!(
            v.everything() == before,
            "{args:?} changed something unasked"
        );

        let r = with("-y");
        assert_eq!(r.code, 0, "{args:?}: {}", r.text);
        assert!(r.text.contains(shown), "{args:?}: {}", r.text);
        assert!(v.everything() != before, "{args:?} -y did nothing");
    }
    assert_eq!(v.names("/"), ["docs/"]);
    assert_eq!(v.names("/docs"), ["b.txt"]);
    assert!(Path::new(&docs).exists());
    v.ok(&["verify", "--full"]);
}

#[test]
fn a12_a_conflict_is_not_called_damage() {
    let v = Vault::ready();
    let one = v.write("a/report.txt", "one");
    let two = v.write("b/report.txt", "two");
    let before = v.everything();
    for flag in ["-y", "--dry-run"] {
        let r = v.run(&["put", flag, &one, &two], &[]);
        assert_eq!(r.code, 1, "{}", r.text);
        for part in ["Nothing was uploaded", "/report.txt from ", &one, &two] {
            assert!(r.text.contains(part), "{}", r.text);
        }
        for wrong in ["damaged", "locktight recover", "constraint"] {
            assert!(!r.text.contains(wrong), "{}", r.text);
        }
    }
    assert!(v.everything() == before);
    v.ok(&["put", "-y", &one]);
    v.ok(&["put", "-y", &two, "--to", "/other"]);

    // Real damage is mended, and the next command has nothing to say about it.
    let db = v.vault_dir().join("catalog.db");
    for f in ["catalog.db-wal", "catalog.db-shm"] {
        let _ = std::fs::remove_file(v.vault_dir().join(f));
    }
    std::fs::write(&db, vec![7u8; 64 * 1024]).unwrap();
    for damaged in [true, false] {
        let r = v.run(&["ls", "/"], &[]);
        assert_eq!(r.code, 0, "{}", r.text);
        assert!(r.text.contains("report.txt\n"), "{}", r.text);
        let told = r
            .text
            .contains("Note: This Mac's copy of the file list was damaged");
        assert_eq!(told, damaged, "{}", r.text);
    }
}

#[test]
fn a21_an_empty_folder_is_really_deleted() {
    let v = Vault::ready();
    v.ok(&["mkdir", "-y", "/empty"]);
    v.ok(&["mkdir", "-y", "/nest/in/most"]);
    let text = v.ok(&["rm", "-r", "-y", "/nest", "/empty"]);
    assert!(text.contains("4 folders deleted"), "{text}");
    assert!(!text.contains("Nothing to do"), "{text}");
    assert!(v.names("/").is_empty());
    let text = v.ok(&["gc", "--older-than", "0s", "-y"]);
    assert!(text.contains("4 folders permanently purged"), "{text}");
    assert!(text.contains("4 entries purged"), "{text}");
    assert_eq!(v.run(&["undelete", "-y", "/empty"], &[]).code, 1);
}

#[test]
fn a5_the_answer_says_what_became_of_earlier_words() {
    let (v, r) = Vault::new(false);
    let old = words_of(&r.text);
    let r = v.run(
        &["--json", "kit", "confirm"],
        &[("LOCKTIGHT_RECOVERY_WORDS", &old)],
    );
    assert_eq!(r.code, 0, "{}", r.text);
    let j: serde_json::Value = serde_json::from_str(r.text.trim()).unwrap();
    assert_eq!(j["confirmed"], true);
    assert_eq!(j["earlier_words"], "none");

    // This Mac's record is lost, twice. The vault's own list is not.
    let state = v.vault_dir().join("state.json");
    std::fs::remove_file(&state).unwrap();
    let r = v.run(&["kit", "new", "--replace"], &[]);
    assert_eq!(r.code, 0, "{}", r.text);
    let new = words_of(&r.text);
    std::fs::remove_file(&state).unwrap();
    let r = v.run(&["kit", "confirm"], &[("LOCKTIGHT_RECOVERY_WORDS", &new)]);
    assert_eq!(r.code, 0, "{}", r.text);
    let said = "Earlier recovery words no longer open this vault.";
    assert!(r.text.contains(said), "{}", r.text);

    // The same in one step, with a saved kit.
    std::fs::remove_file(&state).unwrap();
    let kit = v.p("kit.txt").display().to_string();
    let r = v.run(
        &["--json", "kit", "new", "--replace", "--save-kit", &kit],
        &[],
    );
    assert_eq!(r.code, 0, "{}", r.text);
    let line = r.text.lines().find(|l| l.starts_with('{')).unwrap();
    let j: serde_json::Value = serde_json::from_str(line).unwrap();
    assert_eq!(j["earlier_words"], "stopped");
    assert_eq!(j["kit"], "confirmed");
}
