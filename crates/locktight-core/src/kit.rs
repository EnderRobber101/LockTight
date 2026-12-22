//! The vault's recovery kit as a text file: the 24 words with instructions. Written by
//! `locktight init --save-kit` and by the Mac app ("Save as Text File…", from `init --json`'s
//! `kit_text`); read by `locktight recover --kit-file` and the app's "Import Text File…"
//! (`RecoveryKit.wordsFromKitText` in LockTightKit follows the same rules).

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use zeroize::Zeroizing;

use crate::backup::key::local_date;
use crate::crypto::RecoverySeed;
use crate::error::{Error, Result};

/// The suggested file name, without `.txt`.
pub const KIT_FILE_NAME: &str = "LockTight Recovery Kit";

/// The kit file's text. `words` are the 24 words separated by spaces.
pub fn kit_text(words: &str, vault_id_hex: &str, created_ts: i64) -> Zeroizing<String> {
    let w: Vec<&str> = words.split_whitespace().collect();
    let mut t = String::new();
    t += "LockTight Recovery Kit\n";
    t += &format!(
        "Created {} · Vault {} (not secret: tells kits apart)\n\n",
        local_date(created_ts),
        &vault_id_hex[..vault_id_hex.len().min(8)]
    );
    t += "These 24 words open your LockTight vault on any Mac. Anyone who has them and can\n";
    t += "sign in to your Google account can read your files.\n";
    t += "Keep this file on a USB drive, or print it and delete it. Don't keep it on this Mac,\n";
    t += "in Google Drive or in iCloud.\n\n";
    t += "The 24 words:\n";
    for row in 0..8 {
        let mut line = String::new();
        for col in 0..3 {
            let i = row + col * 8;
            if let Some(word) = w.get(i) {
                line += &format!("  {:>2}. {:<12}", i + 1, word);
            }
        }
        t += line.trim_end();
        t += "\n";
    }
    t += "\nTo recover on a new Mac:\n";
    t += "  - Install LockTight and connect the Google Drive that holds the vault.\n";
    t += "  - Choose \"Recover with My Recovery Kit\", then \"Import Text File…\" and pick this\n";
    t += "    file, or type the 24 words.\n";
    t += "  - Choose a passphrase for that Mac.\n";
    t += "  On the command line: locktight recover --kit-file \"LockTight Recovery Kit.txt\"\n";
    Zeroizing::new(t)
}

/// A BIP-39 English word: 3 to 8 lower-case letters.
fn is_word(t: &str) -> bool {
    (3..=8).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_lowercase())
}

/// The 24 words from a kit file, from any text that numbers them ("1. word"), or from text that
/// is just the 24 words. Checked with the words' BIP-39 checksum. Returns them separated by
/// single spaces.
pub fn words_from_text(text: &str) -> Result<Zeroizing<String>> {
    if text.contains("LockTight Backup Key") {
        return Err(Error::BadRecoveryKit(
            "this is a backup key file, not the vault's recovery kit".into(),
        ));
    }
    let toks: Vec<&str> = text.split_whitespace().collect();
    let mut slots: [Option<&str>; 24] = [None; 24];
    let mut found = 0;
    for pair in toks.windows(2) {
        let Some(n) = pair[0]
            .strip_suffix('.')
            .and_then(|n| n.parse::<usize>().ok())
        else {
            continue;
        };
        if !(1..=24).contains(&n) || !is_word(pair[1]) {
            continue;
        }
        match slots[n - 1] {
            None => {
                slots[n - 1] = Some(pair[1]);
                found += 1;
            }
            Some(prev) if prev != pair[1] => {
                return Err(Error::BadRecoveryKit(format!(
                    "word {n} appears twice, as \"{prev}\" and \"{}\"",
                    pair[1]
                )));
            }
            Some(_) => {}
        }
    }
    let words: Vec<&str> = if found > 0 {
        if found != 24 {
            return Err(Error::BadRecoveryKit(format!(
                "found {found} of the 24 numbered words"
            )));
        }
        slots.iter().map(|s| s.unwrap_or_default()).collect()
    } else {
        let all: Vec<&str> = toks.iter().copied().filter(|t| is_word(t)).collect();
        if all.len() != 24 {
            return Err(Error::BadRecoveryKit(
                "no recovery kit found: expected 24 words, numbered 1 to 24".into(),
            ));
        }
        all
    };
    let joined = Zeroizing::new(words.join(" "));
    RecoverySeed::from_words(&joined)?;
    Ok(joined)
}

/// Write a private text file that never replaces an existing one: readable only by this user
/// and left out of Time Machine (the mark travels with the file when it is moved).
pub fn write_private_file(path: &Path, text: &str) -> Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => {
                Error::Exists(format!("{} already exists", path.display()))
            }
            _ => e.into(),
        })?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    crate::home::keep_out_of_time_machine(path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words() -> Zeroizing<String> {
        RecoverySeed::generate().to_words()
    }

    #[test]
    fn the_kit_file_reads_back() {
        let w = words();
        let t = kit_text(&w, "0123456789abcdef0123456789abcdef", 1_797_700_000);
        assert!(t.starts_with("LockTight Recovery Kit\n"));
        assert!(t.contains("Vault 01234567 "));
        assert_eq!(*words_from_text(&t).unwrap(), *w);
    }

    #[test]
    fn other_layouts_read_too() {
        let w = words();
        let v: Vec<&str> = w.split(' ').collect();
        // Just the words, on one line or many.
        assert_eq!(*words_from_text(&w).unwrap(), *w);
        assert_eq!(*words_from_text(&v.join("\n")).unwrap(), *w);
        // Numbered in any order, with other text around.
        let mut numbered: Vec<String> = v
            .iter()
            .enumerate()
            .map(|(i, x)| format!("{}. {x}", i + 1))
            .collect();
        numbered.reverse();
        let text = format!("My kit\n{}\nKeep it safe.", numbered.join("  "));
        assert_eq!(*words_from_text(&text).unwrap(), *w);
    }

    #[test]
    fn bad_files_are_refused() {
        let w = words();
        let v: Vec<&str> = w.split(' ').collect();
        let t = kit_text(&w, "00", 0);
        // A missing word.
        let short = t.replace(&format!(" 7. {}", v[6]), " 7.");
        assert!(
            words_from_text(&short)
                .unwrap_err()
                .to_string()
                .contains("23 of the 24")
        );
        // A changed word fails the checksum (or the word list).
        let other = if v[0] == "zoo" { "abandon" } else { "zoo" };
        let changed = t.replace(&format!(" 1. {}", v[0]), &format!(" 1. {other}"));
        assert!(words_from_text(&changed).is_err());
        // The backup key file is not a recovery kit.
        assert!(
            words_from_text("LockTight Backup Key\n...")
                .unwrap_err()
                .to_string()
                .contains("backup key")
        );
        // Random prose.
        assert!(words_from_text("hello there, nothing here").is_err());
    }

    #[test]
    fn written_privately_and_never_replaced() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("kit.txt");
        write_private_file(&p, "secret").unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(write_private_file(&p, "other").is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "secret");
    }
}
