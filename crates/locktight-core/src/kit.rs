//! The vault's recovery kit as a text file: the 24 words with instructions. Written by
//! `locktight init --save-kit` and by the Mac app ("Save as Text File…", from `init --json`'s
//! `kit_text`); read by `locktight recover --kit-file` and the app's "Import Text File…"
//! (`RecoveryKit.wordsFromKitText` in LockTightKit follows the same rules).
//!
//! A new vault takes no files until its kit is confirmed with the words themselves. The words are
//! only ever shown or saved, never kept: if the setup is cut off, it continues with new ones.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use zeroize::Zeroizing;

use crate::backend::{ObjectKind, retry};
use crate::backup::key::local_date;
use crate::crypto::{RecoverySeed, sha512};
use crate::error::{Error, Result};
use crate::names::config_name;
use crate::vault::Vault;
use crate::vaultfile::VaultConfig;
use bytes::Bytes;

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

/// Which three of the 24 words to ask for (0-based, in order).
pub fn positions_to_ask() -> [usize; 3] {
    loop {
        let mut p = crate::crypto::random_array::<3>().map(|b| b as usize % 24);
        p.sort_unstable();
        if p[0] != p[1] && p[1] != p[2] {
            return p;
        }
    }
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
/// and left out of Time Machine (the mark travels with the file when it is moved). It is read
/// back before this returns. If anything fails, no part of it stays.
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
    let written = (|| -> Result<()> {
        crate::home::keep_out_of_time_machine(path);
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        let back = Zeroizing::new(std::fs::read(path)?);
        if back.as_slice() != text.as_bytes() {
            return Err(Error::Integrity(format!(
                "{} does not read back as written",
                path.display()
            )));
        }
        Ok(())
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(path);
    }
    written
}

impl Vault {
    /// The vault takes no files yet, because its recovery kit was never confirmed.
    pub fn kit_pending(&self) -> bool {
        self.state.kit_pending
    }

    /// The same, for a locked vault on this Mac.
    pub fn kit_pending_in(vault_dir: &Path) -> bool {
        std::fs::read(vault_dir.join("state.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .is_some_and(|v| v["kit_pending"] == true)
    }

    /// Finish creating the vault: someone shows that they have the recovery words, and the words
    /// are proven to open the vault from what is on storage, as a new Mac would.
    pub async fn confirm_recovery_kit(&mut self, words: &str) -> Result<()> {
        let seed = RecoverySeed::from_words(words)?;
        if seed.kem_secret().public() != self.config.recovery_public {
            return Err(Error::BadRecoveryKit(
                "these words do not belong to this vault".into(),
            ));
        }
        let name = config_name(&self.config.recovery_public);
        let copies = retry(&self.settings.retry, "download vault config", || {
            self.backend.get_copies(ObjectKind::VaultConfig, &name)
        })
        .await?;
        let opens = copies.iter().any(|(_, b)| {
            VaultConfig::open_from_drive(&seed, b).is_ok_and(|(c, k)| {
                c.vault_id == self.config.vault_id
                    && k.master().expose() == self.keys.master().expose()
            })
        });
        if !opens {
            return Err(Error::Integrity(
                "the words are right, but the vault's settings file on storage is missing or \
                 damaged. Make a new recovery kit"
                    .into(),
            ));
        }
        self.trash_old_configs().await?;
        self.state.kit_pending = false;
        self.save_state()
    }

    /// Take files although nobody has shown that they have the recovery words. If this Mac is
    /// lost, so is the vault. For tests.
    pub fn accept_unconfirmed_kit(&mut self) -> Result<()> {
        self.state.kit_pending = false;
        self.save_state()
    }

    /// New recovery words for a vault that takes no files yet. The words are never stored, so
    /// this is how a setup continues that was cut off after they were made. The earlier words
    /// open nothing any more.
    pub async fn new_recovery_kit(&mut self) -> Result<RecoverySeed> {
        if !self.state.kit_pending {
            return Err(Error::Invalid(
                "this vault's recovery kit is confirmed; its words cannot be changed".into(),
            ));
        }
        self.check_writer()?;
        if let Err(e) = self.acquire_lease().await {
            let _ = self.release().await;
            return Err(e);
        }
        let r = async {
            let seed = RecoverySeed::generate();
            let config = VaultConfig::new(
                &self.keys,
                self.geometry,
                &seed.kem_secret().public(),
                self.config.created_at,
            )?;
            let sealed = Bytes::from(config.seal_for_drive()?);
            let name = config_name(&config.recovery_public);
            // Both names are noted first. Wherever this is cut off, the next attempt knows which
            // files to remove: every one of these but the current one.
            let old = config_name(&self.config.recovery_public);
            self.state.old_configs.extend([old, name.clone()]);
            self.save_state()?;
            self.add_copy(ObjectKind::VaultConfig, &name, sealed.clone())
                .await?;
            crate::home::write_atomic(
                &self.dir.join("vault.json"),
                &serde_json::to_vec_pretty(&config)?,
            )?;
            self.config = config;
            self.state.config_sha512 = Some(hex::encode(sha512(&sealed)));
            self.save_state()?;
            self.trash_old_configs().await?;
            Ok::<_, Error>(seed)
        }
        .await;
        let rel = self.release().await;
        let seed = r?;
        rel?;
        Ok(seed)
    }

    async fn trash_old_configs(&mut self) -> Result<()> {
        if self.state.old_configs.is_empty() {
            return Ok(());
        }
        let current = config_name(&self.config.recovery_public);
        let policy = self.settings.retry;
        let listed = retry(&policy, "list folder", || self.backend.list()).await?;
        for o in listed {
            if o.name != current && self.state.old_configs.contains(&o.name) {
                retry(&policy, "move to trash", || self.backend.trash(&o.id)).await?;
            }
        }
        self.state.old_configs.clear();
        self.save_state()
    }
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
