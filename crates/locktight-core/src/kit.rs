//! The vault's recovery kit as a text file: the 24 words with instructions. Written by
//! `locktight init --save-kit` and by the Mac app ("Save as Text File…", from `init --json`'s
//! `kit_text`); read by `locktight recover --kit-file` and the app's "Import Text File…"
//! (`RecoveryKit.wordsFromKitText` in LockTightKit follows the same rules).
//!
//! A vault takes no files until its kit is confirmed with the words themselves. What counts is
//! this Mac's record of that ([`KitState::Confirmed`]), which names the vault and the kit. Without
//! one the vault can be read, repaired and recovered, and that is all: a lost record proves as
//! little as a missing one. The words are only ever shown or saved, never kept: if the setup is
//! cut off, it continues with new ones.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;

use zeroize::Zeroizing;

use crate::backend::{ObjectInfo, ObjectKind, list_whole, retry};
use crate::backup::key::local_date;
use crate::consts::SMALL_OBJECT_SIZE;
use crate::crypto::{RecoverySeed, sha512};
use crate::error::{Error, Result};
use crate::names::{config_name, parse_object_name};
use crate::safe_write::DestRoot;
use crate::vault::{LocalState, SyncOutcome, Vault};
use crate::vaultfile::VaultConfig;
use bytes::Bytes;
use serde::{Deserialize, Serialize};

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
/// and left out of Time Machine (the mark travels with the file when it is moved).
///
/// It is written under a temporary name, read back, and only then gets its own name. So a file
/// with this name is whole, whenever this is cut off, and if anything fails there is none.
pub fn write_private_file(path: &Path, text: &str) -> Result<()> {
    let taken = || Error::Exists(format!("{} already exists", path.display()));
    let name = path
        .file_name()
        .ok_or_else(|| Error::Invalid(format!("{} is not a file name", path.display())))?;
    let folder = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if path.symlink_metadata().is_ok() {
        return Err(taken());
    }
    // A folder that is not there is a mistake in the path. It is not made here.
    let folder_file = std::fs::File::open(folder).map_err(|e| {
        Error::Io(std::io::Error::new(
            e.kind(),
            format!("{}: {e}", folder.display()),
        ))
    })?;
    let temp = DestRoot::open(folder)?.create_temp(Path::new(name))?;
    crate::home::keep_out_of_time_machine(&temp.path());
    temp.file().write_all(text.as_bytes())?;
    temp.publish(
        Some(&sha512(text.as_bytes())),
        0o600,
        std::time::SystemTime::now(),
        &Default::default(),
        false,
    )
    .map_err(|e| match e {
        Error::Exists(_) => taken(),
        e => e,
    })?;
    // The name has to outlast a power cut too. Not every disk can be asked for that.
    let _ = folder_file.sync_all();
    Ok(())
}

/// What this Mac knows about the vault's recovery kit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KitState {
    /// Someone has shown that they have the words, and that these open the vault from storage.
    Confirmed,
    /// The vault's setup was not finished. Its words may never have been seen.
    Unfinished,
    /// There is no record here: it was lost or damaged, or a version of LockTight that wrote none
    /// made it. The words may well be in a drawer.
    Unknown,
}

/// What became of the vault's earlier recovery words when a kit was confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EarlierWords {
    /// There were none.
    None,
    /// They no longer open the vault: their settings files are gone from the LockTight folder.
    Stopped,
    /// There may be earlier words that still open it. LockTight cannot tell.
    Unconfirmed,
}

/// The list of all recovery kits that were made for a vault, by the names of their settings files
/// (not secret). It is an entry of the encrypted catalog, so it outlasts the loss of this Mac's
/// own record. Versions of LockTight that do not know it leave it alone.
pub(crate) const KIT_RECORD: &str = "recovery_kits";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct KitRecord {
    pub(crate) names: Vec<String>,
    /// The list was started together with the vault. Otherwise an earlier version of LockTight
    /// may have made kits that are not in it.
    #[serde(default)]
    complete: bool,
    /// The version of the catalog that was made for the last entry, and for nothing else.
    #[serde(default)]
    version: u64,
}

/// The vault and the kit that a confirmation is for. (The name is the one that the settings file
/// has on storage; it is not secret.)
pub(crate) fn kit_of(config: &VaultConfig) -> String {
    format!(
        "{} {}",
        config.vault_id,
        config_name(&config.recovery_public)
    )
}

fn state_of(state: &LocalState, config: &VaultConfig) -> KitState {
    if state.kit_confirmed.as_ref() == Some(&kit_of(config)) {
        KitState::Confirmed
    } else if state.kit_pending {
        KitState::Unfinished
    } else {
        KitState::Unknown
    }
}

impl Vault {
    pub fn kit_state(&self) -> KitState {
        state_of(&self.state, &self.config)
    }

    /// The vault takes no files yet.
    pub fn kit_pending(&self) -> bool {
        self.kit_state() != KitState::Confirmed
    }

    /// The same as [`Vault::kit_state`], for a locked vault on this Mac.
    pub fn kit_state_in(vault_dir: &Path) -> KitState {
        let state = LocalState::load(vault_dir);
        crate::home::load(&vault_dir.join("vault.json"))
            .map_or(KitState::Unknown, |c| state_of(&state, &c))
    }

    /// Someone shows that they have the recovery words, and the words are proven to open the
    /// vault from what is on storage, as a new Mac would. From then on the vault takes files.
    ///
    /// While a kit is being replaced, the words of either one will do. The other one is given up:
    /// its settings file goes to the trash. The answer says whether that is known of all of them.
    pub async fn confirm_recovery_kit(&mut self, words: &str) -> Result<EarlierWords> {
        let seed = RecoverySeed::from_words(words)?;
        let public = seed.kem_secret().public();
        let name = config_name(&public);
        let copies = retry(&self.settings.retry, "download vault config", || {
            self.backend.get_copies(ObjectKind::VaultConfig, &name)
        })
        .await?;
        let opened = copies.iter().find_map(|(_, b)| {
            let (config, keys) = VaultConfig::open_from_drive(&seed, b).ok()?;
            let ours = config.vault_id == self.config.vault_id
                && keys.master().expose() == self.keys.master().expose();
            ours.then(|| (config, hex::encode(sha512(b))))
        });
        let Some((config, sum)) = opened else {
            return Err(
                if public == self.config.recovery_public && !self.kit_was_replaced()? {
                    Error::Integrity(
                    "the words are right, but the vault's settings file on storage is missing or \
                     damaged. Repair the vault, then confirm the words again"
                        .into(),
                )
                } else if self.known_kits()?.contains(&name) {
                    Error::BadRecoveryKit(
                    "these are earlier recovery words of this vault. Newer ones took their place, \
                     and only those open it now"
                        .into(),
                )
                } else {
                    Error::BadRecoveryKit("these words do not belong to this vault".into())
                },
            );
        };
        if public != self.config.recovery_public {
            let other = config_name(&self.config.recovery_public);
            self.state.old_configs.push(other);
            self.save_state()?;
            crate::home::save(&self.dir.join("vault.json"), &config)?;
            self.config = config;
        }
        self.state.config_sha512 = Some(sum);
        // These words work. Only now may the others stop working.
        let earlier = self.retire_earlier_kits().await?;
        self.state.kit_confirmed = Some(kit_of(&self.config));
        self.state.kit_pending = false;
        self.save_state()?;
        Ok(earlier)
    }

    /// New recovery words for a vault that takes no files yet. The words are never stored, so
    /// this is how a setup continues that was cut off after they were made. Where nobody knows
    /// whether the earlier words were kept ([`KitState::Unknown`]), the person has to ask for the
    /// replacement (`replace`). The earlier words go on working until the new ones are confirmed.
    pub async fn new_recovery_kit(&mut self, replace: bool) -> Result<RecoverySeed> {
        match self.kit_state() {
            KitState::Unfinished => {}
            KitState::Unknown if replace => {}
            KitState::Unknown => {
                return Err(Error::Invalid(
                    "this vault may have recovery words already. If you have them, run `locktight \
                     kit confirm`. To replace them, run `locktight kit new --replace`"
                        .into(),
                ));
            }
            KitState::Confirmed => {
                return Err(Error::Invalid(
                    "this vault's recovery kit is confirmed; its words cannot be changed".into(),
                ));
            }
        }
        self.check_writer()?;
        if let Err(e) = self.look_and_lock().await {
            let _ = self.release().await;
            return Err(e);
        }
        let r = async {
            let listed = self.catalog_takes_kits().await?;
            let seed = RecoverySeed::generate();
            let config = VaultConfig::new(
                &self.keys,
                self.geometry,
                &seed.kem_secret().public(),
                self.config.created_at,
            )?;
            let sealed = Bytes::from(config.seal_for_drive()?);
            let name = config_name(&config.recovery_public);
            // Both names are noted first, on this Mac and in the vault. Wherever this is cut off,
            // it is known which files to remove once a kit is confirmed: every one of these but
            // that kit's.
            let old = config_name(&self.config.recovery_public);
            self.state.old_configs.extend([old, name.clone()]);
            self.save_state()?;
            if listed {
                self.note_kits().await?;
            }
            self.add_copy(ObjectKind::VaultConfig, &name, sealed.clone())
                .await?;
            crate::home::save(&self.dir.join("vault.json"), &config)?;
            self.config = config;
            self.state.config_sha512 = Some(hex::encode(sha512(&sealed)));
            self.save_state()?;
            Ok::<_, Error>(seed)
        }
        .await;
        let rel = self.release().await;
        let seed = r?;
        rel?;
        Ok(seed)
    }

    /// Bring the catalog up to date, so that a kit can be noted in it. False if an unfinished
    /// upload waits in it for a review: publishing that along with the kit would skip the review,
    /// and the review waits for the kit. Then only this Mac's own record names the kits.
    async fn catalog_takes_kits(&mut self) -> Result<bool> {
        let ahead = self.sync_down(false).await?;
        self.check_writer()?;
        if let SyncOutcome::LocalAheadReadOnly(v) = ahead {
            let newest = self.remote_versions().await?.last().copied().unwrap_or(0);
            // What an earlier attempt was cut off from publishing holds its entry, nothing else.
            if newest + 1 != v || self.kit_record()?.is_none_or(|r| r.version != v) {
                return Ok(false);
            }
            self.upload_snapshot().await?;
        }
        Ok(true)
    }

    /// The vault's list of its kits. One that cannot be read says as little as none.
    fn kit_record(&self) -> Result<Option<KitRecord>> {
        let text = self.catalog.meta_get(KIT_RECORD)?;
        Ok(text.and_then(|t| serde_json::from_str(&t).ok()))
    }

    /// Start the list, in the transaction that makes the vault.
    pub(crate) fn note_first_kit(&self) -> Result<()> {
        let record = KitRecord {
            names: vec![config_name(&self.config.recovery_public)],
            complete: true,
            version: self.version() + 1,
        };
        self.catalog
            .meta_set(KIT_RECORD, &serde_json::to_string(&record)?)
    }

    /// Add every kit that this Mac knows of to the vault's list, and publish it.
    async fn note_kits(&mut self) -> Result<()> {
        let mut record = self.kit_record()?.unwrap_or_default();
        record.complete &= record
            .names
            .contains(&config_name(&self.config.recovery_public));
        for n in &self.state.old_configs {
            if !record.names.contains(n) {
                record.names.push(n.clone());
            }
        }
        record.version = self.version() + 1;
        let text = serde_json::to_string(&record)?;
        self.txn_begin()?;
        if let Err(e) = self.catalog.meta_set(KIT_RECORD, &text) {
            self.txn_rollback();
            return Err(e);
        }
        self.txn_commit()?;
        self.upload_snapshot().await
    }

    /// The names of the settings files of all kits made for this vault, as far as it is known
    /// here: from this Mac's record and from the vault's own.
    pub(crate) fn known_kits(&self) -> Result<BTreeSet<String>> {
        let mut names: BTreeSet<String> = self.state.old_configs.iter().cloned().collect();
        names.extend(self.kit_record()?.unwrap_or_default().names);
        Ok(names)
    }

    /// Which of the settings files that are known here, of all kits, are in `there`.
    pub(crate) fn kits_among(&self, there: &[ObjectInfo]) -> Result<BTreeSet<String>> {
        let mut known = self.known_kits()?;
        known.insert(config_name(&self.config.recovery_public));
        known.extend((self.listed_config()?).map(|l| config_name(&l.config.recovery_public)));
        let names = there.iter().map(|o| &o.name);
        Ok(names.filter(|n| known.contains(*n)).cloned().collect())
    }

    /// Whether another Mac has made new recovery words since this one got the vault's settings, and
    /// the file for the earlier ones is gone. They must never work again, so this Mac may not write
    /// that file, as it would do with one that was lost.
    pub(crate) fn kit_was_replaced(&self) -> Result<bool> {
        let own = config_name(&self.config.recovery_public);
        let Some(there) = self.kits_there.as_ref().filter(|t| !t.contains(&own)) else {
            return Ok(false);
        };
        let made = self.kit_record()?.unwrap_or_default().names;
        let listed = self.listed_config()?;
        let mut later = (made.into_iter().skip_while(|n| *n != own))
            .chain(listed.map(|l| config_name(&l.config.recovery_public)));
        // This Mac knows better which of those that it made itself are to work.
        Ok(later.any(|n| n != own && there.contains(&n) && !self.state.old_configs.contains(&n)))
    }

    /// Take over the settings with the new words of another Mac. Whoever has shown the earlier ones
    /// on this Mac has shown nothing about the new ones, so the vault takes no files from here
    /// until these are confirmed.
    pub(crate) fn follow_new_kit(&mut self) -> Result<()> {
        if !self.kit_was_replaced()? {
            return Ok(());
        }
        // Another program on this Mac may have made them, or know them already.
        self.look_at_state()?;
        let vault_json = self.dir.join("vault.json");
        let now = crate::home::load::<VaultConfig>(&vault_json).ok();
        if let Some(c) = now.filter(|c| c.verify(&self.keys).is_ok()) {
            self.config = c;
        }
        if !self.kit_was_replaced()? {
            return Ok(());
        }
        if self.state.kit_confirmed.take().is_some() {
            self.notes.push(
                "New recovery words were made for this vault on another Mac. The earlier ones do \
                 not open it any more."
                    .into(),
            );
        }
        let there = self.kits_there.clone().unwrap_or_default();
        let listed = self.listed_config()?.filter(|l| {
            let name = config_name(&l.config.recovery_public);
            l.config.recovery_public != self.config.recovery_public && there.contains(&name)
        });
        if let Some(l) = listed {
            crate::home::save(&vault_json, &l.config)?;
            self.config = l.config;
            self.state.config_sha512 = Some(l.sha512);
            self.state.config_sha256 = None;
            self.state.config_replacement = None;
        }
        self.save_state()
    }

    /// Move the settings files of the kits that are given up to the trash, and look whether they
    /// are gone. Only files whose names are on record are touched. Whatever else could be one is
    /// left alone, and the answer says so.
    async fn retire_earlier_kits(&mut self) -> Result<EarlierWords> {
        let current = config_name(&self.config.recovery_public);
        let policy = self.settings.retry;
        let earlier = |v: &Vault| -> Result<BTreeSet<String>> {
            let mut names = v.known_kits()?;
            names.remove(&current);
            Ok(names)
        };
        let mut names = earlier(self)?;
        // A list that does not show the newest settings file yet may lack earlier ones as well.
        let newest = |l: &[ObjectInfo]| l.iter().any(|o| o.name == current);
        let mut there = list_whole(&self.backend, &policy, newest).await?;
        // A Mac that only reads may not remove anything, and says so.
        let some = there.iter().any(|o| names.contains(&o.name));
        if some && !matches!(self.refuse_reader().await, Err(Error::ReadOnly(_))) {
            if let Err(e) = self.look_and_lock().await {
                let _ = self.release().await;
                return Err(e);
            }
            let r: Result<()> = async {
                // Another Mac may have become the writer, or have made a kit.
                self.sync_down(false).await?;
                match self.check_writer() {
                    Err(Error::ReadOnly(_)) => return Ok(()),
                    r => r?,
                }
                names = earlier(self)?;
                there = list_whole(&self.backend, &policy, newest).await?;
                for o in there.iter().filter(|o| names.contains(&o.name)) {
                    retry(&policy, "move to trash", || self.backend.trash(&o.id)).await?;
                }
                // A provider can take a moment to show it.
                for wait in [0, 1, 2] {
                    tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
                    there = retry(&policy, "list folder", || self.backend.list()).await?;
                    if !there.iter().any(|o| names.contains(&o.name)) {
                        break;
                    }
                }
                Ok(())
            }
            .await;
            let rel = self.release().await;
            r?;
            rel?;
        }
        if there.iter().any(|o| names.contains(&o.name)) {
            return Ok(EarlierWords::Unconfirmed); // still on record, for the next confirmation
        }
        self.state.old_configs.clear();
        self.save_state()?;
        let all_known = self
            .kit_record()?
            .is_some_and(|r| r.complete && r.names.contains(&current));
        if !all_known && self.may_be_a_kit(&there, &current) {
            return Ok(EarlierWords::Unconfirmed);
        }
        Ok(if names.is_empty() {
            EarlierWords::None
        } else {
            EarlierWords::Stopped
        })
    }

    /// Whether one of these files could be the settings file of a kit that nobody recorded: it has
    /// the size and the kind of name, and it is not one of this vault's other files. It may just as
    /// well belong to another vault or to a backup.
    fn may_be_a_kit(&self, files: &[ObjectInfo], current: &str) -> bool {
        let names = self.keys.names();
        files.iter().any(|o| {
            o.size == SMALL_OBJECT_SIZE
                && o.name != current
                && parse_object_name(&o.name).is_some()
                && names.decode(&o.name).is_none()
        })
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
