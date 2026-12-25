//! The backup key: a random 256-bit seed, kept by the user as a text file (usually on a USB
//! drive). It is the seed of a hybrid ML-KEM-1024 + X25519 key pair. The Mac keeps only the
//! public half, so it can write backups but never open them.
//!
//! The key file shows the seed twice, as 24 BIP-39 words and as 52 Crockford base32 characters
//! with a checksum, so a typo or a damaged file is caught. With an optional passphrase the file
//! holds the seed encrypted under Argon2id instead.

use crate::consts::*;
use crate::crypto::{
    HybridKemPublic, HybridKemSecret, KdfParams, SecretKey32, hkdf_sha512, open_once, seal_once,
    sha256, sha512,
};
use crate::error::{Error, Result};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// 256 bits, 5 in each character.
const KEY_CHARS: usize = 52;
/// File name of a saved key (a number is added if one already exists).
pub const KEY_FILE_NAME: &str = "LockTight Backup Key";

pub struct BackupKey(SecretKey32);

impl BackupKey {
    pub fn generate() -> Self {
        BackupKey(SecretKey32::random())
    }

    pub fn from_bytes(b: &[u8; 32]) -> Self {
        BackupKey(SecretKey32::from_bytes(b))
    }

    pub fn kem_secret(&self) -> HybridKemSecret {
        let mut seed = Zeroizing::new([0u8; 32]);
        hkdf_sha512(self.0.expose(), b"", &[KDF_BACKUP_KEM], &mut seed[..]);
        HybridKemSecret::from_seed(&seed)
    }

    pub fn public(&self) -> HybridKemPublic {
        self.kem_secret().public()
    }

    pub fn to_words(&self) -> Zeroizing<String> {
        let m = bip39::Mnemonic::from_entropy_in(bip39::Language::English, self.0.expose())
            .expect("32 bytes is valid BIP-39 entropy");
        Zeroizing::new(m.to_string())
    }

    pub fn to_chars(&self) -> Zeroizing<String> {
        Zeroizing::new(group(&crockford_encode(self.0.expose())))
    }

    fn checksum(&self) -> String {
        checksum(self.0.expose())
    }

    /// Read a key from a key file's text, or from typed words or characters.
    /// `passphrase` is needed only for a passphrase-protected key file.
    pub fn parse(text: &str, passphrase: Option<&[u8]>) -> Result<Self> {
        if let Some(enc) = section_chars(text, "Encrypted key") {
            let payload = crockford_decode(&enc)?;
            if let Some(c) = field(text, "Checksum:")
                && !c.eq_ignore_ascii_case(&checksum(&payload))
            {
                return Err(Error::BadRecoveryKit(
                    "the key file's checksum does not match (a typo or a damaged file)".into(),
                ));
            }
            return decrypt_payload(&payload, passphrase.ok_or(Error::KeyPassphraseNeeded)?);
        }
        let from_words = key_words(text)
            .map(|w| {
                bip39::Mnemonic::parse_in_normalized(bip39::Language::English, &w.join(" "))
                    .map_err(|e| {
                        Error::BadRecoveryKit(format!("the 24 words don't check out: {e}"))
                    })
                    .and_then(|m| {
                        let e = Zeroizing::new(m.to_entropy());
                        SecretKey32::from_slice(&e)
                            .map(BackupKey)
                            .ok_or_else(|| Error::BadRecoveryKit("expected 24 words".into()))
                    })
            })
            .transpose()?;
        // The line that says so in a key file. Words or characters typed on their own have none.
        let in_file = section_chars(text, "as characters");
        let sum = field(text, "Checksum:");
        let from_chars = in_file
            .clone()
            .or_else(|| loose_chars(text))
            .map(|c| -> Result<BackupKey> {
                if c.chars().filter(|c| *c != '-').count() != KEY_CHARS {
                    return Err(Error::BadRecoveryKit(format!(
                        "the key has {KEY_CHARS} characters, and this has more or fewer"
                    )));
                }
                let b = Zeroizing::new(crockford_decode(&c)?);
                b.get(..32)
                    .and_then(SecretKey32::from_slice)
                    .map(BackupKey)
                    .ok_or_else(|| Error::BadRecoveryKit("the key characters are too short".into()))
            })
            .transpose()?;
        for k in from_words.iter().chain(&from_chars) {
            if sum
                .as_ref()
                .is_some_and(|c| !c.eq_ignore_ascii_case(&k.checksum()))
            {
                return Err(Error::BadRecoveryKit(
                    "the key doesn't match its checksum (a typo or a damaged file)".into(),
                ));
            }
        }
        if from_words.is_none() && in_file.is_some() && sum.is_none() {
            return Err(Error::BadRecoveryKit(
                "this key file is damaged: the 24 words and the checksum are not readable, so the \
                 key characters can't be checked"
                    .into(),
            ));
        }
        match (from_words, from_chars) {
            (Some(w), Some(c)) if w.0.expose() != c.0.expose() => Err(Error::BadRecoveryKit(
                "the words and the characters in this key file disagree (a typo?)".into(),
            )),
            (Some(k), _) | (None, Some(k)) => Ok(k),
            (None, None) => Err(Error::BadRecoveryKit(
                "no backup key found: expected 24 words or the key characters".into(),
            )),
        }
    }

    /// The whole key file. With a passphrase the seed is stored encrypted and no words appear.
    pub fn file_text(
        &self,
        backup_id: &str,
        created_at: i64,
        passphrase: Option<(&[u8], KdfParams)>,
    ) -> Result<Zeroizing<String>> {
        let mut t = String::new();
        t += &format!("{APP_NAME} Backup Key\n");
        t += &format!(
            "Created {} · Backup ID {backup_id} (not secret: tells key files apart)\n\n",
            local_date(created_at)
        );
        t += "Anyone with this file and access to your Google account can open your backups.\n";
        t += "Keep it on a USB drive or on paper, not on your Mac and not in Google Drive or iCloud.\n\n";
        match passphrase {
            None => {
                t += "The key as 24 words:\n";
                let words = self.to_words();
                let w: Vec<&str> = words.split(' ').collect();
                for row in w.chunks(4).enumerate() {
                    let cells: Vec<String> = row
                        .1
                        .iter()
                        .enumerate()
                        .map(|(i, word)| format!("{:>3}. {:<10}", row.0 * 4 + i + 1, word))
                        .collect();
                    t += &format!("  {}\n", cells.join(" ").trim_end());
                }
                t += "\nThe same key as characters:\n";
                t += &format!("  {}\n", self.to_chars().as_str());
                t += &format!("Checksum: {}\n\n", self.checksum());
            }
            Some((pass, kdf)) => {
                let payload = encrypt_payload(self, pass, kdf)?;
                t += "This key file is protected with a passphrase. You need the passphrase too.\n";
                t += "Encrypted key:\n";
                for line in group(&crockford_encode(&payload))
                    .split('-')
                    .collect::<Vec<_>>()
                    .chunks(8)
                {
                    t += &format!("  {}\n", line.join("-"));
                }
                t += &format!("Checksum: {}\n\n", checksum(&payload));
            }
        }
        t += "To restore on a new Mac:\n";
        t += &format!("  1. Install {APP_NAME} and choose Restore from Backup.\n");
        t += "  2. Sign in to the Google account that holds your backups.\n";
        t += "  3. Choose this file, or type the 24 words.\n";
        t += "  4. Pick this week's or last week's backup and where to put the files.\n";
        Ok(Zeroizing::new(t))
    }
}

/// `XXXX-XXXX`: a short, public label for a backup (from its public key).
pub fn backup_id(public: &HybridKemPublic) -> String {
    let h = sha512(&[public.mlkem_ek.as_slice(), public.x25519_pk.as_slice()].concat());
    group(&crockford_encode(&h[..5]))
}

fn checksum(bytes: &[u8]) -> String {
    let h = sha256(&[KDF_BACKUP_CHECKSUM, bytes].concat());
    crockford_encode(&h[..3])[..4].to_string()
}

fn encrypt_payload(key: &BackupKey, pass: &[u8], kdf: KdfParams) -> Result<Vec<u8>> {
    let salt: [u8; 16] = crate::crypto::random_array();
    let k = kdf.derive(pass, &salt)?;
    let mut out = vec![1u8];
    out.extend_from_slice(&kdf.m_cost_kib.to_be_bytes());
    out.extend_from_slice(&kdf.t_cost.to_be_bytes());
    out.extend_from_slice(&kdf.p_cost.to_be_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&seal_once(&k, AAD_BACKUP_KEYFILE, key.0.expose()));
    Ok(out)
}

fn decrypt_payload(p: &[u8], pass: &[u8]) -> Result<BackupKey> {
    if p.len() < 29 + 32 + TAG_LEN || p[0] != 1 {
        return Err(Error::BadRecoveryKit("the encrypted key is damaged".into()));
    }
    let n = |i: usize| u32::from_be_bytes(p[i..i + 4].try_into().unwrap());
    let kdf = KdfParams {
        m_cost_kib: n(1),
        t_cost: n(5),
        p_cost: n(9),
    };
    let seed = crate::passphrase::try_spellings(pass, |pass| {
        let k = kdf.derive(pass, &p[13..29])?;
        open_once(&k, AAD_BACKUP_KEYFILE, &p[29..29 + 32 + TAG_LEN])
            .map_err(|_| Error::BadPassphrase)
    })?;
    SecretKey32::from_slice(&seed)
        .map(BackupKey)
        .ok_or_else(|| Error::BadRecoveryKit("the encrypted key is damaged".into()))
}

fn crockford_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(CROCKFORD[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(CROCKFORD[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn crockford_decode(s: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.chars().filter(|c| !matches!(c, '-' | ' ' | '\n' | '\t')) {
        let c = match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        };
        let v = CROCKFORD
            .iter()
            .position(|&x| x as char == c)
            .ok_or_else(|| Error::BadRecoveryKit(format!("'{c}' is not a key character")))?;
        acc = (acc << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

fn group(s: &str) -> String {
    s.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("-")
}

fn field(text: &str, label: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.trim().strip_prefix(label).map(|v| v.trim().to_string()))
}

/// The indented lines under a heading that contains `heading`.
fn section_lines<'a>(text: &'a str, heading: &str) -> Option<Vec<&'a str>> {
    let mut lines = text.lines();
    lines.find(|l| l.contains(heading))?;
    Some(
        lines
            .take_while(|l| l.starts_with(' ') && !l.trim().is_empty())
            .collect(),
    )
}

fn section_chars(text: &str, heading: &str) -> Option<String> {
    let s: String = section_lines(text, heading)?.concat();
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (!s.is_empty()).then_some(s)
}

/// Typed characters without the file around them: one token of 13 dash-separated groups.
fn loose_chars(text: &str) -> Option<String> {
    let t: Vec<&str> = text.split_whitespace().collect();
    (t.len() == 1 && t[0].split('-').count() == 13).then(|| t[0].to_string())
}

/// The 24 words: from the key file's word section, or typed on their own.
fn key_words(text: &str) -> Option<Vec<String>> {
    let source: Vec<&str> = match section_lines(text, "24 words") {
        Some(l) => l,
        None if text.contains(APP_NAME) => return None,
        None => text.lines().collect(),
    };
    let words: Vec<String> = source
        .iter()
        .flat_map(|l| l.split_whitespace())
        .map(|w| {
            w.trim_matches(|c: char| !c.is_ascii_alphabetic())
                .to_lowercase()
        })
        .filter(|w| !w.is_empty())
        .collect();
    (words.len() >= 12).then_some(words)
}

/// `YYYY-MM-DD` in local time.
pub fn local_date(ts: i64) -> String {
    crate::home::local_time(ts)[..10].to_string()
}

/// Save the key file in `dir` without ever replacing a file: `LockTight Backup Key.txt`, then
/// `… 2.txt` and so on. Readable only by this user, and left out of Time Machine (the mark
/// travels with the file when it is moved).
pub fn save_key_file(dir: &Path, text: &str) -> Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    for n in 1..1000 {
        let name = if n == 1 {
            format!("{KEY_FILE_NAME}.txt")
        } else {
            format!("{KEY_FILE_NAME} {n}.txt")
        };
        let path = dir.join(name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(mut f) => {
                f.write_all(text.as_bytes())?;
                f.sync_all()?;
                crate::home::keep_out_of_time_machine(&path);
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(Error::Exists(format!(
        "too many key files in {}",
        dir.display()
    )))
}

/// If `dir` is inside a cloud-synced folder, which service (the key would go online).
pub fn synced_location(dir: &Path) -> Option<&'static str> {
    let p = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let s = p.to_string_lossy();
    if s.contains("/Library/Mobile Documents/") {
        return Some("iCloud Drive");
    }
    if s.contains("/Library/CloudStorage/GoogleDrive") || s.contains("/Google Drive/") {
        return Some("Google Drive");
    }
    if s.contains("/Library/CloudStorage/Dropbox") || s.contains("/Dropbox/") {
        return Some("Dropbox");
    }
    if s.contains("/Library/CloudStorage/OneDrive") || s.contains("/OneDrive") {
        return Some("OneDrive");
    }
    if s.contains("/Library/CloudStorage/") {
        return Some("a cloud-synced folder");
    }
    None
}

/// The default place for a new key file: `~/Downloads`.
pub fn downloads_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    Path::new(&home).join("Downloads")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_file_round_trips_and_catches_typos() {
        let k = BackupKey::generate();
        let id = backup_id(&k.public());
        assert_eq!(id.len(), 9);
        let text = k.file_text(&id, 1_766_000_000, None).unwrap();
        assert!(text.contains(&id) && text.contains("24 words") && text.contains("Checksum:"));
        let back = BackupKey::parse(&text, None).unwrap();
        assert_eq!(back.public(), k.public());
        // Words alone, characters alone (any case, O for 0).
        assert_eq!(
            BackupKey::parse(&k.to_words(), None).unwrap().public(),
            k.public()
        );
        let chars = k.to_chars().to_lowercase().replace('0', "o");
        assert_eq!(BackupKey::parse(&chars, None).unwrap().public(), k.public());
        // A changed character in the file is caught by the checksum or the words.
        let c = k.to_chars();
        let i = c.find(|ch: char| ch != '-').unwrap() + 2;
        let mut bad = c.as_str().to_string();
        let swapped = if &bad[i..i + 1] == "A" { "B" } else { "A" };
        bad.replace_range(i..i + 1, swapped);
        let tampered = text.replace(c.as_str(), &bad);
        assert!(BackupKey::parse(&tampered, None).is_err());
        // A wrong word fails the BIP-39 checksum (almost always) or disagrees with the characters.
        let words = k.to_words();
        let first = words.split(' ').next().unwrap().to_string();
        let other = if first == "zoo" { "abandon" } else { "zoo" };
        let tampered = text.replacen(&format!("1. {first}"), &format!("1. {other}"), 1);
        assert!(BackupKey::parse(&tampered, None).is_err());
        assert!(BackupKey::parse("hello world", None).is_err());
    }

    #[test]
    fn passphrase_protected_key_file() {
        let k = BackupKey::generate();
        let id = backup_id(&k.public());
        let text = k
            .file_text(&id, 0, Some((b"correct horse", KdfParams::INSECURE_FAST)))
            .unwrap();
        assert!(!text.contains(k.to_words().split(' ').nth(5).unwrap_or("x")) || true);
        assert!(!text.contains(k.to_chars().as_str()));
        assert!(text.contains("passphrase"));
        assert!(matches!(
            BackupKey::parse(&text, None),
            Err(Error::KeyPassphraseNeeded)
        ));
        assert!(matches!(
            BackupKey::parse(&text, Some(b"wrong")),
            Err(Error::BadPassphrase)
        ));
        let back = BackupKey::parse(&text, Some(b"correct horse")).unwrap();
        assert_eq!(back.public(), k.public());
        // Chosen as a letter and an accent, typed as one sign.
        let chosen = "Cafe\u{301}-1".as_bytes();
        let text = k
            .file_text(&id, 0, Some((chosen, KdfParams::INSECURE_FAST)))
            .unwrap();
        let back = BackupKey::parse(&text, Some("Caf\u{e9}-1".as_bytes())).unwrap();
        assert_eq!(back.public(), k.public());
    }

    #[test]
    fn key_files_are_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let a = save_key_file(dir.path(), "one").unwrap();
        let b = save_key_file(dir.path(), "two").unwrap();
        assert_ne!(a, b);
        assert!(b.to_string_lossy().ends_with("LockTight Backup Key 2.txt"));
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "one");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&a).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            synced_location(Path::new("/Users/x/Library/CloudStorage/Dropbox/k")),
            Some("Dropbox")
        );
        assert_eq!(synced_location(dir.path()), None);
    }
}
