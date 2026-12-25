//! The rule every new passphrase must meet: the vault's passphrase on a Mac, and the optional
//! passphrase on a backup key file. Existing passphrases still unlock; the rule is checked only
//! when one is chosen (init, recover, passwd, backup init/new-key). The Mac app checks the same
//! rule as the user types (`PassphraseRule` in LockTightKit).

use crate::error::{Error, Result};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

/// The rule in one line, for messages.
pub const RULE: &str =
    "at least 8 characters, with a capital letter and a symbol (such as ! ? # or -)";

pub const MIN_CHARS: usize = 8;

/// A symbol: any character that is not a letter, a digit or white space.
pub fn is_symbol(c: char) -> bool {
    !c.is_alphanumeric() && !c.is_whitespace()
}

/// What is wrong with a new passphrase, or `None` if it meets the rule.
pub fn problem(p: &str) -> Option<&'static str> {
    if p.chars().count() < MIN_CHARS {
        return Some("Use at least 8 characters.");
    }
    if !p.chars().any(char::is_uppercase) {
        return Some("Add a capital letter.");
    }
    if !p.chars().any(is_symbol) {
        return Some("Add a symbol, such as ! ? # or -.");
    }
    None
}

/// The passphrase as it was typed, and then in the other ways to write the same letters. "é" is
/// one sign, or an "e" and an accent, and programs differ in which of them they send.
fn spellings(typed: &[u8]) -> Vec<Zeroizing<Vec<u8>>> {
    let mut all = vec![Zeroizing::new(typed.to_vec())];
    let Ok(s) = std::str::from_utf8(typed) else {
        return all;
    };
    // Room for the longest form, so that no copy stays behind in memory when it grows.
    let empty = || Zeroizing::new(String::with_capacity(4 * s.len()));
    let (mut one, mut apart) = (empty(), empty());
    one.extend(s.nfc());
    apart.extend(s.nfd());
    for f in [one, apart] {
        if !all.iter().any(|a| a[..] == *f.as_bytes()) {
            all.push(Zeroizing::new(f.as_bytes().to_vec()));
        }
    }
    all
}

/// Open something with a passphrase, in whichever spelling it was chosen. One without accents or
/// other such letters has only one, so it is tried once.
pub(crate) fn try_spellings<T>(
    typed: &[u8],
    mut open: impl FnMut(&[u8]) -> Result<T>,
) -> Result<T> {
    let mut r = Err(Error::BadPassphrase);
    for p in spellings(typed) {
        r = open(&p);
        if !matches!(r, Err(Error::BadPassphrase)) {
            break;
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_letters_in_another_spelling_are_the_same_passphrase() {
        let (one, apart) = (
            "Sch\u{f6}n-\u{d55c}!",
            "Scho\u{308}n-\u{1112}\u{1161}\u{11ab}!",
        );
        for (chosen, typed) in [(one, apart), (apart, one), (one, one)] {
            let mut tries = 0;
            let r = try_spellings(typed.as_bytes(), |p| {
                tries += 1;
                match p == chosen.as_bytes() {
                    true => Ok(()),
                    false => Err(Error::BadPassphrase),
                }
            });
            assert!(r.is_ok(), "{chosen:?} typed as {typed:?}");
            assert_eq!(tries, if chosen == typed { 1 } else { 2 });
        }
        let mut tries = 0;
        let r = try_spellings(b"Plain-Letters", |_| -> Result<()> {
            tries += 1;
            Err(Error::BadPassphrase)
        });
        assert!(matches!(r, Err(Error::BadPassphrase)) && tries == 1);
        // What is not text is used as it is, and another failure ends the tries.
        assert_eq!(spellings(b"\xff\xfe").len(), 1);
        let r = try_spellings(one.as_bytes(), |_| -> Result<()> {
            Err(Error::Invalid("no memory".into()))
        });
        assert!(matches!(r, Err(Error::Invalid(_))));
    }

    #[test]
    fn the_rule() {
        assert_eq!(problem("Ab!4567"), Some("Use at least 8 characters."));
        assert_eq!(problem("abcdefg!"), Some("Add a capital letter."));
        assert_eq!(
            problem("Abcdefgh"),
            Some("Add a symbol, such as ! ? # or -.")
        );
        // A space alone is not a symbol.
        assert_eq!(
            problem("Abc defgh"),
            Some("Add a symbol, such as ! ? # or -.")
        );
        assert_eq!(problem("Abcdefg!"), None);
        assert_eq!(problem("Correct-Horse"), None);
        // Characters, not bytes: 8 accented letters with a symbol count as 8.
        assert_eq!(problem("Éééééé-é"), None);
        assert_eq!(problem("Éé-é"), Some("Use at least 8 characters."));
    }
}
