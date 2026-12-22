//! The rule every new passphrase must meet: the vault's passphrase on a Mac, and the optional
//! passphrase on a backup key file. Existing passphrases still unlock; the rule is checked only
//! when one is chosen (init, recover, passwd, backup init/new-key). The Mac app checks the same
//! rule as the user types (`PassphraseRule` in LockTightKit).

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

#[cfg(test)]
mod tests {
    use super::*;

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
