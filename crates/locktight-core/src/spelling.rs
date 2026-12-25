//! One name, several spellings.
//!
//! `é` can be stored as one letter, or as `e` with an accent after it; a Korean syllable as one
//! letter, or as its parts. A Mac's disk takes them for the same name and keeps the one that it
//! was given. A vault keeps names byte for byte too, so an item has to be found by every spelling
//! of its name: most programs on a Mac ask for the second form, whichever one the folder shows.

use unicode_normalization::UnicodeNormalization;

/// The longest name that a Mac's disk takes, in letters of UTF-16. In bytes that is up to three
/// times as much.
pub const MAX_NAME: usize = 255;

/// Is this name too long for a Mac's disk?
pub fn too_long(name: &str) -> bool {
    name.len() > MAX_NAME && name.encode_utf16().count() > MAX_NAME
}

/// `name` with `tail` after it, shortened before the tail if a disk would not take it.
pub fn with_tail(name: &str, tail: &str) -> String {
    let mut name = name.to_string();
    let mut all = format!("{name}{tail}");
    while too_long(&all) && name.pop().is_some() {
        all = format!("{name}{tail}");
    }
    all
}

/// The form that all spellings of a name share. `None` for a name with only one spelling.
pub fn folded(name: &str) -> Option<String> {
    (!name.is_ascii()).then(|| name.nfd().collect())
}

/// Like [`folded`], for every name.
pub fn fold(name: &str) -> String {
    folded(name).unwrap_or_else(|| name.to_string())
}

/// Are these two spellings of one name?
pub fn same(a: &str, b: &str) -> bool {
    a == b || (!a.is_ascii() && !b.is_ascii() && a.nfd().eq(b.nfd()))
}

/// The forms of `name` that nearly all programs write, apart from `name` itself.
pub fn usual_forms(name: &str) -> Vec<String> {
    if name.is_ascii() {
        return Vec::new();
    }
    let mut out: Vec<String> = vec![name.nfc().collect(), name.nfd().collect()];
    out.dedup();
    out.retain(|n| n != name);
    out
}

/// Is `name` in neither of the two forms that nearly all programs write?
pub fn is_odd(name: &str) -> bool {
    !name.is_ascii() && !unicode_normalization::is_nfc(name) && !unicode_normalization::is_nfd(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tail_that_fits() {
        assert_eq!(with_tail("a.txt", " (2)"), "a.txt (2)");
        for letter in ["a", "\u{e9}", "\u{d55c}", "\u{1f600}"] {
            let name = letter.repeat(255 / letter.encode_utf16().count());
            assert!(!too_long(&name));
            assert!(too_long(&format!("{name}{letter}")));
            let t = with_tail(&name, " (conflict 2)");
            assert!(!too_long(&t) && t.ends_with(" (conflict 2)") && t.starts_with(letter));
            assert!(t.encode_utf16().count() >= 253, "{t}");
        }
    }

    #[test]
    fn one_name_in_two_spellings() {
        assert!(same("a", "a") && !same("a", "A") && !same("a", "\u{e9}"));
        assert!(same("\u{e9}", "e\u{301}") && !same("\u{e9}", "\u{e8}"));
        assert!(usual_forms("a").is_empty() && usual_forms("\u{4e2d}").is_empty());
        assert_eq!(usual_forms("\u{e9}"), ["e\u{301}"]);
        assert_eq!(usual_forms("\u{e9}e\u{301}").len(), 2);
        assert_eq!((fold("a"), fold("\u{e9}")), ("a".into(), "e\u{301}".into()));
    }
}
