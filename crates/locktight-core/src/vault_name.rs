//! A vault's name, chosen by the person ("Family photos").
//!
//! The name lives in the encrypted catalog, so it follows the vault to other Macs and comes back
//! with the recovery kit, and the storage provider never sees it. Each Mac also keeps a plain
//! copy next to its key file, because the unlock screen has to show it while the vault is locked.

use std::path::Path;

use crate::error::{Error, Result};
use crate::home::write_atomic;
use crate::vault::Vault;

const META: &str = "vault_name";
const FILE: &str = "name";

/// The longest name, in characters.
pub const MAX_NAME: usize = 40;

/// Characters that change how the text around them is drawn, so a name could pass for another.
fn redirects_text(c: char) -> bool {
    matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
}

/// The name as it is stored: without spaces around it, and refused if it can't be shown plainly.
pub fn clean(name: &str) -> Result<String> {
    let n = name.trim();
    if n.chars().any(|c| c.is_control() || redirects_text(c)) {
        return Err(Error::Invalid(
            "a vault name must be one line of ordinary characters".into(),
        ));
    }
    if n.chars().count() > MAX_NAME {
        return Err(Error::Invalid(format!(
            "a vault name can have at most {MAX_NAME} characters"
        )));
    }
    Ok(n.to_string())
}

/// This Mac's copy of the name of the vault kept in `vault_dir`, readable while it is locked.
pub fn local(vault_dir: &Path) -> Option<String> {
    let s = std::fs::read_to_string(vault_dir.join(FILE)).ok()?;
    clean(&s).ok().filter(|n| !n.is_empty())
}

impl Vault {
    /// The vault's name, if it has one.
    pub fn name(&self) -> Result<Option<String>> {
        Ok(self.catalog.meta_get(META)?.filter(|n| !n.is_empty()))
    }

    /// Name the vault, or take its name away with an empty one. Publishes the change.
    pub async fn set_name(&mut self, name: &str) -> Result<()> {
        let n = clean(name)?;
        if self.name()?.unwrap_or_default() == n {
            return self.keep_local_name();
        }
        self.settings_change(|c| {
            if n.is_empty() {
                c.meta_del(META)
            } else {
                c.meta_set(META, &n)
            }
        })
        .await?;
        self.keep_local_name()
    }

    /// Bring this Mac's copy of the name in line with the catalog.
    pub(crate) fn keep_local_name(&self) -> Result<()> {
        let want = self.name()?;
        if want == local(&self.dir) {
            return Ok(());
        }
        let file = self.dir.join(FILE);
        match want {
            Some(n) => write_atomic(&file, n.as_bytes()),
            None => match std::fs::remove_file(&file) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
                _ => Ok(()),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_trimmed_and_checked() {
        assert_eq!(clean("  Family photos ").unwrap(), "Family photos");
        assert_eq!(clean("가족 사진 📷").unwrap(), "가족 사진 📷");
        assert_eq!(clean("   ").unwrap(), "");
        assert!(clean("two\nlines").is_err());
        assert!(clean("abc\u{202e}fdp").is_err());
        assert!(clean(&"é".repeat(MAX_NAME)).is_ok());
        assert!(clean(&"é".repeat(MAX_NAME + 1)).is_err());
    }
}
