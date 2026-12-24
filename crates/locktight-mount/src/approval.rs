//! A preview and the one approval that it can get.
//!
//! What a person approves is what they were shown, and nothing else. A plan that is kept until it
//! is approved gets a random id of its own ([`Preview`]): the texts of two plans can be the same
//! (one name, one size) while the files are not. A plan that is made again when it is approved is
//! compared as a whole ([`token`]), together with the exact version of the vault it was made from.

use locktight_core::error::{Error, Result};
use std::sync::Mutex;

/// The latest plan that was shown. It can be approved once, and only it.
#[derive(Debug)]
pub struct Preview<T>(Mutex<Option<(u64, T)>>);

impl<T> Default for Preview<T> {
    fn default() -> Self {
        Preview(Mutex::new(None))
    }
}

impl<T> Preview<T> {
    /// Show a plan. Whatever was shown before cannot be approved any more.
    pub fn show(&self, plan: T) -> u64 {
        let mut now = self.0.lock().unwrap();
        let id = loop {
            let id = u64::from_le_bytes(locktight_core::crypto::random_array());
            if now.as_ref().is_none_or(|(old, _)| *old != id) {
                break id;
            }
        };
        *now = Some((id, plan));
        id
    }

    /// Nothing can be approved until the next plan is shown.
    pub fn clear(&self) {
        *self.0.lock().unwrap() = None;
    }

    /// The plan with this id, for carrying it out.
    pub fn approve(&self, id: u64) -> Result<T> {
        let mut now = self.0.lock().unwrap();
        match now.take_if(|(shown, _)| *shown == id) {
            Some((_, plan)) => Ok(plan),
            None => Err(Error::Stale(
                "this is not the newest preview any more, so nothing was uploaded; review the \
                 files again"
                    .into(),
            )),
        }
    }
}

/// A token for a plan that is made again when it is approved: `parts` is everything that it says
/// and everything that it was made from.
pub fn token(parts: &impl serde::Serialize) -> Result<u64> {
    let h = locktight_core::crypto::sha512(&serde_json::to_vec(parts)?);
    Ok(u64::from_le_bytes(h[..8].try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_newest_preview_can_be_approved_and_only_once() {
        let p = Preview::default();
        assert!(p.approve(0).is_err());
        let a = p.show("same text");
        let b = p.show("same text");
        assert_ne!(a, b);
        assert!(matches!(p.approve(a), Err(Error::Stale(_))));
        assert_eq!(p.approve(b).unwrap(), "same text");
        assert!(p.approve(b).is_err());
        let c = p.show("another");
        p.clear();
        assert!(p.approve(c).is_err());
    }
}
