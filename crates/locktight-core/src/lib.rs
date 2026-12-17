//! LockTight core engine: post-quantum encrypted, zero-metadata storage on Google Drive.

pub mod backend;
pub mod catalog;
pub mod consts;
pub mod crypto;
pub mod error;
pub mod format;
pub mod home;
pub mod lease;
pub mod maintenance;
pub mod packer;
pub mod preflight;
pub mod progress;
pub mod reader;
pub mod snapshot;
pub mod vault;
pub mod vaultfile;

pub use error::{Error, Result};
