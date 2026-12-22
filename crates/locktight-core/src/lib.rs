//! LockTight core engine: post-quantum encrypted, zero-metadata storage on Google Drive.

pub mod attrs;
pub mod backend;
pub mod backup;
pub mod catalog;
pub mod check;
pub mod consts;
pub mod control_files;
pub mod crypto;
pub mod error;
pub mod format;
pub mod home;
pub mod kit;
pub mod lease;
pub mod local_blob;
pub mod maintenance;
pub mod memory;
pub mod names;
pub mod packer;
pub mod parity;
pub mod passphrase;
pub mod power;
pub mod preflight;
pub mod progress;
pub mod reader;
pub mod repair;
pub mod restore_names;
pub mod safe_write;
pub mod snapshot;
pub mod stable;
pub mod storage;
pub mod stripes;
pub mod vault;
pub mod vaultfile;
pub mod write_gate;
pub mod writer;

pub use error::{Error, Result};
