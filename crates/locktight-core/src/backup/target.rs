//! Where a backup is kept: the place as a full path, and how it lies to the folders that are
//! backed up.
//!
//! Folders are compared by what they are (disk and inode), never by how their paths are written,
//! so a link, another spelling or other capital letters make no difference.

use crate::backend::BackendSpec;
use crate::consts::APP_NAME;
use crate::error::{Error, Result};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// One folder on this Mac, whatever it is called.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DirId {
    dev: u64,
    pub ino: u64,
}

impl DirId {
    pub fn from(m: &std::fs::Metadata) -> DirId {
        DirId {
            dev: m.dev(),
            ino: m.ino(),
        }
    }

    pub fn of(path: &Path) -> Option<DirId> {
        let m = std::fs::metadata(path).ok().filter(|m| m.is_dir())?;
        Some(DirId::from(&m))
    }
}

/// The folder that a local backup's files are in (`<place>/LockTight`).
pub fn folder(target: &BackendSpec) -> Option<PathBuf> {
    match target {
        BackendSpec::Local { path } => Some(path.join(APP_NAME)),
        BackendSpec::Drive => None,
    }
}

/// An older version saved the path as it was typed: what it means depends on the folder that
/// LockTight was started from.
pub fn is_relative(target: &BackendSpec) -> bool {
    matches!(target, BackendSpec::Local { path } if !path.is_absolute())
}

/// `target` as a full path without links and detours. The folder need not be there yet.
pub fn resolve(target: &BackendSpec) -> Result<BackendSpec> {
    Ok(match target {
        BackendSpec::Local { path } => BackendSpec::Local {
            path: resolve_path(path)?,
        },
        BackendSpec::Drive => BackendSpec::Drive,
    })
}

/// The same for the place of a backup that is there already. People often choose the LockTight
/// folder itself instead of the one it is in.
pub fn resolve_existing(target: &BackendSpec) -> Result<BackendSpec> {
    let full = resolve(target)?;
    if let BackendSpec::Local { path } = &full
        && path.file_name() == Some(APP_NAME.as_ref())
        && path.is_dir()
        && !path.join(APP_NAME).is_dir()
        && let Some(parent) = path.parent()
    {
        return Ok(BackendSpec::Local {
            path: parent.to_path_buf(),
        });
    }
    Ok(full)
}

fn resolve_path(path: &Path) -> Result<PathBuf> {
    if path.as_os_str().is_empty() {
        return Err(Error::Invalid("name the folder for the backup".into()));
    }
    let full = std::path::absolute(path)?;
    let mut at = PathBuf::from("/");
    for c in full.components() {
        match c {
            Component::Normal(name) => {
                let next = at.join(name);
                at = match std::fs::canonicalize(&next) {
                    Ok(p) => p,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if next.is_symlink() {
                            return Err(Error::Invalid(format!(
                                "{} is a link to a place that is not there",
                                next.display()
                            )));
                        }
                        next
                    }
                    Err(e) => return Err(Error::Invalid(format!("{}: {e}", next.display()))),
                };
            }
            Component::ParentDir => {
                at.pop();
            }
            _ => {}
        }
    }
    if at.exists() && !at.is_dir() {
        return Err(Error::Invalid(format!("{} is not a folder", at.display())));
    }
    Ok(at)
}

/// `path` and every folder above it that is there.
pub fn with_parents(path: &Path) -> Vec<DirId> {
    path.ancestors().filter_map(DirId::of).collect()
}

/// A backup must not be kept inside a folder it backs up: each run would back up the one before.
pub fn refuse_inside(target: &BackendSpec, folders: &[PathBuf]) -> Result<()> {
    let Some(own) = folder(target) else {
        return Ok(());
    };
    // The LockTight folder itself may be a link to somewhere else.
    let own = resolve_path(&own)?;
    let above = with_parents(&own);
    for f in folders {
        let Some(id) = DirId::of(f) else { continue };
        if above.contains(&id) {
            return Err(Error::Invalid(format!(
                "the backup would be kept in {}, inside {}, which it backs up. Each backup would \
                 then hold the ones before it. Choose a place outside that folder",
                own.display(),
                f.display()
            )));
        }
        if let Some(own_id) = DirId::of(&own)
            && with_parents(f).contains(&own_id)
        {
            return Err(Error::Invalid(format!(
                "{} is inside {}, where the backup itself is kept. Choose another folder",
                f.display(),
                own.display()
            )));
        }
    }
    Ok(())
}

/// What is wrong with keeping the key file at `key`: next to the backup it protects nothing, and
/// inside a folder that is backed up its copy cannot open the backup that it is in.
pub fn key_warnings(key: &Path, target: &BackendSpec, folders: &[PathBuf]) -> Vec<String> {
    let above = with_parents(key);
    let mut out = Vec::new();
    if let BackendSpec::Local { path } = target
        && [Some(path.clone()), folder(target)]
            .iter()
            .flatten()
            .filter_map(|p| DirId::of(p))
            .any(|id| above.contains(&id))
    {
        out.push(format!(
            "the key file {} is in the same place as the backup. Whoever gets that disk or folder \
             can open the backup, and both are lost together. Keep the key somewhere else",
            key.display()
        ));
    }
    for f in folders {
        if DirId::of(f).is_some_and(|id| above.contains(&id)) {
            out.push(format!(
                "the key file {} is inside {}, which is backed up. The copy in the backup cannot \
                 open that backup, so keep the key outside this Mac as well",
                key.display(),
                f.display()
            ));
        }
    }
    out
}
