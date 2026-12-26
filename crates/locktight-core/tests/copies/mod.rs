//! A vault has its settings and its newest file list twice on storage, because a new Mac needs both
//! before anything else. Nothing else may be there twice, and copies of one thing are the same.
#![allow(dead_code)]

use locktight_core::backend::DynBackend;
use locktight_core::names::{ObjectName, config_name};
use locktight_core::vault::Vault;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// How many there are of the small files of a vault.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Small {
    pub settings: usize,
    pub newest_list: usize,
    pub earlier_lists: usize,
    /// Files that are not of this vault, or settings for other recovery words.
    pub others: usize,
}

pub async fn small_files(v: &Vault, storage: &DynBackend) -> Small {
    let (names, settings) = (v.object_names(), config_name(&v.config.recovery_public));
    let mut seen = BTreeMap::new();
    let mut n = Small::default();
    for o in storage.list().await.unwrap() {
        let is = names.decode(&o.name);
        match is {
            Some(ObjectName::Snapshot(at)) if at == v.version() => n.newest_list += 1,
            Some(ObjectName::Snapshot(at)) if at < v.version() => n.earlier_lists += 1,
            Some(ObjectName::Snapshot(at)) => panic!("list {at} is newer than the vault"),
            None if o.name == settings => n.settings += 1,
            None => {
                n.others += 1;
                continue;
            }
            Some(_) => {
                let before = seen.insert(o.name, vec![].into());
                assert!(before.is_none(), "{is:?} is there twice");
                continue;
            }
        }
        let data = storage.read_range(&o.id, 0, o.size).await.unwrap();
        if let Some(before) = seen.insert(o.name, data.clone()) {
            assert!(before == data, "two copies of {is:?} are not the same");
        }
    }
    n
}

/// A file on a disk, and the others that would have the same name on Google Drive.
pub fn with_copies(p: &Path) -> Vec<PathBuf> {
    let name = p.file_name().unwrap().to_str().unwrap();
    let mut all: Vec<PathBuf> = (std::fs::read_dir(p.parent().unwrap()).unwrap())
        .map(|e| e.unwrap().path())
        .filter(|f| f.file_name().unwrap().to_str().unwrap().split('~').next() == Some(name))
        .collect();
    all.sort();
    all
}
