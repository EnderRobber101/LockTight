//! Restoring a backup: needs only the target (Google Drive or a disk) and the key file. Works on
//! a new Mac with nothing set up, and on this Mac (which can never open a backup by itself).

use super::db::{FileRec, PieceRec};
use super::key::{BackupKey, local_date};
use super::{
    RemoteSettings, VersionIndex, decode_index, envelope_from, open_settings, run_aad, run_keyring,
    settings_name, signer_from,
};
use crate::backend::{DynBackend, ObjectInfo, ObjectKind, RetryPolicy, retry};
use crate::crypto::{HybridKemSecret, HybridVerifier, SecretKey32, VaultKeys, hybrid_open};
use crate::error::{Error, Result};
use crate::format::{Geometry, decrypt_frames};
use crate::names::{Names, ObjectName};
use crate::progress::Progress;
use serde::Serialize;
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

#[derive(Clone, Debug, Serialize)]
pub struct VersionInfo {
    pub version: u64,
    pub created_at: Option<i64>,
    pub files: u64,
    pub bytes: u64,
    pub roots: Vec<String>,
    /// Why this version can't be used (damaged, swapped, signature failure), if so.
    pub problem: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct RestoreReport {
    pub version: u64,
    pub created_at: i64,
    pub files_restored: u64,
    pub bytes_restored: u64,
    pub folders_created: u64,
    pub skipped_existing: Vec<String>,
    pub problems: Vec<String>,
    /// Items written under another name, because the disk sees two names as the same.
    pub renamed: Vec<crate::preflight::Rename>,
    /// Paths that were asked for and are not in this version (only with [`RestoreOptions::partial`]).
    pub missing: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct RestoreOptions {
    /// What to restore: files, or folders with everything in them. Everything if empty.
    pub paths: Vec<String>,
    /// Replace files that exist at the destination.
    pub overwrite: bool,
    /// Restore what there is, although some of `paths` are not in the version.
    pub partial: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionSel {
    Latest,
    Previous,
    Number(u64),
}

impl VersionSel {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "latest" | "this" => Ok(VersionSel::Latest),
            "previous" | "last" => Ok(VersionSel::Previous),
            n => n.parse().map(VersionSel::Number).map_err(|_| {
                Error::Invalid(format!("'{n}': use latest, previous or a version number"))
            }),
        }
    }
}

/// The version that a restore will use, so that a person can see it before anything is replaced.
#[derive(Clone, Debug, Serialize)]
pub struct Chosen {
    pub version: u64,
    pub created_at: i64,
    /// It was asked for by its number, or this Mac's own record says that it is the one meant.
    pub certain: bool,
}

/// A backup opened with its key.
pub struct Source {
    backend: DynBackend,
    kem: HybridKemSecret,
    settings: RemoteSettings,
    verifier: HybridVerifier,
    blobs: HashMap<String, ObjectInfo>,
    versions: BTreeMap<u64, ObjectInfo>,
    geometry: Geometry,
    pub retry: RetryPolicy,
    pub slice_size: usize,
    pub progress: Arc<Progress>,
    /// The last version that this Mac made in this place, if it has a record of that (see
    /// [`super::last_made`]). A list from storage alone cannot tell that a newer one is missing.
    pub last_made: Option<u64>,
}

impl Source {
    pub async fn open(backend: DynBackend, key: &BackupKey) -> Result<Source> {
        let kem = key.kem_secret();
        let public = kem.public();
        let policy = RetryPolicy::default();
        // Not prepared first: that would make a folder where there is no backup.
        let listing = retry(&policy, "list the backup folder", || backend.list()).await?;
        let sname = settings_name(&public);
        if !listing.iter().any(|o| o.name == sname) {
            return Err(Error::NotFound(format!(
                "no backup made with this key (Backup ID {}) is in this LockTight folder. Check you're signed in to the right Google account, or that this is the right disk",
                super::key::backup_id(&public)
            )));
        }
        let data = retry(&policy, "download the backup settings", || {
            backend.get_named(ObjectKind::VaultConfig, &sname)
        })
        .await?
        .ok_or_else(|| Error::NotFound("the backup's settings file".into()))?;
        let settings = open_settings(&kem, &data)?;
        let verifier = signer_from(&settings.sig_mldsa_seed, &settings.sig_ed_seed)?.verifier();
        let nk: [u8; 32] = settings
            .names_key
            .as_slice()
            .try_into()
            .map_err(|_| Error::Integrity("bad names key".into()))?;
        let names = Names::new(&SecretKey32::from_bytes(&nk));
        let mut blobs = HashMap::new();
        let mut versions = BTreeMap::new();
        for o in listing {
            match names.decode(&o.name) {
                Some(ObjectName::Blob(_)) => {
                    blobs.insert(o.name.clone(), o);
                }
                Some(ObjectName::Snapshot(n)) => {
                    versions.insert(n, o);
                }
                _ => {}
            }
        }
        let geometry = Geometry::new(settings.blob_size)?;
        Ok(Source {
            backend,
            kem,
            settings,
            verifier,
            blobs,
            versions,
            geometry,
            retry: policy,
            slice_size: crate::consts::DEFAULT_SLICE_SIZE,
            progress: Arc::new(Progress::default()),
            last_made: None,
        })
    }

    pub fn backup_id(&self) -> &str {
        &self.settings.backup_id
    }

    async fn open_version(&self, n: u64) -> Result<VersionIndex> {
        let o = self
            .versions
            .get(&n)
            .ok_or_else(|| Error::NotFound(format!("version {n}")))?;
        let data = retry(&self.retry, "download backup version", || {
            self.backend.read_range(&o.id, 0, o.size)
        })
        .await?;
        Progress::add(&self.progress.bytes_downloaded, data.len() as u64);
        decode_index(
            &data,
            n,
            &self.settings.backup_id,
            &self.kem,
            &self.verifier,
        )
    }

    /// Every version on the target, newest first, with any problem found opening it.
    pub async fn versions(&self) -> Vec<VersionInfo> {
        let mut out = Vec::new();
        for n in self.versions.keys().rev() {
            match self.open_version(*n).await {
                Ok(idx) => out.push(VersionInfo {
                    version: *n,
                    created_at: Some(idx.created_at),
                    files: idx.files.iter().filter(|f| f.kind == "f").count() as u64,
                    bytes: idx.files.iter().map(|f| f.size).sum(),
                    roots: idx.roots.keys().cloned().collect(),
                    problem: None,
                }),
                Err(e) => out.push(VersionInfo {
                    version: *n,
                    created_at: None,
                    files: 0,
                    bytes: 0,
                    roots: vec![],
                    problem: Some(e.to_string()),
                }),
            }
        }
        out
    }

    /// Data files that belong to no version in the list. `None` if a version cannot be opened: then
    /// they may be its. Some are normal while a backup runs, and after one that was cut off. They
    /// can also mean that a newer version's list of files is missing.
    pub async fn loose_data(&self) -> Result<Option<u64>> {
        let mut used: HashSet<String> = HashSet::new();
        for n in self.versions.keys() {
            match self.open_version(*n).await {
                Ok(idx) => used
                    .extend((idx.pieces.into_iter()).flat_map(|p| p.segs.into_iter().map(|s| s.0))),
                Err(Error::Integrity(_) | Error::Rollback(_) | Error::NotFound(_)) => {
                    return Ok(None);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(Some(
            self.blobs.keys().filter(|b| !used.contains(*b)).count() as u64,
        ))
    }

    /// Whether the newest version this Mac made in this place is not there any more.
    pub fn newest_is_missing(&self) -> Option<u64> {
        let newest = self.versions.keys().next_back().copied().unwrap_or(0);
        self.last_made.filter(|m| *m > newest)
    }

    /// The version `sel` means, without restoring anything. "latest" is the newest version in the
    /// list. If this Mac's record has a newer one, no older one is taken for it.
    pub async fn choose(&self, sel: VersionSel) -> Result<Chosen> {
        if !matches!(sel, VersionSel::Number(_))
            && let Some(m) = self.newest_is_missing()
        {
            let there: Vec<String> = self.versions.keys().rev().map(u64::to_string).collect();
            return Err(Error::NotFound(format!(
                "version {m}, the last backup that this Mac made there, is not in the list. \
                 Nothing was restored. {}",
                if there.is_empty() {
                    "No other version is there".into()
                } else {
                    format!(
                        "Older versions that can be asked for by number: {}",
                        there.join(", ")
                    )
                }
            )));
        }
        let idx = self.pick(sel).await?;
        let newest = self.versions.keys().next_back().copied();
        Ok(Chosen {
            version: idx.version,
            created_at: idx.created_at,
            certain: matches!(sel, VersionSel::Number(_)) || self.last_made == newest,
        })
    }

    /// What speaks against the newest version in the list being the last backup, if anything does.
    pub async fn doubt(&self) -> Option<String> {
        let n = self.loose_data().await.ok()??;
        (n > 0).then(|| {
            format!(
                "{n} data file(s) there belong to none of the versions in the list, so the list \
                 of a newer backup may be missing"
            )
        })
    }

    /// The version `sel` means, by its place among all that are there. If that one cannot be
    /// opened, no other one is taken for it: the person decides which to restore instead.
    async fn pick(&self, sel: VersionSel) -> Result<VersionIndex> {
        let (n, called) = match sel {
            VersionSel::Number(n) => return self.open_version(n).await,
            VersionSel::Latest => (self.versions.keys().next_back(), "latest"),
            VersionSel::Previous => (self.versions.keys().rev().nth(1), "previous"),
        };
        let Some(&n) = n else {
            return Err(Error::NotFound(match self.versions.keys().next() {
                Some(only) => format!("no previous version: only version {only} is there"),
                None => "this backup has no versions yet".into(),
            }));
        };
        let why = match self.open_version(n).await {
            Ok(idx) => return Ok(idx),
            // These say nothing about the version.
            Err(
                e @ (Error::Network(_)
                | Error::Transient(_)
                | Error::SignedOut
                | Error::Auth(_)
                | Error::ApiOff),
            ) => return Err(e),
            Err(e) => e,
        };
        let mut older = Vec::new();
        for v in self.versions.range(..n).rev().map(|(v, _)| *v) {
            if let Ok(idx) = self.open_version(v).await {
                older.push(format!("{v} ({})", local_date(idx.created_at)));
            }
        }
        Err(Error::Integrity(format!(
            "the {called} backup, version {n}, cannot be opened ({why}). Nothing was restored. {}",
            if older.is_empty() {
                "No older version can be opened either".into()
            } else {
                format!(
                    "Older versions that can be asked for by number: {}",
                    older.join(", ")
                )
            }
        )))
    }

    fn keyring(
        &self,
        idx: &VersionIndex,
        run: u64,
        cache: &mut HashMap<u64, Arc<VaultKeys>>,
    ) -> Result<Arc<VaultKeys>> {
        if let Some(k) = cache.get(&run) {
            return Ok(k.clone());
        }
        use base64::Engine;
        let env = idx
            .runs
            .iter()
            .find(|(r, _)| *r == run)
            .ok_or_else(|| Error::Integrity(format!("no sealed key for run {run}")))?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(&env.1)
            .map_err(|_| Error::Integrity("bad run key encoding".into()))?;
        let k = hybrid_open(
            &self.kem,
            &envelope_from(&raw)?,
            &run_aad(&self.settings.backup_id, run),
        )
        .map_err(|_| Error::Integrity(format!("run {run}'s key does not open")))?;
        let k: [u8; 32] = k.as_slice().try_into().unwrap();
        let ring = Arc::new(run_keyring(&k, &self.settings.backup_id));
        cache.insert(run, ring.clone());
        Ok(ring)
    }

    async fn fetch_piece(&self, pc: &PieceRec, ring: &VaultKeys) -> Result<Vec<u8>> {
        let mut stored = Vec::new();
        for (blob, off, len) in &pc.segs {
            let o = self.blobs.get(blob).ok_or_else(|| {
                Error::Integrity(format!("blob {} is missing from the backup", &blob[..8]))
            })?;
            let id: [u8; 16] = *uuid::Uuid::parse_str(blob)
                .map_err(|_| Error::Integrity("bad blob name".into()))?
                .as_bytes();
            let (first, last) = self.geometry.frames_covering(*off, *len);
            let (ct_off, ct_len) = self.geometry.ct_span(first, last);
            let ct = retry(&self.retry, "download backup data", || {
                self.backend.read_range(&o.id, ct_off, ct_len)
            })
            .await?;
            Progress::add(&self.progress.bytes_downloaded, ct.len() as u64);
            let pt = decrypt_frames(ring, self.geometry, &id, first, &ct).map_err(|_| {
                Error::Integrity(format!("blob {} is damaged or was changed", &blob[..8]))
            })?;
            let (pt_start, _) = self.geometry.pt_span(first, last);
            let a = (off - pt_start) as usize;
            stored.extend_from_slice(&pt[a..a + *len as usize]);
        }
        if pc.zstd {
            Ok(zstd::bulk::decompress(&stored, pc.raw_len as usize)?)
        } else if stored.len() as u64 == pc.raw_len {
            Ok(stored)
        } else {
            Err(Error::Integrity("a piece has the wrong length".into()))
        }
    }

    /// Restore `paths` (or everything) from a version into `dest`. Every file's SHA-512 is
    /// checked before it is put in place; existing files are kept unless `overwrite`.
    pub async fn restore(
        &self,
        sel: VersionSel,
        dest: &Path,
        paths: &[String],
        overwrite: bool,
    ) -> Result<RestoreReport> {
        let opts = RestoreOptions {
            paths: paths.to_vec(),
            overwrite,
            partial: false,
        };
        self.restore_with(sel, dest, &opts).await
    }

    pub async fn restore_with(
        &self,
        sel: VersionSel,
        dest: &Path,
        opts: &RestoreOptions,
    ) -> Result<RestoreReport> {
        let overwrite = opts.overwrite;
        let _awake = crate::power::stay_awake();
        let p = self.progress.clone();
        p.set_phase("opening the backup");
        let chosen = self.choose(sel).await?;
        if overwrite && !chosen.certain {
            return Err(Error::Invalid(format!(
                "the newest version in the list is {}, made {}, but nothing here proves that it is \
                 the last backup{}. Nothing was replaced. To replace files with it, ask for it by \
                 its number: --version {}",
                chosen.version,
                local_date(chosen.created_at),
                self.doubt()
                    .await
                    .map(|d| format!(". {d}"))
                    .unwrap_or_default(),
                chosen.version
            )));
        }
        let idx = self.open_version(chosen.version).await?;
        let mut rep = RestoreReport {
            version: idx.version,
            created_at: idx.created_at,
            ..Default::default()
        };
        // Every path must be in the version before anything is written: one that is not there may
        // be the file that matters.
        let mut paths: Vec<&str> = Vec::new();
        for q in &opts.paths {
            let q = match q.trim_matches('/') {
                "" => q.as_str(), // named as it was given; nothing is called that
                t => t,
            };
            if !paths.contains(&q) {
                paths.push(q);
            }
        }
        let is_in = |path: &str, q: &str| {
            path.strip_prefix(q)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        let (paths, missing): (Vec<&str>, Vec<&str>) = paths
            .into_iter()
            .partition(|q| idx.files.iter().any(|f| is_in(&f.path, q)));
        if !missing.is_empty() && (!opts.partial || paths.is_empty()) {
            return Err(Error::NotFound(format!(
                "version {} has nothing at {}. Nothing was restored{}",
                idx.version,
                missing.join(", "),
                if paths.is_empty() {
                    ""
                } else {
                    ". Add --partial to restore the rest"
                }
            )));
        }
        rep.missing = missing.iter().map(|q| q.to_string()).collect();
        let wanted = |path: &str| opts.paths.is_empty() || paths.iter().any(|q| is_in(path, q));
        let mut sel_files: Vec<&FileRec> = idx.files.iter().filter(|f| wanted(&f.path)).collect();
        if sel_files.is_empty() {
            return Err(Error::NotFound(format!(
                "version {} has no files in it",
                idx.version
            )));
        }
        // Everything below `dest` is opened without following links (see `safe_write`).
        let mut root = crate::safe_write::DestRoot::open(dest)?;
        let pieces: HashMap<i64, &PieceRec> = idx.pieces.iter().map(|pc| (pc.id, pc)).collect();
        p.total_files.store(
            sel_files.iter().filter(|f| f.kind == "f").count() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
        p.total_bytes.store(
            sel_files.iter().map(|f| f.size).sum(),
            std::sync::atomic::Ordering::Relaxed,
        );
        p.set_phase("restoring");
        // Folders first, files in storage order (small files share pieces), links last.
        sel_files.sort_by_key(|f| {
            let order = match f.kind.as_str() {
                "d" => 0,
                "f" => 1,
                _ => 2,
            };
            (
                order,
                f.ext.first().map(|e| (e.0, e.1)).unwrap_or((0, 0)),
                f.path.clone(),
            )
        });
        let mut rings = HashMap::new();
        let mut cache: Vec<(i64, Arc<Vec<u8>>)> = Vec::new();
        let mut dirs = Vec::new();
        // Two names this disk sees as one: the second gets a number, whatever the storage order.
        let mut names = crate::restore_names::RestoreNames::new(
            root.ignores_case(),
            sel_files.iter().map(|f| f.path.as_str()),
        );
        for f in idx.files.iter().filter(|f| wanted(&f.path)) {
            names.place(&f.path);
        }
        rep.renamed = std::mem::take(&mut names.renamed);
        let mut need = 0u64;
        for f in sel_files.iter().filter(|f| f.kind == "f") {
            // A file that is there already is kept, or replaced only once its new copy is complete.
            let skipped = !overwrite
                && safe_rel(&f.path).is_some()
                && root
                    .existing(&names.place(&f.path))
                    .is_ok_and(|e| e.is_some());
            if !skipped {
                need = need.saturating_add(f.size);
            }
        }
        crate::safe_write::check_restore_room(dest, need)?;
        for f in sel_files {
            let rel = match safe_rel(&f.path) {
                Some(_) => names.place(&f.path),
                None => {
                    rep.problems
                        .push(format!("{}: unsafe path, skipped", f.path));
                    continue;
                }
            };
            match f.kind.as_str() {
                "d" => match root.mkdirs(&rel) {
                    Ok(created) => {
                        if created {
                            rep.folders_created += 1;
                        }
                        dirs.push((rel, f.mode, f.mtime_ns, &f.attrs));
                    }
                    Err(e) => rep.problems.push(format!("{}: {e}", f.path)),
                },
                "l" => {
                    let Some(l) = &f.link else { continue };
                    match root.symlink(&rel, std::ffi::OsStr::new(l), overwrite) {
                        Ok(()) => {}
                        Err(Error::Exists(_)) if !overwrite => {
                            rep.skipped_existing.push(f.path.clone())
                        }
                        Err(e) => rep.problems.push(format!("{}: {e}", f.path)),
                    }
                }
                _ => {
                    match root.existing(&rel) {
                        Ok(Some(_)) if !overwrite => {
                            rep.skipped_existing.push(f.path.clone());
                            continue;
                        }
                        Err(e) => {
                            rep.problems.push(format!("{}: {e}", f.path));
                            continue;
                        }
                        _ => {}
                    }
                    match self
                        .restore_file(
                            &idx, f, &mut root, &rel, overwrite, &pieces, &mut rings, &mut cache,
                        )
                        .await
                    {
                        Ok(()) => {
                            rep.files_restored += 1;
                            rep.bytes_restored += f.size;
                        }
                        // Appeared after the check above: kept, never replaced.
                        Err(Error::Exists(_)) if !overwrite => {
                            rep.skipped_existing.push(f.path.clone())
                        }
                        Err(e) => rep.problems.push(format!("{}: {e}", f.path)),
                    }
                    Progress::add(&p.files_done, 1);
                }
            }
        }
        // Folder times and permissions last, so writing their contents doesn't change them.
        // Only folders this restore created: ones that already existed keep theirs.
        for (d, mode, mtime, attrs) in dirs.into_iter().rev() {
            let _ = root.set_dir_attrs(&d, attrs);
            let t = std::time::UNIX_EPOCH + std::time::Duration::from_nanos(mtime.max(0) as u64);
            let _ = root.set_dir_meta(&d, mode, t);
        }
        Ok(rep)
    }

    #[allow(clippy::too_many_arguments)]
    async fn restore_file(
        &self,
        idx: &VersionIndex,
        f: &FileRec,
        root: &mut crate::safe_write::DestRoot,
        rel: &Path,
        overwrite: bool,
        pieces: &HashMap<i64, &PieceRec>,
        rings: &mut HashMap<u64, Arc<VaultKeys>>,
        cache: &mut Vec<(i64, Arc<Vec<u8>>)>,
    ) -> Result<()> {
        let want = hex::decode(&f.sha512)
            .map_err(|_| Error::Integrity("the backup index has a bad SHA-512".into()))?;
        // A unique private temp file; dropped on any error below, which removes it.
        let tmp = root.create_temp(rel)?;
        {
            let mut out = tmp.file();
            let mut h = Sha512::new();
            for (pid, off, len) in &f.ext {
                let data = match cache.iter().find(|(id, _)| id == pid) {
                    Some((_, d)) => d.clone(),
                    None => {
                        let pc = pieces
                            .get(pid)
                            .ok_or_else(|| Error::Integrity(format!("piece {pid} is missing")))?;
                        let ring = self.keyring(idx, pc.run, rings)?;
                        let d = Arc::new(self.fetch_piece(pc, &ring).await?);
                        cache.push((*pid, d.clone()));
                        if cache.len() > 2 {
                            cache.remove(0);
                        }
                        d
                    }
                };
                let slice = data
                    .get(*off as usize..(*off + *len) as usize)
                    .ok_or_else(|| Error::Integrity("extent is outside its piece".into()))?;
                h.update(slice);
                out.write_all(slice)?;
                Progress::add(&self.progress.bytes_read, *len);
            }
            if h.finalize()[..] != want[..] {
                return Err(Error::Integrity(
                    "restored content doesn't match its SHA-512".into(),
                ));
            }
        }
        // Read back from disk and checked again, then published with one rename.
        let t = std::time::UNIX_EPOCH + std::time::Duration::from_nanos(f.mtime_ns.max(0) as u64);
        tmp.publish(Some(&want), f.mode | 0o600, t, &f.attrs, overwrite)
    }
}

fn safe_rel(rel: &str) -> Option<PathBuf> {
    let p = Path::new(rel);
    if rel.is_empty() || p.components().any(|c| !matches!(c, Component::Normal(_))) {
        return None;
    }
    Some(p.to_path_buf())
}
