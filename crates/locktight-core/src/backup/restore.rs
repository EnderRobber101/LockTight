//! Restoring a backup: needs only the target (Google Drive or a disk) and the key file. Works on
//! a new Mac with nothing set up, and on this Mac (which can never open a backup by itself).

use super::db::{FileRec, PieceRec};
use super::key::{BackupKey, local_date};
use super::mend::Lists;
use super::{
    RemoteSettings, VersionIndex, decode_index, envelope_from, open_settings, run_aad, run_keyring,
    settings_name, signer_from,
};
use crate::backend::{
    DynBackend, ObjectInfo, ObjectKind, RetryPolicy, list_whole, read_if_good, retry,
};
use crate::crypto::{HybridKemSecret, HybridVerifier, SecretKey32, VaultKeys, hybrid_open};
use crate::error::{Error, Result};
use crate::format::{Geometry, decrypt_frames};
use crate::names::{Names, ObjectName};
use crate::progress::Progress;
use serde::Serialize;
use sha2::{Digest, Sha512};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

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

/// The files of a backup in a list. There can be several copies of one: a damaged one beside a
/// good one, for example.
#[derive(Default)]
struct Listed {
    /// By name.
    blobs: HashMap<String, Vec<ObjectInfo>>,
    versions: Lists,
}

impl Listed {
    fn new(names: &Names, listing: &[ObjectInfo]) -> Listed {
        let mut all = Listed::default();
        for o in listing {
            let o = o.clone();
            match names.decode(&o.name) {
                Some(ObjectName::Blob(_)) => all.blobs.entry(o.name.clone()).or_default().push(o),
                Some(ObjectName::Snapshot(n)) => all.versions.entry(n).or_default().push(o),
                _ => {}
            }
        }
        all
    }

    fn newest(&self) -> Option<u64> {
        self.versions.keys().next_back().copied()
    }
}

/// A piece that was asked for: its contents, or what is wrong with it.
type ReadPiece = std::result::Result<Arc<Vec<u8>>, String>;

/// Why a file was not restored.
enum Failed {
    /// It is about this file or its data. The others may be fine.
    One(Error),
    /// Every other file would fail as well.
    All(Error),
}

impl From<Error> for Failed {
    fn from(e: Error) -> Failed {
        match e.is_out_of_reach() || e.is_disk_full() {
            true => Failed::All(e),
            false => Failed::One(e),
        }
    }
}

impl From<std::io::Error> for Failed {
    fn from(e: std::io::Error) -> Failed {
        Error::from(e).into()
    }
}

/// A backup opened with its key.
pub struct Source {
    backend: DynBackend,
    kem: HybridKemSecret,
    settings: RemoteSettings,
    verifier: HybridVerifier,
    names: Names,
    listed: Mutex<Arc<Listed>>,
    geometry: Geometry,
    pub retry: RetryPolicy,
    pub slice_size: usize,
    pub progress: Arc<Progress>,
    /// The last version that this Mac made in this place, if it has a record of that (see
    /// [`super::last_made`]). A list from storage alone cannot tell that a newer one is missing.
    pub last_made: Option<u64>,
}

/// The backup's settings, from the copies of them that are there. Some may be damaged. If two
/// backups were made with one key, it is the first with files in `listing`.
fn choose_settings(
    kem: &HybridKemSecret,
    copies: &[(String, bytes::Bytes)],
    listing: &[ObjectInfo],
) -> Result<RemoteSettings> {
    let mut why = Error::NotFound("the backup's settings file".into());
    let mut first = None;
    for (_, data) in copies {
        let s = match open_settings(kem, data) {
            Ok(s) => s,
            Err(e) => {
                why = e;
                continue;
            }
        };
        let names = <[u8; 32]>::try_from(s.names_key.as_slice())
            .map(|k| Names::new(&SecretKey32::from_bytes(&k)));
        if names.is_ok_and(|n| listing.iter().any(|o| n.decode(&o.name).is_some())) {
            return Ok(s);
        }
        first.get_or_insert(s);
    }
    first.ok_or(why)
}

impl Source {
    pub async fn open(backend: DynBackend, key: &BackupKey) -> Result<Source> {
        let kem = key.kem_secret();
        let public = kem.public();
        let policy = RetryPolicy::default();
        let sname = settings_name(&public);
        backend.look_for(&sname);
        // Not prepared first: that would make a folder where there is no backup.
        let has_settings = |l: &[ObjectInfo]| l.iter().any(|o| o.name == sname);
        let listing = list_whole(&backend, &policy, has_settings).await?;
        if !has_settings(&listing) {
            return Err(Error::NotFound(format!(
                "no backup made with this key (Backup ID {}) is in this LockTight folder. Check you're signed in to the right Google account, or that this is the right disk",
                super::key::backup_id(&public)
            )));
        }
        let copies = retry(&policy, "download the backup settings", || {
            backend.get_copies(ObjectKind::VaultConfig, &sname)
        })
        .await?;
        let settings = choose_settings(&kem, &copies, &listing)?;
        let verifier = signer_from(&settings.sig_mldsa_seed, &settings.sig_ed_seed)?.verifier();
        let nk: [u8; 32] = settings
            .names_key
            .as_slice()
            .try_into()
            .map_err(|_| Error::Integrity("bad names key".into()))?;
        let names = Names::new(&SecretKey32::from_bytes(&nk));
        let listed = Listed::new(&names, &listing);
        let geometry = Geometry::new(settings.blob_size)?;
        Ok(Source {
            backend,
            kem,
            settings,
            verifier,
            names,
            listed: Mutex::new(Arc::new(listed)),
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

    fn listed(&self) -> Arc<Listed> {
        self.listed.lock().unwrap().clone()
    }

    /// The files of the backup. The list is asked for again while it lacks something that has to
    /// be there: a file that was just made can be missing from it at first.
    async fn list_with(&self, all: impl Fn(&Listed) -> bool) -> Result<Arc<Listed>> {
        let known = self.listed();
        if !self.backend.lists_lag() || all(&known) {
            return Ok(known);
        }
        let there = |l: &[ObjectInfo]| all(&Listed::new(&self.names, l));
        let listing = list_whole(&self.backend, &self.retry, there).await?;
        let new = Arc::new(Listed::new(&self.names, &listing));
        *self.listed.lock().unwrap() = new.clone();
        Ok(new)
    }

    /// The list with the version that this Mac made last, if it is there.
    async fn list_to_last(&self) -> Result<Arc<Listed>> {
        self.list_with(|l| self.last_made.is_none_or(|m| l.newest() >= Some(m)))
            .await
    }

    async fn open_version(&self, n: u64) -> Result<VersionIndex> {
        let mut why = Error::NotFound(format!("version {n}"));
        for o in self.listed().versions.get(&n).into_iter().flatten() {
            let (what, policy) = ("download backup version", &self.retry);
            let data = read_if_good(&self.backend, policy, what, &o.id, (0, o.size)).await?;
            let opened = data.and_then(|data| {
                Progress::add(&self.progress.bytes_downloaded, data.len() as u64);
                let id = &self.settings.backup_id;
                decode_index(&data, n, id, &self.kem, &self.verifier)
            });
            match opened {
                Err(e) if e.is_about_the_object() => why = e,
                r => return r,
            }
        }
        Err(why)
    }

    /// Every version on the target, newest first, with any problem found opening it.
    pub async fn versions(&self) -> Vec<VersionInfo> {
        let mut out = Vec::new();
        // Without storage none of the others can be opened. Each would take as long to fail.
        let mut lost = self.list_to_last().await.err().map(|e| e.to_string());
        for n in self.listed().versions.keys().rev() {
            let r = match &lost {
                Some(why) => Err(why.clone()),
                None => self.open_version(*n).await.map_err(|e| {
                    let why = e.to_string();
                    if e.is_out_of_reach() {
                        lost = Some(why.clone());
                    }
                    why
                }),
            };
            match r {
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
                    problem: Some(e),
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
        let listed = self.listed();
        for n in listed.versions.keys() {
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
            (listed.blobs.keys().filter(|b| !used.contains(*b))).count() as u64,
        ))
    }

    /// Whether the newest version this Mac made in this place is not there any more.
    pub fn newest_is_missing(&self) -> Option<u64> {
        let newest = self.listed().newest().unwrap_or(0);
        self.last_made.filter(|m| *m > newest)
    }

    /// The version `sel` means, without restoring anything. "latest" is the newest version in the
    /// list. If this Mac's record has a newer one, no older one is taken for it.
    pub async fn choose(&self, sel: VersionSel) -> Result<Chosen> {
        let listed = match sel {
            VersionSel::Number(n) => self.list_with(|l| l.versions.contains_key(&n)).await?,
            _ => self.list_to_last().await?,
        };
        if !matches!(sel, VersionSel::Number(_))
            && let Some(m) = self.newest_is_missing()
        {
            let there: Vec<String> = listed.versions.keys().rev().map(u64::to_string).collect();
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
        let idx = self.pick(sel, &listed.versions).await?;
        Ok(Chosen {
            version: idx.version,
            created_at: idx.created_at,
            certain: matches!(sel, VersionSel::Number(_)) || self.last_made == listed.newest(),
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
    async fn pick(&self, sel: VersionSel, there: &Lists) -> Result<VersionIndex> {
        let (n, called) = match sel {
            VersionSel::Number(n) => return self.open_version(n).await,
            VersionSel::Latest => (there.keys().next_back(), "latest"),
            VersionSel::Previous => (there.keys().rev().nth(1), "previous"),
        };
        let Some(&n) = n else {
            return Err(Error::NotFound(match there.keys().next() {
                Some(only) => format!("no previous version: only version {only} is there"),
                None => "this backup has no versions yet".into(),
            }));
        };
        let why = match self.open_version(n).await {
            Ok(idx) => return Ok(idx),
            // This says nothing about the version.
            Err(e) if e.is_out_of_reach() => return Err(e),
            Err(e) => e,
        };
        let mut older = Vec::new();
        for v in there.range(..n).rev().map(|(v, _)| *v) {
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

    async fn fetch_piece(
        &self,
        pc: &PieceRec,
        ring: &VaultKeys,
    ) -> std::result::Result<Vec<u8>, Failed> {
        let mut stored = Vec::new();
        for (blob, off, len) in &pc.segs {
            let mut got = Err(Failed::One(Error::Integrity(format!(
                "blob {} is missing from the backup",
                &blob[..8]
            ))));
            for o in self.listed().blobs.get(blob).into_iter().flatten() {
                got = self.fetch_seg(ring, blob, o, (*off, *len)).await;
                if !matches!(got, Err(Failed::One(_))) {
                    break;
                }
            }
            stored.extend(got?);
        }
        if pc.zstd {
            Ok(zstd::bulk::decompress(&stored, pc.raw_len as usize)?)
        } else if stored.len() as u64 == pc.raw_len {
            Ok(stored)
        } else {
            Err(Error::Integrity("a piece has the wrong length".into()).into())
        }
    }

    /// `len` bytes at `off` in a blob's plaintext, from the copy `o` of it.
    async fn fetch_seg(
        &self,
        ring: &VaultKeys,
        blob: &str,
        o: &ObjectInfo,
        (off, len): (u64, u64),
    ) -> std::result::Result<Vec<u8>, Failed> {
        let id: [u8; 16] = *uuid::Uuid::parse_str(blob)
            .map_err(|_| Error::Integrity("bad blob name".into()))?
            .as_bytes();
        let (first, last) = self.geometry.frames_covering(off, len);
        let (span, what) = (self.geometry.ct_span(first, last), "download backup data");
        let ct = read_if_good(&self.backend, &self.retry, what, &o.id, span)
            .await
            .map_err(Failed::All)??;
        Progress::add(&self.progress.bytes_downloaded, ct.len() as u64);
        let pt = decrypt_frames(ring, self.geometry, &id, first, &ct).map_err(|_| {
            Error::Integrity(format!("blob {} is damaged or was changed", &blob[..8]))
        })?;
        let (pt_start, _) = self.geometry.pt_span(first, last);
        let a = (off - pt_start) as usize;
        Ok(pt[a..a + len as usize].to_vec())
    }

    /// Restore `paths` (or everything) from a version into `dest`. Every file's SHA-512 is
    /// checked before it is put in place; existing files are kept unless `overwrite`. A damaged
    /// file does not stop the others. A lost connection does: what was restored by then stays, and
    /// doing it again goes on with the rest.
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
        let used: HashSet<&String> = (idx.pieces.iter())
            .flat_map(|pc| pc.segs.iter().map(|s| &s.0))
            .collect();
        self.list_with(|l| used.iter().all(|b| l.blobs.contains_key(*b)))
            .await?;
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
        let mut cache = Vec::new();
        let mut dirs = Vec::new();
        let mut stopped = None;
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
                        Err(Failed::One(Error::Exists(_))) if !overwrite => {
                            rep.skipped_existing.push(f.path.clone())
                        }
                        Err(Failed::One(e)) => rep.problems.push(format!("{}: {e}", f.path)),
                        Err(Failed::All(e)) => {
                            stopped = Some(e);
                            break;
                        }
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
        match stopped {
            Some(e) => Err(e),
            None => Ok(rep),
        }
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
        cache: &mut Vec<(i64, ReadPiece)>,
    ) -> std::result::Result<(), Failed> {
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
                        // Many files can share a piece. One that is damaged is asked for once.
                        let d = match self.fetch_piece(pc, &ring).await {
                            Ok(d) => Ok(Arc::new(d)),
                            Err(Failed::One(Error::Integrity(why) | Error::NotFound(why))) => {
                                Err(why)
                            }
                            Err(Failed::One(e)) => Err(e.to_string()),
                            Err(all) => return Err(all),
                        };
                        cache.push((*pid, d.clone()));
                        if cache.len() > 2 {
                            let _ = cache.remove(0);
                        }
                        d
                    }
                };
                let data = data.map_err(Error::Integrity)?;
                let slice = data
                    .get(*off as usize..(*off + *len) as usize)
                    .ok_or_else(|| Error::Integrity("extent is outside its piece".into()))?;
                h.update(slice);
                out.write_all(slice)?;
                Progress::add(&self.progress.bytes_read, *len);
            }
            if h.finalize()[..] != want[..] {
                let why = "restored content doesn't match its SHA-512";
                return Err(Error::Integrity(why.into()).into());
            }
        }
        // Read back from disk and checked again, then published with one rename.
        let t = std::time::UNIX_EPOCH + std::time::Duration::from_nanos(f.mtime_ns.max(0) as u64);
        tmp.publish(Some(&want), f.mode | 0o600, t, &f.attrs, overwrite)?;
        Ok(())
    }
}

fn safe_rel(rel: &str) -> Option<PathBuf> {
    let p = Path::new(rel);
    if rel.is_empty() || p.components().any(|c| !matches!(c, Component::Normal(_))) {
        return None;
    }
    Some(p.to_path_buf())
}
