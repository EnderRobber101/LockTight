//! What a backup could not read, and what that means for older copies.
//!
//! A folder that is not there, or that macOS does not let us read, says nothing about its files:
//! they were not deleted. So their last copy goes on in every new version, and what only an older
//! version or the backup of an earlier key has is never removed because of such a run.

use super::db::{About, FileRec, IndexDb, VersionRow};
use super::place::Own;
use super::*;
use crate::backend::ObjectInfo;

/// A place on this Mac that a run could not read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unread {
    /// Its path in the backup: `<folder name>/<path>`.
    pub path: String,
    /// Where it is on this Mac.
    pub place: String,
    pub why: String,
    /// When the copy in the backup was made that is kept for it. `None`: the backup has none, or
    /// may not have all of it.
    #[serde(default)]
    pub copy_from: Option<i64>,
}

impl Unread {
    pub(super) fn new(path: &str, place: &Path, why: impl std::fmt::Display) -> Unread {
        Unread {
            path: path.into(),
            place: place.to_string_lossy().into_owned(),
            why: why.to_string(),
            copy_from: None,
        }
    }

    pub fn is_gap(&self) -> bool {
        self.copy_from.is_none()
    }

    pub fn says(&self) -> String {
        match self.copy_from {
            Some(t) => format!(
                "couldn't read {} ({}); kept the copy from the last backup that has it ({})",
                self.place,
                self.why,
                key::local_date(t)
            ),
            None => format!("couldn't read {} ({}); left out", self.place, self.why),
        }
    }
}

pub(super) const NOT_THERE: &str = "it is not there";
pub(super) const EMPTY: &str = "it is empty, and it had files at the last backup";
const DAMAGED: &str = "its copy in the backup is damaged";

/// The backup made with an earlier key, which is still kept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OldBackup {
    /// Not known for a key that was replaced by an older version of LockTight.
    pub backup_id: Option<String>,
    /// Its versions with their dates, newest first.
    pub versions: Vec<(u64, i64)>,
    /// Files that are only in it, as far as this Mac knows.
    pub only_there: Option<u64>,
    /// How many of them were deleted on this Mac. They do not keep it from going.
    #[serde(default)]
    pub deleted: u64,
    /// Some of the files that are only in it, by their place on this Mac, the deleted ones last.
    pub examples: Vec<String>,
    /// Its version that is pinned.
    #[serde(default)]
    pub pinned: Option<u64>,
    /// Why it is kept.
    pub why: String,
}

/// Whether `path` is `at` or below it.
pub(super) fn under(path: &str, at: &str) -> bool {
    path.strip_prefix(at)
        .is_some_and(|r| r.is_empty() || r.starts_with('/') || at.ends_with('/'))
}

fn top(path: &str) -> &str {
    path.split('/').next().unwrap_or_default()
}

fn base_name(f: &Path) -> String {
    f.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "root".into())
}

/// Where the parts of a version came from. A version made by an older LockTight has no record of
/// that: then a folder's name must do, if only one folder has it.
struct Origin<'a> {
    about: Option<&'a About>,
    folders: &'a [PathBuf],
}

impl Origin<'_> {
    fn folder_of(&self, label: &str) -> Option<PathBuf> {
        if let Some(a) = self.about {
            return a.roots.get(label).map(PathBuf::from);
        }
        let mut same = self.folders.iter().filter(|f| base_name(f) == label);
        let only = same.next()?;
        same.next().is_none().then(|| only.clone())
    }

    /// The place on this Mac of `path` in the version. `None` if that is not certain.
    fn place(&self, path: &str) -> Option<String> {
        let label = top(path);
        let folder = self.folder_of(label)?;
        let folder = folder.to_string_lossy();
        Some(match path.strip_prefix(label) {
            Some("") | None => folder.into_owned(),
            Some(rest) => format!("{}{rest}", folder.trim_end_matches('/')),
        })
    }
}

/// What the newest version holds, by the files' places on this Mac.
struct Coverage {
    files: HashSet<String>,
    roots: Vec<String>,
    gaps: Vec<String>,
    excludes: Vec<String>,
}

impl Coverage {
    /// Whether a file that an earlier backup has at `place` is in the newest version, or was seen
    /// to be gone from this Mac.
    fn accounts_for(&self, place: &str) -> bool {
        if self.files.contains(place) {
            return true;
        }
        if self.gaps.iter().any(|g| under(place, g)) {
            return false;
        }
        self.roots.iter().any(|r| {
            under(place, r)
                && !place[r.len()..]
                    .split('/')
                    .any(|part| !part.is_empty() && is_excluded(&self.excludes, part))
        })
    }
}

/// A file of an earlier backup, with its place on this Mac if that is certain.
type OldFile = (FileRec, Option<String>);

/// Files carried over from an older version.
pub(super) struct Carried {
    pub rec: FileRec,
    pub place: PathBuf,
}

impl Backup {
    /// The name of each chosen folder in the backup. A folder keeps the name it had, whether or not
    /// the others are there.
    pub(super) fn labels(&self) -> Result<Vec<(String, PathBuf)>> {
        let mut known: Vec<(String, PathBuf)> = Vec::new();
        for v in self.db.versions()?.iter().rev() {
            for (l, f) in self.db.about(v.version)?.into_iter().flat_map(|a| a.roots) {
                known.push((l, PathBuf::from(f)));
            }
        }
        let folders = &self.state.folders;
        let mut taken: HashSet<String> = HashSet::new();
        let mut out: Vec<Option<String>> = Vec::with_capacity(folders.len());
        for f in folders {
            let had = known
                .iter()
                .find(|(l, k)| k == f && !taken.contains(l))
                .map(|(l, _)| l.clone());
            taken.extend(had.clone());
            out.push(had);
        }
        let mut named = Vec::with_capacity(folders.len());
        for (f, had) in folders.iter().zip(out) {
            let label = had.unwrap_or_else(|| {
                let base = base_name(f);
                let mut label = base.clone();
                let mut n = 2;
                while taken.contains(&label) {
                    label = format!("{base} ({n})");
                    n += 1;
                }
                taken.insert(label.clone());
                label
            });
            named.push((label, f.clone()));
        }
        Ok(named)
    }

    /// Whether an earlier backup has files in `folder`: then an empty folder is no proof that they
    /// were deleted. It may be where a disk or a server appears once it is connected. `unknown`:
    /// storage has versions that this Mac has no record of, and they may have some.
    pub(super) fn had_files(&self, label: &str, folder: &Path, unknown: bool) -> Result<bool> {
        let at = folder.to_string_lossy();
        for v in self.db.versions()?.iter().rev() {
            let about = self.db.about(v.version)?;
            let from = Origin {
                about: about.as_ref(),
                folders: &self.state.folders,
            };
            if from.folder_of(label).as_deref() == Some(folder)
                && (self.db.files(v.version)?.iter())
                    .any(|f| f.kind != "d" && under(&f.path, label))
            {
                return Ok(true);
            }
            // That version was made while the folder could not be read either, so look further back.
            let unread =
                (about.iter().flat_map(|a| &a.unread)).any(|u| u.is_gap() && under(&at, &u.place));
            if !unread {
                return Ok(false);
            }
        }
        if unknown {
            return Ok(true);
        }
        for r in &self.state.retired {
            let had = match self.old_db(r) {
                Ok(None) => false,
                Ok(Some(db)) => (Self::old_files(&db, r)?.iter())
                    .any(|(_, place)| place.as_ref().is_none_or(|p| under(p, &at))),
                Err(_) => true, // damaged: nobody knows
            };
            if had {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The last copy of everything at the unread places that is not in `have`. Notes in `unread`
    /// when it was made, and adds what those copies were missing themselves.
    pub(super) fn carry_over(
        &self,
        unread: &mut Vec<Unread>,
        have: &HashSet<String>,
    ) -> Result<Vec<Carried>> {
        let mut out: Vec<Carried> = Vec::new();
        if unread.is_empty() {
            return Ok(out);
        }
        let labels = self.labels()?;
        let mut have = have.clone();
        let mut missing_there: Vec<Unread> = Vec::new();
        let versions = self.db.versions()?;
        let mut open: Vec<&mut Unread> = unread.iter_mut().filter(|u| u.is_gap()).collect();
        for v in versions.iter().rev() {
            if open.is_empty() {
                break;
            }
            let about = self.db.about(v.version)?;
            let from = Origin {
                about: about.as_ref(),
                folders: &self.state.folders,
            };
            let files = self.db.files(v.version)?;
            let mut later = Vec::new();
            for u in open {
                let label = top(&u.path);
                let folder = labels.iter().find(|(l, _)| l == label).map(|(_, f)| f);
                if folder.is_none() || from.folder_of(label).as_ref() != folder {
                    later.push(u);
                    continue;
                }
                let gaps: Vec<&Unread> = (about.iter().flat_map(|a| &a.unread))
                    .filter(|g| g.is_gap())
                    .collect();
                // It was not read then either, and nothing was kept for it.
                if gaps.iter().any(|g| under(&u.path, &g.path)) {
                    later.push(u);
                    continue;
                }
                let there: Vec<&FileRec> =
                    files.iter().filter(|f| under(&f.path, &u.path)).collect();
                if there.is_empty() {
                    later.push(u);
                    continue;
                }
                let earlier = (about.iter().flat_map(|a| &a.unread))
                    .find(|e| under(&u.path, &e.path))
                    .and_then(|e| e.copy_from);
                u.copy_from = Some(earlier.unwrap_or(v.created_at));
                for g in gaps.iter().filter(|g| under(&g.path, &u.path)) {
                    missing_there.push((*g).clone());
                }
                for f in there {
                    let below = f.path[label.len()..].split('/');
                    let left_out = below
                        .filter(|p| !p.is_empty())
                        .any(|p| is_excluded(&self.state.excludes, p));
                    if left_out || !have.insert(f.path.clone()) {
                        continue;
                    }
                    let place = from.place(&f.path).unwrap_or_default();
                    out.push(Carried {
                        rec: f.clone(),
                        place: PathBuf::from(place),
                    });
                }
            }
            open = later;
        }
        for g in missing_there {
            if !unread.iter().any(|u| u.path == g.path) {
                unread.push(g);
            }
        }
        Ok(out)
    }

    /// Files in the new version whose data is damaged and that could not be written again.
    pub(super) fn note_damaged(unread: &mut Vec<Unread>, files: &[(String, PathBuf)]) {
        for (path, place) in files {
            unread.retain(|u| u.path != *path);
            unread.push(Unread::new(path, place, DAMAGED));
        }
    }

    // ---------------------------------------------------------------- older versions of this key

    /// The versions beyond `keep` that must stay, because the newest version lacks something that
    /// no kept one has.
    pub(super) fn needed_for_gaps(
        &self,
        versions: &[VersionRow],
        keep: &BTreeSet<u64>,
    ) -> Result<BTreeSet<u64>> {
        let mut out = BTreeSet::new();
        let Some(newest) = versions.last() else {
            return Ok(out);
        };
        let Some(about) = self.db.about(newest.version)? else {
            return Ok(out);
        };
        let gaps: Vec<&Unread> = about.unread.iter().filter(|u| u.is_gap()).collect();
        if gaps.is_empty() {
            return Ok(out);
        }
        let damaged: HashSet<i64> = self.damaged_pieces()?;
        let mut have: HashSet<String> = HashSet::new();
        for v in versions.iter().rev() {
            let about = self.db.about(v.version)?;
            let from = Origin {
                about: about.as_ref(),
                folders: &self.state.folders,
            };
            let mut only_here = false;
            for f in self.db.files(v.version)? {
                if f.kind == "d" || f.ext.iter().any(|e| damaged.contains(&e.0)) {
                    continue;
                }
                let place = from.place(&f.path);
                let wanted = match &place {
                    Some(p) => gaps.iter().any(|g| under(p, &g.place)),
                    // Its folder is not certain, so it may be one of those.
                    None => true,
                };
                let key = place.unwrap_or_else(|| format!("?{}", f.path));
                if wanted && have.insert(key) {
                    only_here = true;
                }
            }
            if only_here && !keep.contains(&v.version) {
                out.insert(v.version);
            }
        }
        Ok(out)
    }

    fn damaged_pieces(&self) -> Result<HashSet<i64>> {
        let bad: HashSet<String> = (self.db.blobs()?.into_values())
            .filter(|b| b.damaged)
            .map(|b| b.name)
            .collect();
        Ok((self.db.pieces()?.into_values())
            .filter(|p| p.segs.iter().any(|s| bad.contains(&s.0)))
            .map(|p| p.id)
            .collect())
    }

    // ------------------------------------------------------------- the backup of an earlier key

    /// This Mac's record of the backup of an earlier key, if there is one. `Err` if it is damaged.
    fn old_db(&self, r: &Retired) -> std::result::Result<Option<IndexDb>, String> {
        let Some(p) = r.index.as_ref().map(|n| self.dir.join(n)) else {
            return Ok(None);
        };
        if !p.is_file() {
            return Ok(None);
        }
        let db = IndexDb::open(&p).map_err(|e| e.to_string())?;
        match db.damage().map_err(|e| e.to_string())? {
            None => Ok(Some(db)),
            Some(why) => Err(why),
        }
    }

    /// Every file in this record of an earlier key's backup, with its place on this Mac if that is
    /// certain.
    fn old_files(db: &IndexDb, r: &Retired) -> Result<Vec<OldFile>> {
        let mut out = Vec::new();
        let mut had = HashSet::new();
        for v in db.versions()?.iter().rev() {
            let about = db.about(v.version)?;
            let from = Origin {
                about: about.as_ref(),
                folders: &r.folders,
            };
            for f in db.files(v.version)? {
                let place = from.place(&f.path);
                let key = place.clone().unwrap_or_else(|| format!("?{}", f.path));
                if f.kind != "d" && had.insert(key) {
                    out.push((f, place));
                }
            }
        }
        Ok(out)
    }

    fn coverage(&self) -> Result<Option<Coverage>> {
        let Some(v) = self.db.versions()?.pop() else {
            return Ok(None);
        };
        let about = self.db.about(v.version)?;
        let from = Origin {
            about: about.as_ref(),
            folders: &self.state.folders,
        };
        let Some(a) = &about else {
            return Ok(None); // made before LockTight kept a record of this
        };
        Ok(Some(Coverage {
            files: (self.db.files(v.version)?.iter())
                .filter(|f| f.kind != "d")
                .filter_map(|f| from.place(&f.path))
                .collect(),
            roots: a.roots.values().cloned().collect(),
            gaps: (a.unread.iter().filter(|u| u.is_gap()))
                .map(|u| u.place.clone())
                .collect(),
            excludes: self.state.excludes.clone(),
        }))
    }

    /// What only the backup of an earlier key has, and whether it is still needed.
    fn look_at(&self, r: &Retired, now: Option<&Coverage>) -> Result<(OldBackup, bool)> {
        let mut old = OldBackup {
            backup_id: r.backup_id.clone(),
            versions: Vec::new(),
            only_there: None,
            deleted: 0,
            examples: vec![],
            pinned: r.pinned,
            why: String::new(),
        };
        let db = match self.old_db(r) {
            Ok(db) => db,
            Err(e) => {
                tracing::warn!("the record of an earlier backup is damaged: {e}");
                old.why = "this Mac's list of its files is damaged, so LockTight cannot tell \
                           whether the new backup has all of them"
                    .into();
                return Ok((old, true));
            }
        };
        let mut files = None;
        if let Some(db) = &db {
            old.versions = (db.versions()?.iter().rev())
                .map(|v| (v.version, v.created_at))
                .collect();
            files = Some(Self::old_files(db, r)?);
        }
        let Some(now) = now else {
            old.only_there = files.as_ref().map(|f| f.len() as u64);
            old.why = "no backup has been made with the new key yet".into();
            return Ok((old, true));
        };
        old.why = "the new backup has every file of it".into();
        match files {
            Some(files) => {
                let (mut left, mut deleted) = (Vec::new(), Vec::new());
                for (f, place) in files {
                    match place {
                        Some(p) if now.files.contains(&p) => {}
                        Some(p) if now.accounts_for(&p) => deleted.push(p),
                        p => left.push(p.unwrap_or(f.path)),
                    }
                }
                old.only_there = Some((left.len() + deleted.len()) as u64);
                old.deleted = deleted.len() as u64;
                old.examples = left.iter().chain(&deleted).take(5).cloned().collect();
                if !deleted.is_empty() {
                    old.why.push_str(" that is still on this Mac");
                }
                if !left.is_empty() {
                    let files = match left.len() {
                        1 => "1 file is only in it: its folder".into(),
                        n => format!("{n} files are only in it: their folder"),
                    };
                    old.why = format!("{files} could not be read, or it is not backed up any more");
                    return Ok((old, true));
                }
            }
            // Its record is gone, so everything must have been read.
            None if !now.gaps.is_empty() => {
                old.why = format!(
                    "this Mac has no list of its files, and {} could not be read",
                    now.gaps.join(", ")
                );
                return Ok((old, true));
            }
            None => {}
        }
        if let Some(v) = r.pinned {
            old.why = format!("it has version {v}, which you pinned");
        }
        Ok((old, r.pinned.is_some()))
    }

    /// The newest version as storage has it now: its settings, its index and every blob it uses.
    async fn check_newest(&self, index: &[u8]) -> Result<()> {
        let Some(v) = self.db.versions()?.pop() else {
            return Err(Error::NotFound("no version is there".into()));
        };
        let listing = self.list_known(&self.params.retry).await?;
        let mut there: HashMap<&str, Vec<&ObjectInfo>> = HashMap::new();
        for o in &listing {
            there.entry(o.name.as_str()).or_default().push(o);
        }
        let gone = |what: &str| Error::NotFound(format!("{what} is not there"));
        let settings = settings_name(&self.state.public);
        let mut ok = false;
        for o in there.get(settings.as_str()).into_iter().flatten() {
            if let Ok(data) = self.read_if_good(o).await? {
                let sum = hex::encode(sha512(&data));
                ok |= self.state.settings_sums.contains(&sum);
            }
        }
        if !ok {
            return Err(gone("the new backup's settings file"));
        }
        let mut ok = false;
        for o in there.get(v.object_name.as_str()).into_iter().flatten() {
            ok |= o.size == index.len() as u64
                && (self.read_if_good(o).await?).is_ok_and(|data| data[..] == *index);
        }
        if !ok {
            return Err(gone("the new backup's list of files"));
        }
        let used: HashSet<i64> = (self.db.files(v.version)?.iter())
            .flat_map(|f| f.ext.iter().map(|e| e.0))
            .collect();
        let blobs = self.db.blobs()?;
        for pc in self.db.pieces()?.values().filter(|p| used.contains(&p.id)) {
            for (name, _, _) in &pc.segs {
                let whole = blobs.get(name).is_some_and(|b| {
                    (there.get(name.as_str()).into_iter().flatten())
                        .any(|o| o.id == b.object_id && o.size == self.state.blob_size)
                });
                if !whole {
                    return Err(gone("a part of the new backup"));
                }
            }
        }
        Ok(())
    }

    /// After a new key: move the earlier key's backup to the trash once the newest version has
    /// every file of it that is still on this Mac. Until then it stays as it is, and `rep` and the
    /// status say why.
    pub(super) async fn retire_old_keys(
        &mut self,
        index: &[u8],
        rep: &mut RunReport,
    ) -> Result<()> {
        if self.state.retired.is_empty() {
            return Ok(());
        }
        let now = self.coverage()?;
        let mut looked = Vec::new();
        for r in &self.state.retired {
            looked.push(self.look_at(r, now.as_ref())?);
        }
        if looked.iter().any(|(_, needed)| !needed)
            && let Err(e) = self.check_newest(index).await
        {
            for (old, needed) in looked.iter_mut().filter(|(_, needed)| !needed) {
                old.why = format!("the new backup could not be checked ({e})");
                *needed = true;
            }
        }
        let go: HashSet<String> = (self.state.retired.iter().zip(&looked))
            .filter(|(_, (_, needed))| !needed)
            .map(|(r, _)| r.settings_name.clone())
            .collect();
        for (r, (old, needed)) in self.state.retired.iter_mut().zip(looked) {
            r.kept = needed.then_some(old);
        }
        let failed = self.trash_old(&go, rep).await?;
        if failed > 0 {
            rep.warnings.push(format!(
                "{failed} file(s) of the backup made with the earlier key could not be moved to \
                 the trash; will retry next run"
            ));
        }
        rep.old_backups = self.old_backups();
        Ok(())
    }

    /// The backups made with earlier keys that are still kept.
    pub fn old_backups(&self) -> Vec<OldBackup> {
        (self.state.retired.iter())
            .map(|r| {
                r.kept.clone().unwrap_or_else(|| OldBackup {
                    backup_id: r.backup_id.clone(),
                    versions: r.versions.iter().rev().map(|v| (*v, 0)).collect(),
                    only_there: None,
                    deleted: 0,
                    examples: vec![],
                    pinned: r.pinned,
                    why: "the next backup decides whether it is still needed".into(),
                })
            })
            .collect()
    }

    /// The same, looked up now: what a person gives up with [`Backup::delete_old_backups`].
    pub fn old_backups_now(&self) -> Result<Vec<OldBackup>> {
        let now = self.coverage()?;
        (self.state.retired.iter())
            .map(|r| Ok(self.look_at(r, now.as_ref())?.0))
            .collect()
    }

    /// Move the backups of all earlier keys to the trash, whatever only they have. For a person who
    /// has seen [`Backup::old_backups_now`] and wants that.
    pub async fn delete_old_backups(&mut self) -> Result<RunReport> {
        let _lock = self.lock()?;
        self.open_place(&self.params.retry.clone()).await?;
        let all = (self.state.retired.iter())
            .map(|r| r.settings_name.clone())
            .collect();
        let mut rep = RunReport::default();
        let r = self.trash_old(&all, &mut rep).await;
        self.save()?;
        match r? {
            0 => Ok(rep),
            n => Err(Error::Backend(format!(
                "{n} file(s) of the old backup could not be moved to the trash. Try again: what \
                 was moved stays moved"
            ))),
        }
    }

    /// Move everything of these earlier keys (by the name of their settings) to the trash and
    /// forget the keys whose part is gone. Returns how many files could not be moved.
    async fn trash_old(&mut self, go: &HashSet<String>, rep: &mut RunReport) -> Result<u64> {
        if go.is_empty() {
            return Ok(0);
        }
        let gens = self.generations()?;
        let others = self.settings_of_others();
        let mut unfinished: HashSet<String> = HashSet::new();
        let mut failed = 0;
        let mut ours: Vec<(Own, usize, ObjectInfo)> = Vec::new();
        for o in self.list().await? {
            match self.own(&gens, &others, &o).await {
                Ok(Some((g, what))) if !gens[g].current && go.contains(&gens[g].settings_name) => {
                    ours.push((what, g, o));
                }
                Ok(_) => {}
                // The new backup is complete all the same.
                Err(e) => {
                    rep.warnings
                        .push(format!("couldn't check an old backup file ({e})"));
                    unfinished.extend(go.iter().cloned());
                    failed += 1;
                }
            }
        }
        ours.sort_by_key(|(what, _, _)| *what);
        for (_, g, o) in ours {
            if self.delete_quietly(&o.id, true, rep).await {
                rep.old_files_trashed += 1;
            } else {
                unfinished.insert(gens[g].settings_name.clone());
                failed += 1;
            }
        }
        let gone =
            |r: &Retired| go.contains(&r.settings_name) && !unfinished.contains(&r.settings_name);
        let records: Vec<PathBuf> = (self.state.retired.iter().filter(|r| gone(r)))
            .filter_map(|r| r.index.as_ref().map(|n| self.dir.join(n)))
            .collect();
        self.state.retired.retain(|r| !gone(r));
        for r in &mut self.state.retired {
            if go.contains(&r.settings_name) {
                r.versions.clear(); // some of them are gone now
            }
        }
        // The keys first: a record that is left over does no harm, a missing one would.
        self.save()?;
        for p in records {
            crate::checked_db::remove(&p);
        }
        Ok(failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_below_a_folder() {
        assert!(under("Docs/a", "Docs") && under("Docs", "Docs") && under("/a", "/"));
        assert!(!under("Docs (2)/a", "Docs") && !under("Do", "Docs"));
    }

    #[test]
    fn what_the_newest_version_accounts_for() {
        let c = Coverage {
            files: HashSet::from(["/u/Docs/a".into()]),
            roots: vec!["/u/Docs".into()],
            gaps: vec!["/u/Docs/shut".into()],
            excludes: vec!["*.tmp".into(), "cache".into()],
        };
        assert!(c.accounts_for("/u/Docs/a"));
        assert!(c.accounts_for("/u/Docs/deleted by the person"));
        assert!(!c.accounts_for("/u/Docs/shut/b"));
        assert!(!c.accounts_for("/u/Docs/x.tmp") && !c.accounts_for("/u/Docs/cache/x"));
        assert!(!c.accounts_for("/u/Other/a") && !c.accounts_for("/u/Docs2/a"));
    }
}
