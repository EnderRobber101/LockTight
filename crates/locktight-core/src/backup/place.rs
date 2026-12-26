//! A backup and the place where it is kept: its settings are made there once and never put over
//! others, its own files are told from all others, and it can be pointed at a folder that was
//! moved, started again in an empty one, or deleted.

use super::target::{self, DirId};
use super::*;

/// The part of a backup that was made with one key. The files of an earlier key stay until a
/// backup under the new one has everything.
pub(super) struct Generation {
    backup_id: Option<String>,
    pub current: bool,
    names: Names,
    pub settings_name: String,
    pub(super) settings_sums: Vec<String>,
    /// The versions this Mac knows of.
    versions: Vec<u64>,
}

/// What an object is to a backup, in the order in which a delete takes them: the settings last,
/// so a half-finished delete still looks like this backup.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Own {
    Version(u64),
    Data,
    Settings,
}

/// A delete that was begun, until every file is accounted for.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Deleting {
    pub started_at: i64,
    /// The folder it was begun in, by its inode (a disk can get another device number).
    pub folder: Option<u64>,
    pub parts: Vec<DeletingPart>,
}

/// The same for the files of one key.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DeletingPart {
    pub settings_name: String,
    /// Not in the trash yet, by object id: size, and the version it holds.
    pub left: BTreeMap<String, (u64, Option<u64>)>,
    pub files: u64,
    pub bytes: u64,
    pub versions: BTreeSet<u64>,
}

impl DeletingPart {
    fn moved(&mut self, id: &str) {
        if let Some((size, version)) = self.left.remove(id) {
            self.files += 1;
            self.bytes += size;
            self.versions.extend(version);
        }
    }
}

/// What a delete moved to the trash, for one key of the backup.
#[derive(Clone, Debug, Serialize)]
pub struct DeletedGeneration {
    /// Not known for a key that was replaced by an older version of LockTight.
    pub backup_id: Option<String>,
    /// The key in use now, not one from before a new key was made.
    pub current: bool,
    pub files: u64,
    pub bytes: u64,
    pub versions: Vec<u64>,
}

/// Where a backup is kept from now on ([`Backup::set_target`], [`Backup::start_again`]).
#[derive(Clone, Debug, Serialize)]
pub struct TargetReport {
    pub set: String,
    pub target: String,
    pub started_again: bool,
    /// The versions that are in that place, newest first.
    pub versions: Vec<u64>,
    /// Versions this Mac has made that are not there.
    pub versions_missing: Vec<u64>,
}

const HOW_TO_GO_ON: &str = "If the folder was moved, say where it is now with `locktight backup \
     set-target <folder>`. To begin a new backup in an empty place, add --start-again. Nothing was \
     made or changed";

/// The app and the command line call it by different names.
pub(super) const FORGET: &str =
    "Forget (`locktight backup forget`, or Stop Backing Up This Mac in the app)";

impl Backup {
    // ------------------------------------------------------------------------------- settings

    /// Put the settings of `state` into the backup's place, beside whatever is there, and read
    /// them back. Records their checksum in `state` and returns the object's id. Leaves nothing
    /// behind if it fails. Refuses if other contents have the name, unless `beside_others`.
    pub(super) async fn create_settings(
        &self,
        state: &mut BackupState,
        beside_others: bool,
    ) -> Result<String> {
        let name = settings_name(&state.public);
        let data = bytes::Bytes::from(seal_settings(&state.public, &remote_settings(state))?);
        let made = retry(&self.params.retry, "upload backup settings", || {
            self.backend
                .create_named(ObjectKind::VaultConfig, &name, data.clone())
        })
        .await;
        let id = match made {
            Ok(id) => id,
            Err(e) => {
                // It may have arrived all the same.
                let _ = self.only_copy(state, &data, None, beside_others).await;
                return Err(e);
            }
        };
        let checked = async {
            if self.read_small(&id, data.len() as u64).await? != data {
                return Err(Error::Integrity(
                    "the backup's settings did not arrive as they were sent. Try again".into(),
                ));
            }
            self.only_copy(state, &data, Some(&id), beside_others).await
        }
        .await;
        if let Err(e) = checked {
            self.take_back(&id).await;
            return Err(e);
        }
        state.settings_sums.push(hex::encode(sha512(&data)));
        Ok(id)
    }

    /// Remove other copies of `data` (a lost answer makes an upload start over). Other contents
    /// under the same name are another backup's: refused, unless `beside_others`.
    async fn only_copy(
        &self,
        state: &BackupState,
        data: &[u8],
        keep: Option<&str>,
        beside_others: bool,
    ) -> Result<()> {
        let name = settings_name(&state.public);
        for o in self.list().await? {
            if o.name != name || Some(o.id.as_str()) == keep {
                continue;
            }
            let same = o.size == data.len() as u64
                && (self.read_if_good(&o).await?).is_ok_and(|there| there == data);
            if same {
                self.take_back(&o.id).await;
            } else if !beside_others {
                return Err(taken(&state.backup_id));
            }
        }
        Ok(())
    }

    /// Remove an object that this Mac has just made, as far as that is possible.
    pub(super) async fn take_back(&self, id: &str) {
        let r = retry(&self.params.retry, "remove unused settings", || {
            self.backend.delete(id)
        });
        if let Err(e) = r.await {
            tracing::warn!("could not remove unused backup settings: {e}");
        }
    }

    pub(super) async fn list(&self) -> Result<Vec<ObjectInfo>> {
        retry(&self.params.retry, "list the backup folder", || {
            self.backend.list()
        })
        .await
    }

    /// The files in the backup's place. A list that lacks something that this Mac has put there is
    /// asked for again: a file that was just made can be missing from it at first.
    pub(super) async fn list_known(&self, policy: &RetryPolicy) -> Result<Vec<ObjectInfo>> {
        let versions = self.db.versions()?.into_iter().map(|v| v.object_name);
        let blobs = self.db.blobs()?.into_values();
        let known: Vec<String> = [settings_name(&self.state.public)]
            .into_iter()
            .chain(versions)
            .chain(blobs.filter(|b| !b.damaged).map(|b| b.name))
            .collect();
        list_whole(&self.backend, policy, |l| {
            let there: HashSet<&str> = l.iter().map(|o| o.name.as_str()).collect();
            known.iter().all(|n| there.contains(n.as_str()))
        })
        .await
    }

    /// All of a small object. See [`crate::backend::read_if_good`].
    pub(super) async fn read_if_good(
        &self,
        o: &ObjectInfo,
    ) -> Result<std::result::Result<bytes::Bytes, Error>> {
        let what = "read a small backup file";
        read_if_good(&self.backend, &self.params.retry, what, &o.id, (0, o.size)).await
    }

    pub(super) async fn read_small(&self, id: &str, size: u64) -> Result<bytes::Bytes> {
        retry(&self.params.retry, "read a small backup file", || {
            self.backend.read_range(id, 0, size)
        })
        .await
    }

    // ----------------------------------------------------------------------------- own objects

    /// The current key's part first, then those of earlier keys.
    pub(super) fn generations(&self) -> Result<Vec<Generation>> {
        let names = |k: &[u8]| -> Result<Names> {
            let k: [u8; 32] = k
                .try_into()
                .map_err(|_| Error::Integrity("bad names key".into()))?;
            Ok(Names::new(&SecretKey32::from_bytes(&k)))
        };
        let s = &self.state;
        let mut out = vec![Generation {
            backup_id: Some(s.backup_id.clone()),
            current: true,
            names: names(&s.names_key)?,
            settings_name: settings_name(&s.public),
            settings_sums: s.settings_sums.clone(),
            versions: self.db.versions()?.iter().map(|v| v.version).collect(),
        }];
        for r in &s.retired {
            out.push(Generation {
                backup_id: r.backup_id.clone(),
                current: false,
                names: names(&r.names_key)?,
                settings_name: r.settings_name.clone(),
                settings_sums: r.settings_sums.clone(),
                versions: r.versions.clone(),
            });
        }
        Ok(out)
    }

    /// Whether these are settings that this Mac wrote for `g`. Their name comes from the key
    /// alone, which another backup may use too, so only their contents prove it.
    pub(super) async fn wrote(&self, g: &Generation, o: &ObjectInfo) -> Result<bool> {
        if o.name != g.settings_name || o.size != SMALL_OBJECT_SIZE || g.settings_sums.is_empty() {
            return Ok(false);
        }
        let there = self.read_if_good(o).await?;
        Ok(there.is_ok_and(|data| g.settings_sums.contains(&hex::encode(sha512(&data)))))
    }

    /// Settings of the other backups on this Mac that are kept in the same place.
    pub(super) fn settings_of_others(&self) -> HashSet<String> {
        let mut out = HashSet::new();
        let Some(all) = self.dir.parent() else {
            return out;
        };
        let here = target::folder(&self.state.target).and_then(|f| DirId::of(&f));
        for e in std::fs::read_dir(all).into_iter().flatten().flatten() {
            if Some(e.file_name().as_os_str()) == self.dir.file_name() {
                continue;
            }
            let Ok((other, _)) = read_state(&e.path()) else {
                continue;
            };
            let same_place = other.target == self.state.target
                || here.is_some()
                    && target::folder(&other.target).and_then(|f| DirId::of(&f)) == here;
            if same_place {
                out.insert(settings_name(&other.public));
                out.extend(other.retired.into_iter().map(|r| r.settings_name));
            }
        }
        out
    }

    /// Which key's part of this backup `o` belongs to, and as what. `None` without proof.
    pub(super) async fn own(
        &self,
        gens: &[Generation],
        others: &HashSet<String>,
        o: &ObjectInfo,
    ) -> Result<Option<(usize, Own)>> {
        for (i, g) in gens.iter().enumerate() {
            // Only this Mac and the holder of the key file can make names that decode.
            match g.names.decode(&o.name) {
                Some(ObjectName::Snapshot(n)) => return Ok(Some((i, Own::Version(n)))),
                Some(_) => return Ok(Some((i, Own::Data))),
                None => {}
            }
            if o.name == g.settings_name {
                // An older version of LockTight did not note what it wrote. Then the name must
                // do, unless another backup here has the same key.
                let old = g.settings_sums.is_empty() && !others.contains(&o.name);
                return Ok((old || self.wrote(g, o).await?).then_some((i, Own::Settings)));
            }
        }
        Ok(None)
    }

    /// Whether anything in the listing is proven to be this backup's.
    async fn holds(&self, gens: &[Generation], listing: &[ObjectInfo]) -> Result<bool> {
        let named = |o: &ObjectInfo| gens.iter().any(|g| g.names.decode(&o.name).is_some());
        if listing.iter().any(named) {
            return Ok(true);
        }
        for o in listing {
            for g in gens {
                if self.wrote(g, o).await? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    // ------------------------------------------------------------------------------- the place

    /// Whether this backup has files somewhere already: then it goes on where they are.
    pub(super) fn returning(&self) -> Result<bool> {
        Ok(self.state.last_success_at.is_some() || !self.db.versions()?.is_empty())
    }

    fn refuse_relative(&self) -> Result<()> {
        if target::is_relative(&self.state.target) {
            return Err(Error::Invalid(format!(
                "this backup's place is on record as '{}', which means another folder each time \
                 LockTight is started from elsewhere. Say which folder it is with `locktight \
                 backup set-target <folder>`. Nothing was made or changed",
                self.state.target.display()
            )));
        }
        Ok(())
    }

    fn refuse_half_deleted(&self) -> Result<()> {
        if self.state.deleting.is_some() {
            return Err(Error::Invalid(format!(
                "deleting this backup was begun and is not finished. Delete it again to finish, \
                 or use {FORGET}"
            )));
        }
        Ok(())
    }

    /// List the backup's place before anything is written there. The folder is made only for a
    /// backup that has no files yet: a missing one, or one without this backup's files, is a disk
    /// that is not connected, a folder that was moved or another Google account.
    pub(super) async fn open_place(&mut self, policy: &RetryPolicy) -> Result<Vec<ObjectInfo>> {
        self.refuse_half_deleted()?;
        self.refuse_relative()?;
        let returning = self.returning()?;
        if !returning {
            retry(policy, "open the backup folder", || self.backend.prepare()).await?;
        } else if target::folder(&self.state.target).is_some_and(|f| !f.is_dir()) {
            return Err(self.lost());
        }
        let listing = self.list_known(policy).await?;
        if returning {
            let lost = !self.holds(&self.generations()?, &listing).await?;
            if self.state.target == BackendSpec::Drive && self.state.target_lost != lost {
                self.state.target_lost = lost;
                self.save()?;
            }
            if lost {
                return Err(self.lost());
            }
        }
        Ok(listing)
    }

    fn lost(&self) -> Error {
        Error::NotFound(match target::folder(&self.state.target) {
            Some(f) if !f.is_dir() => format!(
                "the backup's folder {} is not there. If it is on a disk or a server, connect that \
                 and try again. {HOW_TO_GO_ON}",
                f.display()
            ),
            Some(f) => format!(
                "{} holds none of this backup's files. If they are on a disk or a server, connect \
                 that and try again. {HOW_TO_GO_ON}",
                f.display()
            ),
            None => "this Google Drive holds none of the backup's files. Check that LockTight is \
                     signed in to the Google account that has them. To begin a new backup in this \
                     one, use `locktight backup set-target drive --start-again`. Nothing was made \
                     or changed"
                .into(),
        })
    }

    /// What keeps this backup from running where it is, as far as a look at the folder tells:
    /// "relative", "missing" or "empty". For Google Drive, what the last run found.
    pub(super) fn target_problem(&self) -> Result<Option<&'static str>> {
        if target::is_relative(&self.state.target) {
            return Ok(Some("relative"));
        }
        let Some(folder) = target::folder(&self.state.target) else {
            return Ok(self.state.target_lost.then_some("empty"));
        };
        if !self.returning()? {
            return Ok(None);
        }
        if !folder.is_dir() {
            return Ok(Some("missing"));
        }
        let Ok(entries) = std::fs::read_dir(&folder) else {
            return Ok(None); // the run says why
        };
        let gens = self.generations()?;
        let mut settings = Vec::new();
        for e in entries.flatten() {
            let id = e.file_name().to_string_lossy().into_owned();
            let name = id.split('~').next().unwrap_or_default();
            for g in &gens {
                if g.names.decode(name).is_some() {
                    return Ok(None);
                }
                if name == g.settings_name {
                    settings.push((g, e.path()));
                }
            }
        }
        let written = |(g, p): &(&Generation, PathBuf)| {
            std::fs::read(p).is_ok_and(|b| g.settings_sums.contains(&hex::encode(sha512(&b))))
        };
        Ok((!settings.iter().any(written)).then_some("empty"))
    }

    /// Point the backup at the place where its files are now. `self` was opened with that place's
    /// storage. Nothing is written there.
    pub async fn set_target(&mut self, target: &BackendSpec) -> Result<TargetReport> {
        let _lock = self.lock()?;
        let target = target::resolve(target)?;
        target::refuse_inside(&target, &self.state.folders)?;
        let listing = self.list_known(&self.params.retry).await?;
        if !self.holds(&self.generations()?, &listing).await? {
            return Err(Error::NotFound(format!(
                "{} holds none of this backup's files. {} Nothing was changed",
                self.backend.describe(),
                match target {
                    BackendSpec::Local { .. } =>
                        "Choose the folder that has the backup's LockTight folder in it.",
                    BackendSpec::Drive =>
                        "Check that LockTight is signed in to the Google account that has them.",
                }
            )));
        }
        let names = self.names();
        let there: BTreeSet<u64> = listing
            .iter()
            .filter_map(|o| match names.decode(&o.name) {
                Some(ObjectName::Snapshot(n)) => Some(n),
                _ => None,
            })
            .collect();
        let known = self.db.versions()?;
        let missing: Vec<u64> = (known.iter().rev())
            .map(|v| v.version)
            .filter(|v| !there.contains(v))
            .collect();
        let mut ids: HashMap<&str, &str> = HashMap::new();
        let recorded: HashSet<String> = (self.db.blobs()?.into_values())
            .map(|b| b.object_id)
            .collect();
        for o in &listing {
            // Where there are several copies, the one on record is known to be good.
            if recorded.contains(&o.id) || !ids.contains_key(o.name.as_str()) {
                ids.insert(&o.name, &o.id);
            }
        }
        // On record before the index forgets a version: no number is used twice.
        let last = known.last().map_or(0, |v| v.version);
        self.state.version_floor = self.state.version_floor.max(last);
        self.save()?;
        self.db.set_object_ids(&ids)?;
        // One that is not here must not count as kept: a run would remove another for it. Nor are
        // its blobs damaged: they are somewhere else. A delete still has to account for it.
        if self.state.deleting.is_none() {
            for v in &missing {
                self.db.drop_version(*v)?;
            }
            let kept = self.db.versions()?.iter().map(|v| v.version).collect();
            let needed = self.forget_unused_pieces(&kept)?;
            for name in self.db.blobs()?.into_keys() {
                if !needed.contains(&name) && !ids.contains_key(name.as_str()) {
                    self.db.delete_blob(&name)?;
                }
            }
            self.db.prune_runs()?;
            self.state.pinned = self.pinned_now().filter(|v| there.contains(v));
        }
        self.state.target = target;
        self.state.target_lost = false;
        self.save()?;
        self.settle();
        Ok(TargetReport {
            set: self.state.set.clone(),
            target: self.state.target.display(),
            started_again: false,
            versions_missing: missing,
            versions: there.into_iter().rev().collect(),
        })
    }

    /// Begin a new backup with the same key and folders in a place that has none of this one's
    /// files. What is in the old place stays there. `self` was opened with the new storage.
    pub async fn start_again(&mut self, target: &BackendSpec) -> Result<TargetReport> {
        let _lock = self.lock()?;
        self.refuse_half_deleted()?;
        let target = target::resolve(target)?;
        target::refuse_inside(&target, &self.state.folders)?;
        let gens = self.generations()?;
        let of_this_key = |o: &ObjectInfo| {
            (gens.iter()).any(|g| o.name == g.settings_name || g.names.decode(&o.name).is_some())
        };
        let there = list_if_any(&self.backend, &self.params.retry).await?;
        if there.iter().any(of_this_key) {
            return Err(Error::Exists(format!(
                "{} already holds files of a backup with this key. To go on with it, use \
                 `locktight backup set-target` without --start-again. To begin a new backup, \
                 choose an empty folder. Nothing was changed",
                self.backend.describe()
            )));
        }
        retry(&self.params.retry, "open the backup folder", || {
            self.backend.prepare()
        })
        .await?;
        let mut state = self.state.clone();
        let made = self.create_settings(&mut state, false).await?;
        // Version numbers go on, so that no two backups with this key have the same one.
        let last = self.db.versions()?.last().map_or(0, |v| v.version);
        state.version_floor = state.version_floor.max(last);
        state.record = new_record();
        state.lists.clear();
        state.target = target;
        state.target_lost = false;
        state.retired.clear();
        state.pinned = None;
        state.last_run = None;
        state.last_success_at = None;
        if let Err(e) = self.replace_state(state) {
            self.take_back(&made).await;
            return Err(e);
        }
        self.db.begin(&self.state.record)?;
        self.settle();
        Ok(TargetReport {
            set: self.state.set.clone(),
            target: self.state.target.display(),
            started_again: true,
            versions: vec![],
            versions_missing: vec![],
        })
    }

    // -------------------------------------------------------------------------------- deleting

    /// Move every file of this backup in its place to the trash (Google Drive keeps trashed files
    /// 30 days), those of earlier keys included, then remove this Mac's record of it. Only files
    /// proven to be this backup's are touched. Vaults, other backups and anything else in the
    /// folder stay. What was moved is on record until all is accounted for, so a delete that
    /// breaks off can be run again; until then the backup does not run.
    pub async fn delete_remote(mut self, home: &Home) -> Result<DeleteReport> {
        let lock = self.lock()?;
        let rep = self.delete_own().await?;
        let set = self
            .dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        drop(lock);
        drop(self);
        Backup::forget(home, &set)?;
        Ok(rep)
    }

    async fn delete_own(&mut self) -> Result<DeleteReport> {
        let p = self.progress.clone();
        p.reset();
        p.set_phase("listing");
        self.refuse_relative()?;
        let folder = target::folder(&self.state.target);
        let here = || folder.as_deref().and_then(DirId::of);
        let at_first = here();
        if folder.is_some() && at_first.is_none() {
            return Err(self.not_here());
        }
        let listing = self.list_known(&self.params.retry).await?;
        let gens = self.generations()?;
        let others = self.settings_of_others();
        let mut ours: Vec<(Own, usize, &ObjectInfo)> = Vec::new();
        let mut notes = Vec::new();
        for o in &listing {
            if let Some((g, what)) = self.own(&gens, &others, o).await? {
                ours.push((what, g, o));
            } else if gens.iter().any(|g| g.settings_name == o.name) {
                let note = format!(
                    "{} has the name of this backup's settings, but this Mac did not write it. It \
                     was left where it is",
                    o.name
                );
                // There are usually two copies.
                if !notes.contains(&note) {
                    notes.push(note);
                }
            }
        }
        // Without one file of its own, the place proves nothing, unless this delete emptied it.
        let begun = self.state.deleting.take();
        let ino = at_first.map(|d| d.ino);
        let emptied = begun.as_ref().is_some_and(|d| {
            (ino.is_some() && d.folder == ino) || d.parts.iter().all(|p| p.left.is_empty())
        });
        if ours.is_empty() && !emptied {
            self.state.deleting = begun;
            return Err(self.not_here());
        }
        let mut parts: Vec<DeletingPart> = gens
            .iter()
            .map(|g| {
                (begun.iter().flat_map(|d| &d.parts))
                    .find(|p| p.settings_name == g.settings_name)
                    .cloned()
                    .unwrap_or_else(|| DeletingPart {
                        settings_name: g.settings_name.clone(),
                        ..Default::default()
                    })
            })
            .collect();
        for (i, part) in parts.iter_mut().enumerate() {
            // Moved by an earlier try that was cut off before it could note that.
            let still: HashSet<&str> = (ours.iter())
                .filter(|(_, g, _)| *g == i)
                .map(|(_, _, o)| o.id.as_str())
                .collect();
            let gone: Vec<String> = (part.left.keys())
                .filter(|id| !still.contains(id.as_str()))
                .cloned()
                .collect();
            for id in gone {
                part.moved(&id);
            }
        }
        for (what, g, o) in &ours {
            let version = match what {
                Own::Version(n) => Some(*n),
                _ => None,
            };
            parts[*g].left.insert(o.id.clone(), (o.size, version));
        }
        self.state.deleting = Some(Deleting {
            started_at: begun.map_or_else(now_unix, |d| d.started_at),
            folder: ino,
            parts,
        });
        self.save()?;

        ours.sort_by_key(|(what, _, _)| *what);
        p.set_phase("moving to the trash");
        let mut failed = 0;
        let mut noted = false;
        for (what, g, o) in ours {
            if what == Own::Settings {
                if failed > 0 {
                    break;
                }
                if !noted {
                    self.save()?;
                    noted = true;
                }
            }
            let moved = retry(
                &self.params.retry,
                "move a backup file to the trash",
                || self.backend.trash(&o.id),
            )
            .await;
            // A folder that went away in the meantime says nothing about the file.
            if here() != at_first {
                self.save()?;
                return Err(self.not_here());
            }
            match moved {
                Ok(()) => {
                    if let Some(d) = &mut self.state.deleting {
                        d.parts[g].moved(&o.id);
                    }
                }
                // Every other file would fail in the same way.
                Err(e) if e.is_out_of_reach() => {
                    self.save()?;
                    return Err(e);
                }
                Err(_) => failed += 1,
            }
        }
        self.save()?;
        let parts = (self.state.deleting.as_ref()).map_or_else(Vec::new, |d| d.parts.clone());
        let files = parts.iter().map(|p| p.files).sum::<u64>();
        if failed > 0 {
            let left = parts.iter().map(|p| p.left.len() as u64).sum::<u64>();
            return Err(Error::Backend(format!(
                "{left} of the backup's {} files could not be moved to the trash. This Mac still \
                 knows the backup, so run the delete again",
                left + files
            )));
        }
        let missing: BTreeSet<u64> = (gens.iter().zip(&parts))
            .flat_map(|(g, p)| g.versions.iter().filter(|v| !p.versions.contains(v)))
            .copied()
            .collect();
        if !missing.is_empty() {
            let list: Vec<String> = missing.iter().map(u64::to_string).collect();
            return Err(Error::NotFound(format!(
                "{files} files were moved to the trash, but version {} of the backup was not in \
                 this place. If it is in another folder, name that with `locktight backup \
                 set-target <folder>` and delete again. If it is gone, use {FORGET}",
                list.join(", ")
            )));
        }
        Ok(DeleteReport {
            files,
            bytes: parts.iter().map(|p| p.bytes).sum(),
            failed: 0,
            generations: gens
                .into_iter()
                .zip(parts)
                .map(|(g, p)| DeletedGeneration {
                    backup_id: g.backup_id,
                    current: g.current,
                    files: p.files,
                    bytes: p.bytes,
                    versions: p.versions.into_iter().rev().collect(),
                })
                .collect(),
            notes,
        })
    }

    fn not_here(&self) -> Error {
        Error::NotFound(match target::folder(&self.state.target) {
            Some(f) => format!(
                "the backup's files are not in {}, so they were not deleted. Reconnect the disk or \
                 server that has them and delete again. To remove only this Mac's record of the \
                 backup, use {FORGET}",
                f.display()
            ),
            None => format!(
                "the backup's files are not in this Google Drive, so they were not deleted. Sign \
                 in to the Google account that has them and delete again. To remove only this Mac's \
                 record of the backup, use {FORGET}"
            ),
        })
    }
}

pub(super) fn taken(backup_id: &str) -> Error {
    Error::Exists(format!(
        "a backup made with this key (Backup ID {backup_id}) is in that place. To back up with the \
         same key, choose another folder. To get files back from the backup that is there, restore \
         it with the key file. Nothing was changed"
    ))
}

fn remote_settings(s: &BackupState) -> RemoteSettings {
    RemoteSettings {
        format: SETTINGS_FORMAT,
        backup_id: s.backup_id.clone(),
        names_key: s.names_key.clone(),
        sig_mldsa_seed: s.sig_mldsa_seed.clone(),
        sig_ed_seed: s.sig_ed_seed.clone(),
        blob_size: s.blob_size,
        created_at: s.created_at,
    }
}
