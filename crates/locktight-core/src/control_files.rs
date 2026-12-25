//! The two small files on storage that the blob and parity checks do not cover: the vault
//! config sealed to the recovery kit, and the newest catalog snapshot. A new or replacement Mac
//! needs both to recover, while this Mac works from its own copies and would never notice damage
//! to them. `verify`, `check` and `repair` use this module to look at them and, when this Mac
//! has good copies, to upload fresh ones.
//!
//! The sealed config can only be opened with the recovery words, so this Mac compares it with
//! the SHA-512 it recorded when it uploaded the config (`init`, `repair`) or downloaded and
//! opened it (`recover`). The snapshot is checked by decrypting it and verifying its signature.
//!
//! A damaged file is only retired once its replacement is safe. The replacement is created next
//! to it as an object of its own (storage allows two with one name), read back by its own id, and
//! only then does the damaged one, again by its id, go to the trash. Nothing else needs to be
//! remembered: whoever reads these files tries every copy and uses one that verifies, so an
//! interruption at any point leaves the vault recoverable, and the next check sees what is left
//! to do. The sealed config cannot be verified without the words, so the SHA-512 of its
//! replacement is noted before the upload.

use crate::backend::{ObjectKind, retry};
use crate::catalog::{Catalog, now_unix};
use crate::crypto::{VaultKeys, sha512};
use crate::error::{Error, Result};
use crate::names::config_name;
use crate::snapshot::{decode_snapshot, encode_snapshot};
use crate::vault::{Vault, list_was_damaged};
use crate::write_gate::WriteGate;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlProblem {
    ConfigMissing,
    ConfigDamaged,
    SnapshotMissing(u64),
    SnapshotDamaged(u64, String),
    /// A good copy is there, and so are this many damaged ones (what they are, how many).
    DamagedCopies(ControlFile, usize),
}

/// One of the two files.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlFile {
    Config,
    Snapshot(u64),
}

impl std::fmt::Display for ControlFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ControlFile::Config => {
                write!(f, "vault settings file (sealed to the recovery kit)")
            }
            ControlFile::Snapshot(v) => write!(f, "catalog snapshot v{v}"),
        }
    }
}

impl ControlProblem {
    pub fn file(&self) -> ControlFile {
        match self {
            ControlProblem::ConfigMissing | ControlProblem::ConfigDamaged => ControlFile::Config,
            ControlProblem::SnapshotMissing(v) | ControlProblem::SnapshotDamaged(v, _) => {
                ControlFile::Snapshot(*v)
            }
            ControlProblem::DamagedCopies(f, _) => *f,
        }
    }
}

/// The copies of one control file on storage, by object id.
#[derive(Default)]
pub(crate) struct Copies {
    good: Vec<String>,
    /// With what is wrong with each.
    pub(crate) bad: Vec<(String, String)>,
}

impl std::fmt::Display for ControlProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ControlProblem::ConfigMissing => write!(
                f,
                "the vault settings file (sealed to the recovery kit) is missing: a new Mac \
                 could not recover this vault"
            ),
            ControlProblem::ConfigDamaged => write!(
                f,
                "the vault settings file (sealed to the recovery kit) is damaged: a new Mac \
                 could not recover this vault"
            ),
            ControlProblem::SnapshotMissing(v) => write!(
                f,
                "catalog snapshot v{v} is missing: a new Mac could not read the newest catalog"
            ),
            ControlProblem::SnapshotDamaged(v, why) => write!(
                f,
                "catalog snapshot v{v} is damaged ({why}): a new Mac could not read the newest \
                 catalog"
            ),
            ControlProblem::DamagedCopies(file, n) => write!(
                f,
                "the {file} is fine, but {n} damaged older cop{} of it {} still there",
                if *n == 1 { "y" } else { "ies" },
                if *n == 1 { "is" } else { "are" }
            ),
        }
    }
}

impl Vault {
    /// Download and verify the sealed vault config and the newest catalog snapshot this Mac
    /// uploaded (about 2 MiB). Damage is returned, not raised.
    pub async fn check_control_files(&self) -> Result<Vec<ControlProblem>> {
        let mut out = Vec::new();
        let c = self.config_copies().await?;
        match (c.good.is_empty(), c.bad.len()) {
            (true, 0) => out.push(ControlProblem::ConfigMissing),
            (true, _) => out.push(ControlProblem::ConfigDamaged),
            (false, 0) => {}
            (false, n) => out.push(ControlProblem::DamagedCopies(ControlFile::Config, n)),
        }
        let v = self.state.uploaded_version;
        if v > 0 {
            let c = self.snapshot_copies(v).await?;
            if c.good.is_empty() && self.has_newer_snapshot(v).await? {
                return Ok(out);
            }
            match (c.good.is_empty(), c.bad.first()) {
                (true, None) => out.push(ControlProblem::SnapshotMissing(v)),
                (true, Some((_, why))) => out.push(ControlProblem::SnapshotDamaged(v, why.clone())),
                (false, None) => {}
                (false, Some(_)) => out.push(ControlProblem::DamagedCopies(
                    ControlFile::Snapshot(v),
                    c.bad.len(),
                )),
            }
        }
        Ok(out)
    }

    /// Whether storage has a good catalog newer than `v`. Another Mac, or another LockTight on this
    /// one, may have uploaded since this vault was opened (a check can take hours), and what was
    /// the newest one then is removed as one of the old ones.
    async fn has_newer_snapshot(&self, v: u64) -> Result<bool> {
        let there = self.remote_versions().await?;
        for n in there.into_iter().rev().take_while(|n| *n > v) {
            if !self.snapshot_copies(n).await?.good.is_empty() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Look at every copy of the sealed config. A failure to read storage is an error, never a
    /// verdict.
    async fn config_copies(&self) -> Result<Copies> {
        let name = config_name(&self.config.recovery_public);
        let found = retry(&self.settings.retry, "download vault config", || {
            self.backend.get_copies(ObjectKind::VaultConfig, &name)
        })
        .await?;
        let known = [&self.state.config_sha512, &self.state.config_replacement];
        let mut out = Copies::default();
        for (id, b) in found {
            let good = if self.state.config_sha512.is_some() {
                known.contains(&&Some(hex::encode(sha512(&b))))
            } else {
                // From before the SHA-512 was recorded: only its size can be judged.
                b.len() as u64 == crate::consts::SMALL_OBJECT_SIZE
            };
            if good {
                out.good.push(id);
            } else {
                out.bad
                    .push((id, "it is not what this Mac uploaded".into()));
            }
        }
        Ok(out)
    }

    /// Look at every copy of catalog snapshot `v`: decrypt it and verify its signature.
    pub(crate) async fn snapshot_copies(&self, v: u64) -> Result<Copies> {
        let name = self.keys.names().snapshot(v);
        let found = retry(&self.settings.retry, "download catalog", || {
            self.backend.get_copies(ObjectKind::Catalog, &name)
        })
        .await?;
        let mut out = Copies::default();
        for (id, data) in found {
            let keys = self.keys.clone();
            let decoded = tokio::task::spawn_blocking(move || decode_snapshot(&keys, &data))
                .await
                .map_err(|e| Error::Backend(e.to_string()))?;
            match decoded {
                Ok((info, _)) if info.version == v => out.good.push(id),
                Ok((info, _)) => out
                    .bad
                    .push((id, format!("it contains version {}", info.version))),
                // Not damage: this LockTight is too old to judge it.
                Err(e @ Error::NewerVersion(_)) => return Err(e),
                Err(e) => out.bad.push((id, e.to_string())),
            }
        }
        Ok(out)
    }

    /// Whether this Mac can upload a good copy for `p`.
    pub(crate) fn can_fix_control(&self, p: &ControlProblem) -> std::result::Result<(), String> {
        match p {
            ControlProblem::DamagedCopies(..) => Ok(()),
            ControlProblem::ConfigMissing | ControlProblem::ConfigDamaged => self
                .config
                .verify(&self.keys)
                .map_err(|e| format!("this Mac's own copy of the settings is not valid: {e}")),
            ControlProblem::SnapshotMissing(v) | ControlProblem::SnapshotDamaged(v, _) => {
                if self.version() == *v || self.signed_copy(*v).is_some() {
                    Ok(())
                } else {
                    Err(format!(
                        "this Mac's catalog is v{}, not v{v}; the next change uploads a new \
                         snapshot",
                        self.version()
                    ))
                }
            }
        }
    }

    /// Upload fresh copies for `problems` from this Mac (the lease must be held), then retire
    /// the damaged ones. Can be run again after an interruption at any point.
    pub(crate) async fn fix_control_files(&mut self, problems: &[ControlProblem]) -> Result<usize> {
        let mut fixed = 0;
        for p in problems {
            if self.can_fix_control(p).is_err() {
                continue;
            }
            let damaged = match p.file() {
                ControlFile::Config => {
                    let found = self.config_copies().await?;
                    if found.good.is_empty() {
                        let name = config_name(&self.config.recovery_public);
                        let sealed = Bytes::from(self.config.seal_for_drive()?);
                        // Noted first, so that the copy is recognised if this is cut off.
                        self.state.config_replacement = Some(hex::encode(sha512(&sealed)));
                        self.save_state()?;
                        self.add_copy(ObjectKind::VaultConfig, &name, sealed)
                            .await?;
                    }
                    if let Some(sha) = self.state.config_replacement.take() {
                        // The good copy may also be the one from before (nothing was uploaded).
                        if self.settle_config(&sha).await? {
                            self.state.config_sha512 = Some(sha);
                        }
                        self.save_state()?;
                    }
                    found.bad
                }
                ControlFile::Snapshot(v) => {
                    let found = self.snapshot_copies(v).await?;
                    if found.good.is_empty() {
                        let (data, sig) = match self.signed_copy(v) {
                            Some(c) => (c.data, c.signature),
                            None => self.sign_catalog(v).await?,
                        };
                        let name = self.keys.names().snapshot(v);
                        let id = self.add_copy(ObjectKind::Catalog, &name, data).await?;
                        self.catalog.set_snapshot_uploaded(v, &sig, &id)?;
                    }
                    found.bad
                }
            };
            self.retire_copies(&damaged).await?;
            fixed += 1;
        }
        Ok(fixed)
    }

    /// Whether storage holds the config with this SHA-512.
    async fn settle_config(&self, sha: &str) -> Result<bool> {
        let name = config_name(&self.config.recovery_public);
        let found = retry(&self.settings.retry, "download vault config", || {
            self.backend.get_copies(ObjectKind::VaultConfig, &name)
        })
        .await?;
        Ok(found.iter().any(|(_, b)| hex::encode(sha512(b)) == sha))
    }

    /// The current catalog as snapshot `v`: encrypted, signed.
    pub(crate) async fn sign_catalog(&mut self, v: u64) -> Result<(Bytes, Vec<u8>)> {
        self.need_good_list()?;
        let sqlite = self.catalog.serialize()?;
        let keys = self.keys.clone();
        let parent = v.checked_sub(1).filter(|&p| p > 0);
        let level = self.settings.zstd_level;
        let (data, sig) = tokio::task::spawn_blocking(move || {
            encode_snapshot(&keys, v, parent, now_unix(), &sqlite, level)
        })
        .await
        .map_err(|e| Error::Backend(e.to_string()))??;
        Ok((Bytes::from(data), sig))
    }

    /// Create an object of its own next to any with this name, and read it back by its id. One
    /// that does not read back as sent goes to the trash; what was there before stays.
    pub(crate) async fn add_copy(
        &self,
        kind: ObjectKind,
        name: &str,
        data: Bytes,
    ) -> Result<String> {
        if let Some(l) = &self.lease {
            l.confirm().await?;
        }
        let policy = self.settings.retry;
        let id = retry(&policy, "upload", || {
            self.backend.create_named(kind, name, data.clone())
        })
        .await?;
        let back = retry(&policy, "read back the upload", || {
            self.backend.read_range(&id, 0, data.len() as u64)
        })
        .await?;
        if back != data {
            let _ = self.backend.trash(&id).await;
            return Err(Error::Integrity(
                "the uploaded copy does not read back as sent; the file that was there before \
                 was not changed"
                    .into(),
            ));
        }
        Ok(id)
    }

    /// Move copies found damaged to the trash, by their ids.
    pub(crate) async fn retire_copies(&self, bad: &[(String, String)]) -> Result<()> {
        for (id, _) in bad {
            retry(
                &self.settings.retry,
                "move a damaged copy to the trash",
                || self.backend.trash(id),
            )
            .await?;
        }
        Ok(())
    }

    // ---------------------------------------------- the file list as this Mac last published it

    /// Keep the signed snapshot just published (or adopted) on this Mac, exactly as it is on
    /// storage. If storage loses its copy, this one is put back, byte for byte. It is also what
    /// tells damage to this Mac's working copy ([`Vault::mend_list`]).
    pub(crate) fn keep_signed(&mut self, version: u64, data: &[u8]) {
        let (last, next) = (self.dir.join(SIGNED_COPY), self.dir.join(NEXT_COPY));
        let kept = if std::fs::read(&next).is_ok_and(|n| n == data) {
            std::fs::rename(&next, &last)
                .map(|()| crate::home::keep_names(&self.dir))
                .map_err(Error::from)
        } else {
            crate::home::write_atomic(&last, data)
        };
        match kept {
            Ok(()) => self.state.signed_copy = Some(version),
            // What is on storage is what counts; without this copy, recovery signs a new one.
            Err(e) => tracing::warn!("keeping a copy of the published file list: {e}"),
        }
        let _ = std::fs::remove_file(next);
    }

    /// The same for a version whose upload begins now. It can take days until that is finished.
    pub(crate) fn keep_unpublished(&self, data: &[u8]) {
        let next = self.dir.join(NEXT_COPY);
        if let Err(e) = crate::home::write_atomic(&next, data) {
            tracing::warn!("keeping a copy of the file list that is uploaded now: {e}");
            let _ = std::fs::remove_file(next);
        }
    }

    /// A change is about to be made, so the version being uploaded is no longer the newest.
    pub(crate) fn drop_unpublished(&self) {
        let _ = std::fs::remove_file(self.dir.join(NEXT_COPY));
    }

    /// The kept snapshot, if it is version `v` and verifies.
    pub(crate) fn signed_copy(&self, v: u64) -> Option<SignedCopy> {
        read_signed(&self.dir, &self.keys, SIGNED_COPY).filter(|c| c.version == v)
    }

    /// Make sure of this Mac's working copy of the file list before anything is made from it.
    ///
    /// Each new version is the working copy with a change, and it is signed as a whole. Damage to
    /// the copy (a bad disk, another program) would be signed along with it and reach every Mac.
    /// So it is compared with the list that was signed last. If they differ, that one takes its
    /// place. Reads nothing from storage.
    pub(crate) fn mend_list(&mut self) -> Result<ListState> {
        let mut gate = None;
        let signed = loop {
            self.use_current_list()?;
            let v = self.version();
            if let Some(c) = &self.list_checked
                && c.version == v
                && c.at.elapsed() < LIST_CHECK_LASTS
            {
                return Ok(ListState::Good);
            }
            self.list_checked = None;
            match self.look_at_list()? {
                Look::Good(c) => {
                    self.list_checked = Some(c);
                    return Ok(ListState::Good);
                }
                Look::Damaged(why) => return Ok(ListState::Damaged(why)),
                Look::Other(s) if self.has_gate() || gate.is_some() => break s,
                Look::Other(_) => {}
            }
            gate = match WriteGate::try_acquire(&self.dir) {
                Ok(g) => Some(g),
                // Another process is changing the vault, and has the list open. It sees to it.
                Err(Error::Busy(_)) => return Ok(ListState::Good),
                Err(e) => return Err(e),
            };
        };
        let v = self.version();
        if signed.version > v {
            // After a power cut the last change can be missing from the working copy.
            tracing::info!("taking up file list v{} again (had v{v})", signed.version);
        } else {
            let unpublished = self.catalog.newest_commit().is_ok_and(|n| n == v);
            tracing::warn!(
                "this Mac's file list v{v} was damaged; v{} replaces it",
                signed.version
            );
            self.list_was_replaced(signed.version < v && unpublished);
        }
        self.replace_catalog(&signed.sqlite)?;
        self.tail_cache = None;
        self.keep_local_name()?;
        self.list_checked = Some(ListCheck::now(signed.version, signed.published));
        self.mended = true;
        Ok(ListState::Replaced)
    }

    /// Tell the person. `unfinished`: it was of an upload that did not get to its end.
    pub(crate) fn list_was_replaced(&mut self, unfinished: bool) {
        self.notes.push(match unfinished {
            true => LOST_UPLOAD.into(),
            false => LIST_DAMAGED.into(),
        });
    }

    /// Before a change is made from the working copy, and before it is signed: that reaches every
    /// Mac.
    pub(crate) fn need_good_list(&mut self) -> Result<()> {
        match self.mend_list()? {
            ListState::Good => Ok(()),
            ListState::Replaced => Err(list_was_damaged()),
            ListState::Damaged(why) => Err(Error::Integrity(format!(
                "this Mac's copy of the file list is damaged ({why}), and there is no signed copy \
                 of it here. The vault was not changed. Lock it and unlock it again"
            ))),
        }
    }

    /// Compare the working copy with the newest list that this Mac signed or adopted.
    fn look_at_list(&self) -> Result<Look> {
        // These first. Another process that changes the vault saves a version, and signs it then:
        // in the other order, its new version could look like damage to the old one.
        let signed = newest_signed(&self.dir, &self.keys);
        let _one_moment = self.catalog.one_moment()?;
        let v = self.version();
        Ok(match signed {
            Some(s) if s.version > v => Look::Other(s),
            Some(s) if s.version == v => match self.list_is(&s)? {
                true => Look::Good(ListCheck::now(v, s.published)),
                false => Look::Other(s),
            },
            // Made here and not signed yet.
            older => match (self.catalog.damage()?, older) {
                (None, _) => Look::Good(ListCheck::now(v, false)),
                (Some(_), Some(s)) => Look::Other(s),
                (Some(why), None) => Look::Damaged(why),
            },
        })
    }

    /// Whether the working copy is the list in `signed`, and whole.
    fn list_is(&self, signed: &SignedCopy) -> Result<bool> {
        let list = Catalog::from_serialized(&signed.sqlite)?;
        list.complete_uids()?;
        match self.catalog.same_contents(&list) {
            Ok(same) => Ok(same && self.catalog.damage()?.is_none()),
            Err(e) if e.is_catalog_damage() => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Another process may have put a new file in the place of the list this one has open.
    fn use_current_list(&mut self) -> Result<()> {
        let now = list_file(&self.dir);
        if now.is_some() && now != self.list_file {
            let (catalog, notes) = open_list(&self.dir, &self.keys)?;
            self.catalog = catalog;
            self.notes.extend(notes);
            self.list_file = list_file(&self.dir);
            self.list_checked = None;
            self.tail_cache = None;
        }
        Ok(())
    }

    /// Whether this Mac holds the signed file list of version `v`, as far as was just checked.
    pub(crate) fn has_signed(&self, v: u64) -> bool {
        self.list_checked
            .as_ref()
            .is_some_and(|c| c.version == v && c.signed)
    }

    /// What the person should know about this Mac's own files, once.
    pub fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }
}

/// This Mac's working copy of the file list. If it cannot be read at all, the list that was signed
/// last takes its place; without that one it starts empty, and the newest is downloaded. Also
/// what to tell the person.
pub(crate) fn open_list(dir: &Path, keys: &VaultKeys) -> Result<(Catalog, Vec<String>)> {
    let path = dir.join(LIST);
    let mut gate = None;
    let (e, signed) = loop {
        let e = match Catalog::open(&path) {
            Ok(c) => return Ok((c, Vec::new())),
            Err(e) => e,
        };
        let signed = newest_signed(dir, keys);
        // A damaged number can look like the format of a newer LockTight. The signed copy knows.
        let newer = matches!(e, Error::NewerVersion(_)) && signed.is_some();
        if !e.is_catalog_damage() && !newer {
            return Err(e);
        }
        if gate.is_some() {
            break (e, signed);
        }
        // Whoever has it may be putting a new one there at this moment.
        gate = Some(WriteGate::try_acquire(dir)?);
    };
    tracing::warn!("this Mac's file list cannot be read ({e}); starting again from another copy");
    match signed {
        Some(s) => write_list(dir, &s.sqlite)?.take_place(dir)?,
        None => {
            for ext in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(dir.join(format!("{LIST}{ext}")));
            }
        }
    }
    Ok((Catalog::open(&path)?, vec![LIST_DAMAGED.into()]))
}

/// Which file is the list now, whatever it was a moment ago.
pub(crate) fn list_file(dir: &Path) -> Option<crate::vault::FileId> {
    let md = std::fs::metadata(dir.join(LIST)).ok()?;
    Some(crate::vault::file_id(&md))
}

/// A new working copy, on disk for good before it takes the old one's place ([`take_place`]): a
/// power cut or a full disk must not leave half a catalog.
///
/// [`take_place`]: NewList::take_place
pub(crate) fn write_list(dir: &Path, sqlite: &[u8]) -> Result<NewList> {
    let path = dir.join(format!("{LIST}.download"));
    let mut new = NewList(crate::home::own_temp(&path)?, path);
    std::io::Write::write_all(&mut new.0, sqlite)?;
    new.0.sync_all()?;
    Ok(new)
}

/// A working copy that is written but not in use. It is removed if nothing comes of it.
pub(crate) struct NewList(std::fs::File, std::path::PathBuf);

impl NewList {
    /// This process may not have the old one open any more.
    pub(crate) fn take_place(self, dir: &Path) -> Result<()> {
        for ext in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(dir.join(format!("{LIST}{ext}")));
        }
        std::fs::rename(&self.1, dir.join(LIST))?;
        crate::home::keep_names(dir);
        Ok(())
    }
}

impl Drop for NewList {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.1);
    }
}

/// The newest list that this Mac signed or adopted. One that is not published yet is newer than
/// the last that is.
fn newest_signed(dir: &Path, keys: &VaultKeys) -> Option<SignedCopy> {
    let last = read_signed(dir, keys, SIGNED_COPY);
    let next = read_signed(dir, keys, NEXT_COPY);
    match (last, next) {
        (Some(l), Some(n)) => Some(if n.version > l.version { n } else { l }),
        (l, n) => l.or(n),
    }
}

fn read_signed(dir: &Path, keys: &VaultKeys, file: &str) -> Option<SignedCopy> {
    let data = std::fs::read(dir.join(file)).ok()?;
    let (info, sqlite) = decode_snapshot(keys, &data).ok()?;
    Catalog::check_bytes(&sqlite).ok()?;
    Some(SignedCopy {
        version: info.version,
        published: file == SIGNED_COPY,
        data: data.into(),
        signature: info.signature,
        created_at: info.created_at,
        sqlite,
    })
}

/// This Mac's working copy of the file list.
pub(crate) const LIST: &str = "catalog.db";
/// The encrypted, signed file list this Mac last published or adopted.
pub(crate) const SIGNED_COPY: &str = "snapshot.last";
/// The same of a version that is made but not published yet.
const NEXT_COPY: &str = "snapshot.next";

/// How long one comparison counts. Several steps of one job need it only once.
const LIST_CHECK_LASTS: Duration = Duration::from_secs(60);

const LIST_DAMAGED: &str = "This Mac's copy of the file list was damaged. LockTight noticed it and \
    put the last signed copy in its place. The files in your vault are not affected. If this \
    happens again, check this Mac's disk with Disk Utility (First Aid).";
const LOST_UPLOAD: &str = "An upload was not finished, and this Mac's list of it was damaged. The \
    vault is as it was before that upload. Please upload those files again.";

/// What [`Vault::mend_list`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ListState {
    Good,
    /// It was damaged or out of date, and the signed one has taken its place.
    Replaced,
    /// It is damaged, and this Mac has no signed one.
    Damaged(String),
}

/// What [`Vault::look_at_list`] says of the working copy.
enum Look {
    Good(ListCheck),
    /// It should be this one.
    Other(SignedCopy),
    Damaged(String),
}

/// The last time the working copy was found to be good.
pub(crate) struct ListCheck {
    version: u64,
    at: Instant,
    /// It was compared with the signed copy of this version that is on storage, too.
    signed: bool,
}

impl ListCheck {
    fn now(version: u64, signed: bool) -> Self {
        ListCheck {
            version,
            at: Instant::now(),
            signed,
        }
    }
}

pub(crate) struct SignedCopy {
    pub(crate) version: u64,
    published: bool,
    pub(crate) data: Bytes,
    pub(crate) signature: Vec<u8>,
    pub(crate) created_at: i64,
    pub(crate) sqlite: Vec<u8>,
}
