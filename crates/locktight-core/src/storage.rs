//! Storage overview: how much room the vault takes on Google Drive (or in the local folder), how
//! much of that could be freed, how much room is left, the last Full Check, and a warning before
//! the space runs out. `locktight storage` prints it; the Mac app shows it on the Overview page.

use serde::Serialize;

use crate::backend::{DynBackend, ObjectInfo, RetryPolicy, retry};
use crate::catalog::BlobState;
use crate::error::{Error, Result};
use crate::format::Geometry;
use crate::names::{ObjectName, config_name};
use crate::preflight::{ChangeSet, fmt_bytes};
use crate::progress::JobControl;
use crate::vault::Vault;

const GIB: u64 = 1 << 30;

/// Room on the storage that holds the vault.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct Space {
    /// "Google Drive", or "The disk" for a local folder.
    pub service: String,
    /// The account's storage (Drive, Gmail and Photos share it) or the disk's size; `None` when
    /// Google reports no limit.
    pub total: Option<u64>,
    /// Used by everything in the account or on the disk, not just LockTight.
    pub used: u64,
    /// Room left; `None` when there is no limit.
    pub free: Option<u64>,
    /// In the Drive trash, or in the folder `Trash` of LockTight on a disk. Both still count until
    /// somebody empties them.
    pub trash: Option<u64>,
}

impl Space {
    /// How to make room with the trash, if there is much in it.
    fn trash_tip(&self) -> Option<String> {
        let much = self.trash.filter(|t| *t >= 100 << 20)?;
        let how = match self.service == "Google Drive" {
            true => "emptying the Drive trash",
            false => "deleting the folder Trash in its LockTight folder",
        };
        Some(format!("{how} frees {}", fmt_bytes(much)))
    }
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WarningLevel {
    /// Getting full: time to make room.
    Low,
    /// The next upload may not fit.
    Critical,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct SpaceWarning {
    pub level: WarningLevel,
    pub message: String,
}

/// When the last Full Check on this Mac ran and how it ended.
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct LastCheck {
    /// Unix time the check last wrote its report.
    pub at: i64,
    /// False while a check is paused part way.
    pub finished: bool,
    pub clean: bool,
    /// The share of blobs a quick check looked at.
    pub sample: Option<f64>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct StorageReport {
    pub space: Option<Space>,
    /// Why the room left is unknown (offline, or the provider refused).
    pub space_error: Option<String>,
    /// Everything of this vault on the storage.
    pub vault_bytes: u64,
    pub blob_bytes: u64,
    pub parity_bytes: u64,
    /// Catalog snapshots, the sealed vault config and the lease.
    pub other_bytes: u64,
    pub files: u64,
    /// The files' own size (before compression and encryption).
    pub file_bytes: u64,
    /// Space in blobs no longer used by any file, and leftover objects: `gc` and `defrag` free it.
    pub wasted_bytes: u64,
    /// Deleted files kept until Clean Up (they can still be restored).
    pub deleted_files: u64,
    pub deleted_bytes: u64,
    /// Changes waiting to upload (from the Finder mount).
    pub pending_upload_bytes: u64,
    pub last_check: Option<LastCheck>,
    pub warning: Option<SpaceWarning>,
}

/// The room an upload session needs on top of the new data: the active tail is uploaded again
/// under a fresh name before the old copy goes, and each parity blob is replaced the same way.
pub fn upload_headroom(blob_size: u64, parity_m: u64) -> u64 {
    blob_size * (1 + parity_m)
}

/// Room an upload must leave on the storage: for the file list, for other apps, and so the
/// account is never filled to the brim (a full Google account also stops receiving mail).
pub const SPARE: u64 = GIB;

/// The most that `bytes` of new files can take on the storage while they upload, before
/// compression: the Active Tail again with the new data after it, in whole blobs, and the
/// parity files of every group that gets a new blob. `open` is the group still being filled, as
/// (free places, parity files); new groups have `k` places and `m` parity files.
fn room_needed(
    geometry: Geometry,
    tail_used: u64,
    bytes: u64,
    open: Option<(u64, u64)>,
    (k, m): (u64, u64),
) -> u64 {
    let data = tail_used + bytes;
    let sealed = data / geometry.capacity();
    let blobs = data.div_ceil(geometry.capacity()).max(1);
    let (mut left, mut parity) = (sealed, 0);
    if left > 0
        && let Some((free, open_m)) = open
        && free > 0
    {
        parity += open_m;
        left = left.saturating_sub(free);
    }
    if m > 0 {
        parity += left.div_ceil(k.max(1)) * m;
    }
    (blobs + parity) * geometry.blob_size
}

/// Refuse an upload that would leave less than [`SPARE`] free. No known limit always passes.
fn refuse_if_short(space: &Space, needed: u64) -> Result<()> {
    let Some(free) = space.free else {
        return Ok(());
    };
    if free >= needed.saturating_add(SPARE) {
        return Ok(());
    }
    let mut m = format!(
        "{} has too little space, so nothing was uploaded. This upload can take up to {} and \
         LockTight keeps {} free, but only {} is left. Free up at least {}",
        space.service,
        fmt_bytes(needed),
        fmt_bytes(SPARE),
        fmt_bytes(free),
        fmt_bytes(needed + SPARE - free),
    );
    if let Some(tip) = space.trash_tip() {
        m.push_str(&format!(" ({tip})"));
    }
    m.push_str(", then upload again.");
    Err(Error::NoRoom(m))
}

/// Ask the storage for its free space and refuse an upload of up to `needed` bytes that would
/// not fit. Waits for storage as `policy` allows; a provider that cannot tell never refuses.
pub(crate) async fn check_room(
    backend: &DynBackend,
    policy: &RetryPolicy,
    control: &JobControl,
    needed: u64,
) -> Result<()> {
    match ask_space(backend, policy, control).await? {
        Some(space) => refuse_if_short(&space, needed),
        None => Ok(()),
    }
}

/// The storage's space, if it can tell. Fails only when the storage cannot be reached.
async fn ask_space(
    backend: &DynBackend,
    policy: &RetryPolicy,
    control: &JobControl,
) -> Result<Option<Space>> {
    let ask = retry(policy, "ask for the free space", || backend.space());
    match control.unless_stopped(ask).await {
        // Trouble on the provider's side with this one question is no reason to stop.
        Err(e) if e.is_out_of_reach() && !matches!(e, Error::Transient(_)) => Err(e),
        Err(e) => {
            tracing::warn!("the free space is unknown: {e}");
            Ok(None)
        }
        r => r,
    }
}

/// Warn when the storage is getting full (less than a tenth left, at least 1 GiB and at most
/// 20 GiB), and more strongly when the changes waiting to upload, plus the room an upload
/// session needs, would not fit.
pub fn space_warning(
    space: &Space,
    blob_size: u64,
    parity_m: u64,
    pending_upload: u64,
    wasted: u64,
) -> Option<SpaceWarning> {
    let (Some(free), Some(total)) = (space.free, space.total) else {
        return None;
    };
    let pending_blobs = pending_upload.div_ceil(blob_size.max(1)) * blob_size;
    let needed = pending_blobs + upload_headroom(blob_size, parity_m);
    let low_mark = (total / 10).clamp(GIB, 20 * GIB);
    let level = if free < needed {
        WarningLevel::Critical
    } else if free < low_mark + pending_blobs {
        WarningLevel::Low
    } else {
        return None;
    };
    let mut message = match level {
        WarningLevel::Critical => format!(
            "{} is almost full: {} left. The next upload needs about {} and may fail.",
            space.service,
            fmt_bytes(free),
            fmt_bytes(needed)
        ),
        WarningLevel::Low => format!(
            "{} is getting full: {} of {} left.",
            space.service,
            fmt_bytes(free),
            fmt_bytes(total)
        ),
    };
    let mut tips = Vec::from_iter(space.trash_tip());
    if wasted >= blob_size {
        tips.push(format!(
            "Clean Up in LockTight can free about {} of its space",
            fmt_bytes(wasted)
        ));
    }
    if tips.is_empty() {
        message.push_str(if space.service == "Google Drive" {
            " Free up space in Google Drive or add more storage to your Google account."
        } else {
            " Free up space on that disk."
        });
    } else {
        let mut t = tips.join(", and ");
        t[..1].make_ascii_uppercase();
        message.push(' ');
        message.push_str(&t);
        message.push('.');
    }
    Some(SpaceWarning { level, message })
}

impl Vault {
    /// At the start of an upload that can be stopped: wait until the storage answers, however
    /// long the connection or the Google sign-in is missing. Does nothing for other jobs, which
    /// fail or wait by themselves.
    pub async fn wait_for_storage(&self) -> Result<()> {
        let ctl = &self.progress.control;
        if ctl.is_open() {
            ask_space(&self.backend, &self.upload_retry(), ctl).await?;
        }
        Ok(())
    }

    /// Refuse to upload `bytes` of new files (their size before compression) if the storage
    /// would have less than [`SPARE`] left. Nothing is written.
    pub async fn check_room(&self, bytes: u64) -> Result<()> {
        if bytes == 0 {
            return Ok(());
        }
        let cap = self.geometry.capacity();
        let tail = self
            .catalog
            .active_tail()?
            .map_or(0, |t| cap - t.padding_bytes);
        let open = match self.catalog.open_stripe()? {
            Some(s) => {
                let used = self.catalog.stripe_members(s.stripe_id)?.len();
                Some((s.k.saturating_sub(used) as u64, s.m as u64))
            }
            None => None,
        };
        let (k, m) = self.catalog.parity_params()?;
        let needed = room_needed(self.geometry, tail, bytes, open, (k as u64, m as u64));
        check_room(
            &self.backend,
            &self.upload_retry(),
            &self.progress.control,
            needed,
        )
        .await
    }

    /// Say in the preview of an upload if [`Vault::check_room`] will not be able to check it,
    /// because the storage does not tell how much room it has. (An account without a limit does.)
    pub async fn note_unknown_room(&self, changes: &mut ChangeSet, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let policy = self.settings.retry.interactive();
        let known = ask_space(&self.backend, &policy, &self.progress.control).await;
        if !matches!(known, Ok(Some(_))) {
            changes.notes.push(format!(
                "{} does not say how much room is left, so LockTight cannot check that this \
                 upload fits",
                self.backend.describe()
            ));
        }
    }

    /// The storage overview. Lists the LockTight folder once and asks the provider for the room
    /// left; when that fails (offline), the rest of the report still comes back.
    pub async fn storage(&self, pending_upload: u64) -> Result<StorageReport> {
        let listed = retry(&self.settings.retry, "list folder", || self.backend.list()).await?;
        let mut r = self.used_storage(&listed, pending_upload)?;
        match self.backend.space().await {
            Ok(Some(s)) => {
                let m = self.parity_status().map(|p| p.m as u64).unwrap_or(0);
                r.warning = space_warning(
                    &s,
                    self.geometry.blob_size,
                    m,
                    pending_upload,
                    r.wasted_bytes,
                );
                r.space = Some(s);
            }
            Ok(None) => {}
            Err(e) => r.space_error = Some(e.to_string()),
        }
        Ok(r)
    }

    /// What the files in `listed` are to this vault, by size.
    fn used_storage(&self, listed: &[ObjectInfo], pending_upload: u64) -> Result<StorageReport> {
        let _one_moment = self.catalog.one_moment()?;
        let status = self.status()?;
        let names = self.keys.names();
        let cfg = config_name(&self.config.recovery_public);
        let mut r = StorageReport {
            files: status.files,
            file_bytes: status.file_bytes,
            deleted_files: status.deleted_files,
            deleted_bytes: status.deleted_bytes,
            pending_upload_bytes: pending_upload,
            wasted_bytes: status.garbage_bytes,
            last_check: self.last_check(),
            ..Default::default()
        };
        for o in listed {
            if o.name == cfg {
                r.other_bytes += o.size;
                continue;
            }
            match names.decode(&o.name) {
                None => {} // the user's own files, or another vault's
                Some(ObjectName::Blob(id)) => {
                    r.blob_bytes += o.size;
                    match self.catalog.blob(&id)? {
                        None => r.wasted_bytes += o.size,
                        Some(b) if b.state == BlobState::PendingGc => r.wasted_bytes += o.size,
                        Some(_) => {}
                    }
                }
                Some(ObjectName::Parity(id)) => {
                    r.parity_bytes += o.size;
                    if self.catalog.parity_by_object(&id)?.is_none() {
                        r.wasted_bytes += o.size;
                    }
                }
                Some(ObjectName::Snapshot(_) | ObjectName::Lock | ObjectName::Config) => {
                    r.other_bytes += o.size
                }
            }
        }
        r.vault_bytes = r.blob_bytes + r.parity_bytes + r.other_bytes;
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;
    const BLOB: u64 = 256 * MIB;

    fn drive(total: u64, free: u64) -> Space {
        Space {
            service: "Google Drive".into(),
            total: Some(total),
            used: total - free,
            free: Some(free),
            trash: Some(0),
        }
    }

    #[test]
    fn an_upload_needs_whole_blobs_parity_and_a_gib_to_spare() {
        let g = Geometry::new(BLOB).unwrap();
        let cap = g.capacity();
        // One small file: one blob, and no full blob that needs parity yet.
        assert_eq!(room_needed(g, 0, 10, None, (40, 2)), BLOB);
        // Two full blobs and a bit: three blobs, and the two parity files of a new group.
        assert_eq!(room_needed(g, 0, 2 * cap + 1, None, (40, 2)), 5 * BLOB);
        // What is in the tail is written again with it, and pushes it over a blob.
        assert_eq!(room_needed(g, cap - 5, 10, None, (40, 2)), 4 * BLOB);
        // The open group is written again, and has no room for all: a second group.
        assert_eq!(
            room_needed(g, 0, 3 * cap, Some((1, 2)), (40, 2)),
            (3 + 2 + 2) * BLOB
        );
        // Without parity only the blobs count.
        assert_eq!(room_needed(g, 0, 3 * cap, None, (0, 0)), 3 * BLOB);

        // Exactly enough with 1 GiB to spare passes, one byte less does not.
        assert!(refuse_if_short(&drive(15 * GIB, BLOB + GIB), BLOB).is_ok());
        let e = refuse_if_short(&drive(15 * GIB, BLOB + GIB - 1), BLOB).unwrap_err();
        assert!(matches!(e, Error::NoRoom(_)));
        assert!(e.to_string().contains("Google Drive has too little space"));
        let no_limit = Space {
            total: None,
            free: None,
            ..drive(GIB, GIB)
        };
        assert!(refuse_if_short(&no_limit, 900 * GIB).is_ok());
    }

    #[test]
    fn no_warning_with_plenty_of_room() {
        assert_eq!(
            space_warning(&drive(15 * GIB, 8 * GIB), BLOB, 2, 0, 0),
            None
        );
        // No limit: never a warning.
        let unlimited = Space {
            total: None,
            free: None,
            ..drive(GIB, GIB)
        };
        assert_eq!(space_warning(&unlimited, BLOB, 2, 100 * GIB, 0), None);
    }

    #[test]
    fn low_below_a_tenth() {
        // 15 GiB account: the mark is 1.5 GiB.
        let w = space_warning(&drive(15 * GIB, GIB), BLOB, 2, 0, 0).unwrap();
        assert_eq!(w.level, WarningLevel::Low);
        assert!(
            w.message
                .starts_with("Google Drive is getting full: 1.00 GiB of 15.00 GiB left."),
            "{}",
            w.message
        );
        assert!(
            w.message
                .ends_with("add more storage to your Google account.")
        );
        // 2 TiB account: the mark stops at 20 GiB.
        assert!(space_warning(&drive(2048 * GIB, 30 * GIB), BLOB, 2, 0, 0).is_none());
        assert!(space_warning(&drive(2048 * GIB, 19 * GIB), BLOB, 2, 0, 0).is_some());
    }

    #[test]
    fn critical_when_the_next_upload_may_not_fit() {
        // 40+2 needs 768 MiB of headroom.
        let w = space_warning(&drive(15 * GIB, 700 * MIB), BLOB, 2, 0, 0).unwrap();
        assert_eq!(w.level, WarningLevel::Critical);
        assert!(
            w.message.contains("The next upload needs about 768.00 MiB"),
            "{}",
            w.message
        );
        // Plenty for an empty session, but not for 3 GiB waiting to upload.
        let w = space_warning(&drive(100 * GIB, 3 * GIB), BLOB, 2, 3 * GIB, 0).unwrap();
        assert_eq!(w.level, WarningLevel::Critical);
    }

    #[test]
    fn tips_name_the_trash_and_clean_up() {
        let mut s = drive(15 * GIB, GIB);
        s.trash = Some(2 * GIB);
        let w = space_warning(&s, BLOB, 2, 0, 3 * GIB).unwrap();
        assert!(
            w.message.ends_with("Emptying the Drive trash frees 2.00 GiB, and Clean Up in LockTight can free about 3.00 GiB of its space."),
            "{}",
            w.message
        );
        let mut disk = Space {
            service: "The disk".into(),
            trash: None,
            ..drive(100 * GIB, 2 * GIB)
        };
        let said = |d: &Space| space_warning(d, BLOB, 1, 0, 0).unwrap().message;
        assert!(said(&disk).ends_with("Free up space on that disk."));
        disk.trash = Some(3 * GIB);
        assert!(
            said(&disk)
                .ends_with("Deleting the folder Trash in its LockTight folder frees 3.00 GiB."),
            "{}",
            said(&disk)
        );
        let e = refuse_if_short(&disk, 2 * GIB).unwrap_err().to_string();
        assert!(
            e.contains("(deleting the folder Trash in its LockTight folder frees 3.00 GiB)"),
            "{e}"
        );
    }
}
