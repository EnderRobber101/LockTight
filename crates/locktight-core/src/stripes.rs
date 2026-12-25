//! Vault-level parity (plan §10): the open stripe's local cache, folding blobs that leave the vault
//! out of their stripes, uploading parity under fresh names, and recording it in the catalog.
//!
//! A write that changes parity follows the same order as every other write: upload first, then one
//! catalog commit that switches to the new objects, then delete what the commit made obsolete
//! (queued in `pending_deletes`, removed once the snapshot is on the backend).

use crate::backend::{
    NewObject, ObjectInfo, ObjectSource, read_around, read_if_good, retry, send_object,
};
use crate::catalog::*;
use crate::error::{Error, Result};
use crate::format::{BlobHeader, decrypt_frames};
use crate::names::ObjectName;
use crate::parity::{ParityFiles, ParityIdx, ParityTxn, StripeKey, mask_xor, parity_key};
use crate::preflight::fmt_bytes;
use crate::vault::Vault;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;

/// This Mac's copy of the open stripe's (unmasked) parity, valid only while the catalog still
/// records exactly the parity objects it was uploaded as.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ParityCache {
    pub stripe_id: i64,
    /// Parity object ids (hex), P then Q.
    pub object_ids: Vec<String>,
    /// SHA-512 of the local unmasked files (hex), P then Q.
    pub sha512: Vec<String>,
}

/// A parity object uploaded by the current transaction.
#[derive(Clone, Debug)]
pub(crate) struct NewParity {
    pub key: StripeKey,
    pub idx: ParityIdx,
    pub object_id: [u8; 16],
    pub drive_file_id: String,
    pub sha512: [u8; 64],
}

/// What removing blobs from their stripes will cost (for the Pre-Flight Diff).
#[derive(Clone, Debug, Default)]
pub struct ParityRemovalCost {
    /// Stripes whose parity is updated.
    pub stripes_updated: usize,
    /// Stripes left with no data at all (their parity is simply deleted).
    pub stripes_dropped: usize,
    pub download_bytes: u64,
    pub upload_bytes: u64,
    /// Parity objects freed by dropped stripes.
    pub freed_bytes: u64,
}

impl ParityRemovalCost {
    pub fn notes(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.stripes_updated > 0 {
            out.push(format!(
                "parity: {} group(s) updated to leave out the removed blobs — downloads {}, uploads {}",
                self.stripes_updated,
                fmt_bytes(self.download_bytes),
                fmt_bytes(self.upload_bytes)
            ));
        }
        if self.stripes_dropped > 0 {
            out.push(format!(
                "parity: {} group(s) no longer hold data; their parity ({}) is deleted",
                self.stripes_dropped,
                fmt_bytes(self.freed_bytes)
            ));
        }
        out
    }
}

/// A stripe member leaving the vault: (blob id, position).
type Leaving = ([u8; 16], usize);

/// Damage that is known. See [`Vault::damage_known`].
#[derive(Default)]
pub(crate) struct Known {
    blobs: HashSet<[u8; 16]>,
    /// Those with damaged parity.
    stripes: HashSet<i64>,
}

impl Known {
    /// Whether `leaving` cannot be folded out of the stripe's parity, because one of them or the
    /// parity is damaged.
    fn spoils(&self, stripe_id: i64, leaving: &[Leaving]) -> bool {
        self.stripes.contains(&stripe_id) || leaving.iter().any(|(b, _)| self.blobs.contains(b))
    }

    /// The members that have to leave the stripe together with `leaving`: new parity cannot be
    /// made from them.
    pub(crate) fn leaving_with(
        &self,
        v: &Vault,
        stripe_id: i64,
        leaving: &[Leaving],
    ) -> Result<Vec<Leaving>> {
        if !self.spoils(stripe_id, leaving) {
            return Ok(Vec::new());
        }
        let all = v.catalog.stripe_members(stripe_id)?.into_iter();
        Ok(all
            .map(|(pos, b)| (b, pos))
            .filter(|(b, _)| self.blobs.contains(b) && !leaving.iter().any(|(l, _)| l == b))
            .collect())
    }
}

/// Parity coverage of the vault (for `status`).
#[derive(Clone, Debug, Default)]
pub struct ParityStatus {
    pub k: usize,
    pub m: usize,
    pub stripes: usize,
    pub protected_blobs: u64,
    pub parity_objects: u64,
    pub unprotected_sealed: u64,
}

/// A blob or parity file on this Mac, masked and hashed as it is uploaded.
pub(crate) struct ObjectFile {
    pub file: std::fs::File,
    /// Parity is only stored masked.
    pub mask: Option<crate::crypto::SecretKey32>,
    /// Of the bytes as they are stored.
    pub sha512: Sha512,
}

#[async_trait::async_trait]
impl ObjectSource for ObjectFile {
    async fn read(&mut self, offset: u64, n: usize) -> Result<Bytes> {
        if offset == 0 {
            self.sha512 = Sha512::new();
        }
        let mut buf = vec![0u8; n];
        self.file.read_exact_at(&mut buf, offset)?;
        if let Some(key) = &self.mask {
            mask_xor(key, offset, &mut buf);
        }
        self.sha512.update(&buf);
        Ok(Bytes::from(buf))
    }
}

impl Vault {
    fn parity_dir(&self) -> PathBuf {
        self.dir.join("parity")
    }

    fn cache_files(&self, m: usize) -> ParityFiles {
        let d = self.parity_dir();
        ParityFiles {
            p: d.join("open-p.bin"),
            q: (m >= 2).then(|| d.join("open-q.bin")),
        }
    }

    /// Parity settings for new stripes: `(k, m)`, with `m = 0` meaning off.
    pub fn parity_params(&self) -> Result<(usize, usize)> {
        self.catalog.parity_params()
    }

    /// Change the stripe width and parity count for stripes opened from now on.
    pub async fn set_parity(&mut self, k: usize, m: usize) -> Result<()> {
        self.settings_change(|c| c.set_parity_params(k, m)).await
    }

    pub fn parity_status(&self) -> Result<ParityStatus> {
        let _one_moment = self.catalog.one_moment()?;
        let (k, m) = self.catalog.parity_params()?;
        let stripes = self.catalog.stripes()?;
        let mut protected = 0;
        for s in &stripes {
            protected += self.catalog.stripe_members(s.stripe_id)?.len() as u64;
        }
        Ok(ParityStatus {
            k,
            m,
            stripes: stripes.len(),
            protected_blobs: protected,
            parity_objects: self.catalog.all_parity()?.len() as u64,
            unprotected_sealed: self.catalog.unprotected_sealed()?.len() as u64,
        })
    }

    /// The local cache of `stripe`'s parity, if it is exactly the parity the catalog records.
    fn usable_cache(&self, stripe: &StripeRow) -> Result<Option<ParityFiles>> {
        let Some(c) = &self.state.parity_cache else {
            return Ok(None);
        };
        if c.stripe_id != stripe.stripe_id {
            return Ok(None);
        }
        let rows = self.catalog.parity_of(stripe.stripe_id)?;
        let ids: Vec<String> = rows.iter().map(|r| hex::encode(r.object_id)).collect();
        if rows.len() != stripe.m || ids != c.object_ids {
            return Ok(None);
        }
        let files = self.cache_files(stripe.m);
        for idx in files.indices() {
            let len = std::fs::metadata(files.path(idx).unwrap())
                .map(|m| m.len())
                .unwrap_or(0);
            if len != self.geometry.blob_size {
                return Ok(None);
            }
        }
        // One that cannot be read is as good as none.
        let Ok(sums) = files.sha512s() else {
            return Ok(None);
        };
        let hashes: Vec<String> = sums.iter().map(hex::encode).collect();
        Ok((hashes == c.sha512).then_some(files))
    }

    pub(crate) fn clear_parity_cache(&mut self) -> Result<()> {
        if self.state.parity_cache.take().is_some() {
            let f = self.cache_files(2);
            f.remove();
            self.save_state()?;
        }
        Ok(())
    }

    /// A parity transaction that can update existing stripes even when parity is now off (new
    /// stripes, if any, use the current width, or the defaults when off).
    pub(crate) fn parity_txn(&mut self) -> Result<ParityTxn> {
        let (k, m) = self.catalog.parity_params()?;
        let (k, m) = if m == 0 {
            (crate::parity::DEFAULT_K, crate::parity::DEFAULT_M)
        } else {
            (k, m)
        };
        ParityTxn::new(
            &self.parity_dir().join("work"),
            self.geometry.blob_size,
            k,
            m,
        )
    }

    /// Blobs among `blobs` that are stripe members.
    pub(crate) fn members_among(&self, blobs: &[[u8; 16]]) -> Result<Vec<[u8; 16]>> {
        let mut out = Vec::new();
        for b in blobs {
            if self.catalog.member_of(b)?.is_some() {
                out.push(*b);
            }
        }
        Ok(out)
    }

    /// Start a parity transaction for a write, or `None` when parity is off. With `continue_open`,
    /// new blobs continue the open stripe if this Mac's cache of its parity is current; otherwise
    /// they open a new stripe (nothing is downloaded either way).
    pub(crate) fn begin_parity(&mut self, continue_open: bool) -> Result<Option<ParityTxn>> {
        let (k, m) = self.catalog.parity_params()?;
        if m == 0 {
            return Ok(None);
        }
        let mut txn = ParityTxn::new(
            &self.parity_dir().join("work"),
            self.geometry.blob_size,
            k,
            m,
        )?;
        if continue_open
            && let Some(open) = self.catalog.open_stripe()?
            && let Some(cache) = self.usable_cache(&open)?
        {
            let used = self
                .catalog
                .stripe_members(open.stripe_id)?
                .into_iter()
                .map(|(p, _)| p)
                .collect();
            let stem = txn.next_stem();
            let files = cache.clone_to(txn.dir(), &stem)?;
            txn.add_existing(open.stripe_id, open.k, open.m, used, files, true);
        }
        Ok(Some(txn))
    }

    /// Download one parity object, check it against the SHA-512 the signed catalog records, and
    /// write it unmasked to `path`.
    async fn download_parity_into(&self, row: &ParityRow, path: &std::path::Path) -> Result<()> {
        let key = parity_key(&self.keys, &row.object_id);
        let f = std::fs::OpenOptions::new().write(true).open(path)?;
        let mut h = Sha512::new();
        let size = self.geometry.blob_size;
        let slice = self.settings.slice_size.max(1) as u64;
        let mut off = 0u64;
        while off < size {
            let len = slice.min(size - off);
            let (data, _) = read_around(
                &self.backend,
                &self.settings.retry,
                "download parity",
                &row.drive_file_id,
                (off, len),
                len as usize,
            )
            .await?;
            h.update(&data);
            let mut buf = data.to_vec();
            mask_xor(&key, off, &mut buf);
            f.write_all_at(&buf, off)?;
            crate::progress::Progress::add(&self.progress.bytes_downloaded, len);
            off += len;
        }
        let got: [u8; 64] = h.finalize().into();
        if got != row.sha512 {
            return Err(Error::Integrity(format!(
                "parity {} of group {} is damaged; run `locktight check` and `locktight repair`",
                row.idx.letter(),
                row.stripe_id
            )));
        }
        Ok(())
    }

    /// Bring an existing stripe's current parity into `txn`, from this Mac's cache if it is
    /// current, otherwise by downloading it.
    pub(crate) async fn load_stripe(&mut self, txn: &mut ParityTxn, stripe_id: i64) -> Result<()> {
        if txn.has(StripeKey::Existing(stripe_id)) {
            return Ok(());
        }
        let st = self
            .catalog
            .stripe(stripe_id)?
            .ok_or_else(|| Error::Integrity(format!("group {stripe_id} is not in the catalog")))?;
        let used = self
            .catalog
            .stripe_members(stripe_id)?
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        let stem = txn.next_stem();
        let files = match self.usable_cache(&st)? {
            Some(c) => c.clone_to(txn.dir(), &stem)?,
            None => {
                let files =
                    ParityFiles::create_zeroed(txn.dir(), &stem, st.m, self.geometry.blob_size)?;
                let rows = self.catalog.parity_of(stripe_id)?;
                if rows.len() != st.m {
                    return Err(Error::Integrity(format!(
                        "group {stripe_id} has {} parity objects, expected {}",
                        rows.len(),
                        st.m
                    )));
                }
                for row in &rows {
                    self.download_parity_into(row, files.path(row.idx).unwrap())
                        .await?;
                }
                files
            }
        };
        txn.add_existing(stripe_id, st.k, st.m, used, files, st.open);
        Ok(())
    }

    /// Read a whole blob as stored, checking its header and every frame's tag, and hand each
    /// verified slice of ciphertext to `f(offset, bytes)`.
    pub(crate) async fn read_blob_verified(
        &self,
        drive_file_id: &str,
        blob_id: &[u8; 16],
        mut f: impl FnMut(u64, &[u8]) -> Result<()>,
    ) -> Result<()> {
        let g = self.geometry;
        let damaged = || {
            Error::Integrity(format!(
                "blob {} is damaged or gone; run `locktight check` and `locktight repair`",
                crate::format::blob_name(blob_id)
            ))
        };
        let read = async |span| {
            let policy = &self.settings.retry;
            read_if_good(&self.backend, policy, "download blob", drive_file_id, span)
                .await?
                .map_err(|_| damaged())
        };
        let header = read((0, crate::consts::BLOB_HEADER_LEN as u64)).await?;
        match BlobHeader::decode(&self.keys, &header) {
            Ok(h) if h.blob_id == *blob_id => {}
            Err(e @ Error::NewerVersion(_)) => return Err(e),
            _ => return Err(damaged()),
        }
        f(0, &header)?;
        let per = (self.settings.slice_size / crate::consts::FRAME_CIPHERTEXT).max(1) as u64;
        let n = g.frame_count();
        let mut first = 0;
        while first < n {
            let last = (first + per).min(n);
            let (off, len) = g.ct_span(first, last);
            let ct = read((off, len)).await?;
            let keys = self.keys.clone();
            let bid = *blob_id;
            let ct2 = ct.clone();
            tokio::task::spawn_blocking(move || decrypt_frames(&keys, g, &bid, first, &ct2))
                .await
                .map_err(|e| Error::Backend(e.to_string()))?
                .map_err(|_| damaged())?;
            crate::progress::Progress::add(&self.progress.bytes_downloaded, len);
            f(off, &ct)?;
            first = last;
        }
        Ok(())
    }

    /// What folding `blobs` out of their stripes will cost. Blobs that are not stripe members are
    /// ignored.
    pub(crate) fn parity_removal_cost(&self, blobs: &[[u8; 16]]) -> Result<ParityRemovalCost> {
        let mut cost = ParityRemovalCost::default();
        let size = self.geometry.blob_size;
        let known = self.damage_known()?;
        for (stripe_id, leaving) in self.group_by_stripe(blobs)? {
            let st = self.catalog.stripe(stripe_id)?.unwrap();
            let members = self.catalog.stripe_members(stripe_id)?;
            let more = known.leaving_with(self, stripe_id, &leaving)?.len();
            if known.spoils(stripe_id, &leaving) && leaving.len() + more < members.len() {
                cost.stripes_updated += 1;
                cost.download_bytes += (members.len() - leaving.len() - more) as u64 * size;
                cost.upload_bytes += st.m as u64 * size;
                continue;
            }
            if leaving.len() + more == members.len() {
                cost.stripes_dropped += 1;
                cost.freed_bytes += st.m as u64 * size;
                continue;
            }
            cost.stripes_updated += 1;
            cost.download_bytes += leaving.len() as u64 * size;
            if self.usable_cache(&st)?.is_none() {
                cost.download_bytes += st.m as u64 * size;
            }
            cost.upload_bytes += st.m as u64 * size;
        }
        Ok(cost)
    }

    /// What the last check found damaged or gone, and no repair has fixed.
    pub(crate) fn damage_known(&self) -> Result<Known> {
        let Some(r) = self.last_check_report() else {
            return Ok(Known::default());
        };
        let id = |d: &crate::check::BlobDamage| hex::decode(&d.blob).ok()?.try_into().ok();
        Ok(Known {
            blobs: r.damaged_blobs.iter().filter_map(id).collect(),
            stripes: r.damaged_parity.iter().map(|d| d.stripe_id).collect(),
        })
    }

    pub(crate) fn group_by_stripe(
        &self,
        blobs: &[[u8; 16]],
    ) -> Result<BTreeMap<i64, Vec<Leaving>>> {
        let mut by: BTreeMap<i64, Vec<([u8; 16], usize)>> = BTreeMap::new();
        for b in blobs {
            if let Some((s, pos)) = self.catalog.member_of(b)? {
                by.entry(s).or_default().push((*b, pos));
            }
        }
        Ok(by)
    }

    /// Fold members that are leaving the vault out of their stripes' parity. Each one is
    /// downloaded in full and checked frame by frame first, so damaged bytes never reach parity.
    /// A stripe that loses every member is simply dropped (no download), unless blobs of this
    /// same transaction have joined it: then it stays, with those alone.
    ///
    /// What is known to be damaged cannot be folded out. Then the parity is made again from the
    /// blobs that stay, which are downloaded for it. One of these that is damaged as well leaves
    /// the stripe, too: repacking puts what is good in it into a new blob that has parity.
    pub(crate) async fn unfold_members(
        &mut self,
        txn: &mut ParityTxn,
        blobs: &[[u8; 16]],
    ) -> Result<()> {
        let known = self.damage_known()?;
        for (stripe_id, mut leaving) in self.group_by_stripe(blobs)? {
            let members = self.catalog.stripe_members(stripe_id)?;
            leaving.extend(known.leaving_with(self, stripe_id, &leaving)?);
            if leaving.len() == members.len() {
                let key = StripeKey::Existing(stripe_id);
                let Some(s) = txn.get(key).filter(|s| !s.added.is_empty()) else {
                    txn.drop_stripe(stripe_id, leaving.iter().map(|(b, _)| *b).collect());
                    continue;
                };
                // New blobs only join a stripe whose parity this Mac has. That is the parity of
                // exactly the members that leave, so nothing is downloaded here either.
                let st = self.catalog.stripe(stripe_id)?.ok_or_else(|| {
                    Error::Integrity(format!("group {stripe_id} is not in the catalog"))
                })?;
                if let Some(old) = self.usable_cache(&st)? {
                    s.files.fold_parity(&old)?;
                    for (blob_id, pos) in leaving {
                        txn.mark_removed(stripe_id, blob_id, pos);
                    }
                    continue;
                }
            }
            let renew = known.spoils(stripe_id, &leaving);
            match renew {
                true => self.empty_stripe(txn, stripe_id)?,
                false => self.load_stripe(txn, stripe_id).await?,
            }
            // Folding in and folding out are the same.
            let gone = |b: &[u8; 16]| leaving.iter().any(|(l, _)| l == b);
            let fold: Vec<Leaving> = (members.iter())
                .filter(|(_, b)| gone(b) != renew)
                .map(|(pos, b)| (*b, *pos))
                .collect();
            for (blob_id, pos) in fold {
                let row = self.catalog.blob(&blob_id)?.ok_or_else(|| {
                    Error::Integrity(format!(
                        "group member {} has no blob row",
                        hex::encode(blob_id)
                    ))
                })?;
                // Verify the whole blob before folding any of it out: bytes that fail their tag
                // must not reach parity. Slices are staged on disk, not in memory.
                let stage = txn.dir().join("leaving.bin");
                {
                    let f = std::fs::File::create(&stage)?;
                    self.read_blob_verified(&row.drive_file_id, &blob_id, |off, data| {
                        f.write_all_at(data, off)?;
                        Ok(())
                    })
                    .await?;
                }
                let f = std::fs::File::open(&stage)?;
                let size = self.geometry.blob_size;
                let step = self.settings.slice_size.max(1) as u64;
                let mut off = 0;
                while off < size {
                    let len = step.min(size - off) as usize;
                    let mut buf = vec![0u8; len];
                    f.read_exact_at(&mut buf, off)?;
                    txn.unfold_member_chunk(stripe_id, pos, off, &buf)?;
                    off += len as u64;
                }
                let _ = std::fs::remove_file(&stage);
            }
            for (blob_id, pos) in leaving {
                txn.mark_removed(stripe_id, blob_id, pos);
            }
        }
        Ok(())
    }

    /// Bring a stripe into `txn` as if none of the blobs that were in it before had been folded
    /// in. Those of this same transaction stay.
    fn empty_stripe(&mut self, txn: &mut ParityTxn, stripe_id: i64) -> Result<()> {
        let st = (self.catalog.stripe(stripe_id)?)
            .ok_or_else(|| Error::Integrity(format!("group {stripe_id} is not in the catalog")))?;
        if let Some(s) = txn.get(StripeKey::Existing(stripe_id)) {
            // It is here because this Mac has the parity of all that were in it.
            let old = self.usable_cache(&st)?.ok_or_else(|| {
                Error::Integrity(format!("this Mac lost the parity of group {stripe_id}"))
            })?;
            return s.files.fold_parity(&old);
        }
        let used = self.catalog.stripe_members(stripe_id)?;
        let used = used.into_iter().map(|(p, _)| p).collect();
        let stem = txn.next_stem();
        let files = ParityFiles::create_zeroed(txn.dir(), &stem, st.m, self.geometry.blob_size)?;
        txn.add_existing(stripe_id, st.k, st.m, used, files, st.open);
        Ok(())
    }

    /// Upload one unmasked parity file, masked, as a new object with a fresh name. Returns the
    /// object id, its storage id and the SHA-512 of the stored bytes.
    pub(crate) async fn upload_parity_file(
        &self,
        path: &std::path::Path,
    ) -> Result<([u8; 16], String, [u8; 64])> {
        let id = self.keys.names().new_parity_id();
        let key = parity_key(&self.keys, &id);
        let size = self.geometry.blob_size;
        let mut source = ObjectFile {
            file: std::fs::File::open(path)?,
            mask: Some(key),
            sha512: Sha512::new(),
        };
        let parity = NewObject {
            id: &id,
            total: size,
            chunk: self.settings.upload_chunk,
            beside: &[],
        };
        let policy = self.upload_retry();
        let drive_id =
            send_object(&self.backend, &policy, parity, &self.progress, &mut source).await?;
        Ok((id, drive_id, source.sha512.finalize().into()))
    }

    /// Upload the parity of every stripe the transaction changed (and that still holds data),
    /// as many at a time as blob uploads (`upload_concurrency`). Each parity file is as large
    /// as a blob, so on a fast line one at a time would leave most of it idle at the end of
    /// every upload. On failure, objects uploaded so far are deleted again.
    pub(crate) async fn upload_parity(&self, txn: &ParityTxn) -> Result<Vec<NewParity>> {
        use futures::StreamExt;
        let mut out: Vec<NewParity> = Vec::new();
        let jobs: Vec<(StripeKey, ParityIdx, PathBuf)> = txn
            .changed()
            .filter(|s| !s.used.is_empty())
            .flat_map(|s| {
                s.files
                    .indices()
                    .into_iter()
                    .map(move |i| (s.key, i, s.files.path(i).unwrap().to_path_buf()))
            })
            .collect();
        if !jobs.is_empty() {
            self.progress.set_phase("uploading parity");
        }
        let at_once = self.settings.upload_concurrency.max(1);
        let mut results = futures::stream::iter(jobs)
            .map(|(key, idx, path)| async move { (key, idx, self.upload_parity_file(&path).await) })
            .buffer_unordered(at_once);
        let mut first_err = None;
        while let Some((key, idx, r)) = results.next().await {
            match r {
                Ok((object_id, drive_file_id, sha512)) => out.push(NewParity {
                    key,
                    idx,
                    object_id,
                    drive_file_id,
                    sha512,
                }),
                // Let the uploads already running finish, so none is left half done, then
                // delete everything this transaction uploaded.
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        if let Some(e) = first_err {
            self.delete_new_parity(&out).await;
            return Err(e);
        }
        Ok(out)
    }

    /// Best effort: delete parity objects a failed transaction uploaded.
    pub(crate) async fn delete_new_parity(&self, uploaded: &[NewParity]) {
        let ids: Vec<String> = uploaded.iter().map(|p| p.drive_file_id.clone()).collect();
        crate::backend::delete_unfinished(&self.backend, &ids).await;
    }

    /// Record the transaction in the catalog. Call inside the commit transaction, after the
    /// blobs it adds have been inserted; `new_blob_ids` maps pack-output indexes to blob ids.
    pub(crate) fn apply_parity(
        &self,
        txn: &ParityTxn,
        uploaded: &[NewParity],
        new_blob_ids: &[[u8; 16]],
    ) -> Result<HashMap<StripeKey, i64>> {
        let c = &self.catalog;
        let prev_open = c.open_stripe()?.map(|s| s.stripe_id);
        let final_open = txn.final_open().map(|s| s.key);
        let mut ids = HashMap::new();
        for s in txn.changed() {
            let id = match s.key {
                StripeKey::Existing(id) => id,
                StripeKey::New(_) => c.insert_stripe(s.k, s.m, false)?,
            };
            ids.insert(s.key, id);
            for (blob, _) in &s.removed {
                c.remove_member(blob)?;
            }
            for (bi, pos) in &s.added {
                c.add_member(&new_blob_ids[*bi], id, *pos)?;
            }
            for old in c.parity_of(id)? {
                c.queue_delete(&old.drive_file_id, "replaced parity")?;
            }
            c.delete_parity(id)?;
            if s.used.is_empty() {
                c.delete_stripe(id)?;
                continue;
            }
            let mut n = 0;
            for p in uploaded.iter().filter(|p| p.key == s.key) {
                c.set_parity(&ParityRow {
                    stripe_id: id,
                    idx: p.idx,
                    object_id: p.object_id,
                    drive_file_id: p.drive_file_id.clone(),
                    sha512: p.sha512,
                })?;
                n += 1;
            }
            if n != s.m {
                return Err(Error::Integrity(format!(
                    "group {id}: {n} parity objects uploaded, expected {}",
                    s.m
                )));
            }
            c.set_stripe_open(id, Some(s.key) == final_open)?;
        }
        for (stripe_id, blobs) in txn.dropped() {
            for b in blobs {
                c.remove_member(b)?;
            }
            for old in c.parity_of(*stripe_id)? {
                c.queue_delete(&old.drive_file_id, "parity of an emptied group")?;
            }
            c.delete_stripe(*stripe_id)?;
        }
        // Exactly one stripe stays open: if new blobs went to a stripe of their own, the one that
        // was open before is closed (another Mac's cache of it is useless now anyway).
        if let Some(p) = prev_open
            && txn.opened_new()
            && final_open != Some(StripeKey::Existing(p))
            && c.stripe(p)?.is_some()
        {
            c.set_stripe_open(p, false)?;
        }
        Ok(ids)
    }

    /// After the commit: keep the open stripe's new parity as this Mac's cache, and drop a cache
    /// the commit made stale.
    pub(crate) fn finish_parity(
        &mut self,
        mut txn: ParityTxn,
        ids: &HashMap<StripeKey, i64>,
        uploaded: &[NewParity],
    ) -> Result<()> {
        let final_open = txn.final_open().filter(|s| s.changed()).map(|s| s.key);
        if let Some(key) = final_open {
            let i = txn.stripes.iter().position(|s| s.key == key).unwrap();
            let work = txn.stripes.remove(i);
            let id = ids[&key];
            self.cache_files(2).remove();
            let files = work.files.rename_to(&self.parity_dir(), "open")?;
            let mut object_ids = Vec::new();
            for idx in files.indices() {
                let p = uploaded
                    .iter()
                    .find(|p| p.key == key && p.idx == idx)
                    .ok_or_else(|| Error::Integrity("open group parity was not uploaded".into()))?;
                object_ids.push(hex::encode(p.object_id));
            }
            let sha512 = files.sha512s()?.iter().map(hex::encode).collect();
            self.state.parity_cache = Some(ParityCache {
                stripe_id: id,
                object_ids,
                sha512,
            });
            self.save_state()?;
        } else if let Some(c) = &self.state.parity_cache {
            let still_open = self
                .catalog
                .open_stripe()?
                .map(|s| s.stripe_id == c.stripe_id)
                .unwrap_or(false);
            let touched = ids.values().any(|&id| id == c.stripe_id)
                || txn.dropped().iter().any(|(id, _)| *id == c.stripe_id);
            if !still_open || touched {
                self.clear_parity_cache()?;
            }
        }
        txn.discard();
        Ok(())
    }

    /// This vault's parity objects in the LockTight folder.
    pub async fn remote_parity(&self) -> Result<Vec<([u8; 16], ObjectInfo)>> {
        Ok(self
            .remote_objects()
            .await?
            .into_iter()
            .filter_map(|(n, o)| match n {
                ObjectName::Parity(id) => Some((id, o)),
                _ => None,
            })
            .collect())
    }

    /// Delete objects queued by earlier commits, once the snapshot that dropped them is uploaded.
    pub(crate) async fn process_pending_deletes(&mut self) -> Result<usize> {
        if self.state.uploaded_version < self.version() {
            return Ok(0);
        }
        let pending = self.catalog.pending_deletes()?;
        for id in &pending {
            retry(&self.settings.retry, "delete replaced object", || {
                self.backend.delete(id)
            })
            .await?;
            self.catalog.clear_pending_delete(id)?;
        }
        Ok(pending.len())
    }
}

/// Result of [`Vault::audit_parity`].
#[derive(Clone, Debug, Default)]
pub struct ParityAudit {
    pub stripes: usize,
    pub members: usize,
    pub problems: Vec<String>,
    pub unprotected_sealed: usize,
}

impl Vault {
    /// The catalog's stripe bookkeeping, checked without downloading anything.
    pub fn parity_bookkeeping_errors(&self) -> Result<Vec<String>> {
        let c = &self.catalog;
        let mut out = Vec::new();
        let stripes = c.stripes()?;
        if stripes.iter().filter(|s| s.open).count() > 1 {
            out.push("more than one group is open".into());
        }
        for st in &stripes {
            let id = st.stripe_id;
            let members = c.stripe_members(id)?;
            if members.is_empty() {
                out.push(format!("group {id} has no members"));
            }
            for (pos, b) in &members {
                if *pos >= st.k {
                    out.push(format!(
                        "group {id}: position {pos} is outside width {}",
                        st.k
                    ));
                }
                match c.blob(b)? {
                    Some(r) if r.state == BlobState::Sealed => {}
                    Some(r) => out.push(format!(
                        "group {id}: member {} is {:?}, not sealed",
                        hex::encode(b),
                        r.state
                    )),
                    None => out.push(format!(
                        "group {id}: member {} has no blob row",
                        hex::encode(b)
                    )),
                }
            }
            let rows = c.parity_of(id)?.len();
            if rows != st.m {
                out.push(format!(
                    "group {id} has {rows} parity objects, expected {}",
                    st.m
                ));
            }
        }
        Ok(out)
    }

    /// Recompute every stripe's parity from its members' bytes on the backend and compare it with
    /// the stored parity, and check the catalog's stripe bookkeeping. Downloads every member: a
    /// diagnostic (used by the tests); `locktight check` is the resumable version.
    pub async fn audit_parity(&self) -> Result<ParityAudit> {
        let c = &self.catalog;
        let mut a = ParityAudit {
            unprotected_sealed: c.unprotected_sealed()?.len(),
            ..Default::default()
        };
        let stripes = c.stripes()?;
        a.stripes = stripes.len();
        a.problems = self.parity_bookkeeping_errors()?;
        let size = self.geometry.blob_size;
        let slice = self.settings.slice_size.max(1) as u64;
        for st in &stripes {
            let id = st.stripe_id;
            let members = c.stripe_members(id)?;
            a.members += members.len();
            let mut locs = Vec::new();
            for (pos, b) in &members {
                if let Some(r) = c.blob(b)?
                    && r.state == BlobState::Sealed
                {
                    locs.push((*pos, r.drive_file_id));
                }
            }
            let rows = c.parity_of(id)?;
            if rows.len() != st.m || locs.len() != members.len() {
                continue;
            }
            let mut hashers: Vec<Sha512> = rows.iter().map(|_| Sha512::new()).collect();
            let mut mismatch = vec![false; rows.len()];
            let mut off = 0u64;
            while off < size {
                let len = slice.min(size - off);
                let mut p = vec![0u8; len as usize];
                let mut q = vec![0u8; len as usize];
                for (pos, fid) in &locs {
                    let d = retry(&self.settings.retry, "audit read", || {
                        self.backend.read_range(fid, off, len)
                    })
                    .await?;
                    crate::parity::fold(&mut p, Some(&mut q), *pos, &d);
                }
                for (i, row) in rows.iter().enumerate() {
                    let stored = retry(&self.settings.retry, "audit read", || {
                        self.backend.read_range(&row.drive_file_id, off, len)
                    })
                    .await?;
                    hashers[i].update(&stored);
                    let mut plain = stored.to_vec();
                    mask_xor(&parity_key(&self.keys, &row.object_id), off, &mut plain);
                    let want = if row.idx == ParityIdx::P { &p } else { &q };
                    if &plain != want {
                        mismatch[i] = true;
                    }
                }
                off += len;
            }
            for (i, row) in rows.iter().enumerate() {
                let h: [u8; 64] = std::mem::take(&mut hashers[i]).finalize().into();
                if h != row.sha512 {
                    a.problems.push(format!(
                        "group {id}: parity {} does not match its recorded SHA-512",
                        row.idx.letter()
                    ));
                }
                if mismatch[i] {
                    a.problems.push(format!(
                        "group {id}: parity {} does not match its members",
                        row.idx.letter()
                    ));
                }
            }
        }
        Ok(a)
    }
}
