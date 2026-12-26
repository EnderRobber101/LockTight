//! A restore needs the backup's settings and the list of a version, both small files. If they are
//! damaged, all the data beside them is of no use. This Mac cannot open them, but it knows what
//! it wrote and has everything that is in them. So each run looks at them first and writes again
//! what is damaged or gone.

use super::*;
use sha2::Sha256;

/// The lists in storage, by version. There can be several copies of one: an upload whose answer
/// was lost is sent again.
pub(super) type Lists = BTreeMap<u64, Vec<ObjectInfo>>;

pub(super) fn list_sum(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// The contents of a version's list. `envelopes` are the sealed keys of the runs whose data it
/// uses.
pub(super) fn version_index(
    backup_id: &str,
    row: (u64, i64),
    about: About,
    files: Vec<FileRec>,
    pieces: &HashMap<i64, PieceRec>,
    envelopes: &HashMap<u64, Vec<u8>>,
) -> Result<VersionIndex> {
    use base64::Engine;
    let used: BTreeSet<i64> = files
        .iter()
        .flat_map(|f| f.ext.iter().map(|e| e.0))
        .collect();
    let pieces: Vec<PieceRec> = used
        .iter()
        .filter_map(|id| pieces.get(id).cloned())
        .collect();
    let b64e = base64::engine::general_purpose::STANDARD;
    let mut runs = Vec::new();
    for r in pieces.iter().map(|pc| pc.run).collect::<BTreeSet<u64>>() {
        let env = envelopes
            .get(&r)
            .ok_or_else(|| Error::Integrity(format!("this Mac has no sealed key for run {r}")))?;
        runs.push((r, b64e.encode(env)));
    }
    Ok(VersionIndex {
        format: INDEX_FORMAT,
        backup_id: backup_id.into(),
        version: row.0,
        created_at: row.1,
        roots: about.roots,
        runs,
        pieces,
        files,
        unread: about.unread,
    })
}

impl Backup {
    /// Write the settings again if no whole copy is among `there`. What is there stays: it could
    /// be of another backup that uses the same key.
    ///
    /// There are two copies. A Mac that was lost cannot write them again, and a backup is for that
    /// day above all. If there is only one, this returns its object. The second is written when
    /// the run has made its version ([`Backup::second_settings`]), because a run that fails should
    /// leave the storage as it was.
    pub(super) async fn mend_settings(
        &mut self,
        there: &[ObjectInfo],
        rep: &mut RunReport,
    ) -> Result<Option<String>> {
        let g = self.generations()?.remove(0);
        // An older LockTight did not note what it wrote.
        let unknown = g.settings_sums.is_empty()
            && there.iter().any(|o| {
                let same_size = o.size == SMALL_OBJECT_SIZE;
                same_size && o.name == g.settings_name
            });
        let mut whole = Vec::new();
        for o in there {
            if self.wrote(&g, o).await? {
                whole.push(o);
            }
        }
        match whole[..] {
            [] if !unknown => {}
            [one] => return Ok(Some(one.id.clone())),
            _ => return Ok(None),
        }
        let was_there = there.iter().any(|o| o.name == g.settings_name);
        let mut state = self.state.clone();
        let id = self.create_settings(&mut state, true).await?;
        self.state = state;
        self.save()?;
        rep.warnings.push(format!(
            "the backup's settings file was {}, and nothing could have been restored without it. \
             It was written again",
            if was_there { "damaged" } else { "missing" }
        ));
        Ok(Some(id))
    }

    /// Put a copy of the settings beside the good ones in the object `id`. One is enough for this
    /// run, so it does not fail because of the second. The next run tries again.
    pub(super) async fn second_settings(&self, id: &str) {
        if let Err(e) = self.copy_settings(id).await {
            tracing::warn!("a second copy of the backup's settings: {e}");
        }
    }

    async fn copy_settings(&self, id: &str) -> Result<()> {
        let data = self.read_small(id, SMALL_OBJECT_SIZE).await?;
        if !(self.state.settings_sums).contains(&hex::encode(sha512(&data))) {
            return Ok(()); // the next run looks at them again
        }
        let name = settings_name(&self.state.public);
        let copy = retry(&self.params.retry, "upload backup settings", || {
            self.backend
                .create_named(ObjectKind::VaultConfig, &name, data.clone())
        })
        .await?;
        if self.read_small(&copy, SMALL_OBJECT_SIZE).await? != data {
            self.take_back(&copy).await;
        }
        Ok(())
    }

    /// Leave only whole lists in `lists`, and write one again if everything else that its version
    /// needs is there. Returns the damaged copies.
    pub(super) async fn mend_lists(
        &mut self,
        lists: &mut Lists,
        blobs: &HashMap<String, Vec<ObjectInfo>>,
        rep: &mut RunReport,
    ) -> Result<Vec<ObjectInfo>> {
        let now = now_unix();
        let listed = lists.keys().next_back().copied().unwrap_or(0);
        let mut damaged = Vec::new();
        for v in self.db.versions()? {
            let sum = self.state.lists.get(&v.version).cloned();
            let mut whole = Vec::new();
            let mut bad = Vec::new();
            for o in lists.remove(&v.version).unwrap_or_default() {
                match &sum {
                    Some(s) if !self.is_whole(&o, s).await? => bad.push(o),
                    _ => whole.push(o),
                }
            }
            if whole.is_empty()
                && !(bad.is_empty() && is_late(&v, listed, now))
                && self.data_is_there(&v, blobs)?
                && let Some(data) = self.list_again(&v)?
            {
                whole.push(self.put_list_again(&v, data).await?);
                rep.warnings.push(format!(
                    "the list of files of version {} (made {}) was {}. It was written again",
                    v.version,
                    key::local_date(v.created_at),
                    if bad.is_empty() { "missing" } else { "damaged" }
                ));
            }
            damaged.extend(bad);
            if !whole.is_empty() {
                lists.insert(v.version, whole);
            }
        }
        Ok(damaged)
    }

    /// Whether `o` has the contents with this checksum. Google says what it has; a file on a disk
    /// is read.
    async fn is_whole(&self, o: &ObjectInfo, sum: &str) -> Result<bool> {
        if let Some(s) = &o.sha256 {
            return Ok(s == sum);
        }
        let there = self.read_if_good(o).await?;
        Ok(there.is_ok_and(|data| list_sum(&data) == sum))
    }

    /// Whether storage has every blob that the version uses, as far as is known.
    fn data_is_there(
        &self,
        v: &VersionRow,
        there: &HashMap<String, Vec<ObjectInfo>>,
    ) -> Result<bool> {
        let (pieces, blobs) = (self.db.pieces()?, self.db.blobs()?);
        Ok((self.db.files(v.version)?.iter())
            .flat_map(|f| &f.ext)
            .all(|(id, _, _)| {
                pieces.get(id).is_some_and(|pc| {
                    pc.segs.iter().all(|(name, _, _)| {
                        blobs
                            .get(name)
                            .is_some_and(|b| !b.damaged && recorded(b, there.get(name)))
                    })
                })
            }))
    }

    /// The list of a version from this Mac's record, sealed with a key of its own. `None` for a
    /// version whose record does not have all of it.
    fn list_again(&self, v: &VersionRow) -> Result<Option<Vec<u8>>> {
        let Some(about) = self.db.about(v.version)? else {
            return Ok(None);
        };
        let idx = version_index(
            &self.state.backup_id,
            (v.version, v.created_at),
            about,
            self.db.files(v.version)?,
            &self.db.pieces()?,
            &self.db.run_envelopes()?,
        )?;
        let k = SecretKey32::random();
        let env = envelope_bytes(&hybrid_seal(
            &self.state.public,
            &run_aad(&self.state.backup_id, v.version),
            k.expose(),
        )?);
        encode_index(&idx, &env, k.expose(), &self.signer()?).map(Some)
    }

    async fn put_list_again(&mut self, v: &VersionRow, data: Vec<u8>) -> Result<ObjectInfo> {
        let data = bytes::Bytes::from(data);
        let sum = list_sum(&data);
        // Noted first: whatever is there now is of no use in any case.
        self.state.lists.insert(v.version, sum.clone());
        self.save()?;
        let id = retry(&self.params.retry, "write a list again", || {
            let data = data.clone();
            self.backend
                .create_named(ObjectKind::Catalog, &v.object_name, data)
        })
        .await?;
        Ok(ObjectInfo {
            name: v.object_name.clone(),
            id,
            size: data.len() as u64,
            sha256: Some(sum),
        })
    }
}

/// Whether the copy on record is among `copies`.
pub(super) fn recorded(b: &BlobRec, copies: Option<&Vec<ObjectInfo>>) -> bool {
    copies.is_some_and(|l| l.iter().any(|o| o.id == b.object_id))
}

/// A version that was just made may only not be listed yet. One from a later time was made while
/// this Mac's clock was wrong.
pub(super) fn is_late(v: &VersionRow, listed: u64, now: i64) -> bool {
    v.version > listed && (now - v.created_at).abs() < 3600
}
