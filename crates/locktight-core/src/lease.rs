//! Single-writer lease. Drive has no compare-and-swap, so acquisition is write-then-verify after a
//! settle delay; commits additionally check that no newer catalog snapshot appeared. The record
//! holds only a random install id (no hostname or user name), and on Drive it is encrypted:
//!
//! ```text
//! salt (32) || AES-256-GCM(HKDF(MK, salt), padded JSON record) (+16)    exactly 1 MiB
//! ```
//!
//! under a keyed, random-looking name (see [`crate::names`]).

use crate::backend::{DynBackend, ObjectKind, RetryPolicy, retry};
use crate::catalog::now_unix;
use crate::consts::{AAD_LOCK_OBJECT, SMALL_OBJECT_SIZE, TAG_LEN};
use crate::crypto::{VaultKeys, open_once, pad_to, random_array, seal_once, unpad};
use crate::error::{Error, Result};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;

/// Encrypts and decrypts the lease record. Cheap to clone.
#[derive(Clone)]
pub struct LockCodec {
    keys: Arc<VaultKeys>,
    name: String,
}

impl LockCodec {
    pub fn new(keys: Arc<VaultKeys>) -> Self {
        let name = keys.names().lock();
        LockCodec { keys, name }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    fn seal(&self, json: &[u8]) -> Result<Bytes> {
        let salt = random_array::<32>();
        let pt = pad_to(json, SMALL_OBJECT_SIZE as usize - 32 - TAG_LEN)?;
        let ct = seal_once(&self.keys.lock_key(&salt), AAD_LOCK_OBJECT, &pt);
        Ok(Bytes::from([salt.as_slice(), &ct].concat()))
    }

    fn open(&self, data: &[u8]) -> Option<Vec<u8>> {
        let salt: [u8; 32] = data.get(..32)?.try_into().ok()?;
        let pt = open_once(&self.keys.lock_key(&salt), AAD_LOCK_OBJECT, &data[32..]).ok()?;
        unpad(&pt).ok().map(|b| b.to_vec())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct LockRecord {
    holder: String,
    nonce: String,
    acquired_at: i64,
    expires_at: i64,
}

pub struct Lease {
    backend: DynBackend,
    codec: LockCodec,
    holder: String,
    nonce: String,
    retry: RetryPolicy,
    lease_secs: u64,
    settle: Duration,
    refresher: Option<tokio::task::JoinHandle<()>>,
    /// Set by the refresher when the record on the storage provider is no longer ours (another
    /// Mac took over, e.g. with `--force-unlock`). Publishing then refuses.
    lost: Arc<std::sync::atomic::AtomicBool>,
}

/// A record that does not decrypt (tampered, or written by something else) counts as no lease.
async fn read_lock(
    backend: &DynBackend,
    codec: &LockCodec,
    policy: &RetryPolicy,
) -> Result<Option<LockRecord>> {
    let b = retry(policy, "read lock", || {
        backend.get_named(ObjectKind::Lock, codec.name())
    })
    .await?;
    Ok(b.and_then(|b| codec.open(&b))
        .and_then(|j| serde_json::from_slice(&j).ok()))
}

async fn write_lock(
    backend: &DynBackend,
    codec: &LockCodec,
    policy: &RetryPolicy,
    rec: &LockRecord,
) -> Result<()> {
    let data = codec.seal(&serde_json::to_vec(rec)?)?;
    retry(policy, "write lock", || {
        backend.put_named(ObjectKind::Lock, codec.name(), data.clone())
    })
    .await?;
    Ok(())
}

/// Who holds the lease now, if anyone: (install id, expiry as Unix seconds). An expired or
/// unreadable record counts as nobody.
pub async fn current_holder(
    backend: &DynBackend,
    codec: &LockCodec,
    policy: &RetryPolicy,
) -> Result<Option<(String, i64)>> {
    Ok(read_lock(backend, codec, policy)
        .await?
        .filter(|r| r.expires_at > now_unix())
        .map(|r| (r.holder, r.expires_at)))
}

impl Lease {
    pub async fn acquire(
        backend: DynBackend,
        codec: LockCodec,
        holder: &str,
        lease_secs: u64,
        settle: Duration,
        force: bool,
        policy: RetryPolicy,
    ) -> Result<Lease> {
        let now = now_unix();
        // A live record with our own install id is a crashed earlier run on this Mac: the
        // per-vault write gate (taken before the lease) rules out a second live process here.
        if let Some(rec) = read_lock(&backend, &codec, &policy).await?
            && rec.holder != holder
            && rec.expires_at > now
            && !force
        {
            let mins = (rec.expires_at - now + 59) / 60;
            return Err(Error::Locked(format!(
                "lease held by install {} for ~{mins} more min",
                rec.holder
            )));
        }
        let nonce = hex::encode(crate::crypto::random_array::<8>());
        let rec = LockRecord {
            holder: holder.to_string(),
            nonce: nonce.clone(),
            acquired_at: now,
            expires_at: now + lease_secs as i64,
        };
        write_lock(&backend, &codec, &policy, &rec).await?;
        if !settle.is_zero() {
            tokio::time::sleep(settle).await;
            match read_lock(&backend, &codec, &policy).await? {
                Some(r) if r.holder == holder && r.nonce == nonce => {}
                Some(r) => {
                    return Err(Error::Locked(format!(
                        "lost the lease race to install {}",
                        r.holder
                    )));
                }
                None => return Err(Error::Locked("lease disappeared while acquiring".into())),
            }
        }
        let b2 = backend.clone();
        let c2 = codec.clone();
        let rec2 = rec.clone();
        let lost = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let lost2 = lost.clone();
        let refresher = tokio::spawn(async move {
            let every = Duration::from_secs((lease_secs / 3).max(1));
            loop {
                tokio::time::sleep(every).await;
                // Refresh only a record that is still ours; never overwrite another holder.
                match read_lock(&b2, &c2, &policy).await {
                    Ok(Some(cur)) if cur.holder == rec2.holder && cur.nonce == rec2.nonce => {}
                    Ok(_) => {
                        tracing::warn!("the vault lease was taken over by another install");
                        lost2.store(true, std::sync::atomic::Ordering::SeqCst);
                        return;
                    }
                    Err(e) => {
                        tracing::warn!("could not read the vault lease: {e}");
                        continue;
                    }
                }
                let mut r = rec2.clone();
                r.expires_at = now_unix() + lease_secs as i64;
                if let Err(e) = write_lock(&b2, &c2, &policy, &r).await {
                    tracing::warn!("could not refresh vault lease: {e}");
                }
            }
        });
        Ok(Lease {
            backend,
            codec,
            holder: holder.to_string(),
            nonce,
            retry: policy,
            lease_secs,
            settle,
            refresher: Some(refresher),
            lost,
        })
    }

    /// Confirm the lease is still ours before publishing: the refresher has not seen another
    /// holder, and the record on the storage provider still carries our nonce. One that ran out,
    /// because this Mac slept or was offline, is renewed first: another Mac may be about to take
    /// it at this very moment.
    pub async fn confirm(&self) -> Result<()> {
        if self.lost.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(Error::Locked(
                "the lease was taken over by another install".into(),
            ));
        }
        match read_lock(&self.backend, &self.codec, &self.retry).await? {
            Some(mut r) if r.holder == self.holder && r.nonce == self.nonce => {
                if r.expires_at > now_unix() {
                    return Ok(());
                }
                r.expires_at = now_unix() + self.lease_secs as i64;
                write_lock(&self.backend, &self.codec, &self.retry, &r).await?;
                tokio::time::sleep(self.settle).await;
                match read_lock(&self.backend, &self.codec, &self.retry).await? {
                    Some(r) if r.holder == self.holder && r.nonce == self.nonce => Ok(()),
                    _ => {
                        self.lost.store(true, std::sync::atomic::Ordering::SeqCst);
                        Err(Error::Locked(
                            "the lease ran out, and another install took it".into(),
                        ))
                    }
                }
            }
            Some(r) => {
                self.lost.store(true, std::sync::atomic::Ordering::SeqCst);
                Err(Error::Locked(format!(
                    "the lease was taken over by install {}",
                    r.holder
                )))
            }
            None => Err(Error::Locked("the lease disappeared".into())),
        }
    }

    /// Stops refreshing without writing anything, for when the lease object itself is about to
    /// be removed (`Vault::destroy`). Waits for a refresh in flight so none lands afterwards.
    pub async fn abandon(mut self) {
        if let Some(r) = self.refresher.take() {
            r.abort();
            let _ = r.await;
        }
    }

    pub async fn release(mut self) -> Result<()> {
        if let Some(r) = self.refresher.take() {
            r.abort();
            let _ = r.await;
        }
        // Clear only our own record: if another install holds the lease now, leave it alone.
        match read_lock(&self.backend, &self.codec, &self.retry).await? {
            Some(cur) if cur.holder == self.holder && cur.nonce == self.nonce => {}
            _ => return Ok(()),
        }
        let rec = LockRecord {
            holder: self.holder.clone(),
            nonce: self.nonce.clone(),
            acquired_at: 0,
            expires_at: 0,
        };
        write_lock(&self.backend, &self.codec, &self.retry, &rec).await
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(r) = self.refresher.take() {
            r.abort();
        }
    }
}
