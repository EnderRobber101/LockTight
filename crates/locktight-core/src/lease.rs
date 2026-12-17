//! Single-writer lease (`lock.json` on Drive). Drive has no compare-and-swap, so acquisition is
//! write-then-verify after a settle delay; commits additionally check that no newer catalog
//! snapshot appeared. The record holds only a random install id (no hostname or user name).

use crate::backend::{DynBackend, LOCK_NAME, ObjectKind, RetryPolicy, retry};
use crate::catalog::now_unix;
use crate::error::{Error, Result};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct LockRecord {
    holder: String,
    nonce: String,
    acquired_at: i64,
    expires_at: i64,
}

pub struct Lease {
    backend: DynBackend,
    holder: String,
    nonce: String,
    retry: RetryPolicy,
    refresher: Option<tokio::task::JoinHandle<()>>,
}

async fn read_lock(backend: &DynBackend, policy: &RetryPolicy) -> Result<Option<LockRecord>> {
    let b = retry(policy, "read lock", || backend.get_named(ObjectKind::Lock, LOCK_NAME)).await?;
    Ok(b.and_then(|b| serde_json::from_slice(&b).ok()))
}

async fn write_lock(backend: &DynBackend, policy: &RetryPolicy, rec: &LockRecord) -> Result<()> {
    let data = Bytes::from(serde_json::to_vec(rec)?);
    retry(policy, "write lock", || backend.put_named(ObjectKind::Lock, LOCK_NAME, data.clone())).await?;
    Ok(())
}

impl Lease {
    pub async fn acquire(
        backend: DynBackend,
        holder: &str,
        lease_secs: u64,
        settle: Duration,
        force: bool,
        policy: RetryPolicy,
    ) -> Result<Lease> {
        let now = now_unix();
        if let Some(rec) = read_lock(&backend, &policy).await?
            && rec.holder != holder
            && rec.expires_at > now
            && !force
        {
            let mins = (rec.expires_at - now + 59) / 60;
            return Err(Error::Locked(format!("lease held by install {} for ~{mins} more min", rec.holder)));
        }
        let nonce = hex::encode(crate::crypto::random_array::<8>());
        let rec = LockRecord {
            holder: holder.to_string(),
            nonce: nonce.clone(),
            acquired_at: now,
            expires_at: now + lease_secs as i64,
        };
        write_lock(&backend, &policy, &rec).await?;
        if !settle.is_zero() {
            tokio::time::sleep(settle).await;
            match read_lock(&backend, &policy).await? {
                Some(r) if r.holder == holder && r.nonce == nonce => {}
                Some(r) => return Err(Error::Locked(format!("lost the lease race to install {}", r.holder))),
                None => return Err(Error::Locked("lease disappeared while acquiring".into())),
            }
        }
        let b2 = backend.clone();
        let rec2 = rec.clone();
        let refresher = tokio::spawn(async move {
            let every = Duration::from_secs((lease_secs / 3).max(1));
            loop {
                tokio::time::sleep(every).await;
                let mut r = rec2.clone();
                r.expires_at = now_unix() + lease_secs as i64;
                if let Err(e) = write_lock(&b2, &policy, &r).await {
                    tracing::warn!("could not refresh vault lease: {e}");
                }
            }
        });
        Ok(Lease { backend, holder: holder.to_string(), nonce, retry: policy, refresher: Some(refresher) })
    }

    pub async fn release(mut self) -> Result<()> {
        if let Some(r) = self.refresher.take() {
            r.abort();
        }
        let rec = LockRecord { holder: self.holder.clone(), nonce: self.nonce.clone(), acquired_at: 0, expires_at: 0 };
        write_lock(&self.backend, &self.retry, &rec).await
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(r) = self.refresher.take() {
            r.abort();
        }
    }
}
