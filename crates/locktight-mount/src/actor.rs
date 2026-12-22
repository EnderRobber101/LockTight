//! The unlocked vault lives on its own thread and runs one job at a time.
//!
//! The core's vault futures are not `Send` (they hold catalog references across awaits), so
//! they cannot run on the NFS server's multi-threaded runtime. Jobs are closures that receive
//! `&mut Vault` and run on a single-threaded runtime here; their results come back over a
//! channel. Running one job at a time is also exactly the serialization vault writes need.

use futures::future::LocalBoxFuture;
use locktight_core::vault::Vault;
use locktight_core::{Error, Result};

type Job = Box<dyn for<'a> FnOnce(&'a mut Vault) -> LocalBoxFuture<'a, ()> + Send>;

pub struct VaultActor {
    tx: tokio::sync::mpsc::UnboundedSender<Job>,
}

impl VaultActor {
    /// `speed`: the internet speed mode. Before each job its upload and download limits are
    /// copied into the vault's settings, so uploads, restores and checks follow the mode.
    pub fn spawn(
        mut vault: Vault,
        speed: std::sync::Arc<crate::speed::SpeedCell>,
    ) -> Result<VaultActor> {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Job>();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        std::thread::Builder::new()
            .name("locktight-vault".into())
            .spawn(move || {
                let local = tokio::task::LocalSet::new();
                local.block_on(&rt, async move {
                    while let Some(job) = rx.recv().await {
                        let s = speed.get();
                        vault.settings.upload_concurrency = s.uploads();
                        vault.settings.download_concurrency = s.downloads();
                        job(&mut vault).await;
                    }
                });
            })?;
        Ok(VaultActor { tx })
    }

    /// Run `f` with the vault and return its result.
    pub async fn run<R, F>(&self, f: F) -> Result<R>
    where
        R: Send + 'static,
        F: for<'a> FnOnce(&'a mut Vault) -> LocalBoxFuture<'a, Result<R>> + Send + 'static,
    {
        let (otx, orx) = tokio::sync::oneshot::channel();
        let job: Job = Box::new(move |v| {
            Box::pin(async move {
                let r = f(v).await;
                let _ = otx.send(r);
            })
        });
        self.tx
            .send(job)
            .map_err(|_| Error::Backend("the vault thread has stopped".into()))?;
        orx.await
            .map_err(|_| Error::Backend("the vault thread dropped a job".into()))?
    }
}
