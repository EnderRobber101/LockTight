//! A Mac that goes to sleep in the middle of its work and wakes up later. For the program nothing
//! happens in between, but the world has moved on: connections are gone, the lease has run out,
//! and another Mac may have taken the vault over.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use locktight_core::Error;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{
    Backend, BackendSpec, BlobUpload, DynBackend, ObjectInfo, ObjectKind, RetryPolicy,
};
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, SyncOutcome, Vault, new_vault_id};

/// Where the Mac falls asleep while its next file list is on the way to storage.
#[derive(Clone, Copy, Debug, PartialEq)]
enum At {
    /// Before anything was sent.
    Start,
    /// The connection is lost over it: the list never arrived, and is sent again.
    Lost,
    /// The list arrived, and only the answer was lost.
    Answered,
}

/// Storage as seen from a Mac that can fall asleep: nothing gets through until it wakes up.
struct Sleepy {
    inner: DynBackend,
    asleep: AtomicBool,
    at: std::sync::Mutex<Option<At>>,
    lists_sent: AtomicUsize,
}

impl Sleepy {
    fn new(inner: DynBackend) -> Arc<Sleepy> {
        Arc::new(Sleepy {
            inner,
            asleep: AtomicBool::new(false),
            at: Default::default(),
            lists_sent: AtomicUsize::new(0),
        })
    }

    async fn awake(&self) {
        while self.asleep.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn sleep(&self) {
        self.asleep.store(true, Ordering::SeqCst);
        self.awake().await;
    }

    /// A file list is on its way. `send` puts it into storage.
    async fn list_sent<F>(&self, send: F) -> locktight_core::Result<String>
    where
        F: std::future::Future<Output = locktight_core::Result<String>>,
    {
        let lost = || Err(Error::Network("the connection was lost".into()));
        let at = self.at.lock().unwrap().take();
        if at == Some(At::Start) {
            self.sleep().await;
        }
        if at == Some(At::Lost) {
            self.sleep().await;
            return lost();
        }
        self.lists_sent.fetch_add(1, Ordering::SeqCst);
        let id = send.await?;
        if at == Some(At::Answered) {
            self.sleep().await;
            return lost();
        }
        Ok(id)
    }
}

#[async_trait]
impl Backend for Sleepy {
    fn describe(&self) -> String {
        self.inner.describe()
    }
    async fn prepare(&self) -> locktight_core::Result<()> {
        self.inner.prepare().await
    }
    async fn put_named(
        &self,
        kind: ObjectKind,
        name: &str,
        data: Bytes,
    ) -> locktight_core::Result<String> {
        self.awake().await;
        let send = self.inner.put_named(kind, name, data);
        match kind {
            ObjectKind::Catalog => self.list_sent(send).await,
            _ => send.await,
        }
    }
    async fn get_named(
        &self,
        kind: ObjectKind,
        name: &str,
    ) -> locktight_core::Result<Option<Bytes>> {
        self.awake().await;
        self.inner.get_named(kind, name).await
    }
    async fn create_named(
        &self,
        kind: ObjectKind,
        name: &str,
        data: Bytes,
    ) -> locktight_core::Result<String> {
        self.awake().await;
        let send = self.inner.create_named(kind, name, data);
        match kind {
            ObjectKind::Catalog => self.list_sent(send).await,
            _ => send.await,
        }
    }
    async fn list(&self) -> locktight_core::Result<Vec<ObjectInfo>> {
        self.awake().await;
        self.inner.list().await
    }
    async fn begin_blob(
        &self,
        id: &[u8; 16],
        total: u64,
    ) -> locktight_core::Result<Box<dyn BlobUpload>> {
        self.awake().await;
        self.inner.begin_blob(id, total).await
    }
    async fn read_range(&self, id: &str, at: u64, len: u64) -> locktight_core::Result<Bytes> {
        self.awake().await;
        self.inner.read_range(id, at, len).await
    }
    async fn delete(&self, id: &str) -> locktight_core::Result<()> {
        self.awake().await;
        self.inner.delete(id).await
    }
    async fn trash(&self, id: &str) -> locktight_core::Result<()> {
        self.awake().await;
        self.inner.trash(id).await
    }
}

fn settings(lease_secs: u64) -> Settings {
    Settings {
        retry: RetryPolicy {
            offline_patience: Duration::from_secs(20),
            ..RetryPolicy::fast()
        },
        lease_settle: Duration::from_millis(20),
        lease_secs,
        ..Default::default()
    }
}

async fn put(v: &mut Vault, dir: &Path, name: &str, data: &[u8]) -> locktight_core::Result<u64> {
    let p = dir.join(name);
    std::fs::write(&p, data).unwrap();
    let plan = v.plan_put(&[p], "/")?;
    Ok(v.execute_put(plan).await?.version)
}

struct Fx {
    tmp: tempfile::TempDir,
    a: Vault,
    sleepy: Arc<Sleepy>,
    /// The other Mac, which can read the vault.
    b: Vault,
    storage: DynBackend,
}

/// Mac A holds the vault for two seconds at a time.
async fn two_macs() -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let drive = tmp.path().join("drive");
    let spec = BackendSpec::Local {
        path: drive.clone(),
    };
    let storage: DynBackend = Arc::new(LocalBackend::new(&drive));
    let sleepy = Sleepy::new(storage.clone());
    let (mut a, seed) = Vault::create(
        &Home::new(tmp.path().join("mac-a")).unwrap(),
        spec.clone(),
        sleepy.clone(),
        new_vault_id(),
        b"pw-a",
        Geometry::new(1024 * 1024).unwrap(),
        KdfParams::INSECURE_FAST,
        settings(1),
    )
    .await
    .unwrap();
    a.confirm_recovery_kit(&seed.to_words()).await.unwrap();
    put(&mut a, tmp.path(), "first.txt", b"first")
        .await
        .unwrap();
    let b = Vault::recover(
        &Home::new(tmp.path().join("mac-b")).unwrap(),
        spec,
        storage.clone(),
        &seed.to_words(),
        b"pw-b",
        KdfParams::INSECURE_FAST,
        settings(900),
    )
    .await
    .unwrap();
    Fx {
        tmp,
        a,
        sleepy,
        b,
        storage,
    }
}

/// The lid closes while the file list of an upload is on its way. The person goes on with another
/// Mac, which takes the vault over and adds a file. Then the first Mac wakes up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mac_that_wakes_up_never_replaces_what_another_one_published() {
    for (at, more) in [(At::Start, 0), (At::Start, 3), (At::Lost, 0), (At::Lost, 3)] {
        let mut fx = two_macs().await;
        *fx.sleepy.at.lock().unwrap() = Some(at);
        let dir = fx.tmp.path().to_path_buf();
        let (r, theirs) = tokio::join!(put(&mut fx.a, &dir, "late.txt", b"from A"), async {
            while !fx.sleepy.asleep.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // Its lease runs out.
            tokio::time::sleep(Duration::from_millis(2200)).await;
            fx.b.sync_down(false).await.unwrap();
            let plan = fx.b.plan_takeover().await.unwrap();
            fx.b.take_over_writer(plan.token, true).await.unwrap();
            for i in 0..more {
                let name = format!("b{i}.txt");
                put(&mut fx.b, &dir, &name, b"from B").await.unwrap();
            }
            fx.sleepy.asleep.store(false, Ordering::SeqCst);
            fx.b.version()
        });
        let what = format!("{at:?} with {more} more");
        let e = r.expect_err(&what);
        assert!(matches!(e, Error::Locked(_)), "{what}: {e}");
        // B's vault is as B left it, also for a third Mac that asks storage.
        fx.b.sync_down(false).await.unwrap();
        assert_eq!(fx.b.version(), theirs, "{what}");
        assert!(fx.b.read_to_memory("/late.txt").await.is_err(), "{what}");
        let rep = fx.b.verify(true).await.unwrap();
        assert!(rep.is_clean(), "{what}: {rep:?}");
        let mut lists: Vec<String> = Vec::new();
        for o in fx.storage.list().await.unwrap() {
            lists.push(o.name);
        }
        let all = lists.len();
        lists.sort();
        lists.dedup();
        assert_eq!(all, lists.len(), "{what}: two files with one name");
        // A sees B's version too, and is read-only now.
        fx.a.sync_down(false).await.unwrap();
        assert_eq!(fx.a.version(), theirs, "{what}");
        assert_eq!(
            fx.a.commit_id().unwrap(),
            fx.b.commit_id().unwrap(),
            "{what}"
        );
        for i in 0..more {
            let got = fx.a.read_to_memory(&format!("/b{i}.txt")).await.unwrap();
            assert_eq!(got, b"from B", "{what}");
        }
    }
}

/// Nobody else touched the vault meanwhile: the upload goes on and ends well, with one file list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mac_that_wakes_up_goes_on_with_its_upload() {
    for at in [At::Start, At::Lost, At::Answered] {
        let mut fx = two_macs().await;
        *fx.sleepy.at.lock().unwrap() = Some(at);
        let dir = fx.tmp.path().to_path_buf();
        let (r, _) = tokio::join!(put(&mut fx.a, &dir, "late.txt", b"from A"), async {
            while !fx.sleepy.asleep.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            tokio::time::sleep(Duration::from_millis(1500)).await;
            fx.sleepy.asleep.store(false, Ordering::SeqCst);
        });
        let v = r.unwrap_or_else(|e| panic!("{at:?}: {e}"));
        assert!(matches!(
            fx.b.sync_down(false).await.unwrap(),
            SyncOutcome::Downloaded(n) if n == v
        ));
        assert_eq!(fx.b.read_to_memory("/late.txt").await.unwrap(), b"from A");
        assert!(fx.b.verify(true).await.unwrap().is_clean());
        let mut names: Vec<String> = Vec::new();
        for o in fx.storage.list().await.unwrap() {
            names.push(o.name);
        }
        let all = names.len();
        names.sort();
        names.dedup();
        assert_eq!(all, names.len(), "{at:?}: two files with one name");
        put(&mut fx.a, &dir, "next.txt", b"next").await.unwrap();
    }
}

/// The lease ran out during the sleep and nobody took it. It counts again only after it was
/// renewed, so that another Mac that is just about to take it sees that it is in use.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lease_that_ran_out_is_renewed_before_it_counts() {
    use locktight_core::lease::{Lease, current_holder};
    let mut fx = two_macs().await;
    let codec = fx.a.lock_codec();
    let policy = RetryPolicy::fast();
    let lease = Lease::acquire(
        fx.sleepy.clone(),
        fx.a.lock_codec(),
        "mac-a",
        2,
        Duration::from_millis(20),
        false,
        policy,
    )
    .await
    .unwrap();
    fx.sleepy.asleep.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(3100)).await;
    assert!(
        current_holder(&fx.storage, &codec, 2, &policy)
            .await
            .unwrap()
            .is_none()
    );
    fx.sleepy.asleep.store(false, Ordering::SeqCst);
    lease.confirm().await.unwrap();
    let now = current_holder(&fx.storage, &codec, 2, &policy)
        .await
        .unwrap();
    assert_eq!(now.map(|h| h.0).as_deref(), Some("mac-a"));
    let plan = fx.b.plan_takeover().await;
    let r = match plan {
        Ok(p) => fx.b.take_over_writer(p.token, true).await.map(|_| ()),
        Err(e) => Err(e),
    };
    assert!(matches!(r, Err(Error::Locked(_))), "{r:?}");
    lease.release().await.unwrap();
}
