//! A vault's name: encrypted on the storage, shown on every Mac, readable while locked.

use locktight_core::Error;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_core::vault_name::local;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        ..Default::default()
    }
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            files(&p, out)
        } else {
            out.push(p)
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_follows_the_vault_and_stays_encrypted() {
    const NAME: &str = "Zanzibar photos";
    let tmp = tempfile::tempdir().unwrap();
    let drive = tmp.path().join("drive");
    let spec = BackendSpec::Local {
        path: drive.clone(),
    };
    let backend: DynBackend = Arc::new(LocalBackend::new(&drive));
    let (home_a, home_b) = (
        Home::new(tmp.path().join("a")).unwrap(),
        Home::new(tmp.path().join("b")).unwrap(),
    );
    let id = new_vault_id();
    let (mut a, seed) = Vault::create(
        &home_a,
        spec.clone(),
        backend.clone(),
        id,
        b"pw-a",
        Geometry::new(1024 * 1024).unwrap(),
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    a.confirm_recovery_kit(&seed.to_words()).await.unwrap();
    assert_eq!(a.name().unwrap(), None);
    a.set_name(&format!("  {NAME} ")).await.unwrap();
    assert_eq!(a.name().unwrap().as_deref(), Some(NAME));
    assert_eq!(local(&home_a.vault_dir(&id)).as_deref(), Some(NAME));
    // The same name again publishes nothing.
    let v = a.version();
    a.set_name(NAME).await.unwrap();
    assert_eq!(a.version(), v);

    // Nothing the storage provider holds carries the name, in its bytes or in a file name.
    let mut all = Vec::new();
    files(&drive, &mut all);
    assert!(!all.is_empty());
    for p in &all {
        let bytes = std::fs::read(p).unwrap();
        assert!(!p.to_string_lossy().contains("Zanzibar"));
        assert!(
            !bytes.windows(8).any(|w| w == b"Zanzibar"),
            "{} shows the name",
            p.display()
        );
    }

    // The recovery kit brings it to another Mac.
    let mut b = Vault::recover(
        &home_b,
        spec,
        backend.clone(),
        &seed.to_words(),
        b"pw-b",
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    assert_eq!(b.name().unwrap().as_deref(), Some(NAME));
    assert_eq!(local(&home_b.vault_dir(&id)).as_deref(), Some(NAME));
    // That Mac may read it but not change it, like everything else in the vault.
    assert!(matches!(b.set_name("Other").await, Err(Error::ReadOnly(_))));

    // A rename reaches it with the next sync, and taking the name away does too.
    a.set_name("Reise").await.unwrap();
    b.sync_down(false).await.unwrap();
    assert_eq!(local(&home_b.vault_dir(&id)).as_deref(), Some("Reise"));
    a.set_name("").await.unwrap();
    assert_eq!(a.name().unwrap(), None);
    drop(b);
    let b = Vault::unlock(&home_b, id, backend, b"pw-b", settings())
        .await
        .unwrap();
    assert_eq!(b.name().unwrap(), None);
    assert_eq!(local(&home_b.vault_dir(&id)), None);

    assert!(matches!(
        a.set_name("two\nlines").await,
        Err(Error::Invalid(_))
    ));
}
