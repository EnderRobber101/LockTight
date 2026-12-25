//! Names that can be spelled in several ways, and folders that have LockTight's own places in
//! them, as the home folder does.

use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::backup::key::BackupKey;
use locktight_core::backup::{Backup, BackupParams, InitOptions};
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

struct Fx {
    tmp: tempfile::TempDir,
    v: Vault,
}

/// A vault whose own folder is `home`, and which is stored in `disk`.
async fn vault() -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("disk");
    let backend: DynBackend = Arc::new(LocalBackend::new(&path));
    let (mut v, seed) = Vault::create(
        &Home::new(tmp.path().join("home")).unwrap(),
        BackendSpec::Local { path },
        backend,
        new_vault_id(),
        b"pw",
        Geometry::new(1024 * 1024).unwrap(),
        KdfParams::INSECURE_FAST,
        Settings {
            retry: RetryPolicy::fast(),
            lease_settle: Duration::ZERO,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&seed.to_words()).await.unwrap();
    Fx { tmp, v }
}

impl Fx {
    /// Everything that is in the vault, with the size of the files.
    fn all(&self) -> BTreeSet<(String, u64)> {
        let c = self.v.catalog();
        let all = c.subtree(1, false).unwrap().into_iter();
        all.filter(|(_, n)| n.node_id != 1)
            .map(|(p, n)| (p, n.size_bytes))
            .collect()
    }
}

fn write(p: &Path, data: &[u8]) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, data).unwrap();
}

/// The same file and folder names in both usual forms, as disks and other programs write them.
const WHOLE: &str = "\u{d55c}\u{ae00} caf\u{e9}";
const PARTS: &str = "\u{1112}\u{1161}\u{11ab}\u{1100}\u{1173}\u{11af} cafe\u{301}";

/// Uploaded a second time from a disk that spells the names in the other way, a file is the same
/// file. The vault would have two that look the same otherwise.
#[tokio::test]
async fn an_upload_finds_what_the_vault_has_in_another_spelling() {
    for (first, second) in [(WHOLE, PARTS), (PARTS, WHOLE)] {
        let mut fx = vault().await;
        for (round, name) in [first, second].into_iter().enumerate() {
            let src = fx.tmp.path().join(format!("src{round}"));
            write(&src.join(name).join(name).join("same.txt"), b"same");
            write(
                &src.join(name).join(name).join(format!("{name}.txt")),
                &vec![1; 10 + round],
            );
            write(&src.join(name).join(format!("new {name} {round}")), b"new");
            std::os::unix::fs::symlink("x", src.join(name).join(format!("{name}.link"))).unwrap();
            let plan = fx.v.plan_put(&[src.join(name)], "/").unwrap();
            if round == 1 {
                let c = &plan.changes;
                let shown: Vec<_> = c.overwritten.iter().map(|o| o.path.clone()).collect();
                assert_eq!(shown, [format!("/{first}/{first}/{first}.txt")]);
                let added: Vec<_> = c.added.iter().map(|a| a.path.clone()).collect();
                assert_eq!(added, [format!("/{first}/new {second} 1")]);
                assert!(c.dirs_created.is_empty(), "{:?}", c.dirs_created);
            }
            fx.v.execute_put(plan).await.unwrap();
        }
        let f = |s: String, n| (s, n);
        assert_eq!(
            fx.all(),
            BTreeSet::from([
                f(format!("/{first}"), 0),
                f(format!("/{first}/{first}"), 0),
                f(format!("/{first}/{first}/same.txt"), 4),
                f(format!("/{first}/{first}/{first}.txt"), 11),
                f(format!("/{first}/{first}.link"), 0),
                f(format!("/{first}/new {first} 0"), 3),
                f(format!("/{first}/new {second} 1"), 3),
            ])
        );
        // Into a folder that is named in the other spelling.
        let src = fx.tmp.path().join("one more");
        write(&src, b"x");
        let plan =
            fx.v.plan_put(&[src], &format!("/{second}/{second}/deeper"))
                .unwrap();
        assert_eq!(
            plan.changes.dirs_created,
            [format!("/{first}/{first}/deeper")]
        );
        fx.v.execute_put(plan).await.unwrap();
        assert_eq!(fx.v.catalog().children(1, false).unwrap().len(), 1);
    }
}

/// Paths that somebody types, in every command that takes one.
#[tokio::test]
async fn a_typed_path_is_found_in_every_spelling() {
    let mut fx = vault().await;
    let src = fx.tmp.path().join("src");
    write(&src.join(WHOLE).join(format!("{WHOLE}.txt")), b"text");
    let plan = fx.v.plan_put(&[src.join(WHOLE)], "/").unwrap();
    fx.v.execute_put(plan).await.unwrap();
    let typed = format!("/{PARTS}/{PARTS}.txt");
    let out = fx.tmp.path().join("out");
    std::fs::create_dir(&out).unwrap();
    fx.v.get(&typed, &out, false).await.unwrap();
    assert_eq!(
        std::fs::read(out.join(format!("{WHOLE}.txt"))).unwrap(),
        b"text"
    );
    // A new folder with the name of one that is there, or a move to it.
    assert!(fx.v.mkdir(&format!("/{PARTS}")).await.is_err());
    fx.v.mkdir("/other").await.unwrap();
    fx.v.mkdir(&format!("/other/{PARTS}.txt")).await.unwrap();
    assert!(fx.v.mv(&typed, "/other").await.is_err());
    // Deleted, brought back, and once more when something else is there by then.
    let gone = |fx: &Fx| fx.v.catalog().resolve(&typed).unwrap().is_none();
    let plan = fx.v.plan_rm(std::slice::from_ref(&typed), false).unwrap();
    fx.v.execute_rm(plan).await.unwrap();
    assert!(gone(&fx));
    assert_eq!(
        fx.v.undelete(&typed).await.unwrap(),
        format!("/{WHOLE}/{WHOLE}.txt")
    );
    let plan = fx.v.plan_rm(std::slice::from_ref(&typed), false).unwrap();
    fx.v.execute_rm(plan).await.unwrap();
    fx.v.mkdir(&typed).await.unwrap();
    let back = fx.v.undelete(&typed).await.unwrap();
    assert!(back.contains(" (restored "), "{back}");
    // Another spelling of the name that it has is the same item, so there is nowhere to move it.
    let whole = format!("/{WHOLE}/{WHOLE}.txt");
    let names = |fx: &Fx| -> Vec<String> {
        let all = fx.v.catalog().subtree(1, false).unwrap().into_iter();
        all.map(|(path, _)| path).collect()
    };
    let before = names(&fx);
    fx.v.mv(&typed, &whole).await.unwrap_err();
    let to = format!("/{WHOLE}");
    fx.v.mv(&back, &to).await.unwrap_err();
    assert_eq!(names(&fx), before);
}

/// The home folder has LockTight's working files in it, maybe the vault's own blobs, and a vault
/// that is open in Finder. None of them belongs into the vault.
#[tokio::test]
async fn an_upload_passes_over_locktights_own_places() {
    let mut fx = vault().await;
    let all = fx.tmp.path().to_path_buf();
    write(&all.join("docs/a.txt"), b"a");
    let plan = fx.v.plan_put(std::slice::from_ref(&all), "/").unwrap();
    let skipped: Vec<_> = plan.changes.skipped.iter().collect();
    let paths: BTreeSet<PathBuf> = skipped.iter().map(|s| PathBuf::from(&s.path)).collect();
    assert_eq!(
        paths,
        BTreeSet::from([all.join("home"), all.join("disk/LockTight")])
    );
    assert!(
        skipped
            .iter()
            .all(|s| s.folder && s.reason.contains("kept there")
                || s.reason.contains("keeps its own working files"))
    );
    fx.v.execute_put(plan).await.unwrap();
    let top = all.file_name().unwrap().to_str().unwrap();
    let want = ["", "/disk", "/docs", "/docs/a.txt"].map(|p| format!("/{top}{p}"));
    let got: BTreeSet<String> = fx.all().into_iter().map(|(p, _)| p).collect();
    assert_eq!(got, BTreeSet::from(want));
    // Also if somebody chooses it.
    let plan = fx.v.plan_put(&[all.join("home")], "/").unwrap();
    assert!(plan.changes.added.is_empty() && plan.changes.skipped.len() == 1);
}

/// The same for a backup, which nobody looks at while it runs.
#[tokio::test]
async fn a_backup_passes_over_locktights_own_places() {
    let fx = vault().await;
    let all = fx.tmp.path().join("me");
    write(&all.join("docs/a.txt"), b"a");
    let home = Home::new(all.join("Library/LockTight")).unwrap();
    write(
        &home.root.join("vaults/x/cache/pages/00/page"),
        b"a cached page",
    );
    write(&home.root.join("vaults/x/catalog.db"), b"a file list");
    let target = fx.tmp.path().join("Backups");
    std::fs::create_dir_all(&target).unwrap();
    let opts = InitOptions {
        folders: vec![all.clone()],
        excludes: None,
        existing_key: None,
        key_dir: Some(fx.tmp.path().join("usb")),
        passphrase: None,
        allow_synced: false,
        params: BackupParams {
            retry: RetryPolicy::fast(),
            ..Default::default()
        },
    };
    let disk: DynBackend = Arc::new(LocalBackend::new(&target));
    let spec = BackendSpec::Local {
        path: target.clone(),
    };
    let (mut b, rep) = Backup::init(&home, "main", spec, disk, opts).await.unwrap();
    let text = std::fs::read_to_string(rep.key_file.unwrap()).unwrap();
    b.verify_key(&BackupKey::parse(&text, None).unwrap(), None)
        .unwrap();
    let rep = b.run().await.unwrap();
    assert_eq!((rep.files_total, rep.unread.len()), (1, 0), "{rep:?}");
    assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
}
