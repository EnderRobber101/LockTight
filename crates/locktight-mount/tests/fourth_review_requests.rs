//! The fourth review of 2026-12-23, replayed on what the app asks an open vault for: a restore
//! names exactly one deleted item (A7), Clean Up does what its preview showed (A11), and the
//! answer to confirmed recovery words says what became of earlier ones (A5).

use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::crypto::{KdfParams, fill_random};
use locktight_core::error::Error;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_mount::control::Request;
use locktight_mount::mount::{confirm_words, preview_cleanup, restore_deleted, run_cleanup};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

struct Fx {
    tmp: tempfile::TempDir,
    v: Vault,
    words: String,
}

impl Fx {
    async fn raw() -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        let drive = tmp.path().join("drive");
        let backend: DynBackend = Arc::new(LocalBackend::new(&drive));
        let (v, seed) = Vault::create(
            &Home::new(tmp.path().join("home")).unwrap(),
            BackendSpec::Local { path: drive },
            backend,
            new_vault_id(),
            b"pass",
            Geometry::new(256 * 1024).unwrap(),
            KdfParams::INSECURE_FAST,
            Settings {
                retry: RetryPolicy::fast(),
                lease_settle: Duration::ZERO,
                upload_chunk: 256 * 1024,
                slice_size: 128 * 1024,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let words = seed.to_words().to_string();
        Fx { tmp, v, words }
    }

    async fn new() -> Fx {
        let mut fx = Self::raw().await;
        fx.v.confirm_recovery_kit(&fx.words).await.unwrap();
        fx
    }

    fn write(&self, rel: &str, data: &[u8]) -> PathBuf {
        let p = self.tmp.path().join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, data).unwrap();
        p
    }

    async fn put(&mut self, src: PathBuf) {
        let plan = self.v.plan_put(&[src], "/").unwrap();
        self.v.execute_put(plan).await.unwrap();
    }

    async fn rm(&mut self, path: &str) {
        let plan = self.v.plan_rm(&[path.into()], true).unwrap();
        self.v.execute_rm(plan).await.unwrap();
    }

    /// A folder with a small deleted file, a small one and a larger one. Only the purge makes
    /// the blob of the small ones worth repacking.
    async fn worn() -> Fx {
        let mut fx = Self::new().await;
        for (name, size) in [
            ("a_drop", 120_000),
            ("b_keep", 120_000),
            ("c_fill", 200_000),
        ] {
            let mut data = vec![0; size];
            fill_random(&mut data);
            fx.write(&format!("d/{name}"), &data);
        }
        fx.put(fx.tmp.path().join("d")).await;
        fx.rm("/d/a_drop").await;
        fx
    }

    /// As the app does it: with the text that goes over the socket.
    async fn restore(&mut self, req: Value) -> Result<String, Error> {
        let req: Request = serde_json::from_str(&req.to_string())?;
        let r = restore_deleted(&mut self.v, req).await?;
        Ok(r["restored"].as_str().unwrap().to_string())
    }

    async fn text(&mut self, path: &str) -> String {
        String::from_utf8(self.v.read_to_memory(path).await.unwrap()).unwrap()
    }

    /// The list as the app gets it.
    fn deleted(&self) -> Vec<Value> {
        let items = serde_json::to_string(&self.v.deleted_items(10).unwrap()).unwrap();
        serde_json::from_str(&items).unwrap()
    }
}

/// The request for one row of the list.
fn row(item: &Value, to_top: bool) -> Value {
    json!({
        "cmd": "restore",
        "path": item["path"],
        "uid": item["uid"],
        "deleted_at": item["deleted_at"],
        "to_top": to_top,
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a7_the_row_that_was_chosen_is_restored() {
    let mut fx = Fx::new().await;
    for text in ["first", "second", "third"] {
        let f = fx.write("story", text.as_bytes());
        fx.put(f).await;
    }
    let items = fx.deleted();
    assert_eq!(items.len(), 2);
    // The older row, below the newer one.
    let at = fx.restore(row(&items[1], false)).await.unwrap();
    assert_eq!(fx.text(&at).await, "first");
    let e = fx.restore(row(&items[1], false)).await.unwrap_err();
    assert!(matches!(e, Error::Stale(_)), "{e:?}");
    // A path alone is still the most recent one.
    let at = fx
        .restore(json!({ "cmd": "restore", "path": "/story" }))
        .await
        .unwrap();
    assert_eq!(fx.text(&at).await, "second");
}

#[tokio::test(flavor = "multi_thread")]
async fn a7_a_row_in_a_deleted_folder() {
    let mut fx = Fx::new().await;
    fx.write("work/a.txt", b"a");
    fx.put(fx.tmp.path().join("work")).await;
    fx.rm("/work/a.txt").await;
    fx.rm("/work").await;
    let items = fx.deleted();
    let first = &items[1]["restore_first"];
    assert_eq!(first["path"], "/work");
    assert_eq!(first["uid"], items[0]["uid"]);
    assert_eq!(first["deleted_at"], items[0]["deleted_at"]);
    let e = fx.restore(row(&items[1], false)).await.unwrap_err();
    assert!(e.to_string().contains("/work is deleted too"), "{e}");
    assert_eq!(fx.restore(row(&items[1], true)).await.unwrap(), "/a.txt");
    assert_eq!(fx.restore(row(&items[0], false)).await.unwrap(), "/work");
}

/// Half an identity is a mistake, not a reason to restore something else.
#[tokio::test(flavor = "multi_thread")]
async fn a7_half_an_identity_is_refused() {
    let mut fx = Fx::new().await;
    let f = fx.write("a.txt", b"a");
    fx.put(f).await;
    fx.rm("/a.txt").await;
    let item = fx.deleted().remove(0);
    for missing in ["uid", "deleted_at"] {
        for to_top in [false, true] {
            let mut req = row(&item, to_top);
            req.as_object_mut().unwrap().remove(missing);
            let e = fx.restore(req).await.unwrap_err();
            assert!(matches!(e, Error::Invalid(_)), "{e:?}");
        }
    }
    let to_top = json!({ "cmd": "restore", "path": "/a.txt", "to_top": true });
    assert!(fx.restore(to_top).await.is_err());
    assert_eq!(fx.deleted().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a11_clean_up_repacks_what_it_showed() {
    let mut fx = Fx::worn().await;
    let p = preview_cleanup(&mut fx.v, None, true).await.unwrap();
    assert_eq!(p["empty"], false);
    assert_eq!(p["repack"]["blobs"], 2, "{p}");
    assert_eq!(p["repack"]["bytes"], 320_000);
    // Looking twice gives the same approval.
    let again = preview_cleanup(&mut fx.v, None, true).await.unwrap();
    assert_eq!(p, again);
    let token = p["token"].as_u64().unwrap();
    let r = run_cleanup(&mut fx.v, token, None, true).await.unwrap();
    assert_eq!(r["purged"], 1);
    assert_eq!(r["bytes_moved"], p["repack"]["bytes"]);
    assert_eq!(r["repack_left_out"], false);
    assert!(fx.v.verify(true).await.unwrap().is_clean());
    // Used up: there is another state now.
    let e = run_cleanup(&mut fx.v, token, None, true).await.unwrap_err();
    assert!(matches!(e, Error::Stale(_)), "{e:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a11_the_approval_is_for_one_choice() {
    let mut fx = Fx::worn().await;
    let with = preview_cleanup(&mut fx.v, None, true).await.unwrap();
    let without = preview_cleanup(&mut fx.v, None, false).await.unwrap();
    assert_eq!(without["repack"], Value::Null);
    assert_ne!(with["token"], without["token"]);
    let token = without["token"].as_u64().unwrap();
    let e = run_cleanup(&mut fx.v, token, None, true).await.unwrap_err();
    assert!(matches!(e, Error::Stale(_)), "{e:?}");
    let r = run_cleanup(&mut fx.v, token, None, false).await.unwrap();
    assert_eq!((&r["purged"], &r["bytes_moved"]), (&json!(1), &json!(0)));
    assert_eq!(r["repack_left_out"], false);
}

/// A folder that was deleted is something to clean up.
#[tokio::test(flavor = "multi_thread")]
async fn a21_a_deleted_folder_is_in_the_preview() {
    let mut fx = Fx::new().await;
    fx.v.mkdir("/empty").await.unwrap();
    fx.rm("/empty").await;
    let p = preview_cleanup(&mut fx.v, None, true).await.unwrap();
    assert_eq!(p["empty"], false);
    assert_eq!(p["changes"]["dirs_purged"], json!(["/empty"]));
    let token = p["token"].as_u64().unwrap();
    let r = run_cleanup(&mut fx.v, token, None, true).await.unwrap();
    assert_eq!(r["purged"], 1);
    assert!(fx.deleted().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a5_the_answer_says_what_became_of_earlier_words() {
    let mut fx = Fx::raw().await;
    let first = fx.words.clone();
    let r = confirm_words(&mut fx.v, &first).await.unwrap();
    assert_eq!(r, json!({ "confirmed": true, "earlier_words": "none" }));

    let mut fx = Fx::raw().await;
    let new = fx.v.new_recovery_kit(true).await.unwrap().to_words();
    let r = confirm_words(&mut fx.v, &new).await.unwrap();
    assert_eq!(r, json!({ "confirmed": true, "earlier_words": "stopped" }));
}
