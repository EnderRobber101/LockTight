//! The real `DriveBackend` against a fake of the Google Drive v3 API in this process (see `fake`),
//! which fails as Drive does.

use bytes::Bytes;
use locktight_core::Error;
use locktight_core::backend::drive::{
    DriveBackend, DriveEndpoints, OAuthClient, TokenProvider, TokenStore, http_client,
};
use locktight_core::backend::{Backend, BackendSpec, DynBackend, RetryPolicy};
use locktight_core::backend::{finish_with_retry, upload_chunk_with_retry};
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::format::UploadChunk;
use locktight_core::home::Home;
use locktight_core::vault::{Vault, new_vault_id};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::Duration;

mod copies;
mod fake;
use fake::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vault_lifecycle_over_flaky_fake_drive() {
    let rates = Rates {
        fault: 0.06,
        lost: 0.04,
        partial: 0.3,
        ignore_range: 0.2,
        revoke: 0.015,
        cut: 0.04,
        ..CALM
    };
    let (fake, base) = start_fake(rates, 42).await;
    let tmp = tempfile::tempdir().unwrap();
    let home = Home::new(tmp.path().join("home")).unwrap();
    let id = new_vault_id();
    let backend = drive_backend(&base, Some(tmp.path().join("layout.json")));
    let blob_size = 1024 * 1024;
    let (mut v, words) = Vault::create(
        &home,
        BackendSpec::Drive,
        backend.clone(),
        id,
        b"pw",
        Geometry::new(blob_size).unwrap(),
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&words.to_words()).await.unwrap();

    let src = tmp.path().join("src/Docs");
    let big = random(2_700_000, 1);
    write(&src.join("big.bin"), &big);
    write(&src.join("notes/a.txt"), &b"meeting notes\n".repeat(5000));
    write(&src.join("notes/b.txt"), b"short");
    write(&src.join("empty"), b"");
    for i in 0..12 {
        write(
            &src.join(format!("many/f{i}.dat")),
            &random(30_000 + i * 1000, i as u8 + 10),
        );
    }
    let plan = v.plan_put(std::slice::from_ref(&src), "/").unwrap();
    v.execute_put(plan).await.unwrap();

    let out = tmp.path().join("out");
    std::fs::create_dir_all(&out).unwrap();
    v.get("/Docs", &out, false).await.unwrap();
    assert_eq!(std::fs::read(out.join("Docs/big.bin")).unwrap(), big);
    assert_eq!(
        std::fs::read(out.join("Docs/notes/a.txt")).unwrap(),
        b"meeting notes\n".repeat(5000)
    );
    assert_eq!(
        std::fs::read(out.join("Docs/many/f7.dat")).unwrap(),
        random(37_000, 17)
    );

    // Overwrite, delete, GC and defrag through the Drive API.
    write(&src.join("notes/b.txt"), b"changed");
    let plan = v.plan_put(std::slice::from_ref(&src), "/").unwrap();
    v.execute_put(plan).await.unwrap();
    let plan = v.plan_rm(&["/Docs/many".into()], true).unwrap();
    v.execute_rm(plan).await.unwrap();
    let plan = v.plan_gc(None).await.unwrap();
    v.execute_gc(plan).await.unwrap();
    let plan = v.plan_defrag(0.1, None).unwrap();
    v.execute_defrag(plan).await.unwrap();
    let rep = v.verify(true).await.unwrap();
    assert!(rep.is_clean() && rep.orphan_blobs.is_empty(), "{rep:?}");
    assert_eq!(
        v.read_to_memory("/Docs/notes/b.txt").await.unwrap(),
        b"changed"
    );
    drop(v);

    // A second Mac with no layout cache finds the folder and the vault from the 24 words alone.
    let home2 = Home::new(tmp.path().join("home2")).unwrap();
    let backend2 = drive_backend(&base, None);
    let mut v2 = Vault::recover(
        &home2,
        BackendSpec::Drive,
        backend2.clone(),
        &words.to_words(),
        b"pw2",
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    assert_eq!(v2.read_to_memory("/Docs/big.bin").await.unwrap(), big);
    assert!(v2.catalog().resolve("/Docs/many").unwrap().is_none());
    assert!(v2.verify(true).await.unwrap().is_clean());

    // What Google can see: one LockTight folder holding opaque, randomly named files, and nothing
    // else. No folder was duplicated despite lost responses.
    let catalog_blobs = v2.catalog().blobs().unwrap().len();
    assert_eq!(
        v2.remote_blobs().await.unwrap().len(),
        catalog_blobs,
        "Drive holds blobs the catalog does not know"
    );
    let st = fake.0.lock().unwrap();
    assert_drive_is_opaque(&st, blob_size, &[]);
    let s = st.stats.clone();
    eprintln!("fake Drive stats: {s:?}");
    // Frequent failure modes must have been hit; the rarer ones are forced one at a time in
    // `every_failure_mode_in_isolation`.
    assert!(s.faults >= 3 && s.lost >= 2, "{s:?}");
}

/// Checks everything Google can see of LockTight on the fake Drive:
/// * exactly one folder, named LockTight, and no subfolders;
/// * every LockTight file sits directly in it, has a UUID-like name and a blob or power-of-two size;
/// * no file contains anything readable: no magic numbers, JSON, app name or vault ids, and the
///   bytes are statistically indistinguishable from random (Shannon entropy close to 8 bits/byte).
fn assert_drive_is_opaque(st: &FakeDrive, blob_size: u64, vault_ids: &[[u8; 16]]) {
    let folders: Vec<(&String, &FakeFile)> = st
        .files
        .iter()
        .filter(|(_, f)| f.by_app && f.mime == FOLDER)
        .collect();
    assert_eq!(folders.len(), 1, "LockTight must create exactly one folder");
    let (folder_id, folder) = folders[0];
    assert_eq!(folder.name, "LockTight");
    // Markers long enough never to occur by chance in a few MiB of random bytes.
    let mut markers: Vec<Vec<u8>> = [
        &b"LTname1"[..],
        b"locktight",
        b"LockTight",
        b"vault_id",
        b"holder",
        b"recovery",
    ]
    .iter()
    .map(|m| m.to_vec())
    .collect();
    for id in vault_ids {
        markers.push(id.to_vec());
        markers.push(hex::encode(id).into_bytes());
    }
    for f in st.files.values().filter(|f| f.by_app && f.mime != FOLDER) {
        assert_eq!(
            &f.parent, folder_id,
            "{} is outside the LockTight folder",
            f.name
        );
        assert!(
            f.name.len() == 36 && uuid::Uuid::parse_str(&f.name).is_ok(),
            "readable file name {:?}",
            f.name
        );
        let n = f.data.len() as u64;
        assert!(
            n == blob_size || (n >= 1 << 20 && n.is_power_of_two()),
            "{} has a telling size {n}",
            f.name
        );
        for m in &markers {
            assert!(
                !f.data.windows(m.len()).any(|w| w == m.as_slice()),
                "{} contains {:?}",
                f.name,
                String::from_utf8_lossy(m)
            );
        }
        assert!(
            ![&b"LTB1"[..], b"LTC1"]
                .iter()
                .any(|m| f.data[..128].windows(4).any(|w| w == *m)),
            "{} shows a magic number",
            f.name
        );
        assert!(
            serde_json::from_slice::<serde_json::Value>(&f.data).is_err(),
            "{} is readable JSON",
            f.name
        );
        let mut hist = [0u64; 256];
        for &b in &f.data {
            hist[b as usize] += 1;
        }
        let entropy: f64 = hist
            .iter()
            .filter(|&&c| c > 0)
            .map(|&c| {
                let p = c as f64 / n as f64;
                -p * p.log2()
            })
            .sum();
        assert!(
            entropy > 7.99,
            "{} does not look encrypted (entropy {entropy:.4} bits/byte)",
            f.name
        );
    }
}

async fn upload_blob(b: &DynBackend, data: &[u8]) -> ([u8; 16], String) {
    let blob_id = *uuid::Uuid::new_v4().as_bytes();
    let policy = RetryPolicy::fast();
    let mut up = b.begin_blob(&blob_id, data.len() as u64).await.unwrap();
    let step = 512 * 1024;
    for (i, c) in data.chunks(step).enumerate() {
        let chunk = UploadChunk {
            offset: (i * step) as u64,
            data: Bytes::copy_from_slice(c),
            last: (i + 1) * step >= data.len(),
        };
        upload_chunk_with_retry(&policy, &mut up, &chunk)
            .await
            .unwrap();
    }
    (blob_id, finish_with_retry(&policy, &mut up).await.unwrap())
}

/// The connection drops partway through answers: file lists, small files, blob reads and the
/// answer that confirms an upload. Every one is a lost connection, so all of them are retried.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answers_cut_off_partway_are_retried() {
    use locktight_core::backend::{ObjectKind, retry};
    let (fake, base) = start_fake(CALM, 11).await;
    let b = drive_backend(&base, None);
    b.prepare().await.unwrap();
    let data = random(2 * 1024 * 1024, 5);
    let (_, id) = upload_blob(&b, &data).await;

    // One read, always cut: the error must count as a lost connection, not a broken answer.
    fake.0.lock().unwrap().rates.cut = 1.0;
    let e = b.read_range(&id, 0, 300_000).await.unwrap_err();
    assert!(e.is_network(), "{e:?}");

    fake.0.lock().unwrap().rates.cut = 0.4;
    let policy = RetryPolicy::fast();
    for i in 0..12u64 {
        let got = retry(&policy, "read", || b.read_range(&id, i * 150_000, 150_000))
            .await
            .unwrap();
        let at = i as usize * 150_000;
        assert_eq!(got, &data[at..at + 150_000]);
    }
    for i in 0..6 {
        let name = format!("small{i}");
        let body = Bytes::from(random(5000, i));
        b.put_named(ObjectKind::Catalog, &name, body.clone())
            .await
            .unwrap();
        let back = b.get_named(ObjectKind::Catalog, &name).await.unwrap();
        assert_eq!(back.unwrap(), body);
        let (_, id2) = upload_blob(&b, &data[..600_000]).await;
        assert_eq!(fake.0.lock().unwrap().files[&id2].data, &data[..600_000]);
        // A lost confirmation never leaves a second copy behind.
        let n = b.list().await.unwrap().len();
        assert_eq!(n, 1 + 2 * (i as usize + 1));
    }
    assert!(fake.0.lock().unwrap().stats.cut >= 20);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_failure_mode_in_isolation() {
    let (fake, base) = start_fake(CALM, 7).await;
    let set = |r: Rates| fake.0.lock().unwrap().rates = r;
    let stored = |id: &str| fake.0.lock().unwrap().files[id].data.clone();
    let b = drive_backend(&base, None);
    b.prepare().await.unwrap();
    let data = random(2 * 1024 * 1024, 3);

    // Drive keeps only part of every multi-unit chunk: the client resumes from the Range header.
    set(Rates {
        partial: 1.0,
        ..CALM
    });
    let (_, id1) = upload_blob(&b, &data).await;
    assert_eq!(stored(&id1), data);
    assert!(fake.0.lock().unwrap().stats.partial >= 4);

    // A third of all responses are lost after the server applied the request: the client must
    // query the session status instead of re-sending blindly (which would corrupt the upload).
    set(Rates { lost: 0.33, ..CALM });
    let (_, id2) = upload_blob(&b, &data).await;
    assert_eq!(stored(&id2), data);
    assert!(fake.0.lock().unwrap().stats.lost >= 1);

    // Rate limiting and server errors on every other request.
    set(Rates { fault: 0.5, ..CALM });
    let (_, id3) = upload_blob(&b, &data[..700_000]).await;
    assert_eq!(stored(&id3), &data[..700_000]);

    // The server ignores Range and sends the whole file: the client slices locally.
    set(Rates {
        ignore_range: 1.0,
        ..CALM
    });
    assert_eq!(
        b.read_range(&id1, 70_000, 123_456).await.unwrap(),
        &data[70_000..193_456]
    );
    set(CALM);
    assert_eq!(
        b.read_range(&id1, 2 * 1024 * 1024 - 10, 10).await.unwrap(),
        &data[data.len() - 10..]
    );
    assert!(fake.0.lock().unwrap().stats.ignored_range == 1);

    // Every access token is revoked: one 401, a refresh, and the request goes through.
    fake.0.lock().unwrap().tokens.clear();
    let before = fake.0.lock().unwrap().stats.tokens_issued;
    let blobs = b.list().await.unwrap();
    assert_eq!(blobs.len(), 3);
    assert_eq!(fake.0.lock().unwrap().stats.tokens_issued, before + 1);

    // Named objects: create, then update in place (one file, not a duplicate), read back.
    use locktight_core::backend::ObjectKind;
    let id_a = b
        .put_named(ObjectKind::Lock, "lock.json", Bytes::from_static(b"one"))
        .await
        .unwrap();
    let id_b = b
        .put_named(ObjectKind::Lock, "lock.json", Bytes::from_static(b"two"))
        .await
        .unwrap();
    assert_eq!(id_a, id_b);
    assert_eq!(
        b.get_named(ObjectKind::Lock, "lock.json")
            .await
            .unwrap()
            .unwrap(),
        &b"two"[..]
    );
    assert!(
        b.get_named(ObjectKind::Catalog, "snap_00000000000000000001.bin")
            .await
            .unwrap()
            .is_none()
    );

    // Deleting twice is fine (a retried delete whose first response was lost).
    b.delete(&id3).await.unwrap();
    b.delete(&id3).await.unwrap();
    assert_eq!(
        b.list().await.unwrap().len(),
        3,
        "two blobs and the named object"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oauth_loopback_login_with_pkce() {
    let (fake, base) = start_fake(CALM, 9).await;
    let endpoints = DriveEndpoints {
        api_base: base.clone(),
        token_url: format!("{base}/token"),
        auth_url: format!("{base}/auth"),
        allow_loopback: true,
    };
    let client = OAuthClient {
        client_id: "test.apps.googleusercontent.com".into(),
        client_secret: "s".into(),
    };
    let http = http_client().unwrap();
    let fake2 = fake.clone();
    // Stands in for the browser + Google consent screen.
    let browser = move |consent: &str| {
        let u = url::Url::parse(consent).unwrap();
        let p: HashMap<String, String> = u.query_pairs().into_owned().collect();
        assert_eq!(
            p["scope"], "https://www.googleapis.com/auth/drive.file",
            "least-privilege scope"
        );
        assert_eq!(p["code_challenge_method"], "S256");
        assert_eq!(p["access_type"], "offline");
        fake2.0.lock().unwrap().challenge = Some(p["code_challenge"].clone());
        let redirect = p["redirect_uri"].clone();
        let state = p["state"].clone();
        tokio::spawn(async move {
            let c = reqwest::Client::new();
            // Noise first: a favicon request and a forged redirect with the wrong state.
            let _ = c.get(format!("{redirect}/favicon.ico")).send().await;
            let forged = c
                .get(format!("{redirect}/?code=evil&state=0000"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(forged.contains("not valid"));
            let ok = c
                .get(format!("{redirect}/?code=auth-code-1&state={state}"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(ok.contains("connected"));
        });
    };
    let refresh =
        locktight_core::backend::drive::login_interactive(&http, &endpoints, &client, browser)
            .await
            .unwrap();
    assert_eq!(refresh, REFRESH);
}

/// Other pages and programs can call the sign-in address too. They must not be able to end the
/// sign-in, to hold it up, or to put text of theirs on its page.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_else_can_disturb_a_sign_in() {
    use tokio::io::AsyncWriteExt;
    let (fake, base) = start_fake(CALM, 78).await;
    let http = http_client().unwrap();
    let client = OAuthClient {
        client_id: "cid".into(),
        client_secret: "secret".into(),
    };
    let endpoints = DriveEndpoints {
        api_base: base.clone(),
        token_url: format!("{base}/token"),
        auth_url: "http://127.0.0.1:1/auth".into(),
        allow_loopback: true,
    };
    let sign_in = |deny: bool| {
        let fake = fake.clone();
        let http = http.clone();
        let (endpoints, client) = (endpoints.clone(), client.clone());
        async move {
            let browser = move |url: &str| {
                let u = url::Url::parse(url).unwrap();
                let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
                fake.0.lock().unwrap().challenge = Some(q["code_challenge"].clone());
                let (redirect, state) = (q["redirect_uri"].clone(), q["state"].clone());
                tokio::spawn(async move {
                    let at = redirect.trim_start_matches("http://").to_string();
                    // A spare connection that says nothing, and one that breaks off.
                    let _idle = tokio::net::TcpStream::connect(&at).await.unwrap();
                    let mut cut = tokio::net::TcpStream::connect(&at).await.unwrap();
                    cut.write_all(b"GET /?err").await.unwrap();
                    drop(cut);
                    let c = reqwest::Client::new();
                    let get = |q: String| {
                        let (c, r) = (c.clone(), redirect.clone());
                        async move {
                            c.get(format!("{r}/?{q}"))
                                .send()
                                .await
                                .unwrap()
                                .text()
                                .await
                        }
                    };
                    for q in [
                        "error=access_denied",
                        "error=<script>alert(1)</script>",
                        "error=x&state=wrong",
                        "code=stolen&state=wrong",
                    ] {
                        let page = get(q.to_string()).await.unwrap();
                        assert!(page.contains("not valid"), "{q}: {page}");
                        assert!(!page.contains("script"), "{page}");
                    }
                    let q = if deny {
                        format!("error=access_denied<b>&state={state}")
                    } else {
                        format!("code=auth-code-1&state={state}")
                    };
                    let page = get(q).await.unwrap();
                    assert!(!page.contains("<b>"), "{page}");
                });
            };
            locktight_core::backend::drive::login_interactive(&http, &endpoints, &client, browser)
                .await
        }
    };
    let t = std::time::Instant::now();
    assert_eq!(sign_in(false).await.unwrap(), REFRESH);
    assert!(t.elapsed() < Duration::from_secs(30), "{:?}", t.elapsed());
    // The real "no" still ends it, with only the plain part of its reason.
    let e = sign_in(true).await.unwrap_err().to_string();
    assert!(e.contains("access_deniedb") && !e.contains('<'), "{e}");
}

async fn drive_vault(
    home: &Home,
    base: &str,
    pw: &[u8],
    blob_size: u64,
) -> (Vault, String, [u8; 16]) {
    let id = new_vault_id();
    let (mut v, words) = Vault::create(
        home,
        BackendSpec::Drive,
        drive_backend(base, None),
        id,
        pw,
        Geometry::new(blob_size).unwrap(),
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&words.to_words()).await.unwrap();
    (v, words.to_words().to_string(), id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coexists_with_ordinary_drive_files() {
    let (fake, base) = start_fake(
        Rates {
            fault: 0.03,
            lost: 0.02,
            ..CALM
        },
        11,
    )
    .await;
    let blob_size = 1024 * 1024;
    // The user's existing, unencrypted Drive, including decoys that look like LockTight objects.
    let user_lt;
    {
        let mut st = fake.0.lock().unwrap();
        let photos = st.seed_user("Photos", "root", FOLDER, b"");
        st.seed_user("beach.jpg", &photos, "image/jpeg", &random(300_000, 50));
        st.seed_user(
            "Taxes 2025.pdf",
            "root",
            "application/pdf",
            b"%PDF-1.7 not really",
        );
        st.seed_user(
            "Budget",
            "root",
            "application/vnd.google-apps.spreadsheet",
            b"",
        );
        user_lt = st.seed_user("LockTight", "root", FOLDER, b"");
        st.seed_user(
            "notes.txt",
            &user_lt,
            "text/plain",
            b"my own folder that happens to share the name",
        );
        st.seed_user(
            &uuid::Uuid::new_v4().to_string(),
            "root",
            "application/octet-stream",
            &random(blob_size as usize, 51),
        );
        st.seed_user("vault.json", "root", "application/json", b"{}");
    }
    let user_before: HashMap<String, FakeFile> = fake
        .0
        .lock()
        .unwrap()
        .files
        .iter()
        .filter(|(_, f)| !f.by_app)
        .map(|(k, f)| (k.clone(), f.clone()))
        .collect();

    // Two vaults (say, "Work" and "Personal") share the one LockTight folder.
    let tmp = tempfile::tempdir().unwrap();
    let (mut a, _, id_a) = drive_vault(
        &Home::new(tmp.path().join("home-a")).unwrap(),
        &base,
        b"a",
        blob_size,
    )
    .await;
    let (mut b, words_b, id_b) = drive_vault(
        &Home::new(tmp.path().join("home-b")).unwrap(),
        &base,
        b"b",
        blob_size,
    )
    .await;
    let src = tmp.path().join("src");
    write(&src.join("Work/secret.bin"), &random(1_500_000, 60));
    write(
        &src.join("Work/plan.txt"),
        b"encrypted, unlike the rest of the Drive",
    );
    write(
        &src.join("Personal/diary.txt"),
        &b"dear diary\n".repeat(20_000),
    );
    let plan = a.plan_put(&[src.join("Work")], "/").unwrap();
    a.execute_put(plan).await.unwrap();
    let plan = b.plan_put(&[src.join("Personal")], "/").unwrap();
    b.execute_put(plan).await.unwrap();

    // The user drops their own file into LockTight's folder through the Drive web UI. With
    // `drive.file` LockTight cannot even see it.
    let dropped = fake
        .0
        .lock()
        .unwrap()
        .files
        .iter()
        .find(|(_, f)| f.by_app && f.mime == FOLDER)
        .map(|(k, _)| k.clone())
        .unwrap();
    let dropped = fake.0.lock().unwrap().seed_user(
        &uuid::Uuid::new_v4().to_string(),
        &dropped,
        "application/octet-stream",
        &random(blob_size as usize, 52),
    );

    // Vault A deletes, collects garbage and repacks. None of it may touch B or the user.
    let plan = a.plan_rm(&["/Work/plan.txt".into()], false).unwrap();
    a.execute_rm(plan).await.unwrap();
    let plan = a.plan_gc(None).await.unwrap();
    assert!(
        plan.orphans.is_empty(),
        "other files must never be GC candidates: {:?}",
        plan.orphans
    );
    a.execute_gc(plan).await.unwrap();
    let plan = a.plan_defrag(0.0, Some("/Work")).unwrap();
    a.execute_defrag(plan).await.unwrap();
    let rep = a.verify(true).await.unwrap();
    assert!(rep.is_clean() && rep.orphan_blobs.is_empty(), "{rep:?}");
    let plan = b.plan_gc(None).await.unwrap();
    assert!(
        plan.orphans.is_empty() && plan.blobs.is_empty(),
        "B must not treat A's objects as its own"
    );
    assert!(b.verify(true).await.unwrap().is_clean());
    drop((a, b));

    // A new Mac with no cached folder id: B's words find B's vault, not A's, and not the user's
    // own "LockTight" folder.
    let mut b2 = Vault::recover(
        &Home::new(tmp.path().join("home-b2")).unwrap(),
        BackendSpec::Drive,
        drive_backend(&base, None),
        &words_b,
        b"b2",
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    assert_eq!(b2.vault_id(), id_b);
    assert_eq!(
        b2.read_to_memory("/Personal/diary.txt").await.unwrap(),
        b"dear diary\n".repeat(20_000)
    );
    assert!(b2.catalog().resolve("/Work").unwrap().is_none());

    let st = fake.0.lock().unwrap();
    // 1. Every one of the user's files is exactly as it was.
    for (fid, f) in &user_before {
        let now = st
            .files
            .get(fid)
            .unwrap_or_else(|| panic!("user file {} was deleted", f.name));
        assert!(
            now.name == f.name && now.parent == f.parent && now.data == f.data,
            "user file {} was modified",
            f.name
        );
    }
    assert!(
        st.files.contains_key(&dropped),
        "a file the user put in the LockTight folder was deleted"
    );
    // 2. One LockTight folder, no subfolders, nothing readable, and not the user's look-alike.
    assert_drive_is_opaque(&st, blob_size, &[id_a, id_b]);
    let ours = st
        .files
        .iter()
        .find(|(_, f)| f.by_app && f.mime == FOLDER)
        .unwrap()
        .0;
    assert_ne!(
        ours, &user_lt,
        "LockTight must not adopt the user's own folder of the same name"
    );
}

/// `locktight drive old-folders`: folders the pre-release layout left inside the LockTight folder
/// are found and trashed (not deleted), and nothing else is touched: not the current vault's
/// files, and not a folder the user made there themselves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn old_layout_folders_are_listed_and_trashed() {
    let (fake, base) = start_fake(
        Rates {
            fault: 0.05,
            lost: 0.02,
            ..CALM
        },
        23,
    )
    .await;
    let blob_size = 1024 * 1024;
    let tmp = tempfile::tempdir().unwrap();
    let (mut v, _, _) = drive_vault(
        &Home::new(tmp.path().join("home")).unwrap(),
        &base,
        b"pw",
        blob_size,
    )
    .await;
    let src = tmp.path().join("src");
    write(&src.join("keep.bin"), &random(300_000, 70));
    let plan = v.plan_put(&[src.join("keep.bin")], "/").unwrap();
    v.execute_put(plan).await.unwrap();

    let vault_files: Vec<String> = {
        let st = fake.0.lock().unwrap();
        st.files
            .iter()
            .filter(|(_, f)| f.by_app && f.mime != FOLDER)
            .map(|(k, _)| k.clone())
            .collect()
    };
    assert!(vault_files.len() >= 4, "config, lease, snapshot and blob");
    let (old, mine, todo) = {
        let mut st = fake.0.lock().unwrap();
        let root = st
            .files
            .iter()
            .find(|(_, f)| f.by_app && f.mime == FOLDER)
            .map(|(k, _)| k.clone())
            .unwrap();
        let old = st.seed_app("vault-0b9e", &root, FOLDER, b"");
        let blobs = st.seed_app("blobs", &old, FOLDER, b"");
        let shard = st.seed_app("0a", &blobs, FOLDER, b"");
        st.seed_app(
            "0a1b.blob",
            &shard,
            "application/octet-stream",
            &random(5000, 71),
        );
        let cat = st.seed_app("catalog", &old, FOLDER, b"");
        st.seed_app(
            "snap_1.bin",
            &cat,
            "application/octet-stream",
            &random(700, 72),
        );
        st.seed_app("vault.json", &old, "application/json", b"{}");
        let mine = st.seed_user("My notes", &root, FOLDER, b"");
        let todo = st.seed_user("todo.txt", &mine, "text/plain", b"mine");
        (old, mine, todo)
    };

    let d = drive_client(&base, None);
    let found = d.leftover_folders().await.unwrap();
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        (found[0].id.as_str(), found[0].name.as_str()),
        (old.as_str(), "vault-0b9e")
    );
    assert_eq!((found[0].files, found[0].bytes), (3, 5000 + 700 + 2));
    d.trash(&found[0].id).await.unwrap();
    assert!(d.leftover_folders().await.unwrap().is_empty());

    {
        let st = fake.0.lock().unwrap();
        let old_tree: Vec<&FakeFile> = st
            .files
            .values()
            .filter(|f| f.by_app && f.name != "LockTight")
            .filter(|f| {
                let mut p = f.parent.clone();
                loop {
                    if p == old {
                        return true;
                    }
                    match st.files.get(&p) {
                        Some(pf) => p = pf.parent.clone(),
                        None => return false,
                    }
                }
            })
            .collect();
        assert_eq!(
            old_tree.len(),
            6,
            "everything that was inside the old folder"
        );
        assert!(
            st.files[&old].trashed && old_tree.iter().all(|f| f.trashed),
            "trashed, not deleted"
        );
        assert!(
            !st.files[&mine].trashed && !st.files[&todo].trashed,
            "the user's own folder is untouched"
        );
        for id in &vault_files {
            assert!(
                !st.files[id].trashed,
                "the current vault's files are untouched"
            );
        }
    }
    assert!(v.verify(true).await.unwrap().is_clean());
    assert_eq!(
        v.read_to_memory("/keep.bin").await.unwrap(),
        random(300_000, 70)
    );
}

/// `locktight destroy` on Google Drive: one vault's files go to the Drive trash (trashed, not
/// deleted), the other vault and the user's files are untouched, and restoring the trash brings
/// the vault back with the recovery kit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn destroy_moves_one_vault_to_the_drive_trash() {
    let (fake, base) = start_fake(
        Rates {
            fault: 0.04,
            lost: 0.02,
            ..CALM
        },
        31,
    )
    .await;
    let blob_size = 1024 * 1024;
    {
        let mut st = fake.0.lock().unwrap();
        st.seed_user(
            "Taxes 2025.pdf",
            "root",
            "application/pdf",
            b"%PDF-1.7 not really",
        );
    }
    let tmp = tempfile::tempdir().unwrap();
    let home_a = Home::new(tmp.path().join("home-a")).unwrap();
    let (mut a, words_a, id_a) = drive_vault(&home_a, &base, b"a", blob_size).await;
    let (mut b, _, id_b) = drive_vault(
        &Home::new(tmp.path().join("home-b")).unwrap(),
        &base,
        b"b",
        blob_size,
    )
    .await;
    let src = tmp.path().join("src");
    write(&src.join("A/x.bin"), &random(1_200_000, 80));
    write(&src.join("B/y.bin"), &random(400_000, 81));
    let plan = a.plan_put(&[src.join("A")], "/").unwrap();
    a.execute_put(plan).await.unwrap();
    let plan = b.plan_put(&[src.join("B")], "/").unwrap();
    b.execute_put(plan).await.unwrap();
    b.release().await.unwrap();
    let a_names: Vec<String> = a
        .inspect_remote()
        .await
        .unwrap()
        .into_iter()
        .filter(|(_, w)| w.is_some())
        .map(|(o, _)| o.name)
        .collect();
    let before: HashMap<String, FakeFile> = fake.0.lock().unwrap().files.clone();

    let plan = a.destroy_plan().await.unwrap();
    let r = a.destroy(&home_a, &plan).await.unwrap();
    assert_eq!(r.files as usize, a_names.len());
    assert!(home_a.load_config().unwrap().vaults.is_empty());
    {
        let st = fake.0.lock().unwrap();
        assert_eq!(st.files.len(), before.len(), "nothing is deleted for good");
        for (fid, f) in &st.files {
            let ours = f.by_app && f.mime != FOLDER && a_names.contains(&f.name);
            assert_eq!(
                f.trashed, ours,
                "{} trashed={} but belongs to A={}",
                f.name, f.trashed, ours
            );
            // A's lease is rewritten when destroy takes it; nobody else's file may change.
            assert!(
                ours || f.data == before[fid].data,
                "{} was modified",
                f.name
            );
        }
    }
    assert!(b.verify(true).await.unwrap().is_clean());
    assert_eq!(
        b.read_to_memory("/B/y.bin").await.unwrap(),
        random(400_000, 81)
    );
    assert_eq!(b.vault_id(), id_b);

    let recover = |dir: &str| {
        let home = Home::new(tmp.path().join(dir)).unwrap();
        let words = words_a.clone();
        let base = base.clone();
        async move {
            Vault::recover(
                &home,
                BackendSpec::Drive,
                drive_backend(&base, None),
                &words,
                b"x",
                KdfParams::INSECURE_FAST,
                settings(),
            )
            .await
        }
    };
    assert!(
        recover("home-a2").await.is_err(),
        "a trashed vault must not be found"
    );
    for f in fake.0.lock().unwrap().files.values_mut() {
        f.trashed = false;
    }
    let mut a2 = recover("home-a3").await.unwrap();
    assert_eq!(a2.vault_id(), id_a);
    assert_eq!(
        a2.read_to_memory("/A/x.bin").await.unwrap(),
        random(1_200_000, 80)
    );
    assert!(a2.verify(true).await.unwrap().is_clean());
}

/// The storage overview over the Drive API: the room left comes from `about.get`, the vault's
/// size from its own files only (the user's files and other vaults are left out), and the
/// warning appears as the account fills.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn storage_overview_reads_the_drive_quota() {
    let (fake, base) = start_fake(CALM, 41).await;
    let blob_size = 1024 * 1024;
    fake.0.lock().unwrap().seed_user(
        "Holiday.mov",
        "root",
        "video/quicktime",
        &random(3_000_000, 90),
    );
    let tmp = tempfile::tempdir().unwrap();
    let (mut a, _, _) = drive_vault(
        &Home::new(tmp.path().join("home-a")).unwrap(),
        &base,
        b"a",
        blob_size,
    )
    .await;
    let (mut b, _, _) = drive_vault(
        &Home::new(tmp.path().join("home-b")).unwrap(),
        &base,
        b"b",
        blob_size,
    )
    .await;
    let src = tmp.path().join("src");
    write(&src.join("A/x.bin"), &random(2_500_000, 91));
    write(&src.join("B/y.bin"), &random(700_000, 92));
    let plan = a.plan_put(&[src.join("A")], "/").unwrap();
    a.execute_put(plan).await.unwrap();
    let plan = b.plan_put(&[src.join("B")], "/").unwrap();
    b.execute_put(plan).await.unwrap();

    let r = a.storage(0).await.unwrap();
    let ours: u64 = a
        .inspect_remote()
        .await
        .unwrap()
        .into_iter()
        .filter(|(_, w)| w.is_some())
        .map(|(o, _)| o.size)
        .sum();
    assert_eq!(r.vault_bytes, ours, "only vault A's own files count");
    assert_eq!(r.vault_bytes, r.blob_bytes + r.parity_bytes + r.other_bytes);
    assert!(r.blob_bytes >= 3 * blob_size);
    assert_eq!(r.files, 1);
    assert_eq!(r.file_bytes, 2_500_000);
    assert!(r.last_check.is_none());
    let total_on_drive: u64 = fake
        .0
        .lock()
        .unwrap()
        .files
        .values()
        .map(|f| f.data.len() as u64)
        .sum();
    let space = r.space.clone().expect("the quota is known");
    assert_eq!(space.service, "Google Drive");
    assert_eq!(space.total, Some(15 << 30));
    assert_eq!(space.used, total_on_drive);
    assert_eq!(space.free, Some((15 << 30) - total_on_drive));
    assert!(r.warning.is_none());

    // Nearly full: Gmail and Photos use the rest.
    {
        let mut st = fake.0.lock().unwrap();
        st.other_usage = (15 << 30) - total_on_drive - 2 * blob_size;
    }
    let r = a.storage(0).await.unwrap();
    let w = r
        .warning
        .expect("a warning when the account is nearly full");
    assert_eq!(
        w.level,
        locktight_core::storage::WarningLevel::Critical,
        "{}",
        w.message
    );
    // Room for an empty session, but a mark short of a tenth.
    {
        let mut st = fake.0.lock().unwrap();
        st.other_usage = (15 << 30) - total_on_drive - (1 << 30);
    }
    let w = a.storage(0).await.unwrap().warning.unwrap();
    assert_eq!(
        w.level,
        locktight_core::storage::WarningLevel::Low,
        "{}",
        w.message
    );
    // No limit: no warning.
    fake.0.lock().unwrap().quota = None;
    let r = a.storage(0).await.unwrap();
    assert_eq!(r.space.unwrap().free, None);
    assert!(r.warning.is_none());

    // A check run records when it ran.
    let opts = locktight_core::check::CheckOptions::default();
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let c = a.check(&opts, cancel).await.unwrap();
    assert!(matches!(
        c,
        locktight_core::check::CheckOutcome::Finished(_)
    ));
    let lc = a
        .storage(0)
        .await
        .unwrap()
        .last_check
        .expect("the check is recorded");
    assert!(lc.finished && lc.clean);
    assert!((locktight_core::catalog::now_unix() - lc.at).abs() < 120);
}

/// Clean Up deletes whole uploads nothing records (orphans), moves other unused leftovers of the
/// vault to the Drive trash (a second copy under a blob's name, a parity-named file of an odd
/// size, an old file list past the ones kept), and leaves every file that isn't the vault's alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clean_up_trashes_strays_and_leaves_other_files_alone() {
    use locktight_core::maintenance::StrayKind;
    use locktight_core::names::object_name;
    let (fake, base) = start_fake(CALM, 43).await;
    let blob_size = 1024 * 1024;
    let tmp = tempfile::tempdir().unwrap();
    let home = Home::new(tmp.path().join("home")).unwrap();
    let (mut v, _, _) = drive_vault(&home, &base, b"pw", blob_size).await;
    // The first file list, kept to put back later as one that should be long gone.
    let snap1 = v.object_names().snapshot(1);
    let snap1_data = {
        let st = fake.0.lock().unwrap();
        st.files
            .values()
            .find(|f| f.name == snap1)
            .map(|f| f.data.clone())
            .unwrap()
    };
    let src = tmp.path().join("src");
    write(&src.join("A/a.bin"), &random(1_500_000, 90));
    write(&src.join("B/b.bin"), &random(300_000, 91));
    for d in ["A", "B"] {
        let plan = v.plan_put(&[src.join(d)], "/").unwrap();
        v.execute_put(plan).await.unwrap();
    }
    assert!(
        v.plan_gc(None).await.unwrap().changes.is_empty(),
        "a fresh vault has nothing to clean"
    );

    let names = v.object_names();
    let blob = v
        .inspect_remote()
        .await
        .unwrap()
        .into_iter()
        .find(|(_, w)| w.as_deref().is_some_and(|w| w.starts_with("blob (")))
        .map(|(o, _)| o.name)
        .unwrap();
    let (folder, blob_data, untouched) = {
        let mut st = fake.0.lock().unwrap();
        let folder = st
            .files
            .iter()
            .find(|(_, f)| f.name == "LockTight" && f.mime == FOLDER && f.by_app && !f.trashed)
            .map(|(id, _)| id.clone())
            .unwrap();
        let data = st
            .files
            .values()
            .find(|f| f.name == blob)
            .unwrap()
            .data
            .clone();
        // Not the vault's: another app's file and a UUID-named, blob-sized file. Left alone.
        let a = st.seed_app("notes.txt", &folder, "text/plain", b"mine");
        let b = st.seed_app(
            &uuid::Uuid::new_v4().to_string(),
            &folder,
            "application/octet-stream",
            &random(blob_size as usize, 92),
        );
        (folder, data, vec![a, b])
    };
    let (dup, odd, old, orphan) = {
        let mut st = fake.0.lock().unwrap();
        let dup = st.seed_app(&blob, &folder, "application/octet-stream", &blob_data);
        let odd = st.seed_app(
            &object_name(&names.new_parity_id()),
            &folder,
            "application/octet-stream",
            b"short",
        );
        let old = st.seed_app(&snap1, &folder, "application/octet-stream", &snap1_data);
        let orphan = st.seed_app(
            &object_name(&names.new_blob_id()),
            &folder,
            "application/octet-stream",
            &random(blob_size as usize, 93),
        );
        (dup, odd, old, orphan)
    };

    // What Google Sees explains each of them, and what the vault's own files do.
    let entries = v.inspect_entries().await.unwrap();
    let by_id = |name: &str, size: u64| {
        entries
            .iter()
            .filter(|e| e.name == name && e.size == size)
            .map(|e| e.kind)
            .collect::<Vec<_>>()
    };
    assert_eq!(by_id(&snap1, snap1_data.len() as u64), vec!["stray"]);
    assert!(
        entries
            .iter()
            .any(|e| e.name == "notes.txt" && e.kind == "other" && !e.ours)
    );
    assert_eq!(entries.iter().filter(|e| e.kind == "orphan").count(), 1);
    assert_eq!(entries.iter().filter(|e| e.kind == "recovery").count(), 2);
    assert_eq!(entries.iter().filter(|e| e.kind == "stray").count(), 3);
    let holders: Vec<_> = entries
        .iter()
        .filter(|e| matches!(e.kind, "blob" | "tail"))
        .collect();
    assert!(
        holders
            .iter()
            .any(|e| e.files.contains(&"/A/a.bin".to_string())),
        "{holders:?}"
    );
    assert!(
        holders
            .iter()
            .any(|e| e.files.contains(&"/B/b.bin".to_string()))
    );
    assert!(
        holders
            .iter()
            .all(|e| !e.role.is_empty() && e.live_bytes.is_some())
    );
    assert!(
        entries.iter().any(|e| e.kind == "parity"),
        "the sealed blob is in a parity group"
    );
    for p in entries.iter().filter(|e| e.kind == "parity") {
        assert!(!p.protects.is_empty() && p.group.is_some(), "{p:?}");
        for b in &p.protects {
            let blob = entries
                .iter()
                .find(|e| &e.name == b && e.kind == "blob")
                .expect("protected blob listed");
            assert!(
                blob.protects.contains(&p.name),
                "a blob names the parity that protects it"
            );
        }
    }
    assert!(
        entries
            .iter()
            .any(|e| e.kind == "catalog" && e.role.contains("version in use"))
    );

    let plan = v.plan_gc(None).await.unwrap();
    let kinds: HashMap<String, StrayKind> = plan
        .strays
        .iter()
        .map(|s| (s.object.id.clone(), s.kind.clone()))
        .collect();
    assert_eq!(
        kinds.get(&dup),
        Some(&StrayKind::Duplicate),
        "{:?}",
        plan.strays
    );
    assert_eq!(kinds.get(&odd), Some(&StrayKind::OddSize));
    assert_eq!(kinds.get(&old), Some(&StrayKind::OldSnapshot));
    assert_eq!(kinds.len(), 3);
    assert_eq!(
        plan.orphans
            .iter()
            .map(|o| o.id.clone())
            .collect::<Vec<_>>(),
        vec![orphan.clone()]
    );
    assert_eq!(plan.foreign, 2);
    assert!(plan.purge.is_empty() && plan.blobs.is_empty());
    assert!(
        plan.changes
            .notes
            .iter()
            .any(|n| n.contains("2 other file(s)")),
        "{:?}",
        plan.changes.notes
    );

    let before: HashMap<String, FakeFile> = fake.0.lock().unwrap().files.clone();
    let rep = v.execute_gc(plan).await.unwrap();
    assert_eq!((rep.strays_trashed, rep.orphans_deleted), (3, 1));
    {
        let st = fake.0.lock().unwrap();
        for id in [&dup, &odd, &old] {
            assert!(st.files[id].trashed, "a stray goes to the trash, not away");
        }
        assert!(
            !st.files.contains_key(&orphan),
            "a whole orphan upload is deleted"
        );
        for id in &untouched {
            assert!(!st.files[id].trashed && st.files[id].data == before[id].data);
        }
        // The vault's own recorded files are all still there.
        for (id, f) in &before {
            if ![&dup, &odd, &old, &orphan].contains(&id) && f.parent == folder {
                assert!(
                    st.files.get(id).is_some_and(|g| !g.trashed),
                    "{} went",
                    f.name
                );
            }
        }
    }
    let rep = v.verify(true).await.unwrap();
    assert!(rep.is_clean(), "{rep:?}");
    assert_eq!(
        v.read_to_memory("/A/a.bin").await.unwrap(),
        random(1_500_000, 90)
    );
    assert!(
        v.plan_gc(None).await.unwrap().changes.is_empty(),
        "nothing left to clean"
    );
}

/// Developer handoff fix 4: credentials go only to approved addresses. A client whose endpoints
/// are not approved sends nothing at all, and an upload address from another origin (a
/// tampered or spoofed response) never receives the access token.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credentials_go_only_to_approved_addresses() {
    let (fake, base) = start_fake(CALM, 21).await;
    // Without the test-only loopback allowance, the fake server on this Mac is refused before
    // any request is made (the refresh token never leaves).
    let endpoints = DriveEndpoints {
        api_base: base.clone(),
        token_url: format!("{base}/token"),
        auth_url: format!("{base}/auth"),
        allow_loopback: false,
    };
    assert!(endpoints.check().is_err());
    let http = http_client().unwrap();
    let client = OAuthClient {
        client_id: "test.apps.googleusercontent.com".into(),
        client_secret: "s".into(),
    };
    let tokens = Arc::new(TokenProvider::new(
        http.clone(),
        endpoints.clone(),
        client,
        REFRESH.into(),
    ));
    let b = DriveBackend::new(http, tokens, endpoints, None, RetryPolicy::fast());
    let err = b.list().await.unwrap_err();
    assert!(err.to_string().contains("refusing to send"), "{err}");
    assert_eq!(
        fake.0.lock().unwrap().stats.requests,
        0,
        "a request was sent"
    );

    // An upload address on another origin is refused before the first chunk.
    use locktight_core::backend::ObjectKind;
    let d = drive_client(&base, None);
    d.prepare().await.unwrap();
    fake.0.lock().unwrap().base = "https://uploads.example.net".into();
    let err = d
        .put_named(ObjectKind::Catalog, "x", Bytes::from_static(b"hello"))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("outside the Drive API"), "{err}");
}

// ------------------------------------------------------------------ a lost sign-in, a full Drive

/// A vault whose sign-in is kept in a file, as the app keeps it in the Keychain.
async fn vault_with_store(tmp: &Path, base: &str) -> (Vault, TokenStore) {
    let file = tmp.join("token");
    std::fs::write(&file, REFRESH).unwrap();
    let backend = drive_signed_in(base, None, Some(TokenStore::File(file.clone())));
    let (mut v, seed) = Vault::create(
        &Home::new(tmp.join("home")).unwrap(),
        BackendSpec::Drive,
        Arc::new(backend),
        new_vault_id(),
        b"pw",
        Geometry::new(1024 * 1024).unwrap(),
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&seed.to_words()).await.unwrap();
    (v, TokenStore::File(file))
}

/// Google signs the Mac out: no access token works any more, and the refresh token is refused.
fn sign_out(fake: &Shared) {
    let mut st = fake.0.lock().unwrap();
    st.refresh = "second-sign-in".into();
    st.tokens.clear();
}

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("never happened: {what}");
}

fn names_on(fake: &Shared) -> Vec<String> {
    let mut n: Vec<String> = fake
        .0
        .lock()
        .unwrap()
        .files
        .values()
        .filter(|f| f.mime != FOLDER && !f.trashed)
        .map(|f| f.name.clone())
        .collect();
    n.sort();
    n
}

/// The settings and the newest file list are there twice, and nothing else is.
async fn assert_no_duplicates(v: &Vault) {
    let small = copies::small_files(v, v.backend()).await;
    assert_eq!((small.settings, small.newest_list), (2, 2), "{small:?}");
    assert!(small.earlier_lists <= 2, "{small:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_waits_for_a_new_sign_in_and_continues() {
    let (fake, base) = start_fake(CALM, 51).await;
    let tmp = tempfile::tempdir().unwrap();
    let (mut v, store) = vault_with_store(tmp.path(), &base).await;
    let data = random(9_000_000, 95);
    write(&tmp.path().join("src/big.bin"), &data);
    let before = names_on(&fake).len();
    let started = fake.0.lock().unwrap().stats.sessions_started;
    let version = v.version();

    let progress = v.progress.clone();
    progress.control.open();
    let plan = v.plan_put(&[tmp.path().join("src/big.bin")], "/").unwrap();
    let done = AtomicBool::new(false);
    let upload = async {
        let r = tokio::time::timeout(Duration::from_secs(30), v.execute_put(plan)).await;
        done.store(true, SeqCst);
        r.expect("the upload did not continue")
    };
    let (r, _) = tokio::join!(upload, async {
        until("a few blobs on Drive", || {
            names_on(&fake).len() >= before + 3
        })
        .await;
        sign_out(&fake);
        // It waits, and says nothing is recorded yet.
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!done.load(SeqCst), "the upload gave up");
        let refused = fake.0.lock().unwrap().stats.requests;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let asked = fake.0.lock().unwrap().stats.requests - refused;
        assert!(
            asked <= 8,
            "kept asking Google ({asked} requests) with a refused sign-in"
        );

        // The person signs in again; the running upload finds the new sign-in by itself.
        store
            .save("test.apps.googleusercontent.com", "second-sign-in")
            .unwrap();
    });
    r.unwrap();
    v.progress.control.end();
    assert_eq!(v.version(), version + 1);
    assert!(v.read_to_memory("/big.bin").await.unwrap() == data);
    assert_no_duplicates(&v).await;
    // Every object was started once: nothing already sent was sent again.
    let started = fake.0.lock().unwrap().stats.sessions_started - started;
    let made = names_on(&fake).len() - before;
    assert!(
        started as usize <= made + 1,
        "{started} uploads were started for {made} new objects"
    );
    let rep = v.verify(true).await.unwrap();
    assert!(rep.is_clean() && rep.orphan_blobs.is_empty(), "{rep:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_that_waits_for_a_sign_in_can_be_stopped() {
    let (fake, base) = start_fake(CALM, 52).await;
    let tmp = tempfile::tempdir().unwrap();
    let (mut v, store) = vault_with_store(tmp.path(), &base).await;
    write(&tmp.path().join("src/big.bin"), &random(9_000_000, 96));
    let before = names_on(&fake).len();
    let version = v.version();
    let progress = v.progress.clone();
    progress.control.open();
    let plan = v.plan_put(&[tmp.path().join("src/big.bin")], "/").unwrap();
    let upload = tokio::time::timeout(Duration::from_secs(15), v.execute_put(plan));
    let (r, _) = tokio::join!(upload, async {
        until("a blob on Drive", || names_on(&fake).len() > before).await;
        sign_out(&fake);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(progress.control.stop());
    });
    let r = r.expect("the stop was not heard");
    assert!(
        matches!(r, Err(locktight_core::Error::Cancelled)),
        "{:?}",
        r.err()
    );
    v.progress.control.end();
    assert_eq!(v.version(), version);

    // What it had sent could not be removed while signed out; Clean Up does that later.
    store
        .save("test.apps.googleusercontent.com", "second-sign-in")
        .unwrap();
    let gc = v.plan_gc(None).await.unwrap();
    v.execute_gc(gc).await.unwrap();
    let rep = v.verify(true).await.unwrap();
    assert!(rep.is_clean() && rep.orphan_blobs.is_empty(), "{rep:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_command_says_at_once_that_google_signed_it_out() {
    let (fake, base) = start_fake(CALM, 53).await;
    let tmp = tempfile::tempdir().unwrap();
    let (mut v, store) = vault_with_store(tmp.path(), &base).await;
    write(&tmp.path().join("src/a.bin"), &random(300_000, 97));
    sign_out(&fake);
    let plan = v.plan_put(&[tmp.path().join("src/a.bin")], "/").unwrap();
    let e = tokio::time::timeout(Duration::from_secs(5), v.execute_put(plan))
        .await
        .expect("a command must not wait for a sign-in")
        .unwrap_err();
    assert!(matches!(e, locktight_core::Error::SignedOut), "{e}");
    assert!(e.to_string().contains("Sign in with Google again"), "{e}");
    // The same open vault works again after the new sign-in.
    store
        .save("test.apps.googleusercontent.com", "second-sign-in")
        .unwrap();
    let plan = v.plan_put(&[tmp.path().join("src/a.bin")], "/").unwrap();
    v.execute_put(plan).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_that_does_not_fit_is_refused_before_anything_is_sent() {
    const GIB: u64 = 1 << 30;
    let (fake, base) = start_fake(CALM, 54).await;
    let tmp = tempfile::tempdir().unwrap();
    let (mut v, _) = vault_with_store(tmp.path(), &base).await;
    write(&tmp.path().join("src/a.bin"), &random(3_000_000, 98));
    write(&tmp.path().join("small.txt"), b"hello");
    let plan = v.plan_put(&[tmp.path().join("small.txt")], "/").unwrap();
    v.execute_put(plan).await.unwrap();

    // 1 GiB and one blob free: the file needs more than one blob.
    let used: u64 = fake
        .0
        .lock()
        .unwrap()
        .files
        .values()
        .map(|f| f.data.len() as u64)
        .sum();
    fake.0.lock().unwrap().quota = Some(used + GIB + 1024 * 1024);
    let (before, version) = (names_on(&fake), v.version());
    let started = fake.0.lock().unwrap().stats.sessions_started;
    let plan = v.plan_put(&[tmp.path().join("src/a.bin")], "/").unwrap();
    let e = v.execute_put(plan).await.unwrap_err();
    assert!(matches!(e, locktight_core::Error::NoRoom(_)), "{e}");
    let m = e.to_string();
    assert!(
        m.contains("Google Drive has too little space, so nothing was uploaded")
            && m.contains("Free up at least"),
        "{m}"
    );
    assert_eq!(names_on(&fake), before, "something was sent");
    assert_eq!(v.version(), version);
    assert_eq!(
        fake.0.lock().unwrap().stats.sessions_started,
        started,
        "an upload was started"
    );
    // Changes that need no room still go through.
    v.mv("/small.txt", "/renamed.txt").await.unwrap();

    // With enough room, or in an account without a limit, the same upload works.
    fake.0.lock().unwrap().quota = Some(used + GIB + 64 * 1024 * 1024);
    let plan = v.plan_put(&[tmp.path().join("src/a.bin")], "/").unwrap();
    v.execute_put(plan).await.unwrap();
    fake.0.lock().unwrap().quota = None;
    write(&tmp.path().join("src/b.bin"), &random(3_000_000, 99));
    let plan = v.plan_put(&[tmp.path().join("src/b.bin")], "/").unwrap();
    v.execute_put(plan).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_google_dropped_is_sent_again_without_a_second_copy() {
    let (fake, base) = start_fake(CALM, 55).await;
    let tmp = tempfile::tempdir().unwrap();
    let (mut v, _) = vault_with_store(tmp.path(), &base).await;
    let data = random(9_000_000, 100);
    write(&tmp.path().join("src/big.bin"), &data);
    {
        let mut st = fake.0.lock().unwrap();
        st.drop_midway = 2;
        st.drop_finished = 2;
    }
    let before = names_on(&fake).len();
    let started = fake.0.lock().unwrap().stats.sessions_started;
    let plan = v.plan_put(&[tmp.path().join("src/big.bin")], "/").unwrap();
    v.execute_put(plan).await.unwrap();
    let st = fake.0.lock().unwrap().stats.clone();
    assert_eq!(st.dropped, 4, "the test never dropped an upload");
    assert_no_duplicates(&v).await;
    let made = names_on(&fake).len() - before;
    let started = (st.sessions_started - started) as usize;
    assert!(
        started <= made + 4 + 1,
        "only the 4 dropped objects may be sent again: {started} uploads for {made} objects"
    );
    assert!(v.read_to_memory("/big.bin").await.unwrap() == data);
    let rep = v.verify(true).await.unwrap();
    assert!(rep.is_clean() && rep.orphan_blobs.is_empty(), "{rep:?}");
}

/// What Google stored is compared with what was sent, before an upload counts. A wrong copy is
/// removed and the object is sent again, whatever it is: blobs, parity, file lists and the lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_that_arrived_wrong_never_counts() {
    use locktight_core::backend::ObjectKind;
    for (i, no_checksum) in [None, Some("at the end")].into_iter().enumerate() {
        let (fake, base) = start_fake(CALM, 70 + i as u64).await;
        let tmp = tempfile::tempdir().unwrap();
        let (mut v, _) = vault_with_store(tmp.path(), &base).await;
        fake.0.lock().unwrap().no_checksum = no_checksum;
        let data = random(9_000_000, 130);
        write(&tmp.path().join("src/big.bin"), &data);
        let plan = v.plan_put(&[tmp.path().join("src")], "/").unwrap();
        fake.0.lock().unwrap().garble = 3;
        v.execute_put(plan).await.unwrap();
        // Only the lock and the file list are written here.
        fake.0.lock().unwrap().garble = 1;
        v.mv("/src/big.bin", "/big.bin").await.unwrap();
        assert!(v.read_to_memory("/big.bin").await.unwrap() == data);
        let st = fake.0.lock().unwrap().stats.clone();
        assert_eq!(st.garbled, 4, "{st:?}");
        assert_eq!(st.asked_checksum > 0, no_checksum.is_some(), "{st:?}");
        assert_no_duplicates(&v).await;
        let rep = v.verify(true).await.unwrap();
        assert!(rep.is_clean() && rep.orphan_blobs.is_empty(), "{rep:?}");

        // One that never arrives whole is an error, and nothing of it stays.
        let b = drive_backend(&base, None);
        let before = names_on(&fake);
        fake.0.lock().unwrap().garble = 1000;
        let body = Bytes::from(random(5000, 9));
        let e = b.create_named(ObjectKind::Catalog, "x", body.clone()).await;
        assert!(matches!(e, Err(locktight_core::Error::UploadDamaged(_))));
        // The blobs, and not the lock, which is written first.
        fake.0.lock().unwrap().garble_only_new = true;
        write(&tmp.path().join("src/more.bin"), &random(3_000_000, 131));
        let (version, plan) = (
            v.version(),
            v.plan_put(&[tmp.path().join("src/more.bin")], "/").unwrap(),
        );
        let e = v.execute_put(plan).await.unwrap_err();
        assert!(
            e.to_string().contains("did not arrive as it was sent"),
            "{e}"
        );
        assert_eq!((names_on(&fake), v.version()), (before, version));

        // A file that is written in place is written again.
        fake.0.lock().unwrap().garble_only_new = false;
        fake.0.lock().unwrap().garble = 0;
        b.put_named(ObjectKind::Lock, "y", body.clone())
            .await
            .unwrap();
        fake.0.lock().unwrap().garble = 2;
        let next = Bytes::from(random(6000, 10));
        b.put_named(ObjectKind::Lock, "y", next.clone())
            .await
            .unwrap();
        assert_eq!(
            b.get_named(ObjectKind::Lock, "y").await.unwrap(),
            Some(next)
        );
    }

    // Without any checksum there is still the size.
    let (fake, base) = start_fake(CALM, 75).await;
    fake.0.lock().unwrap().no_checksum = Some("ever");
    let b = drive_backend(&base, None);
    let (_, id) = upload_blob(&b, &random(700_000, 3)).await;
    assert_eq!(fake.0.lock().unwrap().files[&id].data.len(), 700_000);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_google_account_is_told_apart() {
    let (mine, base) = start_fake(CALM, 56).await;
    let (_other, other) = start_fake(CALM, 57).await;
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("layout.json");
    let known = async |base: &str| {
        let d = drive_client(base, None);
        d.is_known_account(&cache).await.unwrap()
    };
    // Before this Mac has used any there is nothing to compare with.
    assert_eq!(known(&base).await, None);
    // An installation from before LockTight kept the account knows only the folder.
    let d = drive_client(&base, Some(cache.clone()));
    d.prepare().await.unwrap();
    assert_eq!(known(&base).await, Some(true));
    assert_eq!(known(&other).await, Some(false));
    // Then it keeps the account. That still holds after the owner deleted the folder for good.
    d.remember_account(&cache).await.unwrap();
    assert_eq!(known(&base).await, Some(true));
    let folder = mine.0.lock().unwrap().app_folders()[0].clone();
    mine.0.lock().unwrap().delete(&folder);
    assert_eq!(known(&base).await, Some(true));
    assert_eq!(known(&other).await, Some(false));
    // Google need not say which account it is.
    mine.0.lock().unwrap().account.clear();
    assert_eq!(known(&base).await, Some(false));
    // Another account on purpose: nothing of the old one stays.
    let d = drive_client(&other, None);
    d.remember_account(&cache).await.unwrap();
    assert_eq!(known(&other).await, Some(true));
    let kept = std::fs::read_to_string(&cache).unwrap();
    assert!(!kept.contains(&folder), "{kept}");
}

/// Another app fills the Drive while an upload runs: the upload says so and removes what it sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drive_that_fills_up_during_an_upload_keeps_nothing_of_it() {
    let (fake, base) = start_fake(CALM, 59).await;
    let tmp = tempfile::tempdir().unwrap();
    let (mut v, _) = vault_with_store(tmp.path(), &base).await;
    write(&tmp.path().join("src/big.bin"), &random(12_000_000, 102));
    let (before, version) = (names_on(&fake), v.version());
    let plan = v.plan_put(&[tmp.path().join("src")], "/").unwrap();
    let progress = v.progress.clone();
    progress.control.open();
    let (r, _) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(30), v.execute_put(plan)),
        async {
            until("a blob on Drive", || {
                names_on(&fake).len() > before.len() + 1
            })
            .await;
            fake.0.lock().unwrap().quota = Some(1);
        }
    );
    progress.control.end();
    let e = r.expect("the upload hung").unwrap_err();
    assert!(matches!(e, locktight_core::Error::NoRoom(_)), "{e}");
    assert_eq!(names_on(&fake), before, "something was left on Drive");
    assert_eq!(v.version(), version);
}

/// A backup asks for its room first too, and waits for a lost sign-in like an upload.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_needs_room_and_waits_for_a_new_sign_in() {
    use locktight_core::backup::{Backup, BackupParams, InitOptions};
    let (fake, base) = start_fake(CALM, 58).await;
    let tmp = tempfile::tempdir().unwrap();
    let token = tmp.path().join("token");
    std::fs::write(&token, REFRESH).unwrap();
    let docs = tmp.path().join("Documents");
    write(&docs.join("a.bin"), &random(7_000_000, 101));
    let (mut b, rep) = Backup::init(
        &Home::new(tmp.path().join("home")).unwrap(),
        "main",
        BackendSpec::Drive,
        Arc::new(drive_signed_in(
            &base,
            None,
            Some(TokenStore::File(token.clone())),
        )),
        InitOptions {
            folders: vec![docs],
            excludes: None,
            existing_key: None,
            key_dir: Some(tmp.path().join("usb")),
            passphrase: None,
            allow_synced: false,
            params: BackupParams {
                blob_size: 2 * 1024 * 1024,
                piece_size: 256 * 1024,
                upload_chunk: 512 * 1024,
                slice_size: 512 * 1024,
                retry: RetryPolicy::fast(),
                ..Default::default()
            },
        },
    )
    .await
    .unwrap();
    let key = std::fs::read_to_string(rep.key_file.unwrap()).unwrap();
    let key = locktight_core::backup::key::BackupKey::parse(&key, None).unwrap();
    b.verify_key(&key, None).unwrap();

    let before = names_on(&fake);
    fake.0.lock().unwrap().quota = Some((1 << 30) + 4_000_000);
    let e = b.run().await.unwrap_err();
    assert!(matches!(e, locktight_core::Error::NoRoom(_)), "{e}");
    assert_eq!(names_on(&fake), before, "something was sent");

    fake.0.lock().unwrap().quota = Some(15 << 30);
    let progress = b.progress.clone();
    progress.control.open();
    let done = AtomicBool::new(false);
    let run = async {
        let r = tokio::time::timeout(Duration::from_secs(30), b.run()).await;
        done.store(true, SeqCst);
        r.expect("the backup did not continue")
    };
    let (r, _) = tokio::join!(run, async {
        until("a blob on Drive", || names_on(&fake).len() > before.len()).await;
        sign_out(&fake);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!done.load(SeqCst), "the backup gave up");
        std::fs::write(&token, "second-sign-in").unwrap();
    });
    let r = r.unwrap();
    progress.control.end();
    assert!(r.unfixable.is_empty(), "{:?}", r.unfixable);
    assert_eq!(r.blobs_deleted, 0);
    let mut names = names_on(&fake);
    let all = names.len();
    names.dedup();
    assert_eq!(names.len(), all - 1, "only the settings are there twice");
}

/// Not a test: the fake Google Drive as a server of its own, for `scripts/live-repair-selftest.sh`.
/// In `FAKE_DRIVE_DIR` it writes its port to `port`. `account` there (if present) is the account's
/// permission id. Files that appear there steer it: `fail-lists` refuses every listing, `stop`
/// ends it. It puts files that are not the run's, with the sizes of real blobs, into every test
/// folder, and at the end writes what it holds to `files.json`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a server for scripts/live-repair-selftest.sh"]
async fn serve_for_scripts() {
    let dir = std::path::PathBuf::from(std::env::var("FAKE_DRIVE_DIR").unwrap());
    let (fake, base) = start_fake(CALM, 77).await;
    if let Ok(a) = std::fs::read_to_string(dir.join("account")) {
        fake.0.lock().unwrap().account = a.trim().into();
    }
    std::fs::write(dir.join("port.tmp"), base.rsplit(':').next().unwrap()).unwrap();
    std::fs::rename(dir.join("port.tmp"), dir.join("port")).unwrap();
    let mut seeded = std::collections::HashSet::new();
    while !dir.join("stop").exists() {
        {
            let mut st = fake.0.lock().unwrap();
            st.fail_lists = dir.join("fail-lists").exists();
            let folders: Vec<String> = st
                .files
                .iter()
                .filter(|(id, f)| {
                    f.mime == FOLDER
                        && f.name.starts_with("LockTight Test ")
                        && !seeded.contains(*id)
                })
                .map(|(id, _)| id.clone())
                .collect();
            for id in folders {
                for (i, size) in [1 << 20, 2 << 20].into_iter().enumerate() {
                    let name = format!("0000000{i}-1111-2222-3333-444444444444");
                    let mime = "application/octet-stream";
                    st.seed_app(&name, &id, mime, &random(size, 200 + i as u8));
                }
                seeded.insert(id);
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let st = fake.0.lock().unwrap();
    let files: Vec<_> = st
        .files
        .iter()
        .map(|(id, f)| {
            let not_the_runs = f.name.starts_with("0000000") && f.name.ends_with("4444");
            let i = f.name.as_bytes().get(7).map_or(0, |b| b.wrapping_sub(b'0'));
            serde_json::json!({
                "id": id, "name": f.name, "size": f.data.len(), "trashed": f.trashed,
                "folder": f.mime == FOLDER, "stranger": not_the_runs,
                "unchanged": not_the_runs && f.data == random(f.data.len(), 200 + i),
            })
        })
        .collect();
    std::fs::write(dir.join("files.json"), serde_json::to_vec(&files).unwrap()).unwrap();
}

/// The state of the LockTight folder can change between two runs of LockTight, by the owner's hand
/// in the browser. These tests open Drive as a new process would, with what this Mac remembers.
struct Owner {
    fake: Shared,
    base: String,
    tmp: tempfile::TempDir,
}

impl Owner {
    async fn new(seed: u64) -> Owner {
        let (fake, base) = start_fake(CALM, seed).await;
        let tmp = tempfile::tempdir().unwrap();
        Owner { fake, base, tmp }
    }

    /// Drive for a new process of the Mac called `mac`.
    fn drive(&self, mac: &str) -> DynBackend {
        let dir = self.tmp.path().join(mac);
        std::fs::create_dir_all(&dir).unwrap();
        drive_backend(&self.base, Some(dir.join("folder.json")))
    }

    fn home(&self, mac: &str) -> Home {
        Home::new(self.tmp.path().join(mac).join("home")).unwrap()
    }

    /// A new vault with one file. Returns its id and its words.
    async fn vault(&self, mac: &str, text: &[u8]) -> ([u8; 16], String) {
        let id = new_vault_id();
        let (mut v, words) = Vault::create(
            &self.home(mac),
            BackendSpec::Drive,
            self.drive(mac),
            id,
            b"pw",
            Geometry::new(1024 * 1024).unwrap(),
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap();
        let words = words.to_words().to_string();
        v.confirm_recovery_kit(&words).await.unwrap();
        self.put(&mut v, text).await;
        (id, words)
    }

    async fn put(&self, v: &mut Vault, text: &[u8]) {
        let f = self.tmp.path().join("a.txt");
        write(&f, text);
        let plan = v.plan_put(std::slice::from_ref(&f), "/").unwrap();
        v.execute_put(plan).await.unwrap();
        self.has(v, text).await;
    }

    async fn has(&self, v: &mut Vault, text: &[u8]) {
        assert_eq!(v.read_to_memory("/a.txt").await.unwrap(), text);
        assert!(v.verify(true).await.unwrap().is_clean());
    }

    async fn open(&self, mac: &str, id: [u8; 16]) -> locktight_core::Result<Vault> {
        let home = self.home(mac);
        let mut v = Vault::unlock(&home, id, self.drive(mac), b"pw", settings()).await?;
        v.sync_down(false).await?;
        Ok(v)
    }

    async fn recover(&self, mac: &str, words: &str) -> locktight_core::Result<Vault> {
        let (home, drive) = (self.home(mac), self.drive(mac));
        let kdf = KdfParams::INSECURE_FAST;
        Vault::recover(
            &home,
            BackendSpec::Drive,
            drive,
            words,
            b"pw",
            kdf,
            settings(),
        )
        .await
    }

    fn st(&self) -> std::sync::MutexGuard<'_, FakeDrive> {
        self.fake.0.lock().unwrap()
    }

    /// The only folder that LockTight made.
    fn folder(&self) -> String {
        let l = self.st().app_folders();
        assert_eq!(l.len(), 1, "{l:?}");
        l[0].clone()
    }

    /// Nothing that LockTight stored is in the trash, except in `folder`.
    fn nothing_new_in_the_trash(&self, folder: &str) {
        for (id, f) in &self.st().files {
            assert!(
                !f.trashed || id == folder || f.parent == folder,
                "{}",
                f.name
            );
        }
    }
}

/// Someone deletes the LockTight folder in the browser, to start over. This Mac remembers the
/// folder, and must not go on with one that is gone or in the trash: what is in the trash is
/// deleted after 30 days.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn starting_over_after_the_folder_was_removed() {
    for for_good in [false, true] {
        let o = Owner::new(21).await;
        let (old, old_words) = o.vault("mac", b"one").await;
        let folder = o.folder();
        match for_good {
            true => o.st().delete(&folder),
            false => o.st().owner_trashes(&folder, true),
        }
        // The vault that was in it says so, and that is all: looking makes nothing.
        let n = o.st().files.len();
        let e = o.open("mac", old).await.err().unwrap();
        assert!(matches!(e, Error::VaultGone(_)), "{e}");
        assert!(e.to_string().contains("in the Drive trash"), "{e}");
        assert_eq!(o.st().files.len(), n, "opening a vault made something");
        assert!(o.recover("new mac", &old_words).await.is_err());
        assert_eq!(o.st().files.len(), n, "looking for a vault made something");

        let (id, words) = o.vault("mac", b"two").await;
        o.nothing_new_in_the_trash(&folder);
        let mut v = o.open("mac", id).await.unwrap();
        o.has(&mut v, b"two").await;
        let mut v = o.recover("other mac", &words).await.unwrap();
        o.has(&mut v, b"two").await;
        drop(v);
        if for_good {
            continue;
        }

        // And then it was a mistake, and the folder comes back. Now there are two.
        o.st().owner_trashes(&folder, false);
        for mac in ["mac", "third mac"] {
            if mac == "third mac" {
                drop(o.recover(mac, &words).await.unwrap());
                drop(o.recover(mac, &old_words).await.unwrap());
            }
            let mut v = o.open(mac, old).await.unwrap();
            o.has(&mut v, b"one").await;
            let mut v = o.open(mac, id).await.unwrap();
            o.has(&mut v, b"two").await;
        }
        let mut v = o.open("mac", old).await.unwrap();
        o.put(&mut v, b"one, changed").await;
        let mut v = o.open("mac", id).await.unwrap();
        o.put(&mut v, b"two, changed").await;
        o.nothing_new_in_the_trash("");
    }
}

/// The folder may have another name and another place, also when this Mac does not know it yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renamed_folder_is_still_the_folder() {
    let o = Owner::new(22).await;
    let (id, words) = o.vault("mac", b"one").await;
    let folder = o.folder();
    {
        let mut st = o.st();
        let elsewhere = st.seed_user("Backups", "root", FOLDER, b"");
        let f = st.files.get_mut(&folder).unwrap();
        f.name = "LockTight, do not delete".into();
        f.parent = elsewhere;
    }
    let mut v = o.open("mac", id).await.unwrap();
    o.put(&mut v, b"two").await;
    drop(v);
    let mut v = o.recover("new mac", &words).await.unwrap();
    o.has(&mut v, b"two").await;
    drop(v);
    // The next process of the new Mac finds it as well.
    let mut v = o.open("new mac", id).await.unwrap();
    o.has(&mut v, b"two").await;
    assert_eq!(o.folder(), folder);
    // A wrong kit finds nothing, and makes nothing.
    let (_, other) = Owner::new(23).await.vault("mac", b"x").await;
    let n = o.st().files.len();
    assert!(o.recover("third mac", &other).await.is_err());
    assert_eq!(o.st().files.len(), n);
}

/// A list from Google can still have a file that was removed a moment ago. Nothing is written into
/// that one or read from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_that_was_just_removed_is_not_used() {
    use locktight_core::backend::ObjectKind::Catalog;
    for seed in 51..59 {
        let o = Owner::new(seed).await;
        o.st().rates.lag = 1.0;
        let d = o.drive("mac");
        d.prepare().await.unwrap();
        for trash in [false, true] {
            let first = d.create_named(Catalog, "a", b"old".to_vec().into()).await;
            let first = first.unwrap();
            match trash {
                true => d.trash(&first).await.unwrap(),
                false => d.delete(&first).await.unwrap(),
            }
            let read = d.get_named(Catalog, "a").await.unwrap();
            assert!(trash || read.is_none(), "{read:?}");
            let copies = d.get_copies(Catalog, "a").await.unwrap();
            assert!(trash || copies.is_empty(), "{copies:?}");
            let second = d.put_named(Catalog, "a", b"new".to_vec().into()).await;
            let second = second.unwrap();
            assert_ne!(first, second);
            let there = o.st().files[&second].clone();
            assert!(!there.trashed && there.data == b"new");
            d.delete(&second).await.unwrap();
            // Every list is up to date again.
            for _ in 0..4 {
                d.list().await.unwrap();
            }
        }
    }
}

/// Google rejects an access token now and then before its time is up, also a new one. A new token
/// is asked for once for all requests, and not without end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejected_access_tokens_do_not_end_a_job() {
    let o = Owner::new(41).await;
    let d = o.drive("mac");
    d.prepare().await.unwrap();
    let issued = || o.st().stats.tokens_issued;
    let before = issued();
    o.st().reject_tokens = 3;
    assert_eq!(d.list().await.unwrap().len(), 0);
    assert_eq!(issued() - before, 3);
    // Eight requests with one token that is not valid any more.
    let before = issued();
    o.st().tokens.clear();
    let all = (0..8).map(|_| d.list());
    for r in futures::future::join_all(all).await {
        r.unwrap();
    }
    assert_eq!(issued() - before, 1);
    let before = issued();
    o.st().reject_tokens = 1000;
    let e = d.list().await.unwrap_err();
    assert!(matches!(e, Error::Auth(_)), "{e:?}");
    assert_eq!(issued() - before, 4);
}

/// A list from Google can lack what changed in the last seconds. That is no loss and no rollback,
/// and nothing may be deleted, repaired or refused because of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_that_is_behind_raises_no_alarm() {
    use locktight_core::check::{CheckOptions, CheckOutcome};
    for seed in 31..37 {
        let o = Owner::new(seed).await;
        o.st().rates.lag = 1.0;
        let (id, _) = o.vault("mac", b"one").await;
        for n in 0..4u8 {
            let mut v = o.open("mac", id).await.unwrap();
            let text = random(300_000, n + 1);
            o.put(&mut v, &text).await;
            let restart = CheckOptions {
                restart: true,
                ..Default::default()
            };
            let check = v.check(&restart, Arc::new(AtomicBool::new(false))).await;
            match check.unwrap() {
                CheckOutcome::Finished(r) => assert!(r.is_clean(), "seed {seed}, {n}: {r:?}"),
                CheckOutcome::Paused(_) => panic!("the check did not finish"),
            }
            let plan = v.plan_gc(Some(0)).await.unwrap();
            v.execute_gc(plan).await.unwrap();
            o.has(&mut v, &text).await;
            // The next process of this Mac.
            let mut v = o.open("mac", id).await.unwrap();
            o.has(&mut v, &text).await;
        }
        assert!(o.st().stats.late_lists > 20, "{:?}", o.st().stats);
    }
}

/// The same for a backup, whose folder is known by the backup's own settings file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_finds_its_folder_or_starts_again() {
    use locktight_core::backup::key::BackupKey;
    use locktight_core::backup::restore::{Source, VersionSel};
    use locktight_core::backup::{Backup, BackupParams, InitOptions};
    let params = || BackupParams {
        blob_size: 2 * 1024 * 1024,
        piece_size: 256 * 1024,
        upload_chunk: 512 * 1024,
        slice_size: 512 * 1024,
        retry: RetryPolicy::fast(),
        ..Default::default()
    };
    for (n, for_good) in [false, true].into_iter().enumerate() {
        let o = Owner::new(24 + n as u64).await;
        let docs = o.tmp.path().join("Documents");
        write(&docs.join("a.txt"), b"one");
        let options = InitOptions {
            folders: vec![docs.clone()],
            excludes: None,
            existing_key: None,
            key_dir: Some(o.tmp.path().join("usb")),
            passphrase: None,
            allow_synced: false,
            params: params(),
        };
        let home = o.home("mac");
        let drive = o.drive("mac");
        let made = Backup::init(&home, "main", BackendSpec::Drive, drive, options).await;
        let (mut b, rep) = made.unwrap();
        let key = std::fs::read_to_string(rep.key_file.unwrap()).unwrap();
        let key = BackupKey::parse(&key, None).unwrap();
        b.verify_key(&key, None).unwrap();
        b.run().await.unwrap();
        drop(b);
        let open = || Backup::open(&home, "main", o.drive("mac"), params()).unwrap();
        // What a Mac that has only the key file gets back.
        let restored = async |mac: &str| {
            let dest = o.tmp.path().join(mac).join("restored");
            let src = Source::open(o.drive(mac), &key).await?;
            let rep = src.restore(VersionSel::Latest, &dest, &[], false).await?;
            assert!(rep.problems.is_empty(), "{:?}", rep.problems);
            let text = std::fs::read(dest.join("Documents/a.txt")).unwrap();
            std::fs::remove_dir_all(&dest).unwrap();
            Ok::<_, locktight_core::Error>(text)
        };

        let folder = o.folder();
        {
            let mut st = o.st();
            let elsewhere = st.seed_user("Backups", "root", FOLDER, b"");
            let f = st.files.get_mut(&folder).unwrap();
            f.name = "My Mac".into();
            f.parent = elsewhere;
        }
        write(&docs.join("a.txt"), b"two");
        open().run().await.unwrap();
        assert_eq!(o.folder(), folder);
        assert_eq!(restored("new mac").await.unwrap(), b"two");

        match for_good {
            true => o.st().delete(&folder),
            false => o.st().owner_trashes(&folder, true),
        }
        let n = o.st().files.len();
        let e = open().run().await.unwrap_err();
        assert!(e.to_string().contains("holds none of the backup"), "{e}");
        assert!(restored("other mac").await.is_err());
        assert_eq!(
            o.st().files.len(),
            n,
            "looking for the backup made something"
        );

        let mut b = open();
        assert!(
            b.start_again(&BackendSpec::Drive)
                .await
                .unwrap()
                .started_again
        );
        write(&docs.join("a.txt"), b"three");
        b.run().await.unwrap();
        o.nothing_new_in_the_trash(&folder);
        assert_eq!(restored("other mac").await.unwrap(), b"three");

        if !for_good {
            // The old folder comes back, with older versions of the same backup in it.
            o.st().owner_trashes(&folder, false);
            write(&docs.join("a.txt"), b"four");
            open().run().await.unwrap();
            for mac in ["mac", "other mac", "third mac"] {
                assert_eq!(restored(mac).await.unwrap(), b"four", "{mac}");
            }
            o.nothing_new_in_the_trash("");
        }
    }
}

/// Drive allows two files with one name, and a blob is read by its id. When the file with that id
/// is gone, another one with the same name must not make the vault look whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_file_with_the_same_name_is_not_the_blob() {
    use locktight_core::check::{CheckOptions, CheckOutcome};
    let o = Owner::new(41).await;
    let text = random(300_000, 1);
    let (id, _) = o.vault("mac", &text).await;
    let mut v = o.open("mac", id).await.unwrap();
    let blob = v.catalog().blobs().unwrap().remove(0);
    let name = locktight_core::format::blob_name(&blob.blob_id);
    {
        let mut st = o.st();
        let f = st.files.remove(&blob.drive_file_id).unwrap();
        assert_eq!(f.name, name);
        st.files.insert("another-id".into(), f);
    }
    assert_eq!(v.verify(false).await.unwrap().missing_blobs, [name]);
    let r = v.check(&CheckOptions::default(), Arc::default()).await;
    assert!(
        matches!(&r, Ok(CheckOutcome::Finished(r)) if r.damaged_blobs.len() == 1 && r.damaged_blobs[0].missing),
        "{r:?}"
    );
    let plan = v.plan_repair().await.unwrap();
    assert!(plan.tail.is_some(), "{plan:?}");
    v.execute_repair(plan).await.unwrap();
    o.has(&mut v, &text).await;
}
