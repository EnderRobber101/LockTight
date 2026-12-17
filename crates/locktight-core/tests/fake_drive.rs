//! The real `DriveBackend` against an in-process fake of the Google Drive v3 API.
//!
//! The fake implements the subset LockTight uses (folder create/find with `q` queries and
//! pagination, resumable uploads with 308 + `Range`, media PATCH, `Range` downloads, delete, the
//! OAuth token endpoint) and injects the failures Drive really produces: 5xx/429/403
//! rate-limit errors, responses lost after the server already applied the request, partially
//! persisted upload chunks, ignored `Range` headers and revoked access tokens.

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::Response;
use bytes::Bytes;
use locktight_core::backend::drive::{DriveBackend, DriveEndpoints, OAuthClient, TokenProvider, http_client};
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use std::collections::{HashMap, HashSet};
use locktight_core::backend::{finish_with_retry, upload_chunk_with_retry};
use locktight_core::format::UploadChunk;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const FOLDER: &str = "application/vnd.google-apps.folder";
const ALIGN: usize = 256 * 1024;
const REFRESH: &str = "test-refresh-token";

#[derive(Clone)]
struct FakeFile {
    seq: u64,
    name: String,
    parent: String,
    mime: String,
    data: Vec<u8>,
}

struct Session {
    name: String,
    parent: String,
    total: u64,
    data: Vec<u8>,
    done: Option<String>,
}

#[derive(Default, Debug, Clone)]
struct Stats {
    requests: u64,
    faults: u64,
    lost: u64,
    partial: u64,
    ignored_range: u64,
    unauthorized: u64,
    tokens_issued: u64,
    range_reads: u64,
}

struct Rates {
    fault: f64,
    lost: f64,
    partial: f64,
    ignore_range: f64,
    revoke: f64,
}

struct FakeDrive {
    base: String,
    /// PKCE challenge of the sign-in in progress.
    challenge: Option<String>,
    files: HashMap<String, FakeFile>,
    sessions: HashMap<String, Session>,
    /// Valid access tokens and how often each has been used.
    tokens: HashMap<String, u32>,
    next: u64,
    rng: u64,
    rates: Rates,
    stats: Stats,
}

fn json(status: StatusCode, v: serde_json::Value) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(v.to_string()))
        .unwrap()
}

fn status(s: u16, body: &str) -> Response {
    Response::builder().status(s).body(Body::from(body.to_string())).unwrap()
}

/// Parse a Drive `q` expression of the form used by the client: clauses joined by ` and `,
/// each `name = '…'`, `'…' in parents`, `trashed = false` or `mimeType = '…'`.
fn parse_q(q: &str) -> Vec<(String, String)> {
    let mut clauses = Vec::new();
    let chars: Vec<char> = q.chars().collect();
    let mut i = 0;
    let mut cur = String::new();
    let mut lits: Vec<String> = Vec::new();
    while i < chars.len() {
        if chars[i] == '\'' {
            let mut lit = String::new();
            i += 1;
            while i < chars.len() && chars[i] != '\'' {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 1;
                }
                lit.push(chars[i]);
                i += 1;
            }
            i += 1;
            cur.push('$');
            lits.push(lit);
            continue;
        }
        cur.push(chars[i]);
        i += 1;
    }
    let mut li = 0;
    for c in cur.split(" and ") {
        let c = c.trim();
        let mut take = || {
            let v = lits[li].clone();
            li += 1;
            v
        };
        if c == "name = $" {
            clauses.push(("name".into(), take()));
        } else if c == "$ in parents" {
            clauses.push(("parent".into(), take()));
        } else if c == "mimeType = $" {
            clauses.push(("mime".into(), take()));
        } else if c == "trashed = false" {
        } else {
            panic!("fake Drive cannot parse q clause {c:?} in {q:?}");
        }
    }
    clauses
}

impl FakeDrive {
    fn roll(&mut self, p: f64) -> bool {
        if p <= 0.0 {
            return false;
        }
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        ((self.rng >> 11) as f64 / (1u64 << 53) as f64) < p
    }

    fn new_id(&mut self) -> (String, u64) {
        self.next += 1;
        (format!("id{:06}x{:x}", self.next, self.rng & 0xffff), self.next)
    }

    fn handle(&mut self, m: &Method, path: &str, q: &HashMap<String, String>, h: &HeaderMap, body: Bytes) -> Response {
        self.stats.requests += 1;
        if path == "/token" {
            if self.roll(self.rates.fault) {
                self.stats.faults += 1;
                return status(503, "token backend unavailable");
            }
            let form: HashMap<String, String> = url::form_urlencoded::parse(&body).into_owned().collect();
            if form.get("grant_type").map(String::as_str) == Some("authorization_code") {
                use base64::Engine;
                let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                let s256 = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(locktight_core::crypto::sha256(verifier.as_bytes()));
                if form.get("code").map(String::as_str) != Some("auth-code-1")
                    || self.challenge.as_deref() != Some(s256.as_str())
                    || !form.get("redirect_uri").is_some_and(|r| r.starts_with("http://127.0.0.1:"))
                {
                    return json(StatusCode::BAD_REQUEST, serde_json::json!({"error": "invalid_grant"}));
                }
                self.stats.tokens_issued += 1;
                let t = format!("tok-{}", self.stats.tokens_issued);
                self.tokens.insert(t.clone(), 0);
                return json(
                    StatusCode::OK,
                    serde_json::json!({"access_token": t, "refresh_token": REFRESH, "expires_in": 3599}),
                );
            }
            if form.get("grant_type").map(String::as_str) != Some("refresh_token")
                || form.get("refresh_token").map(String::as_str) != Some(REFRESH)
            {
                return json(StatusCode::BAD_REQUEST, serde_json::json!({"error": "invalid_grant"}));
            }
            self.stats.tokens_issued += 1;
            let t = format!("tok-{}", self.stats.tokens_issued);
            self.tokens.insert(t.clone(), 0);
            return json(StatusCode::OK, serde_json::json!({"access_token": t, "expires_in": 3599, "token_type": "Bearer"}));
        }
        let is_session = path.starts_with("/upload/session/");
        let auth = h.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|s| s.strip_prefix("Bearer "));
        if !(is_session && m == Method::DELETE) {
            match auth.map(|t| (t, self.tokens.get(t).copied())) {
                Some((t, Some(uses))) => {
                    *self.tokens.get_mut(t).unwrap() += 1;
                    // Tokens get revoked/expire over time, never on their first few uses.
                    if uses >= 3 && self.roll(self.rates.revoke) {
                        self.tokens.remove(t);
                        self.stats.unauthorized += 1;
                        return status(401, "Request had invalid authentication credentials.");
                    }
                }
                _ => {
                    self.stats.unauthorized += 1;
                    return status(401, "Request had invalid authentication credentials.");
                }
            }
        }
        if self.roll(self.rates.fault) {
            self.stats.faults += 1;
            return match self.stats.faults % 3 {
                0 => status(503, "backendError"),
                1 => status(429, "Too Many Requests"),
                _ => status(403, r#"{"error":{"errors":[{"reason":"userRateLimitExceeded"}]}}"#),
            };
        }
        let lose = self.roll(self.rates.lost);
        let resp = self.route(m, path, q, h, body);
        if lose && (resp.status().is_success() || resp.status().as_u16() == 308) {
            // The server applied the request but the client never hears back.
            self.stats.lost += 1;
            return status(503, "connection reset");
        }
        resp
    }

    fn route(&mut self, m: &Method, path: &str, q: &HashMap<String, String>, h: &HeaderMap, body: Bytes) -> Response {
        let seg: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match (m.clone(), seg.as_slice()) {
            (Method::GET, ["drive", "v3", "files"]) => self.list(q),
            (Method::POST, ["drive", "v3", "files"]) => {
                let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(v["mimeType"], FOLDER, "only folders are created via metadata POST");
                let parent = v["parents"][0].as_str().unwrap().to_string();
                assert!(parent == "root" || self.files.contains_key(&parent), "parent {parent} does not exist");
                let (id, seq) = self.new_id();
                let name = v["name"].as_str().unwrap().to_string();
                self.files.insert(id.clone(), FakeFile { seq, name, parent, mime: FOLDER.into(), data: vec![] });
                json(StatusCode::OK, serde_json::json!({"id": id}))
            }
            (Method::GET, ["drive", "v3", "files", id]) => {
                assert_eq!(q.get("alt").map(String::as_str), Some("media"));
                let Some(f) = self.files.get(*id) else { return status(404, "File not found") };
                let data = f.data.clone();
                if let Some(r) = h.get(header::RANGE).and_then(|v| v.to_str().ok()) {
                    if self.roll(self.rates.ignore_range) {
                        self.stats.ignored_range += 1;
                        return Response::builder().status(200).body(Body::from(data)).unwrap();
                    }
                    self.stats.range_reads += 1;
                    let (a, b) = r.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
                    let (a, b): (usize, usize) = (a.parse().unwrap(), b.parse().unwrap());
                    if a >= data.len() {
                        return status(416, "Requested range not satisfiable");
                    }
                    let b = b.min(data.len() - 1);
                    return Response::builder()
                        .status(206)
                        .header(header::CONTENT_RANGE, format!("bytes {a}-{b}/{}", data.len()))
                        .body(Body::from(data[a..=b].to_vec()))
                        .unwrap();
                }
                Response::builder().status(200).body(Body::from(data)).unwrap()
            }
            (Method::DELETE, ["drive", "v3", "files", id]) => match self.files.remove(*id) {
                Some(_) => status(204, ""),
                None => status(404, "File not found"),
            },
            (Method::POST, ["upload", "drive", "v3", "files"]) => {
                assert_eq!(q.get("uploadType").map(String::as_str), Some("resumable"));
                let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let total: u64 = h.get("X-Upload-Content-Length").unwrap().to_str().unwrap().parse().unwrap();
                let (sid, _) = self.new_id();
                self.sessions.insert(
                    sid.clone(),
                    Session {
                        name: v["name"].as_str().unwrap().into(),
                        parent: v["parents"][0].as_str().unwrap().into(),
                        total,
                        data: vec![],
                        done: None,
                    },
                );
                Response::builder()
                    .status(200)
                    .header(header::LOCATION, format!("{}/upload/session/{sid}", self.base))
                    .body(Body::empty())
                    .unwrap()
            }
            (Method::PATCH, ["upload", "drive", "v3", "files", id]) => {
                assert_eq!(q.get("uploadType").map(String::as_str), Some("media"));
                let Some(f) = self.files.get_mut(*id) else { return status(404, "File not found") };
                f.data = body.to_vec();
                json(StatusCode::OK, serde_json::json!({"id": id}))
            }
            (Method::PUT, ["upload", "session", sid]) => self.session_put(sid, h, body),
            (Method::DELETE, ["upload", "session", sid]) => {
                self.sessions.remove(*sid);
                status(499, "")
            }
            _ => panic!("fake Drive: unexpected {m} {path}"),
        }
    }

    fn session_range(s: &Session) -> Response {
        let mut b = Response::builder().status(308);
        if !s.data.is_empty() {
            b = b.header(header::RANGE, format!("bytes=0-{}", s.data.len() - 1));
        }
        b.body(Body::empty()).unwrap()
    }

    fn session_put(&mut self, sid: &str, h: &HeaderMap, body: Bytes) -> Response {
        let partial_roll = self.roll(self.rates.partial);
        let Some(s) = self.sessions.get_mut(sid) else { return status(404, "upload session not found") };
        if let Some(id) = &s.done {
            return json(StatusCode::OK, serde_json::json!({"id": id}));
        }
        let cr = h.get(header::CONTENT_RANGE).unwrap().to_str().unwrap().to_string();
        let spec = cr.strip_prefix("bytes ").unwrap();
        let (range, total) = spec.split_once('/').unwrap();
        assert_eq!(total.parse::<u64>().unwrap(), s.total, "Content-Range total changed");
        if range == "*" {
            return Self::session_range(s);
        }
        let (a, b) = range.split_once('-').unwrap();
        let (a, b): (u64, u64) = (a.parse().unwrap(), b.parse().unwrap());
        assert_eq!(body.len() as u64, b - a + 1, "body length disagrees with Content-Range");
        if a != s.data.len() as u64 {
            // Drive rejects non-contiguous chunks; the client must resume from the Range header.
            return Self::session_range(s);
        }
        let last = b + 1 == s.total;
        if !last && !body.len().is_multiple_of(ALIGN) {
            return status(400, "non-final chunk is not a multiple of 256 KiB");
        }
        let mut keep = body.len();
        if partial_roll && body.len() > ALIGN {
            keep = (body.len() / ALIGN / 2).max(1) * ALIGN;
            self.stats.partial += 1;
        }
        s.data.extend_from_slice(&body[..keep]);
        if s.data.len() as u64 == s.total {
            let data = std::mem::take(&mut s.data);
            let (name, parent) = (s.name.clone(), s.parent.clone());
            self.next += 1;
            let seq = self.next;
            let id = format!("id{seq:06}");
            self.files.insert(id.clone(), FakeFile { seq, name, parent, mime: "application/octet-stream".into(), data });
            self.sessions.get_mut(sid).unwrap().done = Some(id.clone());
            return json(StatusCode::OK, serde_json::json!({"id": id}));
        }
        Self::session_range(self.sessions.get(sid).unwrap())
    }

    fn list(&mut self, q: &HashMap<String, String>) -> Response {
        let clauses = parse_q(q.get("q").expect("list without q"));
        let mut hits: Vec<(&String, &FakeFile)> = self
            .files
            .iter()
            .filter(|(_, f)| {
                clauses.iter().all(|(k, v)| match k.as_str() {
                    "name" => &f.name == v,
                    "parent" => &f.parent == v,
                    "mime" => &f.mime == v,
                    _ => unreachable!(),
                })
            })
            .collect();
        if q.get("orderBy").map(String::as_str) == Some("createdTime") {
            hits.sort_by_key(|(_, f)| f.seq);
        } else {
            // Without orderBy Drive promises no order: return newest first to catch reliance on it.
            hits.sort_by_key(|(_, f)| std::cmp::Reverse(f.seq));
        }
        let page_size = q.get("pageSize").and_then(|s| s.parse::<usize>().ok()).unwrap_or(100).min(7);
        let start: usize = q.get("pageToken").map(|t| t.parse().unwrap()).unwrap_or(0);
        let end = (start + page_size).min(hits.len());
        let files: Vec<serde_json::Value> = hits[start..end]
            .iter()
            .map(|(id, f)| {
                let mut v = serde_json::json!({"id": id, "name": f.name, "mimeType": f.mime});
                if f.mime != FOLDER {
                    v["size"] = serde_json::Value::String(f.data.len().to_string());
                }
                v
            })
            .collect();
        let mut out = serde_json::json!({ "files": files });
        if end < hits.len() {
            out["nextPageToken"] = serde_json::Value::String(end.to_string());
        }
        json(StatusCode::OK, out)
    }
}

#[derive(Clone)]
struct Shared(Arc<Mutex<FakeDrive>>);

async fn handler(State(s): State<Shared>, req: Request) -> Response {
    let m = req.method().clone();
    let uri = req.uri().clone();
    let headers = req.headers().clone();
    let body = axum::body::to_bytes(req.into_body(), usize::MAX).await.unwrap();
    let q: HashMap<String, String> =
        uri.query().map(|q| url::form_urlencoded::parse(q.as_bytes()).into_owned().collect()).unwrap_or_default();
    s.0.lock().unwrap().handle(&m, uri.path(), &q, &headers, body)
}

async fn start_fake(rates: Rates, seed: u64) -> (Shared, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let shared = Shared(Arc::new(Mutex::new(FakeDrive {
        base: base.clone(),
        challenge: None,
        files: HashMap::new(),
        sessions: HashMap::new(),
        tokens: HashMap::new(),
        next: 0,
        rng: seed | 1,
        rates,
        stats: Stats::default(),
    })));
    let app = Router::new().fallback(handler).with_state(shared.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (shared, base)
}

fn drive_backend(base: &str, id: &[u8; 16], layout_cache: Option<std::path::PathBuf>) -> DynBackend {
    let endpoints = DriveEndpoints { api_base: base.into(), token_url: format!("{base}/token"), auth_url: format!("{base}/auth") };
    let http = http_client().unwrap();
    let client = OAuthClient { client_id: "test.apps.googleusercontent.com".into(), client_secret: "test-secret".into() };
    let tokens = Arc::new(TokenProvider::new(http.clone(), endpoints.clone(), client, REFRESH.into()));
    Arc::new(DriveBackend::new(http, tokens, endpoints, id, layout_cache, RetryPolicy::fast()))
}

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        // Two 256 KiB units per chunk, so the fake can persist a chunk partially.
        upload_chunk: 512 * 1024,
        slice_size: 512 * 1024,
        ..Default::default()
    }
}

fn write(p: &Path, data: &[u8]) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, data).unwrap();
}

fn random(n: usize, seed: u8) -> Vec<u8> {
    let mut v = vec![0u8; n];
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15 ^ seed as u64;
    for b in v.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = x as u8;
    }
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vault_lifecycle_over_flaky_fake_drive() {
    let rates = Rates { fault: 0.06, lost: 0.04, partial: 0.3, ignore_range: 0.2, revoke: 0.015 };
    let (fake, base) = start_fake(rates, 42).await;
    let tmp = tempfile::tempdir().unwrap();
    let home = Home::new(tmp.path().join("home")).unwrap();
    let id = new_vault_id();
    let backend = drive_backend(&base, &id, Some(tmp.path().join("layout.json")));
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

    let src = tmp.path().join("src/Docs");
    let big = random(2_700_000, 1);
    write(&src.join("big.bin"), &big);
    write(&src.join("notes/a.txt"), &b"meeting notes\n".repeat(5000));
    write(&src.join("notes/b.txt"), b"short");
    write(&src.join("empty"), b"");
    for i in 0..12 {
        write(&src.join(format!("many/f{i}.dat")), &random(30_000 + i * 1000, i as u8 + 10));
    }
    let plan = v.plan_put(std::slice::from_ref(&src), "/").unwrap();
    v.execute_put(plan).await.unwrap();

    let out = tmp.path().join("out");
    std::fs::create_dir_all(&out).unwrap();
    v.get("/Docs", &out, false).await.unwrap();
    assert_eq!(std::fs::read(out.join("Docs/big.bin")).unwrap(), big);
    assert_eq!(std::fs::read(out.join("Docs/notes/a.txt")).unwrap(), b"meeting notes\n".repeat(5000));
    assert_eq!(std::fs::read(out.join("Docs/many/f7.dat")).unwrap(), random(37_000, 17));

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
    assert_eq!(v.read_to_memory("/Docs/notes/b.txt").await.unwrap(), b"changed");
    drop(v);

    // A second Mac with no layout cache finds the vault and recovers from the 24 words.
    let found = {
        let endpoints = DriveEndpoints { api_base: base.clone(), token_url: format!("{base}/token"), auth_url: String::new() };
        let http = http_client().unwrap();
        let client = OAuthClient { client_id: "c".into(), client_secret: "s".into() };
        let tokens = Arc::new(TokenProvider::new(http.clone(), endpoints.clone(), client, REFRESH.into()));
        DriveBackend::new(http, tokens, endpoints, &[0; 16], None, RetryPolicy::fast()).list_vaults().await.unwrap()
    };
    assert_eq!(found, vec![id]);
    let home2 = Home::new(tmp.path().join("home2")).unwrap();
    let backend2 = drive_backend(&base, &id, None);
    let mut v2 = Vault::recover(
        &home2,
        BackendSpec::Drive,
        backend2.clone(),
        id,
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

    // What Google can see: one LockTight folder, uniformly sized blobs with random names, and
    // nothing else. No folder was duplicated despite lost responses.
    let catalog_blobs = v2.catalog().blobs().unwrap().len();
    let st = fake.0.lock().unwrap();
    let mut seen = HashSet::new();
    for f in st.files.values().filter(|f| f.mime == FOLDER) {
        assert!(seen.insert((f.parent.clone(), f.name.clone())), "duplicate folder {}", f.name);
    }
    let blobs: Vec<&FakeFile> = st.files.values().filter(|f| locktight_core::format::parse_blob_name(&f.name).is_some()).collect();
    assert_eq!(blobs.len(), catalog_blobs, "Drive holds blobs the catalog does not know");
    assert!(blobs.iter().all(|b| b.data.len() as u64 == blob_size), "every blob is exactly the blob size");
    for f in st.files.values().filter(|f| f.mime != FOLDER) {
        let ok = locktight_core::format::parse_blob_name(&f.name).is_some()
            || locktight_core::backend::parse_catalog_name(&f.name).is_some()
            || f.name == "vault.json"
            || f.name == "lock.json";
        assert!(ok, "unexpected object on Drive: {}", f.name);
    }
    let s = st.stats.clone();
    eprintln!("fake Drive stats: {s:?}");
    // Frequent failure modes must have been hit; the rarer ones are forced one at a time in
    // `every_failure_mode_in_isolation`.
    assert!(s.faults >= 3 && s.lost >= 2, "{s:?}");
}

const CALM: Rates = Rates { fault: 0.0, lost: 0.0, partial: 0.0, ignore_range: 0.0, revoke: 0.0 };

async fn upload_blob(b: &DynBackend, data: &[u8]) -> ([u8; 16], String) {
    let blob_id = *uuid::Uuid::new_v4().as_bytes();
    let policy = RetryPolicy::fast();
    let mut up = b.begin_blob(&blob_id, data.len() as u64).await.unwrap();
    let step = 512 * 1024;
    for (i, c) in data.chunks(step).enumerate() {
        let chunk =
            UploadChunk { offset: (i * step) as u64, data: Bytes::copy_from_slice(c), last: (i + 1) * step >= data.len() };
        upload_chunk_with_retry(&policy, &mut up, &chunk).await.unwrap();
    }
    (blob_id, finish_with_retry(&policy, &mut up).await.unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_failure_mode_in_isolation() {
    let (fake, base) = start_fake(CALM, 7).await;
    let set = |r: Rates| fake.0.lock().unwrap().rates = r;
    let stored = |id: &str| fake.0.lock().unwrap().files[id].data.clone();
    let b = drive_backend(&base, &new_vault_id(), None);
    b.prepare().await.unwrap();
    let data = random(2 * 1024 * 1024, 3);

    // Drive keeps only part of every multi-unit chunk: the client resumes from the Range header.
    set(Rates { partial: 1.0, ..CALM });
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
    set(Rates { ignore_range: 1.0, ..CALM });
    assert_eq!(b.read_range(&id1, 70_000, 123_456).await.unwrap(), &data[70_000..193_456]);
    set(CALM);
    assert_eq!(b.read_range(&id1, 2 * 1024 * 1024 - 10, 10).await.unwrap(), &data[data.len() - 10..]);
    assert!(fake.0.lock().unwrap().stats.ignored_range == 1);

    // Every access token is revoked: one 401, a refresh, and the request goes through.
    fake.0.lock().unwrap().tokens.clear();
    let before = fake.0.lock().unwrap().stats.tokens_issued;
    let blobs = b.list(locktight_core::backend::ObjectKind::Blob).await.unwrap();
    assert_eq!(blobs.len(), 3);
    assert_eq!(fake.0.lock().unwrap().stats.tokens_issued, before + 1);

    // Named objects: create, then update in place (one file, not a duplicate), read back.
    use locktight_core::backend::ObjectKind;
    let id_a = b.put_named(ObjectKind::Lock, "lock.json", Bytes::from_static(b"one")).await.unwrap();
    let id_b = b.put_named(ObjectKind::Lock, "lock.json", Bytes::from_static(b"two")).await.unwrap();
    assert_eq!(id_a, id_b);
    assert_eq!(b.get_named(ObjectKind::Lock, "lock.json").await.unwrap().unwrap(), &b"two"[..]);
    assert!(b.get_named(ObjectKind::Catalog, "snap_00000000000000000001.bin").await.unwrap().is_none());

    // Deleting twice is fine (a retried delete whose first response was lost).
    b.delete(&id3).await.unwrap();
    b.delete(&id3).await.unwrap();
    assert_eq!(b.list(ObjectKind::Blob).await.unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oauth_loopback_login_with_pkce() {
    let (fake, base) = start_fake(CALM, 9).await;
    let endpoints = DriveEndpoints { api_base: base.clone(), token_url: format!("{base}/token"), auth_url: format!("{base}/auth") };
    let client = OAuthClient { client_id: "test.apps.googleusercontent.com".into(), client_secret: "s".into() };
    let http = http_client().unwrap();
    let fake2 = fake.clone();
    // Stands in for the browser + Google consent screen.
    let browser = move |consent: &str| {
        let u = url::Url::parse(consent).unwrap();
        let p: HashMap<String, String> = u.query_pairs().into_owned().collect();
        assert_eq!(p["scope"], "https://www.googleapis.com/auth/drive.file", "least-privilege scope");
        assert_eq!(p["code_challenge_method"], "S256");
        assert_eq!(p["access_type"], "offline");
        fake2.0.lock().unwrap().challenge = Some(p["code_challenge"].clone());
        let redirect = p["redirect_uri"].clone();
        let state = p["state"].clone();
        tokio::spawn(async move {
            let c = reqwest::Client::new();
            // Noise first: a favicon request and a forged redirect with the wrong state.
            let _ = c.get(format!("{redirect}/favicon.ico")).send().await;
            let forged = c.get(format!("{redirect}/?code=evil&state=0000")).send().await.unwrap().text().await.unwrap();
            assert!(forged.contains("not valid"));
            let ok = c.get(format!("{redirect}/?code=auth-code-1&state={state}")).send().await.unwrap().text().await.unwrap();
            assert!(ok.contains("connected"));
        });
    };
    let refresh = locktight_core::backend::drive::login_interactive(&http, &endpoints, &client, browser).await.unwrap();
    assert_eq!(refresh, REFRESH);
}
