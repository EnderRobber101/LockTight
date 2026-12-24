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
use locktight_core::backend::drive::{
    DriveBackend, DriveEndpoints, OAuthClient, TokenProvider, TokenStore, http_client,
};
use locktight_core::backend::{Backend, BackendSpec, DynBackend, RetryPolicy};
use locktight_core::backend::{finish_with_retry, upload_chunk_with_retry};
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::format::UploadChunk;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const FOLDER: &str = "application/vnd.google-apps.folder";
const ALIGN: usize = 256 * 1024;
const STORED: &str = "id,size,sha256Checksum";
const REFRESH: &str = "test-refresh-token";

#[derive(Clone)]
struct FakeFile {
    seq: u64,
    name: String,
    parent: String,
    mime: String,
    data: Vec<u8>,
    /// Created through this OAuth client. Under the `drive.file` scope these are the only files
    /// the app can see; everything else in the user's Drive is invisible to it (404).
    by_app: bool,
    /// In the Drive trash (directly, or because a folder it is in was trashed).
    trashed: bool,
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
    cut: u64,
    unauthorized: u64,
    tokens_issued: u64,
    range_reads: u64,
    sessions_started: u64,
    refused_full: u64,
    dropped: u64,
    garbled: u64,
    asked_checksum: u64,
}

struct Rates {
    fault: f64,
    lost: f64,
    partial: f64,
    ignore_range: f64,
    revoke: f64,
    /// The connection drops partway through the answer (after the request was applied).
    cut: f64,
}

struct FakeDrive {
    base: String,
    /// PKCE challenge of the sign-in in progress.
    challenge: Option<String>,
    files: HashMap<String, FakeFile>,
    sessions: HashMap<String, Session>,
    /// The refresh token Google accepts now. A new one makes it forget the old sign-in.
    refresh: String,
    /// Forget this many upload sessions as their second piece arrives (Google answers 404).
    /// Each object is dropped at most once.
    drop_midway: u32,
    /// Store the finished file, but lose the answer and forget the session.
    drop_finished: u32,
    dropped_names: std::collections::HashSet<String>,
    /// Store this many finished files with one wrong byte. Google's checksum is of what it has.
    garble: u32,
    /// Spare the files that are written in place, as the lock is.
    garble_only_new: bool,
    /// Leave the checksum out of the answer that ends an upload, or out of every answer.
    no_checksum: Option<&'static str>,
    /// Valid access tokens and how often each has been used.
    tokens: HashMap<String, u32>,
    next: u64,
    rng: u64,
    rates: Rates,
    stats: Stats,
    /// The account's storage limit (`None`: no limit); usage is the files' total size.
    quota: Option<u64>,
    /// Other Google services' usage (Gmail, Photos) counted in the quota.
    other_usage: u64,
    /// The account's permission id; empty: Google does not say.
    account: String,
    /// Refuse every listing, as when the connection to Google breaks.
    fail_lists: bool,
}

fn json(status: StatusCode, v: serde_json::Value) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(v.to_string()))
        .unwrap()
}

fn status(s: u16, body: &str) -> Response {
    Response::builder()
        .status(s)
        .body(Body::from(body.to_string()))
        .unwrap()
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
        } else if c == "mimeType != $" {
            clauses.push(("not_mime".into(), take()));
        } else if c == "trashed = false" {
        } else {
            panic!("fake Drive cannot parse q clause {c:?} in {q:?}");
        }
    }
    clauses
}

impl FakeDrive {
    /// The metadata of a file that the client compares with what it sent.
    fn stored(&self, id: &str, asked: bool) -> Response {
        let data = &self.files[id].data;
        let mut v = serde_json::json!({"id": id, "size": data.len().to_string()});
        if self.no_checksum.is_none_or(|w| w == "at the end" && asked) {
            let sum = locktight_core::crypto::sha256(data);
            let hex: String = sum.iter().map(|b| format!("{b:02X}")).collect();
            v["sha256Checksum"] = hex.into();
        }
        json(StatusCode::OK, v)
    }

    /// Now and then a byte goes wrong on the way to Google's disks.
    fn store(&mut self, data: &mut [u8]) {
        if self.garble > 0 && !data.is_empty() {
            self.garble -= 1;
            self.stats.garbled += 1;
            let at = data.len() / 2;
            data[at] ^= 1;
        }
    }

    fn roll(&mut self, p: f64) -> bool {
        if p <= 0.0 {
            return false;
        }
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        ((self.rng >> 11) as f64 / (1u64 << 53) as f64) < p
    }

    fn visible_folder(&self, id: &str) -> bool {
        id == "root"
            || self
                .files
                .get(id)
                .is_some_and(|f| f.by_app && f.mime == FOLDER)
    }

    /// A file an earlier LockTight version made (visible to LockTight).
    fn seed_app(&mut self, name: &str, parent: &str, mime: &str, data: &[u8]) -> String {
        let id = self.seed_user(name, parent, mime, data);
        self.files.get_mut(&id).unwrap().by_app = true;
        id
    }

    /// A file the user made in the Drive web UI or another app (not visible to LockTight).
    fn seed_user(&mut self, name: &str, parent: &str, mime: &str, data: &[u8]) -> String {
        let (id, seq) = self.new_id();
        let f = FakeFile {
            seq,
            name: name.into(),
            parent: parent.into(),
            mime: mime.into(),
            data: data.to_vec(),
            by_app: false,
            trashed: false,
        };
        self.files.insert(id.clone(), f);
        id
    }

    fn new_id(&mut self) -> (String, u64) {
        self.next += 1;
        (
            format!("id{:06}x{:x}", self.next, self.rng & 0xffff),
            self.next,
        )
    }

    fn handle(
        &mut self,
        m: &Method,
        path: &str,
        q: &HashMap<String, String>,
        h: &HeaderMap,
        body: Bytes,
    ) -> Response {
        self.stats.requests += 1;
        if path == "/token" {
            if self.roll(self.rates.fault) {
                self.stats.faults += 1;
                return status(503, "token backend unavailable");
            }
            let form: HashMap<String, String> =
                url::form_urlencoded::parse(&body).into_owned().collect();
            if form.get("grant_type").map(String::as_str) == Some("authorization_code") {
                use base64::Engine;
                let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                let s256 = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(locktight_core::crypto::sha256(verifier.as_bytes()));
                if form.get("code").map(String::as_str) != Some("auth-code-1")
                    || self.challenge.as_deref() != Some(s256.as_str())
                    || !form
                        .get("redirect_uri")
                        .is_some_and(|r| r.starts_with("http://127.0.0.1:"))
                {
                    return json(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({"error": "invalid_grant"}),
                    );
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
                || form.get("refresh_token") != Some(&self.refresh)
            {
                return json(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({"error": "invalid_grant"}),
                );
            }
            self.stats.tokens_issued += 1;
            let t = format!("tok-{}", self.stats.tokens_issued);
            self.tokens.insert(t.clone(), 0);
            return json(
                StatusCode::OK,
                serde_json::json!({"access_token": t, "expires_in": 3599, "token_type": "Bearer"}),
            );
        }
        let is_session = path.starts_with("/upload/session/");
        let auth = h
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "));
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
                _ => status(
                    403,
                    r#"{"error":{"errors":[{"reason":"userRateLimitExceeded"}]}}"#,
                ),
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

    fn route(
        &mut self,
        m: &Method,
        path: &str,
        q: &HashMap<String, String>,
        h: &HeaderMap,
        body: Bytes,
    ) -> Response {
        let seg: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match (m.clone(), seg.as_slice()) {
            (Method::GET, ["drive", "v3", "files"]) => self.list(q),
            (Method::GET, ["drive", "v3", "about"])
                if q.get("fields").map(String::as_str) == Some("user(permissionId)") =>
            {
                let user = match self.account.as_str() {
                    "" => serde_json::json!({}),
                    id => serde_json::json!({ "permissionId": id }),
                };
                json(StatusCode::OK, serde_json::json!({ "user": user }))
            }
            (Method::GET, ["drive", "v3", "about"]) => {
                assert_eq!(q.get("fields").map(String::as_str), Some("storageQuota"));
                let size = |trashed: bool| -> u64 {
                    self.files
                        .values()
                        .filter(|f| f.trashed == trashed)
                        .map(|f| f.data.len() as u64)
                        .sum()
                };
                let (live, trash) = (size(false), size(true));
                let mut quota = serde_json::json!({
                    "usage": (live + trash + self.other_usage).to_string(),
                    "usageInDrive": (live + trash).to_string(),
                    "usageInDriveTrash": trash.to_string(),
                });
                if let Some(l) = self.quota {
                    quota["limit"] = serde_json::Value::String(l.to_string());
                }
                json(StatusCode::OK, serde_json::json!({ "storageQuota": quota }))
            }
            (Method::POST, ["drive", "v3", "files"]) => {
                let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(
                    v["mimeType"], FOLDER,
                    "only folders are created via metadata POST"
                );
                let parent = v["parents"][0].as_str().unwrap().to_string();
                if !self.visible_folder(&parent) {
                    return status(404, "File not found: parent");
                }
                let (id, seq) = self.new_id();
                let name = v["name"].as_str().unwrap().to_string();
                self.files.insert(
                    id.clone(),
                    FakeFile {
                        seq,
                        name,
                        parent,
                        mime: FOLDER.into(),
                        data: vec![],
                        by_app: true,
                        trashed: false,
                    },
                );
                json(StatusCode::OK, serde_json::json!({"id": id}))
            }
            (Method::GET, ["drive", "v3", "files", id]) => {
                let Some(f) = self.files.get(*id).filter(|f| f.by_app) else {
                    return status(404, "File not found");
                };
                if q.get("alt").is_none() {
                    if q.get("fields").map(String::as_str) == Some(STORED) {
                        self.stats.asked_checksum += 1;
                        return self.stored(id, true);
                    }
                    assert_eq!(q.get("fields").map(String::as_str), Some("id"));
                    return json(StatusCode::OK, serde_json::json!({"id": id}));
                }
                assert_eq!(q.get("alt").map(String::as_str), Some("media"));
                let data = f.data.clone();
                if let Some(r) = h.get(header::RANGE).and_then(|v| v.to_str().ok()) {
                    if self.roll(self.rates.ignore_range) {
                        self.stats.ignored_range += 1;
                        return Response::builder()
                            .status(200)
                            .body(Body::from(data))
                            .unwrap();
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
                        .header(
                            header::CONTENT_RANGE,
                            format!("bytes {a}-{b}/{}", data.len()),
                        )
                        .body(Body::from(data[a..=b].to_vec()))
                        .unwrap();
                }
                Response::builder()
                    .status(200)
                    .body(Body::from(data))
                    .unwrap()
            }
            (Method::PATCH, ["drive", "v3", "files", id]) => {
                if !self.files.get(*id).is_some_and(|f| f.by_app) {
                    return status(404, "File not found");
                }
                let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(
                    v,
                    serde_json::json!({"trashed": true}),
                    "only trashing is supported"
                );
                // Trashing a folder trashes everything in it.
                let mut stack = vec![id.to_string()];
                while let Some(cur) = stack.pop() {
                    self.files.get_mut(&cur).unwrap().trashed = true;
                    stack.extend(
                        self.files
                            .iter()
                            .filter(|(_, f)| f.parent == cur)
                            .map(|(k, _)| k.clone()),
                    );
                }
                json(StatusCode::OK, serde_json::json!({"id": id}))
            }
            (Method::DELETE, ["drive", "v3", "files", id]) => {
                if !self.files.get(*id).is_some_and(|f| f.by_app) {
                    return status(404, "File not found");
                }
                self.files.remove(*id);
                status(204, "")
            }
            (Method::POST, ["upload", "drive", "v3", "files"]) => {
                assert_eq!(q.get("uploadType").map(String::as_str), Some("resumable"));
                assert_eq!(q.get("fields").map(String::as_str), Some(STORED));
                let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                if !self.visible_folder(v["parents"][0].as_str().unwrap()) {
                    return status(404, "File not found: parent");
                }
                let total: u64 = h
                    .get("X-Upload-Content-Length")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .parse()
                    .unwrap();
                let used: u64 = self.files.values().map(|f| f.data.len() as u64).sum();
                if self
                    .quota
                    .is_some_and(|q| used + self.other_usage + total > q)
                {
                    self.stats.refused_full += 1;
                    return status(
                        403,
                        r#"{"error":{"errors":[{"reason":"storageQuotaExceeded"}]}}"#,
                    );
                }
                self.stats.sessions_started += 1;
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
                    .header(
                        header::LOCATION,
                        format!("{}/upload/session/{sid}", self.base),
                    )
                    .body(Body::empty())
                    .unwrap()
            }
            (Method::PATCH, ["upload", "drive", "v3", "files", id]) => {
                assert_eq!(q.get("uploadType").map(String::as_str), Some("media"));
                if !self.files.get(*id).is_some_and(|f| f.by_app) {
                    return status(404, "File not found");
                }
                let mut data = body.to_vec();
                if !self.garble_only_new {
                    self.store(&mut data);
                }
                self.files.get_mut(*id).unwrap().data = data;
                self.stored(id, false)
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
        let Some(s) = self.sessions.get_mut(sid) else {
            return status(404, "upload session not found");
        };
        if let Some(id) = s.done.clone() {
            return self.stored(&id, false);
        }
        let cr = h
            .get(header::CONTENT_RANGE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let spec = cr.strip_prefix("bytes ").unwrap();
        let (range, total) = spec.split_once('/').unwrap();
        assert_eq!(
            total.parse::<u64>().unwrap(),
            s.total,
            "Content-Range total changed"
        );
        if range == "*" {
            return Self::session_range(s);
        }
        let (a, b) = range.split_once('-').unwrap();
        let (a, b): (u64, u64) = (a.parse().unwrap(), b.parse().unwrap());
        assert_eq!(
            body.len() as u64,
            b - a + 1,
            "body length disagrees with Content-Range"
        );
        if a != s.data.len() as u64 {
            // Drive rejects non-contiguous chunks; the client must resume from the Range header.
            return Self::session_range(s);
        }
        if a > 0 && self.drop_midway > 0 && self.dropped_names.insert(s.name.clone()) {
            self.drop_midway -= 1;
            self.stats.dropped += 1;
            self.sessions.remove(sid);
            return status(404, "upload session not found");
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
            let mut data = std::mem::take(&mut s.data);
            let (name, parent) = (s.name.clone(), s.parent.clone());
            let dropped = name.clone();
            self.store(&mut data);
            self.next += 1;
            let seq = self.next;
            let id = format!("id{seq:06}");
            self.files.insert(
                id.clone(),
                FakeFile {
                    seq,
                    name,
                    parent,
                    mime: "application/octet-stream".into(),
                    data,
                    by_app: true,
                    trashed: false,
                },
            );
            if self.drop_finished > 0 && self.dropped_names.insert(dropped) {
                self.drop_finished -= 1;
                self.stats.dropped += 1;
                self.sessions.remove(sid);
                return status(503, "connection reset");
            }
            self.sessions.get_mut(sid).unwrap().done = Some(id.clone());
            return self.stored(&id, false);
        }
        Self::session_range(self.sessions.get(sid).unwrap())
    }

    fn list(&mut self, q: &HashMap<String, String>) -> Response {
        if self.fail_lists {
            return json(
                StatusCode::FORBIDDEN,
                serde_json::json!({"error": {"code": 403, "message": "listing refused"}}),
            );
        }
        let clauses = parse_q(q.get("q").expect("list without q"));
        let mut hits: Vec<(&String, &FakeFile)> = self
            .files
            .iter()
            .filter(|(_, f)| f.by_app && !f.trashed)
            .filter(|(_, f)| {
                clauses.iter().all(|(k, v)| match k.as_str() {
                    "name" => &f.name == v,
                    "parent" => &f.parent == v,
                    "mime" => &f.mime == v,
                    "not_mime" => &f.mime != v,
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
        let page_size = q
            .get("pageSize")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(100)
            .min(7);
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
    let body = axum::body::to_bytes(req.into_body(), usize::MAX)
        .await
        .unwrap();
    let q: HashMap<String, String> = uri
        .query()
        .map(|q| {
            url::form_urlencoded::parse(q.as_bytes())
                .into_owned()
                .collect()
        })
        .unwrap_or_default();
    let (resp, cut) = {
        let mut st = s.0.lock().unwrap();
        let resp = st.handle(&m, uri.path(), &q, &headers, body);
        let rate = st.rates.cut;
        let cut = resp.status().is_success() && st.roll(rate);
        (resp, cut)
    };
    if !cut {
        return resp;
    }
    let (mut parts, body) = resp.into_parts();
    let full = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    if full.len() < 2 {
        return Response::from_parts(parts, Body::from(full));
    }
    // Promise the whole answer, send half of it, then drop the connection.
    s.0.lock().unwrap().stats.cut += 1;
    parts
        .headers
        .insert(header::CONTENT_LENGTH, full.len().into());
    let half = full.slice(..full.len() / 2);
    let body = futures::stream::unfold(Some(half), |half| async move {
        match half {
            Some(h) => Some((Ok(h), None)),
            None => {
                tokio::time::sleep(Duration::from_millis(5)).await;
                Some((Err(std::io::Error::other("connection dropped")), None))
            }
        }
    });
    Response::from_parts(parts, Body::from_stream(body))
}

async fn start_fake(rates: Rates, seed: u64) -> (Shared, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let shared = Shared(Arc::new(Mutex::new(FakeDrive {
        base: base.clone(),
        challenge: None,
        files: HashMap::new(),
        sessions: HashMap::new(),
        refresh: REFRESH.into(),
        drop_midway: 0,
        drop_finished: 0,
        dropped_names: Default::default(),
        garble: 0,
        garble_only_new: false,
        no_checksum: None,
        tokens: HashMap::new(),
        next: 0,
        rng: seed | 1,
        rates,
        stats: Stats::default(),
        quota: Some(15 << 30),
        other_usage: 0,
        account: format!("account-{seed}"),
        fail_lists: false,
    })));
    let app = Router::new().fallback(handler).with_state(shared.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (shared, base)
}

fn drive_backend(base: &str, layout_cache: Option<std::path::PathBuf>) -> DynBackend {
    Arc::new(drive_client(base, layout_cache))
}

fn drive_client(base: &str, layout_cache: Option<std::path::PathBuf>) -> DriveBackend {
    drive_signed_in(base, layout_cache, None)
}

/// With `store`, a refused sign-in looks there for a newer one, as in the app.
fn drive_signed_in(
    base: &str,
    layout_cache: Option<std::path::PathBuf>,
    store: Option<TokenStore>,
) -> DriveBackend {
    let endpoints = DriveEndpoints {
        api_base: base.into(),
        token_url: format!("{base}/token"),
        auth_url: format!("{base}/auth"),
        allow_loopback: true,
    };
    let http = http_client().unwrap();
    let client = OAuthClient {
        client_id: "test.apps.googleusercontent.com".into(),
        client_secret: "test-secret".into(),
    };
    let mut tokens = TokenProvider::new(http.clone(), endpoints.clone(), client, REFRESH.into());
    if let Some(s) = store {
        tokens = tokens.with_store(s);
    }
    let tokens = Arc::new(tokens);
    DriveBackend::new(http, tokens, endpoints, layout_cache, RetryPolicy::fast())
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
    let rates = Rates {
        fault: 0.06,
        lost: 0.04,
        partial: 0.3,
        ignore_range: 0.2,
        revoke: 0.015,
        cut: 0.04,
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

const CALM: Rates = Rates {
    fault: 0.0,
    lost: 0.0,
    partial: 0.0,
    ignore_range: 0.0,
    revoke: 0.0,
    cut: 0.0,
};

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
    assert_eq!(entries.iter().filter(|e| e.kind == "recovery").count(), 1);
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
            .any(|e| e.kind == "catalog" && e.role.contains("copy in use"))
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

fn assert_no_duplicates(fake: &Shared) {
    let mut n = names_on(fake);
    let all = n.len();
    n.dedup();
    assert_eq!(n.len(), all, "two files with one name on Drive");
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
    assert_no_duplicates(&fake);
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
    assert_no_duplicates(&fake);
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
        assert_no_duplicates(&fake);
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
    let (_mine, base) = start_fake(CALM, 56).await;
    let (_other, other) = start_fake(CALM, 57).await;
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("layout.json");
    let d = drive_client(&base, Some(cache.clone()));
    // Before this Mac has used any folder there is nothing to compare with.
    assert_eq!(d.has_known_folder(&cache).await.unwrap(), None);
    d.prepare().await.unwrap();
    assert_eq!(
        drive_client(&base, None)
            .has_known_folder(&cache)
            .await
            .unwrap(),
        Some(true)
    );
    assert_eq!(
        drive_client(&other, None)
            .has_known_folder(&cache)
            .await
            .unwrap(),
        Some(false)
    );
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
    assert_no_duplicates(&fake);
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
