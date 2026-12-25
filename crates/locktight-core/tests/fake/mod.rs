//! A fake of the Google Drive v3 API in this process, for the real `DriveBackend`.
//!
//! It has the part that LockTight uses: folders, `q` queries with pages, resumable uploads with
//! 308 and `Range`, media PATCH, `Range` downloads, trash, delete and the OAuth token endpoint.
//! And it fails as Drive does, at random or on demand (`Rates`, and the fields of `FakeDrive`).
#![allow(dead_code)]

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::Response;
use bytes::Bytes;
use locktight_core::backend::drive::{
    DriveBackend, DriveEndpoints, OAuthClient, TokenProvider, TokenStore, http_client,
};
use locktight_core::backend::{DynBackend, RetryPolicy};
use locktight_core::vault::Settings;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const FOLDER: &str = "application/vnd.google-apps.folder";
pub const ALIGN: usize = 256 * 1024;
pub const STORED: &str = "id,size,sha256Checksum,trashed";
pub const REFRESH: &str = "test-refresh-token";

#[derive(Clone)]
pub struct FakeFile {
    pub seq: u64,
    pub name: String,
    pub parent: String,
    pub mime: String,
    pub data: Vec<u8>,
    /// Created through this OAuth client. Under the `drive.file` scope these are the only files
    /// the app can see; everything else in the user's Drive is invisible to it (404).
    pub by_app: bool,
    /// In the Drive trash (directly, or because a folder it is in was trashed).
    pub trashed: bool,
    /// It was put there itself.
    pub by_itself: bool,
}

pub struct Session {
    pub name: String,
    pub parent: String,
    pub total: u64,
    pub data: Vec<u8>,
    pub done: Option<String>,
}

#[derive(Default, Debug, Clone)]
pub struct Stats {
    pub requests: u64,
    pub faults: u64,
    pub lost: u64,
    pub partial: u64,
    pub ignored_range: u64,
    pub cut: u64,
    pub unauthorized: u64,
    pub tokens_issued: u64,
    pub range_reads: u64,
    pub sessions_started: u64,
    pub refused_full: u64,
    pub dropped: u64,
    pub garbled: u64,
    pub asked_checksum: u64,
    pub hung_up: u64,
    pub late_lists: u64,
}

pub struct Rates {
    pub fault: f64,
    pub lost: f64,
    pub partial: f64,
    pub ignore_range: f64,
    pub revoke: f64,
    /// The connection drops partway through the answer (after the request was applied).
    pub cut: f64,
    /// The connection drops without an answer, before or after the request was applied.
    pub hang_up: f64,
    /// Google forgets an unfinished upload.
    pub forget: f64,
    /// A finished file has one wrong byte.
    pub garble: f64,
    /// A change that up to three lists do not have yet.
    pub lag: f64,
    /// Some of the faults ask for fewer requests, and the client pauses for seconds.
    pub limits: bool,
}

pub struct FakeDrive {
    pub base: String,
    /// PKCE challenge of the sign-in in progress.
    pub challenge: Option<String>,
    pub files: HashMap<String, FakeFile>,
    pub sessions: HashMap<String, Session>,
    /// The refresh token Google accepts now. A new one makes it forget the old sign-in.
    pub refresh: String,
    /// Forget this many upload sessions as their second piece arrives (Google answers 404).
    /// Each object is dropped at most once.
    pub drop_midway: u32,
    /// Store the finished file, but lose the answer and forget the session.
    pub drop_finished: u32,
    pub dropped_names: std::collections::HashSet<String>,
    /// How often in a row chance has ended or garbled the upload of a name.
    unlucky: HashMap<String, u32>,
    /// Store this many finished files with one wrong byte. Google's checksum is of what it has.
    pub garble: u32,
    /// Spare the files that are written in place, as the lock is.
    pub garble_only_new: bool,
    /// Leave the checksum out of the answer that ends an upload, or out of every answer.
    pub no_checksum: Option<&'static str>,
    /// Valid access tokens and how often each has been used.
    pub tokens: HashMap<String, u32>,
    pub next: u64,
    pub rng: u64,
    pub rates: Rates,
    pub stats: Stats,
    /// The account's storage limit (`None`: no limit); usage is the files' total size.
    pub quota: Option<u64>,
    /// Other Google services' usage (Gmail, Photos) counted in the quota.
    pub other_usage: u64,
    /// The account's permission id; empty: Google does not say.
    pub account: String,
    /// Reject the access token of this many requests, however new it is.
    pub reject_tokens: u32,
    /// Refuse every listing, as when the connection to Google breaks.
    pub fail_lists: bool,
    /// After this many more requests the connection is gone, until someone sets this again.
    pub dead_after: Option<u64>,
    /// After this many more requests Google wants a new sign-in, or the Drive is full.
    pub signed_out_after: Option<u64>,
    pub full_after: Option<u64>,
    /// The last changes, newest last: what a file was before (`None`: it is new), and how many
    /// more lists may not have it.
    pub changes: Vec<(String, Option<FakeFile>, u32)>,
    /// Lists have every change, for a look at what is really there.
    pub prompt: bool,
}

pub fn json(status: StatusCode, v: serde_json::Value) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(v.to_string()))
        .unwrap()
}

pub fn status(s: u16, body: &str) -> Response {
    Response::builder()
        .status(s)
        .body(Body::from(body.to_string()))
        .unwrap()
}

/// Parse a Drive `q` expression of the form used by the client: clauses joined by ` and `,
/// each `name = '…'`, `'…' in parents`, `trashed = false` or `mimeType = '…'`.
pub fn parse_q(q: &str) -> Vec<(String, String)> {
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
    pub fn stored(&self, id: &str, asked: bool) -> Response {
        let f = &self.files[id];
        let data = &f.data;
        let mut v = serde_json::json!({
            "id": id, "size": data.len().to_string(), "trashed": f.trashed,
        });
        if self.no_checksum.is_none_or(|w| w == "at the end" && asked) {
            v["sha256Checksum"] = checksum(data).into();
        }
        json(StatusCode::OK, v)
    }

    /// Whether chance may end the upload of this name once more. LockTight starts over three times
    /// in a row, and then the job rightly fails.
    fn once_more(&mut self, name: &str) -> bool {
        let n = self.unlucky.entry(name.to_string()).or_default();
        *n += 1;
        *n <= 3
    }

    /// Now and then a byte goes wrong on the way to Google's disks.
    pub fn store(&mut self, data: &mut [u8]) {
        if self.garble > 0 && !data.is_empty() {
            self.garble -= 1;
            self.stats.garbled += 1;
            let at = data.len() / 2;
            data[at] ^= 1;
        }
    }

    /// `old`: what the file was before.
    fn change(&mut self, id: String, old: Option<FakeFile>) {
        if self.roll(self.rates.lag) {
            let lists = 1 + (self.rng >> 32) as u32 % 3;
            self.changes.push((id, old, lists));
        }
    }

    pub fn roll(&mut self, p: f64) -> bool {
        if p <= 0.0 {
            return false;
        }
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        ((self.rng >> 11) as f64 / (1u64 << 53) as f64) < p
    }

    pub fn visible_folder(&self, id: &str) -> bool {
        id == "root"
            || self
                .files
                .get(id)
                .is_some_and(|f| f.by_app && f.mime == FOLDER)
    }

    /// A file an earlier LockTight version made (visible to LockTight).
    pub fn seed_app(&mut self, name: &str, parent: &str, mime: &str, data: &[u8]) -> String {
        let id = self.seed_user(name, parent, mime, data);
        self.files.get_mut(&id).unwrap().by_app = true;
        id
    }

    /// A file the user made in the Drive web UI or another app (not visible to LockTight).
    pub fn seed_user(&mut self, name: &str, parent: &str, mime: &str, data: &[u8]) -> String {
        let (id, seq) = self.new_id();
        let f = FakeFile {
            seq,
            name: name.into(),
            parent: parent.into(),
            mime: mime.into(),
            data: data.to_vec(),
            by_app: false,
            trashed: false,
            by_itself: false,
        };
        self.files.insert(id.clone(), f);
        id
    }

    /// Whatever is in a folder in the trash is in the trash too.
    fn settle_trash(&mut self) {
        let mut out: HashMap<String, bool> = HashMap::new();
        for id in self.files.keys() {
            let mut at = id;
            let mut t = false;
            while let Some(f) = self.files.get(at) {
                t |= f.by_itself;
                at = &f.parent;
            }
            out.insert(id.clone(), t);
        }
        for (id, t) in out {
            self.files.get_mut(&id).unwrap().trashed = t;
        }
    }

    /// The owner moves something to the trash in the browser, or takes it out again.
    pub fn owner_trashes(&mut self, id: &str, trashed: bool) {
        self.files.get_mut(id).unwrap().by_itself = trashed;
        self.settle_trash();
    }

    /// The owner, or the client, deletes something for good. What is in a folder goes with it.
    pub fn delete(&mut self, id: &str) {
        let mut all = vec![id.to_string()];
        while let Some(at) = all.pop() {
            all.extend(
                (self.files.iter())
                    .filter(|(_, f)| f.parent == at)
                    .map(|(k, _)| k.clone()),
            );
            if let Some(f) = self.files.remove(&at) {
                self.change(at, Some(f));
            }
        }
    }

    /// The ids of the folders that LockTight made, oldest first, with those in the trash.
    pub fn app_folders(&self) -> Vec<String> {
        let mut l: Vec<(&u64, &String)> = (self.files.iter())
            .filter(|(_, f)| f.by_app && f.mime == FOLDER)
            .map(|(id, f)| (&f.seq, id))
            .collect();
        l.sort();
        l.into_iter().map(|(_, id)| id.clone()).collect()
    }

    /// Whether the connection goes away with this request, and if the request still gets through.
    fn hangs_up(&mut self) -> Option<bool> {
        let now = |n: &mut Option<u64>| {
            *n = n.and_then(|n| n.checked_sub(1));
            *n == Some(0)
        };
        if now(&mut self.signed_out_after) {
            self.refresh = "another sign-in".into();
            self.tokens.clear();
        }
        if now(&mut self.full_after) {
            self.quota = Some(0);
        }
        let dead = match &mut self.dead_after {
            Some(0) => return Some(false),
            Some(n) => {
                *n -= 1;
                *n == 0
            }
            None => false,
        };
        let rate = self.rates.hang_up;
        (dead || self.roll(rate)).then(|| self.roll(0.5))
    }

    pub fn new_id(&mut self) -> (String, u64) {
        self.next += 1;
        (
            format!("id{:06}x{:x}", self.next, self.rng & 0xffff),
            self.next,
        )
    }

    pub fn handle(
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
            if self.reject_tokens > 0 {
                self.reject_tokens -= 1;
                self.stats.unauthorized += 1;
                return status(401, "Request had invalid authentication credentials.");
            }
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
            if !self.rates.limits {
                // Seldom, because the client really waits after this one.
                if self.stats.faults % 60 == 59 {
                    return status(429, "Too Many Requests");
                }
                let code = [500, 502, 503, 504, 408][self.stats.faults as usize % 5];
                return status(code, r#"{"error":{"errors":[{"reason":"internalError"}]}}"#);
            }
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

    pub fn route(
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
                        by_itself: false,
                    },
                );
                self.change(id.clone(), None);
                self.settle_trash();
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
                    let v = match q.get("fields").map(String::as_str) {
                        Some("id") => serde_json::json!({"id": id}),
                        Some("id,trashed") => serde_json::json!({"id": id, "trashed": f.trashed}),
                        f => panic!("fake Drive: fields {f:?}"),
                    };
                    return json(StatusCode::OK, v);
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
                let old = self.files[*id].clone();
                self.change(id.to_string(), Some(old));
                self.files.get_mut(*id).unwrap().by_itself = true;
                self.settle_trash();
                json(StatusCode::OK, serde_json::json!({"id": id}))
            }
            (Method::DELETE, ["drive", "v3", "files", id]) => {
                if !self.files.get(*id).is_some_and(|f| f.by_app) {
                    return status(404, "File not found");
                }
                self.delete(id);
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

    pub fn session_range(s: &Session) -> Response {
        let mut b = Response::builder().status(308);
        if !s.data.is_empty() {
            b = b.header(header::RANGE, format!("bytes=0-{}", s.data.len() - 1));
        }
        b.body(Body::empty()).unwrap()
    }

    pub fn session_put(&mut self, sid: &str, h: &HeaderMap, body: Bytes) -> Response {
        let partial_roll = self.roll(self.rates.partial);
        let nothing_kept = self.roll(0.1);
        let forgets = self.roll(self.rates.forget);
        let unfinished = self.sessions.get(sid).filter(|s| s.done.is_none());
        if let Some(name) = unfinished.map(|s| s.name.clone())
            && forgets
            && self.once_more(&name)
        {
            self.stats.dropped += 1;
            self.sessions.remove(sid);
        }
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
            keep = match nothing_kept {
                true => 0,
                false => (body.len() / ALIGN / 2).max(1) * ALIGN,
            };
            self.stats.partial += 1;
        }
        s.data.extend_from_slice(&body[..keep]);
        if s.data.len() as u64 == s.total {
            let mut data = std::mem::take(&mut s.data);
            let (name, parent) = (s.name.clone(), s.parent.clone());
            let dropped = name.clone();
            if self.garble == 0 && self.roll(self.rates.garble) && self.once_more(&name) {
                self.garble = 1;
            }
            if self.garble == 0 {
                self.unlucky.remove(&name);
            }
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
                    by_itself: false,
                },
            );
            self.change(id.clone(), None);
            self.settle_trash();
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

    pub fn list(&mut self, q: &HashMap<String, String>) -> Response {
        if self.fail_lists {
            return json(
                StatusCode::FORBIDDEN,
                serde_json::json!({"error": {"code": 403, "message": "listing refused"}}),
            );
        }
        let clauses = parse_q(q.get("q").expect("list without q"));
        let mut files: HashMap<String, FakeFile> = HashMap::new();
        let late = if self.prompt { 0 } else { self.changes.len() };
        for i in (0..late).rev() {
            if self.roll(0.75) {
                self.stats.late_lists += 1;
                let (id, old, _) = &self.changes[i];
                match (old, self.files.get(id)) {
                    (Some(f), _) => files.insert(id.clone(), f.clone()),
                    // Not listed yet, so it is one that LockTight does not see.
                    (None, Some(f)) => files.insert(
                        id.clone(),
                        FakeFile {
                            by_app: false,
                            ..f.clone()
                        },
                    ),
                    (None, None) => files.remove(id),
                };
            }
            self.changes[i].2 -= 1;
        }
        self.changes.retain(|c| c.2 > 0);
        for (id, f) in &self.files {
            files.entry(id.clone()).or_insert_with(|| FakeFile {
                data: Vec::new(),
                ..f.clone()
            });
        }
        // What was not copied above is as it is now.
        let data = |id: &str, f: &FakeFile| match (f.data.is_empty(), self.files.get(id)) {
            (true, Some(now)) => now.data.clone(),
            _ => f.data.clone(),
        };
        let mut hits: Vec<(&String, &FakeFile)> = files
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
        let oldest_first = q.get("orderBy").map(String::as_str) == Some("createdTime");
        hits.sort_by_key(|(_, f)| f.seq);
        if !oldest_first {
            // Without orderBy Drive promises no order: return newest first to catch reliance on it.
            hits.reverse();
        }
        // The next page goes on after the last file of this one, whatever has changed since.
        if let Some(last) = q.get("pageToken").map(|t| t.parse().unwrap()) {
            hits.retain(|(_, f)| {
                if oldest_first {
                    f.seq > last
                } else {
                    f.seq < last
                }
            });
        }
        let page_size = q
            .get("pageSize")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(100)
            .min(7);
        let files: Vec<serde_json::Value> = hits
            .iter()
            .take(page_size)
            .map(|(id, f)| {
                let mut v = serde_json::json!({
                    "id": id, "name": f.name, "mimeType": f.mime,
                    "createdTime": format!("2026-12-24T00:00:00.{:09}Z", f.seq),
                });
                // `drive.file` does not show a folder that LockTight did not make.
                if self.files.get(&f.parent).is_some_and(|p| p.by_app) {
                    v["parents"] = serde_json::json!([f.parent]);
                }
                if f.mime != FOLDER {
                    let data = data(id, f);
                    v["size"] = data.len().to_string().into();
                    // Google has it for every file. Here it would take too long for large ones.
                    let asked = q
                        .get("fields")
                        .is_some_and(|f| f.contains("sha256Checksum"));
                    if asked && data.len() <= 1 << 20 && self.no_checksum != Some("ever") {
                        v["sha256Checksum"] = checksum(&data).into();
                    }
                }
                v
            })
            .collect();
        let mut out = serde_json::json!({ "files": files });
        if hits.len() > page_size {
            out["nextPageToken"] = hits[page_size - 1].1.seq.to_string().into();
        }
        json(StatusCode::OK, out)
    }
}

/// Google's checksum of a file. The letters may be of either case.
fn checksum(data: &[u8]) -> String {
    let sum = locktight_core::crypto::sha256(data);
    sum.iter().map(|b| format!("{b:02X}")).collect()
}

#[derive(Clone)]
pub struct Shared(pub Arc<Mutex<FakeDrive>>);

pub async fn handler(State(s): State<Shared>, req: Request) -> Response {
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
        let hangs_up = st.hangs_up();
        let resp = match hangs_up {
            Some(false) => Response::default(),
            _ => st.handle(&m, uri.path(), &q, &headers, body),
        };
        if hangs_up.is_some() {
            st.stats.hung_up += 1;
            drop(st);
            // The server closes the connection of a request that ends like this.
            std::panic::resume_unwind(Box::new("the connection is gone"));
        }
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

pub async fn start_fake(rates: Rates, seed: u64) -> (Shared, String) {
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
        unlucky: HashMap::new(),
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
        reject_tokens: 0,
        fail_lists: false,
        dead_after: None,
        signed_out_after: None,
        full_after: None,
        changes: Vec::new(),
        prompt: false,
    })));
    let app = Router::new().fallback(handler).with_state(shared.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (shared, base)
}

pub fn drive_backend(base: &str, layout_cache: Option<std::path::PathBuf>) -> DynBackend {
    Arc::new(drive_client(base, layout_cache))
}

pub fn drive_client(base: &str, layout_cache: Option<std::path::PathBuf>) -> DriveBackend {
    drive_signed_in(base, layout_cache, None)
}

/// With `store`, a refused sign-in looks there for a newer one, as in the app.
pub fn drive_signed_in(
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
    let mut tokens = TokenProvider::new(http.clone(), endpoints.clone(), client, REFRESH.into())
        .with_faster_pace(200);
    if let Some(s) = store {
        tokens = tokens.with_store(s);
    }
    let tokens = Arc::new(tokens);
    DriveBackend::new(http, tokens, endpoints, layout_cache, RetryPolicy::fast())
}

pub fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        // Two 256 KiB units per chunk, so the fake can persist a chunk partially.
        upload_chunk: 512 * 1024,
        slice_size: 512 * 1024,
        ..Default::default()
    }
}

pub fn write(p: &Path, data: &[u8]) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, data).unwrap();
}

pub fn random(n: usize, seed: u8) -> Vec<u8> {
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

pub const CALM: Rates = Rates {
    fault: 0.0,
    lost: 0.0,
    partial: 0.0,
    ignore_range: 0.0,
    revoke: 0.0,
    cut: 0.0,
    hang_up: 0.0,
    forget: 0.0,
    garble: 0.0,
    lag: 0.0,
    limits: true,
};
