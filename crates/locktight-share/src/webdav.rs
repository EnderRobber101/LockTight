//! RFC 4918 WebDAV HTTP handler for LockTight Local Sharing.
//!
//! Security properties:
//! - Zero share enumeration: `/` is `404`, and a name that is no share is answered exactly like a
//!   share before the login: `401`.
//! - Per-share HTTP Basic Auth verified in constant time with brute-force lockout.
//! - All filesystem access passes through [`ScopedFs`] (strict root confinement, no `..`/symlink
//!   escapes, Drop-box/Read-Only enforcement, 5 GiB free-disk floor).
//! - Atomic `PUT`: streams request body to a temp file and publishes only on full completion;
//!   partial uploads are deleted immediately on disconnect or error.
//! - `MOVE` / `COPY` strictly validate that the `Destination:` header targets the *same* share.
//! - Ephemeral `LOCK` / `UNLOCK` (`DAV: 1, 2`) so macOS Finder mounts Read/Write shares natively.
//! - A browser gets a plain list of a folder, and it does not run anything in a file.

use crate::acl::{AuthLimiter, verify_credentials};
use crate::body::{Body, FileBody};
use crate::clutter::{self, Clutter};
use crate::config::{ShareConfig, ShareEntry, ShareMode, validate_slug};
use crate::dates::{http_date, iso_date, parse_http_date};
use crate::fs::{EntryKind, EntryMeta, Rel, ScopedFs, ShareFs, TempWriter, TransferKind};
use crate::gate::Gate;
use crate::locks::{LONGEST, Lock, LockTable, Touch};
use crate::page;
use crate::server::{Events, ShareEvent, Timing};
use crate::tracker::{AttemptOutcome, ConnectionTracker};
use crate::xml::{DAV, elements, escape};
use crate::{Result, ShareError};
use base64::Engine as _;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

/// Everything else in a name is percent-encoded in the paths of an answer.
const HREF_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// The XML of a request is never longer than a few hundred bytes.
const MAX_XML: usize = 64 * 1024;

pub(crate) const TEMP_PREFIX: &str = "webdav-";

const READ_METHODS: &str = "OPTIONS, GET, HEAD, PROPFIND";
const WRITE_METHODS: &str = "OPTIONS, GET, HEAD, PROPFIND, PUT, MKCOL, DELETE, MOVE, COPY, LOCK, \
                             UNLOCK, PROPPATCH";
const UPLOAD_METHODS: &str = "OPTIONS, PROPFIND, PUT, MKCOL";

/// More than any client sends in one `If` header.
const MAX_CONDITIONS: usize = 100;

/// Shared state accessed by every HTTP request task.
pub struct WebDavState {
    pub config: RwLock<ShareConfig>,
    pub fs: Arc<dyn ShareFs>,
    pub gate: Arc<Gate>,
    pub tracker: ConnectionTracker,
    pub auth_limiter: AuthLimiter,
    pub locks: LockTable,
    pub(crate) clutter: Arc<Clutter>,
    pub temp_dir: PathBuf,
    pub timing: Timing,
    events: Option<Events>,
    /// When sharing was last used, for the idle timer.
    last_activity: Mutex<Instant>,
}

/// Where a request comes from.
#[derive(Clone, Copy)]
pub struct Peer {
    pub ip: IpAddr,
    /// The number of its connection.
    pub conn: u64,
}

impl WebDavState {
    pub fn new(
        config: ShareConfig,
        fs: Arc<dyn ShareFs>,
        gate: Arc<Gate>,
        tracker: ConnectionTracker,
        temp_dir: PathBuf,
        events: Option<Events>,
        timing: Timing,
    ) -> WebDavState {
        WebDavState {
            config: RwLock::new(config),
            fs,
            gate,
            tracker,
            auth_limiter: AuthLimiter::default(),
            locks: LockTable::default(),
            clutter: Arc::default(),
            temp_dir,
            timing,
            events,
            last_activity: Mutex::new(Instant::now()),
        }
    }

    /// Somebody uses sharing right now.
    pub fn touch(&self) {
        *self.last_activity.lock().unwrap() = Instant::now();
    }

    pub fn idle_for(&self) -> Duration {
        self.last_activity.lock().unwrap().elapsed()
    }

    pub fn tell(&self, event: ShareEvent) {
        if let Some(events) = &self.events {
            events(event);
        }
    }

    fn disable_missing_share(&self, share_id: &str, reason: &str) {
        let changed = {
            let mut cfg = self.config.write().unwrap();
            match cfg.shares.iter_mut().find(|s| s.id == share_id) {
                Some(s) if s.enabled => {
                    s.enabled = false;
                    s.disabled_reason = Some(reason.to_string());
                    true
                }
                _ => false,
            }
        };
        if changed {
            self.locks.forget_share(share_id);
            let (id, reason) = (share_id.to_string(), reason.to_string());
            self.tell(ShareEvent::ShareOff { id, reason });
        }
    }
}

type Answer = Response<Body>;

/// A request from a client that has logged in.
struct Ask<'a> {
    state: &'a Arc<WebDavState>,
    scoped: Arc<ScopedFs>,
    share: &'a ShareEntry,
    rel: Rel,
    headers: &'a HeaderMap,
}

pub async fn handle_request(state: Arc<WebDavState>, peer: Peer, req: Request<Incoming>) -> Answer {
    let mut answer = answer(&state, peer, req).await.unwrap_or_else(error_resp);
    let headers = answer.headers_mut();
    // Files of the vault do not belong into the cache of a browser or an app.
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers
        .entry(header::CONTENT_SECURITY_POLICY)
        .or_insert(HeaderValue::from_static(POLICY));
    answer
}

/// Someone may have uploaded a web page. It must not run with the login of whoever opens it. The rest
/// is what a browser needs to show a picture.
const POLICY: &str = "sandbox; default-src 'none'; img-src 'self'; media-src 'self'; \
                      style-src 'unsafe-inline'; frame-ancestors 'none'";

/// For files that a browser opens in a player or viewer of its own, which Safari does not do in a
/// sandbox. No script can run here either.
const PLAYER_POLICY: &str = "default-src 'none'; img-src 'self'; media-src 'self'; \
                             style-src 'unsafe-inline'; frame-ancestors 'none'";

fn file_policy(content_type: &str) -> &'static str {
    let player = content_type.starts_with("video/")
        || content_type.starts_with("audio/")
        || content_type == "application/pdf";
    if player { PLAYER_POLICY } else { POLICY }
}

async fn answer(state: &Arc<WebDavState>, peer: Peer, req: Request<Incoming>) -> Result<Answer> {
    let (head, body) = req.into_parts();
    let method = head.method.as_str();

    // Parse `/<slug>` or `/<slug>/<rel...>`. Never enumerate shares at `/`.
    let Some((slug, rel_path)) = split_share_path(head.uri.path()) else {
        return Ok(empty_resp(StatusCode::NOT_FOUND));
    };
    let Ok(slug) = validate_slug(slug) else {
        return Ok(empty_resp(StatusCode::NOT_FOUND));
    };
    let seen = |outcome| {
        // A client can call its method whatever it likes, and as long as it likes.
        let known = WRITE_METHODS.split(", ").find(|m| *m == method);
        let (share, method) = (Some(slug.clone()), known.unwrap_or("?").to_string());
        state.tracker.record(peer.ip, outcome, share, Some(method));
    };

    if let Some(wait) = state.auth_limiter.check_locked(peer.ip) {
        seen(AttemptOutcome::RateLimited);
        let mut resp = text_resp(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many failed sign-in attempts. Try again later.",
        );
        let wait = HeaderValue::from(wait.as_secs().max(1));
        resp.headers_mut().insert(header::RETRY_AFTER, wait);
        return Ok(resp);
    }

    // From here on this connection is cut when the share is changed, see `update_config`.
    let share: Option<ShareEntry> = {
        let cfg = state.config.read().unwrap();
        let share = cfg.find_share_by_slug(&slug);
        if let Some(s) = share {
            state.gate.uses(peer.conn, &s.id);
        }
        share.cloned()
    };

    // Verify per-share HTTP Basic auth in constant time. A name that is no share goes the same way.
    let Some((user, pass)) = parse_basic_auth(&head.headers) else {
        return Ok(unauthorized_resp(&slug));
    };
    let (want_user, want_pass) = match &share {
        Some(s) => (s.username.as_str(), s.password.as_str()),
        None => ("", ""),
    };
    let right = verify_credentials(&user, &pass, want_user, want_pass);
    let share = match share {
        Some(s) if right => s,
        other => {
            let id = other.as_ref().map_or("", |s| s.id.as_str());
            seen(match state.auth_limiter.record_failure(peer.ip, id) {
                true => AttemptOutcome::RateLimited,
                false => AttemptOutcome::AuthFailed,
            });
            return Ok(unauthorized_resp(&slug));
        }
    };
    state.auth_limiter.record_success(peer.ip, &share.id);
    seen(AttemptOutcome::Allowed);

    if let (false, Some(why)) = (share.enabled, &share.disabled_reason) {
        return Ok(text_resp(StatusCode::GONE, why));
    }
    if !share.enabled {
        return Err(ShareError::Forbidden(
            "this share is switched off in LockTight".into(),
        ));
    }

    let depth = head.headers.get("Depth").map(|v| v.as_bytes());
    // A Mac that has the share open asks for its size every now and then. That is no use of it.
    let asks_only = method == "OPTIONS" || (method == "PROPFIND" && depth == Some(b"0"));
    if !asks_only {
        state.touch();
    }

    let scoped = ScopedFs::new(state.fs.clone(), state.clutter.clone(), &share)?;
    let scoped = Arc::new(scoped);
    // Verify exact-path pinned folder still exists; auto-disable this share if moved/deleted.
    match scoped.verify_root_exists().await {
        Err(ShareError::NotFound(_)) => {
            let reason = format!(
                "Shared folder '{}' was moved, renamed, or deleted",
                share.root_path
            );
            state.disable_missing_share(&share.id, &reason);
            return Ok(text_resp(StatusCode::GONE, &reason));
        }
        other => other?,
    }

    let ask = Ask {
        state,
        scoped,
        share: &share,
        rel: Rel::parse(rel_path)?,
        headers: &head.headers,
    };
    match method {
        "OPTIONS" => Ok(ask.options()),
        "HEAD" => ask.get(true).await,
        "GET" => ask.get(false).await,
        "PROPFIND" => ask.propfind(body).await,
        "PUT" => ask.put(body).await,
        "MKCOL" => ask.mkcol().await,
        "DELETE" => ask.delete().await,
        "MOVE" => ask.move_or_copy(true).await,
        "COPY" => ask.move_or_copy(false).await,
        "LOCK" => ask.lock(body).await,
        "UNLOCK" => ask.unlock(),
        "PROPPATCH" => ask.proppatch(body).await,
        _ => Ok(ask.not_with_this(empty_resp(StatusCode::METHOD_NOT_ALLOWED))),
    }
}

fn split_share_path(path: &str) -> Option<(&str, &str)> {
    let trimmed = path.strip_prefix('/')?;
    let (slug, rest) = trimmed.split_once('/').unwrap_or((trimmed, ""));
    (!slug.is_empty()).then_some((slug, rest))
}

fn parse_basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let val = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, b64) = val.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let b64 = b64.trim();
    let bytes = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let (u, p) = text.split_once(':')?;
    Some((u.to_string(), p.to_string()))
}

fn unauthorized_resp(slug: &str) -> Answer {
    let mut r = empty_resp(StatusCode::UNAUTHORIZED);
    let hdr = format!("Basic realm=\"LockTight ({slug})\", charset=\"UTF-8\"");
    if let Ok(v) = HeaderValue::from_str(&hdr) {
        r.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    r
}

/// The content of a small XML request.
async fn read_xml(body: Incoming, patience: Duration) -> Result<Bytes> {
    let all = Limited::new(body, MAX_XML).collect();
    match tokio::time::timeout(patience, all).await {
        Ok(Ok(b)) => Ok(b.to_bytes()),
        Ok(Err(_)) => Err(ShareError::Invalid("the request could not be read".into())),
        Err(_) => Err(ShareError::Invalid("the request took too long".into())),
    }
}

/// Whether the conditions of a request are met (RFC 9110, 13.2.2). Otherwise this is the answer.
fn precondition(headers: &HeaderMap, item: Option<&EntryMeta>, reads: bool) -> Option<StatusCode> {
    let get = |name| headers.get(name).and_then(|v| v.to_str().ok());
    let has = |list: &str| match item {
        Some(m) => list.trim() == "*" || list.split(',').any(|t| same_etag(t, &m.etag)),
        None => false,
    };
    let since = |name| get(name).and_then(parse_http_date).zip(item);
    if let Some(list) = get(header::IF_MATCH) {
        if !has(list) {
            return Some(StatusCode::PRECONDITION_FAILED);
        }
    } else if let Some((t, m)) = since(header::IF_UNMODIFIED_SINCE)
        && m.mtime > t
    {
        return Some(StatusCode::PRECONDITION_FAILED);
    }
    if let Some(list) = get(header::IF_NONE_MATCH) {
        if has(list) {
            return Some(match reads {
                true => StatusCode::NOT_MODIFIED,
                false => StatusCode::PRECONDITION_FAILED,
            });
        }
    } else if let Some((t, m)) = since(header::IF_MODIFIED_SINCE)
        && reads
        && m.mtime <= t
    {
        return Some(StatusCode::NOT_MODIFIED);
    }
    None
}

fn same_etag(given: &str, ours: &str) -> bool {
    given.trim().trim_start_matches("W/") == ours
}

/// `Range: bytes=start-end`, `bytes=start-`, or `bytes=-suffix`.
#[derive(Debug, PartialEq, Eq)]
enum Part {
    /// All of it: nothing else was asked for, or not in a way that has to be understood.
    All,
    /// From and to, both of them included.
    FromTo(u64, u64),
    /// Nothing of the file is in that range.
    Nothing,
}

fn parse_byte_range(header_val: &str, total: u64) -> Part {
    let parsed = || {
        let (unit, spec) = header_val.trim().split_once('=')?;
        // More than one range at once is not worth the trouble. Everybody can take the whole file.
        if !unit.trim().eq_ignore_ascii_case("bytes") || spec.contains(',') {
            return None;
        }
        let number = |s: &str| match s.is_empty() {
            true => Some(None),
            false if s.bytes().all(|b| b.is_ascii_digit()) => {
                Some(Some(s.parse().unwrap_or(u64::MAX)))
            }
            false => None,
        };
        let (a, b) = spec.trim().split_once('-')?;
        match (number(a.trim())?, number(b.trim())?) {
            (None, None) => None,
            (Some(a), Some(b)) if b < a => None,
            pair => Some(pair),
        }
    };
    // Some players ask for a range of everything, also of a file with nothing in it.
    let (Some((from, to)), true) = (parsed(), total > 0) else {
        return Part::All;
    };
    match (from, to) {
        (Some(a), _) if a >= total => Part::Nothing,
        (Some(a), b) => Part::FromTo(a, b.unwrap_or(u64::MAX).min(total - 1)),
        (None, Some(0)) => Part::Nothing,
        (None, last) => Part::FromTo(total.saturating_sub(last.unwrap_or(0)), total - 1),
    }
}

/// What players and viewers want to know. Nothing that a browser would run is in this list.
fn content_type(name: &str) -> &'static str {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    match ext.as_deref().unwrap_or("") {
        "mp4" | "m4v" => "video/mp4",
        "mov" => "video/quicktime",
        "mkv" => "video/x-matroska",
        "webm" => "video/webm",
        "avi" => "video/x-msvideo",
        "mpg" | "mpeg" => "video/mpeg",
        "ts" | "m2ts" => "video/mp2t",
        "mp3" => "audio/mpeg",
        "m4a" => "audio/mp4",
        "aac" => "audio/aac",
        "flac" => "audio/flac",
        "wav" => "audio/wav",
        "ogg" | "opus" => "audio/ogg",
        "aif" | "aiff" => "audio/aiff",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "heic" => "image/heic",
        "avif" => "image/avif",
        "tif" | "tiff" => "image/tiff",
        "bmp" => "image/bmp",
        "pdf" => "application/pdf",
        "txt" | "md" | "csv" | "log" | "srt" | "vtt" => "text/plain; charset=utf-8",
        "zip" => "application/zip",
        "epub" => "application/epub+zip",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        _ => "application/octet-stream",
    }
}

/// The properties that a client asks for.
#[derive(Debug, PartialEq, Eq)]
enum Want {
    All,
    Names,
    /// Namespace and name.
    These(Vec<(String, String)>),
}

fn wanted(body: &[u8]) -> Result<Want> {
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(Want::All);
    }
    let bad = || ShareError::Invalid("this is no PROPFIND request".into());
    let all = elements(body).ok_or_else(bad)?;
    if !all[0].is(0, "propfind") {
        return Err(bad());
    }
    if all.iter().any(|e| e.is(1, "propname")) {
        return Ok(Want::Names);
    }
    if all.iter().any(|e| e.is(1, "allprop")) {
        return Ok(Want::All);
    }
    let these = all.into_iter().filter(|e| e.depth == 2);
    Ok(Want::These(these.map(|e| (e.ns, e.name)).collect()))
}

const PROPERTIES: [&str; 10] = [
    "resourcetype",
    "displayname",
    "getcontentlength",
    "getcontenttype",
    "getetag",
    "getlastmodified",
    "creationdate",
    "supportedlock",
    "lockdiscovery",
    // Only for clients that ask for it by name (RFC 4331).
    "quota-available-bytes",
];

/// One condition of an `If` header (RFC 4918, 10.4).
#[derive(Debug, PartialEq, Eq)]
struct Condition {
    not: bool,
    /// The token of a lock, or the ETag with its quotes.
    what: What,
}

#[derive(Debug, PartialEq, Eq)]
enum What {
    Token(String),
    Etag(String),
}

/// `</path> (<token> ["etag"]) (Not <token>)`: lists of conditions, each with what it is about. No
/// path means the one that the request is for.
fn parse_if(value: &str) -> Option<Vec<(Option<String>, Vec<Condition>)>> {
    let mut lists = Vec::new();
    let mut left = MAX_CONDITIONS;
    let mut about: Option<String> = None;
    let mut rest = value.trim();
    while !rest.is_empty() {
        if let Some(r) = rest.strip_prefix('<') {
            let (path, r) = r.split_once('>')?;
            about = Some(path.to_string());
            rest = r.trim_start();
            continue;
        }
        let mut r = rest.strip_prefix('(')?.trim_start();
        let mut conditions = Vec::new();
        loop {
            if let Some(after) = r.strip_prefix(')') {
                rest = after.trim_start();
                break;
            }
            let not = r.get(..3).is_some_and(|n| n.eq_ignore_ascii_case("not"));
            if not {
                r = r[3..].trim_start();
            }
            let (what, after) = if let Some(r) = r.strip_prefix('<') {
                let (token, after) = r.split_once('>')?;
                (What::Token(token.to_string()), after)
            } else {
                let (tag, after) = r.strip_prefix('[')?.split_once(']')?;
                (What::Etag(tag.trim().to_string()), after)
            };
            left = left.checked_sub(1)?;
            conditions.push(Condition { not, what });
            r = after.trim_start();
        }
        if conditions.is_empty() {
            return None;
        }
        lists.push((about.clone(), conditions));
    }
    (!lists.is_empty()).then_some(lists)
}

/// Deletes a partial upload, whatever happens to the request.
struct TempFile(PathBuf);

impl TempFile {
    fn new(dir: &Path) -> Result<TempFile> {
        let mut rnd = [0u8; 12];
        getrandom::fill(&mut rnd).map_err(|e| ShareError::Crypto(e.to_string()))?;
        let name = format!("{TEMP_PREFIX}{}.part", hex::encode(rnd));
        Ok(TempFile(dir.join(name)))
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Says what the items of a share are like. The list of a folder is written while it is being sent,
/// so this lives longer than the request.
struct About {
    state: Arc<WebDavState>,
    scoped: Arc<ScopedFs>,
    slug: String,
    share_id: String,
}

impl About {
    fn href(&self, rel: &Rel, is_dir: bool) -> String {
        let mut href = format!("/{}", self.slug);
        for seg in rel.segments() {
            let _ = write!(href, "/{}", utf8_percent_encode(seg, HREF_ENCODE_SET));
        }
        if is_dir {
            href.push('/');
        }
        href
    }

    /// One `<D:response>`.
    fn describe(&self, rel: &Rel, meta: &EntryMeta, want: &Want) -> String {
        let href = self.href(rel, meta.kind == EntryKind::Dir);
        let mut xml = format!("<D:response><D:href>{href}</D:href>");
        let (mut found, mut missing) = (String::new(), String::new());
        let mut add = |name: &str, with_value: bool| match self.property(name, rel, meta) {
            Some(v) if with_value && !v.is_empty() => {
                let _ = write!(found, "<D:{name}>{v}</D:{name}>");
                true
            }
            Some(_) => {
                let _ = write!(found, "<D:{name}/>");
                true
            }
            None => false,
        };
        match want {
            Want::All => {
                for name in PROPERTIES.iter().filter(|n| !n.starts_with("quota")) {
                    add(name, true);
                }
            }
            Want::Names => {
                for name in PROPERTIES {
                    add(name, false);
                }
            }
            Want::These(these) => {
                for (ns, name) in these {
                    if ns != DAV || !add(name, true) {
                        push_name(&mut missing, ns, name);
                    }
                }
            }
        }
        if !found.is_empty() || missing.is_empty() {
            push_propstat(&mut xml, &found, "200 OK");
        }
        if !missing.is_empty() {
            push_propstat(&mut xml, &missing, "404 Not Found");
        }
        xml.push_str("</D:response>\n");
        xml
    }

    /// The value of a property as XML, or `None` if this item does not have it.
    fn property(&self, name: &str, rel: &Rel, meta: &EntryMeta) -> Option<String> {
        let is_file = meta.kind == EntryKind::File;
        let locks = self.scoped.effective_mode() == Some(ShareMode::ReadWrite);
        Some(match name {
            "resourcetype" if is_file => String::new(),
            "resourcetype" => "<D:collection/>".into(),
            // The folder of a whole vault has no name of its own.
            "displayname" if meta.name.is_empty() => escape(&self.slug),
            "displayname" => escape(&meta.name),
            "getcontentlength" if is_file => meta.size.to_string(),
            "getcontenttype" if is_file => content_type(&meta.name).into(),
            "getetag" => escape(&meta.etag),
            "getlastmodified" => http_date(meta.mtime),
            "creationdate" => iso_date(meta.mtime),
            "supportedlock" if locks => "<D:lockentry><D:lockscope><D:exclusive/></D:lockscope>\
                                         <D:locktype><D:write/></D:locktype></D:lockentry>"
                .into(),
            "supportedlock" => String::new(),
            "lockdiscovery" if self.state.locks.is_empty() => String::new(),
            "lockdiscovery" => {
                let there = self.state.locks.on(&self.scoped.full_path(rel));
                let mine = there.iter().filter(|l| l.share_id == self.share_id);
                mine.map(|l| self.active_lock(l)).collect()
            }
            "quota-available-bytes" if !is_file => self.scoped.space().to_string(),
            _ => return None,
        })
    }

    fn active_lock(&self, lock: &Lock) -> String {
        let root = self.scoped.root_path().trim_end_matches('/');
        let below = lock.path.strip_prefix(root).unwrap_or("");
        let rel = below.split('/').filter(|s| !s.is_empty());
        let rel = rel.fold(Rel::default(), |r, seg| r.child(seg));
        format!(
            "<D:activelock><D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/>\
             </D:lockscope><D:depth>{}</D:depth><D:timeout>Second-{}</D:timeout><D:locktoken>\
             <D:href>{}</D:href></D:locktoken><D:lockroot><D:href>{}</D:href></D:lockroot>\
             </D:activelock>",
            if lock.deep { "infinity" } else { "0" },
            lock.seconds(),
            lock.token,
            self.href(&rel, false),
        )
    }
}

impl Ask<'_> {
    fn mode(&self) -> Option<ShareMode> {
        self.scoped.effective_mode()
    }

    fn methods(&self) -> &'static str {
        match self.mode() {
            Some(ShareMode::ReadWrite) => WRITE_METHODS,
            Some(ShareMode::DropBox) => UPLOAD_METHODS,
            Some(ShareMode::ReadOnly) => READ_METHODS,
            None => "OPTIONS",
        }
    }

    fn not_with_this(&self, mut answer: Answer) -> Answer {
        let allow = HeaderValue::from_static(self.methods());
        answer.headers_mut().insert(header::ALLOW, allow);
        answer
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    fn options(&self) -> Answer {
        let mut r = self.not_with_this(empty_resp(StatusCode::OK));
        // Without locks (class 2), a Mac takes the share as read-only.
        let dav = match self.mode() {
            Some(ShareMode::ReadWrite) => "1, 2",
            _ => "1",
        };
        r.headers_mut().insert("DAV", HeaderValue::from_static(dav));
        r.headers_mut()
            .insert("MS-Author-Via", HeaderValue::from_static("DAV"));
        r
    }

    /// `Destination` and `If` can name something with a whole URL or only with its path. Only this
    /// share counts.
    fn in_this_share(&self, url: &str) -> Result<Rel> {
        let path = match url.starts_with('/') {
            true => url.split(['?', '#']).next().unwrap_or("").to_string(),
            false => url::Url::parse(url)
                .map_err(|_| ShareError::Invalid("invalid URL in a header".into()))?
                .path()
                .to_string(),
        };
        match split_share_path(&path) {
            Some((slug, rel)) if slug.eq_ignore_ascii_case(&self.share.slug) => Rel::parse(rel),
            _ => Err(ShareError::Forbidden(
                "Destination must stay within the same share".into(),
            )),
        }
    }

    /// Evaluates the `If` header. Returns the locks that the client says it has.
    async fn locks_shown(&self) -> Result<Vec<String>> {
        let Some(value) = self.headers.get("If") else {
            return Ok(Vec::new());
        };
        let bad = || ShareError::Invalid("invalid If header".into());
        let lists = value.to_str().ok().and_then(parse_if).ok_or_else(bad)?;
        let mut met = false;
        for (about, conditions) in &lists {
            let rel = match about {
                None => Some(self.rel.clone()),
                Some(url) => self.in_this_share(url).ok(),
            };
            let mut all = true;
            for c in conditions {
                let holds = match (&rel, &c.what) {
                    (None, _) => false,
                    (Some(rel), What::Token(t)) => {
                        self.state.locks.accepts(&self.scoped.full_path(rel), t)
                    }
                    (Some(rel), What::Etag(t)) => {
                        let item = self.scoped.stat(rel).await?;
                        item.is_some_and(|m| same_etag(t, &m.etag))
                    }
                };
                all &= holds != c.not;
            }
            met |= all;
        }
        if !met {
            return Err(ShareError::Precondition);
        }
        let tokens = lists.into_iter().flat_map(|(_, c)| c);
        Ok(tokens
            .filter_map(|c| match c.what {
                What::Token(t) => Some(t),
                What::Etag(_) => None,
            })
            .collect())
    }

    /// An error if somebody else has a lock that forbids this.
    fn check_locks(&self, rel: &Rel, touch: Touch, shown: &[String]) -> Result<()> {
        let path = self.scoped.full_path(rel);
        self.state.locks.check(&path, touch, shown)
    }

    async fn get(&self, head_only: bool) -> Result<Answer> {
        let meta = self.scoped.stat(&self.rel).await?;
        let meta = meta.ok_or_else(|| ShareError::NotFound("there is no such file".into()))?;
        if meta.kind != EntryKind::File {
            return self.folder_page(head_only).await;
        }
        let mut answer = Response::builder()
            .header(header::ACCEPT_RANGES, "bytes")
            .header(header::ETAG, &meta.etag)
            .header(header::LAST_MODIFIED, http_date(meta.mtime));
        if let Some(status) = precondition(self.headers, Some(&meta), true) {
            return Ok(answer.status(status).body(Body::empty()).unwrap());
        }

        // The rest of a file is of use only if it is still the same one.
        let same = match self.header("If-Range") {
            Some(t) if t.trim_start().starts_with(['"', 'W']) => t.trim() == meta.etag,
            Some(date) => parse_http_date(date) == Some(meta.mtime),
            None => true,
        };
        let total = meta.size;
        let part = match self.header("Range") {
            Some(range) if same => parse_byte_range(range, total),
            _ => Part::All,
        };
        let (at, len) = match part {
            Part::All => (0, total),
            Part::FromTo(a, b) => {
                let range = format!("bytes {a}-{b}/{total}");
                answer = answer
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(header::CONTENT_RANGE, range);
                (a, b - a + 1)
            }
            Part::Nothing => {
                let answer = answer
                    .status(StatusCode::RANGE_NOT_SATISFIABLE)
                    .header(header::CONTENT_RANGE, format!("bytes */{total}"));
                return Ok(answer.body(Body::empty()).unwrap());
            }
        };
        let body = match head_only || len == 0 {
            true => Body::empty(),
            false => Body::File(Box::new(FileBody {
                state: self.state.clone(),
                scoped: self.scoped.clone(),
                rel: self.rel.clone(),
                etag: meta.etag.clone(),
                at,
                left: len,
                reading: None,
            })),
        };
        let kind = content_type(self.rel.name());
        Ok(answer
            .header(header::CONTENT_TYPE, kind)
            .header(header::CONTENT_SECURITY_POLICY, file_policy(kind))
            .header(header::CONTENT_LENGTH, len)
            .body(body)
            .unwrap())
    }

    /// A folder for a browser. Apps for WebDAV ask with `PROPFIND`.
    async fn folder_page(&self, head_only: bool) -> Result<Answer> {
        let answer = Response::builder()
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .header(header::CONTENT_SECURITY_POLICY, page::POLICY.as_str());
        if head_only {
            // How long the page is does not have to be said, and nobody knows yet.
            return Ok(answer.body(Body::empty()).unwrap());
        }
        let mut all = self.scoped.list(&self.rel).await?;
        all.sort_by_cached_key(|m| (m.kind == EntryKind::File, m.name.to_lowercase()));
        let title = match self.rel.is_root() {
            true => &self.share.slug,
            false => self.rel.name(),
        };
        let (about, rel) = (self.about(), self.rel.clone());
        let up = rel.parent().map(|p| about.href(&p, true));
        let items = all.into_iter().map(move |m| page::Item {
            href: about.href(&rel.child(&m.name), m.kind == EntryKind::Dir),
            size: (m.kind == EntryKind::File).then_some(m.size),
            name: m.name,
        });
        let page = page::folder(title, up.as_deref(), items);
        Ok(answer.body(Body::list(page)).unwrap())
    }

    fn about(&self) -> About {
        About {
            state: self.state.clone(),
            scoped: self.scoped.clone(),
            slug: self.share.slug.clone(),
            share_id: self.share.id.clone(),
        }
    }

    async fn propfind(&self, body: Incoming) -> Result<Answer> {
        let depth = self.header("Depth").unwrap_or("1").trim();
        let list = match depth {
            "0" => false,
            "1" => true,
            _ => {
                return Ok(xml_resp(
                    StatusCode::FORBIDDEN,
                    "<D:error xmlns:D=\"DAV:\"><D:propfind-finite-depth/></D:error>\n",
                ));
            }
        };
        let want = wanted(&read_xml(body, self.state.timing.stalled).await?)?;
        let upload_only = self.mode() == Some(ShareMode::DropBox);
        let meta = match upload_only {
            true => self.scoped.stat_for_upload(&self.rel).await?,
            false => self.scoped.stat(&self.rel).await?,
        };
        let meta = meta.ok_or_else(|| ShareError::NotFound("there is no such file".into()))?;

        // A Drop-box folder says that it is there, and nothing about what is in it.
        let inside = match list && meta.kind == EntryKind::Dir && !upload_only {
            true => self.scoped.list(&self.rel).await?,
            false => Vec::new(),
        };
        let (about, rel) = (self.about(), self.rel.clone());
        let start = String::from(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">\n",
        );
        let itself = about.describe(&rel, &meta, &want);
        let inside =
            (inside.into_iter()).map(move |m| about.describe(&rel.child(&m.name), &m, &want));
        let all = [start, itself].into_iter().chain(inside);
        let all = all.chain(["</D:multistatus>\n".to_string()]);
        let mut answer = xml_resp(StatusCode::MULTI_STATUS, "");
        *answer.body_mut() = Body::list(all);
        Ok(answer)
    }

    /// Atomic temp-file `PUT`: streams into `state.temp_dir`, deletes partial file on any
    /// disconnect or write failure, and only publishes into `ScopedFs` once the entire body has
    /// arrived.
    async fn put(&self, mut body: Incoming) -> Result<Answer> {
        let refuse = |why: &str| Err(ShareError::Invalid(why.into()));
        // It would replace the whole file with a piece of it (RFC 9110, 14.5).
        if self.headers.contains_key(header::CONTENT_RANGE) {
            return refuse("a part of a file cannot be uploaded, only a whole one");
        }
        let encoding = self.header("Content-Encoding").unwrap_or("identity");
        if !encoding.trim().eq_ignore_ascii_case("identity") {
            return refuse("compressed uploads are not supported");
        }
        let number = |name| self.header(name).and_then(|v| v.trim().parse::<u64>().ok());
        let length = number("Content-Length");
        // Finder does not say `Content-Length`, but it says this.
        let expected = length.or_else(|| number("X-Expected-Entity-Length"));

        let there = self.scoped.before_upload(&self.rel, expected).await?;
        if precondition(self.headers, there.as_ref(), false).is_some() {
            return Err(ShareError::Precondition);
        }
        let touch = match there {
            Some(_) => Touch::Contents,
            None => Touch::Add,
        };
        let shown = self.locks_shown().await?;
        self.check_locks(&self.rel, touch, &shown)?;
        if self.rel.is_swallowed() {
            return self.put_aside(body).await;
        }

        let temp = TempFile::new(&self.state.temp_dir)?;
        let mut out = TempWriter::create(&temp.0).await?;
        let mut told = Instant::now();
        // If this ends early, `temp` cleans up.
        while let Some(chunk) = self.next_piece(&mut body).await? {
            out.write(&self.scoped, &chunk).await?;
            if told.elapsed() > Duration::from_secs(1) {
                told = Instant::now();
                self.state.touch();
                self.state
                    .fs
                    .note_activity(TransferKind::Write, self.rel.name());
            }
        }
        let len = out.finish().await?;
        if length.is_some_and(|l| l != len) {
            return refuse("incomplete upload body");
        }
        self.state.touch();

        // Somebody may have taken a lock, or changed the file, while this was coming in.
        self.check_locks(&self.rel, touch, &shown)?;
        if self.headers.contains_key(header::IF_MATCH)
            || self.headers.contains_key(header::IF_NONE_MATCH)
        {
            let now = self.scoped.before_upload(&self.rel, None).await?;
            if precondition(self.headers, now.as_ref(), false).is_some() {
                return Err(ShareError::Precondition);
            }
        }
        let new = self.scoped.write_from_temp(&self.rel, &temp.0, len).await?;
        self.uploaded(new).await
    }

    /// The next piece of an upload, or `None` at its end. An error if the connection is gone, or
    /// nothing comes any more.
    async fn next_piece(&self, body: &mut Incoming) -> Result<Option<Bytes>> {
        loop {
            let next = tokio::time::timeout(self.state.timing.stalled, body.frame()).await;
            match next.map(|f| f.map(|f| f.map(|f| f.into_data()))) {
                Ok(None) => return Ok(None),
                Ok(Some(Ok(Ok(piece)))) => return Ok(Some(piece)),
                Ok(Some(Ok(Err(_)))) => {} // no contents
                _ => return Err(ShareError::Invalid("upload interrupted".into())),
            }
        }
    }

    /// A small file that macOS makes for itself.
    async fn put_aside(&self, mut body: Incoming) -> Result<Answer> {
        let (mut data, mut fits) = (Vec::new(), true);
        while let Some(piece) = self.next_piece(&mut body).await? {
            fits &= data.len() + piece.len() <= clutter::LARGEST;
            if fits {
                data.extend_from_slice(&piece);
            }
        }
        let data = fits.then(|| Bytes::from(data));
        let new = self.scoped.put_aside(&self.rel, data)?;
        self.uploaded(new).await
    }

    async fn uploaded(&self, new: bool) -> Result<Answer> {
        let mut answer = empty_resp(match new {
            true => StatusCode::CREATED,
            false => StatusCode::NO_CONTENT,
        });
        if self.mode() == Some(ShareMode::ReadWrite)
            && let Ok(Some(now)) = self.scoped.stat(&self.rel).await
            && let Ok(tag) = HeaderValue::from_str(&now.etag)
        {
            answer.headers_mut().insert(header::ETAG, tag);
        }
        Ok(answer)
    }

    async fn mkcol(&self) -> Result<Answer> {
        if self.header("Content-Length").is_some_and(|l| l != "0")
            || self.headers.contains_key(header::TRANSFER_ENCODING)
        {
            return Ok(empty_resp(StatusCode::UNSUPPORTED_MEDIA_TYPE));
        }
        let shown = self.locks_shown().await?;
        self.check_locks(&self.rel, Touch::Add, &shown)?;
        match self.scoped.mkdir(&self.rel).await {
            Ok(()) => Ok(empty_resp(StatusCode::CREATED)),
            Err(ShareError::Exists(m)) => {
                Ok(self.not_with_this(text_resp(StatusCode::METHOD_NOT_ALLOWED, &m)))
            }
            Err(e) => Err(e),
        }
    }

    /// `If-Match` and the like, for requests that change something without a body.
    async fn meets_conditions(&self) -> Result<()> {
        if self.headers.contains_key(header::IF_MATCH)
            || self.headers.contains_key(header::IF_NONE_MATCH)
            || self.headers.contains_key(header::IF_UNMODIFIED_SINCE)
        {
            let there = self.scoped.stat(&self.rel).await?;
            if precondition(self.headers, there.as_ref(), false).is_some() {
                return Err(ShareError::Precondition);
            }
        }
        Ok(())
    }

    async fn delete(&self) -> Result<Answer> {
        if self
            .header("Depth")
            .is_some_and(|d| !d.trim().eq_ignore_ascii_case("infinity"))
        {
            return Err(ShareError::Invalid(
                "a folder can only be deleted with everything in it".into(),
            ));
        }
        self.meets_conditions().await?;
        let shown = self.locks_shown().await?;
        self.check_locks(&self.rel, Touch::Remove, &shown)?;
        self.scoped.delete(&self.rel).await?;
        self.state.locks.forget(&self.scoped.full_path(&self.rel));
        Ok(empty_resp(StatusCode::NO_CONTENT))
    }

    async fn move_or_copy(&self, is_move: bool) -> Result<Answer> {
        // Some clients send the name as it is, without encoding it.
        let dest = self.headers.get("Destination").map(|v| v.as_bytes());
        let dest = dest
            .and_then(|d| std::str::from_utf8(d).ok())
            .ok_or_else(|| ShareError::Invalid("missing Destination header".into()))?;
        // Destination MUST stay inside the exact same authenticated share slug!
        let dst = self.in_this_share(dest.trim())?;
        let overwrite = !self
            .header("Overwrite")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("F"));

        self.meets_conditions().await?;
        let shown = self.locks_shown().await?;
        if is_move {
            self.check_locks(&self.rel, Touch::Remove, &shown)?;
        }
        self.check_locks(&dst, Touch::Remove, &shown)?;
        let done = match is_move {
            true => self.scoped.rename(&self.rel, &dst, overwrite).await,
            false => {
                let temp = TempFile::new(&self.state.temp_dir)?;
                let moving = || self.state.touch();
                self.scoped
                    .copy_file(&self.rel, &dst, overwrite, &temp.0, moving)
                    .await
            }
        };
        let new = done.map_err(|e| match e {
            ShareError::Exists(_) => ShareError::Precondition,
            e => e,
        })?;
        if is_move {
            self.state.locks.forget(&self.scoped.full_path(&self.rel));
        }
        Ok(empty_resp(match new {
            true => StatusCode::CREATED,
            false => StatusCode::NO_CONTENT,
        }))
    }

    fn needs_locks(&self) -> Result<()> {
        match self.mode() {
            Some(ShareMode::ReadWrite) => Ok(()),
            _ => Err(ShareError::Forbidden(
                "locks require a read-write share".into(),
            )),
        }
    }

    async fn lock(&self, body: Incoming) -> Result<Answer> {
        self.needs_locks()?;
        let body = read_xml(body, self.state.timing.stalled).await?;
        let path = self.scoped.full_path(&self.rel);
        // `Second-600`, or a list of such wishes.
        let wish = self.header("Timeout").and_then(|t| {
            let first = t.split(',').next()?.trim();
            first.strip_prefix("Second-")?.parse::<u64>().ok()
        });
        let time = wish.map_or(LONGEST, Duration::from_secs);
        let locks = &self.state.locks;

        if body.iter().all(|b| b.is_ascii_whitespace()) {
            let shown = self.locks_shown().await?;
            let lock = locks.refresh(&self.share.id, &path, &shown, time);
            let lock = lock.ok_or(ShareError::Precondition)?;
            return Ok(self.lock_answer(StatusCode::OK, &lock));
        }
        let all = elements(&body).filter(|e| e[0].is(0, "lockinfo"));
        let all = all.ok_or_else(|| ShareError::Invalid("this is no LOCK request".into()))?;
        let has = |name| all.iter().any(|e| e.is(2, name));
        if !has("write") || !has("exclusive") {
            return Err(ShareError::Forbidden(
                "only exclusive write locks are supported".into(),
            ));
        }
        let deep = match self.header("Depth").map(|d| d.trim()) {
            None => true,
            Some("0") => false,
            Some(d) if d.eq_ignore_ascii_case("infinity") => true,
            Some(_) => return Err(ShareError::Invalid("invalid Depth".into())),
        };
        let there = match self.scoped.stat(&self.rel).await? {
            Some(m) => {
                let shown = self.locks_shown().await?;
                self.check_locks(&self.rel, Touch::Contents, &shown)?;
                // Whoever locks a file is about to send new contents for it. If they would be
                // refused, it is said now: macOS tells its programs nothing about a failed upload,
                // but it does not open a file for writing that it gets no lock for.
                if m.kind == EntryKind::File {
                    self.scoped.before_upload(&self.rel, None).await?;
                }
                Some(m)
            }
            None => None,
        };
        let mut status = StatusCode::OK;
        if there.is_none() {
            // Whoever locks a name that is free gets an empty file there (RFC 4918, 7.3).
            self.scoped.before_upload(&self.rel, None).await?;
            let shown = self.locks_shown().await?;
            self.check_locks(&self.rel, Touch::Add, &shown)?;
            if self.rel.is_swallowed() {
                self.scoped.put_aside(&self.rel, Some(Bytes::new()))?;
            } else {
                let temp = TempFile::new(&self.state.temp_dir)?;
                TempWriter::create(&temp.0).await?.finish().await?;
                self.scoped.write_from_temp(&self.rel, &temp.0, 0).await?;
            }
            status = StatusCode::CREATED;
        }
        let lock = locks.acquire(&self.share.id, &path, deep, time)?;
        let mut answer = self.lock_answer(status, &lock);
        if let Ok(v) = HeaderValue::from_str(&format!("<{}>", lock.token)) {
            answer.headers_mut().insert("Lock-Token", v);
        }
        Ok(answer)
    }

    fn lock_answer(&self, status: StatusCode, lock: &Lock) -> Answer {
        let lock = self.about().active_lock(lock);
        xml_resp(
            status,
            format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:prop xmlns:D=\"DAV:\">\
                 <D:lockdiscovery>{lock}</D:lockdiscovery></D:prop>\n"
            ),
        )
    }

    fn unlock(&self) -> Result<Answer> {
        self.needs_locks()?;
        let token = self.header("Lock-Token").map(|t| t.trim());
        let token = token
            .and_then(|t| t.strip_prefix('<')?.strip_suffix('>'))
            .ok_or_else(|| ShareError::Invalid("missing Lock-Token header".into()))?;
        let path = self.scoped.full_path(&self.rel);
        match self.state.locks.release(&self.share.id, &path, token) {
            true => Ok(empty_resp(StatusCode::NO_CONTENT)),
            false => Err(ShareError::Conflict("there is no such lock".into())),
        }
    }

    /// Nothing that a client could set is kept. Windows does not go on after uploading a file if
    /// it hears that, so its own properties are answered as if they were.
    async fn proppatch(&self, body: Incoming) -> Result<Answer> {
        self.needs_locks()?;
        let bad = || ShareError::Invalid("this is no PROPPATCH request".into());
        let body = read_xml(body, self.state.timing.stalled).await?;
        let all = elements(&body).filter(|e| e[0].is(0, "propertyupdate"));
        let all = all.ok_or_else(bad)?;
        let meta = self.scoped.stat(&self.rel).await?;
        let meta = meta.ok_or_else(|| ShareError::NotFound("there is no such file".into()))?;
        let shown = self.locks_shown().await?;
        self.check_locks(&self.rel, Touch::Contents, &shown)?;

        let (mut taken, mut refused) = (String::new(), String::new());
        for e in all.iter().filter(|e| e.depth == 3) {
            match e.ns.starts_with("urn:schemas-microsoft-com:") {
                true => push_name(&mut taken, &e.ns, &e.name),
                false => push_name(&mut refused, &e.ns, &e.name),
            }
        }
        let href = self.about().href(&self.rel, meta.kind == EntryKind::Dir);
        let mut xml = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">\
             <D:response><D:href>{href}</D:href>"
        );
        if !taken.is_empty() || refused.is_empty() {
            push_propstat(&mut xml, &taken, "200 OK");
        }
        if !refused.is_empty() {
            push_propstat(&mut xml, &refused, "403 Forbidden");
        }
        xml.push_str("</D:response></D:multistatus>\n");
        Ok(xml_resp(StatusCode::MULTI_STATUS, xml))
    }
}

fn push_propstat(xml: &mut String, props: &str, status: &str) {
    let _ = write!(
        xml,
        "<D:propstat><D:prop>{props}</D:prop><D:status>HTTP/1.1 {status}</D:status></D:propstat>"
    );
}

/// The name of a property without a value.
fn push_name(xml: &mut String, ns: &str, name: &str) {
    let _ = match ns {
        DAV => write!(xml, "<D:{name}/>"),
        "" => write!(xml, "<{name} xmlns=\"\"/>"),
        ns => write!(xml, "<N:{name} xmlns:N=\"{}\"/>", escape(ns)),
    };
}

fn empty_resp(status: StatusCode) -> Answer {
    Response::builder()
        .status(status)
        .body(Body::empty())
        .unwrap()
}

fn text_resp(status: StatusCode, msg: &str) -> Answer {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(format!("{msg}\n")))
        .unwrap()
}

fn xml_resp(status: StatusCode, xml: impl Into<String>) -> Answer {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/xml; charset=utf-8")
        .body(Body::from(xml.into()))
        .unwrap()
}

fn error_resp(e: ShareError) -> Answer {
    let (status, why) = match e {
        ShareError::NotFound(m) => (StatusCode::NOT_FOUND, m),
        ShareError::Forbidden(m) => (StatusCode::FORBIDDEN, m),
        ShareError::Conflict(m) | ShareError::Exists(m) => (StatusCode::CONFLICT, m),
        ShareError::Locked(m) => (StatusCode::LOCKED, m),
        ShareError::Precondition => (
            StatusCode::PRECONDITION_FAILED,
            "it is not as the request expects it".into(),
        ),
        ShareError::InsufficientStorage(m) => (StatusCode::INSUFFICIENT_STORAGE, m),
        ShareError::Invalid(m) => (StatusCode::BAD_REQUEST, m),
        ShareError::Busy(m) => (StatusCode::SERVICE_UNAVAILABLE, m),
        // Not what exactly went wrong: that can name paths of this Mac.
        e => {
            tracing::warn!("sharing: a request failed: {e}");
            let why = "LockTight could not do this. The Mac may have more to say.";
            (StatusCode::INTERNAL_SERVER_ERROR, why.into())
        }
    };
    text_resp(status, &why)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        use Part::*;
        for (range, total, part) in [
            ("bytes=0-", 10, FromTo(0, 9)),
            ("bytes=4-9", 16, FromTo(4, 9)),
            ("bytes=4-4", 16, FromTo(4, 4)),
            ("Bytes = 4-99", 16, FromTo(4, 15)),
            ("bytes=-5", 16, FromTo(11, 15)),
            ("bytes=-50", 16, FromTo(0, 15)),
            ("bytes=15-", 16, FromTo(15, 15)),
            ("bytes=16-", 16, Nothing),
            ("bytes=-0", 16, Nothing),
            ("bytes=99999999999999999999999-", 16, Nothing),
            ("bytes=0-99999999999999999999999", 16, FromTo(0, 15)),
            // An empty file, and whatever nobody has to understand.
            ("bytes=0-", 0, All),
            ("bytes=-5", 0, All),
            ("bytes=9-4", 16, All),
            ("bytes=0-1,4-5", 16, All),
            ("bytes=-", 16, All),
            ("bytes=a-b", 16, All),
            ("bytes=+1-5", 16, All),
            ("lines=0-5", 16, All),
            ("", 16, All),
        ] {
            assert_eq!(parse_byte_range(range, total), part, "{range} of {total}");
        }
    }

    #[test]
    fn conditions() {
        let item = EntryMeta {
            name: "a".into(),
            kind: EntryKind::File,
            size: 1,
            mtime: 784_111_777,
            etag: "\"one\"".into(),
        };
        let (earlier, same) = (
            "Sun, 06 Nov 1994 08:49:36 GMT",
            "Sun, 06 Nov 1994 08:49:37 GMT",
        );
        let (ok, failed, not_modified) = (None, Some(412), Some(304));
        for (name, value, there, read, change) in [
            ("If-Match", "\"one\"", true, ok, ok),
            ("If-Match", "\"two\", \"one\"", true, ok, ok),
            ("If-Match", "\"two\"", true, failed, failed),
            ("If-Match", "*", true, ok, ok),
            ("If-Match", "*", false, failed, failed),
            ("If-None-Match", "\"two\"", true, ok, ok),
            ("If-None-Match", "W/\"one\"", true, not_modified, failed),
            ("If-None-Match", "*", true, not_modified, failed),
            ("If-None-Match", "*", false, ok, ok),
            ("If-Modified-Since", same, true, not_modified, ok),
            ("If-Modified-Since", earlier, true, ok, ok),
            ("If-Modified-Since", "nonsense", true, ok, ok),
            ("If-Unmodified-Since", same, true, ok, ok),
            ("If-Unmodified-Since", earlier, true, failed, failed),
        ] {
            let mut h = HeaderMap::new();
            let name = header::HeaderName::from_bytes(name.as_bytes()).unwrap();
            h.insert(name.clone(), HeaderValue::from_static(value));
            for (reads, want) in [(true, read), (false, change)] {
                let got = precondition(&h, there.then_some(&item), reads);
                let got = got.map(|s| s.as_u16());
                assert_eq!(got, want, "{name}: {value}, there {there}, reads {reads}");
            }
        }
    }

    #[test]
    fn if_headers() {
        let token = |t: &str| Condition {
            not: false,
            what: What::Token(t.into()),
        };
        assert_eq!(
            parse_if("(<urn:uuid:1>)").unwrap(),
            [(None, vec![token("urn:uuid:1")])]
        );
        let both =
            parse_if("</a b> (<t1> [\"e\"]) (Not <DAV:no-lock>) <http://x/c>(<t2>)").unwrap();
        assert_eq!(both.len(), 3);
        assert_eq!(both[0].0.as_deref(), Some("/a b"));
        assert_eq!(both[0].1[1].what, What::Etag("\"e\"".into()));
        assert_eq!(both[1].0.as_deref(), Some("/a b"));
        assert!(both[1].1[0].not);
        assert_eq!(both[2], (Some("http://x/c".into()), vec![token("t2")]));
        for bad in [
            "", "x", "(", "()", "(<a", "(<a>", "</a>", "(<a>) x", "([e)", "(é)",
        ] {
            assert_eq!(parse_if(bad), None, "{bad}");
        }
        assert_eq!(parse_if(&"(<a>)".repeat(100)).unwrap().len(), 100);
        assert_eq!(parse_if(&"(<a>)".repeat(101)), None);
        assert_eq!(parse_if(&format!("({})", "<a>".repeat(101))), None);
    }

    #[test]
    fn logins() {
        let get = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::AUTHORIZATION, HeaderValue::from_str(v).unwrap());
            parse_basic_auth(&h)
        };
        // "tv:a:b", as different clients write it.
        for good in ["Basic dHY6YTpi", "basic dHY6YTpi", "BASIC  dHY6YTpi "] {
            assert_eq!(get(good), Some(("tv".into(), "a:b".into())), "{good}");
        }
        for bad in ["Basic", "Basic !", "Basic dHY=", "Bearer dHY6YTpi", ""] {
            assert_eq!(get(bad), None, "{bad}");
        }
    }

    #[test]
    fn nothing_that_a_browser_runs_is_announced_as_such() {
        for name in [
            "a.html", "a.HTM", "a.svg", "a.xml", "a.xhtml", "a.js", "a", ".html",
        ] {
            assert_eq!(content_type(name), "application/octet-stream", "{name}");
        }
        assert_eq!(content_type("Film.MP4"), "video/mp4");
    }
}
