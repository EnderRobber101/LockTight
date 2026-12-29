//! RFC 4918 WebDAV HTTP handler for LockTight Local Sharing.
//!
//! Security properties:
//! - Zero share enumeration: `/` and unknown share slugs return `404` without listing shares.
//! - Per-share HTTP Basic Auth verified in constant time with per-IP brute-force lockout.
//! - All filesystem access passes through [`ScopedFs`] (strict root confinement, no `..`/symlink
//!   escapes, Drop-box/Read-Only enforcement, 5 GiB free-disk floor).
//! - Atomic `PUT`: streams request body to a temp file and publishes only on full completion;
//!   partial uploads are deleted immediately on disconnect or error.
//! - `MOVE` / `COPY` strictly validate that the `Destination:` header targets the *same* share.
//! - Lightweight ephemeral `LOCK` / `UNLOCK` (`DAV: 1, 2`) so macOS Finder mounts Read/Write
//!   shares natively.

use crate::acl::{AuthLimiter, verify_credentials};
use crate::config::{ShareConfig, ShareEntry, ShareMode};
use crate::fs::{EntryKind, EntryMeta, ScopedFs, ShareFs};
use crate::tracker::{AttemptOutcome, ConnectionTracker};
use crate::ShareError;
use base64::Engine as _;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;

/// Characters percent-encoded when building WebDAV XML `<D:href>` paths.
const HREF_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}');

pub type BoxBody = Full<Bytes>;

/// Ephemeral in-memory WebDAV locks (for macOS Finder Read/Write compatibility).
#[derive(Default)]
pub struct LockTable {
    locks: Mutex<HashMap<String, (String, Instant)>>,
}

impl LockTable {
    fn acquire(&self, key: &str) -> String {
        let mut raw = [0u8; 16];
        let _ = getrandom::fill(&mut raw);
        let token = format!("urn:uuid:{}", hex::encode(raw));
        let mut g = self.locks.lock().unwrap();
        let now = Instant::now();
        g.retain(|_, (_, exp)| *exp > now);
        g.insert(key.to_string(), (token.clone(), now + Duration::from_secs(600)));
        token
    }

    fn release(&self, key: &str, token: Option<&str>) {
        let mut g = self.locks.lock().unwrap();
        match token {
            Some(t) => {
                if g.get(key).is_some_and(|(cur, _)| t.contains(cur.as_str())) {
                    g.remove(key);
                }
            }
            None => {
                g.remove(key);
            }
        }
    }
}

/// Shared state accessed by every HTTP request task.
pub struct WebDavState {
    pub config: RwLock<ShareConfig>,
    pub fs: Arc<dyn ShareFs>,
    pub tracker: ConnectionTracker,
    pub auth_limiter: AuthLimiter,
    pub locks: LockTable,
    pub temp_dir: PathBuf,
    /// Callback fired when a share is auto-disabled because its pinned folder moved/disappeared.
    pub on_share_disabled: Option<Arc<dyn Fn(&str, &str) + Send + Sync>>,
    /// Touched on every authenticated request for the idle auto-off watchdog.
    pub last_activity: Mutex<Instant>,
}

impl WebDavState {
    fn touch_activity(&self) {
        *self.last_activity.lock().unwrap() = Instant::now();
    }

    fn disable_missing_share(&self, share_id: &str, reason: &str) {
        let mut changed = false;
        {
            let mut cfg = self.config.write().unwrap();
            if let Some(s) = cfg.shares.iter_mut().find(|s| s.id == share_id)
                && (s.enabled || s.disabled_reason.as_deref() != Some(reason))
            {
                s.enabled = false;
                s.disabled_reason = Some(reason.to_string());
                changed = true;
            }
        }
        if changed && let Some(cb) = &self.on_share_disabled {
            cb(share_id, reason);
        }
    }
}

pub async fn handle_request(
    state: Arc<WebDavState>,
    peer_ip: IpAddr,
    req: Request<hyper::body::Incoming>,
) -> Response<BoxBody> {
    let method_str = req.method().as_str().to_string();
    let raw_path = req.uri().path().to_string();

    // Parse `/<slug>` or `/<slug>/<rel...>`. Never enumerate shares at `/`.
    let Some((slug, rel_path)) = split_share_path(&raw_path) else {
        return empty_resp(StatusCode::NOT_FOUND);
    };

    // Look up enabled share by slug.
    let share: Option<ShareEntry> = {
        let cfg = state.config.read().unwrap();
        cfg.find_share_by_slug(&slug)
            .filter(|s| s.enabled)
            .cloned()
    };
    let Some(share) = share else {
        return empty_resp(StatusCode::NOT_FOUND);
    };

    // Brute-force lockout check.
    if let Some(wait) = state.auth_limiter.check_locked(peer_ip) {
        state.tracker.record(
            peer_ip,
            AttemptOutcome::RateLimited,
            Some(share.slug.clone()),
            Some(method_str),
        );
        let mut resp = text_resp(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many failed sign-in attempts. Try again later.",
        );
        if let Ok(v) = HeaderValue::from_str(&wait.as_secs().max(1).to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return resp;
    }

    // Verify per-share HTTP Basic auth in constant time.
    match parse_basic_auth(req.headers()) {
        Some((user, pass))
            if verify_credentials(&user, &pass, &share.username, &share.password) =>
        {
            state.auth_limiter.clear(peer_ip);
        }
        Some(_) => {
            let locked = state.auth_limiter.record_failure(peer_ip);
            state.tracker.record(
                peer_ip,
                if locked {
                    AttemptOutcome::RateLimited
                } else {
                    AttemptOutcome::AuthFailed
                },
                Some(share.slug.clone()),
                Some(method_str),
            );
            return unauthorized_resp(&share.slug);
        }
        None => {
            return unauthorized_resp(&share.slug);
        }
    }

    state.touch_activity();
    state.tracker.record(
        peer_ip,
        AttemptOutcome::Allowed,
        Some(share.slug.clone()),
        Some(method_str.clone()),
    );

    let scoped = match ScopedFs::new(state.fs.clone(), &share) {
        Ok(s) => s,
        Err(e) => return map_error(e),
    };

    // Verify exact-path pinned folder still exists; auto-disable this share if moved/deleted.
    if let Err(e) = scoped.verify_root_exists().await {
        if matches!(e, ShareError::NotFound(_)) {
            let reason = format!(
                "Shared folder '{}' was moved, renamed, or deleted",
                share.root_path
            );
            state.disable_missing_share(&share.id, &reason);
            return text_resp(StatusCode::GONE, &reason);
        }
        return map_error(e);
    }

    match req.method().as_str() {
        "OPTIONS" => handle_options(&scoped),
        "HEAD" => handle_get_or_head(&scoped, &rel_path, req.headers(), true).await,
        "GET" => handle_get_or_head(&scoped, &rel_path, req.headers(), false).await,
        "PROPFIND" => handle_propfind(&scoped, &share.slug, &rel_path, req.headers()).await,
        "PUT" => handle_put(&state, &scoped, &rel_path, req).await,
        "MKCOL" => handle_mkcol(&scoped, &rel_path).await,
        "DELETE" => handle_delete(&scoped, &rel_path).await,
        "MOVE" => handle_move_or_copy(&scoped, &share.slug, &rel_path, req.headers(), true).await,
        "COPY" => handle_move_or_copy(&scoped, &share.slug, &rel_path, req.headers(), false).await,
        "LOCK" => handle_lock(&state, &scoped, &share.slug, &rel_path),
        "UNLOCK" => handle_unlock(&state, &scoped, &share.slug, &rel_path, req.headers()),
        "PROPPATCH" => handle_proppatch(&scoped),
        _ => empty_resp(StatusCode::METHOD_NOT_ALLOWED),
    }
}

fn split_share_path(path: &str) -> Option<(String, String)> {
    let trimmed = path.strip_prefix('/')?;
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.split_once('/') {
        Some((slug, rest)) if !slug.is_empty() => Some((slug.to_string(), rest.to_string())),
        Some(_) => None,
        None => Some((trimmed.to_string(), String::new())),
    }
}

fn parse_basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let val = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let b64 = val.strip_prefix("Basic ")?;
    let bytes = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let (u, p) = text.split_once(':')?;
    Some((u.to_string(), p.to_string()))
}

fn unauthorized_resp(slug: &str) -> Response<BoxBody> {
    let mut r = empty_resp(StatusCode::UNAUTHORIZED);
    let hdr = format!("Basic realm=\"LockTight ({slug})\", charset=\"UTF-8\"");
    if let Ok(v) = HeaderValue::from_str(&hdr) {
        r.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    r
}

fn handle_options(scoped: &ScopedFs) -> Response<BoxBody> {
    let mut r = empty_resp(StatusCode::OK);
    let (dav, allow) = match scoped.effective_mode() {
        Some(ShareMode::ReadWrite) => (
            "1, 2",
            "OPTIONS, GET, HEAD, PROPFIND, PUT, MKCOL, DELETE, MOVE, COPY, LOCK, UNLOCK, PROPPATCH",
        ),
        Some(ShareMode::DropBox) => ("1", "OPTIONS, PUT, MKCOL"),
        Some(ShareMode::ReadOnly) => ("1", "OPTIONS, GET, HEAD, PROPFIND"),
        None => ("1", "OPTIONS"),
    };
    r.headers_mut().insert("DAV", HeaderValue::from_static(dav));
    r.headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static(allow));
    r.headers_mut()
        .insert("MS-Author-Via", HeaderValue::from_static("DAV"));
    r
}

async fn handle_get_or_head(
    scoped: &ScopedFs,
    rel_path: &str,
    headers: &HeaderMap,
    head_only: bool,
) -> Response<BoxBody> {
    let meta = match scoped.stat(rel_path).await {
        Ok(Some(m)) => m,
        Ok(None) => return empty_resp(StatusCode::NOT_FOUND),
        Err(e) => return map_error(e),
    };
    if meta.kind != EntryKind::File {
        return empty_resp(StatusCode::METHOD_NOT_ALLOWED);
    }

    let total = meta.size;
    let range = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| parse_byte_range(s, total));

    if headers.contains_key(header::RANGE) && range.is_none() {
        let mut r = empty_resp(StatusCode::RANGE_NOT_SATISFIABLE);
        if let Ok(v) = HeaderValue::from_str(&format!("bytes */{total}")) {
            r.headers_mut().insert(header::CONTENT_RANGE, v);
        }
        return r;
    }

    let (status, start, len) = match range {
        Some((s, e)) => (StatusCode::PARTIAL_CONTENT, s, e - s + 1),
        None => (StatusCode::OK, 0, total),
    };

    let body = if head_only || len == 0 {
        Bytes::new()
    } else {
        match scoped.read_range(rel_path, start, len).await {
            Ok(b) => b,
            Err(e) => return map_error(e),
        }
    };

    let mut resp = Response::builder().status(status);
    resp = resp
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, len.to_string())
        .header(header::ETAG, meta.etag)
        .header(header::LAST_MODIFIED, http_date(meta.mtime));
    if status == StatusCode::PARTIAL_CONTENT {
        resp = resp.header(
            header::CONTENT_RANGE,
            format!("bytes {}-{}/{total}", start, start + len - 1),
        );
    }
    resp.body(Full::new(body)).unwrap()
}

async fn handle_propfind(
    scoped: &ScopedFs,
    slug: &str,
    rel_path: &str,
    headers: &HeaderMap,
) -> Response<BoxBody> {
    let depth = headers
        .get("Depth")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("1")
        .trim()
        .to_ascii_lowercase();
    let depth_num = match depth.as_str() {
        "0" => 0,
        "1" => 1,
        _ => return text_resp(StatusCode::FORBIDDEN, "PROPFIND Depth: infinity is not allowed"),
    };

    let meta = match scoped.stat(rel_path).await {
        Ok(Some(m)) => m,
        Ok(None) => return empty_resp(StatusCode::NOT_FOUND),
        Err(e) => return map_error(e),
    };

    let clean_rel = rel_path.trim_matches('/');
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">\n",
    );
    let self_href = encode_href(slug, clean_rel, meta.kind == EntryKind::Dir);
    push_propfind_entry(&mut xml, &self_href, &meta);

    if depth_num == 1 && meta.kind == EntryKind::Dir {
        let children = match scoped.list(rel_path).await {
            Ok(c) => c,
            Err(e) => return map_error(e),
        };
        for child in children {
            let child_rel = if clean_rel.is_empty() {
                child.name.clone()
            } else {
                format!("{clean_rel}/{}", child.name)
            };
            let href = encode_href(slug, &child_rel, child.kind == EntryKind::Dir);
            push_propfind_entry(&mut xml, &href, &child);
        }
    }

    xml.push_str("</D:multistatus>\n");
    Response::builder()
        .status(StatusCode::MULTI_STATUS)
        .header(header::CONTENT_TYPE, "application/xml; charset=utf-8")
        .body(Full::new(Bytes::from(xml)))
        .unwrap()
}

/// Atomic temp-file `PUT`: streams into `state.temp_dir`, deletes partial file on any disconnect
/// or write failure, and only publishes into `ScopedFs` once the entire body has arrived.
async fn handle_put(
    state: &WebDavState,
    scoped: &ScopedFs,
    rel_path: &str,
    req: Request<hyper::body::Incoming>,
) -> Response<BoxBody> {
    // Reject read-only early before buffering the upload body.
    match scoped.effective_mode() {
        Some(ShareMode::ReadOnly) => return map_error(ShareError::Forbidden("this share is read-only".into())),
        None => return map_error(ShareError::Forbidden("share is disabled while vault is read-only".into())),
        _ => {}
    }

    let expected_len = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());

    if let Some(len) = expected_len
        && let Some(free) = state.fs.free_disk_bytes()
        && free.saturating_sub(len) < crate::MIN_FREE_DISK_BYTES
    {
        return map_error(ShareError::InsufficientStorage(
            "not enough free disk space on this Mac (at least 5 GiB must remain free)".into(),
        ));
    }

    if let Err(e) = tokio::fs::create_dir_all(&state.temp_dir).await {
        return map_error(e.into());
    }
    let mut rnd = [0u8; 12];
    let _ = getrandom::fill(&mut rnd);
    let tmp_path = state
        .temp_dir
        .join(format!("webdav-put-{}.part", hex::encode(rnd)));

    // Guard guarantees partial temp file is removed on any error, cancel, or drop!
    struct TempGuard(PathBuf);
    impl Drop for TempGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _cleanup = TempGuard(tmp_path.clone());

    let mut file = match tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .await
    {
        Ok(f) => f,
        Err(e) => return map_error(e.into()),
    };

    let mut body = req.into_body();
    let mut written: u64 = 0;
    while let Some(frame_res) = body.frame().await {
        let frame = match frame_res {
            Ok(f) => f,
            Err(_) => {
                // Connection dropped mid-upload: `_cleanup` deletes the partial file.
                return text_resp(StatusCode::BAD_REQUEST, "upload interrupted");
            }
        };
        if let Some(chunk) = frame.data_ref() {
            written = written.saturating_add(chunk.len() as u64);
            if let Err(e) = file.write_all(chunk).await {
                return map_error(e.into());
            }
            state.touch_activity();
        }
    }

    if let Some(want) = expected_len
        && written != want
    {
        return text_resp(StatusCode::BAD_REQUEST, "incomplete upload body");
    }

    if let Err(e) = file.flush().await {
        return map_error(e.into());
    }
    drop(file);

    match scoped.write_from_temp(rel_path, &tmp_path, written).await {
        Ok(true) => empty_resp(StatusCode::CREATED),
        Ok(false) => empty_resp(StatusCode::NO_CONTENT),
        Err(e) => map_error(e),
    }
}

async fn handle_mkcol(scoped: &ScopedFs, rel_path: &str) -> Response<BoxBody> {
    match scoped.mkdir(rel_path).await {
        Ok(()) => empty_resp(StatusCode::CREATED),
        Err(ShareError::Conflict(m)) => text_resp(StatusCode::METHOD_NOT_ALLOWED, &m),
        Err(e) => map_error(e),
    }
}

async fn handle_delete(scoped: &ScopedFs, rel_path: &str) -> Response<BoxBody> {
    match scoped.delete(rel_path).await {
        Ok(()) => empty_resp(StatusCode::NO_CONTENT),
        Err(e) => map_error(e),
    }
}

async fn handle_move_or_copy(
    scoped: &ScopedFs,
    slug: &str,
    src_rel: &str,
    headers: &HeaderMap,
    is_move: bool,
) -> Response<BoxBody> {
    let dest_hdr = match headers.get("Destination").and_then(|v| v.to_str().ok()) {
        Some(d) => d,
        None => return text_resp(StatusCode::BAD_REQUEST, "missing Destination header"),
    };
    let dest_path = if dest_hdr.starts_with("http://") || dest_hdr.starts_with("https://") {
        match url::Url::parse(dest_hdr) {
            Ok(u) => u.path().to_string(),
            Err(_) => return text_resp(StatusCode::BAD_REQUEST, "invalid Destination URL"),
        }
    } else {
        dest_hdr.to_string()
    };

    // Destination MUST stay inside the exact same authenticated share slug!
    let Some((dst_slug, dst_rel)) = split_share_path(&dest_path) else {
        return text_resp(StatusCode::FORBIDDEN, "Destination is outside this share");
    };
    if !dst_slug.eq_ignore_ascii_case(slug) {
        return text_resp(
            StatusCode::FORBIDDEN,
            "Destination must stay within the same share",
        );
    }

    let overwrite = headers
        .get("Overwrite")
        .and_then(|v| v.to_str().ok())
        .map(|v| !v.eq_ignore_ascii_case("F"))
        .unwrap_or(true);

    let res = if is_move {
        scoped.rename(src_rel, &dst_rel, overwrite).await
    } else {
        scoped.copy_file(src_rel, &dst_rel, overwrite).await
    };
    match res {
        Ok(true) => empty_resp(StatusCode::CREATED),
        Ok(false) => empty_resp(StatusCode::NO_CONTENT),
        Err(ShareError::Conflict(m)) => text_resp(StatusCode::PRECONDITION_FAILED, &m),
        Err(e) => map_error(e),
    }
}

fn handle_lock(
    state: &WebDavState,
    scoped: &ScopedFs,
    slug: &str,
    rel_path: &str,
) -> Response<BoxBody> {
    if scoped.effective_mode() != Some(ShareMode::ReadWrite) {
        return map_error(ShareError::Forbidden("locks require a read-write share".into()));
    }
    let key = format!("{slug}/{}", rel_path.trim_matches('/'));
    let token = state.locks.acquire(&key);
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <D:prop xmlns:D=\"DAV:\"><D:lockdiscovery><D:activelock>\
         <D:locktype><D:write/></D:locktype>\
         <D:lockscope><D:exclusive/></D:lockscope>\
         <D:depth>0</D:depth>\
         <D:timeout>Second-600</D:timeout>\
         <D:locktoken><D:href>{token}</D:href></D:locktoken>\
         </D:activelock></D:lockdiscovery></D:prop>\n"
    );
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/xml; charset=utf-8")
        .header("Lock-Token", format!("<{token}>"))
        .body(Full::new(Bytes::from(xml)))
        .unwrap()
}

fn handle_unlock(
    state: &WebDavState,
    scoped: &ScopedFs,
    slug: &str,
    rel_path: &str,
    headers: &HeaderMap,
) -> Response<BoxBody> {
    if scoped.effective_mode() != Some(ShareMode::ReadWrite) {
        return map_error(ShareError::Forbidden("locks require a read-write share".into()));
    }
    let key = format!("{slug}/{}", rel_path.trim_matches('/'));
    let token = headers.get("Lock-Token").and_then(|v| v.to_str().ok());
    state.locks.release(&key, token);
    empty_resp(StatusCode::NO_CONTENT)
}

fn handle_proppatch(scoped: &ScopedFs) -> Response<BoxBody> {
    if scoped.effective_mode() != Some(ShareMode::ReadWrite) {
        return map_error(ShareError::Forbidden("this share is read-only".into()));
    }
    empty_resp(StatusCode::OK)
}

fn encode_href(slug: &str, clean_rel: &str, is_dir: bool) -> String {
    let mut parts = vec![utf8_percent_encode(slug, HREF_ENCODE_SET).to_string()];
    if !clean_rel.is_empty() {
        for seg in clean_rel.split('/') {
            parts.push(utf8_percent_encode(seg, HREF_ENCODE_SET).to_string());
        }
    }
    let mut href = format!("/{}", parts.join("/"));
    if is_dir && !href.ends_with('/') {
        href.push('/');
    }
    href
}

fn push_propfind_entry(xml: &mut String, href: &str, meta: &EntryMeta) {
    let res_type = if meta.kind == EntryKind::Dir {
        "<D:resourcetype><D:collection/></D:resourcetype>"
    } else {
        "<D:resourcetype/>"
    };
    let len_tag = if meta.kind == EntryKind::File {
        format!("<D:getcontentlength>{}</D:getcontentlength>", meta.size)
    } else {
        String::new()
    };
    let name_esc = xml_escape(&meta.name);
    let href_esc = xml_escape(href);
    let etag_esc = xml_escape(&meta.etag);
    let modified = http_date(meta.mtime);
    xml.push_str(&format!(
        "  <D:response>\n\
         \x20   <D:href>{href_esc}</D:href>\n\
         \x20   <D:propstat>\n\
         \x20     <D:prop>\n\
         \x20       <D:displayname>{name_esc}</D:displayname>\n\
         \x20       {res_type}\n\
         \x20       {len_tag}\n\
         \x20       <D:getetag>{etag_esc}</D:getetag>\n\
         \x20       <D:getlastmodified>{modified}</D:getlastmodified>\n\
         \x20     </D:prop>\n\
         \x20     <D:status>HTTP/1.1 200 OK</D:status>\n\
         \x20   </D:propstat>\n\
         \x20 </D:response>\n"
    ));
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Parse single `Range: bytes=start-end`, `bytes=start-`, or `bytes=-suffix`.
fn parse_byte_range(header_val: &str, total: u64) -> Option<(u64, u64)> {
    if total == 0 {
        return None;
    }
    let spec = header_val.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (a, b) = spec.split_once('-')?;
    if a.is_empty() {
        let suffix: u64 = b.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total.saturating_sub(suffix);
        Some((start, total - 1))
    } else if b.is_empty() {
        let start: u64 = a.parse().ok()?;
        if start >= total {
            return None;
        }
        Some((start, total - 1))
    } else {
        let start: u64 = a.parse().ok()?;
        let end: u64 = b.parse().ok()?;
        if start > end || start >= total {
            return None;
        }
        Some((start, end.min(total - 1)))
    }
}

/// RFC 7231 IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`) from Unix seconds.
fn http_date(unix_secs: i64) -> String {
    let t = unix_secs.max(0) as u64;
    let (days, s) = ((t / 86_400) as i64, t % 86_400);
    let dow = ((days + 4).rem_euclid(7)) as usize;
    let dow_name = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][dow];
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let mon_name = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][(m - 1) as usize];
    let (h, min, sec) = (s / 3600, s / 60 % 60, s % 60);
    format!("{dow_name}, {d:02} {mon_name} {y:04} {h:02}:{min:02}:{sec:02} GMT")
}

fn empty_resp(status: StatusCode) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

fn text_resp(status: StatusCode, msg: &str) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(msg.to_string())))
        .unwrap()
}

fn map_error(e: ShareError) -> Response<BoxBody> {
    match e {
        ShareError::NotFound(m) => text_resp(StatusCode::NOT_FOUND, &m),
        ShareError::Forbidden(m) => text_resp(StatusCode::FORBIDDEN, &m),
        ShareError::Conflict(m) => text_resp(StatusCode::CONFLICT, &m),
        ShareError::InsufficientStorage(m) => text_resp(StatusCode::INSUFFICIENT_STORAGE, &m),
        ShareError::Invalid(m) => text_resp(StatusCode::BAD_REQUEST, &m),
        e => text_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

#[allow(dead_code)]
fn _assert_method_unused(_: &Method) {}
