//! Google Drive backend (Drive API v3) with Bring-Your-Own OAuth client.
//!
//! * OAuth 2.0 for desktop apps: loopback redirect on 127.0.0.1, PKCE (S256), scope
//!   `drive.file` (the app can only see files it created; no restricted-scope audit needed).
//! * Refresh token stored in the macOS Keychain.
//! * Blobs uploaded with resumable sessions in 256 KiB-aligned chunks (32 MiB PUTs by default);
//!   interrupted chunks are resumed by querying the session's committed range.
//! * Downloads use HTTP `Range` requests that share one HTTP/2 connection. Blob uploads use
//!   HTTP/1.1, one TCP connection each. Each was the faster choice on the real Google Drive
//!   (DESIGN.md §12).
//! * 429 / 5xx / 403 rate-limit responses map to `Error::Transient`, which the engine retries with
//!   exponential backoff and jitter.

use super::pace::{self, Pace};
use super::*;
use crate::consts::{APP_NAME, BUNDLE_ID};
use crate::format::blob_name;
use base64::Engine as _;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex as StdMutex;
use std::time::Instant;
use tokio::sync::Mutex;

pub const DRIVE_SCOPE: &str = "https://www.googleapis.com/auth/drive.file";
/// What Google tells about a stored file: enough to compare it with what was sent.
const STORED: &str = "id,size,sha256Checksum";
const FOLDER_MIME: &str = "application/vnd.google-apps.folder";

#[derive(Clone, Debug)]
pub struct DriveEndpoints {
    pub api_base: String,
    pub token_url: String,
    pub auth_url: String,
    /// Test builds only: also allow a plain-HTTP test server on this Mac (127.0.0.1, ::1 or
    /// localhost). Otherwise credentials go only to Google's own HTTPS hosts.
    pub allow_loopback: bool,
}

impl Default for DriveEndpoints {
    fn default() -> Self {
        DriveEndpoints {
            api_base: "https://www.googleapis.com".into(),
            token_url: "https://oauth2.googleapis.com/token".into(),
            auth_url: "https://accounts.google.com/o/oauth2/v2/auth".into(),
            allow_loopback: false,
        }
    }
}

const API_HOSTS: &[&str] = &["www.googleapis.com"];
const TOKEN_HOSTS: &[&str] = &["oauth2.googleapis.com"];
const AUTH_HOSTS: &[&str] = &["accounts.google.com"];

fn is_loopback(u: &url::Url) -> bool {
    matches!(
        u.host_str(),
        Some("127.0.0.1") | Some("[::1]") | Some("localhost")
    )
}

/// Whether credentials may be sent to `u`: HTTPS to one of `hosts` on the default port, or
/// (test builds only) plain HTTP to this Mac.
fn approved(u: &url::Url, hosts: &[&str], allow_loopback: bool) -> bool {
    if u.username() != "" || u.password().is_some() {
        return false;
    }
    if allow_loopback && is_loopback(u) && matches!(u.scheme(), "http" | "https") {
        return true;
    }
    u.scheme() == "https" && u.port().is_none() && u.host_str().is_some_and(|h| hosts.contains(&h))
}

fn same_origin(a: &url::Url, b: &url::Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

impl DriveEndpoints {
    fn parse(s: &str) -> Result<url::Url> {
        url::Url::parse(s).map_err(|e| Error::Invalid(format!("bad address {s}: {e}")))
    }

    /// Refuse endpoints that would send credentials anywhere but Google over HTTPS.
    pub fn check(&self) -> Result<()> {
        for (s, hosts) in [
            (&self.api_base, API_HOSTS),
            (&self.token_url, TOKEN_HOSTS),
            (&self.auth_url, AUTH_HOSTS),
        ] {
            if !approved(&Self::parse(s)?, hosts, self.allow_loopback) {
                return Err(Error::Auth(format!(
                    "refusing to send Google credentials to {s}: only Google's HTTPS addresses \
                     are allowed"
                )));
            }
        }
        Ok(())
    }

    /// Whether an access token may go with a request to `u`: the Drive API's own origin only.
    pub fn authorize(&self, u: &url::Url) -> Result<()> {
        let api = Self::parse(&self.api_base)?;
        if approved(&api, API_HOSTS, self.allow_loopback) && same_origin(u, &api) {
            return Ok(());
        }
        Err(Error::Auth(format!(
            "refusing to send the Google access token to {}://{}",
            u.scheme(),
            u.host_str().unwrap_or("?")
        )))
    }
}

/// The user's own Google Cloud OAuth client (Desktop app type).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OAuthClient {
    pub client_id: String,
    pub client_secret: String,
}

impl OAuthClient {
    /// Parse the `client_secret_*.json` file downloaded from Google Cloud Console.
    pub fn from_google_json(bytes: &[u8]) -> Result<Self> {
        #[derive(Deserialize)]
        struct Inner {
            client_id: String,
            client_secret: String,
        }
        #[derive(Deserialize)]
        struct Outer {
            installed: Option<Inner>,
            web: Option<Inner>,
        }
        let o: Outer = serde_json::from_slice(bytes)?;
        if o.web.is_some() && o.installed.is_none() {
            return Err(Error::Invalid(
                "this is a 'Web application' OAuth client; create a 'Desktop app' client instead"
                    .into(),
            ));
        }
        let i = o.installed.ok_or_else(|| {
            Error::Invalid("client secret JSON has no 'installed' section".into())
        })?;
        Ok(OAuthClient {
            client_id: i.client_id,
            client_secret: i.client_secret,
        })
    }
}

// ------------------------------------------------------------------------------------------------
// Refresh-token storage
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub enum TokenStore {
    /// macOS Keychain generic password (service = bundle id + ".google-drive", account = client id).
    Keychain,
    /// A 0600 file (tests, or Macs where the Keychain is unavailable).
    File(PathBuf),
}

impl TokenStore {
    fn service() -> String {
        format!("{BUNDLE_ID}.google-drive")
    }

    pub fn load(&self, client_id: &str) -> Result<Option<String>> {
        match self {
            #[cfg(target_os = "macos")]
            TokenStore::Keychain => {
                match security_framework::passwords::get_generic_password(
                    &Self::service(),
                    client_id,
                ) {
                    Ok(b) => Ok(Some(String::from_utf8_lossy(&b).to_string())),
                    Err(_) => Ok(None),
                }
            }
            #[cfg(not(target_os = "macos"))]
            TokenStore::Keychain => {
                Err(Error::Invalid("Keychain is only available on macOS".into()))
            }
            TokenStore::File(p) => match std::fs::read_to_string(p) {
                Ok(s) => Ok(Some(s.trim().to_string())),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e.into()),
            },
        }
    }

    pub fn save(&self, client_id: &str, refresh_token: &str) -> Result<()> {
        match self {
            #[cfg(target_os = "macos")]
            TokenStore::Keychain => security_framework::passwords::set_generic_password(
                &Self::service(),
                client_id,
                refresh_token.as_bytes(),
            )
            .map_err(|e| Error::Auth(format!("could not save token to Keychain: {e}"))),
            #[cfg(not(target_os = "macos"))]
            TokenStore::Keychain => {
                Err(Error::Invalid("Keychain is only available on macOS".into()))
            }
            TokenStore::File(p) => {
                use std::os::unix::fs::OpenOptionsExt;
                if let Some(d) = p.parent() {
                    std::fs::create_dir_all(d)?;
                }
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(p)?;
                std::io::Write::write_all(&mut f, refresh_token.as_bytes())?;
                Ok(())
            }
        }
    }
}

// ------------------------------------------------------------------------------------------------
// Access tokens
// ------------------------------------------------------------------------------------------------

pub struct TokenProvider {
    http: reqwest::Client,
    endpoints: DriveEndpoints,
    client: OAuthClient,
    refresh_token: StdMutex<String>,
    /// The refresh token Google refused last, so it is not sent again and again.
    refused: StdMutex<Option<String>>,
    /// Where a new sign-in is saved, to pick it up while the vault is open.
    store: Option<TokenStore>,
    cached: StdMutex<Option<(String, Instant)>>,
    /// One refresh at a time: parallel transfers all find the access token expired at once.
    refreshing: tokio::sync::Mutex<()>,
    /// Shared by everything that signs its requests with this account.
    pace: Pace,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: Option<u64>,
    refresh_token: Option<String>,
}

impl TokenProvider {
    pub fn new(
        http: reqwest::Client,
        endpoints: DriveEndpoints,
        client: OAuthClient,
        refresh_token: String,
    ) -> Self {
        TokenProvider {
            http,
            endpoints,
            client,
            refresh_token: StdMutex::new(refresh_token),
            refused: StdMutex::new(None),
            store: None,
            cached: StdMutex::new(None),
            refreshing: tokio::sync::Mutex::new(()),
            pace: Pace::new(),
        }
    }

    /// When Google refuses the sign-in, look in `store` for a newer one. Without this, signing
    /// in again would only help the next time the vault is opened.
    pub fn with_store(mut self, store: TokenStore) -> Self {
        self.store = Some(store);
        self
    }

    fn cached(&self) -> Option<String> {
        let c = self.cached.lock().unwrap();
        c.as_ref()
            .filter(|(_, exp)| Instant::now() < *exp)
            .map(|(t, _)| t.clone())
    }

    /// The refresh token to use now: the one Google accepted so far, else a newer one from the
    /// store. `Error::SignedOut` when there is none; nothing is sent to Google then.
    fn sign_in(&self) -> Result<String> {
        let now = self.refresh_token.lock().unwrap().clone();
        let refused = self.refused.lock().unwrap().clone();
        if refused.as_ref() != Some(&now) {
            return Ok(now);
        }
        let stored = match &self.store {
            Some(s) => s.load(&self.client.client_id)?,
            None => None,
        };
        match stored {
            Some(t) if t != now => {
                *self.refresh_token.lock().unwrap() = t.clone();
                Ok(t)
            }
            _ => {
                super::mark_signed_out();
                Err(Error::SignedOut)
            }
        }
    }

    pub async fn access_token(&self) -> Result<String> {
        if let Some(t) = self.cached() {
            return Ok(t);
        }
        let _one = self.refreshing.lock().await;
        if let Some(t) = self.cached() {
            return Ok(t);
        }
        self.endpoints.check()?;
        loop {
            let token = self.sign_in()?;
            match self.refresh(&token).await {
                Err(Error::SignedOut) => *self.refused.lock().unwrap() = Some(token),
                r => return r,
            }
        }
    }

    /// Trade the refresh token for an access token. `Error::SignedOut` if Google refuses it.
    async fn refresh(&self, refresh_token: &str) -> Result<String> {
        let resp = self
            .http
            .post(&self.endpoints.token_url)
            .form(&[
                ("client_id", self.client.client_id.as_str()),
                ("client_secret", self.client.client_secret.as_str()),
                ("refresh_token", refresh_token),
                ("grant_type", "refresh_token"),
            ])
            .send()
            .await
            .map_err(map_reqwest)?;
        let status = resp.status();
        if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
            return Err(Error::Transient(format!(
                "token endpoint returned {status}"
            )));
        }
        if !status.is_success() {
            let body = resp.text().await.map_err(map_reqwest)?;
            #[derive(Deserialize)]
            struct Refusal {
                error: String,
            }
            // Expired after 7 days (a Google Cloud app in Testing), withdrawn in the Google
            // account, or unused for six months: Google says the same for all of them.
            let refusal = serde_json::from_str::<Refusal>(&body).ok();
            if refusal.is_some_and(|r| r.error == "invalid_grant") {
                return Err(Error::SignedOut);
            }
            return Err(Error::Auth(format!(
                "Google did not renew the sign-in ({status}): {}",
                body.chars().take(400).collect::<String>()
            )));
        }
        let tr: TokenResponse = resp.json().await.map_err(map_reqwest)?;
        let ttl = tr.expires_in.unwrap_or(3600).saturating_sub(120);
        *self.cached.lock().unwrap() = Some((
            tr.access_token.clone(),
            Instant::now() + Duration::from_secs(ttl),
        ));
        super::mark_signed_in();
        Ok(tr.access_token)
    }

    pub fn invalidate(&self) {
        *self.cached.lock().unwrap() = None;
    }
}

/// Run the interactive desktop OAuth flow and return a refresh token.
/// `open_url` is called with the consent URL (the CLI passes it to macOS `open`).
pub async fn login_interactive(
    http: &reqwest::Client,
    endpoints: &DriveEndpoints,
    client: &OAuthClient,
    open_url: impl Fn(&str),
) -> Result<String> {
    use tokio::io::AsyncWriteExt;
    endpoints.check()?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://127.0.0.1:{port}");
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let verifier = b64.encode(crate::crypto::random_array::<48>());
    let challenge = b64.encode(crate::crypto::sha256(verifier.as_bytes()));
    let state = hex::encode(crate::crypto::random_array::<16>());

    let mut url =
        url::Url::parse(&endpoints.auth_url).map_err(|e| Error::Invalid(e.to_string()))?;
    url.query_pairs_mut()
        .append_pair("client_id", &client.client_id)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("response_type", "code")
        .append_pair("scope", DRIVE_SCOPE)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", &state)
        .append_pair("access_type", "offline")
        .append_pair("prompt", "consent");
    open_url(url.as_str());

    let code = tokio::time::timeout(Duration::from_secs(600), async {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            // A connection that sends nothing (browsers open spare ones) must not keep the real
            // answer waiting, and neither may one that breaks off.
            let Ok(Some(req)) = tokio::time::timeout(SIGN_IN_READ, read_head(&mut sock)).await
            else {
                continue;
            };
            let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
            let parsed = url::Url::parse(&format!("http://127.0.0.1{path}")).ok();
            let params: HashMap<String, String> = parsed
                .map(|u| u.query_pairs().into_owned().collect())
                .unwrap_or_default();
            // Only an answer with this sign-in's secret `state` counts, also when it says that the
            // sign-in failed: any page or program can call this address. The page shows only fixed
            // text, never what was sent.
            let ours = params.get("state") == Some(&state);
            let answered = params.contains_key("code") || params.contains_key("error");
            let (body, result) = if answered && !ours {
                (
                    "This sign-in link is not valid. Please use the window LockTight opened."
                        .to_string(),
                    None,
                )
            } else if let Some(err) = params.get("error") {
                let err: String = err
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .take(60)
                    .collect();
                (
                    format!("{APP_NAME} was not connected to Google Drive. You can close this tab."),
                    Some(Err(Error::Auth(err))),
                )
            } else if let Some(code) = params.get("code") {
                (
                    format!("{APP_NAME} is now connected to Google Drive. You can close this tab."),
                    Some(Ok(code.clone())),
                )
            } else {
                ("Waiting for Google sign-in...".to_string(), None)
            };
            let html = format!("<html><body style=\"font-family:-apple-system\"><h2>{body}</h2></body></html>");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                html.len()
            );
            let _ = tokio::time::timeout(SIGN_IN_READ, sock.write_all(resp.as_bytes())).await;
            if let Some(r) = result {
                return r;
            }
        }
    })
    .await
    .map_err(|_| Error::Auth("timed out waiting for Google sign-in".into()))??;

    let resp = http
        .post(&endpoints.token_url)
        .form(&[
            ("code", code.as_str()),
            ("client_id", client.client_id.as_str()),
            ("client_secret", client.client_secret.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("grant_type", "authorization_code"),
            ("code_verifier", verifier.as_str()),
        ])
        .send()
        .await
        .map_err(map_reqwest)?;
    if !resp.status().is_success() {
        let s = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(Error::Auth(format!("code exchange failed ({s}): {body}")));
    }
    let tr: TokenResponse = resp.json().await.map_err(map_reqwest)?;
    tr.refresh_token.ok_or_else(|| {
        Error::Auth("Google did not return a refresh token; revoke access and retry".into())
    })
}

/// How long one connection to the sign-in address may take.
const SIGN_IN_READ: Duration = Duration::from_secs(5);

/// The head of an HTTP request (at most 16 KiB), or None if it broke off.
async fn read_head(sock: &mut tokio::net::TcpStream) -> Option<String> {
    use tokio::io::AsyncReadExt;
    let mut buf = vec![0u8; 16 * 1024];
    let mut n = 0;
    while n < buf.len() {
        let r = sock.read(&mut buf[n..]).await.ok()?;
        if r == 0 {
            return None;
        }
        n += r;
        if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    Some(String::from_utf8_lossy(&buf[..n]).to_string())
}

/// `len` bytes of an answer after its first `skip`. However much the other side sends, no more
/// than that is kept in memory.
async fn body_part(mut resp: reqwest::Response, skip: u64, len: u64) -> Result<Bytes> {
    let mut skip = skip;
    // The announced length is not trusted with memory either: it only avoids regrowing.
    let mut out = Vec::with_capacity(len.min(64 * 1024 * 1024) as usize);
    while let Some(mut c) = resp.chunk().await.map_err(map_reqwest)? {
        let s = skip.min(c.len() as u64);
        skip -= s;
        let _ = c.split_to(s as usize);
        let room = (len - out.len() as u64).min(c.len() as u64);
        out.extend_from_slice(&c[..room as usize]);
        if (c.len() as u64) > room {
            break;
        }
    }
    Ok(Bytes::from(out))
}

/// A connection on which nothing moves for this long is given up and the request tried again.
const STALL: Duration = Duration::from_secs(180);
/// HTTP/2 only. When a request is waiting and Google has been silent this long, the client asks
/// for a sign of life, and drops the connection if none comes within `PING_WAIT`. All requests
/// share that connection, so without this they would keep using it after the network went away.
const PING_AFTER: Duration = Duration::from_secs(15);
const PING_WAIT: Duration = Duration::from_secs(20);
/// Upload bodies are handed to the connection in pieces of this size, to see them move.
const UPLOAD_PIECE: usize = 256 * 1024;

fn base_client() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(30))
        .pool_max_idle_per_host(16)
        .user_agent(format!("{APP_NAME}/{}", env!("CARGO_PKG_VERSION")))
}

fn shared_client(ping_after: Duration, ping_wait: Duration) -> reqwest::ClientBuilder {
    base_client()
        .read_timeout(STALL)
        .http2_keep_alive_interval(ping_after)
        .http2_keep_alive_timeout(ping_wait)
}

/// The client for everything except blob uploads.
pub fn http_client() -> Result<reqwest::Client> {
    shared_client(PING_AFTER, PING_WAIT)
        .build()
        .map_err(|e| Error::Backend(e.to_string()))
}

/// The client for sending blobs: HTTP/1.1, so uploads at the same time each have a connection.
/// It has no read timeout, because reqwest starts that clock when the request starts and a slow
/// line may need longer than that to send one chunk. `Progress::watch` limits it instead.
fn upload_client() -> reqwest::ClientBuilder {
    base_client().http1_only()
}

/// When an upload last moved.
#[derive(Clone)]
struct Progress(Arc<StdMutex<tokio::time::Instant>>);

impl Progress {
    fn new() -> Self {
        Progress(Arc::new(StdMutex::new(tokio::time::Instant::now())))
    }

    /// `data` as a request body that notes every piece the connection takes.
    fn body(&self, data: Bytes) -> reqwest::Body {
        let last = self.0.clone();
        reqwest::Body::wrap_stream(futures::stream::unfold(data, move |mut rest| {
            *last.lock().unwrap() = tokio::time::Instant::now();
            let piece = rest.split_to(rest.len().min(UPLOAD_PIECE));
            std::future::ready(
                (!piece.is_empty()).then_some((Ok::<_, std::convert::Infallible>(piece), rest)),
            )
        }))
    }

    /// Runs `work`, giving up once nothing has moved for `limit`.
    async fn watch<T>(&self, limit: Duration, work: impl Future<Output = Result<T>>) -> Result<T> {
        tokio::pin!(work);
        loop {
            let give_up = *self.0.lock().unwrap() + limit;
            if tokio::time::Instant::now() >= give_up {
                return Err(Error::Network(format!(
                    "the upload stopped moving for {} s",
                    limit.as_secs()
                )));
            }
            tokio::select! {
                r = &mut work => return r,
                _ = tokio::time::sleep_until(give_up) => {}
            }
        }
    }
}

fn map_reqwest(e: reqwest::Error) -> Error {
    // reqwest reports a connection lost partway through an answer as a decoding error, like an
    // answer that arrived whole and made no sense. Only the latter has a JSON error inside.
    let bad_json = std::iter::successors(std::error::Error::source(&e), |s| s.source())
        .any(|s| s.is::<serde_json::Error>());
    let lost = e.is_timeout() || e.is_connect() || e.is_request() || e.is_body() || e.is_decode();
    if lost && !bad_json {
        Error::Network(e.to_string())
    } else {
        Error::Backend(format!("HTTP error: {e}"))
    }
}

async fn classify(
    resp: reqwest::Response,
    pace: &Pace,
    sent: tokio::time::Instant,
) -> Result<reqwest::Response> {
    let status = resp.status();
    if status.is_success() || status.as_u16() == 308 {
        pace.accepted(sent);
        return Ok(resp);
    }
    let retry_after = pace::retry_after(&resp);
    let body = match resp.text().await {
        Ok(b) => b,
        // A 403 is a rate limit or a refusal; only the text says which.
        Err(e) if status == StatusCode::FORBIDDEN => return Err(map_reqwest(e)),
        Err(_) => String::new(),
    };
    let msg = format!(
        "Drive API {status}: {}",
        body.chars().take(400).collect::<String>()
    );
    if pace::is_rate_limit(status, &body) {
        pace.limited(sent, retry_after);
        return Err(Error::Transient(msg));
    }
    Err(match status.as_u16() {
        500 | 502 | 503 | 504 => Error::Transient(msg),
        401 => Error::Auth(msg),
        403 if body.contains("storageQuotaExceeded") => Error::NoRoom(
            "Google Drive is full. Free up space there (Drive, Gmail and Photos share it), or \
             use Clean Up, and upload again"
                .into(),
        ),
        403 if body.contains("accessNotConfigured") || body.contains("SERVICE_DISABLED") => {
            Error::ApiOff
        }
        404 | 410 => Error::NotFound(msg),
        _ => Error::Backend(msg),
    })
}

// ------------------------------------------------------------------------------------------------
// Backend
// ------------------------------------------------------------------------------------------------

#[derive(Default, Clone, Serialize, Deserialize)]
struct Layout {
    /// Id of the one LockTight folder.
    app_root: Option<String>,
}

#[derive(Deserialize)]
struct FileEntry {
    id: String,
    name: String,
    #[serde(default)]
    size: Option<String>,
    #[serde(default, rename = "mimeType")]
    mime_type: Option<String>,
}

#[derive(Deserialize)]
struct FileList {
    #[serde(default)]
    files: Vec<FileEntry>,
    #[serde(rename = "nextPageToken")]
    next_page_token: Option<String>,
}

pub struct DriveBackend {
    http: reqwest::Client,
    /// Sends the blobs (see `upload_client`).
    upload_http: reqwest::Client,
    tokens: Arc<TokenProvider>,
    endpoints: DriveEndpoints,
    layout: Mutex<Layout>,
    layout_cache: Option<PathBuf>,
    retry: RetryPolicy,
    /// The one folder everything is in.
    folder: String,
}

fn q_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

impl DriveBackend {
    pub fn new(
        http: reqwest::Client,
        tokens: Arc<TokenProvider>,
        endpoints: DriveEndpoints,
        layout_cache: Option<PathBuf>,
        retry: RetryPolicy,
    ) -> Self {
        let layout = layout_cache
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        DriveBackend {
            // Building fails only if TLS cannot start, and `http` was built the same way.
            upload_http: upload_client().build().unwrap_or_else(|_| http.clone()),
            http,
            tokens,
            endpoints,
            layout: Mutex::new(layout),
            layout_cache,
            retry,
            folder: APP_NAME.to_string(),
        }
    }

    /// Use a folder with another name (for live tests, which must never share the folder of an
    /// ordinary vault). Its id is not remembered on this Mac.
    pub fn with_folder(mut self, name: &str) -> Self {
        self.folder = name.to_string();
        self.layout = Mutex::new(Layout::default());
        self.layout_cache = None;
        self
    }

    /// The id of the folder in use (made if there is none).
    pub async fn folder_id(&self) -> Result<String> {
        self.app_folder().await
    }

    fn api(&self, path: &str) -> String {
        format!("{}{}", self.endpoints.api_base, path)
    }

    async fn send(
        &self,
        mk: impl Fn(&reqwest::Client) -> reqwest::RequestBuilder,
    ) -> Result<reqwest::Response> {
        send_authed(&self.http, &self.tokens, mk).await
    }

    async fn list_query(&self, q: &str) -> Result<Vec<FileEntry>> {
        self.list_query_ordered(q, None).await
    }

    async fn list_query_ordered(&self, q: &str, order_by: Option<&str>) -> Result<Vec<FileEntry>> {
        let mut out = Vec::new();
        let mut page: Option<String> = None;
        loop {
            let url = self.api("/drive/v3/files");
            let page_c = page.clone();
            let fl = retry(&self.retry, "list", || {
                let url = url.clone();
                let page_c = page_c.clone();
                async move {
                    self.send(|c| {
                        let mut r = c.get(&url).query(&[
                            ("q", q),
                            ("fields", "nextPageToken,files(id,name,size,mimeType)"),
                            ("pageSize", "1000"),
                            ("spaces", "drive"),
                        ]);
                        if let Some(p) = &page_c {
                            r = r.query(&[("pageToken", p.as_str())]);
                        }
                        if let Some(o) = order_by {
                            r = r.query(&[("orderBy", o)]);
                        }
                        r
                    })
                    .await?
                    .json::<FileList>()
                    .await
                    .map_err(map_reqwest)
                }
            })
            .await?;
            out.extend(fl.files);
            match fl.next_page_token {
                Some(t) => page = Some(t),
                None => return Ok(out),
            }
        }
    }

    /// If a lost response ever left duplicates behind, every Mac picks the oldest one.
    async fn find_child(&self, parent: &str, name: &str, folder: bool) -> Result<Option<String>> {
        let all = self.find_children(parent, name, folder).await?;
        Ok(all.into_iter().next())
    }

    /// The ids of everything called `name`, oldest first.
    async fn find_children(&self, parent: &str, name: &str, folder: bool) -> Result<Vec<String>> {
        let mut q = format!(
            "name = '{}' and '{}' in parents and trashed = false",
            q_escape(name),
            q_escape(parent)
        );
        if folder {
            q.push_str(&format!(" and mimeType = '{FOLDER_MIME}'"));
        }
        Ok(self
            .list_query_ordered(&q, Some("createdTime"))
            .await?
            .into_iter()
            .map(|f| f.id)
            .collect())
    }

    /// Download a small object whole; `None` if it is far larger than one can be.
    async fn download_small(&self, kind: ObjectKind, id: &str) -> Result<Option<Bytes>> {
        let url = self.api(&format!("/drive/v3/files/{id}"));
        let max = max_size(kind);
        let data = retry(&self.retry, "download", || async {
            let r = self
                .send(|c| c.get(&url).query(&[("alt", "media")]))
                .await?;
            body_part(r, 0, max + 1).await
        })
        .await?;
        Ok((data.len() as u64 <= max).then_some(data))
    }

    async fn create_folder(&self, parent: &str, name: &str) -> Result<String> {
        #[derive(Deserialize)]
        struct Id {
            id: String,
        }
        let url = self.api("/drive/v3/files");
        let body = serde_json::json!({"name": name, "mimeType": FOLDER_MIME, "parents": [parent]});
        let resp = self
            .send(|c| c.post(&url).query(&[("fields", "id")]).json(&body))
            .await?;
        Ok(resp.json::<Id>().await.map_err(map_reqwest)?.id)
    }

    /// Find or create a folder. A create whose response was lost may still have succeeded, so
    /// after a transient failure look again before creating another one.
    async fn ensure_folder(&self, parent: &str, name: &str) -> Result<String> {
        let mut backoff = super::Backoff::default();
        loop {
            if let Some(id) = self.find_child(parent, name, true).await? {
                return Ok(id);
            }
            match self.create_folder(parent, name).await {
                Ok(id) => {
                    super::mark_online();
                    return Ok(id);
                }
                Err(e) => match backoff.next(&self.retry, &e) {
                    Some(d) => tokio::time::sleep(d).await,
                    None => return Err(e),
                },
            }
        }
    }

    fn save_layout(&self, l: &Layout) {
        if let Some(p) = &self.layout_cache
            && let Ok(b) = serde_json::to_vec(l)
        {
            let _ = std::fs::write(p, b);
        }
    }

    /// The id of the LockTight folder. It is found by name among the folders LockTight itself
    /// created (`drive.file` hides everything else), wherever the user has moved it in their Drive;
    /// if there is none, it is created at the top of My Drive.
    async fn app_folder(&self) -> Result<String> {
        let mut l = self.layout.lock().await;
        if let Some(id) = &l.app_root {
            return Ok(id.clone());
        }
        let q = format!(
            "name = '{}' and mimeType = '{FOLDER_MIME}' and trashed = false",
            q_escape(&self.folder)
        );
        let found = self
            .list_query_ordered(&q, Some("createdTime"))
            .await?
            .into_iter()
            .next()
            .map(|f| f.id);
        let id = match found {
            Some(id) => id,
            None => self.ensure_folder("root", &self.folder).await?,
        };
        l.app_root = Some(id.clone());
        self.save_layout(&l);
        Ok(id)
    }

    async fn start_session(&self, parent: &str, name: &str, total: u64) -> Result<String> {
        let url = self.api("/upload/drive/v3/files");
        let body = serde_json::json!({"name": name, "parents": [parent]});
        let resp = retry(&self.retry, "start upload", || async {
            self.send(|c| {
                c.post(&url)
                    .query(&[("uploadType", "resumable"), ("fields", STORED)])
                    .header("X-Upload-Content-Type", "application/octet-stream")
                    .header("X-Upload-Content-Length", total.to_string())
                    .json(&body)
            })
            .await
        })
        .await?;
        let session = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .ok_or_else(|| {
                Error::Backend("resumable upload response had no Location header".into())
            })?;
        // The upload address gets the access token with every chunk: it must be the Drive
        // API's own origin. Treat it as data from the network until checked.
        let u = url::Url::parse(&session)
            .map_err(|_| Error::Backend("Google returned an unreadable upload address".into()))?;
        self.endpoints.authorize(&u).map_err(|_| {
            Error::Auth(format!(
                "Google returned an upload address outside the Drive API ({}); refused",
                u.host_str().unwrap_or("?")
            ))
        })?;
        Ok(session)
    }

    pub fn load_layout_cache(path: &Path) -> bool {
        path.exists()
    }

    /// A stable id of the signed-in Google account (its permission id, not its address), so
    /// test tools can tell two accounts apart without handling the address.
    pub async fn account_id(&self) -> Result<Option<String>> {
        let url = self.api("/drive/v3/about");
        let resp = self
            .send(|c| c.get(&url).query(&[("fields", "user(permissionId)")]))
            .await?;
        let v: serde_json::Value = resp.json().await.map_err(map_reqwest)?;
        Ok(v["user"]["permissionId"].as_str().map(str::to_string))
    }

    /// Whether the signed-in account has the LockTight folder this Mac used last (its id is in
    /// `layout_cache`). `None` when this Mac has not used one yet. A different Google account
    /// answers that there is no such file.
    pub async fn has_known_folder(&self, layout_cache: &Path) -> Result<Option<bool>> {
        let known = std::fs::read(layout_cache)
            .ok()
            .and_then(|b| serde_json::from_slice::<Layout>(&b).ok())
            .and_then(|l| l.app_root);
        let Some(id) = known else { return Ok(None) };
        let url = self.api(&format!("/drive/v3/files/{id}"));
        match self.send(|c| c.get(&url).query(&[("fields", "id")])).await {
            Ok(_) => Ok(Some(true)),
            Err(Error::NotFound(_)) => Ok(Some(false)),
            Err(e) => Err(e),
        }
    }

    /// Folders inside the LockTight folder. The current layout never makes subfolders, so every
    /// folder found here was made by LockTight's pre-release layout (`vault-<id>/blobs/..`).
    /// `drive.file` hides folders the user made themselves, so those are never listed.
    pub async fn leftover_folders(&self) -> Result<Vec<LeftoverFolder>> {
        let root = self.app_folder().await?;
        let q = format!(
            "'{}' in parents and trashed = false and mimeType = '{FOLDER_MIME}'",
            q_escape(&root)
        );
        let mut out = Vec::new();
        for f in self.list_query(&q).await? {
            let (mut files, mut bytes) = (0u64, 0u64);
            let mut stack = vec![f.id.clone()];
            while let Some(dir) = stack.pop() {
                let q = format!("'{}' in parents and trashed = false", q_escape(&dir));
                for e in self.list_query(&q).await? {
                    if e.mime_type.as_deref() == Some(FOLDER_MIME) {
                        stack.push(e.id);
                    } else {
                        files += 1;
                        bytes += e
                            .size
                            .as_deref()
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(0);
                    }
                }
            }
            out.push(LeftoverFolder {
                id: f.id,
                name: f.name,
                files,
                bytes,
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }
}

/// A folder left inside the LockTight folder by the pre-release layout.
#[derive(Debug, Clone)]
pub struct LeftoverFolder {
    pub id: String,
    pub name: String,
    /// Files anywhere inside it, and their total size.
    pub files: u64,
    pub bytes: u64,
}

async fn send_authed(
    http: &reqwest::Client,
    tokens: &TokenProvider,
    mk: impl Fn(&reqwest::Client) -> reqwest::RequestBuilder,
) -> Result<reqwest::Response> {
    for attempt in 0..2 {
        let token = tokens.access_token().await?;
        let req = mk(http).bearer_auth(&token).build().map_err(map_reqwest)?;
        // The token goes only to the Drive API's own origin (no redirects are followed).
        tokens.endpoints.authorize(req.url())?;
        let sent = tokens.pace.wait(pace::units(&req)).await;
        let resp = http.execute(req).await.map_err(map_reqwest)?;
        if resp.status() == StatusCode::UNAUTHORIZED && attempt == 0 {
            tokens.invalidate();
            continue;
        }
        return classify(resp, &tokens.pace, sent).await;
    }
    Err(Error::Auth("Google rejected the access token twice".into()))
}

#[async_trait]
impl Backend for DriveBackend {
    fn describe(&self) -> String {
        format!("Google Drive (My Drive/{})", self.folder)
    }

    async fn prepare(&self) -> Result<()> {
        self.app_folder().await.map(|_| ())
    }

    async fn put_named(&self, kind: ObjectKind, name: &str, data: Bytes) -> Result<String> {
        let folder = self.app_folder().await?;
        if let Some(id) = self.find_child(&folder, name, false).await? {
            let url = self.api(&format!("/upload/drive/v3/files/{id}"));
            let sha = Sha256::digest(&data).into();
            retry(&self.retry, "update file", || async {
                let resp = self
                    .send(|c| {
                        c.patch(&url)
                            .query(&[("uploadType", "media"), ("fields", STORED)])
                            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                            .body(data.clone())
                    })
                    .await?;
                // The file keeps its id, so one that arrived wrong is simply written again.
                Stored::read(resp, &self.http, &self.tokens)
                    .await?
                    .is(data.len() as u64, &sha)
                    .map_err(Error::Transient)
            })
            .await?;
            return Ok(id);
        }
        self.create_named(kind, name, data).await
    }

    async fn create_named(&self, _kind: ObjectKind, name: &str, data: Bytes) -> Result<String> {
        let folder = self.app_folder().await?;
        let total = data.len() as u64;
        let chunk = UploadChunk {
            offset: 0,
            data,
            last: true,
        };
        let mut restarts = 0;
        loop {
            let session = self.start_session(&folder, name, total).await?;
            let mut up: Box<dyn BlobUpload> = Box::new(DriveUpload::new(self, session, total));
            let r = match upload_chunk_with_retry(&self.retry, &mut up, &chunk).await {
                Ok(()) => finish_with_retry(&self.retry, &mut up).await,
                Err(e) => {
                    up.abort().await;
                    Err(e)
                }
            };
            match r {
                Err(Error::UploadDamaged(why)) if restarts < MAX_RESTARTS => {
                    tracing::warn!("sending {name} again: {why}");
                    restarts += 1;
                }
                r => return r,
            }
        }
    }

    async fn get_named(&self, kind: ObjectKind, name: &str) -> Result<Option<Bytes>> {
        let folder = self.app_folder().await?;
        let Some(id) = self.find_child(&folder, name, false).await? else {
            return Ok(None);
        };
        let Some(data) = self.download_small(kind, &id).await? else {
            return Err(Error::Integrity(format!(
                "a LockTight file on Drive is far larger than it can be ({name})"
            )));
        };
        Ok(Some(data))
    }

    async fn get_copies(&self, kind: ObjectKind, name: &str) -> Result<Vec<(String, Bytes)>> {
        let folder = self.app_folder().await?;
        let mut out = Vec::new();
        for id in self.find_children(&folder, name, false).await? {
            let data = self.download_small(kind, &id).await?.unwrap_or_default();
            out.push((id, data));
        }
        Ok(out)
    }

    async fn list(&self) -> Result<Vec<ObjectInfo>> {
        let folder = self.app_folder().await?;
        let q = format!(
            "'{}' in parents and trashed = false and mimeType != '{FOLDER_MIME}'",
            q_escape(&folder)
        );
        Ok(self
            .list_query(&q)
            .await?
            .into_iter()
            .map(|f| ObjectInfo {
                size: f.size.as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
                id: f.id,
                name: f.name,
            })
            .collect())
    }

    async fn begin_blob(&self, blob_id: &[u8; 16], total: u64) -> Result<Box<dyn BlobUpload>> {
        let folder = self.app_folder().await?;
        let session = self
            .start_session(&folder, &blob_name(blob_id), total)
            .await?;
        Ok(Box::new(DriveUpload::new(self, session, total)))
    }

    async fn read_range(&self, id: &str, offset: u64, len: u64) -> Result<Bytes> {
        if len == 0 {
            return Ok(Bytes::new());
        }
        let url = self.api(&format!("/drive/v3/files/{id}"));
        let range = format!("bytes={}-{}", offset, offset + len - 1);
        let resp = self
            .send(|c| {
                c.get(&url)
                    .query(&[("alt", "media")])
                    .header(reqwest::header::RANGE, &range)
            })
            .await?;
        // 200 instead of 206: the server ignored the range and sends the file from its start.
        let skip = if resp.status() == StatusCode::OK {
            offset
        } else {
            0
        };
        let body = body_part(resp, skip, len).await?;
        if body.len() as u64 != len {
            return Err(Error::Transient(format!(
                "short read: wanted {len} bytes, got {}",
                body.len()
            )));
        }
        Ok(body)
    }

    async fn delete(&self, id: &str) -> Result<()> {
        let url = self.api(&format!("/drive/v3/files/{id}"));
        match self.send(|c| c.delete(&url)).await {
            Ok(_) | Err(Error::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Trashing a folder trashes everything in it.
    async fn trash(&self, id: &str) -> Result<()> {
        let url = self.api(&format!("/drive/v3/files/{id}"));
        let body = serde_json::json!({"trashed": true});
        match self
            .send(|c| c.patch(&url).query(&[("fields", "id")]).json(&body))
            .await
        {
            Ok(_) | Err(Error::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// The Google account's storage quota (`about.get`; allowed with the `drive.file` scope).
    async fn space(&self) -> Result<Option<crate::storage::Space>> {
        let url = self.api("/drive/v3/about");
        let about = retry(&self.retry, "storage quota", || {
            let url = url.clone();
            async move {
                self.send(|c| c.get(&url).query(&[("fields", "storageQuota")]))
                    .await?
                    .json::<About>()
                    .await
                    .map_err(map_reqwest)
            }
        })
        .await?;
        Ok(Some(about.storage_quota.space()))
    }
}

/// `about.get` with `fields=storageQuota`. Google sends the numbers as strings; `limit` is
/// missing when the account has no limit.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct About {
    storage_quota: StorageQuota,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StorageQuota {
    limit: Option<String>,
    usage: Option<String>,
    usage_in_drive_trash: Option<String>,
}

impl StorageQuota {
    fn space(&self) -> crate::storage::Space {
        let n = |s: &Option<String>| s.as_deref().and_then(|v| v.parse::<u64>().ok());
        let total = n(&self.limit);
        let used = n(&self.usage).unwrap_or(0);
        crate::storage::Space {
            service: "Google Drive".into(),
            total,
            used,
            free: total.map(|t| t.saturating_sub(used)),
            trash: n(&self.usage_in_drive_trash),
        }
    }
}

/// A file as Google stored it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Stored {
    id: String,
    size: Option<String>,
    /// Of the bytes that Google has. Its documentation says "if available".
    sha256_checksum: Option<String>,
}

impl Stored {
    /// Google's answer to an upload. If it does not name the checksum, ask for that once.
    async fn read(
        resp: reqwest::Response,
        http: &reqwest::Client,
        tokens: &TokenProvider,
    ) -> Result<Stored> {
        let stored: Stored = resp.json().await.map_err(map_reqwest)?;
        if stored.sha256_checksum.is_some() {
            return Ok(stored);
        }
        let url = format!("{}/drive/v3/files/{}", tokens.endpoints.api_base, stored.id);
        let resp = send_authed(http, tokens, |c| c.get(&url).query(&[("fields", STORED)])).await?;
        let stored: Stored = resp.json().await.map_err(map_reqwest)?;
        if stored.sha256_checksum.is_none() {
            tracing::debug!("Google gave no checksum for an upload, only its size");
        }
        Ok(stored)
    }

    /// Whether this is what was sent, or what is wrong with it.
    fn is(&self, len: u64, sha: &[u8; 32]) -> std::result::Result<(), String> {
        if let Some(n) = self.size.as_deref().and_then(|n| n.parse::<u64>().ok())
            && n != len
        {
            return Err(format!("Google stored {n} bytes of {len}"));
        }
        match &self.sha256_checksum {
            Some(c) if !c.eq_ignore_ascii_case(&hex(sha)) => {
                Err("Google's checksum of the stored file is a different one".into())
            }
            _ => Ok(()),
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

struct DriveUpload {
    /// For the session's small requests.
    http: reqwest::Client,
    /// For the blob's bytes.
    upload_http: reqwest::Client,
    stall: Duration,
    tokens: Arc<TokenProvider>,
    session: String,
    total: u64,
    confirmed: u64,
    needs_query: bool,
    /// Set once Google has the whole object, and has it as it was sent.
    file_id: Option<String>,
    /// The checksum of the first `hashed` bytes, as they were handed in.
    sha: Sha256,
    hashed: u64,
}

impl DriveUpload {
    fn new(b: &DriveBackend, session: String, total: u64) -> Self {
        DriveUpload {
            http: b.http.clone(),
            upload_http: b.upload_http.clone(),
            stall: STALL,
            tokens: b.tokens.clone(),
            session,
            total,
            confirmed: 0,
            needs_query: false,
            file_id: None,
            sha: Sha256::new(),
            hashed: 0,
        }
    }

    async fn handle(&mut self, resp: reqwest::Response) -> Result<()> {
        match resp.status().as_u16() {
            308 => {
                self.confirmed = resp
                    .headers()
                    .get(reqwest::header::RANGE)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|r| r.rsplit('-').next())
                    .and_then(|n| n.parse::<u64>().ok())
                    .map(|last| last.saturating_add(1))
                    .unwrap_or(0);
                Ok(())
            }
            200 | 201 => {
                let stored = Stored::read(resp, &self.http, &self.tokens).await?;
                self.compare(&stored).await?;
                self.file_id = Some(stored.id);
                self.confirmed = self.total;
                Ok(())
            }
            s => Err(Error::Backend(format!("unexpected upload status {s}"))),
        }
    }

    /// Compare the finished file with what was sent, by Google's own checksum of it. Until now
    /// the original is the only good copy, and later it may be gone. A copy that is wrong is
    /// deleted: it is seconds old, and nothing refers to it.
    async fn compare(&self, stored: &Stored) -> Result<()> {
        if self.hashed != self.total {
            return Err(Error::Backend(format!(
                "an upload of {} bytes was finished after {}",
                self.total, self.hashed
            )));
        }
        let Err(why) = stored.is(self.total, &self.sha.clone().finalize().into()) else {
            return Ok(());
        };
        let url = format!(
            "{}/drive/v3/files/{}",
            self.tokens.endpoints.api_base, stored.id
        );
        let gone = send_authed(&self.http, &self.tokens, |c| c.delete(&url)).await;
        if let Err(e) = gone {
            tracing::warn!("a damaged upload stays until the next Clean Up: {e}");
        }
        Err(Error::UploadDamaged(why))
    }

    /// Google answers "not found" for an upload it no longer knows.
    fn lost(e: Error) -> Error {
        match e {
            Error::NotFound(m) => Error::UploadLost(m),
            e => e,
        }
    }

    async fn query_status(&mut self) -> Result<()> {
        let range = format!("bytes */{}", self.total);
        let session = self.session.clone();
        let resp = send_authed(&self.http, &self.tokens, |c| {
            c.put(&session)
                .header(reqwest::header::CONTENT_RANGE, &range)
                .header(reqwest::header::CONTENT_LENGTH, 0)
        })
        .await
        .map_err(Self::lost)?;
        self.handle(resp).await?;
        self.needs_query = false;
        Ok(())
    }
}

#[async_trait]
impl BlobUpload for DriveUpload {
    async fn put_chunk(&mut self, chunk: &UploadChunk) -> Result<()> {
        // The same piece comes again after a failed try.
        if chunk.offset == self.hashed {
            self.sha.update(&chunk.data);
            self.hashed += chunk.data.len() as u64;
        }
        if self.needs_query {
            self.query_status().await?;
        }
        let end = chunk.offset + chunk.data.len() as u64;
        while self.confirmed < end {
            if self.confirmed < chunk.offset {
                return Err(Error::UploadLost(format!(
                    "Google has {} bytes, the next piece starts at {}",
                    self.confirmed, chunk.offset
                )));
            }
            let skip = (self.confirmed - chunk.offset) as usize;
            let data = chunk.data.slice(skip..);
            let start = self.confirmed;
            let range = format!(
                "bytes {}-{}/{}",
                start,
                start + data.len() as u64 - 1,
                self.total
            );
            let session = self.session.clone();
            let progress = Progress::new();
            let sent = send_authed(&self.upload_http, &self.tokens, |c| {
                c.put(&session)
                    .header(reqwest::header::CONTENT_RANGE, &range)
                    .header(reqwest::header::CONTENT_LENGTH, data.len())
                    .body(progress.body(data.clone()))
            });
            let done = match progress.watch(self.stall, sent).await {
                Ok(resp) => self.handle(resp).await,
                Err(e) => Err(e),
            };
            // Google may keep only part of a piece. When it keeps nothing at all, wait before the
            // next try, and give up after the usual number of them.
            let done = done.and_then(|()| {
                if self.confirmed == start {
                    return Err(Error::Transient("Google kept nothing of a piece".into()));
                }
                Ok(())
            });
            if let Err(e) = done {
                // Google may have more than we heard about, even the whole blob: ask first.
                self.needs_query |= e.is_transient() || matches!(e, Error::SignedOut);
                return Err(Self::lost(e));
            }
        }
        Ok(())
    }

    async fn finish(&mut self) -> Result<String> {
        if self.file_id.is_none() {
            self.query_status().await?;
        }
        self.file_id
            .clone()
            .ok_or_else(|| Error::Backend("upload did not complete".into()))
    }

    async fn abort(&mut self) {
        if self.file_id.is_some() {
            return;
        }
        let session = self.session.clone();
        let _ = self.http.delete(&session).send().await;
    }
}

#[cfg(test)]
mod endpoint_tests {
    use super::*;

    #[test]
    fn only_googles_https_addresses_are_approved() {
        assert!(DriveEndpoints::default().check().is_ok());
        let bad = [
            "http://www.googleapis.com",
            "https://evil.example",
            "https://www.googleapis.com.evil.example",
            "https://www.googleapis.com:8443",
            "https://user@www.googleapis.com",
            "http://127.0.0.1:8080",
        ];
        for b in bad {
            let e = DriveEndpoints {
                api_base: b.into(),
                ..Default::default()
            };
            assert!(e.check().is_err(), "{b} was approved");
        }
        let e = DriveEndpoints {
            token_url: "https://evil.example/token".into(),
            ..Default::default()
        };
        assert!(e.check().is_err());
        // A test server on this Mac only with the test-build allowance.
        let t = DriveEndpoints {
            api_base: "http://127.0.0.1:8080".into(),
            token_url: "http://127.0.0.1:8080/token".into(),
            auth_url: "http://127.0.0.1:8080/auth".into(),
            allow_loopback: true,
        };
        assert!(t.check().is_ok());
    }

    #[test]
    fn the_access_token_goes_only_to_the_api_origin() {
        let e = DriveEndpoints::default();
        let ok = url::Url::parse("https://www.googleapis.com/upload/drive/v3/files?upload_id=1")
            .unwrap();
        assert!(e.authorize(&ok).is_ok());
        for b in [
            "https://oauth2.googleapis.com/x",
            "https://uploads.example.net/session",
            "http://www.googleapis.com/x",
            "https://www.googleapis.com:444/x",
        ] {
            assert!(e.authorize(&url::Url::parse(b).unwrap()).is_err(), "{b}");
        }
    }
}

/// Lost, slow and dead connections, against small servers that behave badly on purpose.
#[cfg(test)]
mod connection_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    async fn listen() -> (TcpListener, String) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        (l, base)
    }

    /// Reads a request's head; returns its Content-Length and the body bytes read with it.
    async fn read_head(s: &mut TcpStream) -> (usize, usize) {
        let mut buf = Vec::new();
        loop {
            let mut b = [0u8; 1024];
            let n = s.read(&mut b).await.unwrap();
            assert!(n > 0, "closed inside the head");
            buf.extend_from_slice(&b[..n]);
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..i]).to_lowercase();
                assert!(!head.contains("transfer-encoding"), "{head}");
                let len = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "))
                    .map_or(0, |v| v.parse().unwrap());
                return (len, buf.len() - i - 4);
            }
        }
    }

    fn upload(base: &str, total: usize, stall: Duration) -> DriveUpload {
        let http = http_client().unwrap();
        let endpoints = DriveEndpoints {
            api_base: base.into(),
            token_url: format!("{base}/token"),
            auth_url: format!("{base}/auth"),
            allow_loopback: true,
        };
        let client = OAuthClient {
            client_id: "test".into(),
            client_secret: "test".into(),
        };
        let tokens = TokenProvider::new(http.clone(), endpoints, client, "test".into());
        let hour = Instant::now() + Duration::from_secs(3600);
        *tokens.cached.lock().unwrap() = Some(("test".into(), hour));
        DriveUpload {
            http,
            upload_http: upload_client().build().unwrap(),
            stall,
            tokens: Arc::new(tokens),
            session: format!("{base}/upload/session/1"),
            total: total as u64,
            confirmed: 0,
            needs_query: false,
            file_id: None,
            sha: Sha256::new(),
            hashed: 0,
        }
    }

    fn chunk(len: usize) -> UploadChunk {
        UploadChunk {
            offset: 0,
            data: Bytes::from(vec![7u8; len]),
            last: true,
        }
    }

    #[tokio::test]
    async fn an_answer_cut_off_is_a_lost_connection_and_bad_json_is_not() {
        let (l, base) = listen().await;
        tokio::spawn(async move {
            for answer in [
                "HTTP/1.1 200 OK\r\ncontent-length: 1000\r\n\r\n{\"id\":",
                "HTTP/1.1 200 OK\r\ncontent-length: 7\r\n\r\nnot one",
            ] {
                let (mut s, _) = l.accept().await.unwrap();
                read_head(&mut s).await;
                s.write_all(answer.as_bytes()).await.unwrap();
            }
        });
        let http = http_client().unwrap();
        let get = || async { http.get(&base).send().await.unwrap() };
        let cut = get().await.json::<serde_json::Value>().await.unwrap_err();
        let cut = map_reqwest(cut);
        assert!(cut.is_network(), "{cut:?}");
        let bad = get().await.json::<serde_json::Value>().await.unwrap_err();
        let bad = map_reqwest(bad);
        assert!(!bad.is_transient(), "{bad:?}");
    }

    /// Answers with more or less than was asked for never crash LockTight or fill its memory.
    #[tokio::test]
    async fn an_answer_of_the_wrong_length_is_cut_or_refused() {
        let (l, base) = listen().await;
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                read_head(&mut s).await;
                let head =
                    "HTTP/1.1 200 OK\r\ncontent-length: 10\r\nconnection: close\r\n\r\n0123456789";
                let _ = s.write_all(head.as_bytes()).await;
            }
        });
        let http = http_client().unwrap();
        for (skip, len, want) in [
            (0, 10, "0123456789"),
            (0, 4, "0123"),
            (3, 4, "3456"),
            (8, 5, "89"), // longer than `len`, but it ends too early
            (50, 5, ""),
        ] {
            let r = http.get(&base).send().await.unwrap();
            let got = body_part(r, skip, len).await.unwrap();
            assert_eq!(got, want.as_bytes(), "{skip} {len}");
        }
        assert!(max_size(ObjectKind::Lock) < max_size(ObjectKind::Catalog));
    }

    /// Google answers every piece with "I have nothing": the piece is not sent again at once.
    #[tokio::test]
    async fn an_upload_google_keeps_nothing_of_is_not_repeated_without_a_pause() {
        let (l, base) = listen().await;
        let seen = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let count = seen.clone();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                let count = count.clone();
                tokio::spawn(async move {
                    let (total, mut got) = read_head(&mut s).await;
                    let mut buf = vec![0u8; 64 * 1024];
                    while got < total {
                        got += s.read(&mut buf).await.unwrap();
                    }
                    count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let a = "HTTP/1.1 308 Resume Incomplete\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                    let _ = s.write_all(a.as_bytes()).await;
                });
            }
        });
        let mut up = upload(&base, 256 * 1024, STALL);
        let piece = chunk(256 * 1024);
        let work = up.put_chunk(&piece);
        let e = tokio::time::timeout(Duration::from_secs(10), work)
            .await
            .expect("must not try forever")
            .unwrap_err();
        assert!(e.is_transient(), "{e:?}");
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// The limit is on silence, not on the whole chunk: this one takes several times longer.
    ///
    /// macOS buffers up to 8 MiB between the two ends (4 MiB each), and the client cannot see that
    /// part leave. So the chunk is much larger than the buffers, and at this speed they empty in a
    /// third of the limit.
    #[tokio::test]
    async fn a_slow_upload_is_not_cut_off_while_it_moves() {
        const PER_SECOND: f64 = 24.0 * 1024.0 * 1024.0;
        let (l, base) = listen().await;
        let len = 64 * 1024 * 1024;
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let (total, mut got) = read_head(&mut s).await;
            assert_eq!(total, len);
            let start = tokio::time::Instant::now();
            let mut buf = vec![0u8; 256 * 1024];
            while got < total {
                let n = s.read(&mut buf).await.unwrap();
                assert!(n > 0, "closed after {got} of {total} bytes");
                got += n;
                // By the clock and not per read, so small reads or a busy Mac do not slow it down.
                let due = Duration::from_secs_f64(got as f64 / PER_SECOND);
                tokio::time::sleep_until(start + due).await;
            }
            let sum = hex(&Sha256::digest(vec![7u8; len]));
            let body = format!(r#"{{"id":"a","size":"{len}","sha256Checksum":"{sum}"}}"#);
            let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
            s.write_all((head + &body).as_bytes()).await.unwrap();
        });
        let stall = Duration::from_secs(1);
        let mut up = upload(&base, len, stall);
        let t = Instant::now();
        up.put_chunk(&chunk(len)).await.unwrap();
        assert!(t.elapsed() > stall * 2, "too fast to show anything");
        assert_eq!(up.file_id.as_deref(), Some("a"));
    }

    #[tokio::test]
    async fn an_upload_that_stops_moving_is_given_up_and_asks_what_arrived() {
        let (l, base) = listen().await;
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            read_head(&mut s).await;
            std::future::pending::<()>().await; // holds the connection open, reads nothing more
        });
        let len = 32 * 1024 * 1024;
        let mut up = upload(&base, len, Duration::from_millis(300));
        let whole = chunk(len);
        let work = up.put_chunk(&whole);
        let e = tokio::time::timeout(Duration::from_secs(20), work)
            .await
            .expect("must give up by itself")
            .unwrap_err();
        assert!(e.is_network(), "{e:?}");
        assert!(up.needs_query);
    }

    /// A setup step was skipped: the owner gets the step, and not Google's raw answer.
    #[tokio::test]
    async fn a_drive_api_that_is_off_says_what_to_do() {
        let answer = |reason: &str| {
            let body = format!(
                r#"{{"error":{{"code":403,"message":"Google Drive API has not been used in project 1 before or it is disabled.","errors":[{{"reason":"{reason}"}}]}}}}"#
            );
            let r = http::Response::builder().status(403).body(body).unwrap();
            reqwest::Response::from(r)
        };
        let now = tokio::time::Instant::now();
        let e = classify(answer("accessNotConfigured"), &Pace::new(), now).await;
        let e = e.unwrap_err();
        assert!(matches!(e, Error::ApiOff), "{e:?}");
        assert!(!e.is_transient(), "waiting does not help");
        assert!(e.to_string().contains("library/drive.googleapis.com"));
        let e = classify(answer("insufficientPermissions"), &Pace::new(), now).await;
        assert!(matches!(e, Err(Error::Backend(_))));
    }

    /// The network goes away without a word (Wi-Fi change, sleep). Requests share the HTTP/2
    /// connection, so it has to be dropped for the next one to work.
    #[tokio::test]
    async fn a_dead_http2_connection_is_dropped_and_replaced() {
        let (l, base) = listen().await;
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let _dead = h2::server::handshake(s).await.unwrap(); // never answers again
            let (s, _) = l.accept().await.unwrap();
            let mut live = h2::server::handshake(s).await.unwrap();
            while let Some(req) = live.accept().await {
                let (_, mut respond) = req.unwrap();
                let ok = http::Response::new(());
                let mut body = respond.send_response(ok, false).unwrap();
                body.send_data(Bytes::from_static(b"back"), true).unwrap();
            }
        });
        let http = shared_client(Duration::from_millis(200), Duration::from_millis(300))
            .http2_prior_knowledge()
            .build()
            .unwrap();
        let first = tokio::time::timeout(Duration::from_secs(20), http.get(&base).send())
            .await
            .expect("must notice by itself");
        let e = map_reqwest(first.unwrap_err());
        assert!(e.is_network(), "{e:?}");
        let again = http.get(&base).send().await.unwrap();
        assert_eq!(again.bytes().await.unwrap(), &b"back"[..]);
    }
}
