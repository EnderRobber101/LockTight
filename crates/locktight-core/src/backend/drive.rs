//! Google Drive backend (Drive API v3) with Bring-Your-Own OAuth client.
//!
//! * OAuth 2.0 for desktop apps: loopback redirect on 127.0.0.1, PKCE (S256), scope
//!   `drive.file` (the app can only see files it created; no restricted-scope audit needed).
//! * Refresh token stored in the macOS Keychain.
//! * Blobs uploaded with resumable sessions in 256 KiB-aligned chunks (32 MiB PUTs by default);
//!   interrupted chunks are resumed by querying the session's committed range.
//! * Downloads use HTTP `Range` requests over a shared HTTP/2 connection pool.
//! * 429 / 5xx / 403 rate-limit responses map to `Error::Transient`, which the engine retries with
//!   exponential backoff and jitter.

use super::*;
use crate::consts::{APP_NAME, BUNDLE_ID};
use crate::format::{blob_name, parse_blob_name, shard_of};
use base64::Engine as _;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex as StdMutex;
use std::time::Instant;
use tokio::sync::Mutex;

pub const DRIVE_SCOPE: &str = "https://www.googleapis.com/auth/drive.file";
const FOLDER_MIME: &str = "application/vnd.google-apps.folder";

#[derive(Clone, Debug)]
pub struct DriveEndpoints {
    pub api_base: String,
    pub token_url: String,
    pub auth_url: String,
}

impl Default for DriveEndpoints {
    fn default() -> Self {
        DriveEndpoints {
            api_base: "https://www.googleapis.com".into(),
            token_url: "https://oauth2.googleapis.com/token".into(),
            auth_url: "https://accounts.google.com/o/oauth2/v2/auth".into(),
        }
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
                "this is a 'Web application' OAuth client; create a 'Desktop app' client instead".into(),
            ));
        }
        let i = o
            .installed
            .ok_or_else(|| Error::Invalid("client secret JSON has no 'installed' section".into()))?;
        Ok(OAuthClient { client_id: i.client_id, client_secret: i.client_secret })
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
                match security_framework::passwords::get_generic_password(&Self::service(), client_id) {
                    Ok(b) => Ok(Some(String::from_utf8_lossy(&b).to_string())),
                    Err(_) => Ok(None),
                }
            }
            #[cfg(not(target_os = "macos"))]
            TokenStore::Keychain => Err(Error::Invalid("Keychain is only available on macOS".into())),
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
            TokenStore::Keychain => Err(Error::Invalid("Keychain is only available on macOS".into())),
            TokenStore::File(p) => {
                use std::os::unix::fs::OpenOptionsExt;
                if let Some(d) = p.parent() {
                    std::fs::create_dir_all(d)?;
                }
                let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(p)?;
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
    refresh_token: String,
    cached: StdMutex<Option<(String, Instant)>>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: Option<u64>,
    refresh_token: Option<String>,
}

impl TokenProvider {
    pub fn new(http: reqwest::Client, endpoints: DriveEndpoints, client: OAuthClient, refresh_token: String) -> Self {
        TokenProvider { http, endpoints, client, refresh_token, cached: StdMutex::new(None) }
    }

    pub async fn access_token(&self) -> Result<String> {
        if let Some((t, exp)) = self.cached.lock().unwrap().as_ref()
            && Instant::now() < *exp
        {
            return Ok(t.clone());
        }
        let resp = self
            .http
            .post(&self.endpoints.token_url)
            .form(&[
                ("client_id", self.client.client_id.as_str()),
                ("client_secret", self.client.client_secret.as_str()),
                ("refresh_token", self.refresh_token.as_str()),
                ("grant_type", "refresh_token"),
            ])
            .send()
            .await
            .map_err(map_reqwest)?;
        let status = resp.status();
        if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
            return Err(Error::Transient(format!("token endpoint returned {status}")));
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(Error::Auth(format!(
                "refreshing the Google access token failed ({status}): {body}. Run `locktight drive login` again."
            )));
        }
        let tr: TokenResponse = resp.json().await.map_err(map_reqwest)?;
        let ttl = tr.expires_in.unwrap_or(3600).saturating_sub(120);
        *self.cached.lock().unwrap() = Some((tr.access_token.clone(), Instant::now() + Duration::from_secs(ttl)));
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://127.0.0.1:{port}");
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let verifier = b64.encode(crate::crypto::random_array::<48>());
    let challenge = b64.encode(crate::crypto::sha256(verifier.as_bytes()));
    let state = hex::encode(crate::crypto::random_array::<16>());

    let mut url = url::Url::parse(&endpoints.auth_url).map_err(|e| Error::Invalid(e.to_string()))?;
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
            let (mut sock, _) = listener.accept().await?;
            let mut buf = vec![0u8; 16 * 1024];
            let mut n = 0;
            while n < buf.len() {
                let r = sock.read(&mut buf[n..]).await?;
                if r == 0 {
                    break;
                }
                n += r;
                if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
            let parsed = url::Url::parse(&format!("http://127.0.0.1{path}")).ok();
            let params: HashMap<String, String> =
                parsed.map(|u| u.query_pairs().into_owned().collect()).unwrap_or_default();
            let (body, result) = if let Some(err) = params.get("error") {
                (format!("Authorization failed: {err}. You can close this tab."), Some(Err(Error::Auth(err.clone()))))
            } else if let Some(code) = params.get("code") {
                if params.get("state") != Some(&state) {
                    // Not our redirect (a stale tab or another page probing localhost): ignore it
                    // and keep waiting for the genuine one.
                    ("This sign-in link is not valid; please use the window LockTight opened.".to_string(), None)
                } else {
                    (format!("{APP_NAME} is now connected to Google Drive. You can close this tab."), Some(Ok(code.clone())))
                }
            } else {
                ("Waiting for Google sign-in...".to_string(), None)
            };
            let html = format!("<html><body style=\"font-family:-apple-system\"><h2>{body}</h2></body></html>");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                html.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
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
    tr.refresh_token
        .ok_or_else(|| Error::Auth("Google did not return a refresh token; revoke access and retry".into()))
}

pub fn http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(30))
        .read_timeout(Duration::from_secs(180))
        .pool_max_idle_per_host(16)
        .user_agent(format!("{APP_NAME}/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| Error::Backend(e.to_string()))
}

fn map_reqwest(e: reqwest::Error) -> Error {
    if e.is_timeout() || e.is_connect() || e.is_request() || e.is_body() {
        Error::Transient(format!("network error: {e}"))
    } else {
        Error::Backend(format!("HTTP error: {e}"))
    }
}

async fn classify(resp: reqwest::Response) -> Result<reqwest::Response> {
    let status = resp.status();
    if status.is_success() || status.as_u16() == 308 {
        return Ok(resp);
    }
    let body = resp.text().await.unwrap_or_default();
    let msg = format!("Drive API {status}: {}", body.chars().take(400).collect::<String>());
    Err(match status.as_u16() {
        429 | 500 | 502 | 503 | 504 => Error::Transient(msg),
        403 if body.contains("rateLimitExceeded") || body.contains("userRateLimitExceeded") => Error::Transient(msg),
        401 => Error::Auth(msg),
        404 => Error::NotFound(msg),
        _ => Error::Backend(msg),
    })
}

// ------------------------------------------------------------------------------------------------
// Backend
// ------------------------------------------------------------------------------------------------

#[derive(Default, Clone, Serialize, Deserialize)]
struct Layout {
    app_root: Option<String>,
    vault: Option<String>,
    catalog: Option<String>,
    blobs: Option<String>,
    shards: HashMap<String, String>,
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
    tokens: Arc<TokenProvider>,
    endpoints: DriveEndpoints,
    vault_folder: String,
    layout: Mutex<Layout>,
    layout_cache: Option<PathBuf>,
    retry: RetryPolicy,
}

fn q_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

impl DriveBackend {
    pub fn new(
        http: reqwest::Client,
        tokens: Arc<TokenProvider>,
        endpoints: DriveEndpoints,
        vault_id: &[u8; 16],
        layout_cache: Option<PathBuf>,
        retry: RetryPolicy,
    ) -> Self {
        let layout = layout_cache
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        DriveBackend {
            http,
            tokens,
            endpoints,
            vault_folder: vault_folder_name(vault_id),
            layout: Mutex::new(layout),
            layout_cache,
            retry,
        }
    }

    fn api(&self, path: &str) -> String {
        format!("{}{}", self.endpoints.api_base, path)
    }

    async fn send(&self, mk: impl Fn(&reqwest::Client) -> reqwest::RequestBuilder) -> Result<reqwest::Response> {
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
            let resp = retry(&self.retry, "list", || {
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
                    .await
                }
            })
            .await?;
            let fl: FileList = resp.json().await.map_err(map_reqwest)?;
            out.extend(fl.files);
            match fl.next_page_token {
                Some(t) => page = Some(t),
                None => return Ok(out),
            }
        }
    }

    async fn find_child(&self, parent: &str, name: &str, folder: bool) -> Result<Option<String>> {
        let mut q = format!("name = '{}' and '{}' in parents and trashed = false", q_escape(name), q_escape(parent));
        if folder {
            q.push_str(&format!(" and mimeType = '{FOLDER_MIME}'"));
        }
        // If a lost response ever left duplicates behind, every Mac picks the oldest one.
        Ok(self.list_query_ordered(&q, Some("createdTime")).await?.into_iter().next().map(|f| f.id))
    }

    async fn create_folder(&self, parent: &str, name: &str) -> Result<String> {
        #[derive(Deserialize)]
        struct Id {
            id: String,
        }
        let url = self.api("/drive/v3/files");
        let body = serde_json::json!({"name": name, "mimeType": FOLDER_MIME, "parents": [parent]});
        let resp = self.send(|c| c.post(&url).query(&[("fields", "id")]).json(&body)).await?;
        Ok(resp.json::<Id>().await.map_err(map_reqwest)?.id)
    }

    /// Find or create a folder. A create whose response was lost may still have succeeded, so
    /// after a transient failure look again before creating another one.
    async fn ensure_folder(&self, parent: &str, name: &str) -> Result<String> {
        let mut attempt = 0;
        loop {
            if let Some(id) = self.find_child(parent, name, true).await? {
                return Ok(id);
            }
            match self.create_folder(parent, name).await {
                Ok(id) => return Ok(id),
                Err(e) if e.is_transient() && attempt + 1 < self.retry.max_attempts => {
                    tokio::time::sleep(self.retry.delay(attempt)).await;
                    attempt += 1;
                }
                Err(e) => return Err(e),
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

    async fn layout(&self) -> Result<Layout> {
        let mut l = self.layout.lock().await;
        if l.vault.is_none() || l.catalog.is_none() || l.blobs.is_none() {
            let app = match &l.app_root {
                Some(a) => a.clone(),
                None => self.ensure_folder("root", APP_NAME).await?,
            };
            let vault = self.ensure_folder(&app, &self.vault_folder).await?;
            let catalog = self.ensure_folder(&vault, "catalog").await?;
            let blobs = self.ensure_folder(&vault, "blobs").await?;
            *l = Layout { app_root: Some(app), vault: Some(vault), catalog: Some(catalog), blobs: Some(blobs), shards: l.shards.clone() };
            self.save_layout(&l);
        }
        Ok(l.clone())
    }

    async fn shard_folder(&self, shard: &str) -> Result<String> {
        let blobs = self.layout().await?.blobs.unwrap();
        let mut l = self.layout.lock().await;
        if let Some(id) = l.shards.get(shard) {
            return Ok(id.clone());
        }
        let id = self.ensure_folder(&blobs, shard).await?;
        l.shards.insert(shard.to_string(), id.clone());
        self.save_layout(&l);
        Ok(id)
    }

    async fn folder_for(&self, kind: ObjectKind) -> Result<String> {
        let l = self.layout().await?;
        Ok(match kind {
            ObjectKind::Catalog => l.catalog.unwrap(),
            ObjectKind::Blob => l.blobs.unwrap(),
            ObjectKind::VaultConfig | ObjectKind::Lock => l.vault.unwrap(),
        })
    }

    async fn start_session(&self, parent: &str, name: &str, total: u64) -> Result<String> {
        let url = self.api("/upload/drive/v3/files");
        let body = serde_json::json!({"name": name, "parents": [parent]});
        let resp = retry(&self.retry, "start upload", || async {
            self.send(|c| {
                c.post(&url)
                    .query(&[("uploadType", "resumable"), ("fields", "id")])
                    .header("X-Upload-Content-Type", "application/octet-stream")
                    .header("X-Upload-Content-Length", total.to_string())
                    .json(&body)
            })
            .await
        })
        .await?;
        resp.headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .ok_or_else(|| Error::Backend("resumable upload response had no Location header".into()))
    }

    /// Vault ids under the LockTight folder of this Google account.
    pub async fn list_vaults(&self) -> Result<Vec<[u8; 16]>> {
        let Some(app) = self.find_child("root", APP_NAME, true).await? else {
            return Ok(vec![]);
        };
        let q = format!("'{}' in parents and trashed = false and mimeType = '{FOLDER_MIME}'", q_escape(&app));
        Ok(self
            .list_query(&q)
            .await?
            .into_iter()
            .filter_map(|f| f.name.strip_prefix("vault-").and_then(|h| hex::decode(h).ok()))
            .filter_map(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
            .collect())
    }

    pub fn load_layout_cache(path: &Path) -> bool {
        path.exists()
    }
}

async fn send_authed(
    http: &reqwest::Client,
    tokens: &TokenProvider,
    mk: impl Fn(&reqwest::Client) -> reqwest::RequestBuilder,
) -> Result<reqwest::Response> {
    for attempt in 0..2 {
        let token = tokens.access_token().await?;
        let resp = mk(http).bearer_auth(&token).send().await.map_err(map_reqwest)?;
        if resp.status() == StatusCode::UNAUTHORIZED && attempt == 0 {
            tokens.invalidate();
            continue;
        }
        return classify(resp).await;
    }
    Err(Error::Auth("Google rejected the access token twice".into()))
}

#[async_trait]
impl Backend for DriveBackend {
    fn describe(&self) -> String {
        format!("Google Drive (My Drive/{APP_NAME}/{})", self.vault_folder)
    }

    async fn prepare(&self) -> Result<()> {
        self.layout().await.map(|_| ())
    }

    async fn put_named(&self, kind: ObjectKind, name: &str, data: Bytes) -> Result<String> {
        let folder = self.folder_for(kind).await?;
        if let Some(id) = self.find_child(&folder, name, false).await? {
            let url = self.api(&format!("/upload/drive/v3/files/{id}"));
            retry(&self.retry, "update file", || async {
                self.send(|c| {
                    c.patch(&url)
                        .query(&[("uploadType", "media"), ("fields", "id")])
                        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                        .body(data.clone())
                })
                .await
            })
            .await?;
            return Ok(id);
        }
        let total = data.len() as u64;
        let session = self.start_session(&folder, name, total).await?;
        let mut up: Box<dyn BlobUpload> = Box::new(DriveUpload::new(self, session, total));
        let chunk = UploadChunk { offset: 0, data, last: true };
        if let Err(e) = upload_chunk_with_retry(&self.retry, &mut up, &chunk).await {
            up.abort().await;
            return Err(e);
        }
        finish_with_retry(&self.retry, &mut up).await
    }

    async fn get_named(&self, kind: ObjectKind, name: &str) -> Result<Option<Bytes>> {
        let folder = self.folder_for(kind).await?;
        let Some(id) = self.find_child(&folder, name, false).await? else {
            return Ok(None);
        };
        let url = self.api(&format!("/drive/v3/files/{id}"));
        let resp = retry(&self.retry, "download", || async {
            self.send(|c| c.get(&url).query(&[("alt", "media")])).await
        })
        .await?;
        Ok(Some(resp.bytes().await.map_err(map_reqwest)?))
    }

    async fn list(&self, kind: ObjectKind) -> Result<Vec<ObjectInfo>> {
        let folder = self.folder_for(kind).await?;
        let to_info = |f: FileEntry| ObjectInfo {
            size: f.size.as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
            id: f.id,
            name: f.name,
        };
        let q = format!("'{}' in parents and trashed = false", q_escape(&folder));
        let entries = self.list_query(&q).await?;
        match kind {
            ObjectKind::Blob => {
                let mut out = Vec::new();
                for shard in entries.into_iter().filter(|f| f.mime_type.as_deref() == Some(FOLDER_MIME)) {
                    self.layout.lock().await.shards.insert(shard.name.clone(), shard.id.clone());
                    let q = format!("'{}' in parents and trashed = false", q_escape(&shard.id));
                    out.extend(
                        self.list_query(&q).await?.into_iter().filter(|f| parse_blob_name(&f.name).is_some()).map(to_info),
                    );
                }
                Ok(out)
            }
            ObjectKind::Catalog => {
                Ok(entries.into_iter().filter(|f| parse_catalog_name(&f.name).is_some()).map(to_info).collect())
            }
            ObjectKind::VaultConfig => Ok(entries.into_iter().filter(|f| f.name == VAULT_CONFIG_NAME).map(to_info).collect()),
            ObjectKind::Lock => Ok(entries.into_iter().filter(|f| f.name == LOCK_NAME).map(to_info).collect()),
        }
    }

    async fn begin_blob(&self, blob_id: &[u8; 16], total: u64) -> Result<Box<dyn BlobUpload>> {
        let folder = self.shard_folder(&shard_of(blob_id)).await?;
        let session = self.start_session(&folder, &blob_name(blob_id), total).await?;
        Ok(Box::new(DriveUpload::new(self, session, total)))
    }

    async fn read_range(&self, id: &str, offset: u64, len: u64) -> Result<Bytes> {
        if len == 0 {
            return Ok(Bytes::new());
        }
        let url = self.api(&format!("/drive/v3/files/{id}"));
        let range = format!("bytes={}-{}", offset, offset + len - 1);
        let resp = self
            .send(|c| c.get(&url).query(&[("alt", "media")]).header(reqwest::header::RANGE, &range))
            .await?;
        let status = resp.status();
        let body = resp.bytes().await.map_err(map_reqwest)?;
        let body = if status == StatusCode::OK && body.len() as u64 > len {
            // Server ignored the Range header; slice locally.
            body.slice(offset as usize..(offset + len) as usize)
        } else {
            body
        };
        if body.len() as u64 != len {
            return Err(Error::Transient(format!("short read: wanted {len} bytes, got {}", body.len())));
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
}

struct DriveUpload {
    http: reqwest::Client,
    tokens: Arc<TokenProvider>,
    session: String,
    total: u64,
    confirmed: u64,
    needs_query: bool,
    file_id: Option<String>,
}

impl DriveUpload {
    fn new(b: &DriveBackend, session: String, total: u64) -> Self {
        DriveUpload {
            http: b.http.clone(),
            tokens: b.tokens.clone(),
            session,
            total,
            confirmed: 0,
            needs_query: false,
            file_id: None,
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
                    .map(|last| last + 1)
                    .unwrap_or(0);
                Ok(())
            }
            200 | 201 => {
                #[derive(Deserialize)]
                struct Id {
                    id: String,
                }
                let id: Id = resp.json().await.map_err(map_reqwest)?;
                self.file_id = Some(id.id);
                self.confirmed = self.total;
                Ok(())
            }
            s => Err(Error::Backend(format!("unexpected upload status {s}"))),
        }
    }

    async fn query_status(&mut self) -> Result<()> {
        let range = format!("bytes */{}", self.total);
        let session = self.session.clone();
        let resp = send_authed(&self.http, &self.tokens, |c| {
            c.put(&session).header(reqwest::header::CONTENT_RANGE, &range).header(reqwest::header::CONTENT_LENGTH, 0)
        })
        .await?;
        self.handle(resp).await?;
        self.needs_query = false;
        Ok(())
    }
}

#[async_trait]
impl BlobUpload for DriveUpload {
    async fn put_chunk(&mut self, chunk: &UploadChunk) -> Result<()> {
        if self.needs_query {
            self.query_status().await?;
        }
        let end = chunk.offset + chunk.data.len() as u64;
        while self.confirmed < end {
            if self.confirmed < chunk.offset {
                return Err(Error::Backend(format!(
                    "upload gap: server has {} bytes, chunk starts at {}",
                    self.confirmed, chunk.offset
                )));
            }
            let skip = (self.confirmed - chunk.offset) as usize;
            let data = chunk.data.slice(skip..);
            let start = self.confirmed;
            let range = format!("bytes {}-{}/{}", start, start + data.len() as u64 - 1, self.total);
            let session = self.session.clone();
            let result = send_authed(&self.http, &self.tokens, |c| {
                c.put(&session).header(reqwest::header::CONTENT_RANGE, &range).body(data.clone())
            })
            .await;
            match result {
                Ok(resp) => self.handle(resp).await?,
                Err(e) => {
                    if e.is_transient() {
                        self.needs_query = true;
                    }
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    async fn finish(&mut self) -> Result<String> {
        if self.file_id.is_none() {
            self.query_status().await?;
        }
        self.file_id.clone().ok_or_else(|| Error::Backend("upload did not complete".into()))
    }

    async fn abort(&mut self) {
        if self.file_id.is_some() {
            return;
        }
        let session = self.session.clone();
        let _ = self.http.delete(&session).send().await;
    }
}
