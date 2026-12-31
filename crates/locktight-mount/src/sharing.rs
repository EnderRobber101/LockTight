//! Local Sharing of an unlocked vault: its settings, when it runs, and what the app shows of it.
//!
//! The server is in `locktight-share`. Here it gets the vault, the addresses of this Mac and the
//! settings, which are encrypted in the vault's folder on this Mac (`sharing.enc`). Whatever
//! changes, [`Sharing::settle`] makes what runs match the settings.

use crate::bonjour::{Announcer, Service};
use crate::fs::{MountFs, VaultShare};
use crate::networks::{self, Address, Kind, chosen};
use locktight_core::crypto::{SecretKey32, random_array};
use locktight_core::{Error, Result};
use locktight_share::acl::{self, CompiledAcl};
use locktight_share::tls::{generate_self_signed, missing_ips};
use locktight_share::tracker::{IpLogQuery, IpSummary, unix_now};
use locktight_share::{
    AclDecision, AclMode, ConnectionTracker, DEFAULT_PORT, EntryKind, IpNet, LockBehavior,
    ShareConfig, ShareEntry, ShareError, ShareEvent, ShareFs, ShareHandle, ShareMode, ShareServer,
    StoredTls, Timing, load_encrypted_config, port_is_free, save_encrypted_config,
    validate_root_path, validate_slug,
};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

pub const FILE: &str = "sharing.enc";
/// Settings that could not be read, after the person decided to start over.
const OLD_FILE: &str = "sharing.enc.old";
/// How often it looks for other networks and for folders that are gone.
const LOOK_AGAIN: Duration = Duration::from_secs(3);
/// How long a change that a device has begun may still take when sharing ends.
const LET_GO: Duration = Duration::from_secs(3);
/// A device that was turned away is a news item for this long.
const LATELY: i64 = 10 * 60;
/// The app says when the Mac goes to sleep and when it is awake again. If it never says the
/// second, sharing goes on after the Mac was awake for this long. During sleep macOS wakes up for
/// some seconds now and then, and nobody should come in then.
const NOT_ASLEEP: Duration = Duration::from_secs(90);
/// The person is told when the certificate is only good for this long.
const ENDS_SOON: i64 = 30 * 86_400;

/// What the app asks for. Every change is answered with the new [`SharingState`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case")]
pub enum Ask {
    State,
    Turn {
        on: bool,
    },
    Set {
        change: Change,
    },
    /// Add a share, or change the one with this id.
    Share {
        share: ShareInput,
    },
    ShareOn {
        id: String,
        on: bool,
    },
    RemoveShare {
        id: String,
    },
    /// The password of a share. It is in no other answer.
    Password {
        id: String,
    },
    /// One page of the devices that were here or tried to be.
    Devices {
        #[serde(default)]
        query: IpLogQuery,
    },
    ClearDevices,
    /// Let in an address or a network.
    Allow {
        address: String,
    },
    /// Let in every device of the networks that this Mac has by one connection. A device can come
    /// in by IPv4 or by IPv6, and nobody can tell which one it takes.
    AllowNetwork {
        interface: String,
    },
    /// Keep out an address or a network, and end its connections.
    Block {
        address: String,
    },
    RemoveRule {
        address: String,
    },
    /// Every device has to accept it again.
    NewCertificate,
    /// Begin with new settings, because the ones on this Mac cannot be read.
    StartOver,
    /// The Mac is about to sleep.
    Sleep,
    /// It is awake again, or it did not sleep.
    Awake,
}

/// Settings to change. What is not there stays as it is.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Change {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_behavior: Option<LockBehavior>,
    /// 0 is never.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_auto_off_minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prevent_idle_sleep: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advertise_bonjour: Option<bool>,
    /// Also let in programs that have TLS 1.2 and nothing newer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_tls12: Option<bool>,
    /// None in the list: all local and private networks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_interfaces: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl_mode: Option<AclMode>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ShareInput {
    /// Without it, this is a new share.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub slug: String,
    pub root_path: String,
    #[serde(default)]
    pub mode: ShareMode,
    pub username: String,
    /// Without it, the share keeps the one that it has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

/// Without the password, so that it cannot get into a log.
impl std::fmt::Debug for ShareInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareInput")
            .field("id", &self.id)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

/// What the page in the app shows. It has no passwords and no private key.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SharingState {
    pub on: bool,
    /// Why it is off or does not work, although the person did not switch it off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
    /// The settings on this Mac cannot be read. Nothing can be changed before `StartOver`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreadable: Option<String>,
    /// Why the last change will be lost when the vault is locked. It is tried again until then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsaved: Option<String>,
    pub port: u16,
    pub lock_behavior: LockBehavior,
    /// 0 is never.
    pub idle_auto_off_minutes: u32,
    pub prevent_idle_sleep: bool,
    pub advertise_bonjour: bool,
    /// macOS does not let it announce itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bonjour_problem: Option<String>,
    pub allow_tls12: bool,
    pub bind_interfaces: Vec<String>,
    pub acl_mode: AclMode,
    pub allowlist: Vec<String>,
    pub blocklist: Vec<String>,
    pub shares: Vec<ShareState>,
    /// The name of this Mac in the local network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    pub networks: Vec<NetworkState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<CertificateState>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ShareState {
    pub id: String,
    pub slug: String,
    pub root_path: String,
    pub mode: ShareMode,
    pub username: String,
    pub enabled: bool,
    /// Why LockTight switched it off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_reason: Option<String>,
}

/// One connection of this Mac, such as Wi-Fi.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NetworkState {
    pub interface: String,
    pub kind: Kind,
    /// Sharing uses it, if it is on.
    pub used: bool,
    pub addresses: Vec<AddressState>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AddressState {
    pub ip: IpAddr,
    /// The network that this address is in, as a rule for the list of allowed devices.
    pub network: String,
    /// Why nobody can come in by it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CertificateState {
    pub fingerprint: String,
    pub created_at: i64,
    pub expires_at: i64,
    /// It ends within a month, or it has ended.
    pub ends_soon: bool,
    /// Addresses that this Mac has now and that are not in it.
    pub missing: Vec<IpAddr>,
}

/// A page of the list of devices.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Devices {
    pub page: usize,
    pub page_size: usize,
    pub total_pages: usize,
    pub total_matching: usize,
    pub total_tracked: usize,
    pub active_clients: usize,
    pub items: Vec<Device>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Device {
    #[serde(flatten)]
    pub seen: IpSummary,
    /// The rules let it in now, whatever happened the last time.
    pub allowed: bool,
    /// Somebody blocked it, or it comes from the internet. A device that is neither waits until
    /// somebody allows it.
    pub blocked: bool,
}

/// A few words about sharing for the status, which the app asks for all the time.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Summary {
    pub on: bool,
    /// Shares that are switched on.
    pub shares: usize,
    /// Devices that are connected now.
    pub clients: usize,
    /// Devices that were turned away in the last minutes, because nobody has allowed them.
    pub waiting: usize,
    /// There is something that the person should know, on the page.
    pub notice: bool,
    /// The Mac should not fall asleep by itself while it is on.
    pub keep_awake: bool,
}

pub struct Sharing {
    fs: Arc<MountFs>,
    vault_dir: PathBuf,
    vault_id: [u8; 16],
    key: SecretKey32,
    /// This Mac writes to the vault, and somebody has its recovery words.
    writable: Arc<AtomicBool>,
    devices: ConnectionTracker,
    announcer: Announcer,
    /// The server once more, so that it can be stopped at once, whatever is being done here.
    live: Mutex<Option<ShareHandle>>,
    inner: tokio::sync::Mutex<Inner>,
    /// What [`Sharing::summary`] says, and the rules it needs.
    shown: Mutex<(Summary, Option<CompiledAcl>)>,
    /// What the server did on its own, with the number of the run.
    events: mpsc::UnboundedSender<(u64, ShareEvent)>,
    heard: Mutex<Option<mpsc::UnboundedReceiver<(u64, ShareEvent)>>>,
    /// For tests: the addresses of another Mac.
    pretend: Mutex<Option<Vec<Address>>>,
    timing: Mutex<Timing>,
}

struct Inner {
    settings: std::result::Result<ShareConfig, String>,
    unsaved: Option<String>,
    run: Option<Run>,
    runs: u64,
    notice: Option<String>,
    away: Option<Away>,
}

/// Why sharing does not run, whatever the settings say.
struct Away {
    why: Why,
    /// It ran until then.
    was_on: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Why {
    /// Not open yet, or being closed.
    Locked,
    /// Since then, by a clock that stands still during sleep.
    Asleep(Instant),
}

struct Run {
    number: u64,
    server: ShareHandle,
    vault: Arc<VaultShare>,
    /// The settings that the server has.
    given: ShareConfig,
}

fn sharing_err(e: ShareError) -> Error {
    match e {
        ShareError::Io(e) => Error::Io(e),
        // It is a sentence for the person.
        ShareError::Invalid(text) => Error::Invalid(text),
        e => Error::Invalid(e.to_string()),
    }
}

impl Sharing {
    /// Sharing of an open vault. It is off until [`Self::unlocked`].
    pub fn new(
        fs: Arc<MountFs>,
        vault_dir: &Path,
        vault_id: [u8; 16],
        key: SecretKey32,
        writable: bool,
    ) -> Arc<Sharing> {
        // Uploads that were cut off by a crash.
        let _ = std::fs::remove_dir_all(VaultShare::incoming(&fs));
        let loaded = load_encrypted_config(&vault_dir.join(FILE), key.expose(), &vault_id);
        let settings = loaded.map_err(|e| {
            tracing::warn!(kind = "sharing settings", "cannot be read");
            match e {
                ShareError::Newer(_) => "A newer version of LockTight made the sharing settings \
                                         on this Mac. Update LockTight to use them."
                    .to_string(),
                ShareError::Io(e) => format!("The sharing settings could not be read: {e}"),
                _ => "The sharing settings on this Mac are damaged.".to_string(),
            }
        });
        let (events, heard) = mpsc::unbounded_channel();
        let sharing = Sharing {
            fs,
            vault_dir: vault_dir.to_path_buf(),
            vault_id,
            key,
            writable: Arc::new(AtomicBool::new(writable)),
            devices: ConnectionTracker::default(),
            announcer: Announcer::default(),
            live: Mutex::default(),
            inner: tokio::sync::Mutex::new(Inner {
                settings,
                unsaved: None,
                run: None,
                runs: 0,
                notice: None,
                away: Some(Away {
                    why: Why::Locked,
                    was_on: false,
                }),
            }),
            shown: Mutex::default(),
            events,
            heard: Mutex::new(Some(heard)),
            pretend: Mutex::default(),
            timing: Mutex::default(),
        };
        Arc::new(sharing)
    }

    /// The vault is open. Sharing is on again if the person wants that.
    pub async fn unlocked(&self) {
        let mut inner = self.inner.lock().await;
        self.back(&mut inner).await;
    }

    async fn back(&self, inner: &mut Inner) {
        let away = inner.away.take();
        if let Ok(s) = &mut inner.settings {
            s.state_on_unlock();
            if let Some(Away { why, was_on: true }) = away
                && !s.enabled
            {
                let when = match why {
                    Why::Locked => "the vault was about to be locked",
                    Why::Asleep(_) => "the Mac went to sleep",
                };
                inner.notice = Some(format!("Sharing was switched off when {when}."));
            }
        }
        self.settle(inner).await;
    }

    /// Sharing ends now, because the vault is being locked. When this returns, no device is
    /// connected, and nothing more is changed in the vault by one. It begins again with
    /// [`Self::unlocked`].
    pub async fn locked(&self) {
        self.leave(Why::Locked).await;
    }

    /// End every connection. Not even another request that is being worked on comes before this.
    async fn leave(&self, why: Why) {
        self.kill();
        let mut inner = self.inner.lock().await;
        let was_on = inner.is_wanted() || inner.away.as_ref().is_some_and(|a| a.was_on);
        if why == Why::Locked || inner.away.is_none() {
            inner.away = Some(Away { why, was_on });
        }
        self.settle(&mut inner).await;
        if inner.unsaved.is_some() {
            self.save(&mut inner).await;
        }
    }

    /// The Mac is awake, so sharing goes on. Not if the vault is being locked.
    async fn awake(&self) {
        let mut inner = self.inner.lock().await;
        let asleep = |a: &Away| matches!(a.why, Why::Asleep(_));
        if inner.away.as_ref().is_some_and(asleep) {
            self.back(&mut inner).await;
        }
    }

    /// Stop the server and nothing else. This never waits.
    pub fn kill(&self) {
        let live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(server) = &*live {
            server.stop();
        }
        self.announcer.end();
    }

    /// Whether devices may change anything in the vault.
    pub fn set_writable(&self, writable: bool) {
        self.writable.store(writable, Ordering::Relaxed);
    }

    pub fn summary(&self) -> Summary {
        let shown = self.shown.lock().unwrap();
        let mut s = shown.0.clone();
        if s.on {
            s.clients = self.devices.active_clients();
            let since = unix_now() - LATELY;
            s.waiting = self.devices.waiting(since, |ip| lets_in(&shown.1, ip));
        }
        s
    }

    /// For tests: this Mac has other addresses.
    pub fn pretend_addresses(&self, all: Vec<Address>) {
        *self.pretend.lock().unwrap() = Some(all);
    }

    /// For tests: a minute without any use is over sooner.
    pub fn pretend_minute(&self, minute: Duration) {
        self.timing.lock().unwrap().minute = minute;
    }

    /// What other devices in the network are told.
    pub fn announcer(&self) -> &Announcer {
        &self.announcer
    }

    fn addresses(&self) -> Vec<Address> {
        if let Some(a) = &*self.pretend.lock().unwrap() {
            return a.clone();
        }
        networks::addresses().unwrap_or_else(|e| {
            tracing::warn!(kind = "sharing networks", "macOS did not list them: {e}");
            Vec::new()
        })
    }

    /// Follows the networks of this Mac and the shared folders for as long as the vault is open.
    pub async fn keep(self: Arc<Self>) {
        let Some(mut heard) = self.heard.lock().unwrap().take() else {
            return;
        };
        loop {
            tokio::select! {
                Some((run, event)) = heard.recv() => self.happened(run, event).await,
                _ = tokio::time::sleep(LOOK_AGAIN) => self.look_again().await,
            }
        }
    }

    pub async fn look_again(&self) {
        let mut inner = self.inner.lock().await;
        if let Some(Away {
            why: Why::Asleep(since),
            ..
        }) = inner.away
        {
            if since.elapsed() < NOT_ASLEEP {
                return;
            }
            self.back(&mut inner).await;
        }
        if inner.run.is_some() {
            self.look_for_folders(&mut inner).await;
        }
        if inner.run.is_some() || inner.is_wanted() {
            self.settle(&mut inner).await;
        }
        if inner.unsaved.is_some() {
            self.save(&mut inner).await;
        }
    }

    /// A share whose folder was moved or deleted is switched off, before anyone asks for it.
    async fn look_for_folders(&self, inner: &mut Inner) {
        let (Some(run), Ok(settings)) = (&inner.run, &mut inner.settings) else {
            return;
        };
        let mut any = false;
        for s in settings.shares.iter_mut().filter(|s| s.enabled) {
            if let Some(why) = folder_problem(&run.vault, &s.root_path).await {
                s.enabled = false;
                s.disabled_reason = Some(why);
                any = true;
            }
        }
        if any {
            self.save(inner).await;
        }
    }

    async fn happened(&self, run: u64, event: ShareEvent) {
        let mut inner = self.inner.lock().await;
        if inner.run.as_ref().is_none_or(|r| r.number != run) {
            return;
        }
        let Ok(settings) = &mut inner.settings else {
            return;
        };
        match event {
            ShareEvent::IdleOff => {
                settings.enabled = false;
                let time = in_words(settings.idle_auto_off_minutes.unwrap_or_default());
                inner.notice = Some(format!(
                    "Sharing was switched off, because no device had used it for {time}."
                ));
            }
            ShareEvent::ShareOff { id, reason } => {
                if let Some(s) = settings.shares.iter_mut().find(|s| s.id == id) {
                    s.enabled = false;
                    s.disabled_reason = Some(reason);
                }
            }
        }
        self.settle(&mut inner).await;
        self.save(&mut inner).await;
    }

    /// Make what runs match the settings.
    async fn settle(&self, inner: &mut Inner) {
        if inner.is_wanted() {
            self.serve(inner).await;
        } else if let Some(run) = inner.run.take() {
            self.end(run).await;
        }
        let mut shown = self.shown.lock().unwrap();
        *shown = match &inner.settings {
            Ok(s) => {
                let active = s.shares.iter().filter(|s| s.enabled).count();
                let off = s.shares.iter().any(|s| s.disabled_reason.is_some());
                let summary = Summary {
                    on: inner.is_wanted(),
                    shares: active,
                    notice: inner.notice.is_some() || inner.unsaved.is_some() || off,
                    keep_awake: s.prevent_idle_sleep,
                    ..Default::default()
                };
                (summary, CompiledAcl::compile(&s.acl).ok())
            }
            Err(_) => {
                let notice = Summary {
                    notice: true,
                    ..Default::default()
                };
                (notice, None)
            }
        };
    }

    /// Start the server if there is none, and give it the settings and the addresses of now.
    async fn serve(&self, inner: &mut Inner) {
        let Ok(settings) = &inner.settings else {
            return;
        };
        match &mut inner.run {
            Some(run) if run.given != *settings => {
                if let Err(e) = run.server.update_config(settings.clone()) {
                    inner.notice = Some(format!("Sharing could not use the new settings: {e}"));
                    return;
                }
                run.given = settings.clone();
                inner.notice = None;
            }
            Some(_) => {}
            None => {
                let number = inner.runs + 1;
                match self.start(settings, number) {
                    Ok(run) => {
                        inner.runs = number;
                        inner.run = Some(run);
                        inner.notice = None;
                    }
                    Err(e) => {
                        inner.notice = Some(format!("Sharing could not start: {e}"));
                        return;
                    }
                }
            }
        }
        let Some(run) = &inner.run else {
            return;
        };
        let all = self.addresses();
        let used = chosen(&all, &settings.bind_interfaces);
        let at: Vec<_> = used.iter().map(|a| a.at(settings.port)).collect();
        run.server.listen_on(&at).await;
        self.announcer.announce(&services(settings, &used));
    }

    fn start(&self, settings: &ShareConfig, number: u64) -> locktight_share::Result<Run> {
        let vault = Arc::new(VaultShare::new(self.fs.clone(), self.writable.clone()));
        let events = self.events.clone();
        let server = ShareServer::create(
            settings.clone(),
            vault.clone(),
            VaultShare::incoming(&self.fs),
            self.devices.clone(),
            Some(Arc::new(move |e| {
                let _ = events.send((number, e));
            })),
            *self.timing.lock().unwrap(),
        )?;
        *self.live.lock().unwrap() = Some(server.clone());
        Ok(Run {
            number,
            server,
            vault,
            given: settings.clone(),
        })
    }

    async fn end(&self, run: Run) {
        self.announcer.end();
        run.server.stop();
        *self.live.lock().unwrap() = None;
        if !run.server.finished(LET_GO).await || !run.vault.close(LET_GO).await {
            tracing::warn!(kind = "sharing", "a change was not done in time");
        }
    }

    async fn save(&self, inner: &mut Inner) {
        let Ok(settings) = &inner.settings else {
            return;
        };
        let (path, key, id) = (self.vault_dir.join(FILE), self.key.clone(), self.vault_id);
        let settings = settings.clone();
        let saved = tokio::task::spawn_blocking(move || {
            save_encrypted_config(&path, key.expose(), &id, &settings)
        });
        inner.unsaved = match saved.await {
            Ok(Ok(())) => None,
            Ok(Err(e)) => Some(e.to_string()),
            Err(e) => Some(e.to_string()),
        };
        if inner.unsaved.is_some() {
            tracing::warn!(kind = "sharing settings", "could not be saved");
        }
        self.shown.lock().unwrap().0.notice |= inner.unsaved.is_some();
    }

    async fn ask(&self, ask: Ask) -> Result<serde_json::Value> {
        let mut inner = self.inner.lock().await;
        let inner = &mut *inner;
        match ask {
            Ask::State => {}
            Ask::Devices { query } => {
                return Ok(serde_json::to_value(self.devices_page(&query))?);
            }
            Ask::ClearDevices => {
                self.devices.clear_log();
                return Ok(serde_json::json!({}));
            }
            Ask::Password { id } => {
                let settings = inner.settings()?;
                let share = settings.shares.iter().find(|s| s.id == id);
                let share = share.ok_or_else(no_share)?;
                return Ok(serde_json::json!({ "password": share.password }));
            }
            Ask::StartOver => {
                if inner.settings.is_err() {
                    let file = self.vault_dir.join(FILE);
                    std::fs::rename(&file, self.vault_dir.join(OLD_FILE))?;
                    inner.settings = Ok(ShareConfig::default());
                    inner.notice = None;
                    self.settle(inner).await;
                }
            }
            Ask::Turn { on } => self.turn(inner, on).await?,
            ask => {
                let old = inner.settings()?.clone();
                let mut new = old.clone();
                self.change(&mut new, ask).await?;
                new.validate().map_err(sharing_err)?;
                if old != new {
                    let other_port = old.port != new.port;
                    inner.settings = Ok(new);
                    self.settle(inner).await;
                    // Also if only some of the addresses are taken. Devices would not find it by
                    // them, and there are enough other ports.
                    if other_port
                        && inner.run.is_some()
                        && let Some(why) = inner.port_is_taken().or(inner.no_address_works())
                    {
                        inner.settings = Ok(old);
                        self.settle(inner).await;
                        return Err(Error::Invalid(why));
                    }
                    self.save(inner).await;
                }
            }
        }
        Ok(serde_json::to_value(self.state(inner))?)
    }

    pub async fn request(&self, ask: Ask) -> Result<serde_json::Value> {
        match ask {
            Ask::Sleep => {
                self.leave(Why::Asleep(Instant::now())).await;
                return Ok(serde_json::json!({}));
            }
            Ask::Awake => {
                self.awake().await;
                return Ok(serde_json::json!({}));
            }
            // At once, although another request may still be worked on.
            Ask::Turn { on: false } => self.kill(),
            _ => {}
        }
        self.ask(ask).await
    }

    async fn turn(&self, inner: &mut Inner, on: bool) -> Result<()> {
        let mut new = inner.settings()?.clone();
        if on {
            if inner.away.is_some() {
                return Err(Error::Invalid(
                    "The vault is being locked, or the Mac goes to sleep.".into(),
                ));
            }
            if new.shares.is_empty() {
                return Err(Error::Invalid(
                    "Add a folder to share first. Then sharing can be switched on.".into(),
                ));
            }
            if new.tls.is_none() {
                if new.port == DEFAULT_PORT {
                    new.port = self.free_port();
                }
                new.tls = Some(self.new_certificate(&new)?);
            }
        }
        new.enabled = on;
        let before = std::mem::replace(&mut inner.settings, Ok(new));
        inner.notice = None;
        if let Some(run) = inner.run.take_if(|r| !on || !r.server.is_running()) {
            self.end(run).await;
        }
        self.settle(inner).await;
        // Somebody who waits for it is told that it does not work. Later it is tried again.
        if on && let Some(why) = inner.no_address_works() {
            inner.settings = before;
            if let Ok(s) = &mut inner.settings {
                s.enabled = false;
            }
            self.settle(inner).await;
            return Err(Error::Invalid(why));
        }
        self.save(inner).await;
        Ok(())
    }

    /// A port for a vault that was never shared: the next one that no other vault and no other
    /// program has. After that it stays the same, so that devices find it again.
    fn free_port(&self) -> u16 {
        let vaults = self.vault_dir.parent().map(std::fs::read_dir);
        let others = vaults.and_then(|r| r.ok()).into_iter().flatten().flatten();
        let others = others.filter(|v| v.path() != self.vault_dir && v.path().join(FILE).exists());
        let first = DEFAULT_PORT.saturating_add(others.count().min(1000) as u16);
        let free = (first..first + 100).find(|p| port_is_free(*p));
        free.unwrap_or(first)
    }

    fn new_certificate(&self, settings: &ShareConfig) -> Result<StoredTls> {
        let all = self.addresses();
        let ips: Vec<IpAddr> = chosen(&all, &settings.bind_interfaces)
            .into_iter()
            .filter(|a| !a.is_link_local())
            .map(|a| a.ip)
            .collect();
        let names: Vec<String> = networks::host_name().into_iter().collect();
        let new = generate_self_signed(&names, &ips).map_err(sharing_err)?;
        Ok(new.stored)
    }

    async fn change(&self, s: &mut ShareConfig, ask: Ask) -> Result<()> {
        match ask {
            Ask::Set { change: c } => {
                s.port = c.port.unwrap_or(s.port);
                s.lock_behavior = c.lock_behavior.unwrap_or(s.lock_behavior);
                if let Some(m) = c.idle_auto_off_minutes {
                    s.idle_auto_off_minutes = (m > 0).then_some(m);
                }
                s.prevent_idle_sleep = c.prevent_idle_sleep.unwrap_or(s.prevent_idle_sleep);
                s.advertise_bonjour = c.advertise_bonjour.unwrap_or(s.advertise_bonjour);
                s.allow_tls12 = c.allow_tls12.unwrap_or(s.allow_tls12);
                s.bind_interfaces = c.bind_interfaces.unwrap_or(s.bind_interfaces.clone());
                s.acl.mode = c.acl_mode.unwrap_or(s.acl.mode);
            }
            Ask::Share { share } => self.put_share(s, share).await?,
            Ask::ShareOn { id, on } => {
                let share = s.shares.iter_mut().find(|s| s.id == id);
                let share = share.ok_or_else(no_share)?;
                if on && let Some(why) = self.folder_problem(&share.root_path).await {
                    return Err(Error::Invalid(why));
                }
                share.enabled = on;
                share.disabled_reason = None;
            }
            Ask::RemoveShare { id } => {
                s.shares.retain(|s| s.id != id);
                // Nobody could do anything here any more.
                s.enabled &= !s.shares.is_empty();
            }
            Ask::Allow { address } => self.allow(s, &address)?,
            Ask::AllowNetwork { interface } => {
                let all = self.addresses();
                let here: Vec<_> = all.iter().filter(|a| a.interface == interface).collect();
                if here.is_empty() {
                    return Err(Error::Invalid(
                        "This Mac is not in that network any more.".into(),
                    ));
                }
                for a in here {
                    self.allow(s, &a.network())?;
                }
            }
            Ask::Block { address } => {
                let net = acl::parse_ip_or_cidr(&address).map_err(sharing_err)?;
                forget_rule(&mut s.acl.allowlist, net);
                // Also if it would not come in anyway: another rule can be added later, or the
                // person can choose to let in everyone who is not blocked.
                let rule = acl::rule_text(net);
                if !s.acl.blocklist.contains(&rule) {
                    s.acl.blocklist.push(rule);
                }
            }
            Ask::RemoveRule { address } => {
                let net = acl::parse_ip_or_cidr(&address).map_err(sharing_err)?;
                forget_rule(&mut s.acl.allowlist, net);
                forget_rule(&mut s.acl.blocklist, net);
            }
            Ask::NewCertificate => s.tls = Some(self.new_certificate(s)?),
            _ => {}
        }
        Ok(())
    }

    fn allow(&self, s: &mut ShareConfig, address: &str) -> Result<()> {
        let rule = acl::rule_to_allow(address).map_err(sharing_err)?;
        let net = acl::parse_ip_or_cidr(&rule).map_err(sharing_err)?;
        forget_rule(&mut s.acl.blocklist, net);
        // Single devices of an allowed network can be blocked all the same.
        let covered = |r: &String| acl::parse_ip_or_cidr(r).is_ok_and(|r| r.contains(&net));
        if let Some(other) = s.acl.blocklist.iter().find(|r| covered(r)) {
            return Err(Error::Invalid(format!(
                "{other} is blocked, and that comes first. Remove that rule to let in {rule}."
            )));
        }
        if !s.acl.allowlist.iter().any(covered) {
            s.acl.allowlist.push(rule);
        }
        if let Some(run) = self.live.lock().unwrap().as_ref() {
            run.forgive(net.addr());
        }
        Ok(())
    }

    async fn put_share(&self, s: &mut ShareConfig, new: ShareInput) -> Result<()> {
        let slug = validate_slug(&new.slug).map_err(sharing_err)?;
        let root_path = validate_root_path(&new.root_path).map_err(sharing_err)?;
        if let Some(why) = self.folder_problem(&root_path).await {
            return Err(Error::Invalid(why));
        }
        let place = match &new.id {
            None => None,
            Some(id) => {
                let at = s.shares.iter().position(|s| s.id == *id);
                Some(at.ok_or_else(no_share)?)
            }
        };
        if let Some(n) = s.shares.iter().position(|s| s.slug == slug)
            && Some(n) != place
        {
            return Err(Error::Invalid(format!(
                "Another share already has the name \"{slug}\"."
            )));
        }
        let old = place.map(|n| &s.shares[n]);
        let password = match (new.password, old) {
            (Some(p), _) => p,
            (None, Some(old)) => old.password.clone(),
            (None, None) => return Err(Error::Invalid("A share needs a password.".into())),
        };
        let entry = ShareEntry {
            id: match old {
                Some(old) => old.id.clone(),
                None => hex::encode(random_array::<8>()),
            },
            slug,
            root_path,
            mode: new.mode,
            username: new.username.trim().to_string(),
            password,
            // Whoever chooses another folder for a share wants it to work again.
            enabled: old.is_none_or(|old| old.enabled || old.disabled_reason.is_some()),
            disabled_reason: None,
        };
        match place {
            Some(n) => s.shares[n] = entry,
            None => s.shares.push(entry),
        }
        Ok(())
    }

    async fn folder_problem(&self, path: &str) -> Option<String> {
        let vault = VaultShare::new(self.fs.clone(), self.writable.clone());
        folder_problem(&vault, path).await
    }

    fn devices_page(&self, query: &IpLogQuery) -> Devices {
        let rules = self.shown.lock().unwrap().1.clone();
        let allowed = |ip: IpAddr| lets_in(&rules, ip);
        let page = self.devices.query_with(query, Some(&allowed));
        Devices {
            page: page.page,
            page_size: page.page_size,
            total_pages: page.total_pages,
            total_matching: page.total_matching,
            total_tracked: page.total_tracked,
            active_clients: page.active_clients,
            items: (page.items.into_iter())
                .map(|seen| {
                    let rule = rules.as_ref().map(|r| r.check(seen.ip));
                    Device {
                        allowed: rule == Some(AclDecision::Allowed),
                        blocked: matches!(
                            rule,
                            Some(AclDecision::BlockedByBlocklist | AclDecision::BlockedPublicIp)
                        ),
                        seen,
                    }
                })
                .collect(),
        }
    }

    fn state(&self, inner: &Inner) -> SharingState {
        let default = ShareConfig::default();
        let s = inner.settings.as_ref().unwrap_or(&default);
        let all = self.addresses();
        let used = chosen(&all, &s.bind_interfaces);
        let open = inner.run.as_ref().map(|r| r.server.listening());
        let error_of = |a: &Address| {
            let l = open.as_ref()?.iter().find(|l| l.addr == a.at(s.port))?;
            l.error.clone()
        };
        let mut networks: Vec<NetworkState> = Vec::new();
        for a in all.iter().filter(|a| !a.is_link_local()) {
            let used = used.contains(&a);
            if a.kind == Kind::ThisMac && !used {
                continue;
            }
            let address = AddressState {
                ip: a.ip,
                network: a.network(),
                error: error_of(a),
            };
            match networks.iter_mut().find(|n| n.interface == a.interface) {
                Some(n) => n.addresses.push(address),
                None => networks.push(NetworkState {
                    interface: a.interface.clone(),
                    kind: a.kind,
                    used,
                    addresses: vec![address],
                }),
            }
        }
        // IPv6 addresses change all the time, and people use the other ones.
        let ips = used.iter().map(|a| a.ip).filter(IpAddr::is_ipv4);
        let ips: Vec<IpAddr> = ips.collect();
        SharingState {
            on: inner.is_wanted(),
            notice: inner.notice.clone(),
            unreadable: inner.settings.as_ref().err().cloned(),
            unsaved: inner.unsaved.clone(),
            port: s.port,
            lock_behavior: s.lock_behavior,
            idle_auto_off_minutes: s.idle_auto_off_minutes.unwrap_or(0),
            prevent_idle_sleep: s.prevent_idle_sleep,
            advertise_bonjour: s.advertise_bonjour,
            bonjour_problem: self.announcer.problem(),
            allow_tls12: s.allow_tls12,
            bind_interfaces: s.bind_interfaces.clone(),
            acl_mode: s.acl.mode,
            allowlist: s.acl.allowlist.clone(),
            blocklist: s.acl.blocklist.clone(),
            shares: (s.shares.iter())
                .map(|s| ShareState {
                    id: s.id.clone(),
                    slug: s.slug.clone(),
                    root_path: s.root_path.clone(),
                    mode: s.mode,
                    username: s.username.clone(),
                    enabled: s.enabled,
                    disabled_reason: s.disabled_reason.clone(),
                })
                .collect(),
            host_name: networks::host_name(),
            networks,
            certificate: s.tls.as_ref().map(|t| CertificateState {
                fingerprint: t.fingerprint_sha256.clone(),
                created_at: t.created_at,
                expires_at: t.expires_at,
                ends_soon: t.expires_at < unix_now() + ENDS_SOON,
                missing: missing_ips(t, &ips),
            }),
        }
    }
}

impl Inner {
    fn is_wanted(&self) -> bool {
        self.away.is_none() && self.settings.as_ref().is_ok_and(|s| s.enabled)
    }

    fn settings(&self) -> Result<&ShareConfig> {
        self.settings
            .as_ref()
            .map_err(|why| Error::Invalid(why.clone()))
    }

    /// What to say if another program has the port, on any of the addresses.
    fn port_is_taken(&self) -> Option<String> {
        let all = self.run.as_ref()?.server.listening();
        all.into_iter().find(|l| l.taken).and_then(|l| l.error)
    }

    /// Why nobody can connect, unless this Mac has no network now.
    fn no_address_works(&self) -> Option<String> {
        let Some(run) = &self.run else {
            return Some(self.notice.clone().unwrap_or_default());
        };
        let all = run.server.listening();
        if all.iter().any(|l| l.error.is_none()) {
            return None;
        }
        all.into_iter().find_map(|l| l.error)
    }
}

fn no_share() -> Error {
    Error::NotFound("that share is not there any more".into())
}

/// Take a rule off a list, however it is written there.
fn forget_rule(list: &mut Vec<String>, net: IpNet) {
    let net = net.trunc();
    list.retain(|r| acl::parse_ip_or_cidr(r).is_ok_and(|r| r.trunc() != net));
}

fn lets_in(rules: &Option<CompiledAcl>, ip: IpAddr) -> bool {
    rules
        .as_ref()
        .is_some_and(|r| r.check(ip) == AclDecision::Allowed)
}

/// Why this folder of the vault cannot be shared. Nothing if that is not known now.
async fn folder_problem(vault: &VaultShare, path: &str) -> Option<String> {
    match vault.stat(path).await {
        Ok(Some(e)) if e.kind == EntryKind::Dir => None,
        Ok(Some(_)) => Some(format!("\"{path}\" is not a folder.")),
        Ok(None) => Some(format!(
            "The folder \"{path}\" is not there any more. It was moved, renamed or deleted."
        )),
        Err(_) => None,
    }
}

fn in_words(minutes: u32) -> String {
    match minutes {
        1 => "a minute".into(),
        60 => "an hour".into(),
        m if m % 60 == 0 => format!("{} hours", m / 60),
        m => format!("{m} minutes"),
    }
}

/// What to announce in the local network: every share that is on, so that apps find it. Their
/// names can be seen by everybody there.
fn services(s: &ShareConfig, used: &[&Address]) -> Vec<Service> {
    if !s.advertise_bonjour {
        return Vec::new();
    }
    let mut lan: Vec<&str> = (used.iter().filter(|a| a.kind == Kind::Lan))
        .map(|a| a.interface.as_str())
        .collect();
    lan.dedup();
    let on = s.shares.iter().filter(|s| s.enabled);
    on.flat_map(|share| {
        lan.iter().map(|i| Service {
            interface: i.to_string(),
            name: format!("{} (LockTight)", share.slug),
            path: format!("/{}/", share.slug),
            port: s.port,
        })
    })
    .collect()
}
