//! Live WebDAV HTTPS server (TLS 1.3, and TLS 1.2 if the person allows it) with pre-TLS IP ACL
//! enforcement, instant connection abort on block/stop/lock, live config hot-reload, and idle
//! auto-off watchdog.

use crate::acl::{AclDecision, CompiledAcl};
use crate::config::{ShareConfig, ShareEntry};
use crate::fs::ShareFs;
use crate::gate::{Conn, Gate, Refused};
use crate::tls::{build_tls_acceptor, generate_self_signed};
use crate::tracker::{AttemptOutcome, ConnectionTracker, IpLogPage, IpLogQuery};
use crate::webdav::{Peer, TEMP_PREFIX, WebDavState, handle_request};
use crate::{Result, ShareError};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use socket2::{Domain, SockRef, Socket, TcpKeepalive, Type};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

/// About how long the first line and the headers of a request can be.
const MAX_HEAD: usize = 64 * 1024;

/// Something that the server did on its own. The settings have to be changed to match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShareEvent {
    /// Nobody used sharing for as long as was set. It has stopped.
    IdleOff,
    /// One share was switched off, because its folder is not there any more.
    ShareOff { id: String, reason: String },
}

pub type Events = Arc<dyn Fn(ShareEvent) + Send + Sync>;

/// How long things may take. Tests have less patience.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// Until a new connection is encrypted.
    pub handshake: Duration,
    /// Until the next request is there on an open connection.
    pub next_request: Duration,
    /// Without anything new of an upload.
    pub stalled: Duration,
    /// One minute of the idle timer.
    pub minute: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            handshake: Duration::from_secs(10),
            next_request: Duration::from_secs(60),
            stalled: Duration::from_secs(120),
            minute: Duration::from_secs(60),
        }
    }
}

/// An address of this Mac, and why nobody can come to it, if so.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listening {
    pub addr: SocketAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Another program has the port there.
    #[serde(default)]
    pub taken: bool,
}

/// Live runtime status reported over `m.sock` to the Mac app.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareRuntimeStatus {
    pub running: bool,
    pub listening: Vec<Listening>,
    pub active_shares: usize,
    pub active_connections: u32,
    pub active_clients: usize,
    pub tls_fingerprint_sha256: Option<String>,
    pub vault_writable: bool,
}

pub struct ShareServer;

/// Handle to a running (and dynamically reconfigurable) WebDAV-over-HTTPS server. It stops when
/// the last one is dropped.
#[derive(Clone)]
pub struct ShareHandle {
    inner: Arc<Inner>,
}

struct Inner {
    shared: Arc<Shared>,
    listeners: Mutex<BTreeMap<SocketAddr, Listener>>,
    /// Told to end by [`Inner::stop`]. Their ports are free once they have.
    closing: Mutex<Vec<JoinHandle<()>>>,
    watchdog: JoinHandle<()>,
}

struct Shared {
    state: Arc<WebDavState>,
    acceptor: RwLock<TlsAcceptor>,
}

/// What became of an address that was asked for.
enum Listener {
    Open {
        local: SocketAddr,
        task: JoinHandle<()>,
    },
    /// Another program listens there.
    Taken,
    Failed(String),
}

impl ShareServer {
    /// A server that does not listen yet, see [`ShareHandle::listen_on`]. The settings need a
    /// certificate. `devices` can have those of an earlier server in it.
    pub fn create(
        config: ShareConfig,
        fs: Arc<dyn ShareFs>,
        temp_dir: PathBuf,
        devices: ConnectionTracker,
        events: Option<Events>,
        timing: Timing,
    ) -> Result<ShareHandle> {
        config.validate()?;
        let gate = Gate::new(CompiledAcl::compile(&config.acl)?);
        let acceptor = acceptor_for(&config)?;
        prepare_temp_dir(&temp_dir)?;
        let state = WebDavState::new(config, fs, gate, devices, temp_dir, events, timing);
        let state = Arc::new(state);
        let watchdog = tokio::spawn(watch_idle(state.clone()));
        Ok(ShareHandle {
            inner: Arc::new(Inner {
                shared: Arc::new(Shared {
                    state,
                    acceptor: RwLock::new(acceptor),
                }),
                listeners: Mutex::default(),
                closing: Mutex::default(),
                watchdog,
            }),
        })
    }

    /// Start the WebDAV server bound to `bind_addr` (e.g. `127.0.0.1:0` in tests).
    /// Generates a self-signed certificate if `config.tls` is `None`.
    pub async fn start(
        bind_addr: SocketAddr,
        mut config: ShareConfig,
        fs: Arc<dyn ShareFs>,
        temp_dir: PathBuf,
        hostnames: &[String],
        current_ips: &[IpAddr],
        events: Option<Events>,
    ) -> Result<(ShareHandle, ShareConfig)> {
        if config.tls.is_none() {
            config.tls = Some(generate_self_signed(hostnames, current_ips)?.stored);
        }
        let (devices, timing) = (ConnectionTracker::default(), Timing::default());
        let handle = Self::create(config.clone(), fs, temp_dir, devices, events, timing)?;
        for l in handle.listen_on(&[bind_addr]).await {
            if let Some(why) = l.error {
                return Err(std::io::Error::other(why).into());
            }
        }
        Ok((handle, config))
    }
}

fn acceptor_for(config: &ShareConfig) -> Result<TlsAcceptor> {
    let tls = config.tls.as_ref();
    let tls = tls.ok_or_else(|| ShareError::Tls("missing TLS certificate".into()))?;
    build_tls_acceptor(tls, config.allow_tls12)
}

/// A folder of its own for uploads that are still coming in. Nobody else can look into it, and
/// nothing of an earlier time stays there.
fn prepare_temp_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with(TEMP_PREFIX) {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// Stops sharing when nobody has used it for as long as was set.
async fn watch_idle(state: Arc<WebDavState>) {
    let minute = state.timing.minute;
    loop {
        tokio::time::sleep(minute / 4).await;
        if state.gate.is_stopped() {
            return;
        }
        state.clutter.tidy();
        let limit = state.config.read().unwrap().idle_auto_off_minutes;
        if limit.is_some_and(|m| state.idle_for() >= minute * m) {
            tracing::info!("nobody used sharing; it is off now");
            state.gate.stop();
            state.tell(ShareEvent::IdleOff);
            return;
        }
    }
}

async fn accept(shared: Arc<Shared>, listener: TcpListener, through: SocketAddr) {
    let state = &shared.state;
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!("sharing: a connection was lost while it came in: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        // Allowlist, Blocklist and the guard against the internet come before anything is read.
        let refused = match state.gate.enter(peer.ip(), through) {
            Ok(conn) => {
                let acceptor = shared.acceptor.read().unwrap().clone();
                tokio::spawn(serve(state.clone(), acceptor, stream, conn));
                continue;
            }
            Err(r) => r,
        };
        let outcome = match refused {
            Refused::Stopped => return,
            Refused::Busy => AttemptOutcome::TooManyConnections,
            Refused::Rules(AclDecision::BlockedByBlocklist) => AttemptOutcome::BlockedByBlocklist,
            Refused::Rules(AclDecision::BlockedPublicIp) => AttemptOutcome::BlockedPublicIp,
            Refused::Rules(_) => AttemptOutcome::BlockedNotAllowlisted,
        };
        state.tracker.record(peer.ip(), outcome, None, None);
    }
}

async fn serve(state: Arc<WebDavState>, acceptor: TlsAcceptor, stream: TcpStream, conn: Conn) {
    let _shown = state.tracker.enter_connection(conn.ip);
    // A second handle for the same socket. It outlives everything below, so that this function
    // decides how the connection ends.
    let socket = stream.as_fd().try_clone_to_owned().ok();
    if let Some(s) = &socket {
        let s = SockRef::from(s);
        let alive = TcpKeepalive::new()
            .with_time(Duration::from_secs(60))
            .with_interval(Duration::from_secs(15))
            .with_retries(4);
        let _ = s.set_tcp_keepalive(&alive);
        let _ = s.set_tcp_nodelay(true);
    }
    let peer = Peer {
        ip: conn.ip,
        conn: conn.id,
    };
    let timing = state.timing;
    let work = async move {
        let tls = match tokio::time::timeout(timing.handshake, acceptor.accept(stream)).await {
            Ok(Ok(tls)) if may_stay(&state, peer, &tls) => Ok(tls),
            Ok(Ok(_)) => Err(AttemptOutcome::OldTls),
            Ok(Err(e)) => Err(why_no_tls(&e)),
            Err(_) => Err(AttemptOutcome::TlsFailed),
        };
        let tls = match tls {
            Ok(tls) => tls,
            Err(why) => return state.tracker.record(peer.ip, why, None, None),
        };
        let service = service_fn(move |req| {
            let state = state.clone();
            async move { Ok::<_, std::convert::Infallible>(handle_request(state, peer, req).await) }
        });
        // Why a connection ended is of no interest: the client is gone, or it was too slow.
        let _ = hyper::server::conn::http1::Builder::new()
            .max_buf_size(MAX_HEAD)
            .timer(TokioTimer::new())
            .header_read_timeout(timing.next_request)
            .serve_connection(TokioIo::new(tls), service)
            .await;
    };
    let cut = {
        tokio::pin!(work);
        tokio::select! {
            biased;
            _ = conn.cut() => true,
            _ = &mut work => false,
        }
    };
    // The work is gone here, so nothing more is read from the vault or written to the socket. The
    // connection stays on the list until the device was told, because this program may end as soon
    // as the list is empty.
    if cut && let Some(socket) = socket {
        crate::cut::end(socket).await;
    }
}

/// Whether a new connection can go on with its version of TLS. TLS 1.2 may have been switched off
/// since it began. From here on it is cut when that happens, see [`ShareHandle::update_config`].
fn may_stay(state: &WebDavState, peer: Peer, tls: &TlsStream<TcpStream>) -> bool {
    if tls.get_ref().1.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3) {
        return true;
    }
    let config = state.config.read().unwrap();
    if config.allow_tls12 {
        state.gate.uses_tls12(peer.conn);
    }
    config.allow_tls12
}

fn why_no_tls(e: &std::io::Error) -> AttemptOutcome {
    match e.get_ref().and_then(|e| e.downcast_ref()) {
        // Nothing that the device can do is good enough for this server.
        Some(rustls::Error::PeerIncompatible(_)) => AttemptOutcome::OldTls,
        _ => AttemptOutcome::TlsFailed,
    }
}

/// Would a client that uses share `old` notice a difference?
fn differs(old: &ShareEntry, new: &ShareConfig) -> bool {
    let same = |n: &&ShareEntry| {
        n.id == old.id
            && n.enabled == old.enabled
            && n.slug == old.slug
            && n.root_path == old.root_path
            && n.mode == old.mode
            && n.username == old.username
            && n.password == old.password
    };
    !new.shares.iter().any(|n| same(&n))
}

impl ShareHandle {
    fn state(&self) -> &Arc<WebDavState> {
        &self.inner.shared.state
    }

    /// Listen on these addresses and on no others. Connections to an address that is not in the
    /// list any more are cut. Addresses that could not be used last time are tried again.
    pub async fn listen_on(&self, wanted: &[SocketAddr]) -> Vec<Listening> {
        let mut closing = Vec::new();
        {
            let mut g = self.inner.listeners.lock().unwrap();
            let gone: Vec<SocketAddr> = g.keys().filter(|a| !wanted.contains(a)).copied().collect();
            for addr in gone {
                if let Some(Listener::Open { local, task }) = g.remove(&addr) {
                    task.abort();
                    self.state().gate.cut_through(local);
                    closing.push(task);
                }
            }
        }
        // Until this is done, the port is not free.
        for task in closing {
            let _ = task.await;
        }
        let mut g = self.inner.listeners.lock().unwrap();
        if self.is_running() {
            for addr in wanted {
                if !matches!(g.get(addr), Some(Listener::Open { .. })) {
                    g.insert(*addr, self.open(*addr));
                }
            }
        }
        listening(&g)
    }

    fn open(&self, addr: SocketAddr) -> Listener {
        let bound = bind(addr).and_then(|l| {
            let l = TcpListener::from_std(l)?;
            Ok((l.local_addr()?, l))
        });
        match bound {
            Ok((local, l)) => Listener::Open {
                local,
                task: tokio::spawn(accept(self.inner.shared.clone(), l, local)),
            },
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => Listener::Taken,
            Err(e) => Listener::Failed(e.to_string()),
        }
    }

    /// The addresses, and what is wrong with them.
    pub fn listening(&self) -> Vec<Listening> {
        listening(&self.inner.listeners.lock().unwrap())
    }

    /// The first address that it listens on.
    pub fn listen_addr(&self) -> Option<SocketAddr> {
        let all = self.listening();
        all.iter().find(|l| l.error.is_none()).map(|l| l.addr)
    }

    pub fn is_running(&self) -> bool {
        !self.state().gate.is_stopped()
    }

    /// Hot-reload shares and ACL rules (immediately disconnecting any newly blocked IPs, everyone
    /// who uses a share that was changed or switched off, and everyone with TLS 1.2 if that is not
    /// allowed any more). A new port or other addresses need [`Self::listen_on`] too.
    pub fn update_config(&self, new: ShareConfig) -> Result<()> {
        new.validate()?;
        let acl = CompiledAcl::compile(&new.acl)?;
        let state = self.state();
        let (new_cert, new_versions) = {
            let old = state.config.read().unwrap();
            (old.tls != new.tls, old.allow_tls12 != new.allow_tls12)
        };
        let acceptor = match new_cert || new_versions {
            true => Some(acceptor_for(&new)?),
            false => None,
        };
        let changed: Vec<String> = {
            // A request looks up its share and puts itself on the list while it holds this lock.
            // So it either has the new settings, or it is on the list by now.
            let mut config = state.config.write().unwrap();
            let old = std::mem::replace(&mut *config, new);
            let changed = old.shares.iter().filter(|o| differs(o, &config));
            let changed: Vec<String> = changed.map(|o| o.id.clone()).collect();
            state.gate.change(acl, &changed);
            // A handshake that is still going on ends in `may_stay`, which waits for this lock.
            if !config.allow_tls12 {
                state.gate.cut_tls12();
            }
            changed
        };
        if let Some(a) = acceptor {
            *self.inner.shared.acceptor.write().unwrap() = a;
        }
        if new_cert {
            state.gate.cut_all();
        }
        for id in &changed {
            state.locks.forget_share(id);
        }
        if !changed.is_empty() {
            // The owner may have changed the password because somebody could not log in.
            state.auth_limiter.clear_all();
        }
        Ok(())
    }

    /// Read the current config (including any share auto-disabled due to a moved/deleted folder).
    pub fn config(&self) -> ShareConfig {
        self.state().config.read().unwrap().clone()
    }

    /// Immediately disconnect all active connections from `ip`.
    pub fn disconnect_ip(&self, ip: IpAddr) {
        self.state().gate.cut_ip(ip);
    }

    /// Let a device that typed a wrong password too often try again at once.
    pub fn forgive(&self, ip: IpAddr) {
        self.state().auth_limiter.clear(ip);
    }

    /// Query the paginated per-IP connections and attempts table.
    pub fn query_ips(&self, query: &IpLogQuery) -> IpLogPage {
        self.state().tracker.query(query)
    }

    pub fn clear_log(&self) {
        self.state().tracker.clear_log();
    }

    pub fn status(&self) -> ShareRuntimeStatus {
        let state = self.state();
        let cfg = state.config.read().unwrap();
        ShareRuntimeStatus {
            running: self.is_running(),
            listening: self.listening(),
            active_shares: cfg.shares.iter().filter(|s| s.enabled).count(),
            active_connections: state.tracker.active_connection_count(),
            active_clients: state.tracker.active_clients(),
            tls_fingerprint_sha256: cfg.tls.as_ref().map(|t| t.fingerprint_sha256.clone()),
            vault_writable: state.fs.vault_writable(),
        }
    }

    /// Instant kill switch: stop accepting new connections and abort all active client sessions.
    pub fn stop(&self) {
        self.inner.stop();
    }

    /// Waits until the last connection has ended and the ports are free, which is at once after
    /// [`Self::stop`]. Returns whether that was so in this time.
    pub async fn finished(&self, at_most: Duration) -> bool {
        let closing = std::mem::take(&mut *self.inner.closing.lock().unwrap());
        let all = async {
            for task in closing {
                let _ = task.await;
            }
            self.state().gate.empty(at_most).await
        };
        tokio::time::timeout(at_most, all).await.unwrap_or(false)
    }
}

/// Take the port, unless another program uses it. macOS would let two programs of the same person
/// have it, if one of them listens on every address and the other one on this address only. Then
/// that program would get no more connections by it.
fn bind(addr: SocketAddr) -> std::io::Result<std::net::TcpListener> {
    let socket = |again: bool| -> std::io::Result<std::net::TcpListener> {
        let s = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
        if addr.is_ipv6() {
            s.set_only_v6(true)?;
        }
        s.set_reuse_address(again)?;
        s.set_nonblocking(true)?;
        s.bind(&addr.into())?;
        s.listen(128)?;
        Ok(s.into())
    };
    match socket(false) {
        // The last connections of an earlier server keep the port busy for half a minute. They do
        // not matter, and nobody answers there.
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && !somebody_answers(addr) => {
            socket(true)
        }
        other => other,
    }
}

/// Whether no program on this Mac uses the port, on any address. This does not listen, so macOS's
/// firewall does not ask the person about it.
pub fn port_is_free(port: u16) -> bool {
    let free = |addr: SocketAddr| -> std::io::Result<()> {
        let s = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
        if addr.is_ipv6() {
            s.set_only_v6(true)?;
        }
        s.bind(&addr.into())
    };
    let any = [([0u8; 4], port).into(), ([0u16; 8], port).into()];
    any.into_iter().all(|a| free(a).is_ok())
}

fn somebody_answers(addr: SocketAddr) -> bool {
    std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_ok()
}

fn listening(all: &BTreeMap<SocketAddr, Listener>) -> Vec<Listening> {
    let one = |(addr, l): (&SocketAddr, &Listener)| match l {
        Listener::Open { local, .. } => Listening {
            addr: *local,
            error: None,
            taken: false,
        },
        Listener::Taken => Listening {
            addr: *addr,
            error: Some(format!("Another program uses port {}.", addr.port())),
            taken: true,
        },
        Listener::Failed(why) => Listening {
            addr: *addr,
            error: Some(why.clone()),
            taken: false,
        },
    };
    all.iter().map(one).collect()
}

impl Inner {
    fn stop(&self) {
        self.shared.state.gate.stop();
        self.watchdog.abort();
        for (_, l) in std::mem::take(&mut *self.listeners.lock().unwrap()) {
            if let Listener::Open { task, .. } = l {
                task.abort();
                self.closing.lock().unwrap().push(task);
            }
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.stop();
    }
}
