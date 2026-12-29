//! Live TLS 1.3 WebDAV HTTPS server with pre-TLS IP ACL enforcement, instant connection
//! abort on block/stop/lock, live config hot-reload, and idle auto-off watchdog.

use crate::acl::{AclDecision, AuthLimiter, CompiledAcl};
use crate::config::ShareConfig;
use crate::fs::ShareFs;
use crate::tls::{build_tls_acceptor, generate_self_signed};
use crate::tracker::{AttemptOutcome, ConnectionTracker, IpLogPage, IpLogQuery};
use crate::webdav::{LockTable, WebDavState, handle_request};
use crate::{Result, ShareError};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Live runtime status reported over `m.sock` to the Mac app.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareRuntimeStatus {
    pub running: bool,
    pub listen_addr: Option<String>,
    pub port: u16,
    pub active_shares: usize,
    pub active_connections: u32,
    pub tls_fingerprint_sha256: Option<String>,
    pub advertise_bonjour: bool,
    pub vault_writable: bool,
}

pub struct ShareServer;

/// Handle to a running (and dynamically reconfigurable) WebDAV-over-HTTPS server.
#[derive(Clone)]
pub struct ShareHandle {
    listen_addr: SocketAddr,
    state: Arc<WebDavState>,
    acl: Arc<RwLock<CompiledAcl>>,
    shutdown_tx: watch::Sender<bool>,
}

impl ShareServer {
    /// Start the TLS 1.3 WebDAV server bound to `bind_addr` (e.g. `0.0.0.0:8443` or `127.0.0.1:0`
    /// in tests). Generates a self-signed certificate if `config.tls` is `None`.
    pub async fn start(
        bind_addr: SocketAddr,
        mut config: ShareConfig,
        fs: Arc<dyn ShareFs>,
        temp_dir: PathBuf,
        hostnames: &[String],
        current_ips: &[IpAddr],
        on_share_disabled: Option<Arc<dyn Fn(&str, &str) + Send + Sync>>,
    ) -> Result<(ShareHandle, ShareConfig)> {
        config.validate()?;
        if config.tls.is_none() {
            let generated = generate_self_signed(hostnames, current_ips)?;
            config.tls = Some(generated.stored);
        }
        let tls_cfg = config
            .tls
            .as_ref()
            .ok_or_else(|| ShareError::Tls("missing TLS certificate".into()))?;
        let acceptor = build_tls_acceptor(tls_cfg)?;
        let compiled_acl = CompiledAcl::compile(&config.acl)?;

        let listener = TcpListener::bind(bind_addr).await?;
        let listen_addr = listener.local_addr()?;

        let tracker = ConnectionTracker::default();
        let state = Arc::new(WebDavState {
            config: RwLock::new(config.clone()),
            fs,
            tracker,
            auth_limiter: AuthLimiter::default(),
            locks: LockTable::default(),
            temp_dir,
            on_share_disabled,
            last_activity: Mutex::new(Instant::now()),
        });
        let acl = Arc::new(RwLock::new(compiled_acl));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        // Idle auto-off watchdog task
        let idle_state = state.clone();
        let idle_tx = shutdown_tx.clone();
        let mut idle_rx = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = idle_rx.changed() => {
                        if *idle_rx.borrow() { break; }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(15)) => {
                        let limit_mins = idle_state.config.read().unwrap().idle_auto_off_minutes;
                        if let Some(mins) = limit_mins {
                            let active = idle_state.tracker.active_connection_count();
                            let elapsed = idle_state.last_activity.lock().unwrap().elapsed();
                            if active == 0 && elapsed >= Duration::from_secs(u64::from(mins) * 60) {
                                tracing::info!("Local Sharing idle timer elapsed; stopping listener");
                                let _ = idle_tx.send(true);
                                break;
                            }
                        }
                    }
                }
            }
        });

        // Accept loop
        let loop_state = state.clone();
        let loop_acl = acl.clone();
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    r = listener.accept() => r,
                };
                let (stream, peer) = match accepted {
                    Ok(p) => p,
                    Err(e) => {
                        tracing::warn!("WebDAV accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let peer_ip = peer.ip();

                // Enforce IP Allowlist / Blocklist / Public-IP guard BEFORE TLS handshake!
                let decision = loop_acl.read().unwrap().check(peer_ip);
                if decision != AclDecision::Allowed {
                    let outcome = match decision {
                        AclDecision::BlockedNotAllowlisted => AttemptOutcome::BlockedNotAllowlisted,
                        AclDecision::BlockedByBlocklist => AttemptOutcome::BlockedByBlocklist,
                        AclDecision::BlockedPublicIp => AttemptOutcome::BlockedPublicIp,
                        AclDecision::Allowed => unreachable!(),
                    };
                    loop_state.tracker.record(peer_ip, outcome, None, None);
                    drop(stream);
                    continue;
                }

                let conn_acceptor = acceptor.clone();
                let conn_state = loop_state.clone();
                let mut conn_shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    let (_guard, disconnect_notify) = conn_state.tracker.enter_connection(peer_ip);
                    let tls_res = tokio::select! {
                        _ = conn_shutdown.changed() => return,
                        _ = disconnect_notify.notified() => return,
                        r = tokio::time::timeout(Duration::from_secs(10), conn_acceptor.accept(stream)) => r,
                    };
                    let Ok(Ok(tls_stream)) = tls_res else {
                        return;
                    };

                    let io = TokioIo::new(tls_stream);
                    let svc_state = conn_state.clone();
                    let service = service_fn(move |req| {
                        let st = svc_state.clone();
                        async move {
                            Ok::<_, std::convert::Infallible>(handle_request(st, peer_ip, req).await)
                        }
                    });
                    let conn = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, service);
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = &mut conn => {}
                        _ = conn_shutdown.changed() => {}
                        _ = disconnect_notify.notified() => {}
                    }
                });
            }
            loop_state.tracker.disconnect_all();
        });

        let handle = ShareHandle {
            listen_addr,
            state,
            acl,
            shutdown_tx,
        };
        Ok((handle, config))
    }
}

impl ShareHandle {
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn is_running(&self) -> bool {
        !*self.shutdown_tx.borrow()
    }

    /// Hot-reload shares and ACL rules (immediately disconnecting any newly blocked IPs).
    pub fn update_config(&self, new_cfg: ShareConfig) -> Result<()> {
        new_cfg.validate()?;
        let new_acl = CompiledAcl::compile(&new_cfg.acl)?;
        {
            *self.acl.write().unwrap() = new_acl.clone();
            *self.state.config.write().unwrap() = new_cfg;
        }
        // Disconnect any currently connected IP that is no longer allowed under the new ACL.
        let active = self.state.tracker.query(&IpLogQuery {
            filter: crate::tracker::IpFilter::Active,
            page_size: 200,
            ..Default::default()
        });
        for item in active.items {
            if new_acl.check(item.ip) != AclDecision::Allowed {
                self.state.tracker.disconnect_ip(item.ip);
            }
        }
        Ok(())
    }

    /// Read the current config (including any share auto-disabled due to a moved/deleted folder).
    pub fn config(&self) -> ShareConfig {
        self.state.config.read().unwrap().clone()
    }

    /// Immediately disconnect all active connections from `ip`.
    pub fn disconnect_ip(&self, ip: IpAddr) {
        self.state.tracker.disconnect_ip(ip);
    }

    /// Query the paginated per-IP connections and attempts table.
    pub fn query_ips(&self, query: &IpLogQuery) -> IpLogPage {
        self.state.tracker.query(query)
    }

    pub fn clear_log(&self) {
        self.state.tracker.clear_log();
    }

    pub fn status(&self) -> ShareRuntimeStatus {
        let cfg = self.state.config.read().unwrap();
        let running = self.is_running();
        ShareRuntimeStatus {
            running,
            listen_addr: running.then(|| self.listen_addr.to_string()),
            port: self.listen_addr.port(),
            active_shares: cfg.shares.iter().filter(|s| s.enabled).count(),
            active_connections: self.state.tracker.active_connection_count(),
            tls_fingerprint_sha256: cfg.tls.as_ref().map(|t| t.fingerprint_sha256.clone()),
            advertise_bonjour: cfg.advertise_bonjour,
            vault_writable: self.state.fs.vault_writable(),
        }
    }

    /// Instant kill switch: stop accepting new connections and abort all active client sessions.
    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
        self.state.tracker.disconnect_all();
    }
}
