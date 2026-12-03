//! FTP & FTPS listener runtime: `ArcSwap` hot-reloading, graceful drain via
//! `CancellationToken`, optional/explicit/implicit SNI TLS, `OpenPorts`
//! registration (control port + passive port range with `hold`), and
//! selective per-user disconnection (`disconnect_user`).

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use anyhow::{Context as _, Result, anyhow};
use arc_swap::ArcSwap;
use fg_files::{FileUsersStore, SharedUser};
use fg_net::openports::{OpenPort, OpenPorts, Proto, Release};
use rustls::{
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use serde::Serialize;
use tokio::{net::TcpListener, sync::Mutex as AsyncMutex, task::JoinHandle};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use crate::{
    auth::FtpAuth,
    data::{DataTransport, TcpDataTransport},
    model::{RuntimeTimeouts, Settings, TlsMode, limits},
    session::{ConnectionMeta, SessionContext, SessionRegistry, serve_session},
};

/// Public runtime status returned by management status endpoints.
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeStatus {
    pub running: bool,
    pub listen: Option<String>,
    pub tls_mode: TlsMode,
    pub active_connections: usize,
    /// In-progress transfers on established data channels.
    pub active_data_transfers: usize,
    /// Established data I/O deadline expirations since this runtime was created.
    pub data_idle_timeouts: u64,
    /// Payload bytes read from established data channels since runtime creation.
    /// Includes partial uploads, whether or not they are persisted. Saturates at u64::MAX.
    pub data_bytes_received: u64,
    /// Payload bytes written to established data channels since runtime creation.
    /// Includes partial downloads and listings. Saturates at u64::MAX.
    pub data_bytes_sent: u64,
    /// Explicit and implicit control TLS negotiation errors since runtime creation.
    pub control_tls_handshake_failures: u64,
    /// Explicit and implicit control TLS negotiation deadline expirations since runtime creation.
    pub control_tls_handshake_timeouts: u64,
    pub max_connections: usize,
    pub idle_timeout: u64,
    pub connection_timeout: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Action taken by [`FtpRuntime::on_shared_users_changed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SharedUsersAction {
    /// FTP is disabled or does not use shared users, or nothing relevant changed.
    Noop,
    /// Only passwords changed: disconnected only those users without restarting.
    DisconnectedUsers(Vec<String>),
    /// Structural user change (add/remove/root/readOnly/mounts): restarted server.
    Restarted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BindKey {
    listen_ip: Option<IpAddr>,
    port: u16,
    tls_mode: TlsMode,
}

struct ActiveListener {
    addr: SocketAddr,
    bind_key: BindKey,
    cancel: CancellationToken,
    task: JoinHandle<()>,
    _hold: Option<Release>,
}

impl Drop for ActiveListener {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.task.abort();
    }
}

struct ActiveConnection(Arc<AtomicUsize>);

impl ActiveConnection {
    fn count(active: Arc<AtomicUsize>) -> Self {
        active.fetch_add(1, Ordering::Relaxed);
        Self(active)
    }
}

impl Drop for ActiveConnection {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct DirectoryResolver<F>(F);

impl<F> std::fmt::Debug for DirectoryResolver<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DirectoryResolver")
    }
}

impl<F> ResolvesServerCert for DirectoryResolver<F>
where
    F: Fn(&str) -> Option<Arc<CertifiedKey>> + Send + Sync,
{
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        (self.0)(hello.server_name()?)
    }
}

struct DirectoryCertificateSource {
    resolver: Arc<dyn ResolvesServerCert>,
    available: Box<dyn Fn() -> bool + Send + Sync>,
}

/// Manages the live FTP/FTPS TCP listener, active session registry, and
/// hot-reloadable configuration.
pub struct FtpRuntime {
    snapshot: Arc<ArcSwap<Settings>>,
    auth: Arc<FtpAuth>,
    transport: Arc<dyn DataTransport>,
    sessions: Arc<SessionRegistry>,
    timeouts: RuntimeTimeouts,
    certs: Option<Arc<dyn ResolvesServerCert>>,
    directory_certs: OnceLock<DirectoryCertificateSource>,
    open_ports: Option<Arc<OpenPorts>>,
    active_conns: Arc<AtomicUsize>,
    listener: AsyncMutex<Option<ActiveListener>>,
    last_error: Mutex<Option<String>>,
    bound_addr: Mutex<Option<SocketAddr>>,
    running: AtomicBool,
}

impl FtpRuntime {
    /// Creates a new FTP runtime using production TCP data channels.
    pub fn new(
        initial: Settings,
        shared_users: Arc<FileUsersStore>,
        certs: Option<Arc<dyn ResolvesServerCert>>,
        open_ports: Option<Arc<OpenPorts>>,
        timeouts: RuntimeTimeouts,
    ) -> Arc<Self> {
        Self::with_transport(
            initial,
            shared_users,
            certs,
            open_ports,
            timeouts,
            Arc::new(TcpDataTransport::new()),
        )
    }

    /// Creates a new FTP runtime with a custom [`DataTransport`] (used by tests
    /// to run over in-memory duplex streams when loopback sockets are restricted).
    pub fn with_transport(
        initial: Settings,
        shared_users: Arc<FileUsersStore>,
        certs: Option<Arc<dyn ResolvesServerCert>>,
        open_ports: Option<Arc<OpenPorts>>,
        timeouts: RuntimeTimeouts,
        transport: Arc<dyn DataTransport>,
    ) -> Arc<Self> {
        let snapshot = Arc::new(ArcSwap::from_pointee(initial));
        let auth = Arc::new(FtpAuth::new(shared_users));
        Arc::new(Self {
            snapshot,
            auth,
            transport,
            sessions: Arc::new(SessionRegistry::new()),
            timeouts,
            certs,
            directory_certs: OnceLock::new(),
            open_ports,
            active_conns: Arc::new(AtomicUsize::new(0)),
            listener: AsyncMutex::new(None),
            last_error: Mutex::new(None),
            bound_addr: Mutex::new(None),
            running: AtomicBool::new(false),
        })
    }

    /// Supplies the live DNS certificate lookup before the directory listener starts.
    pub fn set_directory_certificate_lookup(
        &self,
        lookup: impl Fn(&str) -> Option<Arc<CertifiedKey>> + Send + Sync + 'static,
        available: impl Fn() -> bool + Send + Sync + 'static,
    ) {
        self.directory_certs
            .get_or_init(|| DirectoryCertificateSource {
                resolver: Arc::new(DirectoryResolver(lookup)),
                available: Box::new(available),
            });
    }

    /// Returns `true` if a TLS certificate resolver is configured.
    pub fn has_certs(&self) -> bool {
        self.certs.is_some()
            || self
                .directory_certs
                .get()
                .is_some_and(|source| (source.available)())
    }

    /// Returns the currently bound control socket address if listening.
    pub fn bound_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.lock().expect("bound addr lock poisoned")
    }

    /// Returns the latest published immutable settings snapshot (lock-free).
    pub fn snapshot(&self) -> Arc<Settings> {
        self.snapshot.load_full()
    }

    /// Returns the active session registry.
    pub fn sessions(&self) -> Arc<SessionRegistry> {
        Arc::clone(&self.sessions)
    }

    /// Disconnects all active sessions logged in as `username` (case-insensitive)
    /// without restarting the FTP listener (WP-64 §3.3).
    pub fn disconnect_user(&self, username: &str) -> usize {
        self.sessions.disconnect_user(username)
    }

    /// Reacts to a shared-users update per WP-64 §3.3:
    /// - If only passwords changed, disconnects only those users without restarting.
    /// - If users were added/removed or roots/mounts/readOnly changed, restarts
    ///   the FTP server (when enabled and `sharedUsers` is true).
    pub async fn on_shared_users_changed(
        &self,
        previous: &[SharedUser],
        updated: &[SharedUser],
    ) -> Result<SharedUsersAction> {
        let settings = self.snapshot.load();
        if !settings.enable || !settings.shared_users {
            return Ok(SharedUsersAction::Noop);
        }

        let prev_map: HashMap<String, &SharedUser> = previous
            .iter()
            .map(|u| (u.name.to_lowercase(), u))
            .collect();
        let next_map: HashMap<String, &SharedUser> =
            updated.iter().map(|u| (u.name.to_lowercase(), u)).collect();

        if prev_map.len() != next_map.len() {
            self.restart().await?;
            return Ok(SharedUsersAction::Restarted);
        }

        let mut pw_changed = Vec::new();
        for (lower, prev_u) in &prev_map {
            let Some(next_u) = next_map.get(lower) else {
                self.restart().await?;
                return Ok(SharedUsersAction::Restarted);
            };
            if prev_u.root != next_u.root
                || prev_u.read_only != next_u.read_only
                || prev_u.mounts != next_u.mounts
            {
                self.restart().await?;
                return Ok(SharedUsersAction::Restarted);
            }
            if prev_u.password != next_u.password {
                pw_changed.push(next_u.name.clone());
            }
        }

        if pw_changed.is_empty() {
            return Ok(SharedUsersAction::Noop);
        }

        for name in &pw_changed {
            self.disconnect_user(name);
        }
        Ok(SharedUsersAction::DisconnectedUsers(pw_changed))
    }

    /// Builds a [`SessionContext`] backed by this runtime's live state (useful
    /// both internally in the accept loop and in direct duplex protocol tests).
    pub fn session_context(&self) -> Result<Arc<SessionContext>> {
        let settings = self.snapshot.load();
        let tls_acceptor = self.tls_acceptor(settings.tls_mode)?;
        Ok(Arc::new(SessionContext {
            snapshot: Arc::clone(&self.snapshot),
            auth: Arc::clone(&self.auth),
            transport: Arc::clone(&self.transport),
            tls_acceptor,
            open_ports: self.open_ports.clone(),
            sessions: Arc::clone(&self.sessions),
            timeouts: self.timeouts,
        }))
    }

    /// Returns current runtime status.
    pub fn status(&self) -> RuntimeStatus {
        let snap = self.snapshot.load();
        let (active_data_transfers, data_idle_timeouts) = self.sessions.data_transfers();
        let (data_bytes_received, data_bytes_sent) = self.sessions.data_bytes();
        let (control_tls_handshake_failures, control_tls_handshake_timeouts) =
            self.sessions.control_tls_handshakes();
        RuntimeStatus {
            running: self.running.load(Ordering::Acquire),
            listen: self.bound_addr().map(|a| a.to_string()),
            tls_mode: snap.tls_mode,
            active_connections: self.active_conns.load(Ordering::Relaxed),
            active_data_transfers,
            data_idle_timeouts,
            data_bytes_received,
            data_bytes_sent,
            control_tls_handshake_failures,
            control_tls_handshake_timeouts,
            max_connections: snap.effective_max_connections(),
            idle_timeout: self.timeouts.idle(&snap).as_secs(),
            connection_timeout: self.timeouts.connection(&snap).as_secs(),
            last_error: self
                .last_error
                .lock()
                .expect("last_error lock poisoned")
                .clone(),
        }
    }

    /// Hot-applies updated settings: publishes snapshot immediately, updates
    /// `OpenPorts`, and starts/stops/restarts the TCP listener only if
    /// `enable`, `listen_ip`, `port`, or `tls_mode` changed.
    pub async fn apply(&self, settings: Settings) -> Result<()> {
        let next_key = BindKey {
            listen_ip: settings.listen_ip,
            port: settings.port,
            tls_mode: settings.tls_mode,
        };
        let enable = settings.enable;
        let passive_range = settings.passive_range();
        self.snapshot.store(Arc::new(settings));

        let mut guard = self.listener.lock().await;
        if !enable {
            self.stop_locked(&mut guard).await;
            return Ok(());
        }
        if let Some(active) = guard.as_ref()
            && active.bind_key == next_key
        {
            // Hot-update registered passive port range without restarting listener.
            self.register_open_ports(active.addr.port(), passive_range);
            return Ok(());
        }
        self.stop_locked(&mut guard).await;
        self.start_locked(&mut guard, next_key, passive_range).await
    }

    /// Forces a listener restart if FTP is currently enabled.
    pub async fn restart(&self) -> Result<()> {
        let settings = self.snapshot.load_full();
        let mut guard = self.listener.lock().await;
        self.stop_locked(&mut guard).await;
        if settings.enable {
            let key = BindKey {
                listen_ip: settings.listen_ip,
                port: settings.port,
                tls_mode: settings.tls_mode,
            };
            self.start_locked(&mut guard, key, settings.passive_range())
                .await?;
        }
        Ok(())
    }

    /// Stops the listener and gracefully drains connections.
    pub async fn stop(&self) {
        let mut guard = self.listener.lock().await;
        self.stop_locked(&mut guard).await;
    }

    fn tls_acceptor(&self, mode: TlsMode) -> Result<Option<TlsAcceptor>> {
        let directory = self
            .directory_certs
            .get()
            .filter(|source| mode.requires_tls() && (source.available)());
        let certs = self
            .certs
            .clone()
            .or_else(|| directory.map(|source| source.resolver.clone()));
        build_optional_tls_acceptor(mode, certs, directory.is_some())
    }

    async fn start_locked(
        &self,
        guard: &mut Option<ActiveListener>,
        key: BindKey,
        passive_range: Option<(u16, u16)>,
    ) -> Result<()> {
        let tls_acceptor = match self.tls_acceptor(key.tls_mode) {
            Ok(acc) => acc,
            Err(err) => {
                *self.last_error.lock().expect("last_error lock poisoned") = Some(err.to_string());
                return Err(err);
            }
        };

        let bind_ip = key.listen_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let bind_addr = SocketAddr::new(bind_ip, key.port);
        let tcp = match TcpListener::bind(bind_addr).await {
            Ok(l) => l,
            Err(err) => {
                let msg = format!("bind FTP listener on {bind_addr}: {err}");
                *self.last_error.lock().expect("last_error lock poisoned") = Some(msg.clone());
                return Err(anyhow!(msg));
            }
        };
        let local_addr = tcp.local_addr().context("query FTP bound address")?;

        // Immediately hold control port open and publish control + passive range
        // to OpenPorts so strict-mode intrusion detection never bans clients in
        // a startup gap (WP-64 §8).
        let hold = self.open_ports.as_ref().map(|ports| ports.hold(local_addr));
        self.register_open_ports(local_addr.port(), passive_range);

        if passive_range.is_none() {
            tracing::warn!(
                listen = %local_addr,
                "FTP passive port range is unset (OS random ports); set passiveStart/passiveEnd so IPv6 strict mode does not treat data connections as port scans"
            );
        }

        let snap = self.snapshot.load();
        let shared_count = if snap.shared_users {
            self.auth.shared_users().usable_user_count()
        } else {
            0
        };
        tracing::info!(
            listen = %local_addr,
            tls_mode = key.tls_mode.as_u8(),
            local_users = snap.users.len(),
            shared_users = shared_count,
            "FTP listener started"
        );

        let ctx = Arc::new(SessionContext {
            snapshot: Arc::clone(&self.snapshot),
            auth: Arc::clone(&self.auth),
            transport: Arc::clone(&self.transport),
            tls_acceptor,
            open_ports: self.open_ports.clone(),
            sessions: Arc::clone(&self.sessions),
            timeouts: self.timeouts,
        });

        let cancel = CancellationToken::new();
        let loop_cancel = cancel.clone();
        let active_conns = Arc::clone(&self.active_conns);

        let task = tokio::spawn(async move {
            accept_loop(tcp, ctx, active_conns, loop_cancel).await;
        });

        *self.last_error.lock().expect("last_error lock poisoned") = None;
        *self.bound_addr.lock().expect("bound addr lock poisoned") = Some(local_addr);
        self.running.store(true, Ordering::Release);

        *guard = Some(ActiveListener {
            addr: local_addr,
            bind_key: key,
            cancel,
            task,
            _hold: hold,
        });
        Ok(())
    }

    async fn stop_locked(&self, guard: &mut Option<ActiveListener>) {
        if let Some(mut active) = guard.take() {
            active.cancel.cancel();
            if tokio::time::timeout(limits::SHUTDOWN_DEADLINE, &mut active.task)
                .await
                .is_err()
            {
                active.task.abort();
                let _ = (&mut active.task).await;
            }
            tracing::info!(listen = %active.addr, "FTP listener stopped");
        }
        self.running.store(false, Ordering::Release);
        *self.bound_addr.lock().expect("bound addr lock poisoned") = None;
        if let Some(ports) = &self.open_ports {
            ports.set("ftp", &[]);
        }
    }

    fn register_open_ports(&self, control_port: u16, passive_range: Option<(u16, u16)>) {
        if let Some(ports) = &self.open_ports {
            let list = build_open_ports_list(control_port, passive_range);
            ports.set("ftp", &list);
        }
    }
}

/// Computes the TCP `OpenPort` entries for the FTP control port plus any
/// configured passive port range.
pub fn build_open_ports_list(
    control_port: u16,
    passive_range: Option<(u16, u16)>,
) -> Vec<OpenPort> {
    let mut ports = Vec::new();
    ports.push(OpenPort {
        proto: Proto::Tcp,
        port: control_port,
    });
    if let Some((start, end)) = passive_range {
        for p in start..=end {
            if p != control_port {
                ports.push(OpenPort {
                    proto: Proto::Tcp,
                    port: p,
                });
            }
        }
    }
    ports
}

fn build_optional_tls_acceptor(
    tls_mode: TlsMode,
    certs: Option<Arc<dyn ResolvesServerCert>>,
    check_certificate_on_each_connection: bool,
) -> Result<Option<TlsAcceptor>> {
    let Some(resolver) = certs else {
        if tls_mode.requires_tls() {
            return Err(anyhow!(
                "FTPS tlsMode={} requires a certificate provider",
                tls_mode.as_u8()
            ));
        }
        return Ok(None);
    };

    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .context("configure rustls protocol versions")?
    .with_no_client_auth()
    .with_cert_resolver(resolver);
    if check_certificate_on_each_connection {
        cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        cfg.send_tls13_tickets = 0;
    }
    Ok(Some(TlsAcceptor::from(Arc::new(cfg))))
}

async fn accept_loop(
    listener: TcpListener,
    ctx: Arc<SessionContext>,
    active_conns: Arc<AtomicUsize>,
    cancel: CancellationToken,
) {
    let mut conn_tasks = tokio::task::JoinSet::new();
    let fallback_local = listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), limits::DEFAULT_PORT));

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            Some(_) = conn_tasks.join_next(), if !conn_tasks.is_empty() => {}
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let max_connections = ctx.snapshot.load().effective_max_connections();
                        if active_conns.load(Ordering::Relaxed) >= max_connections {
                            tracing::warn!(%peer, "FTP connection rejected: max connections reached");
                            drop(stream);
                            continue;
                        }
                        let _ = stream.set_nodelay(true);
                        let local_addr = stream.local_addr().unwrap_or(fallback_local);
                        let session_ctx = Arc::clone(&ctx);
                        let active = ActiveConnection::count(active_conns.clone());
                        let conn_cancel = cancel.child_token();
                        conn_tasks.spawn(async move {
                            let _active = active;
                            let meta = ConnectionMeta {
                                peer_addr: peer,
                                local_addr,
                            };
                            serve_session(stream, meta, session_ctx, conn_cancel).await;
                        });
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "FTP accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }

    drop(listener);
    while conn_tasks.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use fg_config::ConfigStore;
    use fg_files::{FailureReporter, Throttle};

    use super::*;

    #[tokio::test]
    async fn ftp_open_ports_registered() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = ConfigStore::open(&tmp.path().join("cfg")).unwrap();
        let shared = FileUsersStore::load_with_options(
            cfg,
            Arc::new(Throttle::new()),
            Arc::new(FailureReporter::new(None)),
            4,
            Arc::new(SystemTime::now),
        )
        .unwrap();

        let open_ports = OpenPorts::new();
        let settings = Settings {
            enable: true,
            listen_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            port: 0,
            passive_start: 51000,
            passive_end: 51005,
            ..Settings::default()
        };

        let rt = FtpRuntime::new(
            settings.clone(),
            shared,
            None,
            Some(Arc::clone(&open_ports)),
            RuntimeTimeouts::default(),
        );
        rt.apply(settings).await.unwrap();

        let ctrl_port = rt.bound_addr().unwrap().port();
        assert!(open_ports.is_open(Proto::Tcp, ctrl_port));
        for p in 51000..=51005 {
            assert!(
                open_ports.is_open(Proto::Tcp, p),
                "passive port {p} not open"
            );
        }
        assert!(!open_ports.is_open(Proto::Tcp, 51006));

        rt.stop().await;
        assert!(!open_ports.is_open(Proto::Tcp, ctrl_port));
        assert!(!open_ports.is_open(Proto::Tcp, 51000));
    }
}
