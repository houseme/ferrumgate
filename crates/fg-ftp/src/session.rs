//! Pure-Rust RFC 959 + RFC 4217 FTP/FTPS control-session state machine.
//!
//! Operates over any `AsyncRead + AsyncWrite + Unpin + Send + 'static` control
//! stream (real `TcpStream` in production, `tokio::io::DuplexStream` in tests)
//! and delegates data channels to [`DataTransport`] and filesystem access
//! strictly to `fg_files::MultiRoot` / `ConfinedRoot`.

use std::{
    collections::HashMap,
    future::Future,
    io::{self, Read as _, Seek as _, SeekFrom, Write as _},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, SystemTime},
};

use arc_swap::ArcSwap;
use cap_std::fs::OpenOptions;
use fg_files::{ConfinedRoot, DirError, EntryInfo, MultiRoot, ResolvedMount};
use fg_net::openports::OpenPorts;
use time::OffsetDateTime;
use tokio::{
    io::{
        AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
        BufReader, ReadBuf,
    },
    sync::mpsc,
    time::Instant,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use crate::{
    auth::{AuthenticatedUser, FtpAuth, FtpAuthError},
    data::{DataStream, DataTransport, PendingDataChannel},
    model::{RuntimeTimeouts, Settings, TlsMode, limits},
};

/// Registry of active authenticated FTP sessions, enabling selective per-user
/// disconnection (e.g., when a shared user's password changes without
/// restarting the FTP server).
#[derive(Default)]
pub struct SessionRegistry {
    next_id: AtomicU64,
    sessions: Mutex<HashMap<u64, (String, CancellationToken)>>,
    active_data_transfers: AtomicUsize,
    data_idle_timeouts: AtomicU64,
    data_bytes_received: AtomicU64,
    data_bytes_sent: AtomicU64,
    control_tls_handshake_failures: AtomicU64,
    control_tls_handshake_timeouts: AtomicU64,
}

impl SessionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Allocates a unique session ID for a newly accepted connection.
    pub fn alloc_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Associates an active session ID with an authenticated username.
    pub fn bind_user(&self, session_id: u64, username: &str, token: CancellationToken) {
        self.sessions
            .lock()
            .expect("session registry poisoned")
            .insert(session_id, (username.to_lowercase(), token));
    }

    /// Removes a session when it terminates.
    pub fn unregister(&self, session_id: u64) {
        self.sessions
            .lock()
            .expect("session registry poisoned")
            .remove(&session_id);
    }

    /// Disconnects every active session logged in as `username` (case-insensitive)
    /// without affecting other users or restarting the listener.
    /// Returns the number of sessions cancelled.
    pub fn disconnect_user(&self, username: &str) -> usize {
        let lower = username.to_lowercase();
        let tokens: Vec<CancellationToken> = {
            let map = self.sessions.lock().expect("session registry poisoned");
            map.values()
                .filter(|(u, _)| *u == lower)
                .map(|(_, tok)| tok.clone())
                .collect()
        };
        let count = tokens.len();
        for tok in tokens {
            tok.cancel();
        }
        count
    }

    /// Returns the count of active authenticated sessions for `username`.
    pub fn user_session_count(&self, username: &str) -> usize {
        let lower = username.to_lowercase();
        self.sessions
            .lock()
            .expect("session registry poisoned")
            .values()
            .filter(|(u, _)| *u == lower)
            .count()
    }

    pub(crate) fn data_transfers(&self) -> (usize, u64) {
        (
            self.active_data_transfers.load(Ordering::Relaxed),
            self.data_idle_timeouts.load(Ordering::Relaxed),
        )
    }

    pub(crate) fn data_bytes(&self) -> (u64, u64) {
        (
            self.data_bytes_received.load(Ordering::Relaxed),
            self.data_bytes_sent.load(Ordering::Relaxed),
        )
    }

    pub(crate) fn control_tls_handshakes(&self) -> (u64, u64) {
        (
            self.control_tls_handshake_failures.load(Ordering::Relaxed),
            self.control_tls_handshake_timeouts.load(Ordering::Relaxed),
        )
    }
}

/// Shared context passed into every FTP control session.
pub struct SessionContext {
    pub snapshot: Arc<ArcSwap<Settings>>,
    pub auth: Arc<FtpAuth>,
    pub transport: Arc<dyn DataTransport>,
    pub tls_acceptor: Option<TlsAcceptor>,
    pub open_ports: Option<Arc<OpenPorts>>,
    pub sessions: Arc<SessionRegistry>,
    pub timeouts: RuntimeTimeouts,
}

/// Connection endpoint metadata for a control session.
#[derive(Clone, Copy, Debug)]
pub struct ConnectionMeta {
    pub peer_addr: SocketAddr,
    pub local_addr: SocketAddr,
}

/// Control stream wrapper supporting in-place STARTTLS upgrade (`AUTH TLS`)
/// as well as implicit TLS.
enum ControlIo<S> {
    Plain(S),
    Tls(Box<tokio_rustls::server::TlsStream<S>>),
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ControlIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ControlIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransferType {
    Binary,
    Ascii,
}

struct AuthedState {
    user: AuthenticatedUser,
    root: MultiRoot,
    cwd: String,
    rename_from: Option<String>,
}

struct SessionGuard {
    registry: Arc<SessionRegistry>,
    session_id: u64,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.registry.unregister(self.session_id);
    }
}

/// Runs a complete FTP/FTPS control session until `QUIT`, EOF, timeout, or
/// cancellation (server drain or `disconnect_user`).
pub async fn serve_session<S>(
    stream: S,
    meta: ConnectionMeta,
    ctx: Arc<SessionContext>,
    cancel: CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let session_id = ctx.sessions.alloc_id();
    let _guard = SessionGuard {
        registry: Arc::clone(&ctx.sessions),
        session_id,
    };

    let initial_settings = ctx.snapshot.load_full();
    let tls_mode = initial_settings.tls_mode;
    let conn_timeout = ctx.timeouts.connection(&initial_settings);

    // Handle implicit FTPS handshake immediately on connect before sending 220.
    let (io_stream, mut tls_active) = if tls_mode == TlsMode::Implicit {
        let Some(acceptor) = ctx.tls_acceptor.as_ref() else {
            tracing::warn!("FTP implicit TLS mode active without certificate acceptor");
            return;
        };
        match tokio::time::timeout(conn_timeout, acceptor.accept(stream)).await {
            Ok(Ok(tls_stream)) => (ControlIo::Tls(Box::new(tls_stream)), true),
            Ok(Err(err)) => {
                ctx.sessions
                    .control_tls_handshake_failures
                    .fetch_add(1, Ordering::Relaxed);
                tracing::debug!(peer = %meta.peer_addr, error = %err, "FTPS implicit TLS handshake failed");
                return;
            }
            Err(_) => {
                ctx.sessions
                    .control_tls_handshake_timeouts
                    .fetch_add(1, Ordering::Relaxed);
                tracing::debug!(peer = %meta.peer_addr, "FTPS implicit TLS handshake timed out");
                return;
            }
        }
    } else {
        (ControlIo::Plain(stream), false)
    };

    let mut reader = BufReader::new(io_stream);
    if write_reply(&mut reader, 220, "FerrumGate FTP Server ready.")
        .await
        .is_err()
    {
        return;
    }

    let auth_deadline = Instant::now() + conn_timeout;
    let mut pending_user: Option<String> = None;
    let mut authed: Option<AuthedState> = None;
    let mut transfer_type = TransferType::Binary;
    let mut pbsz_set = false;
    let mut data_tls = false;
    let mut rest_offset: u64 = 0;
    let mut pending_data: Option<PendingDataChannel> = None;

    loop {
        let settings = ctx.snapshot.load_full();
        let idle_timeout = ctx.timeouts.idle(&settings);
        let read_timeout = if authed.is_none() {
            let remaining = auth_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let _ = write_reply_brief(&mut reader, 421, "Authentication timeout.").await;
                break;
            }
            remaining.min(idle_timeout)
        } else {
            idle_timeout
        };

        let line_res = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                let _ = write_reply_brief(
                    &mut reader,
                    421,
                    "Service not available, closing control connection.",
                ).await;
                break;
            }
            res = tokio::time::timeout(read_timeout, read_command_line(&mut reader, limits::MAX_COMMAND_LINE_BYTES)) => res,
        };

        let line = match line_res {
            Err(_) => {
                let msg = if authed.is_none() {
                    "Authentication timeout."
                } else {
                    "Idle timeout, closing control connection."
                };
                let _ = write_reply_brief(&mut reader, 421, msg).await;
                break;
            }
            Ok(Err(_)) => break,
            Ok(Ok(LineRead::Eof)) => break,
            Ok(Ok(LineRead::TooLong)) => {
                let _ = write_reply_brief(&mut reader, 500, "Command line too long.").await;
                break;
            }
            Ok(Ok(LineRead::InvalidUtf8)) => {
                if write_reply(&mut reader, 501, "Invalid UTF-8 in command.")
                    .await
                    .is_err()
                {
                    break;
                }
                continue;
            }
            Ok(Ok(LineRead::Line(l))) => l,
        };

        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            continue;
        }
        let (cmd_raw, arg_raw) = split_command(trimmed);
        let cmd = cmd_raw.to_ascii_uppercase();

        // Commands allowed before TLS upgrade in MandatoryExplicit mode.
        let allowed_before_tls = matches!(cmd.as_str(), "AUTH" | "FEAT" | "NOOP" | "QUIT" | "OPTS");
        if tls_mode == TlsMode::MandatoryExplicit && !tls_active && !allowed_before_tls {
            if write_reply(
                &mut reader,
                530,
                "Non-anonymous sessions must use encryption (AUTH TLS required).",
            )
            .await
            .is_err()
            {
                break;
            }
            continue;
        }

        // Handle commands available before authentication.
        match cmd.as_str() {
            "QUIT" => {
                let _ = write_reply_brief(&mut reader, 221, "Goodbye.").await;
                break;
            }
            "NOOP" => {
                if write_reply(&mut reader, 200, "NOOP ok.").await.is_err() {
                    break;
                }
                continue;
            }
            "FEAT" => {
                if write_feat(&mut reader, ctx.tls_acceptor.is_some())
                    .await
                    .is_err()
                {
                    break;
                }
                continue;
            }
            "OPTS" => {
                let upper = arg_raw.trim().to_ascii_uppercase();
                let ok = upper == "UTF8 ON" || upper.starts_with("MLST");
                let res = if ok {
                    write_reply(&mut reader, 200, "OPTS accepted.").await
                } else {
                    write_reply(&mut reader, 501, "Unsupported OPTS argument.").await
                };
                if res.is_err() {
                    break;
                }
                continue;
            }
            "AUTH" => {
                let mech = arg_raw.trim().to_ascii_uppercase();
                if mech != "TLS" && mech != "SSL" {
                    if write_reply(&mut reader, 504, "Unsupported AUTH mechanism.")
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
                if tls_active {
                    if write_reply(&mut reader, 503, "Already using TLS.")
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
                let Some(acceptor) = ctx.tls_acceptor.as_ref() else {
                    if write_reply(&mut reader, 534, "TLS is not configured on this server.")
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                };
                // Reject pipelined plaintext bytes after AUTH TLS (STARTTLS injection defense).
                if !reader.buffer().is_empty() {
                    let _ = write_reply_brief(&mut reader, 500, "Unexpected data after AUTH TLS.")
                        .await;
                    break;
                }
                if write_reply(&mut reader, 234, "Proceed with TLS negotiation.")
                    .await
                    .is_err()
                {
                    break;
                }
                let inner = reader.into_inner();
                let raw = match inner {
                    ControlIo::Plain(s) => s,
                    ControlIo::Tls(_) => return,
                };
                let hs_timeout = ctx.timeouts.connection(&settings);
                match tokio::time::timeout(hs_timeout, acceptor.accept(raw)).await {
                    Ok(Ok(tls_stream)) => {
                        reader = BufReader::new(ControlIo::Tls(Box::new(tls_stream)));
                        tls_active = true;
                        // Reset any pre-TLS auth state.
                        pending_user = None;
                        pbsz_set = false;
                        data_tls = false;
                    }
                    Ok(Err(err)) => {
                        ctx.sessions
                            .control_tls_handshake_failures
                            .fetch_add(1, Ordering::Relaxed);
                        tracing::debug!(peer = %meta.peer_addr, error = %err, "FTPS AUTH TLS handshake failed");
                        return;
                    }
                    Err(_) => {
                        ctx.sessions
                            .control_tls_handshake_timeouts
                            .fetch_add(1, Ordering::Relaxed);
                        tracing::debug!(peer = %meta.peer_addr, "FTPS AUTH TLS handshake timed out");
                        return;
                    }
                }
                continue;
            }
            "PBSZ" => {
                if !tls_active {
                    if write_reply(&mut reader, 503, "AUTH TLS required before PBSZ.")
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
                if arg_raw.trim() != "0" {
                    if write_reply(&mut reader, 501, "Only PBSZ 0 is supported.")
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
                pbsz_set = true;
                if write_reply(&mut reader, 200, "PBSZ=0").await.is_err() {
                    break;
                }
                continue;
            }
            "PROT" => {
                if !tls_active || !pbsz_set {
                    if write_reply(&mut reader, 503, "PBSZ 0 required before PROT.")
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
                match arg_raw.trim().to_ascii_uppercase().as_str() {
                    "P" => {
                        data_tls = true;
                        if write_reply(&mut reader, 200, "Protection level set to P.")
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    "C" if tls_mode.requires_tls() => {
                        if write_reply(
                            &mut reader,
                            534,
                            "Encrypted data channel required (PROT P).",
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    "C" => {
                        data_tls = false;
                        if write_reply(&mut reader, 200, "Protection level set to C.")
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    _ => {
                        if write_reply(&mut reader, 536, "Unsupported protection level.")
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
                continue;
            }
            "USER" => {
                let name = arg_raw.trim();
                if name.is_empty() {
                    if write_reply(&mut reader, 501, "Username required.")
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
                // Re-authenticating clears previous session state.
                if authed.is_some() {
                    ctx.sessions.unregister(session_id);
                    authed = None;
                    pending_data = None;
                    rest_offset = 0;
                }
                pending_user = Some(name.to_string());
                if write_reply(&mut reader, 331, "Password required.")
                    .await
                    .is_err()
                {
                    break;
                }
                continue;
            }
            "PASS" => {
                let Some(username) = pending_user.take() else {
                    if write_reply(&mut reader, 503, "Login with USER first.")
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                };
                let login = async {
                    let user = ctx
                        .auth
                        .authenticate(&username, arg_raw, meta.peer_addr.ip(), &settings)
                        .await?;
                    let root = ctx.auth.open_root(&user).await;
                    Ok((user, root))
                };
                let login = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    result = tokio::time::timeout_at(auth_deadline, login) => result,
                };
                let Ok(login) = login else {
                    let _ = write_reply_brief(&mut reader, 421, "Authentication timeout.").await;
                    break;
                };
                match login {
                    Ok((user, open_res)) => match open_res {
                        Ok(Ok(root)) => {
                            ctx.sessions
                                .bind_user(session_id, user.name(), cancel.clone());
                            authed = Some(AuthedState {
                                user,
                                root,
                                cwd: "/".to_string(),
                                rename_from: None,
                            });
                            if write_reply(&mut reader, 230, "User logged in, proceed.")
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Ok(Err(DirError::Protected)) => {
                            tracing::warn!(
                                user = %user.name(),
                                "FTP user directory is inside a protected configuration directory"
                            );
                            if write_reply(
                                &mut reader,
                                530,
                                "Home directory is protected and cannot be accessed.",
                            )
                            .await
                            .is_err()
                            {
                                break;
                            }
                        }
                        Ok(Err(err)) => {
                            tracing::warn!(
                                user = %user.name(),
                                error = %err,
                                "failed to open FTP user directory"
                            );
                            if write_reply(&mut reader, 530, "Home directory unavailable.")
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(_) => {
                            if write_reply(&mut reader, 421, "Internal authentication error.")
                                .await
                                .is_err()
                            {
                                break;
                            }
                            break;
                        }
                    },
                    Err(FtpAuthError::Throttled) => {
                        if write_reply(
                            &mut reader,
                            530,
                            "Too many failed login attempts; try again later.",
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    Err(FtpAuthError::InvalidCredentials) => {
                        if write_reply(&mut reader, 530, "Login incorrect.")
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(FtpAuthError::StoreBroken(_)) => {
                        if write_reply(
                            &mut reader,
                            530,
                            "Shared user configuration is unavailable.",
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                }
                continue;
            }
            _ => {}
        }

        // All remaining commands require authentication.
        let Some(state) = authed.as_mut() else {
            if write_reply(&mut reader, 530, "Please login with USER and PASS.")
                .await
                .is_err()
            {
                break;
            }
            continue;
        };

        if tls_mode.requires_tls()
            && !data_tls
            && matches!(
                cmd.as_str(),
                "PASV"
                    | "EPSV"
                    | "PORT"
                    | "EPRT"
                    | "LIST"
                    | "NLST"
                    | "MLSD"
                    | "RETR"
                    | "STOR"
                    | "APPE"
            )
        {
            if write_reply(
                &mut reader,
                534,
                "Encrypted data channel required (PROT P).",
            )
            .await
            .is_err()
            {
                break;
            }
            continue;
        }

        // Any command other than RNTO clears a stale rename_from.
        if cmd != "RNTO" {
            state.rename_from = None;
        }

        let data_timeout = ctx.timeouts.connection(&settings);

        let reply_res: io::Result<()> = match cmd.as_str() {
            "SYST" => write_reply(&mut reader, 215, "UNIX Type: L8").await,
            "PWD" | "XPWD" => {
                let escaped = state.cwd.replace('"', "\"\"");
                write_reply(
                    &mut reader,
                    257,
                    &format!("\"{escaped}\" is current directory."),
                )
                .await
            }
            "TYPE" => {
                let first = arg_raw.split_whitespace().next().unwrap_or("");
                match first.to_ascii_uppercase().as_str() {
                    "I" => {
                        transfer_type = TransferType::Binary;
                        write_reply(&mut reader, 200, "Switching to Binary mode.").await
                    }
                    "A" => {
                        transfer_type = TransferType::Ascii;
                        write_reply(&mut reader, 200, "Switching to ASCII mode.").await
                    }
                    _ => write_reply(&mut reader, 504, "Unsupported TYPE.").await,
                }
            }
            "MODE" => {
                if arg_raw.trim().eq_ignore_ascii_case("S") {
                    write_reply(&mut reader, 200, "Mode set to S.").await
                } else {
                    write_reply(&mut reader, 504, "Only MODE S is supported.").await
                }
            }
            "STRU" => {
                if arg_raw.trim().eq_ignore_ascii_case("F") {
                    write_reply(&mut reader, 200, "Structure set to F.").await
                } else {
                    write_reply(&mut reader, 504, "Only STRU F is supported.").await
                }
            }
            "ABOR" => {
                pending_data = None;
                rest_offset = 0;
                write_reply(&mut reader, 226, "Abort successful.").await
            }
            "REST" => match arg_raw.trim().parse::<u64>() {
                Ok(off) => {
                    rest_offset = off;
                    write_reply(&mut reader, 350, &format!("Restarting at {off}.")).await
                }
                Err(_) => write_reply(&mut reader, 501, "Invalid REST offset.").await,
            },
            "CWD" => {
                let target = if arg_raw.trim().is_empty() {
                    "/".to_string()
                } else {
                    match resolve_virtual_path(&state.cwd, arg_raw.trim()) {
                        Ok(p) => p,
                        Err(_) => {
                            if write_reply(&mut reader, 550, "Invalid path.")
                                .await
                                .is_err()
                            {
                                break;
                            }
                            continue;
                        }
                    }
                };
                let root = state.root.clone();
                let check_path = target.clone();
                let stat_res = tokio::task::spawn_blocking(move || root.stat(&check_path)).await;
                match stat_res {
                    Ok(Ok(info)) if info.is_dir => {
                        state.cwd = target;
                        write_reply(&mut reader, 250, "Directory successfully changed.").await
                    }
                    Ok(Ok(_)) => write_reply(&mut reader, 550, "Not a directory.").await,
                    Ok(Err(err)) => write_dir_error(&mut reader, err).await,
                    Err(_) => write_reply(&mut reader, 451, "Internal filesystem error.").await,
                }
            }
            "CDUP" | "XCUP" => {
                let parent = parent_virtual_path(&state.cwd);
                state.cwd = parent;
                write_reply(&mut reader, 250, "Directory successfully changed.").await
            }
            "PASV" => {
                let advertised_v4 = match resolve_pasv_ipv4(&settings, meta.local_addr.ip()) {
                    Ok(ip) => ip,
                    Err(msg) => {
                        if write_reply(&mut reader, 522, msg).await.is_err() {
                            break;
                        }
                        continue;
                    }
                };
                let bind_ip = settings.listen_ip.unwrap_or(meta.local_addr.ip());
                let range = settings.passive_range();
                match ctx
                    .transport
                    .open_passive(bind_ip, meta.peer_addr.ip(), range, ctx.open_ports.clone())
                    .await
                {
                    Ok(listener) => {
                        let port = listener.local_addr().port();
                        pending_data = Some(PendingDataChannel::Passive(listener));
                        let oct = advertised_v4.octets();
                        let p1 = port >> 8;
                        let p2 = port & 0xff;
                        write_reply(
                            &mut reader,
                            227,
                            &format!(
                                "Entering Passive Mode ({},{},{},{},{p1},{p2}).",
                                oct[0], oct[1], oct[2], oct[3]
                            ),
                        )
                        .await
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "failed to open FTP passive data port");
                        write_reply(&mut reader, 425, "Can't open passive data port.").await
                    }
                }
            }
            "EPSV" => {
                let trimmed_arg = arg_raw.trim();
                if trimmed_arg.eq_ignore_ascii_case("ALL") {
                    write_reply(&mut reader, 200, "EPSV ALL ok.").await
                } else {
                    let bind_ip = settings.listen_ip.unwrap_or(meta.local_addr.ip());
                    let range = settings.passive_range();
                    match ctx
                        .transport
                        .open_passive(bind_ip, meta.peer_addr.ip(), range, ctx.open_ports.clone())
                        .await
                    {
                        Ok(listener) => {
                            let port = listener.local_addr().port();
                            pending_data = Some(PendingDataChannel::Passive(listener));
                            write_reply(
                                &mut reader,
                                229,
                                &format!("Entering Extended Passive Mode (|||{port}|)."),
                            )
                            .await
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "failed to open FTP EPSV data port");
                            write_reply(&mut reader, 425, "Can't open passive data port.").await
                        }
                    }
                }
            }
            "PORT" => {
                if settings.disable_active_mode {
                    write_reply(&mut reader, 502, "Active mode (PORT) is disabled.").await
                } else {
                    match parse_port_arg(arg_raw.trim()) {
                        Ok(target) => {
                            if !same_client_ip(target.ip(), meta.peer_addr.ip()) {
                                write_reply(
                                    &mut reader,
                                    501,
                                    "PORT address must match control peer address.",
                                )
                                .await
                            } else {
                                pending_data = Some(PendingDataChannel::Active(target));
                                write_reply(&mut reader, 200, "PORT command successful.").await
                            }
                        }
                        Err(msg) => write_reply(&mut reader, 501, msg).await,
                    }
                }
            }
            "EPRT" => {
                if settings.disable_active_mode {
                    write_reply(&mut reader, 502, "Active mode (EPRT) is disabled.").await
                } else {
                    match parse_eprt_arg(arg_raw.trim()) {
                        Ok(target) => {
                            if !same_client_ip(target.ip(), meta.peer_addr.ip()) {
                                write_reply(
                                    &mut reader,
                                    501,
                                    "EPRT address must match control peer address.",
                                )
                                .await
                            } else {
                                pending_data = Some(PendingDataChannel::Active(target));
                                write_reply(&mut reader, 200, "EPRT command successful.").await
                            }
                        }
                        Err(msg) => write_reply(&mut reader, 501, msg).await,
                    }
                }
            }
            "SIZE" => {
                let target = match resolve_virtual_path(&state.cwd, arg_raw.trim()) {
                    Ok(p) => p,
                    Err(_) => {
                        if write_reply(&mut reader, 550, "Invalid path.")
                            .await
                            .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                };
                let root = state.root.clone();
                let res = tokio::task::spawn_blocking(move || root.stat(&target)).await;
                match res {
                    Ok(Ok(info)) if !info.is_dir => {
                        write_reply(&mut reader, 213, &info.size.to_string()).await
                    }
                    Ok(Ok(_)) => write_reply(&mut reader, 550, "Not a regular file.").await,
                    Ok(Err(err)) => write_dir_error(&mut reader, err).await,
                    Err(_) => write_reply(&mut reader, 451, "Internal filesystem error.").await,
                }
            }
            "MDTM" => {
                let target = match resolve_virtual_path(&state.cwd, arg_raw.trim()) {
                    Ok(p) => p,
                    Err(_) => {
                        if write_reply(&mut reader, 550, "Invalid path.")
                            .await
                            .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                };
                let root = state.root.clone();
                let res = tokio::task::spawn_blocking(move || root.stat(&target)).await;
                match res {
                    Ok(Ok(info)) => {
                        let ts = format_mlst_time(info.modified);
                        write_reply(&mut reader, 213, &ts).await
                    }
                    Ok(Err(err)) => write_dir_error(&mut reader, err).await,
                    Err(_) => write_reply(&mut reader, 451, "Internal filesystem error.").await,
                }
            }
            "MLST" => {
                let path_arg = arg_raw.trim();
                let target = if path_arg.is_empty() {
                    state.cwd.clone()
                } else {
                    match resolve_virtual_path(&state.cwd, path_arg) {
                        Ok(p) => p,
                        Err(_) => {
                            if write_reply(&mut reader, 550, "Invalid path.")
                                .await
                                .is_err()
                            {
                                break;
                            }
                            continue;
                        }
                    }
                };
                let root = state.root.clone();
                let t = target.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let writable = is_path_writable(&root, &t);
                    root.stat(&t).map(|info| (info, writable))
                })
                .await;
                match res {
                    Ok(Ok((info, writable))) => {
                        let safe_target = sanitize_reply(&target);
                        let line = format_mlsd_entry(&info, writable, Some(&safe_target));
                        let msg = format!("250-Listing {safe_target}\r\n {line}250 End\r\n");
                        write_raw(&mut reader, msg.as_bytes()).await
                    }
                    Ok(Err(err)) => write_dir_error(&mut reader, err).await,
                    Err(_) => write_reply(&mut reader, 451, "Internal filesystem error.").await,
                }
            }
            "LIST" | "NLST" | "MLSD" => {
                let Some(channel) = pending_data.take() else {
                    if write_reply(&mut reader, 425, "Use PASV, EPSV, PORT, or EPRT first.")
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                };
                let path_arg = if cmd == "LIST" {
                    strip_list_flags(arg_raw.trim())
                } else {
                    arg_raw.trim()
                };
                let target = if path_arg.is_empty() {
                    state.cwd.clone()
                } else {
                    match resolve_virtual_path(&state.cwd, path_arg) {
                        Ok(p) => p,
                        Err(_) => {
                            if write_reply(&mut reader, 550, "Invalid path.")
                                .await
                                .is_err()
                            {
                                break;
                            }
                            continue;
                        }
                    }
                };
                let root = state.root.clone();
                let is_mlsd = cmd == "MLSD";
                let list_res = tokio::task::spawn_blocking(move || {
                    let info = root.stat(&target)?;
                    let writable = is_path_writable(&root, &target);
                    if info.is_dir {
                        let entries = root.list_dir(&target)?;
                        Ok((entries, writable))
                    } else if is_mlsd {
                        Err(DirError::NotADirectory)
                    } else {
                        Ok((vec![info], writable))
                    }
                })
                .await;

                match list_res {
                    Ok(Ok((entries, writable))) => {
                        if write_reply(&mut reader, 150, "Opening data connection for listing.")
                            .await
                            .is_err()
                        {
                            break;
                        }
                        let mut data_stream = match channel
                            .establish(
                                ctx.transport.as_ref(),
                                data_timeout,
                                ctx.tls_acceptor.as_ref(),
                                data_tls,
                            )
                            .await
                        {
                            Ok(s) => s,
                            Err(err) => {
                                if write_reply(
                                    &mut reader,
                                    425,
                                    &format!("Can't open data connection: {err}."),
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                                continue;
                            }
                        };

                        let transfer = DataTransfer::start(&ctx.sessions, idle_timeout, &cancel);
                        let mut payload = String::new();
                        for entry in &entries {
                            match cmd.as_str() {
                                "LIST" => {
                                    payload.push_str(&format_unix_list_entry(entry, writable))
                                }
                                "NLST" => {
                                    payload.push_str(&sanitize_reply(&entry.name));
                                    payload.push_str("\r\n");
                                }
                                "MLSD" => {
                                    payload.push_str(&format_mlsd_entry(entry, writable, None));
                                }
                                _ => {}
                            }
                        }

                        let write_res = async {
                            write_data(&mut data_stream, payload.as_bytes(), &transfer).await?;
                            transfer.wait_for_io(data_stream.shutdown()).await
                        }
                        .await;
                        drop(data_stream);
                        drop(transfer);
                        match write_res {
                            Ok(()) => write_reply(&mut reader, 226, "Transfer complete.").await,
                            Err(_) if cancel.is_cancelled() => {
                                let _ = write_reply_brief(
                                    &mut reader,
                                    421,
                                    "Service not available, closing control connection.",
                                )
                                .await;
                                break;
                            }
                            Err(_) => {
                                write_reply(
                                    &mut reader,
                                    426,
                                    "Connection closed; transfer aborted.",
                                )
                                .await
                            }
                        }
                    }
                    Ok(Err(err)) => write_dir_error(&mut reader, err).await,
                    Err(_) => write_reply(&mut reader, 451, "Internal filesystem error.").await,
                }
            }
            "RETR" => {
                let offset = std::mem::take(&mut rest_offset);
                let Some(channel) = pending_data.take() else {
                    if write_reply(&mut reader, 425, "Use PASV, EPSV, PORT, or EPRT first.")
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                };
                let target = match resolve_virtual_path(&state.cwd, arg_raw.trim()) {
                    Ok(p) => p,
                    Err(_) => {
                        if write_reply(&mut reader, 550, "Invalid path.")
                            .await
                            .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                };
                let root = state.root.clone();
                let open_res =
                    tokio::task::spawn_blocking(move || open_for_retr(&root, &target, offset))
                        .await;
                match open_res {
                    Ok(Ok(file)) => {
                        if write_reply(
                            &mut reader,
                            150,
                            "Opening data connection for file transfer.",
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                        let mut data_stream = match channel
                            .establish(
                                ctx.transport.as_ref(),
                                data_timeout,
                                ctx.tls_acceptor.as_ref(),
                                data_tls,
                            )
                            .await
                        {
                            Ok(s) => s,
                            Err(err) => {
                                if write_reply(
                                    &mut reader,
                                    425,
                                    &format!("Can't open data connection: {err}."),
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                                continue;
                            }
                        };
                        let transfer = DataTransfer::start(&ctx.sessions, idle_timeout, &cancel);
                        let xfer =
                            stream_file_to_data(file, &mut data_stream, transfer_type, &transfer)
                                .await;
                        drop(data_stream);
                        drop(transfer);
                        match xfer {
                            Ok(()) => write_reply(&mut reader, 226, "Transfer complete.").await,
                            Err(_) if cancel.is_cancelled() => {
                                let _ = write_reply_brief(
                                    &mut reader,
                                    421,
                                    "Service not available, closing control connection.",
                                )
                                .await;
                                break;
                            }
                            Err(_) => {
                                write_reply(
                                    &mut reader,
                                    426,
                                    "Connection closed; transfer aborted.",
                                )
                                .await
                            }
                        }
                    }
                    Ok(Err(err)) => write_dir_error(&mut reader, err).await,
                    Err(_) => write_reply(&mut reader, 451, "Internal filesystem error.").await,
                }
            }
            "STOR" | "APPE" => {
                let offset = std::mem::take(&mut rest_offset);
                let append = cmd == "APPE";
                let Some(channel) = pending_data.take() else {
                    if write_reply(&mut reader, 425, "Use PASV, EPSV, PORT, or EPRT first.")
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                };
                let target = match resolve_virtual_path(&state.cwd, arg_raw.trim()) {
                    Ok(p) => p,
                    Err(_) => {
                        if write_reply(&mut reader, 550, "Invalid path.")
                            .await
                            .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                };
                // A failed TLS handshake must not create or truncate the target.
                // Plain FTP keeps the existing filesystem-error reply order.
                let (protected, pending) = if data_tls {
                    match prepare_upload(&mut reader, channel, &ctx, data_timeout, true).await {
                        Ok(Some(stream)) => (Some(stream), None),
                        Ok(None) => continue,
                        Err(_) => break,
                    }
                } else {
                    (None, Some(channel))
                };
                let root = state.root.clone();
                let open_res = tokio::task::spawn_blocking(move || {
                    open_for_stor(&root, &target, append, offset)
                })
                .await;
                match open_res {
                    Ok(Ok(file)) => {
                        let mut data_stream = if let Some(channel) = pending {
                            match prepare_upload(&mut reader, channel, &ctx, data_timeout, false)
                                .await
                            {
                                Ok(Some(stream)) => stream,
                                Ok(None) => continue,
                                Err(_) => break,
                            }
                        } else {
                            protected.expect("protected upload data stream is established")
                        };
                        let transfer = DataTransfer::start(&ctx.sessions, idle_timeout, &cancel);
                        let xfer = stream_data_to_file(&mut data_stream, file, &transfer).await;
                        drop(data_stream);
                        drop(transfer);
                        match xfer {
                            Ok(()) => write_reply(&mut reader, 226, "Transfer complete.").await,
                            Err(_) if cancel.is_cancelled() => {
                                let _ = write_reply_brief(
                                    &mut reader,
                                    421,
                                    "Service not available, closing control connection.",
                                )
                                .await;
                                break;
                            }
                            Err(_) => write_reply(&mut reader, 426, "Transfer aborted.").await,
                        }
                    }
                    Ok(Err(err)) => write_dir_error(&mut reader, err).await,
                    Err(_) => write_reply(&mut reader, 451, "Internal filesystem error.").await,
                }
            }
            "DELE" => {
                let target = match resolve_virtual_path(&state.cwd, arg_raw.trim()) {
                    Ok(p) => p,
                    Err(_) => {
                        if write_reply(&mut reader, 550, "Invalid path.")
                            .await
                            .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                };
                let root = state.root.clone();
                let res = tokio::task::spawn_blocking(move || delete_file(&root, &target)).await;
                match res {
                    Ok(Ok(())) => write_reply(&mut reader, 250, "File deleted.").await,
                    Ok(Err(err)) => write_dir_error(&mut reader, err).await,
                    Err(_) => write_reply(&mut reader, 451, "Internal filesystem error.").await,
                }
            }
            "MKD" | "XMKD" => {
                let target = match resolve_virtual_path(&state.cwd, arg_raw.trim()) {
                    Ok(p) => p,
                    Err(_) => {
                        if write_reply(&mut reader, 550, "Invalid path.")
                            .await
                            .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                };
                let root = state.root.clone();
                let t = target.clone();
                let res = tokio::task::spawn_blocking(move || make_dir(&root, &t)).await;
                match res {
                    Ok(Ok(())) => {
                        let safe = sanitize_reply(&target).replace('"', "\"\"");
                        write_reply(&mut reader, 257, &format!("\"{safe}\" created.")).await
                    }
                    Ok(Err(err)) => write_dir_error(&mut reader, err).await,
                    Err(_) => write_reply(&mut reader, 451, "Internal filesystem error.").await,
                }
            }
            "RMD" | "XRMD" => {
                let target = match resolve_virtual_path(&state.cwd, arg_raw.trim()) {
                    Ok(p) => p,
                    Err(_) => {
                        if write_reply(&mut reader, 550, "Invalid path.")
                            .await
                            .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                };
                let root = state.root.clone();
                let res =
                    tokio::task::spawn_blocking(move || remove_empty_dir(&root, &target)).await;
                match res {
                    Ok(Ok(())) => write_reply(&mut reader, 250, "Directory removed.").await,
                    Ok(Err(err)) => write_dir_error(&mut reader, err).await,
                    Err(_) => write_reply(&mut reader, 451, "Internal filesystem error.").await,
                }
            }
            "RNFR" => {
                let target = match resolve_virtual_path(&state.cwd, arg_raw.trim()) {
                    Ok(p) => p,
                    Err(_) => {
                        if write_reply(&mut reader, 550, "Invalid path.")
                            .await
                            .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                };
                let root = state.root.clone();
                let t = target.clone();
                let res = tokio::task::spawn_blocking(move || check_rename_source(&root, &t)).await;
                match res {
                    Ok(Ok(())) => {
                        state.rename_from = Some(target);
                        write_reply(&mut reader, 350, "Ready for RNTO.").await
                    }
                    Ok(Err(err)) => write_dir_error(&mut reader, err).await,
                    Err(_) => write_reply(&mut reader, 451, "Internal filesystem error.").await,
                }
            }
            "RNTO" => {
                let Some(src) = state.rename_from.take() else {
                    if write_reply(&mut reader, 503, "RNFR required first.")
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                };
                let dst = match resolve_virtual_path(&state.cwd, arg_raw.trim()) {
                    Ok(p) => p,
                    Err(_) => {
                        if write_reply(&mut reader, 550, "Invalid path.")
                            .await
                            .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                };
                let root = state.root.clone();
                let res =
                    tokio::task::spawn_blocking(move || root.move_entry(&src, &dst, true)).await;
                match res {
                    Ok(Ok(_)) => write_reply(&mut reader, 250, "Rename successful.").await,
                    Ok(Err(err)) => write_dir_error(&mut reader, err).await,
                    Err(_) => write_reply(&mut reader, 451, "Internal filesystem error.").await,
                }
            }
            "SITE" => {
                let sub = arg_raw
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_ascii_uppercase();
                if sub == "CHOWN" {
                    // WP-64 §3.4: SITE CHOWN is always rejected.
                    write_reply(&mut reader, 502, "SITE CHOWN is not permitted.").await
                } else {
                    write_reply(&mut reader, 502, "SITE command not implemented.").await
                }
            }
            _ => {
                let _ = &state.user;
                write_reply(&mut reader, 502, "Command not implemented.").await
            }
        };

        if reply_res.is_err() {
            break;
        }
    }

    let _ = reader.into_inner().shutdown().await;
}

async fn prepare_upload<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    channel: PendingDataChannel,
    ctx: &SessionContext,
    timeout: Duration,
    data_tls: bool,
) -> io::Result<Option<DataStream>> {
    write_reply(reader, 150, "Ok to send data.").await?;
    match channel
        .establish(
            ctx.transport.as_ref(),
            timeout,
            ctx.tls_acceptor.as_ref(),
            data_tls,
        )
        .await
    {
        Ok(stream) => Ok(Some(stream)),
        Err(err) => {
            write_reply(reader, 425, &format!("Can't open data connection: {err}.")).await?;
            Ok(None)
        }
    }
}

// ---------------------------------------------------------------------------
// Confined filesystem helpers (all access through fg_files::{MultiRoot, ConfinedRoot})
// ---------------------------------------------------------------------------

fn open_for_retr(
    root: &MultiRoot,
    vpath: &str,
    offset: u64,
) -> Result<cap_std::fs::File, DirError> {
    let ResolvedMount::InMount {
        root: confined,
        rel,
        ..
    } = root.locate(vpath)?
    else {
        return Err(DirError::Forbidden);
    };
    let (mut file, _meta) = confined.open_read(&rel)?;
    if offset > 0 {
        file.seek(SeekFrom::Start(offset)).map_err(DirError::from)?;
    }
    Ok(file)
}

fn open_for_stor(
    root: &MultiRoot,
    vpath: &str,
    append: bool,
    offset: u64,
) -> Result<cap_std::fs::File, DirError> {
    let ResolvedMount::InMount {
        root: confined,
        rel,
        read_only,
        ..
    } = root.locate(vpath)?
    else {
        return Err(DirError::ReadOnly);
    };
    if read_only {
        return Err(DirError::ReadOnly);
    }
    if rel.is_empty() {
        return Err(DirError::Forbidden);
    }
    if !append && offset == 0 {
        let (file, _existed) = confined.open_write(&rel)?;
        return Ok(file);
    }
    let resolved = confined.resolve_target(&rel)?;
    if resolved.as_os_str().is_empty() {
        return Err(DirError::Forbidden);
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true);
    if append {
        opts.append(true);
    }
    let mut file = confined
        .dir()
        .open_with(&resolved, &opts)
        .map_err(DirError::from)?;
    if !append && offset > 0 {
        file.seek(SeekFrom::Start(offset)).map_err(DirError::from)?;
    }
    Ok(file)
}

fn make_dir(root: &MultiRoot, vpath: &str) -> Result<(), DirError> {
    let ResolvedMount::InMount {
        root: confined,
        rel,
        read_only,
        ..
    } = root.locate(vpath)?
    else {
        return Err(DirError::ReadOnly);
    };
    if read_only {
        return Err(DirError::ReadOnly);
    }
    confined.create_dir(&rel)
}

fn delete_file(root: &MultiRoot, vpath: &str) -> Result<(), DirError> {
    let ResolvedMount::InMount {
        root: confined,
        rel,
        read_only,
        ..
    } = root.locate(vpath)?
    else {
        return Err(DirError::ReadOnly);
    };
    if read_only {
        return Err(DirError::ReadOnly);
    }
    if rel.is_empty() {
        return Err(DirError::Forbidden);
    }
    // Verify target exists, does not escape root, and is not a directory.
    let direct = resolve_direct_leaf(confined, &rel)?;
    let lmeta = confined
        .dir()
        .symlink_metadata(&direct)
        .map_err(DirError::from)?;
    if lmeta.is_dir() {
        return Err(DirError::Forbidden);
    }
    confined.remove_entry(&rel)
}

fn remove_empty_dir(root: &MultiRoot, vpath: &str) -> Result<(), DirError> {
    let ResolvedMount::InMount {
        root: confined,
        rel,
        read_only,
        ..
    } = root.locate(vpath)?
    else {
        return Err(DirError::ReadOnly);
    };
    if read_only {
        return Err(DirError::ReadOnly);
    }
    if rel.is_empty() {
        return Err(DirError::Forbidden);
    }
    let direct = resolve_direct_leaf(confined, &rel)?;
    let lmeta = confined
        .dir()
        .symlink_metadata(&direct)
        .map_err(DirError::from)?;
    if !lmeta.is_dir() {
        return Err(DirError::NotADirectory);
    }
    confined.dir().remove_dir(&direct).map_err(DirError::from)
}

fn check_rename_source(root: &MultiRoot, vpath: &str) -> Result<(), DirError> {
    let ResolvedMount::InMount {
        root: confined,
        rel,
        read_only,
        ..
    } = root.locate(vpath)?
    else {
        return Err(DirError::ReadOnly);
    };
    if read_only {
        return Err(DirError::ReadOnly);
    }
    if rel.is_empty() {
        return Err(DirError::Forbidden);
    }
    let _ = confined.resolve_existing(&rel)?;
    Ok(())
}

/// Validates that `rel` exists within `confined` (rejecting escaping symlinks
/// and protected directories) and returns the direct `(resolved_parent / leaf)`
/// relative path for `DELE`/`RMD` lstat checks.
fn resolve_direct_leaf(confined: &ConfinedRoot, rel: &str) -> Result<PathBuf, DirError> {
    // Full resolution rejects escaping symlinks & hidden/protected dirs.
    let _ = confined.resolve_existing(rel)?;
    let segments: Vec<&str> = rel
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    let Some((&leaf, parent_parts)) = segments.split_last() else {
        return Err(DirError::Forbidden);
    };
    let direct = if parent_parts.is_empty() {
        PathBuf::from(leaf)
    } else {
        confined
            .resolve_existing(&parent_parts.join("/"))?
            .join(leaf)
    };
    if confined.is_hidden_rel(&direct) {
        return Err(DirError::NotFound);
    }
    Ok(direct)
}

fn is_path_writable(root: &MultiRoot, vpath: &str) -> bool {
    match root.locate(vpath) {
        Ok(ResolvedMount::InMount { read_only, .. }) => !read_only,
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Bounded streaming helpers (constant memory, non-blocking Tokio executor)
// ---------------------------------------------------------------------------

struct DataTransfer<'a> {
    sessions: &'a SessionRegistry,
    idle_timeout: Duration,
    cancel: &'a CancellationToken,
}

impl<'a> DataTransfer<'a> {
    fn start(
        sessions: &'a SessionRegistry,
        idle_timeout: Duration,
        cancel: &'a CancellationToken,
    ) -> Self {
        sessions
            .active_data_transfers
            .fetch_add(1, Ordering::Relaxed);
        Self {
            sessions,
            idle_timeout,
            cancel,
        }
    }

    async fn wait_for_io<T>(
        &self,
        operation: impl Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "session cancelled")),
            result = tokio::time::timeout(self.idle_timeout, operation) => result.map_err(|_| {
                self.sessions.data_idle_timeouts.fetch_add(1, Ordering::Relaxed);
                io::Error::new(io::ErrorKind::TimedOut, "data transfer idle timeout")
            })?,
        }
    }
}

impl Drop for DataTransfer<'_> {
    fn drop(&mut self) {
        self.sessions
            .active_data_transfers
            .fetch_sub(1, Ordering::Relaxed);
    }
}

fn count_data_bytes(counter: &AtomicU64, bytes: usize) {
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        Some(current.saturating_add(bytes as u64))
    });
}

async fn write_data<W: AsyncWrite + Unpin>(
    data: &mut W,
    mut bytes: &[u8],
    transfer: &DataTransfer<'_>,
) -> io::Result<()> {
    while !bytes.is_empty() {
        // A successful partial write grants the peer another idle interval.
        let written = transfer.wait_for_io(data.write(bytes)).await?;
        if written == 0 {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
        count_data_bytes(&transfer.sessions.data_bytes_sent, written);
        bytes = &bytes[written..];
    }
    Ok(())
}

async fn stream_file_to_data<W: AsyncWrite + Unpin>(
    mut file: cap_std::fs::File,
    data: &mut W,
    transfer_type: TransferType,
    transfer: &DataTransfer<'_>,
) -> io::Result<()> {
    let (tx, mut rx) = mpsc::channel::<io::Result<Vec<u8>>>(4);
    let reader_task = tokio::task::spawn_blocking(move || {
        let mut buf = vec![0u8; limits::TRANSFER_CHUNK_BYTES];
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.blocking_send(Ok(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Err(err) => {
                    let _ = tx.blocking_send(Err(err));
                    break;
                }
            }
        }
    });

    let mut write_err: Option<io::Error> = None;
    loop {
        let next = tokio::select! {
            biased;
            _ = transfer.cancel.cancelled() => {
                write_err = Some(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
                break;
            }
            item = rx.recv() => item,
        };
        let Some(chunk_res) = next else {
            break;
        };
        match chunk_res {
            Ok(chunk) => {
                let to_write = if transfer_type == TransferType::Ascii {
                    normalize_to_crlf(&chunk)
                } else {
                    chunk
                };
                if let Err(err) = write_data(data, &to_write, transfer).await {
                    write_err = Some(err);
                    break;
                }
            }
            Err(err) => {
                write_err = Some(err);
                break;
            }
        }
    }

    drop(rx);
    let _ = reader_task.await;
    if let Some(err) = write_err {
        return Err(err);
    }
    transfer.wait_for_io(data.shutdown()).await
}

async fn stream_data_to_file<R: AsyncRead + Unpin>(
    data: &mut R,
    mut file: cap_std::fs::File,
    transfer: &DataTransfer<'_>,
) -> io::Result<()> {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(4);
    let writer_task = tokio::task::spawn_blocking(move || -> io::Result<()> {
        while let Some(chunk) = rx.blocking_recv() {
            file.write_all(&chunk)?;
        }
        file.flush()?;
        Ok(())
    });

    let mut buf = vec![0u8; limits::TRANSFER_CHUNK_BYTES];
    let mut read_err: Option<io::Error> = None;
    loop {
        let read_res = transfer.wait_for_io(data.read(&mut buf)).await;
        match read_res {
            Ok(0) => break,
            Ok(n) => {
                count_data_bytes(&transfer.sessions.data_bytes_received, n);
                if tx.send(buf[..n].to_vec()).await.is_err() {
                    break;
                }
            }
            Err(err) => {
                read_err = Some(err);
                break;
            }
        }
    }

    drop(tx);
    let write_res = writer_task
        .await
        .map_err(|_| io::Error::other("file writer task failed"))?;
    if let Some(err) = read_err {
        return Err(err);
    }
    write_res
}

fn normalize_to_crlf(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut prev = 0u8;
    for &b in input {
        if b == b'\n' && prev != b'\r' {
            out.push(b'\r');
        }
        out.push(b);
        prev = b;
    }
    out
}

// ---------------------------------------------------------------------------
// Command parsing, virtual paths, formatting, and reply helpers
// ---------------------------------------------------------------------------

enum LineRead {
    Line(String),
    Eof,
    TooLong,
    InvalidUtf8,
}

async fn read_command_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<LineRead> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(LineRead::Eof);
            }
            return match String::from_utf8(buf) {
                Ok(s) => Ok(LineRead::Line(s)),
                Err(_) => Ok(LineRead::InvalidUtf8),
            };
        }

        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > max_bytes {
                reader.consume(take);
                return Ok(LineRead::TooLong);
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            return match String::from_utf8(buf) {
                Ok(s) => Ok(LineRead::Line(s)),
                Err(_) => Ok(LineRead::InvalidUtf8),
            };
        }

        let len = available.len();
        if buf.len() + len > max_bytes {
            reader.consume(len);
            return Ok(LineRead::TooLong);
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }
}

fn split_command(line: &str) -> (&str, &str) {
    match line.find(' ') {
        Some(idx) => (&line[..idx], &line[idx + 1..]),
        None => (line, ""),
    }
}

fn sanitize_reply(s: &str) -> String {
    s.chars().filter(|&c| c != '\r' && c != '\n').collect()
}

async fn write_raw<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    bytes: &[u8],
) -> io::Result<()> {
    let io = reader.get_mut();
    io.write_all(bytes).await?;
    io.flush().await
}

async fn write_reply<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    code: u16,
    msg: &str,
) -> io::Result<()> {
    let safe = sanitize_reply(msg);
    let line = format!("{code} {safe}\r\n");
    write_raw(reader, line.as_bytes()).await
}

async fn write_reply_brief<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    code: u16,
    msg: &str,
) -> io::Result<()> {
    tokio::time::timeout(
        limits::GOODBYE_WRITE_TIMEOUT,
        write_reply(reader, code, msg),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "goodbye write timed out"))?
}

async fn write_feat<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    has_tls: bool,
) -> io::Result<()> {
    let mut out = String::from("211-Features:\r\n");
    if has_tls {
        out.push_str(" AUTH TLS\r\n");
        out.push_str(" PBSZ\r\n");
        out.push_str(" PROT\r\n");
    }
    out.push_str(" UTF8\r\n");
    out.push_str(" SIZE\r\n");
    out.push_str(" MDTM\r\n");
    out.push_str(" REST STREAM\r\n");
    out.push_str(" MLST type*;size*;modify*;perm*;\r\n");
    out.push_str(" MLSD\r\n");
    out.push_str(" PASV\r\n");
    out.push_str(" EPSV\r\n");
    out.push_str(" EPRT\r\n");
    out.push_str("211 End\r\n");
    write_raw(reader, out.as_bytes()).await
}

async fn write_dir_error<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    err: DirError,
) -> io::Result<()> {
    let msg = match err {
        DirError::NotFound => "No such file or directory.",
        DirError::Forbidden => "Permission denied.",
        DirError::NotADirectory => "Not a directory.",
        DirError::AlreadyExists => "Target already exists.",
        DirError::TooManySymlinks => "Too many levels of symbolic links.",
        DirError::Protected => "Access to protected path is forbidden.",
        DirError::CrossMount => "Cross-mount rename is not allowed.",
        DirError::ReadOnly => "Permission denied (read-only).",
        DirError::InvalidPath => "Invalid path.",
        DirError::Io(_) => "Filesystem operation failed.",
    };
    write_reply(reader, 550, msg).await
}

/// Resolves a client-supplied path against the session's `cwd`.
/// Clamps `..` at virtual root `/` (chroot semantics) and rejects `\0` / `\`.
pub(crate) fn resolve_virtual_path(cwd: &str, arg: &str) -> Result<String, DirError> {
    if arg.contains('\0') || arg.contains('\\') {
        return Err(DirError::InvalidPath);
    }
    let mut stack: Vec<&str> = if arg.starts_with('/') {
        Vec::new()
    } else {
        cwd.split('/').filter(|s| !s.is_empty()).collect()
    };
    for seg in arg.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            normal => stack.push(normal),
        }
    }
    if stack.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", stack.join("/")))
    }
}

fn parent_virtual_path(cwd: &str) -> String {
    let mut segs: Vec<&str> = cwd.split('/').filter(|s| !s.is_empty()).collect();
    segs.pop();
    if segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segs.join("/"))
    }
}

fn strip_list_flags(arg: &str) -> &str {
    let mut rest = arg;
    while rest.starts_with('-') {
        match rest.find(' ') {
            Some(idx) => {
                let flag = &rest[1..idx];
                if !flag.is_empty() && flag.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    rest = rest[idx + 1..].trim_start();
                } else {
                    break;
                }
            }
            None => {
                let flag = &rest[1..];
                if !flag.is_empty() && flag.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    return "";
                }
                break;
            }
        }
    }
    rest
}

fn resolve_pasv_ipv4(settings: &Settings, local_ip: IpAddr) -> Result<Ipv4Addr, &'static str> {
    if let Some(public) = settings.public_host {
        return match public {
            IpAddr::V4(v4) => Ok(v4),
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .ok_or("PASV cannot advertise an IPv6 publicHost; use EPSV."),
        };
    }
    match local_ip {
        IpAddr::V4(v4) if !v4.is_unspecified() => Ok(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                Ok(v4)
            } else {
                Ok(Ipv4Addr::LOCALHOST)
            }
        }
        _ => Ok(Ipv4Addr::LOCALHOST),
    }
}

fn parse_port_arg(raw: &str) -> Result<SocketAddr, &'static str> {
    let parts: Vec<&str> = raw.split(',').collect();
    if parts.len() != 6 {
        return Err("Invalid PORT syntax.");
    }
    let mut nums = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        nums[i] = part
            .trim()
            .parse::<u8>()
            .map_err(|_| "Invalid PORT octet.")?;
    }
    let port = (u16::from(nums[4]) << 8) | u16::from(nums[5]);
    if port == 0 {
        return Err("Invalid PORT number 0.");
    }
    Ok(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(nums[0], nums[1], nums[2], nums[3])),
        port,
    ))
}

fn parse_eprt_arg(raw: &str) -> Result<SocketAddr, &'static str> {
    let mut chars = raw.chars();
    let Some(delim) = chars.next() else {
        return Err("Invalid EPRT syntax.");
    };
    if !raw.ends_with(delim) || raw.len() < 5 {
        return Err("Invalid EPRT syntax.");
    }
    let inner = &raw[delim.len_utf8()..raw.len() - delim.len_utf8()];
    let parts: Vec<&str> = inner.split(delim).collect();
    if parts.len() != 3 {
        return Err("Invalid EPRT syntax.");
    }
    let port = parts[2].parse::<u16>().map_err(|_| "Invalid EPRT port.")?;
    if port == 0 {
        return Err("Invalid EPRT port 0.");
    }
    match parts[0] {
        "1" => {
            let ip: Ipv4Addr = parts[1].parse().map_err(|_| "Invalid EPRT IPv4 address.")?;
            Ok(SocketAddr::new(IpAddr::V4(ip), port))
        }
        "2" => {
            let ip: Ipv6Addr = parts[1].parse().map_err(|_| "Invalid EPRT IPv6 address.")?;
            Ok(SocketAddr::new(IpAddr::V6(ip), port))
        }
        _ => Err("Unsupported EPRT network protocol."),
    }
}

fn same_client_ip(a: IpAddr, b: IpAddr) -> bool {
    canonical_ip(a) == canonical_ip(b)
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn format_mlst_time(ts: Option<SystemTime>) -> String {
    let dt = ts
        .map(OffsetDateTime::from)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )
}

fn format_unix_list_entry(entry: &EntryInfo, writable: bool) -> String {
    let perms = match (entry.is_dir, writable) {
        (true, true) => "drwxr-xr-x",
        (true, false) => "dr-xr-xr-x",
        (false, true) => "-rw-r--r--",
        (false, false) => "-r--r--r--",
    };
    let dt = entry
        .modified
        .map(OffsetDateTime::from)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH);
    let mon = match dt.month() {
        time::Month::January => "Jan",
        time::Month::February => "Feb",
        time::Month::March => "Mar",
        time::Month::April => "Apr",
        time::Month::May => "May",
        time::Month::June => "Jun",
        time::Month::July => "Jul",
        time::Month::August => "Aug",
        time::Month::September => "Sep",
        time::Month::October => "Oct",
        time::Month::November => "Nov",
        time::Month::December => "Dec",
    };
    let name = sanitize_reply(&entry.name);
    format!(
        "{perms} 1 ftp ftp {:>12} {mon} {:02} {:02}:{:02} {name}\r\n",
        entry.size,
        dt.day(),
        dt.hour(),
        dt.minute()
    )
}

fn format_mlsd_entry(entry: &EntryInfo, writable: bool, name_override: Option<&str>) -> String {
    let kind = if entry.is_dir { "dir" } else { "file" };
    let perm = match (entry.is_dir, writable) {
        (true, true) => "cdeflmp",
        (true, false) => "el",
        (false, true) => "adfrw",
        (false, false) => "r",
    };
    let modify = format_mlst_time(entry.modified);
    let name = name_override
        .map(sanitize_reply)
        .unwrap_or_else(|| sanitize_reply(&entry.name));
    format!(
        "type={kind};size={};modify={modify};perm={perm}; {name}\r\n",
        entry.size
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_path_resolution_clamps_and_rejects_backslash() {
        assert_eq!(resolve_virtual_path("/", "a/b").unwrap(), "/a/b");
        assert_eq!(resolve_virtual_path("/a/b", "../c").unwrap(), "/a/c");
        assert_eq!(
            resolve_virtual_path("/a", "../../etc/passwd").unwrap(),
            "/etc/passwd"
        );
        assert_eq!(resolve_virtual_path("/", "..").unwrap(), "/");
        assert!(resolve_virtual_path("/", "a\\b").is_err());
        assert!(resolve_virtual_path("/", "a\0b").is_err());
    }

    #[test]
    fn port_and_eprt_parsing() {
        assert_eq!(
            parse_port_arg("127,0,0,1,195,80").unwrap(),
            "127.0.0.1:50000".parse::<SocketAddr>().unwrap()
        );
        assert!(parse_port_arg("127,0,0,1,0,0").is_err());
        assert_eq!(
            parse_eprt_arg("|1|127.0.0.1|50001|").unwrap(),
            "127.0.0.1:50001".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_eprt_arg("|2|::1|50002|").unwrap(),
            "[::1]:50002".parse::<SocketAddr>().unwrap()
        );
        assert!(parse_eprt_arg("|3|127.0.0.1|50001|").is_err());
    }

    #[test]
    fn strip_list_flags_handles_common_clients() {
        assert_eq!(strip_list_flags("-la"), "");
        assert_eq!(strip_list_flags("-a -l /sub"), "/sub");
        assert_eq!(strip_list_flags("/docs"), "/docs");
    }
}
