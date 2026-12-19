//! SSH, TOFU host keys, proxy tunneling (SOCKS5 / HTTP CONNECT), Telnet
//! auto-login, and `ssh_exec` / `ssh_push` / `ssh_targets` integration tests
//! using an in-process `russh::server` + `russh_sftp::server` (WP-61 §6).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use base64::Engine as _;
use fg_config::ConfigStore;
use fg_webterminal::model::{
    Auth, AuthKind, ConnKind, Connection, HostKey, HostKeyType, Preset, Proxy, ProxyKind,
};
use fg_webterminal::ssh::hostkey::HostKeyObservation;
use fg_webterminal::ssh::{self, HostKeyOutcome, PushFile, SshConnectError, SshTarget};
use fg_webterminal::{
    HostKeyCheckError, SftpCheckError, SshPushRequest, WebTerminalHandle, WebTerminalInventory,
};
use russh::keys::ssh_key::LineEnding;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{Algorithm, HashAlg, PrivateKey, PublicKey};
use russh::server::{
    Auth as ServerAuth, ChannelOpenHandle, Handler as ServerHandler, Msg, Session as ServerSession,
};
use russh::{Channel, ChannelId};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, SftpString, Status,
    StatusCode as SftpStatus,
};
use russh_sftp::server::Handler as SftpServerHandler;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn call_api(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let payload = body.map(|v| serde_json::to_vec(&v).unwrap());
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(ref bytes) = payload {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", bytes.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    if let Some(ref bytes) = payload {
        stream.write_all(bytes).await.unwrap();
    }
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let sep = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header");
    let head = std::str::from_utf8(&resp[..sep]).unwrap();
    let code: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let json = serde_json::from_slice(&resp[sep + 4..]).unwrap_or(Value::Null);
    (StatusCode::from_u16(code).unwrap(), json)
}

async fn start_api() -> (tempfile::TempDir, Arc<WebTerminalHandle>, SocketAddr) {
    let dir = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(dir.path()).unwrap();
    let handle = WebTerminalHandle::open(store).unwrap();
    let app = handle.router();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (dir, handle, addr)
}

// =========================================================================
// In-process Test SSH + SFTP Server
// =========================================================================

fn ed25519_key_from_seed(seed_byte: u8) -> PrivateKey {
    let seed = [seed_byte; 32];
    PrivateKey::from(Ed25519Keypair::from_seed(&seed))
}

#[derive(Clone)]
struct TestSshState {
    expected_user: String,
    expected_password: String,
    allowed_pubkey: Option<PublicKey>,
    auth_attempts: Arc<AtomicUsize>,
    exec_log: Arc<Mutex<Vec<String>>>,
    sftp_root: PathBuf,
    sftp_log: SftpLog,
}

type SftpLog = Arc<Mutex<Vec<(&'static str, SftpString)>>>;

struct TestSshConn {
    state: TestSshState,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

impl ServerHandler for TestSshConn {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<ServerAuth, Self::Error> {
        self.state.auth_attempts.fetch_add(1, Ordering::SeqCst);
        if user == self.state.expected_user && password == self.state.expected_password {
            Ok(ServerAuth::Accept)
        } else {
            Ok(ServerAuth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<ServerAuth, Self::Error> {
        self.state.auth_attempts.fetch_add(1, Ordering::SeqCst);
        if user == self.state.expected_user
            && self
                .state
                .allowed_pubkey
                .as_ref()
                .is_some_and(|pk| pk.key_data() == key.public_key.key_data())
        {
            Ok(ServerAuth::Accept)
        } else {
            Ok(ServerAuth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        let _ = reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, b"shell-ready\r\n".as_slice())?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        // Only echo on interactive shell channels; leave SFTP channels to their stream!
        if !self.channels.contains_key(&channel) {
            return Ok(());
        }
        // Echo back prefixed with `echo:` so tests verify roundtrip.
        let mut reply = b"echo:".to_vec();
        reply.extend_from_slice(data);
        session.data(channel, reply)?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).into_owned();
        self.state.exec_log.lock().unwrap().push(cmd.clone());
        session.channel_success(channel)?;
        let out = format!("executed:{cmd}");
        session.data(channel, out.into_bytes())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        if name == "sftp"
            && let Some(ch) = self.channels.remove(&channel)
        {
            session.channel_success(channel)?;
            let handler = FsSftpServer::new(
                self.state.sftp_root.clone(),
                Arc::clone(&self.state.sftp_log),
            );
            tokio::spawn(async move {
                russh_sftp::server::run(ch.into_stream(), handler).await;
            });
            return Ok(());
        }
        session.channel_failure(channel)?;
        Ok(())
    }
}

/// Minimal real SFTP server backed by a tempdir for end-to-end tests.
struct FsSftpServer {
    root: PathBuf,
    next_handle: u64,
    files: HashMap<SftpHandle, PathBuf>,
    dirs: HashMap<SftpHandle, (PathBuf, bool)>,
    log: SftpLog,
}

impl FsSftpServer {
    fn new(root: PathBuf, log: SftpLog) -> Self {
        Self {
            root,
            next_handle: 1,
            files: HashMap::new(),
            dirs: HashMap::new(),
            log,
        }
    }

    fn resolve(&self, path: &SftpString) -> Result<PathBuf, SftpStatus> {
        let path = std::str::from_utf8(path.as_bytes()).map_err(|_| SftpStatus::BadMessage)?;
        Ok(self.root.join(path.trim_start_matches('/')))
    }

    fn record(&self, operation: &'static str, path: &SftpString) {
        self.log.lock().unwrap().push((operation, path.clone()));
    }

    fn alloc_handle(&mut self) -> SftpHandle {
        let id = self.next_handle;
        self.next_handle += 1;
        SftpHandle::from(format!("h{id}"))
    }

    fn attrs_of(meta: &std::fs::Metadata) -> FileAttributes {
        let mut attrs = FileAttributes::empty();
        attrs.size = Some(meta.len());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            attrs.permissions = Some(meta.permissions().mode());
        }
        attrs
    }
}

fn ok_status(id: u32) -> Status {
    Status {
        id,
        status_code: SftpStatus::Ok,
        error_message: "ok".into(),
        language_tag: "en".into(),
    }
}

impl SftpServerHandler for FsSftpServer {
    type Error = SftpStatus;

    fn unimplemented(&self) -> Self::Error {
        SftpStatus::OpUnsupported
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        self.record("open", &filename);
        let full = self.resolve(&filename)?;
        if pflags.contains(OpenFlags::CREATE) || pflags.contains(OpenFlags::TRUNCATE) {
            if let Some(parent) = full.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            std::fs::write(&full, b"").map_err(|_| SftpStatus::Failure)?;
        } else if !full.exists() {
            return Err(SftpStatus::NoSuchFile);
        }
        let handle = self.alloc_handle();
        self.files.insert(handle.clone(), full);
        Ok(Handle { id, handle })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        self.files.remove(&handle);
        if self.dirs.remove(&handle).is_some() {
            self.record("close", &SftpString::default());
        }
        Ok(ok_status(id))
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let path = self.files.get(&handle).ok_or(SftpStatus::NoSuchFile)?;
        let bytes = std::fs::read(path).map_err(|_| SftpStatus::Failure)?;
        let start = offset as usize;
        if start >= bytes.len() {
            return Err(SftpStatus::Eof);
        }
        let end = (start + len as usize).min(bytes.len());
        Ok(Data {
            id,
            data: bytes[start..end].to_vec(),
        })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let path = self.files.get(&handle).ok_or(SftpStatus::NoSuchFile)?;
        let mut buf = std::fs::read(path).unwrap_or_default();
        let off = offset as usize;
        if buf.len() < off + data.len() {
            buf.resize(off + data.len(), 0);
        }
        buf[off..off + data.len()].copy_from_slice(&data);
        std::fs::write(path, buf).map_err(|_| SftpStatus::Failure)?;
        Ok(ok_status(id))
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let full = self.resolve(&path)?;
        let meta = std::fs::metadata(&full).map_err(|_| SftpStatus::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: Self::attrs_of(&meta),
        })
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        self.record("lstat", &path);
        let full = self.resolve(&path)?;
        let meta = std::fs::symlink_metadata(&full).map_err(|_| SftpStatus::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: Self::attrs_of(&meta),
        })
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        self.record("realpath", &path);
        let root = self.root.canonicalize().map_err(|_| SftpStatus::Failure)?;
        let full = self
            .resolve(&path)?
            .canonicalize()
            .map_err(|_| SftpStatus::NoSuchFile)?;
        let relative = full
            .strip_prefix(root)
            .map_err(|_| SftpStatus::PermissionDenied)?;
        let name = relative.to_str().ok_or(SftpStatus::Failure)?;
        Ok(Name {
            id,
            files: vec![File::dummy(format!("/{name}"))],
        })
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: SftpString,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let full = self.resolve(&path)?;
        if !full.exists() {
            return Err(SftpStatus::NoSuchFile);
        }
        #[cfg(unix)]
        if let Some(perm) = attrs.permissions {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&full, std::fs::Permissions::from_mode(perm & 0o7777));
        }
        Ok(ok_status(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let full = self.resolve(&path)?;
        std::fs::create_dir_all(&full).map_err(|_| SftpStatus::Failure)?;
        Ok(ok_status(id))
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        self.record("opendir", &path);
        let full = self.resolve(&path)?;
        if !full.is_dir() {
            return Err(SftpStatus::NoSuchFile);
        }
        let handle = self.alloc_handle();
        self.dirs.insert(handle.clone(), (full, false));
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        self.record("readdir", &SftpString::default());
        let Some((path, done)) = self.dirs.get_mut(&handle) else {
            return Err(SftpStatus::NoSuchFile);
        };
        if *done {
            return Err(SftpStatus::Eof);
        }
        *done = true;
        let mut files = Vec::new();
        for entry in std::fs::read_dir(&*path).map_err(|_| SftpStatus::Failure)? {
            let entry = entry.map_err(|_| SftpStatus::Failure)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let meta = entry.metadata().map_err(|_| SftpStatus::Failure)?;
            files.push(File::new(name, Self::attrs_of(&meta)));
        }
        Ok(Name { id, files })
    }

    async fn remove(&mut self, id: u32, filename: SftpString) -> Result<Status, Self::Error> {
        let full = self.resolve(&filename)?;
        std::fs::remove_file(&full).map_err(|_| SftpStatus::NoSuchFile)?;
        Ok(ok_status(id))
    }

    async fn rmdir(&mut self, id: u32, path: SftpString) -> Result<Status, Self::Error> {
        let full = self.resolve(&path)?;
        std::fs::remove_dir(&full).map_err(|_| SftpStatus::Failure)?;
        Ok(ok_status(id))
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: SftpString,
        newpath: SftpString,
    ) -> Result<Status, Self::Error> {
        let old = self.resolve(&oldpath)?;
        let new = self.resolve(&newpath)?;
        std::fs::rename(&old, &new).map_err(|_| SftpStatus::Failure)?;
        Ok(ok_status(id))
    }
}

struct RunningTestSsh {
    port: u16,
    host_key_fp: String,
    auth_attempts: Arc<AtomicUsize>,
    exec_log: Arc<Mutex<Vec<String>>>,
    sftp_root: PathBuf,
    sftp_log: SftpLog,
    _sftp_dir: tempfile::TempDir,
}

async fn start_ssh_server(
    host_keys: Vec<PrivateKey>,
    expected_user: &str,
    expected_password: &str,
    allowed_pubkey: Option<PublicKey>,
) -> RunningTestSsh {
    let fp = host_keys[0]
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();
    let sftp_dir = tempfile::tempdir().unwrap();
    let sftp_root = sftp_dir.path().to_path_buf();
    let auth_attempts = Arc::new(AtomicUsize::new(0));
    let exec_log = Arc::new(Mutex::new(Vec::new()));
    let sftp_log = SftpLog::default();

    let state = TestSshState {
        expected_user: expected_user.to_owned(),
        expected_password: expected_password.to_owned(),
        allowed_pubkey,
        auth_attempts: Arc::clone(&auth_attempts),
        exec_log: Arc::clone(&exec_log),
        sftp_root: sftp_root.clone(),
        sftp_log: Arc::clone(&sftp_log),
    };

    let cfg = Arc::new(russh::server::Config {
        keys: host_keys,
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(10)),
        ..Default::default()
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let cfg = Arc::clone(&cfg);
            let st = state.clone();
            tokio::spawn(async move {
                let handler = TestSshConn {
                    state: st,
                    channels: HashMap::new(),
                };
                if let Ok(session) = russh::server::run_stream(cfg, stream, handler).await {
                    let _ = session.await;
                }
            });
        }
    });

    RunningTestSsh {
        port,
        host_key_fp: fp,
        auth_attempts,
        exec_log,
        sftp_root,
        sftp_log,
        _sftp_dir: sftp_dir,
    }
}

fn make_ssh_conn(port: u16, password: &str) -> Connection {
    Connection {
        key: "aabbccddeeff".into(),
        name: "test-ssh".into(),
        kind: ConnKind::Ssh,
        host: "127.0.0.1".into(),
        port,
        username: "alice".into(),
        auth: Auth {
            kind: AuthKind::Password,
            password: password.into(),
            ..Auth::default()
        },
        connect_timeout: 5,
        ..Connection::default()
    }
}

fn host_key_probe_inventory(
    store: &Arc<ConfigStore>,
    connections: Vec<Connection>,
) -> (
    WebTerminalInventory,
    tokio::sync::watch::Sender<Arc<fg_core::settings::Settings>>,
) {
    store
        .save(
            "webterminal",
            &fg_webterminal::model::FileConfig {
                connections,
                ..Default::default()
            },
        )
        .unwrap();
    let (settings, policy) = tokio::sync::watch::channel(Arc::default());
    let inventory = WebTerminalInventory::configured(store)
        .unwrap()
        .unwrap()
        .with_outbound_policy(policy);
    (inventory, settings)
}

#[tokio::test]
async fn host_key_probe_verifies_pinned_identity_without_authentication() {
    let server = start_ssh_server(vec![ed25519_key_from_seed(2)], "alice", "secret", None).await;
    let mut pinned = make_ssh_conn(server.port, "secret");
    pinned.host_key = Some(HostKey {
        key_type: Some(HostKeyType::Ed25519),
        fingerprint: server.host_key_fp.clone(),
    });
    let mut mismatched = pinned.clone();
    mismatched.key = "aabbccddeefe".into();
    mismatched.host_key.as_mut().unwrap().fingerprint = format!("SHA256:{}", "A".repeat(43));
    let dir = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(dir.path()).unwrap();
    let (inventory, _policy) = host_key_probe_inventory(&store, vec![pinned, mismatched]);
    assert_eq!(inventory.check_host_key("aabbccddeeff").await, Ok(()));
    assert_eq!(
        inventory.check_host_key("aabbccddeefe").await,
        Err(HostKeyCheckError::Mismatch)
    );
    assert_eq!(server.auth_attempts.load(Ordering::SeqCst), 0);
    assert!(server.exec_log.lock().unwrap().is_empty());
}

#[tokio::test]
async fn sftp_check_requires_a_pin_and_the_startup_configuration() {
    let server = start_ssh_server(vec![ed25519_key_from_seed(3)], "alice", "secret", None).await;
    let mut pinned = make_ssh_conn(server.port, "secret");
    pinned.host_key = Some(HostKey {
        key_type: Some(HostKeyType::Ed25519),
        fingerprint: server.host_key_fp.clone(),
    });
    let mut mismatched = pinned.clone();
    mismatched.key = "aabbccddeefe".into();
    mismatched.host_key.as_mut().unwrap().fingerprint = format!("SHA256:{}", "A".repeat(43));
    let mut rejected = pinned.clone();
    rejected.key = "aabbccddeefd".into();
    rejected.auth.password = "incorrect-fixture".into();
    let mut missing = pinned.clone();
    missing.key = "aabbccddeefc".into();
    missing.auth.password = fg_webterminal::model::limits::SECRET_MASK.into();
    let directory = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(directory.path()).unwrap();
    let mut config = fg_webterminal::model::FileConfig {
        connections: vec![pinned, mismatched, rejected, missing],
        ..Default::default()
    };
    store.save("webterminal", &config).unwrap();
    let (_settings, policy) = tokio::sync::watch::channel(Arc::default());
    let configured = || {
        WebTerminalInventory::configured(&store)
            .unwrap()
            .unwrap()
            .with_outbound_policy(policy.clone())
    };
    let inventory = configured();
    assert_eq!(
        inventory.check_sftp("aabbccddeefe").await,
        Err(SftpCheckError::HostKey(HostKeyCheckError::Mismatch))
    );
    assert_eq!(
        inventory.check_sftp("aabbccddeefc").await,
        Err(SftpCheckError::HostKey(HostKeyCheckError::NotConfigured))
    );
    assert_eq!(server.auth_attempts.load(Ordering::SeqCst), 0);
    assert_eq!(
        inventory.check_sftp("aabbccddeefd").await,
        Err(SftpCheckError::AuthenticationFailed)
    );
    assert_eq!(inventory.check_sftp("aabbccddeeff").await, Ok(()));
    assert_eq!(server.auth_attempts.load(Ordering::SeqCst), 2);
    assert!(server.exec_log.lock().unwrap().is_empty());
    assert!(server.sftp_log.lock().unwrap().is_empty());
    assert!(server.sftp_root.read_dir().unwrap().next().is_none());

    config.security.two_fa_enabled = true;
    store.save("webterminal", &config).unwrap();
    assert_eq!(
        inventory.check_sftp("aabbccddeeff").await,
        Err(SftpCheckError::ConfigurationChanged)
    );
    assert_eq!(
        configured().check_sftp("aabbccddeeff").await,
        Err(SftpCheckError::ModuleTwoFaRequired)
    );
    assert_eq!(server.auth_attempts.load(Ordering::SeqCst), 2);
}

#[cfg(unix)]
#[tokio::test]
async fn sftp_accepts_a_configured_inline_ed25519_key_after_checking_the_pin() {
    use std::fs;

    let client_key = ed25519_key_from_seed(5);
    let server = start_ssh_server(
        vec![ed25519_key_from_seed(3)],
        "alice",
        "unused-password",
        Some(client_key.public_key().clone()),
    )
    .await;
    let reports = server.sftp_root.join("reports");
    fs::create_dir(&reports).unwrap();
    fs::write(reports.join("file"), b"fixture entry").unwrap();

    let mut pinned = make_ssh_conn(server.port, "");
    pinned.sftp_directory = Some("/reports".into());
    pinned.host_key = Some(HostKey {
        key_type: Some(HostKeyType::Ed25519),
        fingerprint: server.host_key_fp.clone(),
    });
    pinned.auth.kind = AuthKind::Key;
    pinned.auth.pasted = client_key.to_openssh(LineEnding::LF).unwrap().to_string();

    let mut mismatched = pinned.clone();
    mismatched.key = "aabbccddeefe".into();
    mismatched.host_key.as_mut().unwrap().fingerprint = format!("SHA256:{}", "A".repeat(43));
    let mut file_only = pinned.clone();
    file_only.key = "aabbccddeefd".into();
    file_only.auth.pasted.clear();
    file_only.auth.key_file = "unused-key-file".into();
    let mut passphrase = pinned.clone();
    passphrase.key = "aabbccddeefc".into();
    passphrase.auth.passphrase = "unused-passphrase".into();
    let mut malformed = pinned.clone();
    malformed.key = "aabbccddeefb".into();
    malformed.auth.pasted = "-----BEGIN OPENSSH PRIVATE KEY-----\nfixture-invalid".into();
    let mut rejected = pinned.clone();
    rejected.key = "aabbccddeefa".into();
    rejected.auth.pasted = ed25519_key_from_seed(6)
        .to_openssh(LineEnding::LF)
        .unwrap()
        .to_string();

    let directory = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(directory.path()).unwrap();
    let (inventory, _policy) = host_key_probe_inventory(
        &store,
        vec![
            pinned, mismatched, file_only, passphrase, malformed, rejected,
        ],
    );
    assert_eq!(
        inventory.check_sftp("aabbccddeefe").await,
        Err(SftpCheckError::HostKey(HostKeyCheckError::Mismatch))
    );
    for key in ["aabbccddeefd", "aabbccddeefc", "aabbccddeefb"] {
        assert_eq!(
            inventory.check_sftp(key).await,
            Err(SftpCheckError::HostKey(HostKeyCheckError::NotConfigured)),
            "{key}"
        );
    }
    assert_eq!(server.auth_attempts.load(Ordering::SeqCst), 0);
    assert_eq!(
        inventory.check_sftp("aabbccddeefa").await,
        Err(SftpCheckError::AuthenticationFailed)
    );
    let entries = inventory.list_sftp_directory("aabbccddeeff").await.unwrap();
    assert_eq!(
        serde_json::to_value(entries).unwrap(),
        json!([{"name":"file","kind":"file"}])
    );
    let file = inventory
        .stat_sftp_file("aabbccddeeff", "file")
        .await
        .unwrap();
    assert_eq!(file.size, 13);
    assert!(server.exec_log.lock().unwrap().is_empty());
    let inventory = serde_json::to_value(&inventory.connections).unwrap();
    assert_eq!(inventory[0]["sftpDirectoryConfigured"], true);
    assert!(!inventory.to_string().contains("PRIVATE KEY"));
    assert!(!inventory.to_string().contains("unused-key-file"));
    assert!(!inventory.to_string().contains("unused-passphrase"));
}

#[cfg(unix)]
#[tokio::test]
async fn sftp_directory_check_observes_only_the_configured_canonical_path() {
    use fg_webterminal::model::FileConfig;
    use std::{fs, os::unix::fs::symlink};

    let server = start_ssh_server(vec![ed25519_key_from_seed(3)], "alice", "secret", None).await;
    let reports = server.sftp_root.join("reports");
    let file = reports.join("file");
    fs::create_dir_all(reports.join("daily")).unwrap();
    fs::write(&file, b"fixture entry").unwrap();
    symlink(&reports, server.sftp_root.join("alias")).unwrap();
    symlink(reports.join("daily"), reports.join("alias")).unwrap();

    let mut pinned = make_ssh_conn(server.port, "secret");
    pinned.host_key = Some(HostKey {
        key_type: Some(HostKeyType::Ed25519),
        fingerprint: server.host_key_fp.clone(),
    });
    let paths = [
        (None, Err(SftpCheckError::DirectoryNotConfigured)),
        (Some("reports"), Err(SftpCheckError::DirectoryNotConfigured)),
        (
            Some("/reports/../reports"),
            Err(SftpCheckError::DirectoryNotConfigured),
        ),
        (Some("/"), Err(SftpCheckError::DirectoryNotConfigured)),
        (Some("/reports/daily"), Ok(())),
        (
            Some("/reports/file"),
            Err(SftpCheckError::DirectoryUnverified),
        ),
        (
            Some("/alias/daily"),
            Err(SftpCheckError::DirectoryUnverified),
        ),
        (
            Some("/reports/alias"),
            Err(SftpCheckError::DirectoryUnverified),
        ),
    ];
    let mut connections: Vec<_> = paths
        .iter()
        .enumerate()
        .map(|(index, (path, _))| Connection {
            key: format!("{index:012x}"),
            sftp_directory: path.map(str::to_owned),
            ..pinned.clone()
        })
        .collect();
    pinned.key = "aabbccddeeff".into();
    pinned.sftp_directory = Some("/reports/daily".into());
    pinned.host_key.as_mut().unwrap().fingerprint = format!("SHA256:{}", "A".repeat(43));
    connections.push(pinned);

    let directory = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(directory.path()).unwrap();
    let mut config = FileConfig {
        connections,
        ..Default::default()
    };
    store.save("webterminal", &config).unwrap();
    let (_settings, policy) = tokio::sync::watch::channel(Arc::default());
    let inventory = WebTerminalInventory::configured(&store)
        .unwrap()
        .unwrap()
        .with_outbound_policy(policy);

    assert_eq!(
        inventory.check_sftp_directory("aabbccddeeff").await,
        Err(SftpCheckError::HostKey(HostKeyCheckError::Mismatch))
    );
    for (index, (_, expected)) in paths.into_iter().enumerate() {
        assert_eq!(
            inventory
                .check_sftp_directory(&format!("{index:012x}"))
                .await,
            expected,
            "configured path {index}",
        );
    }
    assert_eq!(server.auth_attempts.load(Ordering::SeqCst), 4);
    assert!(server.exec_log.lock().unwrap().is_empty());
    assert_eq!(
        *server.sftp_log.lock().unwrap(),
        [
            ("realpath", SftpString::from("/reports/daily")),
            ("lstat", SftpString::from("/reports/daily")),
            ("realpath", SftpString::from("/reports/file")),
            ("lstat", SftpString::from("/reports/file")),
            ("realpath", SftpString::from("/alias/daily")),
            ("realpath", SftpString::from("/reports/alias")),
        ]
    );
    assert_eq!(fs::read(file).unwrap(), b"fixture entry");

    config.connections[4].sftp_directory = Some("/reports".into());
    store.save("webterminal", &config).unwrap();
    assert_eq!(
        inventory.check_sftp_directory("000000000004").await,
        Err(SftpCheckError::ConfigurationChanged)
    );
    assert_eq!(server.auth_attempts.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn host_key_probe_closes_pending_kex_when_outbound_policy_changes() {
    assert_pending_kex_cancelled(Probe::HostKey).await;
}

#[tokio::test]
async fn sftp_directory_check_closes_pending_kex_when_outbound_policy_changes() {
    assert_pending_kex_cancelled(Probe::DirectoryCheck).await;
}

#[tokio::test]
async fn sftp_directory_listing_closes_pending_kex_when_outbound_policy_changes() {
    assert_pending_kex_cancelled(Probe::DirectoryList).await;
}

#[tokio::test]
async fn sftp_file_stat_closes_pending_kex_when_outbound_policy_changes() {
    assert_pending_kex_cancelled(Probe::FileStat).await;
}

enum Probe {
    HostKey,
    DirectoryCheck,
    DirectoryList,
    FileStat,
}

async fn assert_pending_kex_cancelled(probe: Probe) {
    use tokio::io::AsyncBufReadExt;
    use tokio::time::timeout;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut pinned = make_ssh_conn(listener.local_addr().unwrap().port(), "secret");
    pinned.host_key = Some(HostKey {
        key_type: Some(HostKeyType::Ed25519),
        fingerprint: format!("SHA256:{}", "A".repeat(43)),
    });
    pinned.sftp_directory = Some("/reports".into());
    let dir = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(dir.path()).unwrap();
    let (inventory, policy) = host_key_probe_inventory(&store, vec![pinned]);
    let in_flight = tokio::spawn(async move {
        match probe {
            Probe::HostKey => inventory
                .check_host_key("aabbccddeeff")
                .await
                .map_err(SftpCheckError::from),
            Probe::DirectoryCheck => inventory.check_sftp_directory("aabbccddeeff").await,
            Probe::DirectoryList => inventory
                .list_sftp_directory("aabbccddeeff")
                .await
                .map(drop),
            Probe::FileStat => inventory
                .stat_sftp_file("aabbccddeeff", "fixture.txt")
                .await
                .map(drop),
        }
    });
    let wait = Duration::from_secs(2);
    let (mut peer, _) = timeout(wait, listener.accept()).await.unwrap().unwrap();
    peer.write_all(b"SSH-2.0-fixture\r\n").await.unwrap();
    let mut peer = tokio::io::BufReader::new(peer);
    let mut banner = Vec::new();
    timeout(wait, peer.read_until(b'\n', &mut banner))
        .await
        .unwrap()
        .unwrap();
    assert!(banner.starts_with(b"SSH-2.0-"));
    let first_kex_byte = timeout(wait, peer.read_u8()).await;
    assert!(first_kex_byte.unwrap().is_ok());

    let mut locked_down = fg_core::settings::Settings::default();
    locked_down.restrict_outbound = true;
    policy.send_replace(Arc::new(locked_down));
    assert_eq!(
        timeout(wait, in_flight).await.unwrap().unwrap(),
        Err(SftpCheckError::HostKey(HostKeyCheckError::Restricted))
    );
    let closed = timeout(wait, peer.read_to_end(&mut Vec::new()))
        .await
        .unwrap();
    assert!(
        closed.is_ok()
            || closed.is_err_and(|err| err.kind() == std::io::ErrorKind::ConnectionReset)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn listing_only_returns_bounded_immediate_entries_and_closes_the_handle() {
    use std::{fs, os::unix::fs::symlink};

    let server = start_ssh_server(vec![ed25519_key_from_seed(4)], "alice", "secret", None).await;
    let reports = server.sftp_root.join("reports");
    fs::create_dir_all(reports.join("daily")).unwrap();
    fs::write(reports.join("daily").join("private"), "fixture").unwrap();
    fs::write(reports.join("file"), "fixture").unwrap();
    symlink(reports.join("daily"), reports.join("link")).unwrap();
    symlink(&reports, server.sftp_root.join("alias")).unwrap();
    let oversized = server.sftp_root.join("oversized");
    fs::create_dir(&oversized).unwrap();
    for index in 0..128 {
        fs::write(oversized.join(format!("entry-{index}")), "").unwrap();
    }

    let mut pinned = make_ssh_conn(server.port, "secret");
    pinned.host_key = Some(HostKey {
        key_type: Some(HostKeyType::Ed25519),
        fingerprint: server.host_key_fp.clone(),
    });
    let connections = ["/reports", "/alias", "/oversized"]
        .into_iter()
        .enumerate()
        .map(|(index, path)| Connection {
            key: format!("{index:012x}"),
            sftp_directory: Some(path.into()),
            ..pinned.clone()
        })
        .collect();
    let directory = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(directory.path()).unwrap();
    let (inventory, _policy) = host_key_probe_inventory(&store, connections);

    let entries = inventory.list_sftp_directory("000000000000").await.unwrap();
    assert_eq!(
        serde_json::to_value(&entries).unwrap(),
        json!([
            {"name":"daily","kind":"directory"},
            {"name":"file","kind":"file"},
            {"name":"link","kind":"symlink"}
        ])
    );
    let (operations, paths): (Vec<_>, Vec<_>) =
        std::mem::take(&mut *server.sftp_log.lock().unwrap())
            .into_iter()
            .unzip();
    assert_eq!(
        operations,
        [
            "realpath", "lstat", "opendir", "realpath", "lstat", "readdir", "readdir", "close"
        ]
    );
    assert!(paths[..5].iter().all(|path| path.as_bytes() == b"/reports"));
    assert_eq!(
        inventory.list_sftp_directory("000000000001").await,
        Err(SftpCheckError::DirectoryUnverified)
    );
    assert_eq!(
        *server.sftp_log.lock().unwrap(),
        [("realpath", SftpString::from("/alias"))]
    );
    assert_eq!(
        inventory
            .list_sftp_directory("000000000002")
            .await
            .unwrap()
            .len(),
        128
    );
    fs::write(oversized.join("one-more"), "").unwrap();
    assert_eq!(
        inventory.list_sftp_directory("000000000002").await,
        Err(SftpCheckError::DirectoryListingLimit)
    );
    assert_eq!(
        server
            .sftp_log
            .lock()
            .unwrap()
            .last()
            .map(|(operation, _)| *operation),
        Some("close")
    );
    assert!(server.exec_log.lock().unwrap().is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn sftp_file_stat_returns_only_regular_file_metadata_in_the_configured_directory() {
    use std::{fs, os::unix::fs::symlink};

    let server = start_ssh_server(vec![ed25519_key_from_seed(4)], "alice", "secret", None).await;
    let reports = server.sftp_root.join("reports");
    fs::create_dir_all(reports.join("daily")).unwrap();
    fs::write(reports.join("fixture.txt"), "fixture data").unwrap();
    fs::write(reports.join("empty"), "").unwrap();
    symlink(reports.join("fixture.txt"), reports.join("link")).unwrap();
    symlink(&reports, server.sftp_root.join("alias")).unwrap();

    let mut pinned = make_ssh_conn(server.port, "secret");
    pinned.host_key = Some(HostKey {
        key_type: Some(HostKeyType::Ed25519),
        fingerprint: server.host_key_fp.clone(),
    });
    pinned.sftp_directory = Some("/reports".into());
    let mut alias = pinned.clone();
    alias.key = "aabbccddeefe".into();
    alias.sftp_directory = Some("/alias".into());
    let directory = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(directory.path()).unwrap();
    let (inventory, _policy) = host_key_probe_inventory(&store, vec![pinned, alias]);

    for name in [
        "",
        ".",
        "..",
        "/fixture.txt",
        "daily/entry",
        "daily\\entry",
        "file:stream",
        "file.",
        " file",
        "file\nname",
        &"é".repeat(128),
    ] {
        assert_eq!(
            inventory.stat_sftp_file("aabbccddeeff", name).await,
            Err(SftpCheckError::InvalidFileName)
        );
    }
    assert_eq!(server.auth_attempts.load(Ordering::SeqCst), 0);
    assert!(server.sftp_log.lock().unwrap().is_empty());

    let metadata = inventory
        .stat_sftp_file("aabbccddeeff", "fixture.txt")
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(metadata).unwrap(),
        json!({"name":"fixture.txt","kind":"file","size":12})
    );
    assert_eq!(
        std::mem::take(&mut *server.sftp_log.lock().unwrap()),
        [
            ("realpath", SftpString::from("/reports")),
            ("lstat", SftpString::from("/reports")),
            ("lstat", SftpString::from("/reports/fixture.txt")),
            ("realpath", SftpString::from("/reports/fixture.txt")),
            ("lstat", SftpString::from("/reports/fixture.txt")),
            ("realpath", SftpString::from("/reports")),
            ("lstat", SftpString::from("/reports")),
        ]
    );
    assert_eq!(
        inventory
            .stat_sftp_file("aabbccddeeff", "empty")
            .await
            .unwrap()
            .size,
        0
    );
    for (key, name, expected) in [
        ("aabbccddeeff", "link", SftpCheckError::FileUnverified),
        ("aabbccddeeff", "daily", SftpCheckError::FileUnverified),
        ("aabbccddeeff", "missing", SftpCheckError::FileNotFound),
        (
            "aabbccddeefe",
            "fixture.txt",
            SftpCheckError::DirectoryUnverified,
        ),
    ] {
        assert_eq!(inventory.stat_sftp_file(key, name).await, Err(expected));
    }
    let log = server.sftp_log.lock().unwrap();
    assert!(
        log.iter()
            .all(|(action, _)| matches!(*action, "realpath" | "lstat"))
    );
    assert!(
        !log.iter()
            .any(|(action, path)| *action == "realpath" && path.as_bytes() == b"/reports/link")
    );
    assert!(server.exec_log.lock().unwrap().is_empty());
    assert_eq!(
        fs::read(reports.join("fixture.txt")).unwrap(),
        b"fixture data"
    );
}

// =========================================================================
// SSH & TOFU Host Key Tests
// =========================================================================

#[tokio::test]
async fn hostkey_tofu_records_fingerprint_and_type() {
    let srv = start_ssh_server(vec![ed25519_key_from_seed(1)], "alice", "secret", None).await;
    let conn = make_ssh_conn(srv.port, "secret");
    let target = SshTarget::resolve(&conn, &[]).unwrap();

    let connected = ssh::connect_ssh(&target, false).await.unwrap();
    assert_eq!(
        connected.host_key_outcome,
        HostKeyOutcome::New(HostKey {
            key_type: Some(HostKeyType::Ed25519),
            fingerprint: srv.host_key_fp.clone(),
        })
    );
    assert!(
        connected
            .server_version
            .as_deref()
            .is_some_and(|v| v.starts_with("SSH-2.0-"))
    );

    // Subsequent connect with recorded key matches cleanly.
    let mut conn2 = conn;
    conn2.host_key = connected.host_key_outcome.updated_key().cloned();
    let target2 = SshTarget::resolve(&conn2, &[]).unwrap();
    let connected2 = ssh::connect_ssh(&target2, false).await.unwrap();
    assert_eq!(connected2.host_key_outcome, HostKeyOutcome::Matched);
}

#[tokio::test]
async fn hostkey_changed_rejects_before_auth() {
    // Server now presents key #2, while connection recorded key #1.
    let old_key = ed25519_key_from_seed(10);
    let old_fp = old_key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();
    let srv = start_ssh_server(vec![ed25519_key_from_seed(20)], "alice", "secret", None).await;

    let mut conn = make_ssh_conn(srv.port, "secret");
    conn.host_key = Some(HostKey {
        key_type: Some(HostKeyType::Ed25519),
        fingerprint: old_fp.clone(),
    });
    let target = SshTarget::resolve(&conn, &[]).unwrap();

    let err = match ssh::connect_ssh(&target, false).await {
        Err(e) => e,
        Ok(_) => panic!("changed host key must be rejected"),
    };
    match err {
        SshConnectError::HostKeyChanged { recorded, observed } => {
            assert_eq!(recorded.fingerprint, old_fp);
            assert_eq!(observed.fingerprint, srv.host_key_fp);
            assert_eq!(observed.key_type, Some(HostKeyType::Ed25519));
        }
        other => panic!("expected HostKeyChanged, got {other:?}"),
    }
    // CRITICAL security invariant: ZERO auth requests ever reached the server!
    assert_eq!(
        srv.auth_attempts.load(Ordering::SeqCst),
        0,
        "credentials MUST NOT be sent when host key mismatches"
    );
}

#[tokio::test]
async fn hostkey_type_fallback_to_other_types() {
    let srv_key = ed25519_key_from_seed(33);
    let expected_fp = srv_key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();
    let srv = start_ssh_server(vec![srv_key], "alice", "secret", None).await;

    // Case 1: Recorded fingerprint with missing key_type (e.g. pasted from ssh-keyscan).
    let mut conn = make_ssh_conn(srv.port, "secret");
    conn.host_key = Some(HostKey {
        key_type: None,
        fingerprint: expected_fp.clone(),
    });
    let target = SshTarget::resolve(&conn, &[]).unwrap();
    let connected = ssh::connect_ssh(&target, false).await.unwrap();
    assert_eq!(
        connected.host_key_outcome,
        HostKeyOutcome::Backfilled(HostKey {
            key_type: Some(HostKeyType::Ed25519),
            fingerprint: expected_fp.clone(),
        })
    );

    // Case 2: Recorded key_type is stale (RSA), server only offers Ed25519 matching fingerprint.
    conn.host_key = Some(HostKey {
        key_type: Some(HostKeyType::Rsa),
        fingerprint: expected_fp.clone(),
    });
    let target2 = SshTarget::resolve(&conn, &[]).unwrap();
    let connected2 = ssh::connect_ssh(&target2, false).await.unwrap();
    assert_eq!(
        connected2.host_key_outcome,
        HostKeyOutcome::Backfilled(HostKey {
            key_type: Some(HostKeyType::Ed25519),
            fingerprint: expected_fp,
        })
    );
}

#[tokio::test]
async fn hostkey_test_does_not_record() {
    let srv = start_ssh_server(vec![ed25519_key_from_seed(44)], "alice", "secret", None).await;
    let (_dir, handle, addr) = start_api().await;

    // Create connection without host key.
    let conn = make_ssh_conn(srv.port, "secret");
    let (st, _) = call_api(
        addr,
        "POST",
        "/api/webterminal/connections",
        Some(serde_json::to_value(&conn).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Call test endpoint -> reports ok + serverVersion + newHostKey, does NOT persist!
    let (st, json) = call_api(
        addr,
        "POST",
        "/api/webterminal/connections/aabbccddeeff/test",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(json["ok"], true);
    assert_eq!(json["newHostKey"]["fingerprint"], srv.host_key_fp);
    assert_eq!(json["newHostKey"]["keyType"], "ed25519");
    assert!(
        json["serverVersion"]
            .as_str()
            .unwrap()
            .starts_with("SSH-2.0-")
    );

    // Stored connection MUST still have host_key == None!
    let stored = handle.config_snapshot();
    assert!(
        stored.connections[0].host_key.is_none(),
        "test connection must NOT record host key"
    );
}

#[tokio::test]
async fn ssh_password_and_key_auth() {
    let client_key = ed25519_key_from_seed(77);
    let client_pub = client_key.public_key().clone();
    let client_pem = client_key.to_openssh(LineEnding::LF).unwrap().to_string();

    let srv = start_ssh_server(
        vec![ed25519_key_from_seed(55)],
        "alice",
        "secret-pw",
        Some(client_pub),
    )
    .await;

    // 1. Password auth + interactive shell I/O roundtrip.
    let pw_conn = make_ssh_conn(srv.port, "secret-pw");
    let target = SshTarget::resolve(&pw_conn, &[]).unwrap();
    let received = Arc::new(Mutex::new(Vec::<u8>::new()));
    let recv_clone = Arc::clone(&received);
    let (mut backend, _hk) = ssh::open(
        &target,
        Arc::new(move |bytes| recv_clone.lock().unwrap().extend_from_slice(&bytes)),
    )
    .await
    .unwrap();
    use fg_webterminal::session::Backend as _;
    backend.write(b"ping".to_vec()).unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    let out = String::from_utf8_lossy(&received.lock().unwrap()).into_owned();
    assert!(
        out.contains("shell-ready"),
        "expected shell banner, got {out:?}"
    );
    assert!(
        out.contains("echo:ping"),
        "expected echoed input, got {out:?}"
    );
    backend.terminate();

    // 2. Public-key auth (pasted key) via preset.
    let preset = Preset {
        key: "preset111111".into(),
        name: "ed25519 preset".into(),
        kind: AuthKind::Key,
        username: "alice".into(),
        pasted: client_pem,
        ..Preset::default()
    };
    let mut key_conn = make_ssh_conn(srv.port, "");
    key_conn.username.clear(); // verify fallback to preset.username!
    key_conn.auth = Auth {
        kind: AuthKind::Preset,
        preset: "preset111111".into(),
        ..Auth::default()
    };
    let key_target = SshTarget::resolve(&key_conn, &[preset]).unwrap();
    let connected = ssh::connect_ssh(&key_target, false).await.unwrap();
    assert_eq!(
        HostKeyObservation::from_public_key(ed25519_key_from_seed(55).public_key()).key_type,
        Some(HostKeyType::Ed25519)
    );
    assert!(connected.host_key_outcome.updated_key().is_some());
}

#[tokio::test]
async fn ssh_accepts_an_encrypted_client_key_with_a_pinned_ecdsa_host() {
    let mut rng = russh::keys::key::safe_rng();
    let host = PrivateKey::random(
        &mut rng,
        Algorithm::Ecdsa {
            curve: russh::keys::EcdsaCurve::NistP256,
        },
    )
    .unwrap();
    let pin = HostKeyObservation::from_public_key(host.public_key()).as_record();
    let client = ed25519_key_from_seed(78);
    let srv = start_ssh_server(
        vec![host],
        "alice",
        "unused",
        Some(client.public_key().clone()),
    )
    .await;
    let mut conn = make_ssh_conn(srv.port, "");
    // Allow the normal authentication budget for decrypting the OpenSSH key.
    conn.connect_timeout = fg_webterminal::model::limits::CONNECT_TIMEOUT_DEFAULT;
    conn.host_key = Some(pin);
    conn.auth.kind = AuthKind::Key;
    conn.auth.passphrase = "fixture-passphrase".into();
    conn.auth.pasted = client
        .encrypt(&mut rng, &conn.auth.passphrase)
        .unwrap()
        .to_openssh(LineEnding::LF)
        .unwrap()
        .to_string();

    let target = SshTarget::resolve(&conn, &[]).unwrap();
    let connected = ssh::connect_ssh(&target, true).await.unwrap();
    assert_eq!(connected.host_key_outcome, HostKeyOutcome::Matched);
}

#[test]
fn ssh_connect_timeout_default_15s() {
    let conn = Connection::default();
    assert_eq!(conn.connect_timeout, 15);
    assert_eq!(conn.effective_timeout(), Duration::from_secs(15));
    assert_eq!(Algorithm::Ed25519.as_str(), "ssh-ed25519");
}

#[tokio::test]
async fn ssh_push_and_exec_use_trusted_host_only() {
    let srv = start_ssh_server(vec![ed25519_key_from_seed(88)], "alice", "secret", None).await;
    let (_dir, handle, addr) = start_api().await;

    // Add untrusted SSH connection.
    let conn = make_ssh_conn(srv.port, "secret");
    let (st, _) = call_api(
        addr,
        "POST",
        "/api/webterminal/connections",
        Some(serde_json::to_value(&conn).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let targets = handle.ssh_targets();
    assert_eq!(targets.len(), 1);
    assert!(!targets[0].trusted);

    // Untrusted host MUST be refused by both ssh_exec and ssh_push!
    assert!(handle.ssh_exec("aabbccddeeff", "uptime").await.is_err());
    assert!(
        handle
            .ssh_push(SshPushRequest {
                conn_key: "aabbccddeeff".into(),
                dir: "/certs".into(),
                files: vec![PushFile {
                    name: "fullchain.pem".into(),
                    content: b"CERT".to_vec(),
                    mode: Some(0o644),
                }],
                command: "reload".into(),
            })
            .await
            .is_err()
    );
    assert_eq!(srv.auth_attempts.load(Ordering::SeqCst), 0);

    // Record TOFU host key (simulating first Web Terminal connect).
    handle.record_host_key(
        "aabbccddeeff",
        HostKey {
            key_type: Some(HostKeyType::Ed25519),
            fingerprint: srv.host_key_fp.clone(),
        },
    );
    assert!(handle.ssh_targets()[0].trusted);

    // Now ssh_exec succeeds!
    let out = handle
        .ssh_exec("aabbccddeeff", "systemctl status")
        .await
        .unwrap();
    assert_eq!(out, "executed:systemctl status");

    // And ssh_push uploads the file via SFTP and runs the command!
    let push_out = handle
        .ssh_push(SshPushRequest {
            conn_key: "aabbccddeeff".into(),
            dir: "/deploy".into(),
            files: vec![PushFile {
                name: "sub/cert.pem".into(),
                content: b"---CERT---".to_vec(),
                mode: Some(0o600),
            }],
            command: "nginx -s reload".into(),
        })
        .await
        .unwrap();
    assert_eq!(push_out, "executed:nginx -s reload");
    let uploaded = std::fs::read(Path::new(&srv.sftp_root).join("deploy/sub/cert.pem")).unwrap();
    assert_eq!(uploaded, b"---CERT---");
    assert!(
        srv.exec_log
            .lock()
            .unwrap()
            .contains(&"nginx -s reload".to_owned())
    );

    // Also exercise remote SFTP HTTP routes through the pooled SFTP connection!
    let (st, _) = call_api(
        addr,
        "POST",
        "/api/webterminal/sftp/aabbccddeeff/write",
        Some(json!({ "path": "/remote.txt", "content": "via-sftp-pool" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, prev) = call_api(
        addr,
        "GET",
        "/api/webterminal/sftp/aabbccddeeff/read?path=/remote.txt",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(prev["content"], "via-sftp-pool");
    assert_eq!(
        handle.sftp_pool.len(),
        1,
        "SFTP session is pooled and reused"
    );
}

// =========================================================================
// SOCKS5 & HTTP CONNECT Proxy Tests
// =========================================================================

async fn start_fake_socks5_proxy(expected_user: &'static str, expected_pass: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                if client.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; usize::from(hdr[1])];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                // Choose username/password auth (0x02)
                let _ = client.write_all(&[0x05, 0x02]).await;
                let mut ver_ulen = [0u8; 2];
                if client.read_exact(&mut ver_ulen).await.is_err() {
                    return;
                }
                let mut ubuf = vec![0u8; usize::from(ver_ulen[1])];
                let _ = client.read_exact(&mut ubuf).await;
                let mut plen = [0u8; 1];
                let _ = client.read_exact(&mut plen).await;
                let mut pbuf = vec![0u8; usize::from(plen[0])];
                let _ = client.read_exact(&mut pbuf).await;
                if ubuf != expected_user.as_bytes() || pbuf != expected_pass.as_bytes() {
                    let _ = client.write_all(&[0x01, 0x01]).await;
                    return;
                }
                let _ = client.write_all(&[0x01, 0x00]).await;

                let mut req_hdr = [0u8; 4];
                if client.read_exact(&mut req_hdr).await.is_err() {
                    return;
                }
                let dst_host = match req_hdr[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        let _ = client.read_exact(&mut ip).await;
                        std::net::Ipv4Addr::from(ip).to_string()
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        let _ = client.read_exact(&mut len).await;
                        let mut dom = vec![0u8; usize::from(len[0])];
                        let _ = client.read_exact(&mut dom).await;
                        String::from_utf8_lossy(&dom).into_owned()
                    }
                    _ => return,
                };
                let mut port_bytes = [0u8; 2];
                let _ = client.read_exact(&mut port_bytes).await;
                let dst_port = u16::from_be_bytes(port_bytes);

                let Ok(mut upstream) = TcpStream::connect((dst_host.as_str(), dst_port)).await
                else {
                    let _ = client
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return;
                };
                let _ = client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    port
}

async fn start_fake_http_proxy(expected_user: &'static str, expected_pass: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let expected_auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD
            .encode(format!("{expected_user}:{expected_pass}"))
    );
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let expected_auth = expected_auth.clone();
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut b = [0u8; 1];
                while !req.ends_with(b"\r\n\r\n") && req.len() < 8192 {
                    if client.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    req.push(b[0]);
                }
                let text = String::from_utf8_lossy(&req);
                let first = text.lines().next().unwrap_or_default();
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or_default();
                let target = parts.next().unwrap_or_default();
                let has_auth = text.lines().any(|l| {
                    l.to_ascii_lowercase().starts_with("proxy-authorization:")
                        && l.contains(&expected_auth)
                });
                if method != "CONNECT" || !has_auth {
                    let _ = client
                        .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                        .await;
                    return;
                }
                let Ok(mut upstream) = TcpStream::connect(target).await else {
                    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return;
                };
                let _ = client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn proxy_socks5_and_http() {
    let srv = start_ssh_server(vec![ed25519_key_from_seed(99)], "alice", "secret", None).await;
    let socks_port = start_fake_socks5_proxy("puser", "ppass").await;
    let http_port = start_fake_http_proxy("huser", "hpass").await;

    // 1. SSH through SOCKS5 proxy.
    let mut conn = make_ssh_conn(srv.port, "secret");
    conn.proxy = Some(Proxy {
        kind: ProxyKind::Socks5,
        host: "127.0.0.1".into(),
        port: socks_port,
        username: "puser".into(),
        password: "ppass".into(),
    });
    let res = ssh::test_connection(&conn, &[]).await.unwrap();
    assert!(res.ok, "SOCKS5 SSH test failed: {:?}", res.error);
    assert_eq!(
        res.new_host_key.as_ref().map(|k| k.fingerprint.as_str()),
        Some(srv.host_key_fp.as_str())
    );

    // 2. SSH through HTTP CONNECT proxy.
    conn.proxy = Some(Proxy {
        kind: ProxyKind::Http,
        host: "127.0.0.1".into(),
        port: http_port,
        username: "huser".into(),
        password: "hpass".into(),
    });
    let res2 = ssh::test_connection(&conn, &[]).await.unwrap();
    assert!(res2.ok, "HTTP CONNECT SSH test failed: {:?}", res2.error);
}

// =========================================================================
// Telnet Auto-Login Integration Test
// =========================================================================

#[tokio::test]
async fn telnet_auto_fill_login_prompts_once() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received_lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let recv_clone = Arc::clone(&received_lines);

    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            // Send IAC WILL ECHO + IAC DO NAWS + login prompt.
            let _ = sock
                .write_all(&[
                    255, 251, 1, 255, 253, 31, b'l', b'o', b'g', b'i', b'n', b':', b' ',
                ])
                .await;
            let mut buf = [0u8; 512];
            let mut got = Vec::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while tokio::time::Instant::now() < deadline {
                if let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(150), sock.read(&mut buf)).await
                {
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                    if String::from_utf8_lossy(&got).contains("admin\r\n") {
                        break;
                    }
                }
            }
            recv_clone
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&got).into_owned());

            // Send Password prompt.
            let _ = sock.write_all(b"Password: ").await;
            let mut got2 = Vec::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while tokio::time::Instant::now() < deadline {
                if let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(150), sock.read(&mut buf)).await
                {
                    if n == 0 {
                        break;
                    }
                    got2.extend_from_slice(&buf[..n]);
                    if String::from_utf8_lossy(&got2).contains("pw123\r\n") {
                        break;
                    }
                }
            }
            recv_clone
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&got2).into_owned());

            // Send a second login: prompt to verify auto-login does NOT fire twice!
            let _ = sock.write_all(b"\r\nlogin: ").await;
            let mut extra = [0u8; 64];
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(200), sock.read(&mut extra)).await
                && n > 0
            {
                recv_clone
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&extra[..n]).into_owned());
            }
        }
    });

    let conn = Connection {
        key: "telnet000001".into(),
        name: "switch".into(),
        kind: ConnKind::Telnet,
        host: "127.0.0.1".into(),
        port,
        username: "admin".into(),
        auth: Auth {
            kind: AuthKind::Password,
            password: "pw123".into(),
            ..Auth::default()
        },
        connect_timeout: 5,
        ..Connection::default()
    };
    let target = fg_webterminal::telnet::TelnetTarget::resolve(&conn, &[], 80, 24).unwrap();
    let display = Arc::new(Mutex::new(Vec::<u8>::new()));
    let disp_clone = Arc::clone(&display);
    let mut backend = fg_webterminal::telnet::open(
        &target,
        Arc::new(move |b| disp_clone.lock().unwrap().extend_from_slice(&b)),
    )
    .await
    .unwrap();

    tokio::time::sleep(Duration::from_millis(700)).await;
    use fg_webterminal::session::Backend as _;
    backend.terminate();

    let lines = received_lines.lock().unwrap();
    assert_eq!(
        lines.len(),
        2,
        "only username and password once: {:?}",
        *lines
    );
    assert!(lines[0].contains("admin\r\n"));
    assert!(lines[1].contains("pw123\r\n"));
    // IAC bytes must have been stripped from display output.
    assert!(!display.lock().unwrap().contains(&255));
}
