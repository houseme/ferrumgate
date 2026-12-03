//! Comprehensive integration tests for `fg-ftp` (WP-64 §6).
//!
//! Exercises the complete FTP/FTPS protocol, all 3 TLS modes, confined roots,
//! multi-mount isolation, login throttling + `fileauth.failed`, timeouts
//! (900s idle & 30s data connection via paused Tokio clock), selective
//! password-change disconnection, OpenPorts registration, and management routes.

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, Ordering},
    },
    time::{Duration, SystemTime},
};

use axum::Router;
use fg_config::ConfigStore;
use fg_core::{
    events::{EventBus, Kind},
    fsperm,
};
use fg_files::{
    FailureReporter, FileUsersStore, Mount, PASSWORD_MASK, ServiceKind, SharedUser, Throttle,
    hash_password,
};
use fg_ftp::{
    BoxFut, BoxedDataIo, ConnectionMeta, DataTransport, Deps, FtpRuntime, LocalUser, Module,
    PassiveListener, RuntimeTimeouts, Settings, SharedUsersAction, TlsMode, limits, serve_session,
};
use fg_net::openports::{OpenPorts, Proto};
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode, body::Bytes};
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use serde_json::Value;
use tokio::{
    io::{
        AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
        DuplexStream,
    },
    net::TcpStream,
    sync::oneshot,
};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

// ---------------------------------------------------------------------------
// In-memory duplex DataTransport for sandbox-safe end-to-end FTP data channels
// ---------------------------------------------------------------------------

type ActiveHandler = Arc<dyn Fn(SocketAddr) -> io::Result<DuplexStream> + Send + Sync>;

struct DuplexDataTransport {
    next_ephemeral: AtomicU16,
    passive_slots: Arc<Mutex<HashMap<u16, oneshot::Sender<DuplexStream>>>>,
    active_handler: Mutex<Option<ActiveHandler>>,
}

impl DuplexDataTransport {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            next_ephemeral: AtomicU16::new(40000),
            passive_slots: Arc::new(Mutex::new(HashMap::new())),
            active_handler: Mutex::new(None),
        })
    }

    fn set_active_handler(&self, handler: ActiveHandler) {
        *self.active_handler.lock().unwrap() = Some(handler);
    }

    /// Client-side helper to connect to a passive data port advertised by `PASV`/`EPSV`.
    fn connect_passive(&self, port: u16) -> DuplexStream {
        self.connect_passive_with_capacity(port, 64 * 1024)
    }

    fn connect_passive_with_capacity(&self, port: u16, capacity: usize) -> DuplexStream {
        let (client_side, server_side) = tokio::io::duplex(capacity);
        let tx = self
            .passive_slots
            .lock()
            .unwrap()
            .remove(&port)
            .unwrap_or_else(|| panic!("no passive listener registered on port {port}"));
        tx.send(server_side).expect("passive listener dropped");
        client_side
    }
}

struct DuplexPassiveListener {
    addr: SocketAddr,
    rx: oneshot::Receiver<DuplexStream>,
}

impl PassiveListener for DuplexPassiveListener {
    fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    fn accept(self: Box<Self>) -> BoxFut<'static, io::Result<(BoxedDataIo, SocketAddr)>> {
        Box::pin(async move {
            let stream = self.rx.await.map_err(|_| {
                io::Error::new(io::ErrorKind::ConnectionAborted, "passive peer dropped")
            })?;
            Ok((Box::new(stream) as BoxedDataIo, self.addr))
        })
    }
}

impl DataTransport for DuplexDataTransport {
    fn open_passive(
        &self,
        bind_ip: IpAddr,
        _control_peer: IpAddr,
        range: Option<(u16, u16)>,
        _open_ports: Option<Arc<OpenPorts>>,
    ) -> BoxFut<'static, io::Result<Box<dyn PassiveListener>>> {
        let slots = Arc::clone(&self.passive_slots);
        let port = match range {
            Some((start, end)) => {
                let mut guard = slots.lock().unwrap();
                let mut chosen = None;
                for p in start..=end {
                    if !guard.contains_key(&p) {
                        chosen = Some(p);
                        break;
                    }
                }
                match chosen {
                    Some(p) => {
                        let (tx, rx) = oneshot::channel();
                        guard.insert(p, tx);
                        return Box::pin(async move {
                            Ok(Box::new(DuplexPassiveListener {
                                addr: SocketAddr::new(bind_ip, p),
                                rx,
                            }) as Box<dyn PassiveListener>)
                        });
                    }
                    None => {
                        return Box::pin(async move {
                            Err(io::Error::new(
                                io::ErrorKind::AddrInUse,
                                "no passive ports available",
                            ))
                        });
                    }
                }
            }
            None => self.next_ephemeral.fetch_add(1, Ordering::Relaxed),
        };
        let (tx, rx) = oneshot::channel();
        slots.lock().unwrap().insert(port, tx);
        Box::pin(async move {
            Ok(Box::new(DuplexPassiveListener {
                addr: SocketAddr::new(bind_ip, port),
                rx,
            }) as Box<dyn PassiveListener>)
        })
    }

    fn connect_active(&self, target: SocketAddr) -> BoxFut<'static, io::Result<BoxedDataIo>> {
        let handler = self.active_handler.lock().unwrap().clone();
        Box::pin(async move {
            let Some(h) = handler else {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "no active handler configured",
                ));
            };
            let stream = h(target)?;
            Ok(Box::new(stream) as BoxedDataIo)
        })
    }
}

// ---------------------------------------------------------------------------
// Minimal async FTP test client over any AsyncRead + AsyncWrite stream
// ---------------------------------------------------------------------------

struct TestFtpClient<S> {
    reader: BufReader<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> TestFtpClient<S> {
    fn new(stream: S) -> Self {
        Self {
            reader: BufReader::new(stream),
        }
    }

    fn into_inner(self) -> S {
        self.reader.into_inner()
    }

    async fn read_reply(&mut self) -> (u16, String) {
        let mut first = String::new();
        let n = self.reader.read_line(&mut first).await.unwrap();
        assert!(n > 0, "unexpected EOF waiting for FTP reply");
        assert!(first.len() >= 4, "malformed FTP reply: {first:?}");
        let code: u16 = first[..3].parse().expect("reply code");
        if first.as_bytes()[3] == b'-' {
            let end_prefix = format!("{code} ");
            let mut full = first;
            loop {
                let mut line = String::new();
                let m = self.reader.read_line(&mut line).await.unwrap();
                assert!(m > 0, "unexpected EOF inside multiline reply");
                full.push_str(&line);
                if line.starts_with(&end_prefix) {
                    break;
                }
            }
            (code, full)
        } else {
            (code, first)
        }
    }

    async fn send_raw(&mut self, line: &str) {
        let io = self.reader.get_mut();
        io.write_all(line.as_bytes()).await.unwrap();
        io.write_all(b"\r\n").await.unwrap();
        io.flush().await.unwrap();
    }

    async fn cmd(&mut self, line: &str) -> (u16, String) {
        self.send_raw(line).await;
        self.read_reply().await
    }

    async fn login(&mut self, user: &str, pass: &str) -> (u16, String) {
        let (code, _) = self.cmd(&format!("USER {user}")).await;
        assert_eq!(code, 331);
        self.cmd(&format!("PASS {pass}")).await
    }

    async fn try_read_reply(&mut self) -> Option<(u16, String)> {
        let mut first = String::new();
        match self.reader.read_line(&mut first).await {
            Ok(0) | Err(_) => None,
            Ok(_) => {
                let code: u16 = first.get(..3)?.parse().ok()?;
                Some((code, first))
            }
        }
    }
}

fn parse_pasv_reply(reply: &str) -> (Ipv4Addr, u16) {
    let start = reply.find('(').expect("PASV '('") + 1;
    let end = reply[start..].find(')').expect("PASV ')'") + start;
    let parts: Vec<u8> = reply[start..end]
        .split(',')
        .map(|s| s.trim().parse::<u8>().unwrap())
        .collect();
    assert_eq!(parts.len(), 6);
    let ip = Ipv4Addr::new(parts[0], parts[1], parts[2], parts[3]);
    let port = (u16::from(parts[4]) << 8) | u16::from(parts[5]);
    (ip, port)
}

fn parse_epsv_reply(reply: &str) -> u16 {
    let start = reply.find("(|||").expect("EPSV '(|||'") + 4;
    let end = reply[start..].find("|)").expect("EPSV '|)'") + start;
    reply[start..end].parse::<u16>().unwrap()
}

// ---------------------------------------------------------------------------
// TLS test certificate helpers (`rcgen` + `rustls`)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct StaticCertResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for StaticCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

fn make_test_tls() -> (Arc<dyn ResolvesServerCert>, TlsConnector) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let certified_key =
        Arc::new(CertifiedKey::from_der(vec![cert_der.clone()], key_der, &provider).unwrap());

    let mut roots = RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let client_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();

    (
        Arc::new(StaticCertResolver(certified_key)),
        TlsConnector::from(Arc::new(client_cfg)),
    )
}

fn make_shared_store(cfg: Arc<ConfigStore>, bus: Option<EventBus>) -> Arc<FileUsersStore> {
    FileUsersStore::load_with_options(
        cfg,
        Arc::new(Throttle::new()),
        Arc::new(FailureReporter::new(bus)),
        4,
        Arc::new(SystemTime::now),
    )
    .unwrap()
}

fn spawn_duplex_session(
    rt: &FtpRuntime,
    peer_ip: IpAddr,
    cancel: CancellationToken,
) -> (DuplexStream, tokio::task::JoinHandle<()>) {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let ctx = rt.session_context().unwrap();
    let meta = ConnectionMeta {
        peer_addr: SocketAddr::new(peer_ip, 54321),
        local_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 2121),
    };
    let handle = tokio::spawn(async move {
        serve_session(server, meta, ctx, cancel).await;
    });
    (client, handle)
}

/// Sends an HTTP/1.1 request to an Axum `Router` over `tokio::io::duplex`.
async fn send_router_http(
    app: Router,
    method: &str,
    path: &str,
    body: &[u8],
) -> (StatusCode, Bytes) {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let service = TowerToHyperService::new(app);
    let server_task = tokio::spawn(async move {
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(server_io), service)
            .await;
    });

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
        .await
        .unwrap();
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method(Method::from_bytes(method.as_bytes()).unwrap())
        .uri(path)
        .header("host", "localhost");
    if !body.is_empty() {
        builder = builder.header("content-type", "application/json");
    }
    let req = builder
        .body(Full::new(Bytes::copy_from_slice(body)))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();

    drop(sender);
    let _ = conn_task.await;
    let _ = server_task.await;
    (status, bytes)
}

// ---------------------------------------------------------------------------
// 1. Login: local user, shared user, local-wins shadowing
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ftp_login_local_shared_and_local_wins() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = ConfigStore::open(&tmp.path().join("cfg")).unwrap();
    let local_dir = tmp.path().join("local");
    let shared_dir = tmp.path().join("shared");
    std::fs::create_dir_all(&local_dir).unwrap();
    std::fs::create_dir_all(&shared_dir).unwrap();
    std::fs::write(local_dir.join("who.txt"), b"from-local").unwrap();
    std::fs::write(shared_dir.join("who.txt"), b"from-shared").unwrap();

    let shared = make_shared_store(cfg, None);
    shared
        .save(vec![
            SharedUser {
                name: "bob".to_string(),
                password: "shared-bob-pw".to_string(),
                root: shared_dir.to_string_lossy().into_owned(),
                read_only: false,
                mounts: Vec::new(),
                remark: String::new(),
            },
            SharedUser {
                name: "alice".to_string(),
                password: "shared-alice-pw".to_string(),
                root: shared_dir.to_string_lossy().into_owned(),
                read_only: false,
                mounts: Vec::new(),
                remark: String::new(),
            },
        ])
        .unwrap();

    let settings = Settings {
        enable: true,
        shared_users: true,
        users: vec![LocalUser {
            name: "alice".to_string(),
            password: hash_password("local-alice-pw", 4).unwrap(),
            root: local_dir.to_string_lossy().into_owned(),
            ..LocalUser::default()
        }],
        ..Settings::default()
    };

    let transport = DuplexDataTransport::new();
    let rt = FtpRuntime::with_transport(
        settings,
        shared,
        None,
        None,
        RuntimeTimeouts::default(),
        transport.clone(),
    );
    let cancel = CancellationToken::new();

    // Local alice succeeds with local password and reads local file.
    let (stream, h1) =
        spawn_duplex_session(&rt, IpAddr::V4(Ipv4Addr::LOCALHOST), cancel.child_token());
    let mut cli = TestFtpClient::new(stream);
    assert_eq!(cli.read_reply().await.0, 220);
    assert_eq!(cli.login("alice", "local-alice-pw").await.0, 230);
    let (code, pasv) = cli.cmd("PASV").await;
    assert_eq!(code, 227);
    let (_, port) = parse_pasv_reply(&pasv);
    let mut data = transport.connect_passive(port);
    assert_eq!(cli.cmd("RETR /who.txt").await.0, 150);
    let mut content = Vec::new();
    data.read_to_end(&mut content).await.unwrap();
    assert_eq!(content, b"from-local");
    assert_eq!(cli.read_reply().await.0, 226);
    assert_eq!(cli.cmd("QUIT").await.0, 221);
    h1.await.unwrap();

    // Shared password for alice MUST fail (local shadows shared).
    let (stream, h2) =
        spawn_duplex_session(&rt, IpAddr::V4(Ipv4Addr::LOCALHOST), cancel.child_token());
    let mut cli = TestFtpClient::new(stream);
    assert_eq!(cli.read_reply().await.0, 220);
    assert_eq!(cli.login("alice", "shared-alice-pw").await.0, 530);
    assert_eq!(cli.cmd("QUIT").await.0, 221);
    h2.await.unwrap();

    // Distinct shared user bob succeeds and reads shared file.
    let (stream, h3) =
        spawn_duplex_session(&rt, IpAddr::V4(Ipv4Addr::LOCALHOST), cancel.child_token());
    let mut cli = TestFtpClient::new(stream);
    assert_eq!(cli.read_reply().await.0, 220);
    assert_eq!(cli.login("bob", "shared-bob-pw").await.0, 230);
    let (code, pasv) = cli.cmd("PASV").await;
    assert_eq!(code, 227);
    let (_, port) = parse_pasv_reply(&pasv);
    let mut data = transport.connect_passive(port);
    assert_eq!(cli.cmd("RETR who.txt").await.0, 150);
    let mut content = Vec::new();
    data.read_to_end(&mut content).await.unwrap();
    assert_eq!(content, b"from-shared");
    assert_eq!(cli.read_reply().await.0, 226);
    assert_eq!(cli.cmd("QUIT").await.0, 221);
    h3.await.unwrap();
}

// ---------------------------------------------------------------------------
// 2. Full file lifecycle: LIST / NLST / MLSD / MLST / STOR / APPE / RETR / REST / MKD / CWD / CDUP / RNFR+RNTO / DELE / RMD
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ftp_login_list_upload_download() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = ConfigStore::open(&tmp.path().join("cfg")).unwrap();
    let root_dir = tmp.path().join("root");
    std::fs::create_dir_all(&root_dir).unwrap();

    let shared = make_shared_store(cfg, None);
    let settings = Settings {
        enable: true,
        users: vec![LocalUser {
            name: "u".to_string(),
            password: hash_password("p", 4).unwrap(),
            root: root_dir.to_string_lossy().into_owned(),
            ..LocalUser::default()
        }],
        ..Settings::default()
    };
    let transport = DuplexDataTransport::new();
    let rt = FtpRuntime::with_transport(
        settings,
        shared,
        None,
        None,
        RuntimeTimeouts::default(),
        transport.clone(),
    );

    let (stream, handle) = spawn_duplex_session(
        &rt,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        CancellationToken::new(),
    );
    let mut cli = TestFtpClient::new(stream);
    assert_eq!(cli.read_reply().await.0, 220);

    // FEAT & OPTS before login
    let (code, feat) = cli.cmd("FEAT").await;
    assert_eq!(code, 211);
    assert!(feat.contains("UTF8"));
    assert!(feat.contains("MLSD"));
    assert_eq!(cli.cmd("OPTS UTF8 ON").await.0, 200);

    assert_eq!(cli.login("u", "p").await.0, 230);
    assert_eq!(cli.cmd("SYST").await.0, 215);
    assert_eq!(cli.cmd("TYPE I").await.0, 200);
    let (code, pwd) = cli.cmd("PWD").await;
    assert_eq!(code, 257);
    assert!(pwd.contains("\"/\""));

    // MKD + CWD + PWD
    assert_eq!(cli.cmd("MKD work").await.0, 257);
    assert_eq!(cli.cmd("CWD work").await.0, 250);
    let (_, pwd2) = cli.cmd("PWD").await;
    assert!(pwd2.contains("\"/work\""));

    // STOR upload
    let (_, pasv) = cli.cmd("PASV").await;
    let (_, port) = parse_pasv_reply(&pasv);
    let mut data = transport.connect_passive(port);
    assert_eq!(cli.cmd("STOR hello.txt").await.0, 150);
    data.write_all(b"hello ").await.unwrap();
    data.shutdown().await.unwrap();
    drop(data);
    assert_eq!(cli.read_reply().await.0, 226);

    // APPE append
    let (_, epsv) = cli.cmd("EPSV").await;
    let port = parse_epsv_reply(&epsv);
    let mut data = transport.connect_passive(port);
    assert_eq!(cli.cmd("APPE hello.txt").await.0, 150);
    data.write_all(b"world!").await.unwrap();
    data.shutdown().await.unwrap();
    drop(data);
    assert_eq!(cli.read_reply().await.0, 226);

    // SIZE & MDTM & MLST
    let (code, size_reply) = cli.cmd("SIZE hello.txt").await;
    assert_eq!(code, 213);
    assert!(size_reply.contains("12"));
    assert_eq!(cli.cmd("MDTM hello.txt").await.0, 213);
    let (code, mlst) = cli.cmd("MLST hello.txt").await;
    assert_eq!(code, 250);
    assert!(mlst.contains("type=file;size=12;"));

    // RETR full download
    let (_, pasv) = cli.cmd("PASV").await;
    let (_, port) = parse_pasv_reply(&pasv);
    let mut data = transport.connect_passive(port);
    assert_eq!(cli.cmd("RETR hello.txt").await.0, 150);
    let mut buf = Vec::new();
    data.read_to_end(&mut buf).await.unwrap();
    assert_eq!(buf, b"hello world!");
    assert_eq!(cli.read_reply().await.0, 226);

    // REST 6 + RETR partial download
    assert_eq!(cli.cmd("REST 6").await.0, 350);
    let (_, pasv) = cli.cmd("PASV").await;
    let (_, port) = parse_pasv_reply(&pasv);
    let mut data = transport.connect_passive(port);
    assert_eq!(cli.cmd("RETR hello.txt").await.0, 150);
    let mut partial = Vec::new();
    data.read_to_end(&mut partial).await.unwrap();
    assert_eq!(partial, b"world!");
    assert_eq!(cli.read_reply().await.0, 226);

    // LIST -la, NLST, MLSD
    for (cmd_name, expect) in [
        ("LIST -la", "hello.txt"),
        ("NLST", "hello.txt"),
        ("MLSD", "type=file;"),
    ] {
        let (_, pasv) = cli.cmd("PASV").await;
        let (_, port) = parse_pasv_reply(&pasv);
        let mut data = transport.connect_passive(port);
        assert_eq!(cli.cmd(cmd_name).await.0, 150);
        let mut listing = String::new();
        data.read_to_string(&mut listing).await.unwrap();
        assert!(listing.contains(expect), "{cmd_name} listing: {listing:?}");
        assert_eq!(cli.read_reply().await.0, 226);
    }

    // RNFR + RNTO
    assert_eq!(cli.cmd("RNFR hello.txt").await.0, 350);
    assert_eq!(cli.cmd("RNTO renamed.txt").await.0, 250);
    assert!(root_dir.join("work/renamed.txt").exists());
    assert!(!root_dir.join("work/hello.txt").exists());

    // DELE + CDUP + RMD
    assert_eq!(cli.cmd("DELE renamed.txt").await.0, 250);
    assert_eq!(cli.cmd("CDUP").await.0, 250);
    assert_eq!(cli.cmd("RMD work").await.0, 250);
    assert!(!root_dir.join("work").exists());

    assert_eq!(cli.cmd("NOOP").await.0, 200);
    assert_eq!(cli.cmd("QUIT").await.0, 221);
    handle.await.unwrap();
}

// ---------------------------------------------------------------------------
// 3. Read-only user rejects all write commands
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ftp_readonly_user_rejects_writes() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = ConfigStore::open(&tmp.path().join("cfg")).unwrap();
    let dir = tmp.path().join("ro");
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("readme.txt"), b"readonly").unwrap();

    let shared = make_shared_store(cfg, None);
    let settings = Settings {
        enable: true,
        users: vec![LocalUser {
            name: "ro".to_string(),
            password: hash_password("ro-pw", 4).unwrap(),
            root: dir.to_string_lossy().into_owned(),
            read_only: true,
            ..LocalUser::default()
        }],
        ..Settings::default()
    };
    let transport = DuplexDataTransport::new();
    let rt = FtpRuntime::with_transport(
        settings,
        shared,
        None,
        None,
        RuntimeTimeouts::default(),
        transport.clone(),
    );

    let (stream, handle) = spawn_duplex_session(
        &rt,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        CancellationToken::new(),
    );
    let mut cli = TestFtpClient::new(stream);
    assert_eq!(cli.read_reply().await.0, 220);
    assert_eq!(cli.login("ro", "ro-pw").await.0, 230);

    // RETR works.
    let (_, pasv) = cli.cmd("PASV").await;
    let (_, port) = parse_pasv_reply(&pasv);
    let mut data = transport.connect_passive(port);
    assert_eq!(cli.cmd("RETR readme.txt").await.0, 150);
    let mut body = Vec::new();
    data.read_to_end(&mut body).await.unwrap();
    assert_eq!(body, b"readonly");
    assert_eq!(cli.read_reply().await.0, 226);

    // STOR, APPE, MKD, DELE, RMD, RNFR all rejected with 550.
    let (_, _) = cli.cmd("PASV").await;
    assert_eq!(cli.cmd("STOR new.txt").await.0, 550);
    let (_, _) = cli.cmd("PASV").await;
    assert_eq!(cli.cmd("APPE readme.txt").await.0, 550);
    assert_eq!(cli.cmd("MKD newdir").await.0, 550);
    assert_eq!(cli.cmd("DELE readme.txt").await.0, 550);
    assert_eq!(cli.cmd("RMD sub").await.0, 550);
    assert_eq!(cli.cmd("RNFR readme.txt").await.0, 550);

    assert_eq!(cli.cmd("QUIT").await.0, 221);
    handle.await.unwrap();
}

// ---------------------------------------------------------------------------
// 4. Multi-mount & cross-mount rename blocked
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ftp_multi_mount_and_no_cross_mount_rename() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = ConfigStore::open(&tmp.path().join("cfg")).unwrap();
    let m1 = tmp.path().join("docs");
    let m2 = tmp.path().join("media");
    let m3 = tmp.path().join("archive");
    std::fs::create_dir_all(&m1).unwrap();
    std::fs::create_dir_all(&m2).unwrap();
    std::fs::create_dir_all(&m3).unwrap();
    std::fs::write(m1.join("a.txt"), b"doc-a").unwrap();
    std::fs::write(m3.join("old.txt"), b"archived").unwrap();

    let shared = make_shared_store(cfg, None);
    let settings = Settings {
        enable: true,
        users: vec![LocalUser {
            name: "multi".to_string(),
            password: hash_password("mpw", 4).unwrap(),
            mounts: vec![
                Mount {
                    name: "docs".to_string(),
                    path: m1.clone(),
                    read_only: false,
                },
                Mount {
                    name: "media".to_string(),
                    path: m2.clone(),
                    read_only: false,
                },
                Mount {
                    name: "archive".to_string(),
                    path: m3.clone(),
                    read_only: true,
                },
            ],
            ..LocalUser::default()
        }],
        ..Settings::default()
    };
    let transport = DuplexDataTransport::new();
    let rt = FtpRuntime::with_transport(
        settings,
        shared,
        None,
        None,
        RuntimeTimeouts::default(),
        transport.clone(),
    );

    let (stream, handle) = spawn_duplex_session(
        &rt,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        CancellationToken::new(),
    );
    let mut cli = TestFtpClient::new(stream);
    assert_eq!(cli.read_reply().await.0, 220);
    assert_eq!(cli.login("multi", "mpw").await.0, 230);

    // Virtual root lists all mounts.
    let (_, pasv) = cli.cmd("PASV").await;
    let (_, port) = parse_pasv_reply(&pasv);
    let mut data = transport.connect_passive(port);
    assert_eq!(cli.cmd("NLST").await.0, 150);
    let mut names = String::new();
    data.read_to_string(&mut names).await.unwrap();
    assert!(names.contains("docs"));
    assert!(names.contains("media"));
    assert!(names.contains("archive"));
    assert_eq!(cli.read_reply().await.0, 226);

    // Virtual root and read-only mount reject writes.
    assert_eq!(cli.cmd("MKD /top").await.0, 550);
    assert_eq!(cli.cmd("DELE /archive/old.txt").await.0, 550);

    // Same-mount rename succeeds.
    assert_eq!(cli.cmd("RNFR /docs/a.txt").await.0, 350);
    assert_eq!(cli.cmd("RNTO /docs/b.txt").await.0, 250);
    assert!(m1.join("b.txt").exists());

    // Cross-mount rename between two writable mounts MUST fail!
    assert_eq!(cli.cmd("RNFR /docs/b.txt").await.0, 350);
    let (code, msg) = cli.cmd("RNTO /media/b.txt").await;
    assert_eq!(code, 550);
    assert!(msg.to_lowercase().contains("cross-mount"), "got: {msg}");
    assert!(m1.join("b.txt").exists());
    assert!(!m2.join("b.txt").exists());

    assert_eq!(cli.cmd("QUIT").await.0, 221);
    handle.await.unwrap();
}

// ---------------------------------------------------------------------------
// 5. SITE CHOWN rejected
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ftp_site_chown_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = ConfigStore::open(&tmp.path().join("cfg")).unwrap();
    let dir = tmp.path().join("share");
    std::fs::create_dir_all(&dir).unwrap();

    let shared = make_shared_store(cfg, None);
    let settings = Settings {
        enable: true,
        users: vec![LocalUser {
            name: "u".to_string(),
            password: hash_password("p", 4).unwrap(),
            root: dir.to_string_lossy().into_owned(),
            ..LocalUser::default()
        }],
        ..Settings::default()
    };
    let rt = FtpRuntime::with_transport(
        settings,
        shared,
        None,
        None,
        RuntimeTimeouts::default(),
        DuplexDataTransport::new(),
    );

    let (stream, handle) = spawn_duplex_session(
        &rt,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        CancellationToken::new(),
    );
    let mut cli = TestFtpClient::new(stream);
    assert_eq!(cli.read_reply().await.0, 220);
    assert_eq!(cli.login("u", "p").await.0, 230);

    let (code, _) = cli.cmd("SITE CHOWN root:root file.txt").await;
    assert!(code == 502 || code == 550, "expected 502/550, got {code}");
    let (code2, _) = cli.cmd("site chown 0:0 file.txt").await;
    assert!(code2 == 502 || code2 == 550);

    assert_eq!(cli.cmd("QUIT").await.0, 221);
    handle.await.unwrap();
}

// ---------------------------------------------------------------------------
// 6. Active mode disabled (PORT & EPRT rejected) + active mode enabled
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ftp_active_mode_disabled() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = ConfigStore::open(&tmp.path().join("cfg")).unwrap();
    let dir = tmp.path().join("share");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("active.txt"), b"via-active").unwrap();

    let shared = make_shared_store(cfg, None);
    let settings = Settings {
        enable: true,
        disable_active_mode: true,
        users: vec![LocalUser {
            name: "u".to_string(),
            password: hash_password("p", 4).unwrap(),
            root: dir.to_string_lossy().into_owned(),
            ..LocalUser::default()
        }],
        ..Settings::default()
    };
    let transport = DuplexDataTransport::new();
    let rt = FtpRuntime::with_transport(
        settings.clone(),
        shared,
        None,
        None,
        RuntimeTimeouts::default(),
        transport.clone(),
    );

    let (stream, handle) = spawn_duplex_session(
        &rt,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        CancellationToken::new(),
    );
    let mut cli = TestFtpClient::new(stream);
    assert_eq!(cli.read_reply().await.0, 220);
    assert_eq!(cli.login("u", "p").await.0, 230);

    assert_eq!(cli.cmd("PORT 127,0,0,1,195,80").await.0, 502);
    assert_eq!(cli.cmd("EPRT |1|127.0.0.1|50000|").await.0, 502);
    assert_eq!(cli.cmd("QUIT").await.0, 221);
    handle.await.unwrap();

    // Hot-enable active mode via ArcSwap and verify PORT works + rejects mismatched peer IP.
    let mut enabled_active = settings;
    enabled_active.disable_active_mode = false;
    enabled_active.enable = false; // update snapshot without binding TCP
    rt.apply(enabled_active).await.unwrap();

    let active_data_slot: Arc<Mutex<Option<DuplexStream>>> = Arc::new(Mutex::new(None));
    let slot_clone = Arc::clone(&active_data_slot);
    transport.set_active_handler(Arc::new(move |_target| {
        let (client_end, server_end) = tokio::io::duplex(16 * 1024);
        *slot_clone.lock().unwrap() = Some(client_end);
        Ok(server_end)
    }));

    let (stream, handle) = spawn_duplex_session(
        &rt,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        CancellationToken::new(),
    );
    let mut cli = TestFtpClient::new(stream);
    assert_eq!(cli.read_reply().await.0, 220);
    assert_eq!(cli.login("u", "p").await.0, 230);
    // Bounce attempt to different IP rejected.
    assert_eq!(cli.cmd("PORT 198,51,100,9,195,80").await.0, 501);
    // Matching peer IP succeeds.
    assert_eq!(cli.cmd("PORT 127,0,0,1,195,80").await.0, 200);
    assert_eq!(cli.cmd("RETR active.txt").await.0, 150);
    let mut client_data = loop {
        if let Some(s) = active_data_slot.lock().unwrap().take() {
            break s;
        }
        tokio::task::yield_now().await;
    };
    let mut body = Vec::new();
    client_data.read_to_end(&mut body).await.unwrap();
    assert_eq!(body, b"via-active");
    assert_eq!(cli.read_reply().await.0, 226);
    assert_eq!(cli.cmd("QUIT").await.0, 221);
    handle.await.unwrap();
}

// ---------------------------------------------------------------------------
// 7 & 8. Passive port range respected & publicHost advertised in PASV reply
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ftp_passive_port_range_and_public_host_in_pasv_reply() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = ConfigStore::open(&tmp.path().join("cfg")).unwrap();
    let dir = tmp.path().join("share");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("p.txt"), b"pasv-ok").unwrap();

    let shared = make_shared_store(cfg, None);
    let settings = Settings {
        enable: true,
        passive_start: 52000,
        passive_end: 52010,
        public_host: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))),
        users: vec![LocalUser {
            name: "u".to_string(),
            password: hash_password("p", 4).unwrap(),
            root: dir.to_string_lossy().into_owned(),
            ..LocalUser::default()
        }],
        ..Settings::default()
    };
    let transport = DuplexDataTransport::new();
    let rt = FtpRuntime::with_transport(
        settings,
        shared,
        None,
        None,
        RuntimeTimeouts::default(),
        transport.clone(),
    );

    let (stream, handle) = spawn_duplex_session(
        &rt,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        CancellationToken::new(),
    );
    let mut cli = TestFtpClient::new(stream);
    assert_eq!(cli.read_reply().await.0, 220);
    assert_eq!(cli.login("u", "p").await.0, 230);

    let (code, pasv) = cli.cmd("PASV").await;
    assert_eq!(code, 227);
    let (ip, port) = parse_pasv_reply(&pasv);
    assert_eq!(ip, Ipv4Addr::new(203, 0, 113, 42));
    assert!((52000..=52010).contains(&port), "port {port} out of range");

    let mut data = transport.connect_passive(port);
    assert_eq!(cli.cmd("RETR p.txt").await.0, 150);
    let mut out = Vec::new();
    data.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, b"pasv-ok");
    assert_eq!(cli.read_reply().await.0, 226);

    // EPSV also uses passive range.
    let (code, epsv) = cli.cmd("EPSV").await;
    assert_eq!(code, 229);
    let eport = parse_epsv_reply(&epsv);
    assert!((52000..=52010).contains(&eport));

    assert_eq!(cli.cmd("QUIT").await.0, 221);
    handle.await.unwrap();
}

// ---------------------------------------------------------------------------
// 9. TLS Mode 0 (Optional): both plain and explicit AUTH TLS + PROT P work
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ftp_tls_mode_0_optional_plain_and_explicit_ftps() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = ConfigStore::open(&tmp.path().join("cfg")).unwrap();
    let dir = tmp.path().join("share");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("secret.txt"), b"mode0-data").unwrap();

    let (resolver, connector) = make_test_tls();
    let shared = make_shared_store(cfg, None);
    let settings = Settings {
        enable: true,
        tls_mode: TlsMode::Optional,
        users: vec![LocalUser {
            name: "u".to_string(),
            password: hash_password("p", 4).unwrap(),
            root: dir.to_string_lossy().into_owned(),
            ..LocalUser::default()
        }],
        ..Settings::default()
    };
    let transport = DuplexDataTransport::new();
    let rt = FtpRuntime::with_transport(
        settings,
        shared,
        Some(resolver),
        None,
        RuntimeTimeouts::default(),
        transport.clone(),
    );

    // Plain session works in Mode 0.
    let (stream, h1) = spawn_duplex_session(
        &rt,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        CancellationToken::new(),
    );
    let mut cli = TestFtpClient::new(stream);
    assert_eq!(cli.read_reply().await.0, 220);
    assert_eq!(cli.login("u", "p").await.0, 230);
    assert_eq!(cli.cmd("QUIT").await.0, 221);
    h1.await.unwrap();

    // Explicit AUTH TLS + PBSZ 0 + PROT P works in Mode 0.
    let (stream, h2) = spawn_duplex_session(
        &rt,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        CancellationToken::new(),
    );
    let mut cli = TestFtpClient::new(stream);
    assert_eq!(cli.read_reply().await.0, 220);
    assert_eq!(cli.cmd("AUTH TLS").await.0, 234);
    let tls_ctrl = connector
        .connect(ServerName::try_from("localhost").unwrap(), cli.into_inner())
        .await
        .unwrap();
    let mut tls_cli = TestFtpClient::new(tls_ctrl);
    assert_eq!(tls_cli.cmd("PBSZ 0").await.0, 200);
    assert_eq!(tls_cli.cmd("PROT P").await.0, 200);
    assert_eq!(tls_cli.login("u", "p").await.0, 230);

    let (_, pasv) = tls_cli.cmd("PASV").await;
    let (_, port) = parse_pasv_reply(&pasv);
    let raw_data = transport.connect_passive(port);
    assert_eq!(tls_cli.cmd("RETR secret.txt").await.0, 150);
    let mut tls_data = connector
        .connect(ServerName::try_from("localhost").unwrap(), raw_data)
        .await
        .unwrap();
    let mut buf = Vec::new();
    tls_data.read_to_end(&mut buf).await.unwrap();
    assert_eq!(buf, b"mode0-data");
    assert_eq!(tls_cli.read_reply().await.0, 226);
    assert_eq!(tls_cli.cmd("QUIT").await.0, 221);
    h2.await.unwrap();
}

// ---------------------------------------------------------------------------
// 10. TLS Mode 1 (MandatoryExplicit): plaintext USER rejected; AUTH TLS + PROT P works
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ftp_explicit_ftps_auth_tls() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = ConfigStore::open(&tmp.path().join("cfg")).unwrap();
    let dir = tmp.path().join("share");
    std::fs::create_dir_all(&dir).unwrap();

    let (resolver, connector) = make_test_tls();
    let shared = make_shared_store(cfg, None);
    let settings = Settings {
        enable: true,
        tls_mode: TlsMode::MandatoryExplicit,
        users: vec![LocalUser {
            name: "u".to_string(),
            password: hash_password("p", 4).unwrap(),
            root: dir.to_string_lossy().into_owned(),
            ..LocalUser::default()
        }],
        ..Settings::default()
    };
    let transport = DuplexDataTransport::new();
    let rt = FtpRuntime::with_transport(
        settings,
        shared,
        Some(resolver),
        None,
        RuntimeTimeouts::default(),
        transport.clone(),
    );

    let (stream, handle) = spawn_duplex_session(
        &rt,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        CancellationToken::new(),
    );
    let mut cli = TestFtpClient::new(stream);
    assert_eq!(cli.read_reply().await.0, 220);

    // Plaintext USER MUST be rejected before AUTH TLS in Mode 1.
    assert_eq!(cli.cmd("USER u").await.0, 530);
    // FEAT is allowed and advertises AUTH TLS.
    let (code, feat) = cli.cmd("FEAT").await;
    assert_eq!(code, 211);
    assert!(feat.contains("AUTH TLS"));

    // Upgrade via AUTH TLS.
    assert_eq!(cli.cmd("AUTH TLS").await.0, 234);
    let tls_ctrl = connector
        .connect(ServerName::try_from("localhost").unwrap(), cli.into_inner())
        .await
        .unwrap();
    let mut tls_cli = TestFtpClient::new(tls_ctrl);

    assert_eq!(tls_cli.cmd("PBSZ 0").await.0, 200);
    assert_eq!(tls_cli.cmd("PROT P").await.0, 200);
    assert_eq!(tls_cli.login("u", "p").await.0, 230);

    // Encrypted upload over PROT P data channel.
    let (_, pasv) = tls_cli.cmd("PASV").await;
    let (_, port) = parse_pasv_reply(&pasv);
    let raw_data = transport.connect_passive(port);
    assert_eq!(tls_cli.cmd("STOR enc.txt").await.0, 150);
    let mut tls_data = connector
        .connect(ServerName::try_from("localhost").unwrap(), raw_data)
        .await
        .unwrap();
    tls_data.write_all(b"encrypted-upload").await.unwrap();
    tls_data.shutdown().await.unwrap();
    let (code, msg) = tls_cli.read_reply().await;
    assert_eq!(code, 226, "expected 226 after TLS STOR, got {code}: {msg}");
    drop(tls_data);
    assert_eq!(
        std::fs::read(dir.join("enc.txt")).unwrap(),
        b"encrypted-upload"
    );

    assert_eq!(tls_cli.cmd("QUIT").await.0, 221);
    handle.await.unwrap();
}

// ---------------------------------------------------------------------------
// 11. TLS Mode 2 (Implicit FTPS): TLS handshake immediately on connect
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ftp_implicit_ftps_handshake_on_connect() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = ConfigStore::open(&tmp.path().join("cfg")).unwrap();
    let dir = tmp.path().join("share");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("imp.txt"), b"implicit-tls").unwrap();

    let (resolver, connector) = make_test_tls();
    let shared = make_shared_store(cfg, None);
    let settings = Settings {
        enable: true,
        tls_mode: TlsMode::Implicit,
        users: vec![LocalUser {
            name: "u".to_string(),
            password: hash_password("p", 4).unwrap(),
            root: dir.to_string_lossy().into_owned(),
            ..LocalUser::default()
        }],
        ..Settings::default()
    };
    let transport = DuplexDataTransport::new();
    let rt = FtpRuntime::with_transport(
        settings,
        shared,
        Some(resolver),
        None,
        RuntimeTimeouts::default(),
        transport.clone(),
    );

    let (stream, handle) = spawn_duplex_session(
        &rt,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        CancellationToken::new(),
    );
    // Immediate TLS handshake BEFORE reading 220 banner.
    let tls_ctrl = connector
        .connect(ServerName::try_from("localhost").unwrap(), stream)
        .await
        .unwrap();
    let mut tls_cli = TestFtpClient::new(tls_ctrl);
    assert_eq!(tls_cli.read_reply().await.0, 220);
    // AUTH TLS when already TLS -> 503.
    assert_eq!(tls_cli.cmd("AUTH TLS").await.0, 503);
    assert_eq!(tls_cli.cmd("PBSZ 0").await.0, 200);
    assert_eq!(tls_cli.cmd("PROT P").await.0, 200);
    assert_eq!(tls_cli.login("u", "p").await.0, 230);

    let (_, pasv) = tls_cli.cmd("PASV").await;
    let (_, port) = parse_pasv_reply(&pasv);
    let raw_data = transport.connect_passive(port);
    assert_eq!(tls_cli.cmd("RETR imp.txt").await.0, 150);
    let mut tls_data = connector
        .connect(ServerName::try_from("localhost").unwrap(), raw_data)
        .await
        .unwrap();
    let mut out = Vec::new();
    tls_data.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, b"implicit-tls");
    assert_eq!(tls_cli.read_reply().await.0, 226);

    assert_eq!(tls_cli.cmd("QUIT").await.0, 221);
    handle.await.unwrap();
    assert_eq!(rt.status().control_tls_handshake_failures, 0);

    let (stream, handle) = spawn_duplex_session(
        &rt,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        CancellationToken::new(),
    );
    drop(stream);
    handle.await.unwrap();
    let status = rt.status();
    assert_eq!(status.control_tls_handshake_failures, 1);
    assert_eq!(status.control_tls_handshake_timeouts, 0);
}

// ---------------------------------------------------------------------------
// 12. Login throttling (10 failures, IPv6 /64) + `fileauth.failed` event
// ---------------------------------------------------------------------------

#[tokio::test]
async fn auth_throttled_after_10_failures_and_emits_event() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = ConfigStore::open(&tmp.path().join("cfg")).unwrap();
    let dir = tmp.path().join("share");
    std::fs::create_dir_all(&dir).unwrap();

    let bus = EventBus::default();
    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel(16);
    let _sub = bus
        .subscribe(move |ev| {
            let tx = ev_tx.clone();
            async move {
                let _ = tx.send(ev).await;
            }
        })
        .unwrap();

    let shared = make_shared_store(cfg, Some(bus));
    let settings = Settings {
        enable: true,
        users: vec![LocalUser {
            name: "u".to_string(),
            password: hash_password("correct-pw", 4).unwrap(),
            root: dir.to_string_lossy().into_owned(),
            ..LocalUser::default()
        }],
        ..Settings::default()
    };
    let rt = FtpRuntime::with_transport(
        settings,
        shared,
        None,
        None,
        RuntimeTimeouts::default(),
        DuplexDataTransport::new(),
    );

    // Alternate across two IPv6 addresses in the same /64 prefix.
    let v6_a: IpAddr = IpAddr::V6("2001:db8:cafe:1234::1".parse::<Ipv6Addr>().unwrap());
    let v6_b: IpAddr = IpAddr::V6("2001:db8:cafe:1234::ff".parse::<Ipv6Addr>().unwrap());

    let (stream, handle) = spawn_duplex_session(&rt, v6_a, CancellationToken::new());
    let mut cli = TestFtpClient::new(stream);
    assert_eq!(cli.read_reply().await.0, 220);
    assert_eq!(cli.login("u", "").await.0, 530);
    assert_eq!(cli.cmd("QUIT").await.0, 221);
    handle.await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), ev_rx.recv())
            .await
            .is_err()
    );

    for i in 0..9 {
        let peer = if i % 2 == 0 { v6_a } else { v6_b };
        let (stream, handle) = spawn_duplex_session(&rt, peer, CancellationToken::new());
        let mut cli = TestFtpClient::new(stream);
        assert_eq!(cli.read_reply().await.0, 220);
        assert_eq!(cli.login("u", "wrong-pw").await.0, 530);
        assert_eq!(cli.cmd("QUIT").await.0, 221);
        handle.await.unwrap();
    }

    // 11th attempt from same /64 MUST be rejected even with the CORRECT password.
    let (stream, handle) = spawn_duplex_session(&rt, v6_b, CancellationToken::new());
    let mut cli = TestFtpClient::new(stream);
    assert_eq!(cli.read_reply().await.0, 220);
    let (code, msg) = cli.login("u", "correct-pw").await;
    assert_eq!(code, 530);
    assert!(msg.to_lowercase().contains("too many"), "got: {msg}");
    assert_eq!(cli.cmd("QUIT").await.0, 221);
    handle.await.unwrap();

    // `fileauth.failed` event emitted once (5s cooldown suppresses duplicates).
    let event = tokio::time::timeout(Duration::from_secs(2), ev_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(event.kind, Kind::FileAuthFailed);
    assert_eq!(event.module, "ftp");
    assert!(
        ev_rx.try_recv().is_err(),
        "5s cooldown should coalesce failures"
    );
}

// ---------------------------------------------------------------------------
// 13. Symlink escaping root blocked; intra-root symlink allowed
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[tokio::test]
async fn ftp_symlink_outside_not_followed() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let cfg = ConfigStore::open(&tmp.path().join("cfg")).unwrap();
    let root = tmp.path().join("root");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("secret.txt"), b"top-secret").unwrap();
    std::fs::write(root.join("inside.txt"), b"safe-inside").unwrap();

    symlink(outside.join("secret.txt"), root.join("escape.txt")).unwrap();
    symlink(&outside, root.join("escape_dir")).unwrap();
    symlink(root.join("inside.txt"), root.join("ok_link.txt")).unwrap();

    let shared = make_shared_store(cfg, None);
    let settings = Settings {
        enable: true,
        users: vec![LocalUser {
            name: "u".to_string(),
            password: hash_password("p", 4).unwrap(),
            root: root.to_string_lossy().into_owned(),
            ..LocalUser::default()
        }],
        ..Settings::default()
    };
    let transport = DuplexDataTransport::new();
    let rt = FtpRuntime::with_transport(
        settings,
        shared,
        None,
        None,
        RuntimeTimeouts::default(),
        transport.clone(),
    );

    let (stream, handle) = spawn_duplex_session(
        &rt,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        CancellationToken::new(),
    );
    let mut cli = TestFtpClient::new(stream);
    assert_eq!(cli.read_reply().await.0, 220);
    assert_eq!(cli.login("u", "p").await.0, 230);

    // LIST hides escaping symlinks while keeping intra-root symlink.
    let (_, pasv) = cli.cmd("PASV").await;
    let (_, port) = parse_pasv_reply(&pasv);
    let mut data = transport.connect_passive(port);
    assert_eq!(cli.cmd("LIST").await.0, 150);
    let mut listing = String::new();
    data.read_to_string(&mut listing).await.unwrap();
    assert!(!listing.contains("escape.txt"), "listing: {listing}");
    assert!(!listing.contains("escape_dir"), "listing: {listing}");
    assert!(listing.contains("ok_link.txt"), "listing: {listing}");
    assert_eq!(cli.read_reply().await.0, 226);

    // Escaping symlinks blocked on RETR, STOR, CWD, DELE, RNFR.
    let (_, _) = cli.cmd("PASV").await;
    assert_eq!(cli.cmd("RETR escape.txt").await.0, 550);
    let (_, _) = cli.cmd("PASV").await;
    assert_eq!(cli.cmd("STOR escape.txt").await.0, 550);
    assert_eq!(cli.cmd("CWD escape_dir").await.0, 550);
    assert_eq!(cli.cmd("DELE escape.txt").await.0, 550);
    assert_eq!(cli.cmd("RNFR escape.txt").await.0, 550);
    assert!(outside.join("secret.txt").exists());

    // Intra-root symlink still works!
    let (_, pasv) = cli.cmd("PASV").await;
    let (_, port) = parse_pasv_reply(&pasv);
    let mut data = transport.connect_passive(port);
    assert_eq!(cli.cmd("RETR ok_link.txt").await.0, 150);
    let mut body = Vec::new();
    data.read_to_end(&mut body).await.unwrap();
    assert_eq!(body, b"safe-inside");
    assert_eq!(cli.read_reply().await.0, 226);

    assert_eq!(cli.cmd("QUIT").await.0, 221);
    handle.await.unwrap();
}

// ---------------------------------------------------------------------------
// 14. Protected config dir blocked as root & hidden inside shared parent
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ftp_protected_config_dir_blocked_and_hidden() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let cfg = ConfigStore::open(&cfg_dir).unwrap();
    fsperm::protect(&cfg_dir);
    std::fs::write(cfg_dir.join("ferrumgate.json"), b"{}").unwrap();
    std::fs::write(tmp.path().join("public.txt"), b"ok").unwrap();

    let shared = make_shared_store(cfg, None);
    let settings = Settings {
        enable: true,
        users: vec![
            LocalUser {
                name: "bad".to_string(),
                password: hash_password("p", 4).unwrap(),
                root: cfg_dir.to_string_lossy().into_owned(),
                ..LocalUser::default()
            },
            LocalUser {
                name: "parent".to_string(),
                password: hash_password("p", 4).unwrap(),
                root: tmp.path().to_string_lossy().into_owned(),
                ..LocalUser::default()
            },
        ],
        ..Settings::default()
    };
    let transport = DuplexDataTransport::new();
    let rt = FtpRuntime::with_transport(
        settings,
        shared,
        None,
        None,
        RuntimeTimeouts::default(),
        transport.clone(),
    );

    // User rooted inside protected config dir is denied login.
    let (stream, h1) = spawn_duplex_session(
        &rt,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        CancellationToken::new(),
    );
    let mut cli = TestFtpClient::new(stream);
    assert_eq!(cli.read_reply().await.0, 220);
    assert_eq!(cli.login("bad", "p").await.0, 530);
    assert_eq!(cli.cmd("QUIT").await.0, 221);
    h1.await.unwrap();

    // User rooted in parent dir does NOT see `cfg` and cannot access it.
    let (stream, h2) = spawn_duplex_session(
        &rt,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        CancellationToken::new(),
    );
    let mut cli = TestFtpClient::new(stream);
    assert_eq!(cli.read_reply().await.0, 220);
    assert_eq!(cli.login("parent", "p").await.0, 230);

    let (_, pasv) = cli.cmd("PASV").await;
    let (_, port) = parse_pasv_reply(&pasv);
    let mut data = transport.connect_passive(port);
    assert_eq!(cli.cmd("NLST").await.0, 150);
    let mut listing = String::new();
    data.read_to_string(&mut listing).await.unwrap();
    assert!(listing.contains("public.txt"));
    assert!(
        !listing.contains("cfg"),
        "protected config dir leaked: {listing}"
    );
    assert_eq!(cli.read_reply().await.0, 226);

    assert_eq!(cli.cmd("CWD cfg").await.0, 550);
    let (_, _) = cli.cmd("PASV").await;
    assert_eq!(cli.cmd("RETR cfg/ferrumgate.json").await.0, 550);

    assert_eq!(cli.cmd("QUIT").await.0, 221);
    h2.await.unwrap();
}

// ---------------------------------------------------------------------------
// 15. Shared user password change disconnects ONLY that user without restarting
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ftp_shared_user_password_change_disconnects_only_that_user() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = ConfigStore::open(&tmp.path().join("cfg")).unwrap();
    let dir = tmp.path().join("shared");
    std::fs::create_dir_all(&dir).unwrap();

    let shared = make_shared_store(cfg, None);
    let initial_users = vec![
        SharedUser {
            name: "alice".to_string(),
            password: hash_password("alice-old", 4).unwrap(),
            root: dir.to_string_lossy().into_owned(),
            read_only: false,
            mounts: Vec::new(),
            remark: String::new(),
        },
        SharedUser {
            name: "bob".to_string(),
            password: hash_password("bob-pw", 4).unwrap(),
            root: dir.to_string_lossy().into_owned(),
            read_only: false,
            mounts: Vec::new(),
            remark: String::new(),
        },
    ];
    shared.save(initial_users.clone()).unwrap();

    let settings = Settings {
        enable: true,
        shared_users: true,
        ..Settings::default()
    };
    let rt = FtpRuntime::with_transport(
        settings,
        Arc::clone(&shared),
        None,
        None,
        RuntimeTimeouts::default(),
        DuplexDataTransport::new(),
    );

    let root_cancel = CancellationToken::new();
    let (s_alice, h_alice) = spawn_duplex_session(
        &rt,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        root_cancel.child_token(),
    );
    let (s_bob, h_bob) = spawn_duplex_session(
        &rt,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        root_cancel.child_token(),
    );

    let mut cli_alice = TestFtpClient::new(s_alice);
    let mut cli_bob = TestFtpClient::new(s_bob);
    assert_eq!(cli_alice.read_reply().await.0, 220);
    assert_eq!(cli_bob.read_reply().await.0, 220);
    assert_eq!(cli_alice.login("alice", "alice-old").await.0, 230);
    assert_eq!(cli_bob.login("bob", "bob-pw").await.0, 230);

    assert_eq!(rt.sessions().user_session_count("alice"), 1);
    assert_eq!(rt.sessions().user_session_count("bob"), 1);

    // Change ONLY alice's password -> must NOT restart, must disconnect ONLY alice.
    let mut updated_users = initial_users.clone();
    updated_users[0].password = hash_password("alice-new", 4).unwrap();
    shared.save(updated_users.clone()).unwrap();

    let action = rt
        .on_shared_users_changed(&initial_users, &updated_users)
        .await
        .unwrap();
    assert_eq!(
        action,
        SharedUsersAction::DisconnectedUsers(vec!["alice".to_string()])
    );

    // Alice receives 421 and her session task exits cleanly.
    let alice_bye = cli_alice.try_read_reply().await;
    assert_eq!(alice_bye.map(|(c, _)| c), Some(421));
    h_alice.await.unwrap();
    assert_eq!(rt.sessions().user_session_count("alice"), 0);

    // Bob's session is completely unaffected and still works!
    assert_eq!(rt.sessions().user_session_count("bob"), 1);
    assert_eq!(cli_bob.cmd("NOOP").await.0, 200);
    assert_eq!(cli_bob.cmd("PWD").await.0, 257);
    assert_eq!(cli_bob.cmd("QUIT").await.0, 221);
    h_bob.await.unwrap();
}

// ---------------------------------------------------------------------------
// 16. Idle timeout (900s default + live idle disconnect via RuntimeTimeouts)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ftp_idle_timeout_900s() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = ConfigStore::open(&tmp.path().join("cfg")).unwrap();
    let dir = tmp.path().join("share");
    std::fs::create_dir_all(&dir).unwrap();

    let shared = make_shared_store(cfg, None);
    let settings = Settings {
        enable: true,
        idle_timeout: 0, // falls back to 900s default
        users: vec![LocalUser {
            name: "u".to_string(),
            password: hash_password("p", 4).unwrap(),
            root: dir.to_string_lossy().into_owned(),
            ..LocalUser::default()
        }],
        ..Settings::default()
    };
    assert_eq!(settings.effective_idle_timeout(), Duration::from_secs(900));
    assert_eq!(
        RuntimeTimeouts::default().idle(&settings),
        Duration::from_secs(900)
    );

    let timeouts = RuntimeTimeouts {
        idle_override: Some(Duration::from_millis(80)),
        connection_override: None,
    };
    let rt = FtpRuntime::with_transport(
        settings,
        shared,
        None,
        None,
        timeouts,
        DuplexDataTransport::new(),
    );
    let (stream, handle) = spawn_duplex_session(
        &rt,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        CancellationToken::new(),
    );
    let mut cli = TestFtpClient::new(stream);
    assert_eq!(cli.read_reply().await.0, 220);
    assert_eq!(cli.login("u", "p").await.0, 230);

    // Sitting idle past idle_timeout triggers 421 idle disconnect.
    let bye = tokio::time::timeout(Duration::from_secs(2), cli.try_read_reply())
        .await
        .expect("idle disconnect did not fire in time");
    assert_eq!(bye.map(|(c, _)| c), Some(421));
    handle.await.unwrap();
}

// ---------------------------------------------------------------------------
// 17. Data connection timeout (30s default + live data accept timeout)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ftp_data_connection_timeout_30s() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = ConfigStore::open(&tmp.path().join("cfg")).unwrap();
    let dir = tmp.path().join("share");
    std::fs::create_dir_all(&dir).unwrap();

    let shared = make_shared_store(cfg, None);
    let settings = Settings {
        enable: true,
        connection_timeout: 0, // falls back to 30s default
        users: vec![LocalUser {
            name: "u".to_string(),
            password: hash_password("p", 4).unwrap(),
            root: dir.to_string_lossy().into_owned(),
            ..LocalUser::default()
        }],
        ..Settings::default()
    };
    assert_eq!(
        settings.effective_connection_timeout(),
        Duration::from_secs(30)
    );
    assert_eq!(
        RuntimeTimeouts::default().connection(&settings),
        Duration::from_secs(30)
    );

    let timeouts = RuntimeTimeouts {
        idle_override: None,
        connection_override: Some(Duration::from_millis(80)),
    };
    let rt = FtpRuntime::with_transport(
        settings,
        shared,
        None,
        None,
        timeouts,
        DuplexDataTransport::new(),
    );
    let (stream, handle) = spawn_duplex_session(
        &rt,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        CancellationToken::new(),
    );
    let mut cli = TestFtpClient::new(stream);
    assert_eq!(cli.read_reply().await.0, 220);
    assert_eq!(cli.login("u", "p").await.0, 230);

    let (code, _) = cli.cmd("PASV").await;
    assert_eq!(code, 227);
    // Issue LIST without ever connecting to the passive data port.
    assert_eq!(cli.cmd("LIST").await.0, 150);

    let (code, msg) = tokio::time::timeout(Duration::from_secs(2), cli.read_reply())
        .await
        .expect("data connection timeout did not fire in time");
    assert_eq!(code, 425, "expected 425 data timeout, got {code}: {msg}");

    assert_eq!(cli.cmd("QUIT").await.0, 221);
    handle.await.unwrap();
}

#[tokio::test]
async fn ftp_established_data_idle_timeout_releases_the_channel() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(&tmp.path().join("cfg")).unwrap();
    let share = tmp.path().join("share");
    std::fs::create_dir(&share).unwrap();
    std::fs::write(share.join("source.txt"), b"test data").unwrap();
    let transport = DuplexDataTransport::new();
    let rt = FtpRuntime::with_transport(
        Settings {
            enable: true,
            users: vec![LocalUser {
                name: "u".into(),
                password: hash_password("p", 4).unwrap(),
                root: share.to_string_lossy().into_owned(),
                ..LocalUser::default()
            }],
            ..Settings::default()
        },
        make_shared_store(store, None),
        None,
        None,
        RuntimeTimeouts {
            idle_override: Some(Duration::from_millis(300)),
            connection_override: None,
        },
        transport.clone(),
    );
    let cancel = CancellationToken::new();
    let (stream, session) =
        spawn_duplex_session(&rt, IpAddr::V4(Ipv4Addr::LOCALHOST), cancel.clone());
    let mut cli = TestFtpClient::new(stream);
    assert_eq!(cli.read_reply().await.0, 220);
    assert_eq!(cli.login("u", "p").await.0, 230);

    // One byte fits in the pipe, then a non-reading peer stalls the server.
    for (previous_timeouts, command) in ["LIST", "RETR source.txt", "STOR stalled.txt"]
        .into_iter()
        .enumerate()
    {
        let (code, passive) = cli.cmd("EPSV").await;
        assert_eq!(code, 229);
        let mut data = transport.connect_passive_with_capacity(parse_epsv_reply(&passive), 1);
        assert_eq!(cli.cmd(command).await.0, 150);
        let (code, message) = tokio::time::timeout(Duration::from_secs(3), cli.read_reply())
            .await
            .expect("established data channel was not released");
        assert_eq!(code, 426, "{command}: {message}");
        let status = rt.status();
        assert_eq!(status.active_data_transfers, 0);
        assert_eq!(status.data_idle_timeouts, previous_timeouts as u64 + 1);
        let mut tail = Vec::new();
        data.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail.len(), usize::from(!command.starts_with("STOR")));
        assert_eq!(cli.cmd("NOOP").await.0, 200);
    }

    let (code, passive) = cli.cmd("EPSV").await;
    assert_eq!(code, 229);
    let mut data = transport.connect_passive_with_capacity(parse_epsv_reply(&passive), 1);
    assert_eq!(cli.cmd("RETR source.txt").await.0, 150);
    let mut downloaded = Vec::new();
    data.read_to_end(&mut downloaded).await.unwrap();
    assert_eq!(downloaded, b"test data");
    assert_eq!(cli.read_reply().await.0, 226);
    assert_eq!(rt.status().active_data_transfers, 0);
    assert_eq!(rt.status().data_idle_timeouts, 3);

    let (code, passive) = cli.cmd("EPSV").await;
    assert_eq!(code, 229);
    let mut data = transport.connect_passive_with_capacity(parse_epsv_reply(&passive), 1);
    assert_eq!(cli.cmd("RETR source.txt").await.0, 150);
    assert_eq!(data.read_u8().await.unwrap(), b't');
    assert_eq!(rt.status().active_data_transfers, 1);
    cancel.cancel();
    let (code, _) = tokio::time::timeout(Duration::from_secs(3), cli.read_reply())
        .await
        .expect("session cancellation did not interrupt the stalled transfer");
    assert_eq!(code, 421);
    session.await.unwrap();
    assert_eq!(rt.status().active_data_transfers, 0);
    assert_eq!(rt.status().data_idle_timeouts, 3);
}

// ---------------------------------------------------------------------------
// 18. Overlong command line rejected (memory DoS protection)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ftp_overlong_command_line_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = ConfigStore::open(&tmp.path().join("cfg")).unwrap();
    let shared = make_shared_store(cfg, None);
    let rt = FtpRuntime::with_transport(
        Settings::default(),
        shared,
        None,
        None,
        RuntimeTimeouts::default(),
        DuplexDataTransport::new(),
    );

    let (stream, handle) = spawn_duplex_session(
        &rt,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        CancellationToken::new(),
    );
    let mut cli = TestFtpClient::new(stream);
    assert_eq!(cli.read_reply().await.0, 220);

    let huge = "A".repeat(limits::MAX_COMMAND_LINE_BYTES + 128);
    let (code, _) = cli.cmd(&huge).await;
    assert_eq!(code, 500);
    handle.await.unwrap();
}

// ---------------------------------------------------------------------------
// 19. Management routes, secret masking, OpenPorts, and FileUsers usage hook
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ftp_management_routes_and_secrets() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = ConfigStore::open(&tmp.path().join("cfg")).unwrap();
    let share = tmp.path().join("share");
    std::fs::create_dir_all(&share).unwrap();

    let open_ports = OpenPorts::new();
    let shared = make_shared_store(Arc::clone(&cfg), None);
    shared
        .save(vec![SharedUser {
            name: "suser".to_string(),
            password: "shared-pw".to_string(),
            root: share.to_string_lossy().into_owned(),
            read_only: false,
            mounts: Vec::new(),
            remark: String::new(),
        }])
        .unwrap();

    let mut deps = Deps::new(Arc::clone(&shared));
    deps.open_ports = Some(Arc::clone(&open_ports));
    deps.bcrypt_cost = 4;

    let module = Module::new(cfg, deps).unwrap();
    let app = module.mount(Router::new());

    // Initial GET /api/ftp/settings returns defaults.
    let (status, body) = send_router_http(app.clone(), "GET", "/api/ftp/settings", b"").await;
    assert_eq!(status, StatusCode::OK);
    let init: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(init["port"], 2121);
    assert_eq!(init["idleTimeout"], 900);
    assert_eq!(init["connectionTimeout"], 30);
    assert_eq!(init["status"]["running"], false);

    // Invalid passive range rejected with 400.
    let bad_range = serde_json::json!({
        "enable": false,
        "port": 2121,
        "passiveStart": 52010,
        "passiveEnd": 52000
    })
    .to_string();
    let (status, _) = send_router_http(
        app.clone(),
        "PUT",
        "/api/ftp/settings",
        bad_range.as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Enabling tlsMode=1 without cert resolver rejected with 400.
    let no_cert = serde_json::json!({
        "enable": true,
        "port": 2121,
        "tlsMode": 1,
        "sharedUsers": true
    })
    .to_string();
    let (status, _) =
        send_router_http(app.clone(), "PUT", "/api/ftp/settings", no_cert.as_bytes()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Pick a free loopback port and enable FTP with local + shared users and passive range.
    let ctrl_port = pick_free_port();
    let valid_cfg = serde_json::json!({
        "enable": true,
        "listenIp": "127.0.0.1",
        "port": ctrl_port,
        "passiveStart": 53000,
        "passiveEnd": 53003,
        "publicHost": "198.51.100.7",
        "tlsMode": 0,
        "idleTimeout": 0,
        "connectionTimeout": 0,
        "disableActiveMode": true,
        "sharedUsers": true,
        "users": [{
            "name": "localu",
            "password": "my-secret-password",
            "root": share.to_string_lossy(),
            "readOnly": false
        }]
    })
    .to_string();
    let (status, _) = send_router_http(
        app.clone(),
        "PUT",
        "/api/ftp/settings",
        valid_cfg.as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // OpenPorts has both control port and passive port range registered.
    assert!(open_ports.is_open(Proto::Tcp, ctrl_port));
    for p in 53000..=53003 {
        assert!(open_ports.is_open(Proto::Tcp, p));
    }

    // FileUsersStore reports `ServiceKind::Ftp` using shared user `suser`.
    assert_eq!(shared.services("suser"), vec![ServiceKind::Ftp]);

    // GET /api/ftp/settings masks password and normalizes timeouts to 900/30.
    let (status, body) = send_router_http(app.clone(), "GET", "/api/ftp/settings", b"").await;
    assert_eq!(status, StatusCode::OK);
    let masked: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(masked["users"][0]["password"], PASSWORD_MASK);
    assert_eq!(masked["idleTimeout"], 900);
    assert_eq!(masked["connectionTimeout"], 30);
    assert_eq!(masked["status"]["running"], true);

    // GET /api/ftp/settings/secrets returns stored bcrypt hash.
    let (status, body) =
        send_router_http(app.clone(), "GET", "/api/ftp/settings/secrets", b"").await;
    assert_eq!(status, StatusCode::OK);
    let sec: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(sec["users"][0]["name"], "localu");
    assert_eq!(sec["users"][0]["hashed"], true);
    let original_hash = sec["users"][0]["password"].as_str().unwrap().to_string();
    assert_ne!(original_hash, PASSWORD_MASK);

    // Re-submitting with masked password preserves existing hash!
    let resubmit = serde_json::json!({
        "enable": true,
        "listenIp": "127.0.0.1",
        "port": ctrl_port,
        "passiveStart": 53000,
        "passiveEnd": 53003,
        "publicHost": "198.51.100.7",
        "tlsMode": 0,
        "idleTimeout": 900,
        "connectionTimeout": 30,
        "disableActiveMode": true,
        "sharedUsers": true,
        "users": [{
            "name": "localu",
            "password": PASSWORD_MASK,
            "root": share.to_string_lossy(),
            "readOnly": false
        }]
    })
    .to_string();
    let (status, _) =
        send_router_http(app.clone(), "PUT", "/api/ftp/settings", resubmit.as_bytes()).await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = send_router_http(app.clone(), "GET", "/api/ftp/settings/secrets", b"").await;
    let sec2: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(sec2["users"][0]["password"], original_hash);

    // GET /api/ftp/status and POST /api/ftp/restart succeed.
    let (status, body) = send_router_http(app.clone(), "GET", "/api/ftp/status", b"").await;
    assert_eq!(status, StatusCode::OK);
    let st: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(st["running"], true);

    let (status, _) = send_router_http(app.clone(), "POST", "/api/ftp/restart", b"").await;
    assert_eq!(status, StatusCode::OK);

    // Stopping runtime clears OpenPorts.
    module.runtime().stop().await;
    assert!(!open_ports.is_open(Proto::Tcp, ctrl_port));
    assert!(!open_ports.is_open(Proto::Tcp, 53000));
}

// ---------------------------------------------------------------------------
// 20. Real loopback TCP listener smoke test (gracefully handles sandbox EPERM)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ftp_loopback_tcp_smoke() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = ConfigStore::open(&tmp.path().join("cfg")).unwrap();
    let dir = tmp.path().join("share");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("hello.txt"), b"real-tcp").unwrap();

    let open_ports = OpenPorts::new();
    let shared = make_shared_store(cfg, None);
    let settings = Settings {
        enable: true,
        listen_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        port: 0,
        users: vec![LocalUser {
            name: "tcpuser".to_string(),
            password: hash_password("tcppw", 4).unwrap(),
            root: dir.to_string_lossy().into_owned(),
            ..LocalUser::default()
        }],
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
    let addr = rt.bound_addr().expect("bound addr");
    assert!(open_ports.is_open(Proto::Tcp, addr.port()));

    match TcpStream::connect(addr).await {
        Ok(stream) => {
            let mut cli = TestFtpClient::new(stream);
            assert_eq!(cli.read_reply().await.0, 220);
            assert_eq!(cli.login("tcpuser", "tcppw").await.0, 230);
            let (code, pasv) = cli.cmd("PASV").await;
            assert_eq!(code, 227);
            let (ip, port) = parse_pasv_reply(&pasv);
            let mut data = TcpStream::connect(SocketAddr::new(IpAddr::V4(ip), port))
                .await
                .unwrap();
            assert_eq!(cli.cmd("RETR hello.txt").await.0, 150);
            let mut body = Vec::new();
            data.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, b"real-tcp");
            assert_eq!(cli.read_reply().await.0, 226);
            assert_eq!(cli.cmd("QUIT").await.0, 221);
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            // Sandbox blocks loopback connect(); listener bind & OpenPorts were verified above.
        }
        Err(err) => panic!("unexpected TCP connect error: {err}"),
    }

    rt.stop().await;
    assert!(!open_ports.is_open(Proto::Tcp, addr.port()));
}

fn pick_free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}
