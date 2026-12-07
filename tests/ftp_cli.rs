#![cfg(all(unix, feature = "mod-ftp"))]

use std::{
    net::SocketAddr,
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use fg_auth::token::{TokenInput, TokenManager};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Full};
use hyper::{HeaderMap, Method, Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use rcgen::{CertificateParams, KeyPair};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, crypto::aws_lc_rs, pki_types::ServerName,
};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    process::Command,
    time::timeout,
};
use tokio_rustls::TlsConnector;

const DEADLINE: Duration = Duration::from_secs(10);

async fn http(
    address: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
    payload: Option<&Value>,
) -> Result<(StatusCode, HeaderMap, Bytes)> {
    timeout(DEADLINE, async {
        let stream = TcpStream::connect(address).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, address.to_string())
            .header(header::CONNECTION, "close");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let body = if let Some(payload) = payload {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Bytes::from(serde_json::to_vec(payload)?)
        } else {
            Bytes::new()
        };
        let response = sender.send_request(request.body(Full::new(body))?).await?;
        let (parts, body) = response.into_parts();
        Ok((
            parts.status,
            parts.headers,
            body.collect().await?.to_bytes(),
        ))
    })
    .await?
}

async fn get(address: SocketAddr, path: &str, token: Option<&str>) -> Result<(StatusCode, Bytes)> {
    let (status, _, bytes) = http(address, Method::GET, path, token, None).await?;
    Ok((status, bytes))
}

async fn start(
    directory: &std::path::Path,
) -> Result<(
    tokio::process::Child,
    SocketAddr,
    tokio::io::Lines<BufReader<tokio::process::ChildStderr>>,
)> {
    let mut fgate = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(directory)
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_DEMO")
        .env_remove("FERRUMGATE_INITIAL_PASSWORD")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stderr = BufReader::new(fgate.stderr.take().context("fgate stderr")?).lines();
    let admin = timeout(DEADLINE, async {
        let mut startup_error = None;
        while let Some(line) = stderr.next_line().await? {
            if line.contains("management ready") {
                let address = line
                    .split_whitespace()
                    .find_map(|entry| entry.strip_prefix("listen="))
                    .context("management address")?;
                return Ok::<SocketAddr, anyhow::Error>(address.parse()?);
            }
            if line.starts_with("Error:") {
                startup_error = Some(line);
            }
        }
        anyhow::bail!("fgate did not start management: {startup_error:?}");
    })
    .await??;
    Ok((fgate, admin, stderr))
}

async fn reply(control: &mut BufReader<impl AsyncRead + Unpin>, prefix: &str) -> Result<String> {
    let mut line = String::new();
    timeout(DEADLINE, control.read_line(&mut line)).await??;
    ensure!(line.starts_with(prefix), "expected {prefix}, got {line:?}");
    Ok(line)
}

async fn send(
    control: &mut BufReader<impl AsyncRead + AsyncWrite + Unpin>,
    command: &str,
    prefix: &str,
) -> Result<String> {
    timeout(DEADLINE, control.get_mut().write_all(command.as_bytes())).await??;
    reply(control, prefix).await
}

#[tokio::test]
async fn directory_ftps_stages_non_loopback_ipv4_with_a_fixed_passive_pool() -> Result<()> {
    const NAME: &str = "ftp-exposed.fixture.test";
    const SETTINGS: &str = "/api/ftp/settings";
    const PREVIEW: &str = "/api/ftp/settings/preview";
    const ADVERTISED: &str = "192.0.2.10";
    const PASSWORD: &str = "Fixture-IPv4-FTPS";
    let Some(ip) = if_addrs::get_if_addrs()?
        .into_iter()
        .map(|interface| interface.ip())
        .find(|ip| !ip.is_loopback() && fg_ftp::validate::is_managed_listen_address(*ip))
    else {
        eprintln!("host has no assigned non-loopback IPv4 address for the FTPS fixture");
        return Ok(());
    };
    let temporary = tempfile::tempdir()?;
    let directory = temporary.path().join("private");
    let share = temporary.path().join("share");
    std::fs::create_dir(&share)?;
    std::fs::write(share.join("fixture.txt"), b"native FTPS")?;
    let store = ConfigStore::open(&directory)?;
    store.save("ftp", &json!({"users": [{"name":"fixture", "password":bcrypt::hash(PASSWORD, 4)?, "root":share}]}))?;
    let certificate_key = KeyPair::generate()?;
    let certificate = CertificateParams::new(vec![NAME.into()])?.self_signed(&certificate_key)?;
    store.save(
        "ssl",
        &json!({"settings":{"enable":false}, "certs":[{
            "key":"fixture", "remark":"fixture", "source":"upload", "enable":true,
            "certPem":certificate.pem(), "keyPem":certificate_key.serialize_pem()
        }]}),
    )?;
    let tokens = TokenManager::open(store.clone(), ["ftp".into()], Instant::now())?;
    let (_, token) = tokens.create(
        TokenInput {
            name: "topology-fixture".into(),
            scopes: vec!["ftp:write".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    drop(tokens);
    let control_reserved = TcpListener::bind((ip, 0)).await?;
    let control_addr = control_reserved.local_addr()?;
    let passive_reserved = TcpListener::bind((ip, 0)).await?;
    let passive_addr = passive_reserved.local_addr()?;
    let update = json!({
        "enable": true, "listenIp": ip, "expectedListenIp": "", "port": control_addr.port(),
        "publicHost": ADVERTISED, "expectedPublicHost": "", "tlsMode": 1, "expectedTlsMode": 0,
        "passiveStart": passive_addr.port(), "passiveEnd": passive_addr.port(),
        "connectionTimeout": 2
    });
    let (mut server, admin, _stderr) = start(&directory).await?;
    let before_preview = store.load_raw("ftp")?;
    let (status, _, view) = http(admin, Method::POST, PREVIEW, Some(&token), Some(&update)).await?;
    assert_eq!(status, StatusCode::OK, "{view:?}");
    let preview: Value = serde_json::from_slice(&view)?;
    assert_eq!(preview["listenIp"], ip.to_string());
    assert_eq!(preview["publicHost"], ADVERTISED);
    assert_eq!(store.load_raw("ftp")?, before_preview);

    for (field, value, status) in [
        ("tlsMode", json!(0), StatusCode::BAD_REQUEST),
        ("expectedListenIp", json!("127.0.0.1"), StatusCode::CONFLICT),
        (
            "expectedPublicHost",
            json!(ADVERTISED),
            StatusCode::CONFLICT,
        ),
    ] {
        let mut candidate = update.clone();
        candidate[field] = value;
        assert_eq!(
            http(admin, Method::POST, PREVIEW, Some(&token), Some(&candidate))
                .await?
                .0,
            status,
            "{field}"
        );
    }
    for field in ["expectedListenIp", "expectedPublicHost"] {
        let mut candidate = update.clone();
        candidate
            .as_object_mut()
            .context("topology update")?
            .remove(field);
        assert_eq!(
            http(admin, Method::POST, PREVIEW, Some(&token), Some(&candidate))
                .await?
                .0,
            StatusCode::PRECONDITION_REQUIRED,
            "{field}"
        );
    }
    let (status, headers, staged) =
        http(admin, Method::PUT, SETTINGS, Some(&token), Some(&update)).await?;
    assert_eq!(status, StatusCode::OK, "{staged:?}");
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    let staged: Value = serde_json::from_slice(&staged)?;
    assert_eq!(staged["status"]["running"], false);
    server.kill().await?;
    drop(control_reserved);
    let (mut server, _, _stderr) = start(&directory).await?;
    let raw = timeout(DEADLINE, async {
        loop {
            if let Ok(stream) = TcpStream::connect(control_addr).await {
                return stream;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    let mut roots = RootCertStore::empty();
    roots.add(certificate.der().clone())?;
    let client = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client));
    let mut plain = BufReader::new(raw);
    reply(&mut plain, "220").await?;
    send(&mut plain, "USER fixture\r\n", "530").await?;
    send(&mut plain, "AUTH TLS\r\n", "234").await?;
    let secure = timeout(
        DEADLINE,
        connector.connect(ServerName::try_from(NAME)?, plain.into_inner()),
    )
    .await??;
    let mut control = BufReader::new(secure);
    send(&mut control, "USER fixture\r\n", "331").await?;
    send(&mut control, &format!("PASS {PASSWORD}\r\n"), "230").await?;
    send(&mut control, "PASV\r\n", "534").await?;
    send(&mut control, "PBSZ 0\r\n", "200").await?;
    send(&mut control, "PROT P\r\n", "200").await?;
    send(&mut control, "PORT 127,0,0,1,4,1\r\n", "502").await?;
    drop(passive_reserved);
    let pasv = send(&mut control, "PASV\r\n", "227").await?;
    assert!(
        pasv.contains(&format!(
            "(192,0,2,10,{},{})",
            passive_addr.port() >> 8,
            passive_addr.port() & 0xff
        )),
        "{pasv}"
    );
    let data = timeout(DEADLINE, TcpStream::connect(passive_addr)).await??;
    send(&mut control, "RETR fixture.txt\r\n", "150").await?;
    let mut data = timeout(
        DEADLINE,
        connector.connect(ServerName::try_from(NAME)?, data),
    )
    .await??;
    let mut bytes = Vec::new();
    timeout(DEADLINE, data.read_to_end(&mut bytes)).await??;
    assert_eq!(bytes, b"native FTPS");
    reply(&mut control, "226").await?;
    let epsv = send(&mut control, "EPSV\r\n", "229").await?;
    assert!(
        epsv.contains(&format!("|||{}|", passive_addr.port())),
        "{epsv}"
    );
    send(&mut control, "QUIT\r\n", "221").await?;
    server.kill().await?;
    Ok(())
}

#[tokio::test]
async fn directory_ftps_requires_private_passive_transfers_and_uses_live_certificates() -> Result<()>
{
    const NAME: &str = "ftp.fixture.test";
    const SETTINGS: &str = "/api/ftp/settings";
    const PREVIEW: &str = "/api/ftp/settings/preview";
    let temporary = tempfile::tempdir()?;
    let directory = temporary.path().join("private");
    let shared = temporary.path().join("share");
    std::fs::create_dir(&shared)?;
    let file = shared.join("fixture.txt");
    std::fs::write(&file, "FTPS fixture body")?;
    let store = ConfigStore::open(&directory)?;
    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let address = reserved.local_addr()?;
    let passive_reservation = TcpListener::bind("127.0.0.1:0").await?;
    let passive_port = passive_reservation.local_addr()?.port();
    let password = "Fixture-FTPS-credential";
    store.save(
        "ftp",
        &json!({"enable": true, "tlsMode": 0, "port": address.port(), "idleTimeout": 2, "connectionTimeout": 2, "users": [{
            "name": "fixture", "password": bcrypt::hash(password, 4)?, "root": shared
        }]}),
    )?;
    let parameters = CertificateParams::new(vec![NAME.into(), "127.0.0.1".into()])?;
    let key = KeyPair::generate()?;
    let certificate = parameters.self_signed(&key)?;
    let replacement_key = KeyPair::generate()?;
    let replacement = parameters.self_signed(&replacement_key)?;
    let save_certificate = |certificate: &rcgen::Certificate, key: &KeyPair| -> Result<()> {
        store.save(
            "ssl",
            &json!({"settings":{"enable":false}, "certs":[{
                "key":"fixture", "remark":"fixture", "source":"upload", "enable":true,
                "certPem":certificate.pem(), "keyPem":key.serialize_pem()
            }]}),
        )?;
        Ok(())
    };
    save_certificate(&certificate, &key)?;
    let tokens = TokenManager::open(store.clone(), ["ftp".into()], Instant::now())?;
    let token = |level| {
        tokens.create(
            TokenInput {
                name: format!("ftp-ftps-{level}"),
                scopes: vec![format!("ftp:{level}")],
                disabled: false,
                expires_at: None,
                group: None,
            },
            OffsetDateTime::now_utc(),
        )
    };
    let (_, read) = token("read")?;
    let (_, write) = token("write")?;
    drop(tokens);
    drop(reserved);
    let (mut server, admin, _stderr) = start(&directory).await?;
    let open_control = async || -> Result<_> {
        let stream = timeout(DEADLINE, async {
            loop {
                if let Ok(stream) = TcpStream::connect(address).await {
                    break stream;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await?;
        let mut control = BufReader::new(stream);
        reply(&mut control, "220").await?;
        Ok(control)
    };
    let update = json!({
        "tlsMode":1,"expectedTlsMode":0,
        "passiveStart":passive_port,"passiveEnd":passive_port,
        "expectedPassiveStart":0,"expectedPassiveEnd":0
    });
    let before = store.load_raw("ftp")?.context("initial FTP config")?;
    assert_eq!(
        http(admin, Method::PUT, SETTINGS, Some(&read), Some(&update))
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    for (method, path) in [(Method::POST, PREVIEW), (Method::PUT, SETTINGS)] {
        for (invalid, expected) in [
            (json!({"tlsMode":1}), StatusCode::PRECONDITION_REQUIRED),
            (json!({"expectedTlsMode":0}), StatusCode::BAD_REQUEST),
            (
                json!({"tlsMode":1,"expectedTlsMode":2}),
                StatusCode::CONFLICT,
            ),
            (
                json!({"tlsMode":null,"expectedTlsMode":0}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"passiveStart":passive_port,"passiveEnd":passive_port,"expectedPassiveStart":0}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"passiveStart":passive_port,"passiveEnd":passive_port,"expectedPassiveStart":null,"expectedPassiveEnd":0}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"expectedPassiveStart":0,"expectedPassiveEnd":0}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"passiveStart":passive_port,"passiveEnd":passive_port,"expectedPassiveStart":31000,"expectedPassiveEnd":31000}),
                StatusCode::CONFLICT,
            ),
            (
                json!({"passiveStart":1024,"passiveEnd":1536}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"passiveStart":address.port(),"passiveEnd":address.port()}),
                StatusCode::BAD_REQUEST,
            ),
        ] {
            assert_eq!(
                http(admin, method.clone(), path, Some(&write), Some(&invalid))
                    .await?
                    .0,
                expected,
                "{path}: {invalid}"
            );
        }
    }
    let largest_pool = json!({"passiveStart":1024,"passiveEnd":1535});
    assert_eq!(
        http(
            admin,
            Method::POST,
            PREVIEW,
            Some(&write),
            Some(&largest_pool)
        )
        .await?
        .0,
        StatusCode::OK
    );
    let (status, _, preview) =
        http(admin, Method::POST, PREVIEW, Some(&write), Some(&update)).await?;
    assert_eq!(status, StatusCode::OK);
    let preview: Value = serde_json::from_slice(&preview)?;
    assert_eq!(preview["tlsMode"], 1);
    assert_eq!(preview["passiveStart"], passive_port);
    assert_eq!(preview["passiveEnd"], passive_port);
    assert_eq!(store.load_raw("ftp")?.as_deref(), Some(before.as_slice()));
    assert!(store.versions("ftp")?.is_empty());
    let (status, headers, staged) =
        http(admin, Method::PUT, SETTINGS, Some(&write), Some(&update)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    let staged: Value = serde_json::from_slice(&staged)?;
    assert_eq!(staged["tlsMode"], 1);
    assert_eq!(staged["status"]["tlsMode"], 0);
    let raw = store.load_raw("ftp")?.context("staged FTP config")?;
    let mut expected: fg_ftp::Settings = serde_json::from_slice(&before)?;
    expected.tls_mode = fg_ftp::TlsMode::MandatoryExplicit;
    expected.passive_start = passive_port;
    expected.passive_end = passive_port;
    assert_eq!(serde_json::from_slice::<fg_ftp::Settings>(&raw)?, expected);
    let stale = json!({
        "passiveStart":passive_port,"passiveEnd":passive_port,
        "expectedPassiveStart":0,"expectedPassiveEnd":0
    });
    assert_eq!(
        http(admin, Method::PUT, SETTINGS, Some(&write), Some(&stale))
            .await?
            .0,
        StatusCode::CONFLICT
    );
    let control_overlap = json!({"port":passive_port});
    assert_eq!(
        http(
            admin,
            Method::PUT,
            SETTINGS,
            Some(&write),
            Some(&control_overlap)
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        http(
            admin,
            Method::PUT,
            SETTINGS,
            Some(&write),
            Some(&json!({"tlsMode":0,"expectedTlsMode":1}))
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(store.load_raw("ftp")?.as_deref(), Some(raw.as_slice()));
    let versions = store.versions("ftp")?;
    assert_eq!(versions.len(), 1);
    assert_eq!(store.read_version("ftp", &versions[0].id)?, before);
    let mut plain = open_control().await?;
    send(&mut plain, "USER fixture\r\n", "331 ").await?;
    send(&mut plain, &format!("PASS {password}\r\n"), "230 ").await?;
    let old_passive = send(&mut plain, "EPSV\r\n", "229 ").await?;
    assert_ne!(
        old_passive
            .split('|')
            .nth(3)
            .context("old EPSV port")?
            .parse::<u16>()?,
        passive_port
    );
    drop(plain);
    server.kill().await?;
    let (mut server, admin, _stderr) = start(&directory).await?;
    drop(passive_reservation);

    let mut roots = RootCertStore::empty();
    roots.add(certificate.der().clone())?;
    roots.add(replacement.der().clone())?;
    let client = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let connector = TlsConnector::from(client.clone());
    let secure = async |mut control: BufReader<TcpStream>, name: &'static str| -> Result<_> {
        send(&mut control, "AUTH TLS\r\n", "234").await?;
        Ok(timeout(
            DEADLINE,
            connector.connect(ServerName::try_from(name)?, control.into_inner()),
        )
        .await??)
    };

    let mut plain = open_control().await?;
    send(&mut plain, "USER fixture\r\n", "530 ").await?;
    drop(plain);
    assert!(secure(open_control().await?, "127.0.0.1").await.is_err());
    assert!(
        secure(open_control().await?, "unknown.fixture.test")
            .await
            .is_err()
    );
    let mut silent_handshake = open_control().await?;
    send(&mut silent_handshake, "AUTH TLS\r\n", "234").await?;
    assert_eq!(
        timeout(DEADLINE, silent_handshake.read(&mut [0])).await??,
        0
    );
    let mut plain = open_control().await?;
    send(&mut plain, "USER fixture\r\n", "530").await?;
    let encrypted = secure(plain, NAME).await?;
    assert_eq!(
        encrypted
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| chain.first()),
        Some(certificate.der())
    );
    let mut control = BufReader::new(encrypted);
    send(&mut control, "USER fixture\r\n", "331").await?;
    send(&mut control, &format!("PASS {password}\r\n"), "230").await?;
    send(&mut control, "EPSV\r\n", "534").await?;
    send(&mut control, "PBSZ 0\r\n", "200").await?;
    send(&mut control, "PROT C\r\n", "534").await?;
    send(&mut control, "PROT P\r\n", "200").await?;
    // A rejected downgrade must not clear previously negotiated protection.
    send(&mut control, "PROT C\r\n", "534").await?;
    let passive = |response: String| -> Result<SocketAddr> {
        let port = response
            .split("|||")
            .nth(1)
            .context("EPSV port")?
            .split('|')
            .next()
            .context("EPSV port value")?
            .parse()?;
        assert_eq!(port, passive_port);
        Ok(SocketAddr::new(address.ip(), port))
    };

    let upload = passive(send(&mut control, "EPSV\r\n", "229").await?)?;
    let mut unprotected = timeout(DEADLINE, TcpStream::connect(upload)).await??;
    send(&mut control, "STOR fixture.txt\r\n", "150").await?;
    unprotected.write_all(b"not a TLS record").await?;
    unprotected.shutdown().await?;
    reply(&mut control, "425").await?;
    assert_eq!(std::fs::read_to_string(&file)?, "FTPS fixture body");
    let (status, body) = get(admin, "/api/ftp/status", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    let telemetry: Value = serde_json::from_slice(&body)?;
    assert_eq!(telemetry["activeDataTransfers"], 0);
    assert_eq!(telemetry["dataIdleTimeouts"], 0);
    assert_eq!(telemetry["dataBytesReceived"], 0);
    assert_eq!(telemetry["dataBytesSent"], 0);
    assert_eq!(telemetry["controlTlsHandshakeFailures"], 2);
    assert_eq!(telemetry["controlTlsHandshakeTimeouts"], 1);

    let download = passive(send(&mut control, "EPSV\r\n", "229").await?)?;
    let raw = timeout(DEADLINE, TcpStream::connect(download)).await??;
    send(&mut control, "RETR fixture.txt\r\n", "150").await?;
    let mut encrypted = timeout(
        DEADLINE,
        connector.connect(ServerName::try_from(NAME)?, raw),
    )
    .await??;
    let mut contents = Vec::new();
    timeout(DEADLINE, encrypted.read_to_end(&mut contents)).await??;
    assert_eq!(contents, b"FTPS fixture body");
    reply(&mut control, "226").await?;

    let listing_address = passive(send(&mut control, "EPSV\r\n", "229").await?)?;
    let raw = timeout(DEADLINE, TcpStream::connect(listing_address)).await??;
    send(&mut control, "NLST\r\n", "150").await?;
    let mut encrypted = timeout(
        DEADLINE,
        connector.connect(ServerName::try_from(NAME)?, raw),
    )
    .await??;
    let mut listing = String::new();
    timeout(DEADLINE, encrypted.read_to_string(&mut listing)).await??;
    assert!(
        listing.lines().any(|name| name == "fixture.txt"),
        "{listing:?}"
    );
    reply(&mut control, "226").await?;

    let upload = passive(send(&mut control, "EPSV\r\n", "229").await?)?;
    let raw = timeout(DEADLINE, TcpStream::connect(upload)).await??;
    send(&mut control, "STOR stalled-tls.txt\r\n", "150").await?;
    let mut stalled = timeout(
        DEADLINE,
        connector.connect(ServerName::try_from(NAME)?, raw),
    )
    .await??;
    timeout(DEADLINE, stalled.write_all(b"tls-partial")).await??;
    timeout(DEADLINE, stalled.flush()).await??;
    timeout(Duration::from_secs(5), reply(&mut control, "426")).await??;
    assert_eq!(
        std::fs::read(shared.join("stalled-tls.txt"))?,
        b"tls-partial"
    );
    let (status, body) = get(admin, "/api/ftp/status", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    let telemetry: Value = serde_json::from_slice(&body)?;
    assert_eq!(telemetry["activeDataTransfers"], 0);
    assert_eq!(telemetry["dataIdleTimeouts"], 1);
    assert_eq!(telemetry["dataBytesReceived"], b"tls-partial".len());
    assert_eq!(telemetry["dataBytesSent"], contents.len() + listing.len());
    assert_eq!(telemetry["controlTlsHandshakeFailures"], 2);
    assert_eq!(telemetry["controlTlsHandshakeTimeouts"], 1);
    drop(stalled);
    send(&mut control, "QUIT\r\n", "221").await?;

    save_certificate(&replacement, &replacement_key)?;
    ensure!(
        Command::new("kill")
            .args(["-HUP", &server.id().context("fgate pid")?.to_string()])
            .status()
            .await?
            .success(),
        "reload fgate"
    );
    timeout(DEADLINE, async {
        loop {
            let stream = secure(open_control().await?, NAME).await?;
            if stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|chain| chain.first())
                == Some(replacement.der())
            {
                break Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    let mut draining = BufReader::new(secure(open_control().await?, NAME).await?);
    send(&mut draining, "USER fixture\r\n", "331").await?;
    send(&mut draining, &format!("PASS {password}\r\n"), "230").await?;
    send(&mut draining, "PBSZ 0\r\n", "200").await?;
    send(&mut draining, "PROT P\r\n", "200").await?;
    let upload = passive(send(&mut draining, "EPSV\r\n", "229").await?)?;
    let mut stalled_handshake = timeout(DEADLINE, TcpStream::connect(upload)).await??;
    send(&mut draining, "STOR fixture.txt\r\n", "150").await?;
    // See the server's first handshake record before withholding the rest of the exchange.
    let mut upload_tls = ClientConnection::new(client, ServerName::try_from(NAME)?)?;
    let mut client_hello = Vec::new();
    upload_tls.write_tls(&mut client_hello)?;
    timeout(DEADLINE, stalled_handshake.write_all(&client_hello)).await??;
    assert_eq!(timeout(DEADLINE, stalled_handshake.read_u8()).await??, 22);
    ensure!(
        Command::new("kill")
            .args(["-TERM", &server.id().context("fgate pid")?.to_string()])
            .status()
            .await?
            .success(),
        "stop fgate"
    );
    reply(&mut draining, "421 Service not available").await?;
    assert_eq!(timeout(DEADLINE, draining.read(&mut [0])).await??, 0);
    timeout(DEADLINE, stalled_handshake.read_to_end(&mut Vec::new())).await??;
    assert_eq!(std::fs::read(&file)?, b"FTPS fixture body");
    ensure!(
        timeout(DEADLINE, server.wait()).await??.success(),
        "drain fgate"
    );
    Ok(())
}

#[tokio::test]
async fn directory_ftps_cancels_pending_control_tls_at_drain() -> Result<()> {
    const NAME: &str = "ftp-control-drain.fixture.test";
    let temporary = tempfile::tempdir()?;
    let directory = temporary.path().join("private");
    let share = temporary.path().join("share");
    std::fs::create_dir(&share)?;
    let store = ConfigStore::open(&directory)?;
    let key = KeyPair::generate()?;
    let certificate = CertificateParams::new(vec![NAME.into()])?.self_signed(&key)?;
    store.save(
        "ssl",
        &json!({"settings":{"enable":false}, "certs":[{
            "key":"fixture", "remark":"fixture", "source":"upload", "enable":true,
            "certPem":certificate.pem(), "keyPem":key.serialize_pem()
        }]}),
    )?;
    let mut roots = RootCertStore::empty();
    roots.add(certificate.der().clone())?;
    let client = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let connector = TlsConnector::from(client.clone());
    let password = bcrypt::hash("Fixture-FTPS-control-drain", 4)?;

    for mode in [1, 2] {
        let reserved = TcpListener::bind("127.0.0.1:0").await?;
        let address = reserved.local_addr()?;
        store.save(
            "ftp",
            &json!({"enable": true, "tlsMode": mode, "port": address.port(), "users": [{
                "name": "fixture", "password": password, "root": share
            }]}),
        )?;
        drop(reserved);
        let (mut server, _, _stderr) = start(&directory).await?;
        let open_control = async || -> Result<_> {
            let stream = timeout(DEADLINE, async {
                loop {
                    if let Ok(stream) = TcpStream::connect(address).await {
                        break stream;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await?;
            let mut control = BufReader::new(stream);
            if mode == 1 {
                reply(&mut control, "220").await?;
                send(&mut control, "AUTH TLS\r\n", "234").await?;
            }
            Ok(control)
        };
        let ready = open_control().await?;
        let ready = timeout(
            DEADLINE,
            connector.connect(ServerName::try_from(NAME)?, ready.into_inner()),
        )
        .await??;
        let mut ready = BufReader::new(ready);
        if mode == 2 {
            reply(&mut ready, "220").await?;
        }

        let mut stalled = open_control().await?;
        let mut handshake = ClientConnection::new(client.clone(), ServerName::try_from(NAME)?)?;
        let mut client_hello = Vec::new();
        handshake.write_tls(&mut client_hello)?;
        timeout(DEADLINE, stalled.get_mut().write_all(&client_hello)).await??;
        // Establish that the server has started negotiating TLS, then withhold the next flight.
        assert_eq!(timeout(DEADLINE, stalled.read_u8()).await??, 22);

        ensure!(
            Command::new("kill")
                .args(["-TERM", &server.id().context("fgate pid")?.to_string()])
                .status()
                .await?
                .success(),
            "stop fgate"
        );
        // The established session's 421 confirms that cancellation has reached FTP.
        reply(&mut ready, "421 Service not available").await?;
        timeout(Duration::from_secs(1), stalled.read_to_end(&mut Vec::new()))
            .await
            .with_context(|| format!("control TLS mode {mode} waited for forced shutdown"))??;
        ensure!(
            timeout(DEADLINE, server.wait()).await??.success(),
            "drain fgate"
        );
    }
    Ok(())
}

#[tokio::test]
async fn directory_ftps_does_not_bind_when_its_dns_winner_is_not_yet_valid() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let directory = temporary.path().join("private");
    let share = temporary.path().join("share");
    std::fs::create_dir(&share)?;
    let store = ConfigStore::open(&directory)?;
    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let address = reserved.local_addr()?;
    store.save(
        "ftp",
        &json!({"enable":true, "tlsMode":2, "port":address.port(), "users":[{
            "name":"fixture", "password":bcrypt::hash("Fixture-FTPS-password", 4)?, "root":share
        }]}),
    )?;
    let now = OffsetDateTime::now_utc();
    let upload = |key_name, not_before, not_after| -> Result<Value> {
        let mut params = CertificateParams::new(vec!["ftp.fixture.test".into()])?;
        params.not_before = not_before;
        params.not_after = not_after;
        let key = KeyPair::generate()?;
        Ok(
            json!({"key":key_name, "remark":"fixture", "source":"upload", "enable":true,
            "certPem":params.self_signed(&key)?.pem(), "keyPem":key.serialize_pem()}),
        )
    };
    store.save(
        "ssl",
        &json!({"settings":{"enable":false}, "certs":[
            upload("current", now - time::Duration::days(1), now + time::Duration::days(7))?,
            // Later expiry dominates selection for the same name, but the
            // chosen certificate cannot serve handshakes until it starts.
            upload("future", now + time::Duration::days(1), now + time::Duration::days(30))?,
        ]}),
    )?;
    let tokens = TokenManager::open(store.clone(), ["ftp".into()], Instant::now())?;
    let (_, token) = tokens.create(
        TokenInput {
            name: "ftp-status-reader".into(),
            scopes: vec!["ftp:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        now,
    )?;
    drop(tokens);
    drop(reserved);
    let (mut server, admin, _stderr) = start(&directory).await?;
    timeout(DEADLINE, async {
        loop {
            let (status, body) = get(admin, "/api/ftp/status", Some(&token)).await?;
            assert_eq!(status, StatusCode::OK);
            let view: Value = serde_json::from_slice(&body)?;
            assert_eq!(view["running"], false, "{view}");
            if let Some(error) = view["lastError"].as_str() {
                assert!(error.contains("certificate provider"), "{view}");
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    assert!(TcpStream::connect(address).await.is_err());
    server.kill().await?;
    Ok(())
}

#[tokio::test]
async fn directory_ftp_serves_a_shared_user_over_passive_loopback_and_drains() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let directory = temporary.path().join("private");
    let shared = temporary.path().join("share");
    std::fs::create_dir(&shared)?;
    std::fs::write(shared.join("fixture.txt"), "FTP fixture body")?;
    let store = ConfigStore::open(&directory)?;
    let password = "Fixture-ftp-password";
    store.save(
        "fileusers",
        &json!({"users": [{
            "name": "shared", "password": bcrypt::hash(password, 4)?,
            "root": shared, "readOnly": true
        }]}),
    )?;
    store.save(
        "account",
        &json!({
            "username": "operator", "passwordHash": bcrypt::hash("Admin-FTP-Fixture$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-ftp-loopback"
        }),
    )?;
    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let ftp = reserved.local_addr()?;
    store.save(
        "ftp",
        &json!({"enable": true, "port": ftp.port(), "sharedUsers": true, "users": [{
            "name": "local", "password": bcrypt::hash("Fixture-local-FTP", 4)?,
            "root": shared, "readOnly": true
        }]}),
    )?;
    let tokens = TokenManager::open(store, ["ftp".into()], Instant::now())?;
    let (_, token) = tokens.create(
        TokenInput {
            name: "ftp-reader".into(),
            scopes: vec!["ftp:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    drop(tokens);
    drop(reserved);

    let (mut fgate, admin, _stderr) = start(&directory).await?;

    assert_eq!(
        get(admin, "/api/ftp/status", None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    let (status, body) = get(admin, "/api/ftp/settings", Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    let body: Value = serde_json::from_slice(&body)?;
    assert_eq!(body["users"][0]["password"], "********");
    assert_eq!(body["listenIp"], "127.0.0.1");
    assert_eq!(body["disableActiveMode"], true);
    timeout(DEADLINE, async {
        loop {
            let (status, body) = get(admin, "/api/ftp/status", Some(&token)).await?;
            assert_eq!(status, StatusCode::OK);
            let body: Value = serde_json::from_slice(&body)?;
            if body["running"] == true {
                assert_eq!(body["listen"], ftp.to_string());
                return Ok::<(), anyhow::Error>(());
            }
            assert!(body.get("lastError").is_none(), "{body}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;

    let mut control = BufReader::new(timeout(DEADLINE, TcpStream::connect(ftp)).await??);
    reply(&mut control, "220 ").await?;
    send(&mut control, "USER shared\r\n", "331 ").await?;
    send(&mut control, &format!("PASS {password}\r\n"), "230 ").await?;
    let passive = send(&mut control, "EPSV\r\n", "229 ").await?;
    let port = passive.split('|').nth(3).context("EPSV port")?.parse()?;
    let passive_address = SocketAddr::new(ftp.ip(), port);
    let mut data = timeout(DEADLINE, TcpStream::connect(passive_address)).await??;
    send(&mut control, "RETR fixture.txt\r\n", "150 ").await?;
    let mut content = Vec::new();
    timeout(DEADLINE, data.read_to_end(&mut content)).await??;
    assert_eq!(content, b"FTP fixture body");
    reply(&mut control, "226 ").await?;

    let passive = send(&mut control, "EPSV\r\n", "229 ").await?;
    let port = passive.split('|').nth(3).context("EPSV port")?.parse()?;
    let waiting_passive = SocketAddr::new(ftp.ip(), port);
    send(&mut control, "RETR fixture.txt\r\n", "150 ").await?;
    assert!(
        Command::new("kill")
            .args(["-TERM", &fgate.id().context("fgate PID")?.to_string()])
            .status()
            .await?
            .success()
    );
    reply(&mut control, "421 Service not available").await?;
    assert_eq!(timeout(DEADLINE, control.read(&mut [0])).await??, 0);
    assert!(timeout(DEADLINE, fgate.wait()).await??.success());
    assert!(TcpStream::connect(ftp).await.is_err());
    assert!(TcpStream::connect(waiting_passive).await.is_err());
    Ok(())
}

#[tokio::test]
async fn directory_ftp_stages_loopback_settings_until_restart() -> Result<()> {
    const SETTINGS: &str = "/api/ftp/settings";
    const PREVIEW: &str = "/api/ftp/settings/preview";

    let temporary = tempfile::tempdir()?;
    let directory = temporary.path().join("private");
    let share = temporary.path().join("share");
    std::fs::create_dir(&share)?;
    let store = ConfigStore::open(&directory)?;
    store.save(
        "account",
        &json!({
            "username": "operator", "passwordHash": bcrypt::hash("Admin-FTP-Fixture$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-ftp-staging"
        }),
    )?;
    let users = json!([{
        "name": "local", "password": bcrypt::hash("Fixture-local-FTP", 4)?,
        "root": share, "readOnly": true
    }]);
    store.save("ftp", &json!({"tlsMode": 1, "users": users}))?;
    let tokens = TokenManager::open(store.clone(), ["ftp".into()], Instant::now())?;
    let token = |level| {
        tokens.create(
            TokenInput {
                name: format!("ftp-{level}"),
                scopes: vec![format!("ftp:{level}")],
                disabled: false,
                expires_at: None,
                group: None,
            },
            OffsetDateTime::now_utc(),
        )
    };
    let (_, read) = token("read")?;
    let (_, write) = token("write")?;
    drop(tokens);

    let (mut fgate, admin, _stderr) = start(&directory).await?;
    let enable = json!({"enable": true});
    assert_eq!(
        http(admin, Method::PUT, SETTINGS, Some(&read), Some(&enable))
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        http(admin, Method::PUT, SETTINGS, Some(&write), Some(&enable))
            .await?
            .0,
        StatusCode::BAD_REQUEST,
        "unsupported FTPS config cannot be enabled"
    );
    assert_eq!(
        http(admin, Method::POST, PREVIEW, Some(&write), Some(&enable))
            .await?
            .0,
        StatusCode::BAD_REQUEST,
        "preview must apply the same FTPS restriction"
    );

    store.save("ftp", &json!({"users": users}))?;
    let original = store.load_raw("ftp")?.context("initial FTP config")?;
    for invalid in [
        json!({"port":0}),
        json!({"listenIp":"192.0.2.1"}),
        json!({"passiveStart":2200}),
        json!({"passiveStart":2201,"passiveEnd":2200}),
        json!({"tlsMode":1,"expectedTlsMode":0,"enable":true}),
        json!({"users":[]}),
    ] {
        assert_eq!(
            http(admin, Method::PUT, SETTINGS, Some(&write), Some(&invalid))
                .await?
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(store.load_raw("ftp")?.as_deref(), Some(original.as_slice()));

    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let ftp = reserved.local_addr()?;
    let passive = TcpListener::bind("127.0.0.1:0").await?;
    let passive_port = passive.local_addr()?.port();
    let update = json!({
        "enable": true,
        "listenIp": "127.0.0.1",
        "port": ftp.port(),
        "passiveStart": passive_port,
        "passiveEnd": passive_port,
        "idleTimeout": 60,
        "connectionTimeout": 5
    });
    let before_preview = store.versions("ftp")?.len();
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(read.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            http(admin, Method::POST, PREVIEW, token, Some(&update))
                .await?
                .0,
            expected
        );
    }
    for (input, expected) in [
        (json!({"listenIp":"192.0.2.1"}), StatusCode::BAD_REQUEST),
        (json!({"passiveStart":2000}), StatusCode::BAD_REQUEST),
        (json!({"users":[]}), StatusCode::BAD_REQUEST),
        (
            json!({"listenIp":"x".repeat(4096)}),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        assert_eq!(
            http(admin, Method::POST, PREVIEW, Some(&write), Some(&input))
                .await?
                .0,
            expected
        );
    }
    let mut preview = update.clone();
    preview["idleTimeout"] = json!(0);
    preview["connectionTimeout"] = json!(0);
    let (status, headers, bytes) =
        http(admin, Method::POST, PREVIEW, Some(&write), Some(&preview)).await?;
    assert_eq!(status, StatusCode::OK, "preview of reserved ports");
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    preview["idleTimeout"] = json!(900);
    preview["connectionTimeout"] = json!(30);
    preview["maxConnections"] = json!(512);
    preview["tlsMode"] = json!(0);
    assert_eq!(serde_json::from_slice::<Value>(&bytes)?, preview);
    assert_eq!(store.load_raw("ftp")?.as_deref(), Some(original.as_slice()));
    assert_eq!(store.versions("ftp")?.len(), before_preview);
    drop(reserved);

    let (status, headers, _) =
        http(admin, Method::PUT, SETTINGS, Some(&write), Some(&update)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    let (status, bytes) = get(admin, SETTINGS, Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    let desired: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(desired["enable"], true);
    assert_eq!(desired["port"], ftp.port());
    assert_eq!(desired["passiveStart"], passive_port);
    assert_eq!(desired["passiveEnd"], passive_port);
    assert_eq!(desired["idleTimeout"], 60);
    assert_eq!(desired["connectionTimeout"], 5);
    assert_eq!(desired["users"][0]["password"], "********");
    assert_eq!(desired["status"]["running"], false);

    let raw = store.load_raw("ftp")?.context("staged FTP config")?;
    let persisted: Value = serde_json::from_slice(&raw)?;
    assert_eq!(persisted["users"], users);
    let (status, headers, _) =
        http(admin, Method::PUT, SETTINGS, Some(&write), Some(&update)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(store.load_raw("ftp")?.as_deref(), Some(raw.as_slice()));
    let versions = store.versions("ftp")?;
    assert_eq!(versions.len(), 1);
    assert_eq!(store.read_version("ftp", &versions[0].id)?, original);

    fgate.kill().await?;
    let (mut fgate, admin, _stderr) = start(&directory).await?;
    timeout(DEADLINE, async {
        loop {
            let (_, bytes) = get(admin, "/api/ftp/status", Some(&read)).await?;
            let status: Value = serde_json::from_slice(&bytes)?;
            if status["running"] == true {
                assert_eq!(status["listen"], ftp.to_string());
                break Ok::<_, anyhow::Error>(());
            }
            assert!(status.get("lastError").is_none(), "{status}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    let mut control = BufReader::new(timeout(DEADLINE, TcpStream::connect(ftp)).await??);
    reply(&mut control, "220 ").await?;
    send(&mut control, "USER local\r\n", "331 ").await?;
    send(&mut control, "PASS Fixture-local-FTP\r\n", "230 ").await?;
    // Keep the port reserved through the process restart, so the new admin
    // listener cannot take it while binding its own ephemeral port.
    drop(passive);
    let reply = send(&mut control, "EPSV\r\n", "229 ").await?;
    let port: u16 = reply.split('|').nth(3).context("EPSV port")?.parse()?;
    assert_eq!(port, passive_port);
    fgate.kill().await?;
    Ok(())
}

#[tokio::test]
async fn directory_ftp_stages_single_root_access_without_replacing_credentials() -> Result<()> {
    const ACCESS: &str = "/api/ftp/users/local/access";
    const OTHER: &str = "/api/ftp/users/other/access";
    const MOUNTED: &str = "/api/ftp/users/mounted/access";
    const PASSWORD: &str = "Fixture-ftp-access$123";

    let temporary = tempfile::tempdir()?;
    let directory = temporary.path().join("private");
    let share = temporary.path().join("share");
    std::fs::create_dir(&share)?;
    let store = ConfigStore::open(&directory)?;
    store.save(
        "account",
        &json!({
            "username": "operator", "passwordHash": bcrypt::hash("Admin-FTP-Fixture$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-ftp-access"
        }),
    )?;
    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let ftp = reserved.local_addr()?;
    let password_hash = bcrypt::hash(PASSWORD, 4)?;
    let mut saved = json!({"enable": true, "port": ftp.port(), "users": [
        {"name": "local", "password": password_hash, "root": share},
        {"name": "other", "password": password_hash, "root": share, "readOnly": true},
        {"name": "mounted", "password": password_hash, "mounts": [{"name": "data", "path": share, "readOnly": true}]}
    ]});
    store.save("ftp", &saved)?;
    let tokens = TokenManager::open(store.clone(), ["ftp".into()], Instant::now())?;
    let issue = |level| {
        tokens.create(
            TokenInput {
                name: format!("ftp-access-{level}"),
                scopes: vec![format!("ftp:{level}")],
                disabled: false,
                expires_at: None,
                group: None,
            },
            OffsetDateTime::now_utc(),
        )
    };
    let (_, read) = issue("read")?;
    let (_, write) = issue("write")?;
    drop(tokens);
    drop(reserved);

    let login = || async {
        let stream = timeout(DEADLINE, async {
            loop {
                if let Ok(stream) = TcpStream::connect(ftp).await {
                    break stream;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await?;
        let mut control = BufReader::new(stream);
        reply(&mut control, "220 ").await?;
        send(&mut control, "USER local\r\n", "331 ").await?;
        send(&mut control, &format!("PASS {PASSWORD}\r\n"), "230 ").await?;
        Ok::<_, anyhow::Error>(control)
    };
    let (mut fgate, admin, _stderr) = start(&directory).await?;
    let mut control = login().await?;
    send(&mut control, "MKD before-policy\r\n", "257 ").await?;

    assert_eq!(get(admin, ACCESS, None).await?.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        get(admin, MOUNTED, Some(&read)).await?.0,
        StatusCode::CONFLICT
    );
    let (status, headers, body) = http(admin, Method::GET, ACCESS, Some(&read), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    let view: Value = serde_json::from_slice(&body)?;
    let first_revision = view["revision"].as_str().context("FTP access revision")?;
    assert_eq!(
        view,
        json!({"savedReadOnly": false, "loadedReadOnly": false, "revision": first_revision})
    );
    let candidate = json!({"readOnly": true, "revision": first_revision});
    assert_eq!(
        http(admin, Method::PUT, ACCESS, Some(&read), Some(&candidate))
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        http(admin, Method::PUT, OTHER, Some(&write), Some(&candidate))
            .await?
            .0,
        StatusCode::PRECONDITION_FAILED
    );
    for (input, expected) in [
        (
            json!({"readOnly": true, "revision": "invalid"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"readOnly": true, "revision": first_revision, "password": "foreign field"}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(
            http(admin, Method::PUT, ACCESS, Some(&write), Some(&input))
                .await?
                .0,
            expected
        );
    }
    // A different account's draft changes the exact saved settings under the old revision.
    saved["users"][1]["remark"] = json!("concurrent policy-independent edit");
    store.save("ftp", &saved)?;
    let externally_saved = store.load_raw("ftp")?;
    assert_eq!(
        http(admin, Method::PUT, ACCESS, Some(&write), Some(&candidate))
            .await?
            .0,
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(store.load_raw("ftp")?, externally_saved);
    let (_, body) = get(admin, ACCESS, Some(&read)).await?;
    let refreshed: Value = serde_json::from_slice(&body)?;
    let candidate = json!({"readOnly": true, "revision": refreshed["revision"]});
    let (status, headers, body) =
        http(admin, Method::PUT, ACCESS, Some(&write), Some(&candidate)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"readOnly": true})
    );

    let (_, body) = get(admin, ACCESS, Some(&read)).await?;
    let staged: Value = serde_json::from_slice(&body)?;
    assert_eq!(staged["savedReadOnly"], true);
    assert_eq!(staged["loadedReadOnly"], false);
    let saved_draft = store.load_raw("ftp")?.context("staged FTP access policy")?;
    let persisted: Value = serde_json::from_slice(&saved_draft)?;
    saved["users"][0]["readOnly"] = json!(true);
    assert_eq!(persisted, saved);
    let same_policy = json!({"readOnly": true, "revision": staged["revision"]});
    let (status, headers, _) =
        http(admin, Method::PUT, ACCESS, Some(&write), Some(&same_policy)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(store.load_raw("ftp")?, Some(saved_draft));
    send(&mut control, "MKD before-restart\r\n", "257 ").await?;
    drop(control);
    fgate.kill().await?;

    let (mut fgate, admin, _stderr) = start(&directory).await?;
    let (_, body) = get(admin, ACCESS, Some(&read)).await?;
    let loaded: Value = serde_json::from_slice(&body)?;
    assert_eq!(loaded["savedReadOnly"], true);
    assert_eq!(loaded["loadedReadOnly"], true);
    let mut control = login().await?;
    send(&mut control, "PWD\r\n", "257 ").await?;
    send(&mut control, "MKD denied\r\n", "550 ").await?;
    assert!(!share.join("denied").exists());
    fgate.kill().await?;
    Ok(())
}

#[tokio::test]
async fn directory_ftp_stages_control_limits_and_timeouts_until_restart() -> Result<()> {
    const SETTINGS: &str = "/api/ftp/settings";
    const PREVIEW: &str = "/api/ftp/settings/preview";
    const STATUS: &str = "/api/ftp/status";
    const ACTIVATION: &str = "x-ferrumgate-activation";
    let temporary = tempfile::tempdir()?;
    let directory = temporary.path().join("private");
    let share = temporary.path().join("share");
    std::fs::create_dir(&share)?;
    std::fs::write(share.join("fixture.txt"), "FTP timeout fixture")?;
    let store = ConfigStore::open(&directory)?;
    store.save(
        "account",
        &json!({
            "username": "operator", "passwordHash": bcrypt::hash("Admin-FTP-Fixture$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-ftp-capacity"
        }),
    )?;
    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let ftp = reserved.local_addr()?;
    let users = json!([{
        "name": "local", "password": bcrypt::hash("Fixture-local-FTP", 4)?,
        "root": share, "readOnly": false
    }]);
    store.save(
        "ftp",
        &json!({
            "enable": true, "port": ftp.port(), "maxConnections": 2, "users": users,
            "idleTimeout": 0, "connectionTimeout": 0
        }),
    )?;
    let tokens = TokenManager::open(store.clone(), ["ftp".into()], Instant::now())?;
    let token = |level| {
        tokens.create(
            TokenInput {
                name: format!("ftp-{level}"),
                scopes: vec![format!("ftp:{level}")],
                disabled: false,
                expires_at: None,
                group: None,
            },
            OffsetDateTime::now_utc(),
        )
    };
    let (_, read) = token("read")?;
    let (_, write) = token("write")?;
    drop(tokens);
    drop(reserved);

    let wait_for_connections = |admin, count| {
        let read = read.as_str();
        async move {
            timeout(DEADLINE, async {
                loop {
                    let (status, body) = get(admin, STATUS, Some(read)).await?;
                    assert_eq!(status, StatusCode::OK);
                    let status: Value = serde_json::from_slice(&body)?;
                    if status["running"] == true && status["activeConnections"] == count {
                        return Ok::<_, anyhow::Error>(status);
                    }
                    assert!(status.get("lastError").is_none(), "{status}");
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await?
        }
    };

    let (mut fgate, admin, _stderr) = start(&directory).await?;
    let loaded = wait_for_connections(admin, 0).await?;
    assert_eq!(loaded["maxConnections"], 2);
    assert_eq!(loaded["idleTimeout"], 900);
    assert_eq!(loaded["connectionTimeout"], 30);
    let (_, body) = get(admin, SETTINGS, Some(&read)).await?;
    let saved: Value = serde_json::from_slice(&body)?;
    assert_eq!(saved["idleTimeout"], 900, "stored zero exposes its default");
    assert_eq!(saved["connectionTimeout"], 30);
    let before = store
        .load_raw("ftp")?
        .context("FTP config before capacity change")?;
    let request = json!({
        "maxConnections": 1, "expectedMaxConnections": 2,
        "idleTimeout": 2, "expectedIdleTimeout": 900,
        "connectionTimeout": 1, "expectedConnectionTimeout": 30
    });
    for (method, path) in [(Method::POST, PREVIEW), (Method::PUT, SETTINGS)] {
        for (token, expected) in [
            (None, StatusCode::UNAUTHORIZED),
            (Some(read.as_str()), StatusCode::FORBIDDEN),
        ] {
            assert_eq!(
                http(admin, method.clone(), path, token, Some(&request))
                    .await?
                    .0,
                expected
            );
        }
        for (input, expected) in [
            (
                json!({"maxConnections": 1}),
                StatusCode::PRECONDITION_REQUIRED,
            ),
            (
                json!({"expectedMaxConnections": 2}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"maxConnections": null, "expectedMaxConnections": 2}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"maxConnections": 1, "expectedMaxConnections": 3}),
                StatusCode::CONFLICT,
            ),
            (
                json!({"maxConnections": 0, "expectedMaxConnections": 2}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"maxConnections": 513, "expectedMaxConnections": 2}),
                StatusCode::BAD_REQUEST,
            ),
            (json!({"expectedIdleTimeout": 900}), StatusCode::BAD_REQUEST),
            (
                json!({"expectedConnectionTimeout": 30}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"idleTimeout": 2, "expectedIdleTimeout": null}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"connectionTimeout": 1, "expectedConnectionTimeout": null}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"idleTimeout": 2, "expectedIdleTimeout": 899}),
                StatusCode::CONFLICT,
            ),
            (
                json!({"connectionTimeout": 1, "expectedConnectionTimeout": 29}),
                StatusCode::CONFLICT,
            ),
        ] {
            assert_eq!(
                http(admin, method.clone(), path, Some(&write), Some(&input))
                    .await?
                    .0,
                expected,
                "{input}"
            );
        }
    }
    let (status, headers, bytes) =
        http(admin, Method::POST, PREVIEW, Some(&write), Some(&request)).await?;
    assert_eq!(status, StatusCode::OK);
    let preview: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(preview["maxConnections"], 1);
    assert_eq!(preview["idleTimeout"], 2);
    assert_eq!(preview["connectionTimeout"], 1);
    assert!(!headers.contains_key(ACTIVATION));
    assert_eq!(store.load_raw("ftp")?.as_deref(), Some(before.as_slice()));
    assert!(store.versions("ftp")?.is_empty());

    let mut first = BufReader::new(timeout(DEADLINE, TcpStream::connect(ftp)).await??);
    reply(&mut first, "220 ").await?;
    send(&mut first, "USER local\r\n", "331 ").await?;
    send(&mut first, "PASS Fixture-local-FTP\r\n", "230 ").await?;

    let (status, headers, bytes) =
        http(admin, Method::PUT, SETTINGS, Some(&write), Some(&request)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[ACTIVATION], "restart");
    let desired: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(desired["maxConnections"], 1);
    assert_eq!(desired["idleTimeout"], 2);
    assert_eq!(desired["connectionTimeout"], 1);
    assert_eq!(desired["status"]["maxConnections"], 2);
    assert_eq!(desired["status"]["idleTimeout"], 900);
    assert_eq!(desired["status"]["connectionTimeout"], 30);
    let after: Value = serde_json::from_slice(&store.load_raw("ftp")?.context("staged capacity")?)?;
    assert_eq!(after["maxConnections"], 1);
    assert_eq!(after["idleTimeout"], 2);
    assert_eq!(after["connectionTimeout"], 1);
    assert_eq!(after["users"], users);
    let history = store.versions("ftp")?;
    assert_eq!(history.len(), 1);
    assert_eq!(store.read_version("ftp", &history[0].id)?, before);

    let raw = store.load_raw("ftp")?;
    assert_eq!(
        http(admin, Method::PUT, SETTINGS, Some(&write), Some(&request))
            .await?
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(store.load_raw("ftp")?, raw);
    assert_eq!(store.versions("ftp")?.len(), 1);
    let mut second = BufReader::new(timeout(DEADLINE, TcpStream::connect(ftp)).await??);
    reply(&mut second, "220 ").await?;
    tokio::time::sleep(Duration::from_millis(2100)).await;
    send(&mut first, "NOOP\r\n", "200 ").await?;
    send(&mut second, "NOOP\r\n", "200 ").await?;
    assert_eq!(wait_for_connections(admin, 2).await?["maxConnections"], 2);
    fgate.kill().await?;

    let (mut fgate, admin, _stderr) = start(&directory).await?;
    let loaded = wait_for_connections(admin, 0).await?;
    assert_eq!(loaded["maxConnections"], 1);
    assert_eq!(loaded["idleTimeout"], 2);
    assert_eq!(loaded["connectionTimeout"], 1);
    let mut unauthenticated = BufReader::new(timeout(DEADLINE, TcpStream::connect(ftp)).await??);
    reply(&mut unauthenticated, "220 ").await?;
    timeout(
        Duration::from_secs(5),
        reply(&mut unauthenticated, "421 Authentication timeout."),
    )
    .await??;
    let after_auth_timeout = wait_for_connections(admin, 0).await?;
    assert_eq!(after_auth_timeout["activeDataTransfers"], 0);
    assert_eq!(after_auth_timeout["dataIdleTimeouts"], 0);
    let mut control = BufReader::new(timeout(DEADLINE, TcpStream::connect(ftp)).await??);
    reply(&mut control, "220 ").await?;
    send(&mut control, "USER local\r\n", "331 ").await?;
    send(&mut control, "PASS Fixture-local-FTP\r\n", "230 ").await?;
    let mut excess = timeout(DEADLINE, TcpStream::connect(ftp)).await??;
    let rejected = timeout(DEADLINE, excess.read(&mut [0])).await?;
    assert!(
        matches!(&rejected, Ok(0))
            || rejected
                .as_ref()
                .is_err_and(|error| error.kind() == std::io::ErrorKind::ConnectionReset),
        "{rejected:?}"
    );
    assert_eq!(wait_for_connections(admin, 1).await?["maxConnections"], 1);
    send(&mut control, "QUIT\r\n", "221 ").await?;
    wait_for_connections(admin, 0).await?;
    let mut replacement = BufReader::new(timeout(DEADLINE, TcpStream::connect(ftp)).await??);
    reply(&mut replacement, "220 ").await?;
    send(&mut replacement, "USER local\r\n", "331 ").await?;
    send(&mut replacement, "PASS Fixture-local-FTP\r\n", "230 ").await?;
    send(&mut replacement, "EPSV\r\n", "229 ").await?;
    send(&mut replacement, "RETR fixture.txt\r\n", "150 ").await?;
    timeout(
        Duration::from_secs(5),
        reply(
            &mut replacement,
            "425 Can't open data connection: passive data connection timed out.",
        ),
    )
    .await??;
    let after_passive_timeout = wait_for_connections(admin, 1).await?;
    assert_eq!(after_passive_timeout["activeDataTransfers"], 0);
    assert_eq!(after_passive_timeout["dataIdleTimeouts"], 0);
    assert_eq!(after_passive_timeout["dataBytesReceived"], 0);
    assert_eq!(after_passive_timeout["dataBytesSent"], 0);
    let passive = send(&mut replacement, "EPSV\r\n", "229 ").await?;
    let port = passive.split('|').nth(3).context("EPSV port")?.parse()?;
    let mut stalled = timeout(DEADLINE, TcpStream::connect((ftp.ip(), port))).await??;
    send(&mut replacement, "STOR stalled.txt\r\n", "150 ").await?;
    timeout(DEADLINE, stalled.write_all(b"partial")).await??;
    timeout(Duration::from_secs(2), async {
        loop {
            let (status, body) = get(admin, STATUS, Some(&read)).await?;
            assert_eq!(status, StatusCode::OK);
            let live: Value = serde_json::from_slice(&body)?;
            if live["activeDataTransfers"] == 1 {
                assert_eq!(live["activeConnections"], 1);
                assert_eq!(live["dataIdleTimeouts"], 0);
                break Ok::<_, anyhow::Error>(());
            }
            assert_eq!(live["dataIdleTimeouts"], 0);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("observe active FTP data transfer before its idle deadline")??;
    timeout(Duration::from_secs(5), reply(&mut replacement, "426 ")).await??;
    assert_eq!(timeout(DEADLINE, stalled.read(&mut [0])).await??, 0);
    assert_eq!(std::fs::read(share.join("stalled.txt"))?, b"partial");
    let after_data_timeout = wait_for_connections(admin, 1).await?;
    assert_eq!(after_data_timeout["activeDataTransfers"], 0);
    assert_eq!(after_data_timeout["dataIdleTimeouts"], 1);
    assert_eq!(after_data_timeout["dataBytesReceived"], b"partial".len());
    assert_eq!(after_data_timeout["dataBytesSent"], 0);
    send(&mut replacement, "NOOP\r\n", "200 ").await?;
    timeout(
        Duration::from_secs(5),
        reply(&mut replacement, "421 Idle timeout"),
    )
    .await??;
    let after_control_timeout = wait_for_connections(admin, 0).await?;
    assert_eq!(after_control_timeout["activeDataTransfers"], 0);
    assert_eq!(after_control_timeout["dataIdleTimeouts"], 1);
    let mut after_expiry = BufReader::new(timeout(DEADLINE, TcpStream::connect(ftp)).await??);
    reply(&mut after_expiry, "220 ").await?;
    fgate.kill().await?;
    Ok(())
}
