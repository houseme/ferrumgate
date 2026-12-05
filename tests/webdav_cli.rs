#![cfg(all(unix, feature = "mod-webdav"))]

use std::{
    io,
    net::SocketAddr,
    path::Path,
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use fg_auth::token::{TokenInput, TokenManager};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Full};
use hyper::{HeaderMap, Method, Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use rcgen::{CertificateParams, KeyPair};
use rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs, pki_types::ServerName};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::timeout,
};
use tokio_rustls::TlsConnector;

const DEADLINE: Duration = Duration::from_secs(10);

async fn call(
    address: SocketAddr,
    method: Method,
    path: &str,
    authorization: Option<&str>,
) -> Result<(StatusCode, Bytes)> {
    let (status, _, bytes) = request(address, method, path, authorization, None).await?;
    Ok((status, bytes))
}

async fn request(
    address: SocketAddr,
    method: Method,
    path: &str,
    authorization: Option<&str>,
    json: Option<&Value>,
) -> Result<(StatusCode, HeaderMap, Bytes)> {
    request_with_credential(
        address,
        method,
        path,
        authorization.map(|value| (header::AUTHORIZATION, value)),
        json,
    )
    .await
}

async fn request_with_credential(
    address: SocketAddr,
    method: Method,
    path: &str,
    credential: Option<(header::HeaderName, &str)>,
    json: Option<&Value>,
) -> Result<(StatusCode, HeaderMap, Bytes)> {
    request_with_headers(address, method, path, credential, &[], json).await
}

async fn request_with_headers(
    address: SocketAddr,
    method: Method,
    path: &str,
    credential: Option<(header::HeaderName, &str)>,
    headers: &[(header::HeaderName, &str)],
    json: Option<&Value>,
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
        if let Some((name, value)) = credential {
            request = request.header(name, value);
        }
        for (name, value) in headers {
            request = request.header(name, *value);
        }
        let body = if let Some(value) = json {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Bytes::from(serde_json::to_vec(value)?)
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

async fn start(directory: &Path) -> Result<(Child, SocketAddr)> {
    let mut fgate = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(directory)
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env_remove("FERRUMGATE_DEMO")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stderr = BufReader::new(fgate.stderr.take().context("fgate stderr")?).lines();
    let admin = timeout(DEADLINE, async {
        while let Some(line) = stderr.next_line().await? {
            if line.contains("management ready") {
                return line
                    .split_whitespace()
                    .find_map(|entry| entry.strip_prefix("listen="))
                    .context("management address")?
                    .parse::<SocketAddr>()
                    .map_err(anyhow::Error::from);
            }
        }
        anyhow::bail!("fgate did not start management")
    })
    .await??;
    Ok((fgate, admin))
}

async fn stop(child: &mut Child) -> Result<()> {
    assert!(
        Command::new("kill")
            .args([
                "-TERM",
                &child.id().context("fgate process id")?.to_string()
            ])
            .status()
            .await?
            .success()
    );
    assert!(timeout(DEADLINE, child.wait()).await??.success());
    Ok(())
}

async fn wait_for_listener(admin: SocketAddr, target: SocketAddr, bearer: &str) -> Result<()> {
    if let Some(error) = listener_startup_error(admin, target, bearer).await? {
        anyhow::bail!("{error}");
    }
    Ok(())
}

async fn listener_startup_error(
    admin: SocketAddr,
    target: SocketAddr,
    bearer: &str,
) -> Result<Option<String>> {
    timeout(DEADLINE, async {
        loop {
            let (code, body) = call(admin, Method::GET, "/api/webdav/status", Some(bearer)).await?;
            assert_eq!(code, StatusCode::OK);
            let status: Value = serde_json::from_slice(&body)?;
            if status["running"] == true {
                assert_eq!(status["listen"], target.to_string());
                return Ok(None);
            }
            if let Some(error) = status.get("lastError") {
                return Ok(Some(
                    error.as_str().context("WebDAV startup error")?.to_owned(),
                ));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?
}

fn webdav_bind_conflict(target: SocketAddr, error: &str) -> bool {
    error
        .strip_prefix(&format!("bind WebDAV listener on {target}: "))
        .and_then(|error| error.strip_suffix(')'))
        .and_then(|error| error.rsplit_once(" (os error "))
        .and_then(|(_, code)| code.parse::<i32>().ok())
        .is_some_and(|code| io::Error::from_raw_os_error(code).kind() == io::ErrorKind::AddrInUse)
}

#[test]
fn tls_fixture_retries_only_a_confirmed_local_port_conflict() -> Result<()> {
    let held = std::net::TcpListener::bind("127.0.0.1:0")?;
    let target = held.local_addr()?;
    let error = std::net::TcpListener::bind(target).expect_err("fixture listener owns the port");
    assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
    let status = format!("bind WebDAV listener on {target}: {error}");
    assert!(webdav_bind_conflict(target, &status));
    assert!(!webdav_bind_conflict("127.0.0.1:0".parse()?, &status));
    assert!(!webdav_bind_conflict(target, "TLS certificate unavailable"));
    Ok(())
}

#[tokio::test]
async fn webdav_directory_tls_uses_live_gateway_sni_certificates() -> Result<()> {
    const NAME: &str = "webdav.fixture.test";
    const MAX_BIND_ATTEMPTS: u8 = 3;
    let temporary = tempfile::tempdir()?;
    let directory = temporary.path().join("private");
    let store = ConfigStore::open(&directory)?;
    std::fs::write(temporary.path().join("visible.txt"), "fixture TLS file")?;
    let mut settings = json!({
        "enable": true, "tls": true, "sharedUsers": true,
        "users": [{"name": "shared", "root": temporary.path(), "readOnly": true,
            "password": bcrypt::hash("Fixture-WebDAV-credential", 4)?}]
    });
    store.save(
        "fileusers",
        &json!({"selfServicePassword": true, "users": [{
            "name": "tls-rotate", "root": temporary.path(), "readOnly": true,
            "password": bcrypt::hash("fixture-old-password", 4)?
        }]}),
    )?;
    let key = KeyPair::generate()?;
    let certificate =
        CertificateParams::new(vec![NAME.into(), "127.0.0.1".into()])?.self_signed(&key)?;
    let publish = |certificate: &rcgen::Certificate, key: &KeyPair| -> Result<()> {
        store.save(
            "ssl",
            &json!({"settings": {"enable": false}, "certs":[{
            "key": "fixture", "remark": "fixture", "source": "upload", "enable": true,
                "certPem": certificate.pem(), "keyPem": key.serialize_pem()
            }]}),
        )?;
        Ok(())
    };
    publish(&certificate, &key)?;
    let next_key = KeyPair::generate()?;
    let next_cert = CertificateParams::new(vec![NAME.into()])?.self_signed(&next_key)?;
    let tokens = TokenManager::open(store.clone(), ["webdav".into()], Instant::now())?;
    let (_, token) = tokens.create(
        TokenInput {
            name: "webdav-tls-checker".into(),
            scopes: vec!["webdav:read".into(), "webdav:write".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    drop(tokens);
    let bearer = format!("Bearer {token}");
    let mut remaining = MAX_BIND_ATTEMPTS;
    let (mut fgate, admin, address) = loop {
        let reserved = TcpListener::bind("127.0.0.1:0").await?;
        let address = reserved.local_addr()?;
        settings["port"] = json!(address.port());
        store.save("webdav", &settings)?;
        drop(reserved);

        let (mut fgate, admin) = start(&directory).await?;
        let Some(error) = listener_startup_error(admin, address, &bearer).await? else {
            break (fgate, admin, address);
        };
        stop(&mut fgate).await?;
        remaining -= 1;
        if remaining == 0 || !webdav_bind_conflict(address, &error) {
            anyhow::bail!("{error}");
        }
    };

    let mut roots = RootCertStore::empty();
    roots.add(certificate.der().clone())?;
    roots.add(next_cert.der().clone())?;
    let mut client = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.resumption = rustls::client::Resumption::disabled();
    let connector = TlsConnector::from(Arc::new(client));
    let connect = async |name: &'static str| -> Result<_> {
        timeout(DEADLINE, async {
            let socket = TcpStream::connect(address).await?;
            Ok(connector
                .connect(ServerName::try_from(name)?, socket)
                .await?)
        })
        .await?
    };
    assert!(
        call(address, Method::GET, "/visible.txt", None)
            .await
            .is_err()
    );
    assert!(connect("127.0.0.1").await.is_err());
    assert!(connect("unknown.fixture.test").await.is_err());

    let credentials = "Basic c2hhcmVkOkZpeHR1cmUtV2ViREFWLWNyZWRlbnRpYWw=";
    for (authorization, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(credentials), StatusCode::OK),
    ] {
        let stream = connect(NAME).await?;
        assert_eq!(
            stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|chain| chain.first()),
            Some(certificate.der())
        );
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let mut request = Request::get("/visible.txt")
            .header(header::HOST, NAME)
            .header(header::CONNECTION, "close");
        if let Some(value) = authorization {
            request = request.header(header::AUTHORIZATION, value);
        }
        let response = timeout(
            DEADLINE,
            sender.send_request(request.body(Full::new(Bytes::new()))?),
        )
        .await??;
        assert_eq!(response.status(), expected);
        if expected == StatusCode::OK {
            assert_eq!(
                response.into_body().collect().await?.to_bytes(),
                "fixture TLS file"
            );
        }
    }
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(connect(NAME).await?)).await?;
    tokio::spawn(connection);
    let old = "Basic dGxzLXJvdGF0ZTpmaXh0dXJlLW9sZC1wYXNzd29yZA==";
    let new = "Basic dGxzLXJvdGF0ZTpmaXh0dXJlLW5ldy1wYXNzd29yZA==";
    for (scheme, expected) in [
        ("http", StatusCode::FORBIDDEN),
        ("https", StatusCode::NO_CONTENT),
    ] {
        let response = timeout(
            DEADLINE,
            sender.send_request(
                Request::post("/__ferrumgate_auth/password")
                    .header(header::HOST, NAME)
                    .header(header::ORIGIN, format!("{scheme}://{NAME}"))
                    .header(header::AUTHORIZATION, old)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(
                        br#"{"newPassword":"fixture-new-password"}"#,
                    )))?,
            ),
        )
        .await??;
        assert_eq!(response.status(), expected);
        response.into_body().collect().await?;
    }
    for (authorization, expected) in [(old, StatusCode::UNAUTHORIZED), (new, StatusCode::OK)] {
        let response = timeout(
            DEADLINE,
            sender.send_request(
                Request::get("/visible.txt")
                    .header(header::HOST, NAME)
                    .header(header::AUTHORIZATION, authorization)
                    .body(Full::new(Bytes::new()))?,
            ),
        )
        .await??;
        assert_eq!(response.status(), expected);
        response.into_body().collect().await?;
    }
    drop(sender);
    let (status, _, body) = request(
        admin,
        Method::POST,
        "/api/webdav/settings/check",
        Some(&bearer),
        Some(&json!({"tls":true,"port":address.port(),"serverName":NAME})),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"valid":true,"issues":[]})
    );

    publish(&next_cert, &next_key)?;
    assert!(
        Command::new("kill")
            .args(["-HUP", &fgate.id().context("fgate pid")?.to_string()])
            .status()
            .await?
            .success()
    );
    timeout(DEADLINE, async {
        loop {
            let stream = connect(NAME).await?;
            if stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|chain| chain.first())
                == Some(next_cert.der())
            {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    stop(&mut fgate).await
}

#[tokio::test]
async fn webdav_directory_configuration_serves_shared_users_and_drains() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let directory = temporary.path().join("private");
    let store = ConfigStore::open(&directory)?;
    let password = "Fixture-WebDAV-credential";
    let users = json!({"selfServicePassword": true, "users": [{
        "name": "shared", "password": bcrypt::hash(password, 4)?,
        "root": temporary.path(), "readOnly": true, "remark": "before"
    }]});
    store.save("fileusers", &users)?;
    store.save(
        "account",
        &json!({
            "username": "operator", "passwordHash": bcrypt::hash("Admin-WebDAV-fixture$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-webdav-tests"
        }),
    )?;
    std::fs::write(temporary.path().join("visible.txt"), "fixture file")?;
    std::fs::write(directory.join("protected.txt"), "protected fixture")?;
    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let dav = reserved.local_addr()?;
    let reserved_next = TcpListener::bind("127.0.0.1:0").await?;
    let next = reserved_next.local_addr()?;
    let local_password = bcrypt::hash("fixture-local-only", 4)?;
    store.save(
        "webdav",
        &json!({
            "enable": true, "port": dav.port(), "sharedUsers": true,
            "users": [{"name": "local", "root": temporary.path(),
                "readOnly": true, "password": local_password}]
        }),
    )?;
    let tokens = TokenManager::open(
        store.clone(),
        ["webdav".into(), "fileusers".into()],
        Instant::now(),
    )?;
    let (_, token) = tokens.create(
        TokenInput {
            name: "webdav-reader".into(),
            scopes: vec!["webdav:read".into(), "fileusers:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    let (_, writer) = tokens.create(
        TokenInput {
            name: "webdav-settings-writer".into(),
            scopes: vec!["webdav:write".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    let (_, fileuser_writer) = tokens.create(
        TokenInput {
            name: "fileuser-remark-writer".into(),
            scopes: vec!["fileusers:write".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    drop(tokens);
    drop(reserved);

    let (mut fgate, admin) = start(&directory).await?;
    let bearer = format!("Bearer {token}");
    let writer = format!("Bearer {writer}");
    let fileuser_writer = format!("Bearer {fileuser_writer}");
    let status_path = "/api/webdav/status";
    assert_eq!(
        call(admin, Method::GET, status_path, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    wait_for_listener(admin, dav, &bearer).await?;
    let (code, body) = call(admin, Method::GET, "/api/fileusers", Some(&bearer)).await?;
    assert_eq!(code, StatusCode::OK);
    let view: Value = serde_json::from_slice(&body)?;
    assert_eq!(view["users"][0]["name"], "shared");
    assert_eq!(view["users"][0]["password"], "********");
    assert_eq!(view["users"][0]["services"], json!(["webdav"]));
    assert_eq!(view["users"][0]["remark"], "before");
    assert_eq!(view["users"][0]["root"], users["users"][0]["root"]);

    let before_users = store.load_raw("fileusers")?.context("shared users")?;
    let summary_path = "/api/fileusers/summary";
    for (credential, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(writer.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            call(admin, Method::GET, summary_path, credential).await?.0,
            expected,
        );
    }
    let (status, summary) = call(admin, Method::GET, summary_path, Some(&bearer)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&summary)?,
        json!({"configurationValid": true, "users": [{"name": "shared", "serviceCount": 1}]}),
    );
    let summary_text = std::str::from_utf8(&summary)?;
    let root_bytes = serde_json::to_string(&users["users"][0]["root"])?;
    for forbidden in [
        "\"root\"",
        "\"mounts\"",
        "\"password\"",
        root_bytes.as_str(),
        password,
    ] {
        assert!(!summary_text.contains(forbidden));
    }
    assert_eq!(
        store.load_raw("fileusers")?.as_deref(),
        Some(before_users.as_slice())
    );

    let remark_path = "/api/fileusers/SHARED/remark";
    let update = json!({"remark":"  after  "});
    for (credential, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(bearer.as_str()), StatusCode::FORBIDDEN),
        (Some(writer.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            request(admin, Method::PUT, remark_path, credential, Some(&update))
                .await?
                .0,
            expected,
        );
    }
    for invalid in [
        json!({"remark":"after","password":"replacement"}),
        json!({"remark":"x".repeat(513)}),
        json!({"remark":"invalid\nremark"}),
    ] {
        assert_eq!(
            request(
                admin,
                Method::PUT,
                remark_path,
                Some(&fileuser_writer),
                Some(&invalid)
            )
            .await?
            .0,
            StatusCode::BAD_REQUEST,
        );
    }
    assert_eq!(
        request(
            admin,
            Method::PUT,
            "/api/fileusers/missing/remark",
            Some(&fileuser_writer),
            Some(&update),
        )
        .await?
        .0,
        StatusCode::NOT_FOUND,
    );
    assert_eq!(
        store.load_raw("fileusers")?.as_deref(),
        Some(before_users.as_slice())
    );
    assert!(store.versions("fileusers")?.is_empty());
    let (status, headers, body) = request(
        admin,
        Method::PUT,
        remark_path,
        Some(&fileuser_writer),
        Some(&update),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"remark":"after"})
    );
    let mut expected = users;
    expected["users"][0]["remark"] = "after".into();
    let persisted = store.load_raw("fileusers")?.context("saved shared users")?;
    assert_eq!(serde_json::from_slice::<Value>(&persisted)?, expected);
    let versions = store.versions("fileusers")?;
    assert_eq!(versions.len(), 1);
    assert_eq!(
        store.read_version("fileusers", &versions[0].id)?,
        before_users
    );
    let (status, headers, _) = request(
        admin,
        Method::PUT,
        remark_path,
        Some(&fileuser_writer),
        Some(&update),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(store.versions("fileusers")?.len(), 1);
    let (_, body) = call(admin, Method::GET, "/api/fileusers", Some(&bearer)).await?;
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?["users"][0]["remark"],
        "before"
    );

    assert_eq!(
        call(dav, Method::GET, "/visible.txt", None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    // The fixture's shared username and password encoded for HTTP Basic.
    let credentials = "Basic c2hhcmVkOkZpeHR1cmUtV2ViREFWLWNyZWRlbnRpYWw=";
    let (code, content) = call(dav, Method::GET, "/visible.txt", Some(credentials)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(content, "fixture file");
    let code = call(
        dav,
        Method::GET,
        "/private/protected.txt",
        Some(credentials),
    )
    .await?
    .0;
    assert!(matches!(
        code,
        StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
    ));
    assert_eq!(
        call(dav, Method::PUT, "/forbidden.txt", Some(credentials))
            .await?
            .0,
        StatusCode::FORBIDDEN
    );

    let settings_path = "/api/webdav/settings";
    let before = store.load_raw("webdav")?.context("WebDAV settings")?;
    let check_path = "/api/webdav/settings/check";
    let check_plain = json!({"listenIp":"::1","port":next.port(),"tls":false});
    for (credential, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(bearer.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            request(
                admin,
                Method::POST,
                check_path,
                credential,
                Some(&check_plain)
            )
            .await?
            .0,
            expected,
        );
    }
    // The candidate port is still reserved. A metadata-only check
    // neither starts a listener nor treats that reservation as an error.
    let (status, _, body) = request(
        admin,
        Method::POST,
        check_path,
        Some(&writer),
        Some(&check_plain),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"valid":true,"issues":[]})
    );
    for (proposal, issues) in [
        (
            json!({"listenIp":"127.0.0.1","port":next.port(),"tls":true,"serverName":"fixture-reference.example.test"}),
            json!(["tlsProviderUnavailable"]),
        ),
        (
            json!({"listenIp":"0.0.0.0","port":0,"tls":true,"serverName":"fixture-invalid/reference"}),
            json!([
                "tlsProviderUnavailable",
                "nonLoopbackAddress",
                "invalidPort",
                "invalidServerName"
            ]),
        ),
        (
            json!({"port":next.port(),"tls":false,"serverName":"fixture-reference.example.test"}),
            json!(["serverNameRequiresTls"]),
        ),
    ] {
        let (status, headers, body) = request(
            admin,
            Method::POST,
            check_path,
            Some(&writer),
            Some(&proposal),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert!(!headers.contains_key("x-ferrumgate-activation"));
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!({"valid":false,"issues":issues})
        );
    }
    assert_eq!(
        request(
            admin,
            Method::POST,
            check_path,
            Some(&writer),
            Some(&json!({
                "port":next.port(), "tls":true, "certificateFile":"fixture-certificate-path"
            }))
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        store.load_raw("webdav")?.as_deref(),
        Some(before.as_slice())
    );
    assert!(store.versions("webdav")?.is_empty());
    assert_eq!(
        call(dav, Method::GET, "/visible.txt", Some(credentials))
            .await?
            .0,
        StatusCode::OK
    );

    for (credential, status) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(bearer.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            request(
                admin,
                Method::PUT,
                settings_path,
                credential,
                Some(&json!({"enable": false}))
            )
            .await?
            .0,
            status,
        );
    }
    for invalid in [
        json!({"listenIp": "0.0.0.0"}),
        json!({"port": 0}),
        json!({"tls": true}),
        json!({"sharedUsers": false}),
        json!({"users":[]}),
    ] {
        assert_eq!(
            request(
                admin,
                Method::PUT,
                settings_path,
                Some(&writer),
                Some(&invalid)
            )
            .await?
            .0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        store.load_raw("webdav")?.as_deref(),
        Some(before.as_slice())
    );
    assert!(store.versions("webdav")?.is_empty());
    let (status, body) = call(admin, Method::GET, settings_path, Some(&bearer)).await?;
    assert_eq!(status, StatusCode::OK);
    let mut desired: Value = serde_json::from_slice(&body)?;
    assert_eq!(desired["users"][0]["password"], "********");
    desired["port"] = next.port().into();
    let (status, headers, body) = request(
        admin,
        Method::PUT,
        settings_path,
        Some(&writer),
        Some(&desired),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    let staged: Value = serde_json::from_slice(&body)?;
    assert_eq!(staged["users"][0]["password"], "********");
    assert_eq!(staged["port"], next.port());
    assert_eq!(staged["status"]["listen"], dav.to_string());
    let persisted = store.load_raw("webdav")?.context("staged settings")?;
    let persisted: Value = serde_json::from_slice(&persisted)?;
    assert_eq!(persisted["users"][0]["password"], local_password);
    let versions = store.versions("webdav")?;
    assert_eq!(versions.len(), 1);
    assert_eq!(store.read_version("webdav", &versions[0].id)?, before);
    let (status, headers, _) = request(
        admin,
        Method::PUT,
        settings_path,
        Some(&writer),
        Some(&staged),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(store.versions("webdav")?.len(), 1);
    assert_eq!(
        call(dav, Method::GET, "/visible.txt", Some(credentials))
            .await?
            .0,
        StatusCode::OK
    );

    let password_path = "/api/fileusers/SHARED/password";
    let new_password = "Fixture-WebDAV-rotated-123!";
    let rotation = json!({"password":new_password});
    let before_rotation = store.load_raw("fileusers")?.context("shared users")?;
    for (credential, denied) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(bearer.as_str()), StatusCode::FORBIDDEN),
        (Some(writer.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            request(
                admin,
                Method::PUT,
                password_path,
                credential,
                Some(&rotation)
            )
            .await?
            .0,
            denied,
        );
    }
    for invalid in [
        json!({"password":"********"}),
        json!({"password":"é".repeat(37)}),
        json!({"password":new_password,"root":"/"}),
    ] {
        assert_eq!(
            request(
                admin,
                Method::PUT,
                password_path,
                Some(&fileuser_writer),
                Some(&invalid)
            )
            .await?
            .0,
            StatusCode::BAD_REQUEST,
        );
    }
    assert_eq!(
        store.load_raw("fileusers")?.as_deref(),
        Some(before_rotation.as_slice())
    );
    let (status, headers, body) = request(
        admin,
        Method::PUT,
        password_path,
        Some(&fileuser_writer),
        Some(&rotation),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(serde_json::from_slice::<Value>(&body)?, json!({"ok":true}));
    let mut staged: Value = serde_json::from_slice(
        &store
            .load_raw("fileusers")?
            .context("rotated shared users")?,
    )?;
    let staged_hash = staged["users"][0]["password"]
        .as_str()
        .context("staged hash")?;
    assert!(bcrypt::verify(new_password, staged_hash)?);
    assert!(!bcrypt::verify(password, staged_hash)?);
    staged["users"][0]["password"] = expected["users"][0]["password"].clone();
    assert_eq!(staged, expected);
    let history = store.versions("fileusers")?;
    assert_eq!(history.len(), 2);
    assert!(history.iter().any(|version| {
        store
            .read_version("fileusers", &version.id)
            .is_ok_and(|bytes| bytes == before_rotation)
    }));

    let read_only_path = "/api/fileusers/SHARED/read-only";
    let writable = json!({"readOnly":false});
    let before_policy = store
        .load_raw("fileusers")?
        .context("shared users before policy")?;
    for (credential, denied) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(bearer.as_str()), StatusCode::FORBIDDEN),
        (Some(writer.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            request(
                admin,
                Method::PUT,
                read_only_path,
                credential,
                Some(&writable)
            )
            .await?
            .0,
            denied,
        );
    }
    for (invalid, expected) in [
        (json!({"readOnly":"false"}), StatusCode::BAD_REQUEST),
        (
            json!({"readOnly":false,"root":"/"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"readOnly":false,"extra":"x".repeat(1024)}),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        assert_eq!(
            request(
                admin,
                Method::PUT,
                read_only_path,
                Some(&fileuser_writer),
                Some(&invalid)
            )
            .await?
            .0,
            expected,
        );
    }
    assert_eq!(
        store.load_raw("fileusers")?.as_deref(),
        Some(before_policy.as_slice())
    );
    assert_eq!(store.versions("fileusers")?.len(), 2);
    for changed in [true, false] {
        let (status, headers, body) = request(
            admin,
            Method::PUT,
            read_only_path,
            Some(&fileuser_writer),
            Some(&writable),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get("x-ferrumgate-activation")
                .and_then(|value| value.to_str().ok()),
            changed.then_some("restart"),
        );
        assert_eq!(serde_json::from_slice::<Value>(&body)?, writable);
    }
    let mut expected: Value = serde_json::from_slice(&before_policy)?;
    expected["users"][0]["readOnly"] = false.into();
    assert_eq!(
        serde_json::from_slice::<Value>(&store.load_raw("fileusers")?.context("saved policy")?)?,
        expected
    );
    let history = store.versions("fileusers")?;
    assert_eq!(history.len(), 3);
    assert!(history.iter().any(|version| {
        store
            .read_version("fileusers", &version.id)
            .is_ok_and(|bytes| bytes == before_policy)
    }));
    assert_eq!(
        call(dav, Method::PUT, "/still-read-only.txt", Some(credentials))
            .await?
            .0,
        StatusCode::FORBIDDEN,
    );
    assert!(!temporary.path().join("still-read-only.txt").exists());

    // The live store keeps its previous snapshot until the next startup.
    let new_credentials = "Basic c2hhcmVkOkZpeHR1cmUtV2ViREFWLXJvdGF0ZWQtMTIzIQ==";
    assert_eq!(
        call(dav, Method::GET, "/visible.txt", Some(new_credentials))
            .await?
            .0,
        StatusCode::UNAUTHORIZED,
    );
    assert_eq!(
        call(dav, Method::GET, "/visible.txt", Some(credentials))
            .await?
            .0,
        StatusCode::OK,
    );
    stop(&mut fgate).await?;
    assert!(TcpStream::connect(dav).await.is_err());
    drop(reserved_next);
    let (mut restarted, admin) = start(&directory).await?;
    wait_for_listener(admin, next, &bearer).await?;
    let (status, body) = call(admin, Method::GET, "/api/fileusers", Some(&bearer)).await?;
    assert_eq!(status, StatusCode::OK);
    let view: Value = serde_json::from_slice(&body)?;
    assert_eq!(view["users"][0]["remark"], "after");
    assert_eq!(view["users"][0]["password"], "********");
    assert_eq!(view["users"][0]["readOnly"], false);
    assert_eq!(
        call(next, Method::GET, "/visible.txt", Some(credentials))
            .await?
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(next, Method::GET, "/visible.txt", Some(new_credentials))
            .await?
            .0,
        StatusCode::OK,
    );
    let payload = json!({"fixture": true});
    let (status, _, _) = request(
        next,
        Method::PUT,
        "/new-from-shared-user.txt",
        Some(new_credentials),
        Some(&payload),
    )
    .await?;
    assert!(status.is_success(), "{status}");
    assert_eq!(
        std::fs::read(temporary.path().join("new-from-shared-user.txt"))?,
        serde_json::to_vec(&payload)?,
    );
    stop(&mut restarted).await?;
    Ok(())
}

#[tokio::test]
async fn shared_user_creation_and_webdav_only_access_stage_until_restart() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let directory = temporary.path().join("private");
    let share = temporary.path().join("share");
    let protected_alias = temporary.path().join("private-link");
    std::fs::create_dir(&share)?;
    std::fs::write(share.join("visible.txt"), "fixture file")?;
    let store = ConfigStore::open(&directory)?;
    std::os::unix::fs::symlink(&directory, &protected_alias)?;
    let admin_password = "Admin-WebDAV-fixture$123";
    store.save(
        "account",
        &json!({
            "username": "operator",
            "passwordHash": bcrypt::hash(admin_password, 4)?,
            "sessionSecret": "fixture-session-secret-for-file-user-create"
        }),
    )?;
    let existing = json!({
        "selfServicePassword": true,
        "users": [{"name":"original","password":bcrypt::hash("fixture-original", 4)?,"root":share,"readOnly":true}]
    });
    store.save("fileusers", &existing)?;
    let original = store
        .load_raw("fileusers")?
        .context("initial shared users")?;
    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let dav = reserved.local_addr()?;
    store.save(
        "webdav",
        &json!({"enable":true,"port":dav.port(),"sharedUsers":true}),
    )?;
    let tokens = TokenManager::open(
        store.clone(),
        ["webdav".into(), "fileusers".into()],
        Instant::now(),
    )?;
    let make_token = |level| -> Result<String> {
        let (_, token) = tokens.create(
            TokenInput {
                name: format!("fixture-{level}"),
                scopes: vec![format!("fileusers:{level}"), "webdav:read".into()],
                disabled: false,
                expires_at: None,
                group: None,
            },
            OffsetDateTime::now_utc(),
        )?;
        Ok(format!("Bearer {token}"))
    };
    let reader = make_token("read")?;
    let writer = make_token("write")?;
    let (_, webdav_writer) = tokens.create(
        TokenInput {
            name: "fixture-webdav-writer".into(),
            scopes: vec!["webdav:write".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    let webdav_writer = format!("Bearer {webdav_writer}");
    drop(tokens);
    drop(reserved);

    let (mut child, admin) = start(&directory).await?;
    wait_for_listener(admin, dav, &reader).await?;
    let (status, document) = call(admin, Method::GET, "/api/openapi.json", Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    let spec: Value = serde_json::from_slice(&document)?;
    let create_spec = &spec["paths"]["/api/fileusers"]["post"];
    assert_eq!(create_spec["x-token-allowed"], false);
    assert!(create_spec["responses"].get("201").is_some());
    let access_spec = &spec["paths"]["/api/webdav/shared-user-access/{name}"];
    assert_eq!(access_spec["get"]["x-required-scope"], "webdav:read");
    assert_eq!(access_spec["put"]["x-required-scope"], "webdav:write");
    let (status, headers, _) = request(
        admin,
        Method::POST,
        "/api/login",
        None,
        Some(&json!({"username":"operator","password":admin_password})),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let cookie = headers[header::SET_COOKIE]
        .to_str()?
        .split(';')
        .next()
        .context("admin login cookie")?;
    let password = "Fixture-WebDAV-created$123!";
    let proposed = json!({"name":"staged","root":share,"password":password});
    for (credential, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(reader.as_str()), StatusCode::FORBIDDEN),
        (Some(writer.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            request(
                admin,
                Method::POST,
                "/api/fileusers",
                credential,
                Some(&proposed)
            )
            .await?
            .0,
            expected
        );
    }
    let create = async |payload: &Value| {
        request_with_credential(
            admin,
            Method::POST,
            "/api/fileusers",
            Some((header::COOKIE, cookie)),
            Some(payload),
        )
        .await
    };
    for invalid in [
        json!({"name":"staged","root":directory,"password":password}),
        json!({"name":"staged","root":protected_alias,"password":password}),
        json!({"name":"staged","root":"relative","password":password}),
        json!({"name":"staged","root":share,"password":"********"}),
        json!({"name":"staged","root":share,"password":password,"readOnly":false}),
    ] {
        let (status, _, body) = create(&invalid).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body:?}");
    }
    assert_eq!(
        store.load_raw("fileusers")?.as_deref(),
        Some(original.as_slice())
    );
    let staging_path = "/api/fileusers/staging";
    assert_eq!(
        call(admin, Method::GET, staging_path, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    let (status, headers, body) =
        request(admin, Method::GET, staging_path, Some(&reader), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    let revision = headers["x-ferrumgate-config-revision"].to_str()?;
    assert_eq!(revision.len(), 45);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"loadedUsers":1,"savedUsers":1,"pending":false})
    );
    for invalid in [
        vec![(header::IF_MATCH, "*")],
        vec![(header::IF_MATCH, revision); 2],
    ] {
        let (status, _, _) = request_with_headers(
            admin,
            Method::POST,
            "/api/fileusers",
            Some((header::COOKIE, cookie)),
            &invalid,
            Some(&proposed),
        )
        .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let if_match = [(header::IF_MATCH, revision)];
    let (status, headers, body) = request_with_headers(
        admin,
        Method::POST,
        "/api/fileusers",
        Some((header::COOKIE, cookie)),
        &if_match,
        Some(&proposed),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "{body:?}");
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"name":"staged","readOnly":true})
    );
    let staged = store.load_raw("fileusers")?.context("staged fileusers")?;
    let saved: Value = serde_json::from_slice(&staged)?;
    assert_eq!(saved["users"][0], existing["users"][0]);
    assert_eq!(saved["selfServicePassword"], true);
    assert_eq!(saved["users"][1]["readOnly"], true);
    let hash = saved["users"][1]["password"]
        .as_str()
        .context("staged bcrypt")?;
    assert!(bcrypt::verify(password, hash)?);
    assert_ne!(password, hash);
    let duplicate = json!({"name":"STAGED","root":share,"password":password});
    assert_eq!(create(&duplicate).await?.0, StatusCode::CONFLICT);
    let (status, _, _) = request_with_headers(
        admin,
        Method::PUT,
        "/api/fileusers/staged/password",
        Some((header::AUTHORIZATION, &writer)),
        &if_match,
        Some(&json!({"password":"fixture-unused-password"})),
    )
    .await?;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let (status, headers, body) =
        request(admin, Method::GET, staging_path, Some(&reader), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(headers["x-ferrumgate-config-revision"], revision);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"loadedUsers":1,"savedUsers":2,"pending":true})
    );
    assert_eq!(
        store.load_raw("fileusers")?.as_deref(),
        Some(staged.as_slice())
    );
    let versions = store.versions("fileusers")?;
    assert_eq!(versions.len(), 1);
    assert_eq!(store.read_version("fileusers", &versions[0].id)?, original);

    // Base64 of the staged account and this test's fixture password.
    let credentials = "Basic c3RhZ2VkOkZpeHR1cmUtV2ViREFWLWNyZWF0ZWQkMTIzIQ==";
    assert_eq!(
        call(dav, Method::GET, "/visible.txt", Some(credentials))
            .await?
            .0,
        StatusCode::UNAUTHORIZED
    );
    stop(&mut child).await?;
    let (mut restarted, admin) = start(&directory).await?;
    wait_for_listener(admin, dav, &reader).await?;
    let (status, body) = call(admin, Method::GET, staging_path, Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"loadedUsers":2,"savedUsers":2,"pending":false})
    );
    let (status, body) = call(dav, Method::GET, "/visible.txt", Some(credentials)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "fixture file");
    assert_eq!(
        call(dav, Method::PUT, "/new.txt", Some(credentials))
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    assert!(!share.join("new.txt").exists());

    let path = "/api/webdav/shared-user-access/STAGED";
    let before = json!({"savedDenied":false,"loadedDenied":false});
    let (status, body) = call(admin, Method::GET, path, Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&body)?, before);
    let deny = json!({"expectedDenied":false,"denied":true});
    for (credential, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(writer.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            request(admin, Method::PUT, path, credential, Some(&deny))
                .await?
                .0,
            expected
        );
    }
    let before_webdav = store
        .load_raw("webdav")?
        .context("initial WebDAV settings")?;
    let access = async |admin, path, payload: &Value| {
        request(
            admin,
            Method::PUT,
            path,
            Some(&webdav_writer),
            Some(payload),
        )
        .await
    };
    assert_eq!(
        access(admin, path, &json!({"denied":true})).await?.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        access(admin, "/api/webdav/shared-user-access/missing", &deny)
            .await?
            .0,
        StatusCode::NOT_FOUND
    );
    let (code, headers, body) = access(admin, path, &deny).await?;
    assert_eq!(code, StatusCode::OK, "{body:?}");
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"savedDenied":true,"loadedDenied":false})
    );
    assert_eq!(access(admin, path, &deny).await?.0, StatusCode::CONFLICT);
    assert_eq!(
        access(admin, "/api/webdav/shared-user-access/original", &deny)
            .await?
            .0,
        StatusCode::CONFLICT,
        "the listener must keep the other shared account"
    );
    let (status, headers, _) =
        access(admin, path, &json!({"expectedDenied":true,"denied":true})).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    let webdav = store
        .load_raw("webdav")?
        .context("staged WebDAV settings")?;
    let saved_webdav: Value = serde_json::from_slice(&webdav)?;
    assert_eq!(saved_webdav["deniedSharedUsers"], json!(["staged"]));
    let webdav_history = store.versions("webdav")?;
    assert_eq!(webdav_history.len(), 1);
    assert_eq!(
        store.read_version("webdav", &webdav_history[0].id)?,
        before_webdav
    );
    assert_eq!(
        store.load_raw("fileusers")?.as_deref(),
        Some(staged.as_slice())
    );
    assert_eq!(store.versions("fileusers")?.len(), 1);
    assert_eq!(
        call(dav, Method::GET, "/visible.txt", Some(credentials))
            .await?
            .0,
        StatusCode::OK
    );

    stop(&mut restarted).await?;
    let (mut denied, admin) = start(&directory).await?;
    wait_for_listener(admin, dav, &reader).await?;
    let (status, body) = call(admin, Method::GET, path, Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"savedDenied":true,"loadedDenied":true})
    );
    // The uppercase spelling uses the same shared username throughout authentication.
    let upper_credentials = "Basic U1RBR0VEOkZpeHR1cmUtV2ViREFWLWNyZWF0ZWQkMTIzIQ==";
    assert_eq!(
        call(dav, Method::GET, "/visible.txt", Some(upper_credentials))
            .await?
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (status, body) = call(admin, Method::GET, "/api/fileusers", Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    let users = serde_json::from_slice::<Value>(&body)?;
    assert_eq!(users["users"][0]["services"], json!(["webdav"]));
    assert_eq!(users["users"][1]["services"], json!([]));

    let (status, headers, body) =
        access(admin, path, &json!({"expectedDenied":true,"denied":false})).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"savedDenied":false,"loadedDenied":true})
    );
    stop(&mut denied).await?;
    let (mut restored, admin) = start(&directory).await?;
    wait_for_listener(admin, dav, &reader).await?;
    assert_eq!(
        call(dav, Method::GET, "/visible.txt", Some(upper_credentials))
            .await?
            .0,
        StatusCode::OK
    );
    assert_eq!(
        store.load_raw("fileusers")?.as_deref(),
        Some(staged.as_slice())
    );
    stop(&mut restored).await?;
    Ok(())
}

#[tokio::test]
async fn webdav_shared_bcrypt_account_rotates_only_its_current_credential() -> Result<()> {
    const PATH: &str = "/__ferrumgate_auth/password";
    const OLD: &str = "Basic YWxpY2U6Zml4dHVyZS1vbGQtcGFzc3dvcmQ=";
    const NEW: &str = "Basic YWxpY2U6Zml4dHVyZS1uZXctcGFzc3dvcmQ=";
    const SHADOW: &str = "Basic c2hhZG93OmZpeHR1cmUtb2xkLXBhc3N3b3Jk";
    const DENIED: &str = "Basic ZGVuaWVkOmZpeHR1cmUtb2xkLXBhc3N3b3Jk";
    const LEGACY: &str = "Basic bGVnYWN5OmZpeHR1cmUtb2xkLXBhc3N3b3Jk";

    let temporary = tempfile::tempdir()?;
    let directory = temporary.path().join("private");
    let store = ConfigStore::open(&directory)?;
    let root = temporary.path();
    std::fs::write(root.join("visible.txt"), "fixture file")?;
    let hash = bcrypt::hash("fixture-old-password", 4)?;
    let mut saved = json!({"selfServicePassword": true, "users": [
        {"name": "Alice", "password": hash, "root": root, "remark": "loaded"},
        {"name": "shadow", "password": hash, "root": root},
        {"name": "denied", "password": hash, "root": root},
        {"name": "legacy", "password": "fixture-old-password", "root": root}
    ]});
    store.save("fileusers", &saved)?;
    let tokens = TokenManager::open(store.clone(), ["webdav".into()], Instant::now())?;
    let (_, token) = tokens.create(
        TokenInput {
            name: "webdav-self-service-reader".into(),
            scopes: vec!["webdav:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    let bearer = format!("Bearer {token}");
    drop(tokens);
    let mut remaining = 3;
    let (mut child, address) = loop {
        let reserved = TcpListener::bind("127.0.0.1:0").await?;
        let address = reserved.local_addr()?;
        store.save(
            "webdav",
            &json!({
                "enable": true, "port": address.port(), "sharedUsers": true,
                "deniedSharedUsers": ["denied"],
                "users": [{"name": "shadow", "password": hash, "root": root}],
                "trustedProxies": ["127.0.0.1/32"]
            }),
        )?;
        drop(reserved);
        let (mut child, admin) = start(&directory).await?;
        let Some(error) = listener_startup_error(admin, address, &bearer).await? else {
            break (child, address);
        };
        stop(&mut child).await?;
        remaining -= 1;
        anyhow::ensure!(
            remaining > 0 && webdav_bind_conflict(address, &error),
            "{error}"
        );
    };
    assert_eq!(
        call(address, Method::GET, "/visible.txt", Some(OLD))
            .await?
            .0,
        StatusCode::OK
    );
    let proposal = json!({"newPassword": "fixture-new-password"});
    let change = |auth| request(address, Method::POST, PATH, auth, Some(&proposal));
    for (auth, status) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(NEW), StatusCode::UNAUTHORIZED),
        (Some(SHADOW), StatusCode::UNAUTHORIZED),
        (Some(DENIED), StatusCode::UNAUTHORIZED),
        (Some(LEGACY), StatusCode::CONFLICT),
    ] {
        let (actual, headers, body) = change(auth).await?;
        assert_eq!(actual, status);
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert!(!body.windows(8).any(|window| window == b"fixture-"));
    }
    assert_eq!(
        request(address, Method::POST, PATH, Some(OLD), None)
            .await?
            .0,
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    assert_eq!(
        request(
            address,
            Method::POST,
            PATH,
            Some(OLD),
            Some(&json!({
                "newPassword": "x".repeat(1024)
            }))
        )
        .await?
        .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    for (header, value) in [
        ("origin", "https://unrelated.fixture.test"),
        ("sec-fetch-site", "cross-site"),
        ("x-forwarded-for", "192.0.2.25"),
    ] {
        let stream = TcpStream::connect(address).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let response = timeout(
            DEADLINE,
            sender.send_request(
                Request::post(PATH)
                    .header(hyper::header::HOST, address.to_string())
                    .header(hyper::header::AUTHORIZATION, OLD)
                    .header(hyper::header::CONTENT_TYPE, "application/json")
                    .header(header, value)
                    .body(Full::new(Bytes::from(serde_json::to_vec(&proposal)?)))?,
            ),
        )
        .await??;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    let mut staged = saved.clone();
    staged["users"][0]["password"] = json!(bcrypt::hash("operator-staged-password", 4)?);
    store.save("fileusers", &staged)?;
    let staged_raw = store.load_raw("fileusers")?;
    assert_eq!(change(Some(OLD)).await?.0, StatusCode::CONFLICT);
    assert_eq!(store.load_raw("fileusers")?, staged_raw);

    saved["users"][0]["remark"] = json!("staged separately");
    saved["users"][2]["readOnly"] = json!(true);
    store.save("fileusers", &saved)?;
    assert_eq!(change(Some(OLD)).await?.0, StatusCode::NO_CONTENT);
    let mut changed: Value =
        serde_json::from_slice(&store.load_raw("fileusers")?.context("saved users")?)?;
    assert!(bcrypt::verify(
        "fixture-new-password",
        changed["users"][0]["password"]
            .as_str()
            .context("new hash")?
    )?);
    changed["users"][0]["password"] = json!(hash);
    // Storage serializes false explicitly for legacy input omitted read-only flags.
    for index in [0, 1, 3] {
        saved["users"][index]["readOnly"] = json!(false);
    }
    assert_eq!(changed, saved);
    assert_eq!(
        call(address, Method::GET, "/visible.txt", Some(OLD))
            .await?
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(address, Method::GET, "/visible.txt", Some(NEW))
            .await?
            .0,
        StatusCode::OK
    );
    let (status, headers, _) = request(
        address,
        Method::POST,
        PATH,
        Some(NEW),
        Some(&json!({
            "newPassword": "fixture-third-password"
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(headers.contains_key(header::RETRY_AFTER));
    stop(&mut child).await?;
    Ok(())
}

#[tokio::test]
async fn explicit_shared_users_mount_metadata_without_webdav() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let directory = temporary.path().join("private");
    let store = ConfigStore::open(&directory)?;
    store.save(
        "account",
        &json!({
            "username": "operator",
            "passwordHash": bcrypt::hash("Admin-WebDAV-fixture$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-file-user-tests"
        }),
    )?;
    let tokens = TokenManager::open(store.clone(), ["fileusers".into()], Instant::now())?;
    let make_token = |scope: &str| -> Result<String> {
        let (_, token) = tokens.create(
            TokenInput {
                name: scope.into(),
                scopes: vec![scope.into()],
                disabled: false,
                expires_at: None,
                group: None,
            },
            OffsetDateTime::now_utc(),
        )?;
        Ok(format!("Bearer {token}"))
    };
    let reader = make_token("fileusers:read")?;
    let writer = make_token("fileusers:write")?;
    drop(tokens);

    let (mut child, admin) = start(&directory).await?;
    let (status, body) = call(admin, Method::GET, "/api/openapi.json", Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    let paths = &serde_json::from_slice::<Value>(&body)?["paths"];
    assert!(paths.get("/api/fileusers").is_none());
    assert!(paths.get("/api/webdav/status").is_none());
    stop(&mut child).await?;

    let initial = json!({
        "selfServicePassword": true,
        "users": [
            {
                "name": "root-user",
                "password": bcrypt::hash("fixture-root-password", 4)?,
                "root": temporary.path().join("unmounted-root"),
                "readOnly": true
            },
            {
                "name": "mount-user",
                "password": bcrypt::hash("fixture-mount-password", 4)?,
                "mounts": [{"name":"test", "path":temporary.path().join("unmounted-mount"), "readOnly":true}],
                "readOnly": false
            }
        ]
    });
    store.save("fileusers", &initial)?;
    let (mut child, admin) = start(&directory).await?;
    let (status, body) = call(admin, Method::GET, "/api/openapi.json", Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    let paths = &serde_json::from_slice::<Value>(&body)?["paths"];
    assert_eq!(
        paths["/api/fileusers"]["get"]["x-required-scope"],
        "fileusers:read"
    );
    assert_eq!(
        paths["/api/fileusers/{name}/remark"]["put"]["x-required-scope"],
        "fileusers:write"
    );
    assert_eq!(
        paths["/api/fileusers/{name}/read-only"]["put"]["x-required-scope"],
        "fileusers:write"
    );
    assert!(paths.get("/api/webdav/status").is_none());
    assert_eq!(
        call(admin, Method::GET, "/api/fileusers", None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    let (status, body) = call(admin, Method::GET, "/api/fileusers", Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    let view: Value = serde_json::from_slice(&body)?;
    let users = view["users"].as_array().context("shared users")?;
    assert_eq!(users.len(), 2);
    for (user, name) in users.iter().zip(["root-user", "mount-user"]) {
        assert_eq!(user["name"], name);
        assert_eq!(user["password"], "********");
        assert!(user.get("root").is_none());
        assert!(user.get("mounts").is_none());
        assert_eq!(user["services"], json!([]));
    }
    let path = "/api/fileusers/mount-user/remark";
    let remark = json!({"remark":"preview"});
    assert_eq!(
        request(admin, Method::PUT, path, Some(&reader), Some(&remark))
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    let (status, headers, body) =
        request(admin, Method::PUT, path, Some(&writer), Some(&remark)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(serde_json::from_slice::<Value>(&body)?, remark);
    let mut expected = initial;
    expected["users"][1]["remark"] = "preview".into();
    let raw = store.load_raw("fileusers")?.context("staged users")?;
    assert_eq!(serde_json::from_slice::<Value>(&raw)?, expected);
    for (name, expected) in [
        ("missing", StatusCode::NOT_FOUND),
        ("mount-user", StatusCode::CONFLICT),
    ] {
        assert_eq!(
            request(
                admin,
                Method::PUT,
                &format!("/api/fileusers/{name}/read-only"),
                Some(&writer),
                Some(&json!({"readOnly":true}))
            )
            .await?
            .0,
            expected,
        );
    }
    assert_eq!(
        store.load_raw("fileusers")?.as_deref(),
        Some(raw.as_slice())
    );
    assert_eq!(store.versions("fileusers")?.len(), 1);
    stop(&mut child).await?;
    Ok(())
}
