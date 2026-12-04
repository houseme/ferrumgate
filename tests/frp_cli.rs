#![cfg(feature = "mod-frp")]

use std::{net::SocketAddr, process::Stdio, time::Duration};

use anyhow::{Context, Result};
use fg_auth::{
    AccountManager,
    token::{TokenInput, TokenManager},
};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::TcpStream,
    process::{Child, Command},
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(10);
const CLIENTS: &str = "/api/frp/clients";
const IMPORT: &str = "/api/frp/import";
#[cfg(unix)]
const SAVED_ENABLE: &str = "/api/frp/clients/012345abcdef/enabled";
#[cfg(unix)]
const STATUS: &str = "/api/frp/status";

async fn start(store: &ConfigStore) -> Result<(Child, SocketAddr)> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(store.dir())
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env_remove("FERRUMGATE_DEMO")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stderr.take().context("fgate stderr")?).lines();
    let address = timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("management ready")
                && let Some(value) = line
                    .split_whitespace()
                    .find_map(|part| part.strip_prefix("listen="))
            {
                return Ok::<_, anyhow::Error>(value.parse::<SocketAddr>()?);
            }
            if line.starts_with("Error:") {
                anyhow::bail!("fgate startup failed: {line}");
            }
        }
        anyhow::bail!("management listener did not start")
    })
    .await??;
    Ok((child, address))
}

async fn request(
    admin: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
) -> Result<(StatusCode, Value)> {
    request_json(admin, method, path, token, None).await
}

async fn request_json(
    admin: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> Result<(StatusCode, Value)> {
    let credentials = token.map(|token| (header::AUTHORIZATION, format!("Bearer {token}")));
    request_with_credentials(admin, method, path, credentials, body).await
}

async fn request_with_credentials(
    admin: SocketAddr,
    method: Method,
    path: &str,
    credentials: Option<(header::HeaderName, String)>,
    body: Option<Value>,
) -> Result<(StatusCode, Value)> {
    timeout(DEADLINE, async move {
        let stream = TcpStream::connect(admin).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, admin.to_string())
            .header(header::CONNECTION, "close");
        if let Some((name, value)) = credentials {
            builder = builder.header(name, value);
        }
        let bytes = if let Some(body) = body {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Bytes::from(serde_json::to_vec(&body)?)
        } else {
            Bytes::new()
        };
        let response = sender.send_request(builder.body(Full::new(bytes))?).await?;
        let status = response.status();
        let bytes = response.into_body().collect().await?.to_bytes();
        let json = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)?
        };
        Ok((status, json))
    })
    .await?
}

fn token(manager: &TokenManager, name: &str, scope: &str) -> Result<String> {
    Ok(manager
        .create(
            TokenInput {
                name: name.into(),
                scopes: vec![scope.into()],
                disabled: false,
                expires_at: None,
                group: None,
            },
            OffsetDateTime::now_utc(),
        )?
        .1)
}

#[tokio::test]
async fn frp_inventory_is_opt_in_scoped_and_keeps_processes_stopped() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    AccountManager::open(store.clone(), Some("Fixture-frp$321"))?;
    let tokens = TokenManager::open(
        store.clone(),
        ["frp".into(), "status".into()],
        std::time::Instant::now(),
    )?;
    let read = token(&tokens, "frp-reader", "frp:read")?;
    let write = token(&tokens, "frp-writer", "frp:write")?;
    let other = token(&tokens, "system-reader", "status:read")?;
    drop(tokens);

    let (mut child, admin) = start(&store).await?;
    let (status, spec) = request(admin, Method::GET, "/api/openapi.json", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(spec["paths"][CLIENTS].is_null());
    assert!(spec["paths"][IMPORT].is_null());
    child.kill().await?;

    store.save(
        "frp",
        &json!({
            "settings": {"frpcPath": "/missing-fixture/frpc", "frpsPath": "/missing-fixture/frps"},
            "install": {"proxy":"https://fixture-secret@example.test", "autoCheck":true},
            "clients": [{
                "key":"012345abcdef", "name":"Fixture client", "enable":true, "protocol":"tcp",
                "serverAddr":"fixture-secret.example.test", "token":"fixture-secret"
            }],
            "servers": [{
                "key":"abcdef012345", "name":"Fixture server", "enable":true,
                "autoFirewall":true, "dashboardPwd":"fixture-secret", "token":"fixture-secret"
            }],
            "proxies": [{
                "key":"aabbccddeeff", "name":"Fixture proxy", "enable":true, "type":"stcp",
                "client":"012345abcdef", "secretKey":"fixture-secret"
            }]
        }),
    )?;
    let before = store.load_raw("frp")?;
    let (mut child, admin) = start(&store).await?;
    assert_eq!(
        request(admin, Method::GET, CLIENTS, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(admin, Method::GET, CLIENTS, Some(&other)).await?.0,
        StatusCode::FORBIDDEN
    );
    for (path, expected) in [
        (CLIENTS, "Fixture client"),
        ("/api/frp/servers", "Fixture server"),
        ("/api/frp/proxies", "Fixture proxy"),
    ] {
        let (status, body) = request(admin, Method::GET, path, Some(&write)).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body[0]["name"], expected);
        assert_eq!(body[0]["enable"], true);
        assert!(!body.to_string().contains("fixture-secret"));
    }
    let (status, settings) = request(admin, Method::GET, "/api/frp/settings", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        settings,
        json!({"frpcPathConfigured":true, "frpsPathConfigured":true})
    );
    let (status, inventory) = request(admin, Method::GET, "/api/frp/status", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(inventory["runtimeAvailable"], false);
    let (_, spec) = request(admin, Method::GET, "/api/openapi.json", Some(&write)).await?;
    assert!(spec["paths"][CLIENTS]["get"].is_object());
    assert!(spec["paths"][CLIENTS]["post"].is_null());
    assert!(spec["paths"]["/api/frp/clients/{key}/secrets"].is_null());
    assert!(spec["paths"]["/api/frp/install"].is_null());
    assert!(
        request(admin, Method::POST, CLIENTS, Some(&write))
            .await?
            .0
            .is_client_error()
    );
    assert!(spec["paths"][IMPORT]["post"].is_object());
    let config = json!({
        "content": "[common]\nbind_port=7001\ntoken=fixture-secret\nunknown=/fixture-secret/path\n"
    });
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(read.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            request_json(admin, Method::POST, IMPORT, token, Some(config.clone()))
                .await?
                .0,
            expected
        );
    }
    let (status, preview) =
        request_json(admin, Method::POST, IMPORT, Some(&write), Some(config)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        preview,
        json!({"clients":[], "servers":[{"bindPort":7001}], "proxies":[], "ignoredCount":1})
    );
    let (status, error) = request_json(
        admin,
        Method::POST,
        IMPORT,
        Some(&write),
        Some(json!({"content": "token = ['fixture-secret'"})),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!error.to_string().contains("fixture-secret"));
    assert_eq!(
        request_json(
            admin,
            Method::POST,
            IMPORT,
            Some(&write),
            Some(json!({"content":"bindPort=7001","apply":{"target":"new"}}))
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request_json(
            admin,
            Method::POST,
            IMPORT,
            Some(&write),
            Some(json!({"content":" ".repeat((128 << 10) + 1)}))
        )
        .await?
        .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(store.load_raw("frp")?, before);
    assert!(!store.data_dir("frp")?.exists());
    child.kill().await?;
    Ok(())
}

#[cfg(unix)]
async fn managed_pid(admin: SocketAddr, read: &str) -> Result<u64> {
    timeout(DEADLINE, async {
        loop {
            let (code, status) = request(admin, Method::GET, STATUS, Some(read)).await?;
            assert_eq!(code, StatusCode::OK);
            assert!(!status.to_string().contains("fixture-frpc-secret"));
            if status["runningClients"] == 1 {
                assert_eq!(status["clients"][0]["key"], "012345abcdef");
                assert_eq!(status["clients"][0]["running"], true);
                return status["clients"][0]["pid"]
                    .as_u64()
                    .context("managed frpc pid");
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?
}

#[cfg(unix)]
async fn wait_for_exit(pid: u64) -> Result<()> {
    let pid = pid.to_string();
    timeout(DEADLINE, async {
        loop {
            let status = Command::new("kill")
                .args(["-0", &pid])
                .stderr(Stdio::null())
                .status()
                .await?;
            if !status.success() {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?
}

#[cfg(unix)]
async fn compile_frp_fixture(executable: &std::path::Path) -> Result<()> {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("crates/fg-frp/tests/fixtures/frp_fixture.rs");
    assert!(
        Command::new(rustc)
            .args(["--edition=2024", "-o"])
            .arg(executable)
            .arg(fixture)
            .status()
            .await?
            .success()
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn managed_frpc_uses_trusted_executable_and_follows_outbound_policy() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let executable = directory.path().join("trusted-frpc");
    compile_frp_fixture(&executable).await?;
    let (accounts, _) = AccountManager::open(store.clone(), Some("Fixture-frp$321"))?;
    accounts.change_credentials("Fixture-frp$321", "operator", "Managed-frpc$123")?;
    let session = accounts
        .login("operator", "Managed-frpc$123")?
        .context("fixture admin session")?;
    drop(accounts);
    let cookie = format!("gately_token={}", session.token);
    let tokens = TokenManager::open(store.clone(), ["frp".into()], std::time::Instant::now())?;
    let read = token(&tokens, "frp-reader", "frp:read")?;
    let write = token(&tokens, "frp-writer", "frp:write")?;
    drop(tokens);
    store.save("ferrumgate", &json!({"restrictOutbound": true}))?;
    store.save(
        "frp",
        &json!({
            "manageClients": true,
            "settings": {"frpcPath": executable, "frpsPath": executable},
            "clients": [{
                "key": "012345abcdef", "name": "fixture", "enable": true,
                "serverAddr": "127.0.0.1", "serverPort": 7000, "token": "fixture-frpc-secret"
            }, {"key": "inactive", "enable": false}],
            "servers": [{
                "key": "abcdef012345", "name": "inventory-only server", "enable": true
            }]
        }),
    )?;

    let (mut child, admin) = start(&store).await?;
    let (code, blocked) = request(admin, Method::GET, STATUS, Some(&read)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(blocked["runtimeAvailable"], true);
    assert_eq!(blocked["readOnly"], true);
    assert_eq!(blocked["runningClients"], 0);
    let rendered = store.data_dir("frp")?.join("frpc-012345abcdef.toml");
    assert!(!rendered.exists());

    let update_policy = |restricted| {
        let cookie = cookie.clone();
        async move {
            let (code, body) = request_with_credentials(
                admin,
                Method::PUT,
                "/api/system/settings",
                Some((header::COOKIE, cookie)),
                Some(json!({"restrictOutbound": restricted})),
            )
            .await?;
            assert_eq!(code, StatusCode::OK, "{body}");
            Ok::<_, anyhow::Error>(())
        }
    };
    update_policy(false).await?;
    let pid = managed_pid(admin, &read).await?;
    assert!(std::fs::read_to_string(&rendered)?.contains("fixture-frpc-secret"));
    assert_eq!(rendered.metadata()?.permissions().mode() & 0o777, 0o600);
    assert!(
        !store
            .data_dir("frp")?
            .join("frps-abcdef012345.toml")
            .exists()
    );

    update_policy(true).await?;
    wait_for_exit(pid).await?;
    let (_, stopped) = request(admin, Method::GET, STATUS, Some(&read)).await?;
    assert_eq!(stopped["runningClients"], 0);
    update_policy(false).await?;
    let resumed_pid = managed_pid(admin, &read).await?;
    let (_, document) = request(admin, Method::GET, "/api/openapi.json", Some(&read)).await?;
    let path = &document["paths"]["/api/frp/clients/{key}/enabled"];
    assert_eq!(path["get"]["x-required-scope"], "frp:read");
    assert_eq!(path["put"]["x-required-scope"], "frp:write");
    assert_eq!(
        request(admin, Method::GET, SAVED_ENABLE, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    let (code, view) = request(admin, Method::GET, SAVED_ENABLE, Some(&read)).await?;
    assert_eq!(code, StatusCode::OK, "{view}");
    assert_eq!(view["enable"], true);
    assert!(!view.to_string().contains("fixture-frpc-secret"));
    let request_body = json!({"enable": false, "revision": view["revision"]});
    assert_eq!(
        request_json(
            admin,
            Method::PUT,
            SAVED_ENABLE,
            Some(&read),
            Some(request_body.clone())
        )
        .await?
        .0,
        StatusCode::FORBIDDEN
    );

    // Editing even unrelated saved fields invalidates an inspected revision.
    let raw = store.load_raw("frp")?.context("fixture configuration")?;
    let mut externally_edited: Value = serde_json::from_slice(&raw)?;
    externally_edited["clients"][1]["remark"] = json!("Keep this external edit");
    store.save("frp", &externally_edited)?;
    let after_external = store.load_raw("frp")?;
    assert_eq!(
        request_json(
            admin,
            Method::PUT,
            SAVED_ENABLE,
            Some(&write),
            Some(request_body)
        )
        .await?
        .0,
        StatusCode::PRECONDITION_FAILED
    );
    let inactive = "/api/frp/clients/inactive/enabled";
    let (code, view) = request(admin, Method::GET, inactive, Some(&read)).await?;
    assert_eq!(code, StatusCode::OK, "{view}");
    assert_eq!(
        request_json(
            admin,
            Method::PUT,
            inactive,
            Some(&write),
            Some(json!({"enable":true, "revision":view["revision"]})),
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST,
        "an invalid startup candidate must not be saved"
    );
    assert_eq!(store.load_raw("frp")?, after_external);

    let (code, view) = request(admin, Method::GET, SAVED_ENABLE, Some(&read)).await?;
    assert_eq!(code, StatusCode::OK, "{view}");
    let (code, response) = request_json(
        admin,
        Method::PUT,
        SAVED_ENABLE,
        Some(&write),
        Some(json!({"enable":false, "revision":view["revision"]})),
    )
    .await?;
    assert_eq!(code, StatusCode::OK, "{response}");
    assert_eq!(response, json!({"enable":false}));
    externally_edited["clients"][0]["enable"] = json!(false);
    let persisted: Value =
        serde_json::from_slice(&store.load_raw("frp")?.context("saved FRP candidate")?)?;
    assert_eq!(persisted, externally_edited);
    assert_eq!(
        managed_pid(admin, &read).await?,
        resumed_pid,
        "staging must preserve the original running process"
    );
    assert!(
        Command::new("kill")
            .args(["-TERM", &child.id().context("fgate pid")?.to_string()])
            .status()
            .await?
            .success()
    );
    assert!(timeout(DEADLINE, child.wait()).await??.success());
    wait_for_exit(resumed_pid).await?;
    let (mut restarted, admin) = start(&store).await?;
    let (code, blocked) = request(admin, Method::GET, STATUS, Some(&read)).await?;
    assert_eq!(code, StatusCode::OK, "{blocked}");
    assert_eq!(blocked["runtimeAvailable"], true);
    assert_eq!(blocked["runningClients"], 0);
    assert_eq!(blocked["clients"], json!([]));
    restarted.kill().await?;
    restarted.wait().await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn managed_frp_restarts_only_observed_pinned_processes() -> Result<()> {
    use sha2::{Digest as _, Sha256};

    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let program = directory.path().join("trusted-frp");
    compile_frp_fixture(&program).await?;
    let digest = hex::encode(Sha256::digest(std::fs::read(&program)?));
    let (accounts, _) = AccountManager::open(store.clone(), Some("Fixture-frp$321"))?;
    accounts.change_credentials("Fixture-frp$321", "operator", "Managed-frp$123")?;
    let session = accounts
        .login("operator", "Managed-frp$123")?
        .context("fixture session")?;
    drop(accounts);
    let cookie = || Some((header::COOKIE, format!("gately_token={}", session.token)));
    let tokens = TokenManager::open(store.clone(), ["frp".into()], std::time::Instant::now())?;
    let bearer = token(&tokens, "frp-writer", "frp:write")?;
    drop(tokens);
    let mut config = json!({
        "manageClients": true, "manageServers": true,
        "settings": {"frpcPath": program, "frpsPath": program, "frpcSha256": digest, "frpsSha256": digest},
        "clients": [{"key":"client","name":"fixture client","enable":true,"serverAddr":"127.0.0.1",
            "serverPort":7000,"token":"loopback-frp-fixture"}],
        "servers": [{"key":"server","name":"fixture server","enable":true,"bindAddr":"127.0.0.1",
            "proxyBindAddr":"127.0.0.1","bindPort":7000,"allowPorts":"8000","autoFirewall":false,
            "token":"loopback-frp-fixture","ipMode":"white","ipList":["127.0.0.1/32"]}]
    });
    store.save("frp", &config)?;
    let (mut child, admin) = start(&store).await?;
    let snapshot = || async {
        timeout(DEADLINE, async {
            loop {
                let (code, view) =
                    request_with_credentials(admin, Method::GET, STATUS, cookie(), None).await?;
                assert_eq!(code, StatusCode::OK, "{view}");
                assert!(!view.to_string().contains("loopback-frp-fixture"));
                if view["runningClients"] == 1 && view["runningServers"] == 1 {
                    return Ok::<_, anyhow::Error>(view);
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await?
    };
    let mut observed = snapshot().await?;
    // The replacement path has no executable. Only the verified private copy can start.
    std::fs::remove_file(&program)?;
    config["clients"][0]["token"] = json!("saved-only-frp-fixture");
    store.save("frp", &config)?;
    let staged = store.load_raw("frp")?;
    let rendered = store.data_dir("frp")?.join("frpc-client.toml");
    let unchanged = std::fs::read(&rendered)?;

    let mut last_request = None;
    for (collection, key, sibling) in [
        ("clients", "client", "servers"),
        ("servers", "server", "clients"),
    ] {
        let path = format!("/api/frp/{collection}/{key}/restart");
        let row = &observed[collection][0];
        assert_eq!(row["restartAvailable"], true);
        let body = json!({"expectedPid": row["pid"], "expectedSince": row["since"]});
        let restart = |credentials, body| {
            request_with_credentials(admin, Method::POST, &path, credentials, Some(body))
        };
        assert_eq!(
            restart(None, body.clone()).await?.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            restart(
                Some((header::AUTHORIZATION, format!("Bearer {bearer}"))),
                body.clone()
            )
            .await?
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            restart(
                cookie(),
                json!({"expectedPid": 0, "expectedSince": row["since"]})
            )
            .await?
            .0,
            StatusCode::BAD_REQUEST
        );
        let wrong_role = &observed[sibling][0];
        assert_eq!(
            restart(
                cookie(),
                json!({"expectedPid": wrong_role["pid"], "expectedSince": wrong_role["since"]})
            )
            .await?
            .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            restart(cookie(), body.clone()).await?,
            (StatusCode::OK, json!({"ok":true}))
        );
        wait_for_exit(row["pid"].as_u64().context("previous fixture PID")?).await?;
        let replaced = snapshot().await?;
        assert_ne!(replaced[collection][0]["since"], row["since"]);
        assert_eq!(replaced[sibling], observed[sibling]);
        assert_eq!(restart(cookie(), body).await?.0, StatusCode::CONFLICT);
        let now = &replaced[collection][0];
        last_request = Some((
            path,
            json!({"expectedPid": now["pid"], "expectedSince": now["since"]}),
        ));
        observed = replaced;
    }
    assert_eq!(store.load_raw("frp")?, staged);
    assert_eq!(std::fs::read(&rendered)?, unchanged);
    assert_eq!(
        request_with_credentials(
            admin,
            Method::PUT,
            "/api/system/settings",
            cookie(),
            Some(json!({"restrictOutbound":true}))
        )
        .await?
        .0,
        StatusCode::OK
    );
    for role in ["clients", "servers"] {
        wait_for_exit(
            observed[role][0]["pid"]
                .as_u64()
                .context("replacement PID")?,
        )
        .await?;
    }
    let (path, body) = last_request.context("server restart request")?;
    assert_eq!(
        request_with_credentials(admin, Method::POST, &path, cookie(), Some(body))
            .await?
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(
        Command::new("kill")
            .args(["-TERM", &child.id().context("fgate pid")?.to_string()])
            .status()
            .await?
            .success()
    );
    assert!(timeout(DEADLINE, child.wait()).await??.success());
    for role in ["frpc", "frps"] {
        assert!(
            !std::fs::read_dir(directory.path())?
                .filter_map(Result::ok)
                .any(|entry| entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(&format!(".{role}-program-")))
        );
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "requires a verified local frp release via FERRUMGATE_FRP_TEST_BIN"]
async fn upstream_frpc_frps_forward_loopback_and_drain() -> Result<()> {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    let release = std::path::PathBuf::from(
        std::env::var_os("FERRUMGATE_FRP_TEST_BIN").context("frp release directory")?,
    );
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let frpc = store.dir().join("frpc");
    let frps = store.dir().join("frps");
    std::fs::copy(release.join("frpc"), &frpc)?;
    std::fs::copy(release.join("frps"), &frps)?;
    let service = TcpListener::bind("127.0.0.1:0").await?;
    let control = TcpListener::bind("127.0.0.1:0").await?;
    let remote = TcpListener::bind("127.0.0.1:0").await?;
    let service_port = service.local_addr()?.port();
    let control_port = control.local_addr()?.port();
    let remote_addr = remote.local_addr()?;
    drop((control, remote));
    let echo = tokio::spawn(async move {
        let (mut socket, _) = service.accept().await?;
        let mut payload = [0; 4];
        socket.read_exact(&mut payload).await?;
        socket.write_all(&payload).await?;
        Ok::<_, std::io::Error>(())
    });
    AccountManager::open(store.clone(), Some("Fixture-frp$321"))?;
    let tokens = TokenManager::open(store.clone(), ["frp".into()], std::time::Instant::now())?;
    let read = token(&tokens, "frp-upstream-reader", "frp:read")?;
    drop(tokens);
    store.save("frp", &json!({
        "manageClients":true, "manageServers":true,
        "settings":{"frpcPath":frpc,"frpsPath":frps},
        "clients":[{"key":"local-client","name":"client","enable":true,"serverAddr":"127.0.0.1",
            "serverPort":control_port,"token":"loopback-frp-test"}],
        "servers":[{"key":"local-server","name":"server","enable":true,"bindAddr":"127.0.0.1",
            "proxyBindAddr":"127.0.0.1","bindPort":control_port,"allowPorts":remote_addr.port().to_string(),
            "autoFirewall":false,"token":"loopback-frp-test","ipMode":"white","ipList":["127.0.0.1/32"]}],
        "proxies":[{"key":"local-proxy","client":"local-client","name":"echo","enable":true,
            "type":"tcp","localIp":"127.0.0.1","localPort":service_port,"remotePort":remote_addr.port()}],
    }))?;
    let (mut child, admin) = start(&store).await?;
    timeout(DEADLINE, async {
        loop {
            if let Ok(mut socket) = TcpStream::connect(remote_addr).await {
                socket.write_all(b"ping").await?;
                let mut payload = [0; 4];
                socket.read_exact(&mut payload).await?;
                assert_eq!(&payload, b"ping");
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await??;
    echo.await??;
    let (_, status) = request(admin, Method::GET, STATUS, Some(&read)).await?;
    assert_eq!(status["runningServers"], 1);
    assert_eq!(status["runningClients"], 1);
    assert!(!status.to_string().contains("loopback-frp-test"));
    assert!(
        Command::new("kill")
            .args(["-TERM", &child.id().context("fgate pid")?.to_string()])
            .status()
            .await?
            .success()
    );
    assert!(timeout(DEADLINE, child.wait()).await??.success());
    assert!(TcpStream::connect(remote_addr).await.is_err());
    let fg_config::Loaded::Found(mut config) = store.load::<Value>("frp")? else {
        anyhow::bail!("fixture FRP configuration disappeared");
    };
    config["servers"][0]["ipDenyList"] = json!(["127.0.0.1/32"]);
    store.save("frp", &config)?;
    let (mut denied, admin) = start(&store).await?;
    timeout(DEADLINE, async {
        loop {
            let (_, status) = request(admin, Method::GET, STATUS, Some(&read)).await?;
            if status["runningServers"] == 1
                && status["clients"][0]["restarts"]
                    .as_u64()
                    .is_some_and(|n| n >= 2)
            {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await??;
    assert!(TcpStream::connect(remote_addr).await.is_err());
    assert!(
        Command::new("kill")
            .args(["-TERM", &denied.id().context("fgate pid")?.to_string()])
            .status()
            .await?
            .success()
    );
    assert!(timeout(DEADLINE, denied.wait()).await??.success());
    Ok(())
}
