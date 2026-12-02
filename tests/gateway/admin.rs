use std::{
    net::SocketAddr,
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use anyhow::{Context, Result};
use http_body_util::BodyExt;
use hyper::{Method, StatusCode, header};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    process::{Child, ChildStderr, Command},
    time::timeout,
};

use super::common::{
    DEADLINE, Origin, config, connect, full, get, http_client, request, route, send, serve_http,
};

#[cfg(unix)]
#[tokio::test]
async fn management_https_serves_only_the_configured_identity_and_redirects_when_ready()
-> Result<()> {
    use super::common::Ca;

    const HOST: &str = "admin.test:9443";
    const ORIGIN: &str = "https://admin.test:9443";
    const PASSWORD: &str = "Management-fixture$23";
    let directory = tempfile::tempdir()?;
    let store = fg_config::ConfigStore::open(directory.path())?;
    let (accounts, _) = fg_auth::AccountManager::open(store.clone(), Some("Initial-fixture$42"))?;
    accounts.change_credentials("Initial-fixture$42", "operator", PASSWORD)?;
    drop(accounts);
    store.save(
        "ferrumgate",
        &json!({"listen":"127.0.0.1:1", "httpsListen":"127.0.0.1:0", "forceHTTPS":true}),
    )?;
    let ca = Ca::new()?;
    let certificate = |name: &str| -> Result<Value> {
        let identity = ca.identity(name)?;
        Ok(json!({
            "key":name, "remark":name, "enable":true, "source":"upload",
            "certPem":identity.cert.pem(), "keyPem":identity.key.serialize_pem()
        }))
    };
    let selected = certificate("admin.test")?;
    let other = certificate("other.test")?;
    store.save("ssl", &json!({"certs":[selected,other.clone()]}))?;
    let start = || {
        Command::new(env!("CARGO_BIN_EXE_fgate"))
            .args(["run", "-c"])
            .arg(directory.path())
            .args(["--admin-listen", "127.0.0.1:0", "--admin-origin", ORIGIN])
            .env_remove("FERRUMGATE_APPLY_DIR")
            .env_remove("FERRUMGATE_LOG_LEVEL")
            .env_remove("FERRUMGATE_DEMO")
            .stderr(Stdio::piped())
            .stdout(Stdio::null())
            .kill_on_drop(true)
            .spawn()
    };
    let mut child = start()?;
    let mut lines = BufReader::new(child.stderr.take().context("bootstrap output")?).lines();
    let https = timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("management HTTPS ready")
                && let Some(address) = line
                    .split_whitespace()
                    .find_map(|word| word.strip_prefix("listen="))
            {
                return Ok::<SocketAddr, anyhow::Error>(address.parse()?);
            }
            anyhow::ensure!(
                !line.contains("management HTTPS is unavailable") && !line.starts_with("Error:"),
                "HTTPS fixture startup: {line}"
            );
        }
        anyhow::bail!("HTTPS management fixture exited before readiness")
    })
    .await??;
    let http = wait_listener(&mut lines, "management ready").await?;
    assert!(https.ip().is_loopback());
    assert_ne!(https, http);

    let mut plain = http_client(connect(http).await?).await?;
    let response = send(
        &mut plain,
        request(Method::GET, "/a%2Fb?q=x%26y", "localhost", full("")),
    )
    .await?;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        response.headers()[header::LOCATION],
        "https://admin.test:9443/a%2Fb?q=x%26y"
    );
    response.into_body().collect().await?;
    let response = send(
        &mut plain,
        request(Method::POST, "/api/login", HOST, full("")),
    )
    .await?;
    assert_eq!(response.status(), StatusCode::MISDIRECTED_REQUEST);
    assert!(!response.headers().contains_key(header::SET_COOKIE));
    assert!(!response.headers().contains_key(header::LOCATION));

    assert!(ca.connect(https, "other.test", b"http/1.1").await.is_err());
    let mut secure = http_client(ca.connect(https, "admin.test", b"http/1.1").await?).await?;
    assert_eq!(get(&mut secure, "other.test", "/api/session").await?.0, 421);
    let login = |origin: &'static str| {
        let mut log_in = request(
            Method::POST,
            "/api/login",
            HOST,
            full(json!({"username":"operator","password":PASSWORD}).to_string()),
        );
        log_in
            .headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        log_in
            .headers_mut()
            .insert(header::ORIGIN, origin.parse().unwrap());
        log_in
    };
    for origin in ["https://other.test:9443", "http://admin.test:9443"] {
        let response = send(&mut secure, login(origin)).await?;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(!response.headers().contains_key(header::SET_COOKIE));
        response.into_body().collect().await?;
    }
    let response = send(&mut secure, login(ORIGIN)).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = response.headers()[header::SET_COOKIE].to_str()?;
    assert!(
        cookie.ends_with("; HttpOnly; SameSite=Strict; Secure"),
        "{cookie}"
    );
    assert!(!cookie.contains("Domain="));
    let cookie = cookie
        .split(';')
        .next()
        .context("session cookie")?
        .to_owned();
    response.into_body().collect().await?;
    let authorized = |method, path| {
        let mut request = request(method, path, HOST, full(""));
        request
            .headers_mut()
            .insert(header::COOKIE, cookie.parse().unwrap());
        request
            .headers_mut()
            .insert(header::ORIGIN, ORIGIN.parse().unwrap());
        request
    };
    let response = send(&mut secure, authorized(Method::GET, "/api/session")).await?;
    assert_eq!(response.status(), StatusCode::OK);
    response.into_body().collect().await?;
    let response = send(
        &mut secure,
        authorized(Method::POST, "/api/account/sessions/revoke"),
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    response.into_body().collect().await?;
    assert_eq!(
        send(&mut secure, authorized(Method::GET, "/api/session"))
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    drop(secure);
    drop(plain);
    stop_management(&mut child).await?;

    // A valid certificate for a different identity does not make this origin ready.
    store.save("ssl", &json!({"certs":[other]}))?;
    let mut child = start()?;
    let mut lines = BufReader::new(child.stderr.take().context("bootstrap output")?).lines();
    let http = wait_listener(&mut lines, "management ready").await?;
    let mut plain = http_client(connect(http).await?).await?;
    let response = send(&mut plain, request(Method::GET, "/", HOST, full(""))).await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!response.headers().contains_key(header::LOCATION));
    response.into_body().collect().await?;
    let response = send(&mut plain, login(ORIGIN)).await?;
    assert_eq!(response.status(), StatusCode::MISDIRECTED_REQUEST);
    assert!(!response.headers().contains_key(header::SET_COOKIE));
    drop(plain);
    stop_management(&mut child).await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn management_backend_probe_uses_one_http_connection_and_does_not_redirect() -> Result<()> {
    let connections = Arc::new(AtomicUsize::new(0));
    let observed = connections.clone();
    let backend = Origin::spawn(move |stream| {
        observed.fetch_add(1, Ordering::Relaxed);
        serve_http(stream, |request| async move {
            assert_eq!(request.method(), Method::HEAD);
            assert_eq!(request.uri().path(), "/");
            hyper::Response::builder()
                .status(StatusCode::FOUND)
                .header(header::LOCATION, "/would-follow")
                .body(full(""))
                .unwrap()
        })
    })
    .await?;
    let directory = tempfile::tempdir()?;
    let store = fg_config::ConfigStore::open(directory.path())?;
    let (accounts, _) = fg_auth::AccountManager::open(store, Some("probe-initial$71"))?;
    accounts.change_credentials("probe-initial$71", "operator", "probe-password$71")?;
    let session = accounts
        .login("operator", "probe-password$71")?
        .context("probe fixture session")?;
    drop(accounts);
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .arg("run")
        .arg("-c")
        .arg(directory.path())
        .args(["--admin-listen", "127.0.0.1:0"])
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut logs = BufReader::new(child.stderr.take().context("bootstrap output")?).lines();
    let address = wait_listener(&mut logs, "management ready")
        .await
        .context("start probe fixture management endpoint")?;
    let mut client = http_client(connect(address).await?).await?;
    let mut probe = request(
        Method::POST,
        "/api/system/probe",
        "localhost",
        full(json!({"target":format!("http://{}",backend.addr)}).to_string()),
    );
    probe.headers_mut().insert(
        header::COOKIE,
        format!("gately_token={}", session.token).parse()?,
    );
    probe
        .headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse()?);
    let response = send(&mut client, probe)
        .await
        .context("request the probe")?;
    assert_eq!(response.status(), StatusCode::OK);
    let result: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
    assert_eq!(result["reachable"], true);
    assert_eq!(result["status"], 302);
    assert!(result.get("insecure").is_none());
    assert_eq!(connections.load(Ordering::Relaxed), 1);
    stop_management(&mut child).await
}

#[cfg(unix)]
#[tokio::test]
async fn management_public_ip_uses_only_configured_bounded_sources() -> Result<()> {
    let requests = Arc::new(AtomicUsize::new(0));
    let observed = requests.clone();
    let echo = Origin::spawn(move |stream| {
        let observed = observed.clone();
        serve_http(stream, move |request| {
            observed.fetch_add(1, Ordering::Relaxed);
            let oversized = request.uri().path() == "/oversized";
            async move {
                assert_eq!(request.method(), Method::GET);
                let body = if oversized {
                    format!("203.0.113.10 {}", "x".repeat(1024))
                } else {
                    "203.0.113.10\n".to_owned()
                };
                hyper::Response::new(full(body))
            }
        })
    })
    .await?;

    for (restricted, path, expected_delta) in [
        (false, "echo", 1),
        (false, "oversized", 1),
        (true, "echo", 0),
    ] {
        let before = requests.load(Ordering::Relaxed);
        let directory = tempfile::tempdir()?;
        let store = fg_config::ConfigStore::open(directory.path())?;
        store.save("ferrumgate", &json!({"restrictOutbound": restricted}))?;
        let (accounts, _) = fg_auth::AccountManager::open(store, Some("echo-check-initial$1"))?;
        accounts.change_credentials("echo-check-initial$1", "operator", "echo-check-fixture$1")?;
        drop(accounts);
        let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
            .arg("run")
            .arg("-c")
            .arg(directory.path())
            .args(["--admin-listen", "127.0.0.1:0"])
            .env(
                "FERRUMGATE_PUBLIC_IPV4_URL",
                format!("http://{}/{path}", echo.addr),
            )
            .env("FERRUMGATE_PUBLIC_IPV6_URL", "off")
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let mut logs = BufReader::new(child.stderr.take().context("bootstrap output")?).lines();
        let address = wait_listener(&mut logs, "management ready").await?;
        let mut client = http_client(connect(address).await?).await?;
        let mut login = request(
            Method::POST,
            "/api/login",
            "localhost",
            full(json!({"username":"operator","password":"echo-check-fixture$1"}).to_string()),
        );
        login
            .headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse()?);
        let response = send(&mut client, login).await?;
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response.headers()[header::SET_COOKIE]
            .to_str()?
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let access = |method| -> Result<_> {
            let mut request = request(method, "/api/system/public-ip", "localhost", full(""));
            request
                .headers_mut()
                .insert(header::COOKIE, cookie.parse()?);
            Ok(request)
        };
        assert_eq!(
            send(&mut client, access(Method::GET)?).await?.status(),
            StatusCode::OK
        );
        assert_eq!(requests.load(Ordering::Relaxed), before);
        let response = send(&mut client, access(Method::POST)?).await?;
        assert_eq!(response.status(), StatusCode::OK);
        let result: Value =
            serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
        assert_eq!(result["errors"]["ipv6"], "没有启用的查询地址");
        if restricted {
            assert_eq!(result["errors"]["ipv4"], "公网地址查询已受出站策略限制");
        } else if path == "oversized" {
            assert!(result["ipv4"].is_null());
            assert_eq!(result["errors"]["ipv4"], "无法读取查询响应或响应超出上限");
        } else {
            assert_eq!(result["ipv4"], "203.0.113.10");
        }
        assert_eq!(requests.load(Ordering::Relaxed), before + expected_delta);
        stop_management(&mut child).await?;
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn management_selfcheck_uses_the_configured_clock_reference() -> Result<()> {
    use std::time::{Duration, SystemTime};

    let requests = Arc::new(AtomicUsize::new(0));
    let observed = requests.clone();
    let reference = Origin::spawn(move |stream| {
        let observed = observed.clone();
        serve_http(stream, move |request| {
            let sample = observed.fetch_add(1, Ordering::Relaxed);
            async move {
                assert_eq!(request.method(), Method::HEAD);
                assert_eq!(request.uri().path(), "/clock");
                assert_eq!(request.headers()[header::CACHE_CONTROL], "no-cache");
                let mut response = hyper::Response::builder().header(
                    header::DATE,
                    httpdate::fmt_http_date(SystemTime::now() - Duration::from_secs(120)),
                );
                if sample == 1 {
                    response = response.header(header::AGE, "25");
                }
                response.body(full("")).unwrap()
            }
        })
    })
    .await?;
    let directory = tempfile::tempdir()?;
    let store = fg_config::ConfigStore::open(directory.path())?;
    let (accounts, _) = fg_auth::AccountManager::open(store, Some("clock-check-initial$1"))?;
    accounts.change_credentials("clock-check-initial$1", "operator", "clock-check-fixture$1")?;
    drop(accounts);
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .arg("run")
        .arg("-c")
        .arg(directory.path())
        .args(["--admin-listen", "127.0.0.1:0"])
        .env(
            "FERRUMGATE_CLOCK_URL",
            format!("http://{}/clock", reference.addr),
        )
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut logs = BufReader::new(child.stderr.take().context("bootstrap output")?).lines();
    let address = wait_listener(&mut logs, "management ready").await?;
    let access = |cookie: Option<&str>| -> Result<_> {
        let mut req = request(Method::POST, "/api/system/selfcheck", "localhost", full(""));
        if let Some(cookie) = cookie {
            req.headers_mut().insert(header::COOKIE, cookie.parse()?);
        }
        Ok(req)
    };
    let mut client = http_client(connect(address).await?).await?;
    let response = send(&mut client, access(None)?).await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(requests.load(Ordering::Relaxed), 0);

    let mut login = request(
        Method::POST,
        "/api/login",
        "localhost",
        full(json!({"username":"operator","password":"clock-check-fixture$1"}).to_string()),
    );
    login
        .headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse()?);
    let response = send(&mut client, login).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = response.headers()[header::SET_COOKIE]
        .to_str()?
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    for expected in ["time.drift", "time.unavailable"] {
        let response = send(&mut client, access(Some(&cookie))?).await?;
        assert_eq!(response.status(), StatusCode::OK);
        let value: Value =
            serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
        let clock = value["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|result| result["id"] == expected)
            .context("expected clock result")?;
        if expected == "time.drift" {
            assert_eq!(clock["status"], "warn");
            let skew = clock["params"]["skewSeconds"]
                .as_str()
                .context("clock skew")?
                .parse::<u64>()?;
            assert!((119..=122).contains(&skew), "clock skew: {skew}");
        }
    }
    assert_eq!(requests.load(Ordering::Relaxed), 2);
    let (status, saved) = get_admin_settings(&mut client, &cookie).await?;
    assert_eq!(status, StatusCode::OK);
    let mut saved = saved;
    saved["restrictOutbound"] = json!(true);
    let mut put = request(
        Method::PUT,
        "/api/system/settings",
        "localhost",
        full(saved.to_string()),
    );
    put.headers_mut().insert(header::COOKIE, cookie.parse()?);
    put.headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse()?);
    assert_eq!(send(&mut client, put).await?.status(), StatusCode::OK);
    let response = send(&mut client, access(Some(&cookie))?).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let value: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
    assert!(
        value["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|result| result["id"] == "time.unavailable")
    );
    assert_eq!(requests.load(Ordering::Relaxed), 2);
    stop_management(&mut child).await
}

#[cfg(unix)]
#[tokio::test]
async fn directory_run_starts_management_on_first_boot_and_drains() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir()?;
    let default = directory.path().join("data");
    let from_env = directory.path().join("from-env");
    let explicit = directory.path().join("explicit");
    let apply = directory.path().join("apply");
    let socket = directory.path().join("gateway.sock");
    std::fs::create_dir(&apply)?;
    std::fs::write(
        apply.join("ferrumgate.json"),
        r#"{"disableLogPersist":true}"#,
    )?;
    let config_file = explicit.join("permissions-fixture.json");
    let executable = explicit.join("bin").join("fixture");
    std::fs::create_dir_all(explicit.join("bin"))?;
    for (file, mode) in [(&config_file, 0o644), (&executable, 0o755)] {
        std::fs::write(file, b"{}")?;
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(mode))?;
    }

    for (subcommand, environment, explicit_dir, expected) in [
        (false, None, false, &default),
        (true, Some(&from_env), false, &from_env),
        (true, Some(&from_env), true, &explicit),
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_fgate"));
        command.current_dir(directory.path());
        command.env_remove("FERRUMGATE_CONFIG_DIR");
        command.env_remove("FERRUMGATE_APPLY_DIR");
        command.env_remove("FERRUMGATE_LOG_LEVEL");
        command.env("FERRUMGATE_INITIAL_PASSWORD", "directory-startup-fixture");
        if subcommand {
            command.arg("run");
        }
        if let Some(environment) = environment {
            command.env("FERRUMGATE_CONFIG_DIR", environment);
        }
        if explicit_dir {
            command.env("FERRUMGATE_APPLY_DIR", directory.path().join("missing"));
            command.args(["-c", "explicit"]);
            command.arg("--apply").arg(&apply);
            command.arg("--gateway-socket").arg(&socket);
            command.args(["--gateway-prefix", "/ferrumgate/"]);
        }
        let mut child = command
            .args(["--admin-listen", "127.0.0.1:0"])
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let mut lines = BufReader::new(child.stderr.take().context("bootstrap output")?).lines();
        let gateway = timeout(DEADLINE, async {
            while let Some(line) = lines.next_line().await? {
                if line.contains("gateway ready") {
                    return Ok::<_, anyhow::Error>(line);
                }
            }
            anyhow::bail!("gateway exited before readiness")
        })
        .await??;
        assert!(gateway.contains("http=false"));
        let address = wait_listener(&mut lines, "management ready").await?;
        assert!(expected.join("account.json").is_file());
        assert_eq!(expected.join("ferrumgate.json").is_file(), explicit_dir);
        let onboarding = expected.join("onboarding.json");
        if explicit_dir {
            assert!(!onboarding.exists(), "declarative deployment skips scenes");
            for (file, mode) in [(&config_file, 0o600), (&executable, 0o755)] {
                assert_eq!(std::fs::metadata(file)?.permissions().mode() & 0o777, mode);
            }
            let stream = timeout(DEADLINE, tokio::net::UnixStream::connect(&socket)).await??;
            let mut gateway = http_client(stream).await?;
            let response = send(
                &mut gateway,
                request(
                    Method::GET,
                    "/ferrumgate/api/openapi.json",
                    "localhost",
                    full(""),
                ),
            )
            .await?;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        } else {
            let state: Value = serde_json::from_slice(&std::fs::read(onboarding)?)?;
            assert_eq!(state["scenePending"], true);
        }
        let mut client = http_client(connect(address).await?).await?;
        let mut login = request(
            Method::POST,
            "/api/login",
            "localhost",
            full(json!({"username":"admin","password":"directory-startup-fixture"}).to_string()),
        );
        login
            .headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse()?);
        let response = send(&mut client, login).await?;
        assert_eq!(response.status(), StatusCode::OK);
        drop(response);
        drop(client);

        let pid = child.id().context("gateway PID")?.to_string();
        assert!(
            Command::new("kill")
                .args(["-INT", &pid])
                .status()
                .await?
                .success()
        );
        assert!(timeout(DEADLINE, child.wait()).await??.success());
        assert!(tokio::net::TcpStream::connect(address).await.is_err());
        if explicit_dir {
            assert!(tokio::net::UnixStream::connect(&socket).await.is_err());
        }
    }

    let result = timeout(
        DEADLINE,
        Command::new(env!("CARGO_BIN_EXE_fgate"))
            .args(["check", "--dir"])
            .arg(&default)
            .kill_on_drop(true)
            .output(),
    )
    .await??;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(())
}

#[tokio::test]
async fn management_delivers_the_initial_password_when_legacy_migration_fails() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let config_path = directory.path().join("gateway.toml");
    let accounts = directory.path().join("accounts");
    let store = fg_config::ConfigStore::open(&accounts)?;
    store.save("ferrumgate", &json!({"apiToken":17}))?;
    std::fs::write(&config_path, config("", "", ""))?;
    let failed = timeout(
        DEADLINE,
        Command::new(env!("CARGO_BIN_EXE_fgate"))
            .args(["serve", "--config"])
            .arg(&config_path)
            .args(["--admin-listen", "127.0.0.1:0", "--admin-dir"])
            .arg(&accounts)
            .env_remove("FERRUMGATE_INITIAL_PASSWORD")
            .kill_on_drop(true)
            .output(),
    )
    .await??;
    assert!(!failed.status.success());
    let output = String::from_utf8(failed.stderr)?;
    assert!(output.contains("legacy API token must be a string"));
    let initial = output
        .lines()
        .find_map(|line| line.strip_prefix("Initial administrator password: "))
        .context("initial password on failed management startup")?;
    let (accounts, generated) = fg_auth::AccountManager::open(store, None)?;
    assert!(generated.is_none());
    assert!(accounts.login("admin", initial)?.is_some());
    Ok(())
}

#[tokio::test]
async fn management_bootstrap_login_change_logout_and_online_reset() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let config_path = directory.path().join("gateway.toml");
    let accounts = directory.path().join("accounts");
    let legacy = "fixture-legacy-bootstrap-token";
    let store = fg_config::ConfigStore::open(&accounts)?;
    store.save("ferrumgate", &json!({"apiToken":legacy, "language":"en"}))?;
    let backend = Origin::http("bootstrap fixture").await?;
    std::fs::write(
        &config_path,
        config(&route("app.test", backend.addr, "/"), "", ""),
    )?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["serve", "--config"])
        .arg(&config_path)
        .args(["--admin-listen", "127.0.0.1:0", "--admin-dir"])
        .arg(&accounts)
        .env_remove("FERRUMGATE_INITIAL_PASSWORD")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .stderr(Stdio::piped())
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stderr.take().context("bootstrap output")?).lines();
    let (initial, address) = timeout(DEADLINE, async {
        let mut password = None;
        while let Some(line) = lines.next_line().await? {
            if let Some(secret) = line.strip_prefix("Initial administrator password: ") {
                password = Some(secret.to_owned());
            }
            if line.contains("management ready") {
                let addr = line
                    .split_whitespace()
                    .find_map(|word| word.strip_prefix("listen="))
                    .context("management address")?
                    .parse()?;
                return Ok::<_, anyhow::Error>((
                    password.context("generated initial password")?,
                    addr,
                ));
            }
        }
        anyhow::bail!("management listener did not start")
    })
    .await??;
    let settings: Value =
        serde_json::from_slice(&store.load_raw("ferrumgate")?.context("migrated settings")?)?;
    assert!(settings.get("apiToken").is_none());
    assert_eq!(settings["language"], "en");
    let mut client = http_client(connect(address).await?).await?;
    let mut login = request(
        Method::POST,
        "/api/login",
        "localhost",
        full(json!({"username":"admin","password":initial}).to_string()),
    );
    login
        .headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse()?);
    let response = send(&mut client, login).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let first = response.headers()[header::SET_COOKIE]
        .to_str()?
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let mut session = request(Method::GET, "/api/session", "localhost", full(""));
    session.headers_mut().insert(header::COOKIE, first.parse()?);
    let body: Value = serde_json::from_slice(
        &send(&mut client, session)
            .await?
            .into_body()
            .collect()
            .await?
            .to_bytes(),
    )?;
    assert_eq!(body["defaultPassword"], true);

    let password = "Lk8$yN3-pv";
    let mut change = request(
        Method::PUT,
        "/api/account",
        "localhost",
        full(
            json!({
                "username":"operator","oldPassword":initial,"newPassword":password
            })
            .to_string(),
        ),
    );
    change.headers_mut().insert(header::COOKIE, first.parse()?);
    change
        .headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse()?);
    change
        .headers_mut()
        .insert("x-forwarded-for", "192.0.2.8".parse()?);
    assert_eq!(send(&mut client, change).await?.status(), StatusCode::OK);
    let login = || {
        let mut request = request(
            Method::POST,
            "/api/login",
            "localhost",
            full(json!({"username":"operator","password":password}).to_string()),
        );
        request
            .headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        request
            .headers_mut()
            .insert("x-forwarded-for", "192.0.2.8".parse().unwrap());
        request
    };
    let response = send(&mut client, login()).await?;
    let cookie = response.headers()[header::SET_COOKIE]
        .to_str()?
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let mut score = request(Method::GET, "/api/system/security", "localhost", full(""));
    score.headers_mut().insert(header::COOKIE, cookie.parse()?);
    let body: Value = serde_json::from_slice(
        &send(&mut client, score)
            .await?
            .into_body()
            .collect()
            .await?
            .to_bytes(),
    )?;
    assert_eq!(body["score"], 90);
    let mut list = request(Method::GET, "/api/tokens", "localhost", full(""));
    list.headers_mut().insert(header::COOKIE, cookie.parse()?);
    let listed: Value = serde_json::from_slice(
        &send(&mut client, list)
            .await?
            .into_body()
            .collect()
            .await?
            .to_bytes(),
    )?;
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_eq!(listed[0]["legacy"], true);
    assert!(listed[0].get("hash").is_none());

    let bearer = |path, raw: &str| {
        let mut request = request(Method::GET, path, "localhost", full(""));
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("bEaReR {raw}").parse().unwrap(),
        );
        request
    };
    let mut create = request(
        Method::POST,
        "/api/tokens",
        "localhost",
        full(r#"{"name":"collector","scopes":["logs:read"]}"#),
    );
    create.headers_mut().insert(header::COOKIE, cookie.parse()?);
    create
        .headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse()?);
    let response = send(&mut client, create).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let created: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
    let token = created["secret"].as_str().context("issued API token")?;
    let session_token = cookie.split_once('=').context("session cookie")?.1;
    for (path, raw, status) in [
        ("/api/logs/sources", token, StatusCode::OK),
        ("/api/system/security", token, StatusCode::FORBIDDEN),
        ("/api/tokens", legacy, StatusCode::FORBIDDEN),
        ("/api/tokens", session_token, StatusCode::OK),
        ("/api/session", "gtl_invalid", StatusCode::UNAUTHORIZED),
    ] {
        assert_eq!(send(&mut client, bearer(path, raw)).await?.status(), status);
    }
    let mut current = request(Method::GET, "/api/tokens", "localhost", full(""));
    current
        .headers_mut()
        .insert(header::COOKIE, cookie.parse()?);
    let response = send(&mut client, current).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let current: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
    let collector = current
        .as_array()
        .and_then(|entries| {
            entries
                .iter()
                .find(|entry| entry["id"] == created["token"]["id"])
        })
        .context("collector usage from direct transport")?;
    assert_eq!(collector["lastUsedIP"], "127.0.0.1");

    let mut session = bearer("/api/session", token);
    session
        .headers_mut()
        .insert("x-forwarded-for", "192.0.2.8".parse()?);
    let response = send(&mut client, session).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let identity: Value =
        serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
    assert_eq!(identity["username"], "api-token:collector");
    let response = send(&mut client, bearer("/api/session", legacy)).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let raw = store.load_raw("tokens")?.context("persisted token file")?;
    let on_disk: Value = serde_json::from_slice(&raw)?;
    let collector_on_disk = on_disk["tokens"]
        .as_array()
        .and_then(|entries| {
            entries
                .iter()
                .find(|entry| entry["id"] == created["token"]["id"])
        })
        .context("collector persisted by create")?;
    assert!(collector_on_disk["lastUsedAt"].is_null());

    let mut logout = request(Method::POST, "/api/logout", "localhost", full(""));
    logout.headers_mut().insert(header::COOKIE, cookie.parse()?);
    logout
        .headers_mut()
        .insert("x-forwarded-for", "192.0.2.8".parse()?);
    assert_eq!(send(&mut client, logout).await?.status(), StatusCode::OK);
    let mut check = request(Method::GET, "/api/session", "localhost", full(""));
    check.headers_mut().insert(header::COOKIE, cookie.parse()?);
    assert_eq!(
        send(&mut client, check).await?.status(),
        StatusCode::UNAUTHORIZED
    );

    let response = send(&mut client, login()).await?;
    let cookie = response.headers()[header::SET_COOKIE]
        .to_str()?
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let mut reset = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["reset-totp", "--admin-dir"])
        .arg(&accounts)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    reset
        .stdin
        .take()
        .context("reset confirmation input")?
        .write_all(b"yes\n")
        .await?;
    let result = timeout(DEADLINE, reset.wait_with_output()).await??;
    assert!(result.status.success());
    assert!(String::from_utf8(result.stdout)?.contains("queued"));
    timeout(DEADLINE, async {
        loop {
            let mut check = request(Method::GET, "/api/session", "localhost", full(""));
            check.headers_mut().insert(header::COOKIE, cookie.parse()?);
            if send(&mut client, check).await?.status() == StatusCode::UNAUTHORIZED {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await??;
    drop(client);
    let id = child.id().context("gateway PID")?;
    assert!(
        Command::new("kill")
            .args(["-INT", &id.to_string()])
            .status()
            .await?
            .success()
    );
    assert!(timeout(DEADLINE, child.wait()).await??.success());
    while let Some(line) = lines.next_line().await? {
        assert!(!line.contains(token));
        assert!(!line.contains(legacy));
    }
    let entries = std::fs::read_to_string(accounts.join("audit.log"))?
        .lines()
        .map(serde_json::from_str::<Value>)
        .collect::<Result<Vec<_>, _>>()?;
    let forwarded = entries
        .iter()
        .find(|entry| entry["method"] == "PUT" && entry["path"] == "/api/account")
        .context("audit entry for forwarded account update")?;
    assert_eq!(forwarded["ip"], "192.0.2.8");
    assert_eq!(
        forwarded["via"]
            .as_str()
            .context("proxy address")?
            .parse::<SocketAddr>()?
            .ip()
            .to_string(),
        "127.0.0.1"
    );
    for path in ["/api/login", "/api/logout"] {
        let entry = entries
            .iter()
            .find(|entry| entry["path"] == path && entry["actor"] == "operator")
            .context("audit entry for a forwarded session operation")?;
        assert_eq!(entry["ip"], "192.0.2.8");
        assert_eq!(entry["via"], forwarded["via"]);
    }
    let direct_login = entries
        .iter()
        .find(|entry| entry["path"] == "/api/login" && entry["actor"] == "admin")
        .context("audit entry for direct initial login")?;
    assert_eq!(direct_login["ip"], "127.0.0.1");
    assert!(direct_login["via"].is_null());
    let direct = entries
        .iter()
        .find(|entry| entry["method"] == "POST" && entry["path"] == "/api/tokens")
        .context("audit entry for direct token creation")?;
    assert_eq!(direct["ip"], "127.0.0.1");
    assert!(direct.get("via").is_none());
    let tokens = fg_auth::token::TokenManager::open(store, [], std::time::Instant::now())?;
    let persisted = tokens.list(time::OffsetDateTime::now_utc());
    let collector = persisted
        .iter()
        .find(|entry| entry.name == "collector")
        .context("collector restored after shutdown")?;
    assert!(collector.last_used_at.is_some());
    assert_eq!(collector.last_used_ip, "192.0.2.8");
    assert_eq!(
        tokens
            .authenticate(legacy, time::OffsetDateTime::now_utc(), None)?
            .scopes(),
        ["*"]
    );
    Ok(())
}

#[tokio::test]
async fn management_applies_settings_live_and_restarts_with_saved_listener_and_modules()
-> Result<()> {
    let directory = tempfile::tempdir()?;
    let config_path = directory.path().join("gateway.toml");
    let accounts = directory.path().join("accounts");
    let store = fg_config::ConfigStore::open(&accounts)?;
    store.save("ferrumgate", &json!({"listen":"127.0.0.1:1"}))?;
    let initial = "Fixture-initial$23";
    let password = "Lk8$yN3-pv";
    let (manager, _) = fg_auth::AccountManager::open(store.clone(), Some(initial))?;
    manager.change_credentials(initial, "operator", password)?;
    let session = manager
        .login("operator", password)?
        .context("fixture session")?;
    let cookie = format!("gately_token={}", session.token);
    drop(manager);

    let backend = Origin::http("settings fixture").await?;
    let broken = Origin::spawn(|_| async { Ok(()) }).await?;
    let routes = route("app.test", backend.addr, "/") + &route("broken.test", broken.addr, "/");
    std::fs::write(&config_path, config(&routes, "", ""))?;
    let start = |override_listener| -> Result<Child> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_fgate"));
        command
            .args(["serve", "--config"])
            .arg(&config_path)
            .arg("--admin-dir")
            .arg(&accounts);
        if override_listener {
            command.args(["--admin-listen", "127.0.0.1:0"]);
        }
        Ok(command
            .env_remove("FERRUMGATE_LOG_LEVEL")
            .stderr(Stdio::piped())
            .stdout(Stdio::null())
            .kill_on_drop(true)
            .spawn()?)
    };
    let mut child = start(true)?;
    let mut lines = BufReader::new(child.stderr.take().context("bootstrap output")?).lines();
    let gateway = wait_listener(&mut lines, "gateway ready").await?;
    let admin = wait_listener(&mut lines, "management ready").await?;
    assert_ne!(admin.port(), 1);
    let mut client = http_client(connect(admin).await?).await?;
    let mut proxy = http_client(connect(gateway).await?).await?;
    assert_eq!(get(&mut proxy, "app.test", "/").await?.0, 200);
    let (status, view) = get_admin_settings(&mut client, &cookie).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["listen"], "127.0.0.1:1");
    assert_eq!(view["restartRequired"], false);

    let before = store.load_raw("ferrumgate")?;
    let mut conflicting = request(
        Method::PUT,
        "/api/system/settings",
        "localhost",
        full(r#"{"listen":":16680","httpsListen":"127.0.0.1:16680"}"#),
    );
    conflicting
        .headers_mut()
        .insert(header::COOKIE, cookie.parse()?);
    conflicting
        .headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse()?);
    let rejected = send(&mut client, conflicting).await?;
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    let rejected: Value =
        serde_json::from_slice(&rejected.into_body().collect().await?.to_bytes())?;
    assert_eq!(
        rejected["fields"],
        json!([{ "field": "httpsListen", "message": "must differ from listen" }])
    );
    assert_eq!(store.load_raw("ferrumgate")?, before);

    let mut put = request(
        Method::PUT,
        "/api/system/settings",
        "localhost",
        full(
            json!({
                "listen":":0", "disabledModules":["webservice"], "logLevel":"debug",
                "maxLoginFailures":1, "lockMinutes":10080, "sessionHours":48,
            })
            .to_string(),
        ),
    );
    put.headers_mut().insert(header::COOKIE, cookie.parse()?);
    put.headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse()?);
    let response = send(&mut client, put).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let saved: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
    assert_eq!(saved["restartRequired"], true);
    assert_eq!(saved["sessionHours"], 48);
    assert_eq!(get(&mut proxy, "app.test", "/").await?.0, 200);
    timeout(DEADLINE, async {
        loop {
            assert_eq!(get(&mut proxy, "broken.test", "/").await?.0, 502);
            if let Ok(Ok(Some(line))) =
                timeout(std::time::Duration::from_millis(100), lines.next_line()).await
                && line.contains("upstream request failed")
                && line.contains("DEBUG")
            {
                return Ok::<_, anyhow::Error>(());
            }
        }
    })
    .await??;
    let login = |password| {
        let mut request = request(
            Method::POST,
            "/api/login",
            "localhost",
            full(json!({"username":"operator","password":password}).to_string()),
        );
        request
            .headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        request
    };
    assert_eq!(
        send(&mut client, login("wrong")).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    let blocked = send(&mut client, login("wrong")).await?;
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(
        blocked.headers()[header::RETRY_AFTER]
            .to_str()?
            .parse::<u64>()?
            > 6 * 86_400
    );

    drop(proxy);
    drop(client);
    stop_management(&mut child).await?;
    let mut restarted = start(false)?;
    let mut lines = BufReader::new(restarted.stderr.take().context("restart output")?).lines();
    let admin = wait_listener(&mut lines, "management ready").await?;
    assert!(admin.ip().is_loopback());
    let mut client = http_client(connect(admin).await?).await?;
    let (status, view) = get_admin_settings(&mut client, &cookie).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["listen"], ":0");
    assert_eq!(view["logLevel"], "debug");
    assert_eq!(view["sessionHours"], 48);
    assert_eq!(view["restartRequired"], false);
    let mut req = request(Method::GET, "/api/session", "localhost", full(""));
    req.headers_mut().insert(header::COOKIE, cookie.parse()?);
    let session = send(&mut client, req).await?;
    let session: Value = serde_json::from_slice(&session.into_body().collect().await?.to_bytes())?;
    let disabled = [
        #[cfg(feature = "mod-protoroute")]
        "protoroute",
        #[cfg(feature = "mod-ddns")]
        "ddns",
        #[cfg(feature = "mod-stun")]
        "stun",
        #[cfg(feature = "mod-tailscale")]
        "tailscale",
        #[cfg(feature = "mod-netbird")]
        "netbird",
        #[cfg(feature = "mod-easytier")]
        "easytier",
        #[cfg(feature = "mod-frp")]
        "frp",
        #[cfg(feature = "mod-cloudflared")]
        "cloudflared",
        #[cfg(feature = "mod-waf")]
        "waf",
        "webservice",
        #[cfg(feature = "mod-guard")]
        "guard",
        #[cfg(feature = "mod-knock")]
        "knock",
        #[cfg(feature = "mod-wol")]
        "wol",
        #[cfg(feature = "mod-webterminal")]
        "webterminal",
        #[cfg(feature = "mod-cron")]
        "cron",
        #[cfg(feature = "mod-docker")]
        "docker",
        #[cfg(feature = "mod-webdav")]
        "webdav",
        #[cfg(feature = "mod-ftp")]
        "ftp",
        #[cfg(feature = "mod-smb")]
        "smb",
        #[cfg(feature = "mod-filebrowser")]
        "filebrowser",
        #[cfg(feature = "mod-storage")]
        "storage",
        #[cfg(feature = "mod-notify")]
        "notify",
        #[cfg(feature = "mod-perf")]
        "perf",
        #[cfg(feature = "mod-nettools")]
        "nettools",
        #[cfg(all(feature = "mod-backup", feature = "mod-storage"))]
        "backup",
    ];
    assert_eq!(session["disabledModules"], json!(disabled));
    let fresh = send(&mut client, login(password)).await?;
    assert_eq!(fresh.status(), StatusCode::OK);
    let max_age = fresh.headers()[header::SET_COOKIE]
        .to_str()?
        .split(';')
        .find_map(|part| part.trim().strip_prefix("Max-Age="))
        .context("session age")?
        .parse::<u64>()?;
    assert!((172_795..=172_800).contains(&max_age));
    drop(client);
    stop_management(&mut restarted).await?;

    store.save("ferrumgate", &json!({"listen":":0", "lockMinutes":10081}))?;
    let mut invalid = start(false)?;
    let output = timeout(DEADLINE, invalid.wait()).await??;
    assert!(!output.success());
    let mut lines =
        BufReader::new(invalid.stderr.take().context("invalid settings output")?).lines();
    let mut diagnostic = false;
    while let Some(line) = lines.next_line().await? {
        assert!(!line.contains("gateway ready"));
        diagnostic |= line.contains("lockMinutes");
    }
    assert!(diagnostic);
    Ok(())
}

async fn get_admin_settings(
    client: &mut hyper::client::conn::http1::SendRequest<super::common::TestBody>,
    cookie: &str,
) -> Result<(StatusCode, Value)> {
    let mut req = request(Method::GET, "/api/system/settings", "localhost", full(""));
    req.headers_mut().insert(header::COOKIE, cookie.parse()?);
    let response = send(client, req).await?;
    let status = response.status();
    let body = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
    Ok((status, body))
}

#[tokio::test]
async fn management_switches_log_directories_and_keeps_memory_when_persistence_is_disabled()
-> Result<()> {
    let directory = tempfile::tempdir()?;
    let assets = tempfile::tempdir()?;
    let config_path = directory.path().join("gateway.toml");
    let store = fg_config::ConfigStore::open(&directory.path().join("management"))?;
    store.save("ferrumgate", &json!({"listen":":0", "logLevel":"debug"}))?;
    let initial = "Fixture-initial$23";
    let password = "Lk8$yN3-pv";
    let (manager, _) = fg_auth::AccountManager::open(store.clone(), Some(initial))?;
    manager.change_credentials(initial, "operator", password)?;
    let session = manager
        .login("operator", password)?
        .context("fixture session")?;
    let cookie = format!("gately_token={}", session.token);
    drop(manager);
    let backend = Origin::spawn(|_| async { Ok(()) }).await?;
    let routes = route("broken.test", backend.addr, "/")
        + &format!(
            "\n[[routes]]\nhost = 'assets.test'\n[routes.response]\ntype = 'static'\nroot = '{}'\n",
            assets.path().display(),
        );
    std::fs::write(&config_path, config(&routes, "", ""))?;
    std::fs::write(assets.path().join("index.html"), "static fixture")?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["serve", "--config"])
        .arg(&config_path)
        .arg("--admin-dir")
        .arg(store.dir())
        .stderr(Stdio::piped())
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stderr.take().context("management logs")?).lines();
    let gateway = wait_listener(&mut lines, "gateway ready").await?;
    let admin = wait_listener(&mut lines, "management ready").await?;
    let mut client = http_client(connect(admin).await?).await?;
    let mut proxy = http_client(connect(gateway).await?).await?;
    assert_eq!(
        get(&mut proxy, "assets.test", "/").await?.1,
        "static fixture"
    );
    assert_eq!(get(&mut proxy, "broken.test", "/").await?.0, 502);

    let put = |body: Value| {
        let mut req = request(
            Method::PUT,
            "/api/system/settings",
            "localhost",
            full(body.to_string()),
        );
        req.headers_mut()
            .insert(header::COOKIE, cookie.parse().unwrap());
        req.headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        req
    };
    let unsafe_dir = assets.path().join("private-logs");
    let rejected = send(
        &mut client,
        put(json!({"listen":":0", "logLevel":"debug", "logDir":unsafe_dir})),
    )
    .await?;
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    assert!(!unsafe_dir.exists());
    assert_eq!(
        get_admin_settings(&mut client, &cookie).await?.1["logDir"],
        ""
    );

    let new_dir = directory.path().join("other-logs");
    std::fs::create_dir(&new_dir)?;
    let competing = std::fs::File::create(new_dir.join(".ferrumgate-log.lock"))?;
    competing.try_lock()?;
    let mut competing = Some(competing);
    for disable in [false, true, false] {
        let result = send(
            &mut client,
            put(json!({
                "listen":":0", "logLevel":"debug", "logLines":2, "logFileMB":1,
                "logDir":new_dir, "disableLogPersist":disable, "accessLogDays":1, "accessLogMB":4,
            })),
        )
        .await?;
        assert_eq!(result.status(), StatusCode::OK);
        result.into_body().collect().await?;
        if let Some(lock) = competing.take() {
            wait_log_message(&mut lines, "runtime logging options could not be applied").await?;
            assert!(!new_dir.join("webservice.log").exists());
            drop(lock);
        }
        wait_log_message(&mut lines, "runtime logging options applied").await?;
        if disable {
            let path = new_dir.join("webservice.log");
            let before = std::fs::read(&path)?;
            for _ in 0..4 {
                assert_eq!(get(&mut proxy, "broken.test", "/").await?.0, 502);
            }
            let mut req = request(Method::GET, "/api/webservice/logs", "localhost", full(""));
            req.headers_mut().insert(header::COOKIE, cookie.parse()?);
            let response = send(&mut client, req).await?;
            assert_eq!(response.status(), StatusCode::OK);
            let live: Vec<fg_logging::Entry> =
                serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
            assert_eq!(live.len(), 2);
            assert!(
                live.iter()
                    .all(|entry| entry.message == "upstream request failed")
            );
            assert_eq!(std::fs::read(path)?, before);
        } else {
            assert_eq!(get(&mut proxy, "broken.test", "/").await?.0, 502);
        }
    }
    drop(proxy);
    drop(client);
    stop_management(&mut child).await?;
    let read = |path| -> Result<Vec<fg_logging::Entry>> {
        let rows = std::fs::read_to_string(path)?;
        rows.lines()
            .map(|line| Ok(serde_json::from_str(line)?))
            .collect()
    };
    let original = read(store.dir().join("logs/webservice.log"))?;
    let switched = read(new_dir.join("webservice.log"))?;
    assert_eq!(original.len(), 1);
    assert_eq!(switched.len(), 2);
    assert!(original[0].seq < switched[0].seq && switched[1].seq > switched[0].seq + 1);
    Ok(())
}

async fn wait_log_message(lines: &mut Lines<BufReader<ChildStderr>>, message: &str) -> Result<()> {
    timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains(message) {
                return Ok(());
            }
        }
        anyhow::bail!("management log did not contain {message}")
    })
    .await?
}

#[tokio::test]
async fn management_switches_third_login_from_legacy_and_disables_pending_flows() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let config_path = directory.path().join("gateway.toml");
    let store = fg_config::ConfigStore::open(&directory.path().join("management"))?;
    store.save("ferrumgate", &json!({"listen":":0"}))?;
    store.save("third-login", &json!({
        "providers":[{"key":"legacy","name":"Legacy","type":"github","clientId":"legacy-client","clientSecret":"legacy-secret"}],
        "allowed":["legacy:100"],
    }))?;
    let initial = "Fixture-initial$23";
    let password = "Lk8$yN3-pv";
    let (manager, _) = fg_auth::AccountManager::open(store.clone(), Some(initial))?;
    manager.change_credentials(initial, "operator", password)?;
    let session = manager
        .login("operator", password)?
        .context("fixture session")?;
    let admin_cookie = format!("gately_token={}", session.token);
    drop(manager);

    let exchanges = Arc::new(AtomicUsize::new(0));
    let counter = exchanges.clone();
    let provider = Origin::spawn(move |stream| {
        let counter = counter.clone();
        async move {
            let issuer = format!("http://{}", stream.local_addr()?);
            serve_http(stream, move |request| {
                let response = if request.uri().path() == "/.well-known/openid-configuration" {
                    hyper::Response::new(full(json!({
                        "issuer":issuer, "authorization_endpoint":format!("{issuer}/authorize"),
                        "token_endpoint":format!("{issuer}/token"), "jwks_uri":format!("{issuer}/keys"),
                    }).to_string()))
                } else {
                    counter.fetch_add(1, Ordering::Relaxed);
                    hyper::Response::builder().status(StatusCode::BAD_REQUEST).body(full("{}")).unwrap()
                };
                std::future::ready(response)
            }).await
        }
    }).await?;
    std::fs::write(
        &config_path,
        config(&route("app.test", provider.addr, "/"), "", ""),
    )?;
    let start = || -> Result<Child> {
        Ok(Command::new(env!("CARGO_BIN_EXE_fgate"))
            .args(["serve", "--config"])
            .arg(&config_path)
            .arg("--admin-dir")
            .arg(store.dir())
            .args([
                "--admin-origin",
                "https://admin.test",
                "--admin-prefix",
                "/panel",
                "--log-level",
                "info",
            ])
            .stderr(Stdio::piped())
            .stdout(Stdio::null())
            .kill_on_drop(true)
            .spawn()?)
    };
    let mut child = start()?;
    let mut lines = BufReader::new(child.stderr.take().context("management output")?).lines();
    let address = wait_listener(&mut lines, "management ready").await?;
    let mut client = http_client(connect(address).await?).await?;
    wait_provider(&mut client, "legacy").await?;
    assert_eq!(
        get_admin_settings(&mut client, &admin_cookie).await?.1["thirdLogin"]["enable"],
        true
    );

    let save = |origin, enable| {
        let mut req = request(Method::PUT, "/api/system/settings", "admin.test", full(json!({
            "listen":":0", "thirdLogin":{
                "enable":enable, "callbackBase":origin,
                "providers":[{"key":"local","name":"Local","type":"oidc","issuer":format!("http://{}",provider.addr),
                    "clientId":"test-client","clientSecret":"fixture-client-secret"}],
                "allowed":["local:fixture # exact subject"]
            }
        }).to_string()));
        req.headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        req.headers_mut()
            .insert(header::COOKIE, admin_cookie.parse().unwrap());
        req
    };
    let wrong_origin = send(&mut client, save("https://wrong.test", true)).await?;
    assert_eq!(wrong_origin.status(), StatusCode::BAD_REQUEST);
    wrong_origin.into_body().collect().await?;
    wait_provider(&mut client, "legacy").await?;
    let saved = send(&mut client, save("https://admin.test", true)).await?;
    assert_eq!(saved.status(), StatusCode::OK);
    let saved: Value = serde_json::from_slice(&saved.into_body().collect().await?.to_bytes())?;
    assert_eq!(
        saved["thirdLogin"]["providers"][0]["clientSecret"],
        "********"
    );
    wait_provider(&mut client, "local").await?;

    let location = send(
        &mut client,
        request(
            Method::GET,
            "/api/login/oauth/start?p=local",
            "admin.test",
            full(""),
        ),
    )
    .await?;
    assert_eq!(location.status(), StatusCode::SEE_OTHER);
    let target = fg_auth::passkey::Url::parse(location.headers()[header::LOCATION].to_str()?)?;
    assert_eq!(target.authority(), provider.addr.to_string());
    let pairs: std::collections::HashMap<_, _> = target.query_pairs().collect();
    assert_eq!(
        pairs["redirect_uri"],
        "https://admin.test/panel/api/login/oauth/callback"
    );
    assert_eq!(pairs["code_challenge_method"], "S256");
    assert!(pairs.contains_key("nonce"));
    let browser = location.headers()[header::SET_COOKIE].to_str()?;
    assert!(browser.contains("Path=/panel/api/login/oauth") && browser.contains("; Secure"));
    let browser = browser
        .split(';')
        .next()
        .context("OAuth browser cookie")?
        .to_owned();
    location.into_body().collect().await?;

    let disabled = send(&mut client, save("https://admin.test", false)).await?;
    assert_eq!(disabled.status(), StatusCode::OK);
    disabled.into_body().collect().await?;
    let (status, body) = get(&mut client, "admin.test", "/api/login/providers").await?;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?["providers"],
        json!([])
    );
    let callback = format!(
        "/api/login/oauth/callback?state={}&code=fixture",
        pairs["state"]
    );
    let mut req = request(Method::GET, &callback, "admin.test", full(""));
    req.headers_mut().insert(header::COOKIE, browser.parse()?);
    let refused = send(&mut client, req).await?;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert!(!refused.headers().contains_key(header::SET_COOKIE));
    assert_eq!(exchanges.load(Ordering::Relaxed), 0);
    drop(client);
    stop_management(&mut child).await?;

    let mut restarted = start()?;
    let mut lines = BufReader::new(restarted.stderr.take().context("restart output")?).lines();
    let address = wait_listener(&mut lines, "management ready").await?;
    let mut client = http_client(connect(address).await?).await?;
    let (status, body) = get(&mut client, "admin.test", "/api/login/providers").await?;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?["providers"],
        json!([])
    );
    assert_eq!(
        get_admin_settings(&mut client, &admin_cookie).await?.1["thirdLogin"]["enable"],
        false
    );
    drop(client);
    stop_management(&mut restarted).await?;
    Ok(())
}

async fn wait_provider(
    client: &mut hyper::client::conn::http1::SendRequest<super::common::TestBody>,
    key: &str,
) -> Result<()> {
    timeout(DEADLINE, async {
        loop {
            let (status, body) = get(client, "admin.test", "/api/login/providers").await?;
            assert_eq!(status, 200);
            let body: Value = serde_json::from_slice(&body)?;
            if body["providers"][0]["key"] == key {
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await?
}

async fn wait_listener(
    lines: &mut Lines<BufReader<ChildStderr>>,
    marker: &str,
) -> Result<SocketAddr> {
    timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains(marker)
                && let Some(address) = line
                    .split_whitespace()
                    .find_map(|word| word.strip_prefix("listen="))
            {
                return Ok(address.parse()?);
            }
        }
        anyhow::bail!("listener did not start")
    })
    .await?
}

async fn stop_management(child: &mut Child) -> Result<()> {
    let id = child.id().context("gateway PID")?;
    assert!(
        Command::new("kill")
            .args(["-INT", &id.to_string()])
            .status()
            .await?
            .success()
    );
    let status = timeout(DEADLINE, child.wait()).await??;
    assert!(
        status.success(),
        "management exited after SIGINT with {status}"
    );
    Ok(())
}

#[cfg(any(
    all(unix, feature = "mod-notify"),
    all(feature = "mod-perf", any(target_os = "linux", target_os = "macos")),
    all(
        unix,
        feature = "mod-ddns",
        feature = "mod-docker",
        feature = "mod-storage"
    )
))]
async fn start_optional_module_fixture(
    directory: &std::path::Path,
) -> Result<(Child, Lines<BufReader<ChildStderr>>, SocketAddr)> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(directory)
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env_remove("FERRUMGATE_DEMO")
        .env_remove("FERRUMGATE_AUTO_UPDATE_CHECK")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stderr.take().context("bootstrap output")?).lines();
    let address = wait_listener(&mut lines, "management ready").await?;
    Ok((child, lines, address))
}

#[cfg(all(
    unix,
    feature = "mod-ddns",
    feature = "mod-docker",
    feature = "mod-storage"
))]
#[tokio::test]
async fn live_openapi_follows_optional_module_configuration() -> Result<()> {
    use fg_auth::token::{TokenInput, TokenManager};

    let directory = tempfile::tempdir()?;
    let store = fg_config::ConfigStore::open(directory.path())?;
    store.save("ferrumgate", &json!({"restrictOutbound": true}))?;
    fg_auth::AccountManager::open(store.clone(), Some("Optional-catalog-fixture$123"))?;
    let tokens = TokenManager::open(store.clone(), ["status".into()], std::time::Instant::now())?;
    let (_, token) = tokens.create(
        TokenInput {
            name: "Catalog reader".into(),
            scopes: vec!["status:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        time::OffsetDateTime::now_utc(),
    )?;
    drop(tokens);

    for (active, state) in [(false, "absent"), (true, "configured"), (false, "disabled")] {
        if active {
            store.save("ddns", &json!({"tasks": []}))?;
            store.save("storage", &json!({"mounts": []}))?;
            // Generating documentation must not contact a Docker Engine.
            store.save(
                "docker",
                &json!({"host": "unix:///nonexistent-catalog-fixture.sock"}),
            )?;
        }
        if state == "disabled" {
            store.save(
                "ferrumgate",
                &json!({"restrictOutbound": true, "disabledModules": ["backup", "ddns", "docker", "storage"]}),
            )?;
        }
        let (mut child, _lines, address) = start_optional_module_fixture(directory.path())
            .await
            .with_context(|| format!("start optional module fixture when {state}"))?;
        let mut client = http_client(connect(address).await?).await?;
        let mut catalog = request(Method::GET, "/api/openapi.json", "localhost", full(""));
        catalog
            .headers_mut()
            .insert(header::AUTHORIZATION, format!("Bearer {token}").parse()?);
        let response = send(&mut client, catalog).await?;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await?.to_bytes();
        let spec: Value = serde_json::from_slice(&body)?;
        let paths = spec["paths"].as_object().context("OpenAPI paths")?;
        assert_eq!(
            paths["/api/status"]["get"]["x-required-scope"],
            "status:read"
        );
        for (method, path, scope) in [
            ("get", "/api/ddns/tasks/{key}/records", "ddns:read"),
            ("get", "/api/docker/images", "docker:read"),
            ("get", "/api/storage/mounts", "storage:read"),
            ("put", "/api/storage/mounts/{key}/remark", "storage:write"),
        ] {
            if active {
                assert_eq!(paths[path][method]["x-required-scope"], scope, "{path}");
                assert_eq!(paths[path][method]["x-token-allowed"], true, "{path}");
            } else {
                assert!(!paths.contains_key(path), "{path} advertised when {state}");
            }
        }
        assert!(!String::from_utf8_lossy(&body).contains("nonexistent-catalog-fixture.sock"));
        drop(client);
        stop_management(&mut child).await?;
    }
    Ok(())
}

#[cfg(all(feature = "mod-perf", any(target_os = "linux", target_os = "macos")))]
#[tokio::test]
async fn performance_module_is_opt_in_and_reports_actual_process_memory() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = fg_config::ConfigStore::open(directory.path())?;
    fg_auth::AccountManager::open(store.clone(), Some("Fixture-perf$123"))?;
    let tokens = fg_auth::token::TokenManager::open(
        store.clone(),
        ["perf".into()],
        std::time::Instant::now(),
    )?;
    let (_, token) = tokens.create(
        fg_auth::token::TokenInput {
            name: "performance-reader".into(),
            scopes: vec!["perf:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        time::OffsetDateTime::now_utc(),
    )?;
    drop(tokens);
    let overview = || -> Result<_> {
        let mut req = request(Method::GET, "/api/perf/overview", "localhost", full(""));
        req.headers_mut()
            .insert(header::AUTHORIZATION, format!("Bearer {token}").parse()?);
        Ok(req)
    };

    for enabled in [false, true] {
        if enabled {
            store.save("perf", &json!({}))?;
        }
        let (mut child, _lines, address) = start_optional_module_fixture(directory.path()).await?;
        let mut client = http_client(connect(address).await?).await?;
        if enabled {
            timeout(std::time::Duration::from_secs(8), async {
                loop {
                    let response = send(&mut client, overview()?).await?;
                    assert_eq!(response.status(), StatusCode::OK);
                    let payload: Value =
                        serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
                    assert_eq!(payload["step"], 5);
                    let points = payload["series"]["procRss"]["points"]
                        .as_array()
                        .context("process RSS series")?;
                    if points
                        .iter()
                        .any(|point| point["value"].as_f64().is_some_and(|value| value > 0.0))
                    {
                        return Ok::<_, anyhow::Error>(());
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            })
            .await??;
        } else {
            assert_eq!(
                send(&mut client, overview()?).await?.status(),
                StatusCode::FORBIDDEN
            );
        }
        drop(client);
        stop_management(&mut child).await?;
    }
    Ok(())
}

#[cfg(all(unix, feature = "mod-notify"))]
#[tokio::test]
async fn notification_module_protects_channels_and_delivers_to_a_loopback_receiver() -> Result<()> {
    use std::sync::atomic::AtomicBool;

    let (sent, mut received) = tokio::sync::mpsc::channel(1);
    let backend_healthy = Arc::new(AtomicBool::new(true));
    let healthy = backend_healthy.clone();
    let origin = Origin::spawn(move |stream| {
        let sent = sent.clone();
        let healthy = healthy.clone();
        async move {
            serve_http(stream, move |request| {
                let sent = sent.clone();
                let healthy = healthy.clone();
                async move {
                    if request.uri().path() == "/healthz" {
                        let mut response = super::common::response("health fixture");
                        if !healthy.load(Ordering::Relaxed) {
                            *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                        }
                        return response;
                    }
                    assert_eq!(request.method(), Method::POST);
                    assert_eq!(request.uri().path(), "/fixture-delivery");
                    let bytes = request.into_body().collect().await.unwrap().to_bytes();
                    sent.send(serde_json::from_slice::<Value>(&bytes).unwrap())
                        .await
                        .unwrap();
                    super::common::response("ok")
                }
            })
            .await
        }
    })
    .await?;
    let directory = tempfile::tempdir()?;
    let store = fg_config::ConfigStore::open(directory.path())?;
    fg_auth::AccountManager::open(store.clone(), Some("Fixture-notify$123"))?;
    let tokens = fg_auth::token::TokenManager::open(
        store.clone(),
        ["notify".into()],
        std::time::Instant::now(),
    )?;
    let create_token = |name: &str, scope: &str| {
        tokens.create(
            fg_auth::token::TokenInput {
                name: name.into(),
                scopes: vec![scope.into()],
                disabled: false,
                expires_at: None,
                group: None,
            },
            time::OffsetDateTime::now_utc(),
        )
    };
    let (_, reader) = create_token("notification-reader", "notify:read")?;
    let (_, writer) = create_token("notification-writer", "notify:write")?;
    drop(tokens);
    let web_port = super::common::free_tcp_ports(1)?[0];
    store.save(
        "webservice",
        &json!({
            "settings":{"enable":true},
            "listeners":[{
                "key":"edge", "enable":true, "listenIp":"127.0.0.1", "port":web_port,
                "sites":[{
                    "key":"observed", "siteType":"proxy", "domains":["health.example.test"],
                    "targets":[format!("http://{}", origin.addr)],
                    "healthMode":"http", "healthPath":"/healthz", "healthIntervalSecs":1,
                    "healthFails":1, "healthPasses":1
                }]
            }]
        }),
    )?;
    store.save(
        "notify",
        &json!({"channels":[{
            "key":"012345abcdef", "name":"loopback", "enable":true, "kind":"webhook",
            "proxy":"direct", "config":{"url":format!("http://{}/fixture-delivery", origin.addr)}
        },{
            "key":"654321fedcba", "name":"disabled", "enable":false, "kind":"webhook",
            "proxy":"direct", "config":{"url":format!(" http://{}/fixture-disabled ", origin.addr)}
        }], "rules":[{
            "key":"fedcba543210", "name":"upstream health", "enable":false,
            "events":["upstream.*"], "minLevel":"warn", "channels":["012345abcdef"]
        }]}),
    )?;
    let (mut child, _lines, address) = start_optional_module_fixture(directory.path()).await?;
    let mut client = http_client(connect(address).await?).await?;
    let channels = "/api/notify/channels";
    let mut list = request(Method::GET, channels, "localhost", full(""));
    list.headers_mut()
        .insert(header::AUTHORIZATION, format!("Bearer {writer}").parse()?);
    let listed = send(&mut client, list).await?;
    assert_eq!(listed.status(), StatusCode::OK);
    let channels: Value = serde_json::from_slice(&listed.into_body().collect().await?.to_bytes())?;
    assert_eq!(channels[0]["config"]["url"], "********");

    let path = "/api/notify/channels/012345abcdef/test";
    for (token, expected) in [(&reader, StatusCode::FORBIDDEN), (&writer, StatusCode::OK)] {
        let mut trigger = request(Method::POST, path, "localhost", full(""));
        trigger
            .headers_mut()
            .insert(header::AUTHORIZATION, format!("Bearer {token}").parse()?);
        let response = send(&mut client, trigger).await?;
        assert_eq!(response.status(), expected);
        response.into_body().collect().await?;
    }
    assert_eq!(
        timeout(DEADLINE, received.recv()).await?.unwrap()["kind"],
        "notify.test"
    );
    assert!(received.try_recv().is_err());

    let preview_path = "/api/notify/rules/fedcba543210/preview";
    let preview = |path: &str, token: &str, body: Value| {
        let mut probe = request(Method::POST, path, "localhost", full(body.to_string()));
        probe
            .headers_mut()
            .insert(header::AUTHORIZATION, format!("Bearer {token}").parse()?);
        probe
            .headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse()?);
        Ok::<_, anyhow::Error>(probe)
    };
    let event = json!({"event": "upstream.down"});
    let response = send(&mut client, preview(preview_path, &writer, event.clone())?).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&response.into_body().collect().await?.to_bytes())?,
        json!({"event":"upstream.down", "level":"error", "matched":false})
    );

    let rule_path = "/api/notify/rules/fedcba543210/enable";
    for (token, expected) in [(&reader, StatusCode::FORBIDDEN), (&writer, StatusCode::OK)] {
        let mut enable = request(
            Method::PUT,
            rule_path,
            "localhost",
            full(r#"{"enable":true}"#),
        );
        enable
            .headers_mut()
            .insert(header::AUTHORIZATION, format!("Bearer {token}").parse()?);
        enable
            .headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse()?);
        let response = send(&mut client, enable).await?;
        assert_eq!(response.status(), expected);
        response.into_body().collect().await?;
        let fg_config::Loaded::Found(persisted) = store.load::<fg_notify::FileConfig>("notify")?
        else {
            anyhow::bail!("notification rules missing after managed request");
        };
        assert_eq!(persisted.rules[0].enable, expected == StatusCode::OK);
    }
    assert_eq!(store.versions("notify")?.len(), 1);
    let before = store.load_raw("notify")?;
    for (path, token, body, status, matched) in [
        (
            preview_path,
            &reader,
            event.clone(),
            StatusCode::FORBIDDEN,
            None,
        ),
        (
            preview_path,
            &writer,
            event.clone(),
            StatusCode::OK,
            Some(true),
        ),
        (
            preview_path,
            &writer,
            json!({"event":"upstream.down", "level":"info"}),
            StatusCode::OK,
            Some(false),
        ),
        (
            preview_path,
            &writer,
            json!({"event":"audit.change", "level":"error"}),
            StatusCode::OK,
            Some(false),
        ),
        (
            preview_path,
            &writer,
            json!({"event":"unknown"}),
            StatusCode::BAD_REQUEST,
            None,
        ),
        (
            preview_path,
            &writer,
            json!({"event":"upstream.down", "level":"urgent"}),
            StatusCode::BAD_REQUEST,
            None,
        ),
        (
            preview_path,
            &writer,
            json!({"event":"x".repeat(1024)}),
            StatusCode::PAYLOAD_TOO_LARGE,
            None,
        ),
        (
            "/api/notify/rules/missing/preview",
            &writer,
            event,
            StatusCode::NOT_FOUND,
            None,
        ),
    ] {
        // Upload rejection can close HTTP/1 before consuming the request body.
        let mut preview_client = http_client(connect(address).await?).await?;
        let response = send(&mut preview_client, preview(path, token, body.clone())?).await?;
        assert_eq!(response.status(), status);
        let bytes = response.into_body().collect().await?.to_bytes();
        if let Some(matched) = matched {
            assert_eq!(
                serde_json::from_slice::<Value>(&bytes)?,
                json!({
                    "event":body["event"],
                    "level":body["level"].as_str().unwrap_or("error"),
                    "matched":matched,
                })
            );
        }
    }
    assert_eq!(store.load_raw("notify")?, before);
    assert_eq!(store.versions("notify")?.len(), 1);
    assert!(
        timeout(std::time::Duration::from_millis(100), received.recv())
            .await
            .is_err()
    );

    let mut settings = request(
        Method::PUT,
        "/api/notify/settings",
        "localhost",
        full(r#"{"serverName":"loopback fixture","retries":0}"#),
    );
    settings
        .headers_mut()
        .insert(header::AUTHORIZATION, format!("Bearer {writer}").parse()?);
    settings
        .headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse()?);
    let saved = send(&mut client, settings).await?;
    assert_eq!(saved.status(), StatusCode::OK);
    let saved: Value = serde_json::from_slice(&saved.into_body().collect().await?.to_bytes())?;
    assert_eq!(saved["serverName"], "loopback fixture");
    assert_eq!(store.versions("notify")?.len(), 2);

    for (path, body, token, expected) in [
        (
            "/api/notify/channels/012345abcdef/enable",
            r#"{"enable":false}"#,
            &reader,
            StatusCode::FORBIDDEN,
        ),
        (
            "/api/notify/channels/012345abcdef/enable",
            r#"{"enable":false}"#,
            &writer,
            StatusCode::OK,
        ),
        (
            "/api/notify/channels-enable",
            r#"{"keys":["012345abcdef"],"enable":true}"#,
            &writer,
            StatusCode::OK,
        ),
    ] {
        let mut activation = request(Method::PUT, path, "localhost", full(body));
        activation
            .headers_mut()
            .insert(header::AUTHORIZATION, format!("Bearer {token}").parse()?);
        activation
            .headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse()?);
        let response = send(&mut client, activation).await?;
        assert_eq!(response.status(), expected);
        let bytes = response.into_body().collect().await?.to_bytes();
        assert!(!String::from_utf8_lossy(&bytes).contains("fixture-delivery"));
        let fg_config::Loaded::Found(persisted) = store.load::<fg_notify::FileConfig>("notify")?
        else {
            anyhow::bail!("notification channels missing after managed request");
        };
        assert_eq!(
            persisted.channels[0].enable,
            expected == StatusCode::FORBIDDEN || path.ends_with("channels-enable")
        );
        assert_eq!(
            persisted.channels[0].config.url,
            format!("http://{}/fixture-delivery", origin.addr)
        );
    }
    assert_eq!(store.versions("notify")?.len(), 4);

    let metadata = r#"{"name":" On-call ","remark":" active "}"#;
    for (identity, body, expected) in [
        (&reader, metadata, StatusCode::FORBIDDEN),
        (
            &writer,
            r#"{"name":"On-call","remark":"","enable":false}"#,
            StatusCode::BAD_REQUEST,
        ),
        (&writer, metadata, StatusCode::OK),
        (&writer, metadata, StatusCode::OK),
    ] {
        let mut edit = request(
            Method::PUT,
            "/api/notify/channels/012345abcdef/metadata",
            "localhost",
            full(body),
        );
        edit.headers_mut()
            .insert(header::AUTHORIZATION, format!("Bearer {identity}").parse()?);
        edit.headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse()?);
        let response = send(&mut client, edit).await?;
        assert_eq!(response.status(), expected);
        let bytes = response.into_body().collect().await?.to_bytes();
        if expected == StatusCode::OK {
            assert_eq!(
                serde_json::from_slice::<Value>(&bytes)?,
                json!({"name":"On-call","remark":"active"})
            );
        }
    }
    assert_eq!(store.versions("notify")?.len(), 5);
    let fg_config::Loaded::Found(persisted) = store.load::<fg_notify::FileConfig>("notify")? else {
        anyhow::bail!("notification channels missing after metadata edit");
    };
    assert_eq!(persisted.channels[0].name, "On-call");
    assert_eq!(persisted.channels[0].remark, "active");
    assert!(persisted.channels[0].enable);
    assert_eq!(
        persisted.channels[0].config.url,
        format!("http://{}/fixture-delivery", origin.addr)
    );

    for (identity, body, expected) in [
        (
            &reader,
            r#"{"keys":["012345abcdef"],"group":"Ops"}"#,
            StatusCode::FORBIDDEN,
        ),
        (
            &writer,
            r#"{"keys":["012345abcdef","missing"],"group":"Ops"}"#,
            StatusCode::NOT_FOUND,
        ),
        (
            &writer,
            r#"{"keys":["012345abcdef"],"group":" Ops "}"#,
            StatusCode::OK,
        ),
    ] {
        let mut grouping = request(
            Method::PUT,
            "/api/notify/channels-group",
            "localhost",
            full(body),
        );
        grouping
            .headers_mut()
            .insert(header::AUTHORIZATION, format!("Bearer {identity}").parse()?);
        grouping
            .headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse()?);
        let response = send(&mut client, grouping).await?;
        assert_eq!(response.status(), expected);
        let bytes = response.into_body().collect().await?.to_bytes();
        if expected == StatusCode::OK {
            assert_eq!(serde_json::from_slice::<Value>(&bytes)?, json!({"ok":true}));
        }
        let fg_config::Loaded::Found(after) = store.load::<fg_notify::FileConfig>("notify")? else {
            anyhow::bail!("missing config after channel grouping");
        };
        let mut expected_config = persisted.clone();
        if expected == StatusCode::OK {
            expected_config.channels[0].group = "Ops".to_owned();
        }
        assert_eq!(after, expected_config);
    }
    assert_eq!(store.versions("notify")?.len(), 6);

    let pre_order = store.load_raw("notify")?;
    let fg_config::Loaded::Found(mut reordered) = store.load::<fg_notify::FileConfig>("notify")?
    else {
        anyhow::bail!("missing config before channel ordering");
    };
    reordered.channels.swap(0, 1);
    let order = r#"{"keys":["654321fedcba","012345abcdef"]}"#;
    for (identity, body, expected) in [
        (&reader, order, StatusCode::FORBIDDEN),
        (
            &writer,
            r#"{"keys":["012345abcdef"]}"#,
            StatusCode::BAD_REQUEST,
        ),
        (&writer, order, StatusCode::OK),
        (&writer, order, StatusCode::OK),
    ] {
        let mut reorder = request(
            Method::PUT,
            "/api/notify/channels-order",
            "localhost",
            full(body),
        );
        reorder
            .headers_mut()
            .insert(header::AUTHORIZATION, format!("Bearer {identity}").parse()?);
        reorder
            .headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse()?);
        let response = send(&mut client, reorder).await?;
        assert_eq!(response.status(), expected);
        let bytes = response.into_body().collect().await?.to_bytes();
        if expected == StatusCode::OK {
            assert_eq!(serde_json::from_slice::<Value>(&bytes)?, json!({"ok":true}));
            let fg_config::Loaded::Found(after) = store.load::<fg_notify::FileConfig>("notify")?
            else {
                anyhow::bail!("missing config after channel ordering");
            };
            assert_eq!(after, reordered);
            assert_eq!(store.versions("notify")?.len(), 7);
        } else {
            assert_eq!(store.load_raw("notify")?, pre_order);
            assert_eq!(store.versions("notify")?.len(), 6);
        }
    }

    let mut list = request(Method::GET, "/api/notify/channels", "localhost", full(""));
    list.headers_mut()
        .insert(header::AUTHORIZATION, format!("Bearer {reader}").parse()?);
    let listed = send(&mut client, list).await?;
    assert_eq!(listed.status(), StatusCode::OK);
    let channels: Value = serde_json::from_slice(&listed.into_body().collect().await?.to_bytes())?;
    assert_eq!(channels[0]["key"], "654321fedcba");
    assert_eq!(channels[0]["config"]["url"], "********");
    assert_eq!(channels[1]["key"], "012345abcdef");

    backend_healthy.store(false, Ordering::Relaxed);
    let transition = timeout(DEADLINE, received.recv())
        .await?
        .context("health transition notification")?;
    assert_eq!(transition["kind"], "upstream.down");
    assert_eq!(transition["server"], "loopback fixture");
    drop(client);
    stop_management(&mut child).await
}

#[tokio::test]
async fn management_restart_reexeces_with_same_pid_and_listener() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let config_path = directory.path().join("gateway.toml");
    let accounts = directory.path().join("accounts");
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let backend = Origin::spawn({
        let (entered, release) = (entered.clone(), release.clone());
        move |socket| {
            let (entered, release) = (entered.clone(), release.clone());
            async move {
                serve_http(socket, move |request| {
                    let (entered, release) = (entered.clone(), release.clone());
                    async move {
                        if request.uri().path() == "/hold" {
                            entered.notify_one();
                            release.notified().await;
                        }
                        super::common::response("restart fixture")
                    }
                })
                .await
            }
        }
    })
    .await?;
    let initial = "Fixture-initial$23";
    let password = "Lk8$yN3-pv";
    {
        let store = fg_config::ConfigStore::open(&accounts)?;
        let (manager, _) = fg_auth::AccountManager::open(store, Some(initial))?;
        manager.change_credentials(initial, "operator", password)?;
    }
    std::fs::write(
        &config_path,
        config(&route("app.test", backend.addr, "/"), "", ""),
    )?;
    let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let admin = probe.local_addr()?;
    drop(probe);
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["serve", "--config"])
        .arg(&config_path)
        .args(["--admin-listen", &admin.to_string(), "--admin-dir"])
        .arg(&accounts)
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .stderr(Stdio::piped())
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let pid = child.id();
    let mut lines = BufReader::new(child.stderr.take().context("bootstrap output")?).lines();
    let gateway = wait_listener(&mut lines, "gateway ready").await?;
    wait_listener(&mut lines, "management ready").await?;
    let login = |password: &str| {
        let mut request = request(
            Method::POST,
            "/api/login",
            "localhost",
            full(json!({"username":"operator","password":password}).to_string()),
        );
        request
            .headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        request
    };
    let mut client = http_client(connect(admin).await?).await?;
    let response = send(&mut client, login(password)).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = response.headers()[header::SET_COOKIE]
        .to_str()?
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let mut proxy = http_client(connect(gateway).await?).await?;
    let pending = tokio::spawn(async move { get(&mut proxy, "app.test", "/hold").await });
    timeout(DEADLINE, entered.notified()).await?;

    let mut restart = request(Method::POST, "/api/system/restart", "localhost", full(""));
    restart
        .headers_mut()
        .insert(header::COOKIE, cookie.parse()?);
    let response = send(&mut client, restart).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
    assert_eq!(body["ok"], true, "the response is written before re-exec");
    drop(client);
    wait_log_message(&mut lines, "gateway draining connections").await?;
    release.notify_one();
    let (status, body) = timeout(DEADLINE, pending).await???;
    assert_eq!(status, 200);
    assert_eq!(
        body, "restart fixture",
        "the in-flight response is complete"
    );

    let gateway = wait_listener(&mut lines, "gateway ready").await?;
    let restarted = timeout(std::time::Duration::from_secs(20), async {
        loop {
            let address = wait_listener(&mut lines, "management ready").await?;
            if address == admin {
                return Ok::<_, anyhow::Error>(address);
            }
        }
    })
    .await??;
    assert_eq!(restarted, admin);
    assert_eq!(child.id(), pid, "exec replaces the image, not the process");
    assert!(child.try_wait()?.is_none(), "service keeps running");
    let mut proxy = http_client(connect(gateway).await?).await?;
    assert_eq!(get(&mut proxy, "app.test", "/").await?.1, "restart fixture");
    let mut client = http_client(connect(admin).await?).await?;
    assert_eq!(
        send(&mut client, login(password)).await?.status(),
        StatusCode::OK,
        "credentials survive the restart"
    );
    drop(client);
    drop(proxy);
    stop_management(&mut child).await?;
    Ok(())
}

#[tokio::test]
async fn management_takes_offline_rollback_requests_while_running() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let config_path = directory.path().join("gateway.toml");
    let accounts = directory.path().join("accounts");
    let backend = Origin::http("rollback fixture").await?;
    {
        let store = fg_config::ConfigStore::open(&accounts)?;
        store.enable_history(20, &[]);
        store.save("ferrumgate", &json!({"language":"en"}))?;
        store.save("ferrumgate", &json!({"language":"zh"}))?;
    }
    std::fs::write(
        &config_path,
        config(&route("app.test", backend.addr, "/"), "", ""),
    )?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["serve", "--config"])
        .arg(&config_path)
        .args(["--admin-listen", "127.0.0.1:0", "--admin-dir"])
        .arg(&accounts)
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env_remove("FERRUMGATE_INITIAL_PASSWORD")
        .stderr(Stdio::piped())
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stderr.take().context("bootstrap output")?).lines();
    wait_listener(&mut lines, "management ready").await?;
    let request = fg_config::rollback::RollbackRequest {
        config: String::new(),
        version: None,
        last: true,
        pending: false,
        created_at: time::OffsetDateTime::now_utc(),
    };
    fg_config::rollback::write_request(&accounts, &request)?;
    timeout(std::time::Duration::from_secs(10), async {
        loop {
            if !accounts.join("rollback-request.state").exists()
                && let Some(bytes) =
                    fg_config::ConfigStore::open(&accounts)?.load_raw("ferrumgate")?
                && let Ok(view) = serde_json::from_slice::<Value>(&bytes)
                && view["language"] == "en"
            {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    })
    .await??;
    stop_management(&mut child).await?;
    Ok(())
}

#[tokio::test]
async fn management_applies_declarative_directory_before_config_load() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let config_path = directory.path().join("gateway.toml");
    let accounts = directory.path().join("accounts");
    let apply = tempfile::tempdir()?;
    let backend = Origin::http("apply fixture").await?;
    std::fs::write(apply.path().join("ferrumgate.json"), r#"{"language":"zh"}"#)?;
    {
        let store = fg_config::ConfigStore::open(&accounts)?;
        store.enable_history(20, &[]);
        store.save("ferrumgate", &json!({"language":"en"}))?;
    }
    std::fs::write(
        &config_path,
        config(&route("app.test", backend.addr, "/"), "", ""),
    )?;
    let start = || {
        Command::new(env!("CARGO_BIN_EXE_fgate"))
            .args(["serve", "--config"])
            .arg(&config_path)
            .args(["--admin-listen", "127.0.0.1:0", "--admin-dir"])
            .arg(&accounts)
            .args(["--apply"])
            .arg(apply.path())
            .env_remove("FERRUMGATE_LOG_LEVEL")
            .env_remove("FERRUMGATE_INITIAL_PASSWORD")
            .stderr(Stdio::piped())
            .stdout(Stdio::null())
            .kill_on_drop(true)
            .spawn()
    };
    let mut child = start()?;
    let mut lines = BufReader::new(child.stderr.take().context("bootstrap output")?).lines();
    // The apply log line precedes the management listener announcement.
    wait_log_message(&mut lines, "declarative configuration applied").await?;
    wait_listener(&mut lines, "management ready").await?;
    let mut expected = br#"{"language":"zh"}"#.to_vec();
    expected.push(b'\n');
    {
        let store = fg_config::ConfigStore::open(&accounts)?;
        assert_eq!(
            store.load_raw("ferrumgate")?.as_deref(),
            Some(expected.as_slice()),
            "the declarative file replaced the saved settings"
        );
        assert_eq!(
            store.versions("ferrumgate")?.len(),
            1,
            "the replaced content is rollback-readable"
        );
    }
    stop_management(&mut child).await?;

    // A second start applies identical content without touching history.
    let mut child = start()?;
    let mut lines = BufReader::new(child.stderr.take().context("bootstrap output")?).lines();
    wait_listener(&mut lines, "management ready").await?;
    {
        let store = fg_config::ConfigStore::open(&accounts)?;
        assert_eq!(
            store.versions("ferrumgate")?.len(),
            1,
            "unchanged declarative files do not rewrite or re-archive"
        );
        assert_eq!(
            store.load_raw("ferrumgate")?.as_deref(),
            Some(expected.as_slice())
        );
    }
    stop_management(&mut child).await?;
    Ok(())
}

#[tokio::test]
async fn demo_mode_refuses_writes_and_sensitive_reads_for_everyone() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let config_path = directory.path().join("gateway.toml");
    let accounts = directory.path().join("accounts");
    let backend = Origin::http("demo fixture").await?;
    // Occupy the configured business port. The demo must still start.
    let business_port = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let business_addr = business_port.local_addr()?;
    {
        let store = fg_config::ConfigStore::open(&accounts)?;
        let (manager, _) = fg_auth::AccountManager::open(store, Some("Fixture-initial$23"))?;
        manager.change_credentials("Fixture-initial$23", "operator", "Lk8$yN3-pv")?;
    }
    std::fs::write(
        &config_path,
        config(&route("app.test", backend.addr, "/"), "", "")
            .replace("127.0.0.1:0", &business_addr.to_string()),
    )?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["serve", "--config"])
        .arg(&config_path)
        .args(["--admin-listen", "127.0.0.1:0", "--admin-dir"])
        .arg(&accounts)
        .arg("--demo")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env_remove("FERRUMGATE_INITIAL_PASSWORD")
        .stderr(Stdio::piped())
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stderr.take().context("bootstrap output")?).lines();
    let admin = wait_listener(&mut lines, "management ready").await?;
    let login = |password: &str| {
        let mut request = request(
            Method::POST,
            "/api/login",
            "localhost",
            full(json!({"username":"operator","password":password}).to_string()),
        );
        request
            .headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        request
    };
    let mut client = http_client(connect(admin).await?).await?;
    let response = send(&mut client, login("Lk8$yN3-pv")).await?;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "demo still allows sign-in"
    );
    let cookie = response.headers()[header::SET_COOKIE]
        .to_str()?
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    // Session-backed writes are refused with the demo message.
    let mut put = request(
        Method::PUT,
        "/api/system/settings",
        "localhost",
        full(json!({"logLevel":"debug"}).to_string()),
    );
    put.headers_mut().insert(header::COOKIE, cookie.parse()?);
    put.headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse()?);
    let response = send(&mut client, put).await?;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
    assert_eq!(body["error"], "演示模式下不可用");
    // Sensitive reads are refused; ordinary reads pass.
    let mut read = request(
        Method::GET,
        "/api/system/diagnostics",
        "localhost",
        full(""),
    );
    read.headers_mut().insert(header::COOKIE, cookie.parse()?);
    assert_eq!(
        send(&mut client, read).await?.status(),
        StatusCode::FORBIDDEN
    );
    for (method, path) in [
        (Method::GET, "/api/logs/export"),
        (Method::POST, "/api/system/restore/preflight"),
        (Method::POST, "/api/storage/files/example/rename"),
        (Method::POST, "/api/storage/files/example/upload"),
        (Method::POST, "/api/notify/channels"),
    ] {
        let mut request = request(method.clone(), path, "localhost", full(""));
        request
            .headers_mut()
            .insert(header::COOKIE, cookie.parse()?);
        let response = send(&mut client, request).await?;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {path}");
        let body: Value =
            serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
        assert_eq!(body["error"], "演示模式下不可用", "{method} {path}");
    }
    let mut preview = request(Method::GET, "/api/logs?limit=1", "localhost", full(""));
    preview
        .headers_mut()
        .insert(header::COOKIE, cookie.parse()?);
    let response = send(&mut client, preview).await?;
    assert_eq!(response.status(), StatusCode::OK);
    response.into_body().collect().await?;
    let mut session = request(Method::GET, "/api/session", "localhost", full(""));
    session
        .headers_mut()
        .insert(header::COOKIE, cookie.parse()?);
    let response = send(&mut client, session).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let session: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
    let disabled = session["disabledModules"]
        .as_array()
        .context("demo disabled module list")?;
    for id in ["webservice", "ssl", "portforward"] {
        assert!(
            disabled.iter().any(|entry| entry == id),
            "{id} should be dormant in demo mode"
        );
    }
    stop_management(&mut child).await?;
    Ok(())
}

#[tokio::test]
async fn safe_entry_and_lan_only_enforced_over_real_process() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let config_path = directory.path().join("gateway.toml");
    let accounts = directory.path().join("accounts");
    let store = fg_config::ConfigStore::open(&accounts)?;
    let initial = "Fixture-initial$23";
    let password = "Lk8$yN3-pv";
    {
        let (manager, _) = fg_auth::AccountManager::open(store.clone(), Some(initial))?;
        manager.change_credentials(initial, "operator", password)?;
    }
    let backend = Origin::http("safe entry fixture").await?;
    std::fs::write(
        &config_path,
        config(&route("app.test", backend.addr, "/"), "", ""),
    )?;
    let start = || -> Result<Child> {
        Ok(Command::new(env!("CARGO_BIN_EXE_fgate"))
            .args(["serve", "--config"])
            .arg(&config_path)
            .args(["--admin-listen", "127.0.0.1:0", "--admin-dir"])
            .arg(&accounts)
            .env_remove("FERRUMGATE_LOG_LEVEL")
            .env_remove("FERRUMGATE_INITIAL_PASSWORD")
            .stderr(Stdio::piped())
            .stdout(Stdio::null())
            .kill_on_drop(true)
            .spawn()?)
    };
    async fn page(response: hyper::Response<hyper::body::Incoming>) -> Result<String> {
        let bytes = response.into_body().collect().await?.to_bytes();
        Ok(String::from_utf8(bytes.to_vec())?)
    }
    async fn entry_session(
        client: &mut hyper::client::conn::http1::SendRequest<super::common::TestBody>,
    ) -> Result<hyper::Response<hyper::body::Incoming>> {
        send(
            client,
            request(Method::GET, "/api/session", "localhost", full("")),
        )
        .await
    }

    // Run 1: the safe-entry gate answers credential requests with the
    // guard's minimal 404 page before authentication ever sees them.
    store.save(
        "ferrumgate",
        &json!({
            "listen":"127.0.0.1:0", "safePath":"/hidden-entry",
            "lanOnly":true, "denyMode":""
        }),
    )?;
    let mut child = start()?;
    let mut lines = BufReader::new(child.stderr.take().context("bootstrap output")?).lines();
    let admin = wait_listener(&mut lines, "management ready").await?;
    let mut client = http_client(connect(admin).await?).await?;
    let response = entry_session(&mut client).await?;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let text = page(response).await?;
    assert!(text.contains("noindex"), "guard entry 404 page: {text}");
    // The entry path itself stays reachable and shows the API fallback,
    // not the guard page (which also says 404 Not Found).
    let response = send(
        &mut client,
        request(Method::GET, "/hidden-entry", "localhost", full("")),
    )
    .await?;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    // Visiting the entry path plants the signed marker; the planted
    // cookie opens the gate for the following request.
    let cookie = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("gately_entry="))
        .and_then(|value| value.split(';').next())
        .expect("the entry visit plants the marker cookie")
        .to_owned();
    let text = page(response).await?;
    assert!(
        text.contains("API route not found"),
        "entry path falls through: {text}"
    );
    assert!(
        !text.contains("noindex"),
        "entry path is not denied: {text}"
    );
    let mut session = request(Method::GET, "/api/session", "localhost", full(""));
    session
        .headers_mut()
        .insert(header::COOKIE, cookie.parse()?);
    let response = send(&mut client, session).await?;
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "the gate opened: authentication answers instead of the guard"
    );
    drop(client);
    stop_management(&mut child).await?;

    // Run 2: without a safe path the entry gate disappears; the loopback
    // peer is internal, so LAN-only still lets authentication answer.
    store.save(
        "ferrumgate",
        &json!({"listen":"127.0.0.1:0", "lanOnly":true}),
    )?;
    let mut child = start()?;
    let mut lines = BufReader::new(child.stderr.take().context("lan-only output")?).lines();
    let admin = wait_listener(&mut lines, "management ready").await?;
    let mut client = http_client(connect(admin).await?).await?;
    let response = entry_session(&mut client).await?;
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "guard did not fire for an internal peer"
    );
    drop(client);
    stop_management(&mut child).await?;

    // Run 3: the stealth mode answers the entry denial with a generic
    // stock 404 that reveals nothing about the product.
    store.save(
        "ferrumgate",
        &json!({
            "listen":"127.0.0.1:0", "safePath":"/hidden-entry",
            "lanOnly":true, "denyMode":"notfound"
        }),
    )?;
    let mut child = start()?;
    let mut lines = BufReader::new(child.stderr.take().context("notfound output")?).lines();
    let admin = wait_listener(&mut lines, "management ready").await?;
    let mut client = http_client(connect(admin).await?).await?;
    let response = entry_session(&mut client).await?;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let text = page(response).await?;
    let stock = "<html>\r\n<head><title>404 Not Found</title></head>\r\n\
                 <body>\r\n<center><h1>404 Not Found</h1></center>\r\n\
                 <hr><center>web server</center>\r\n</body>\r\n</html>\r\n";
    assert_eq!(text, stock, "stealth denial is the stock 404 page");
    let lower = text.to_lowercase();
    assert!(!lower.contains("gately") && !lower.contains("ferrumgate"));
    assert!(!lower.contains("noindex"));
    drop(client);
    stop_management(&mut child).await?;
    Ok(())
}
