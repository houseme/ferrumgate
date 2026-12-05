#![cfg(all(unix, feature = "mod-smb"))]

use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use fg_auth::token::{TokenInput, TokenManager};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    net::{TcpListener, TcpStream},
    process::Command,
    time::{sleep, timeout},
};

const DEADLINE: Duration = Duration::from_secs(10);
const FIXTURE_PASSWORD: &str = "Fixture-shared-smb$123";

const SAMBA_FIXTURE: &str = r#"
use std::{
    env,
    fs,
    io::{self, Read, Write},
    net::TcpListener,
    path::Path,
    thread,
    time::{Duration, Instant},
};

fn main() {
    let args: Vec<_> = env::args_os().collect();
    if Path::new(&args[0]).file_name().unwrap() == "smbpasswd" {
        assert_eq!(args[1], "-c");
        assert_eq!(&args[3..5], ["-s", "-a"]);
        assert!(args[5] == "shared" || args[5] == "local");
        assert!(!Path::new(&args[2]).with_file_name("reject-password-sync").exists());
        let mut input = String::new();
        io::stdin().read_to_string(&mut input).unwrap();
        assert_eq!(input, "Fixture-shared-smb$123\nFixture-shared-smb$123\n");
        fs::write(Path::new(&args[2]).with_file_name("helper.ok"), "synced").unwrap();
        return;
    }

    assert_eq!(&args[1..4], ["-F", "--no-process-group", "-s"]);
    let conf_path = Path::new(&args[4]);
    let conf = fs::read_to_string(conf_path).unwrap();
    assert!(conf_path.with_file_name("helper.ok").exists());
    assert!(!conf.contains("Fixture-shared-smb"));
    assert!(conf.contains("interfaces = 127.0.0.1"));
    assert!(conf.contains("bind interfaces only = yes"));
    assert!(conf.contains("multicast dns register = no"));
    assert!(conf.contains("follow symlinks = no"));
    if conf.contains("[shared]") {
        assert!(conf.contains("read only = yes"));
    } else {
        assert!(conf.contains("[first]") && conf.contains("[second]"));
    }
    let port: u16 = conf.lines()
        .find_map(|line| line.trim().strip_prefix("smb ports = "))
        .unwrap().parse().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if fs::remove_file(conf_path.with_file_name("restart-once")).is_ok() {
            std::process::exit(1);
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.write_all(b"smb-fixture");
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break,
        }
    }
}
"#;

async fn build_fixture(directory: &Path) -> Result<PathBuf> {
    let source = directory.join("fixture.rs");
    let executable = directory.join("smbd");
    fs::write(&source, SAMBA_FIXTURE)?;
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let status = timeout(
        Duration::from_secs(30),
        Command::new(rustc)
            .arg("--edition=2024")
            .arg(&source)
            .arg("-o")
            .arg(&executable)
            .kill_on_drop(true)
            .status(),
    )
    .await??;
    assert!(status.success());
    fs::copy(&executable, directory.join("smbpasswd"))?;
    Ok(executable)
}

fn pin_directories(config: &Path) -> Result<Vec<PathBuf>> {
    let mut directories = Vec::new();
    for entry in fs::read_dir(config)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(".smbd-program-")
        {
            directories.push(entry.path());
        }
    }
    Ok(directories)
}

async fn api(
    address: SocketAddr,
    method: Method,
    path: &str,
    authorization: Option<&str>,
) -> Result<(StatusCode, Bytes)> {
    api_with_body(address, method, path, authorization, None).await
}

async fn api_with_body(
    address: SocketAddr,
    method: Method,
    path: &str,
    authorization: Option<&str>,
    body: Option<&str>,
) -> Result<(StatusCode, Bytes)> {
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
        if let Some(value) = authorization {
            request = request.header(header::AUTHORIZATION, value);
        }
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        let body = Full::new(Bytes::copy_from_slice(body.unwrap_or_default().as_bytes()));
        let response = sender.send_request(request.body(body)?).await?;
        Ok((
            response.status(),
            response.into_body().collect().await?.to_bytes(),
        ))
    })
    .await?
}

async fn start_fgate(
    config: &Path,
) -> Result<(
    tokio::process::Child,
    tokio::io::Lines<BufReader<tokio::process::ChildStderr>>,
    SocketAddr,
)> {
    let mut fgate = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(config)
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
    Ok((fgate, stderr, admin))
}

async fn wait_for_smb(
    admin: SocketAddr,
    smb: SocketAddr,
    bearer: &str,
    encrypted: bool,
    shares: usize,
) -> Result<()> {
    timeout(DEADLINE, async {
        loop {
            let (code, body) = api(admin, Method::GET, "/api/smb/status", Some(bearer)).await?;
            assert_eq!(code, StatusCode::OK);
            let state: Value = serde_json::from_slice(&body)?;
            assert!(state.get("lastError").is_none(), "{state}");
            if state["running"] == true
                && state["activeUsers"] == 1
                && state["activeShares"] == shares
                && let Ok(mut connection) = TcpStream::connect(smb).await
            {
                assert_eq!(state["requireEncryption"], encrypted);
                let mut fixture = [0; 11];
                connection.read_exact(&mut fixture).await?;
                assert_eq!(&fixture, b"smb-fixture");
                return Ok::<_, anyhow::Error>(());
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await?
}

async fn stop_fgate(fgate: &mut tokio::process::Child, smb: SocketAddr) -> Result<()> {
    assert!(
        Command::new("kill")
            .args(["-TERM", &fgate.id().context("fgate pid")?.to_string()])
            .status()
            .await?
            .success()
    );
    assert!(timeout(DEADLINE, fgate.wait()).await??.success());
    assert!(TcpStream::connect(smb).await.is_err());
    Ok(())
}

#[tokio::test]
async fn directory_smb_masks_settings_and_activates_staged_encryption_after_restart() -> Result<()>
{
    let temporary = tempfile::tempdir()?;
    let share = temporary.path().join("share");
    fs::create_dir(&share)?;
    let config = temporary.path().join("config");
    let store = ConfigStore::open(&config)?;
    let executable = build_fixture(temporary.path()).await?;

    store.save(
        "account",
        &json!({
            "username":"operator",
            "passwordHash": bcrypt::hash("Fixture-admin-smb$123", 4)?,
            "sessionSecret":"fixture-session-secret-for-smb-tests"
        }),
    )?;
    store.save(
        "fileusers",
        &json!({"users":[{
            "name":"shared", "password":FIXTURE_PASSWORD, "root":share, "readOnly":true
        }]}),
    )?;
    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let smb = reserved.local_addr()?;
    store.save(
        "smb",
        &json!({
            "enable": true, "sharedUsers": true, "port": smb.port(), "smbdPath": executable
        }),
    )?;
    let tokens = TokenManager::open(store.clone(), ["smb".into()], Instant::now())?;
    let (_, token) = tokens.create(
        TokenInput {
            name: "smb-reader".into(),
            scopes: vec!["smb:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    let (_, writer) = tokens.create(
        TokenInput {
            name: "smb-writer".into(),
            scopes: vec!["smb:write".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    drop(tokens);
    drop(reserved);

    let (mut fgate, _stderr, admin) = start_fgate(&config).await?;

    let bearer = format!("Bearer {token}");
    let path = "/api/smb/settings";
    assert_eq!(
        api(admin, Method::GET, path, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    let (code, body) = api(admin, Method::GET, path, Some(&bearer)).await?;
    assert_eq!(code, StatusCode::OK);
    assert!(!String::from_utf8_lossy(&body).contains(FIXTURE_PASSWORD));
    let settings: Value = serde_json::from_slice(&body)?;
    assert_eq!(settings["listenIp"], "127.0.0.1");
    assert_eq!(settings["mdns"], false);
    assert_eq!(
        api(admin, Method::PUT, path, Some(&bearer)).await?.0,
        StatusCode::METHOD_NOT_ALLOWED
    );

    wait_for_smb(admin, smb, &bearer, false, 1).await?;
    let (_, status) = api(admin, Method::GET, "/api/smb/status", Some(&bearer)).await?;
    let status: Value = serde_json::from_slice(&status)?;
    assert_eq!(status["programPinConfigured"], false);
    assert_eq!(status["runningProgramVerified"], false);
    let rendered = config.join("smb").join("smb.conf");
    let loaded_config = fs::read_to_string(&rendered)?;
    assert!(loaded_config.contains("smb encrypt = desired"));

    let path = "/api/smb/settings/encryption";
    let writer = format!("Bearer {writer}");
    let restart = "/api/smb/restart";
    let observed = |status: &Value| {
        json!({"expectedPid":status["pid"], "expectedSince":status["since"]}).to_string()
    };
    assert_eq!(
        api_with_body(
            admin,
            Method::POST,
            restart,
            Some(&writer),
            Some(&observed(&status))
        )
        .await?
        .0,
        StatusCode::CONFLICT,
        "an unverified daemon is ineligible for an API restart"
    );
    let enable = r#"{"expectedRequireEncryption":false,"requireEncryption":true}"#;
    let stale = r#"{"expectedRequireEncryption":true,"requireEncryption":true}"#;
    let raw = store.load_raw("smb")?.context("initial SMB settings")?;
    let users = store.load_raw("fileusers")?;
    assert_eq!(
        api(admin, Method::GET, path, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    let (code, body) = api(admin, Method::GET, path, Some(&bearer)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"savedRequireEncryption":false, "loadedRequireEncryption":false})
    );
    for (authorization, body, expected) in [
        (None, enable, StatusCode::UNAUTHORIZED),
        (Some(bearer.as_str()), enable, StatusCode::FORBIDDEN),
        (Some(writer.as_str()), stale, StatusCode::CONFLICT),
        (
            Some(writer.as_str()),
            r#"{"requireEncryption":true}"#,
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(
            api_with_body(admin, Method::PUT, path, authorization, Some(body))
                .await?
                .0,
            expected
        );
    }
    let oversized = format!("{enable}{}", " ".repeat(1024));
    assert_eq!(
        api_with_body(admin, Method::PUT, path, Some(&writer), Some(&oversized))
            .await?
            .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(store.load_raw("smb")?.as_deref(), Some(raw.as_slice()));

    let (code, body) = api_with_body(admin, Method::PUT, path, Some(&writer), Some(enable)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"savedRequireEncryption":true, "loadedRequireEncryption":false})
    );
    let mut expected: fg_smb::Settings = serde_json::from_slice(&raw)?;
    expected.require_encryption = true;
    assert_eq!(
        store.load("smb")?,
        fg_config::Loaded::Found(expected.clone())
    );
    assert_eq!(store.load_raw("fileusers")?, users);
    assert_eq!(fs::read_to_string(&rendered)?, loaded_config);
    let versions = store.versions("smb")?;
    assert_eq!(versions.len(), 1);
    for (body, expected) in [
        (enable, StatusCode::CONFLICT),
        (stale, StatusCode::OK),
        (
            r#"{"expectedRequireEncryption":true,"requireEncryption":false}"#,
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(
            api_with_body(admin, Method::PUT, path, Some(&writer), Some(body))
                .await?
                .0,
            expected
        );
    }
    assert_eq!(store.versions("smb")?.len(), versions.len());
    stop_fgate(&mut fgate, smb).await?;

    expected.smbd_sha256 = Some("0".repeat(64));
    store.save("smb", &expected)?;
    let error = fg_smb::Module::configured(store.clone(), fg_core::events::EventBus::default())
        .err()
        .context("startup must reject an incorrect smbdSha256")?;
    assert!(
        format!("{error:#}").contains("managed program SHA-256 does not match"),
        "{error:#}"
    );
    assert!(pin_directories(&config)?.is_empty());

    let sha256 = Sha256::digest(fs::read(&executable)?);
    let digest = hex::encode(sha256);
    expected.smbd_sha256 = Some(digest.clone());
    store.save("smb", &expected)?;

    let (mut fgate, _stderr, admin) = start_fgate(&config).await?;
    wait_for_smb(admin, smb, &bearer, true, 1).await?;
    assert!(fs::read_to_string(&rendered)?.contains("smb encrypt = required"));
    let (_, settings) = api(admin, Method::GET, "/api/smb/settings", Some(&bearer)).await?;
    assert!(!String::from_utf8_lossy(&settings).contains(&digest));
    assert!(
        serde_json::from_slice::<Value>(&settings)?
            .get("smbdSha256")
            .is_none()
    );
    let (status, body) = api(admin, Method::GET, "/api/smb/status", Some(&bearer)).await?;
    assert_eq!(status, StatusCode::OK);
    let first: Value = serde_json::from_slice(&body)?;
    assert_eq!(first["programPinConfigured"], true);
    assert_eq!(first["runningProgramVerified"], true);
    assert!(!String::from_utf8_lossy(&body).contains(".smbd-program-"));

    let directories = pin_directories(&config)?;
    let [private] = directories.as_slice() else {
        anyhow::bail!("expected exactly one private Samba program snapshot");
    };
    let snapshot = private.join("smbd");
    use std::os::unix::fs::PermissionsExt as _;
    assert_eq!(fs::metadata(private)?.permissions().mode() & 0o777, 0o700);
    assert_eq!(fs::metadata(&snapshot)?.permissions().mode() & 0o777, 0o500);
    assert_eq!(Sha256::digest(fs::read(&snapshot)?), sha256);
    fs::write(&executable, b"replaced original synthetic smbd")?;

    expected.port = if smb.port() == 19001 { 19002 } else { 19001 };
    store.save("smb", &expected)?;
    let staged = store.load_raw("smb")?;
    let versions = store.versions("smb")?.len();
    let loaded_bundle = fs::read(&rendered)?;
    fs::write(rendered.with_file_name("reject-password-sync"), [])?;
    let request = observed(&first);
    let stale_observation =
        json!({"expectedPid": first["pid"], "expectedSince":"2000-01-01T00:00:00Z"}).to_string();
    let invalid_observation =
        json!({"expectedPid": first["pid"], "expectedSince":"invalid"}).to_string();
    let oversized =
        json!({"expectedPid":first["pid"], "expectedSince":"a".repeat(1024)}).to_string();
    for (authorization, payload, expected) in [
        (None, request.as_str(), StatusCode::UNAUTHORIZED),
        (Some(bearer.as_str()), &request, StatusCode::FORBIDDEN),
        (
            Some(writer.as_str()),
            &stale_observation,
            StatusCode::CONFLICT,
        ),
        (
            Some(writer.as_str()),
            &invalid_observation,
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer.as_str()),
            &oversized,
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        assert_eq!(
            api_with_body(admin, Method::POST, restart, authorization, Some(payload))
                .await?
                .0,
            expected
        );
    }
    let (_, body) = api(admin, Method::GET, "/api/smb/status", Some(&bearer)).await?;
    let still_first: Value = serde_json::from_slice(&body)?;
    assert_eq!(observed(&still_first), request);

    let (status, body) =
        api_with_body(admin, Method::POST, restart, Some(&writer), Some(&request)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&body)?, json!({"ok":true}));
    wait_for_smb(admin, smb, &bearer, true, 1).await?;
    let (_, body) = api(admin, Method::GET, "/api/smb/status", Some(&bearer)).await?;
    let replacement: Value = serde_json::from_slice(&body)?;
    assert_ne!(observed(&replacement), request);
    assert_eq!(replacement["runningProgramVerified"], true);
    assert_eq!(replacement["port"], smb.port());
    assert_eq!(
        api_with_body(admin, Method::POST, restart, Some(&writer), Some(&request))
            .await?
            .0,
        StatusCode::CONFLICT,
        "a successful restart invalidates the prior process observation"
    );
    assert_eq!(store.load_raw("smb")?, staged);
    assert_eq!(store.versions("smb")?.len(), versions);
    assert_eq!(fs::read(&rendered)?, loaded_bundle);

    fs::write(rendered.with_file_name("restart-once"), [])?;
    timeout(DEADLINE, async {
        loop {
            let (status, body) = api(admin, Method::GET, "/api/smb/status", Some(&bearer)).await?;
            assert_eq!(status, StatusCode::OK);
            let state: Value = serde_json::from_slice(&body)?;
            if state["restarts"] == 1 && state["running"] == true {
                assert_ne!(state["pid"], replacement["pid"]);
                assert_eq!(state["runningProgramVerified"], true);
                return Ok::<_, anyhow::Error>(());
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    wait_for_smb(admin, smb, &bearer, true, 1).await?;
    let (code, body) = api(admin, Method::GET, path, Some(&bearer)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"savedRequireEncryption":true, "loadedRequireEncryption":true})
    );
    stop_fgate(&mut fgate, smb).await?;
    assert!(pin_directories(&config)?.is_empty());
    Ok(())
}

#[tokio::test]
async fn smb_local_user_remark_stages_only_display_metadata() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let share = temporary.path().join("share");
    fs::create_dir(&share)?;
    let config = temporary.path().join("config");
    let store = ConfigStore::open(&config)?;
    store.save(
        "account",
        &json!({
            "username": "operator",
            "passwordHash": bcrypt::hash("Fixture-smb-remark$123", 4)?,
            "sessionSecret": "fixture-session-for-smb-remark-tests"
        }),
    )?;
    let before: fg_smb::Settings = serde_json::from_value(json!({
        "enable": false,
        "requireEncryption": true,
        "smbdPath": temporary.path().join("operator-smbd"),
        "users": [{
            "name": "local",
            "password": FIXTURE_PASSWORD,
            "mounts": [{"name": "files", "path": share, "readOnly": true}],
            "remark": "before"
        }]
    }))?;
    store.save("smb", &before)?;

    let tokens = TokenManager::open(store.clone(), ["smb".into()], Instant::now())?;
    let auth = |scope: &str| -> Result<String> {
        let (_, token) = tokens.create(
            TokenInput {
                name: format!("smb-{scope}"),
                scopes: vec![scope.into()],
                disabled: false,
                expires_at: None,
                group: None,
            },
            OffsetDateTime::now_utc(),
        )?;
        Ok(format!("Bearer {token}"))
    };
    let read = auth("smb:read")?;
    let write = auth("smb:write")?;
    drop(tokens);
    let (mut fgate, _stderr, address) = start_fgate(&config).await?;
    let remark_path = "/api/smb/users/LOCAL/remark";
    let update = r#"{"remark":"  Display only  "}"#;
    assert_eq!(
        api_with_body(address, Method::PUT, remark_path, Some(&read), Some(update))
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    for body in [
        r#"{"remark":"bad","password":"not-an-editable-field"}"#,
        r#"{"remark":"line\ncontrol"}"#,
    ] {
        assert_eq!(
            api_with_body(address, Method::PUT, remark_path, Some(&write), Some(body))
                .await?
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        api_with_body(
            address,
            Method::PUT,
            "/api/smb/users/missing/remark",
            Some(&write),
            Some(update),
        )
        .await?
        .0,
        StatusCode::NOT_FOUND
    );

    let (code, data) = api_with_body(
        address,
        Method::PUT,
        remark_path,
        Some(&write),
        Some(update),
    )
    .await?;
    assert_eq!(code, StatusCode::OK);
    assert!(!String::from_utf8_lossy(&data).contains(FIXTURE_PASSWORD));
    let written: Value = serde_json::from_slice(&data)?;
    assert_eq!(written["users"][0]["remark"], "Display only");
    assert_eq!(written["users"][0]["password"], "********");

    let (code, data) = api(address, Method::GET, "/api/smb/settings", Some(&read)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&data)?, written);
    let mut expected = before;
    expected.users[0].remark = "Display only".into();
    assert_eq!(store.load("smb")?, fg_config::Loaded::Found(expected));
    let versions = store.versions("smb")?;
    assert_eq!(versions.len(), 1);

    assert_eq!(
        api_with_body(
            address,
            Method::PUT,
            remark_path,
            Some(&write),
            Some(update)
        )
        .await?
        .0,
        StatusCode::OK
    );
    assert_eq!(store.versions("smb")?.len(), versions.len());
    let (code, data) = api(address, Method::GET, "/api/smb/status", Some(&read)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&data)?["running"], false);
    assert!(!config.join("smb/smb.conf").exists());

    fgate.kill().await?;
    Ok(())
}

#[tokio::test]
async fn smb_stages_one_observed_local_share_as_read_only() -> Result<()> {
    const FIRST: &str = "/api/smb/users/LOCAL/shares/first/access";
    const SECOND: &str = "/api/smb/users/local/shares/second/access";

    let temporary = tempfile::tempdir()?;
    let first = temporary.path().join("first");
    let second = temporary.path().join("second");
    fs::create_dir(&first)?;
    fs::create_dir(&second)?;
    let config = temporary.path().join("config");
    let store = ConfigStore::open(&config)?;
    let executable = build_fixture(temporary.path()).await?;
    store.save(
        "account",
        &json!({
            "username": "operator",
            "passwordHash": bcrypt::hash("Fixture-smb-share$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-smb-shares"
        }),
    )?;
    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let smb = reserved.local_addr()?;
    let mut document = json!({
        "enable": true,
        "port": smb.port(),
        "smbdPath": executable,
        "users": [{
            "name": "local",
            "password": FIXTURE_PASSWORD,
            "remark": "stable",
            "mounts": [{"name": "first", "path": first}, {"name": "second", "path": second}]
        }]
    });
    store.save("smb", &document)?;
    let tokens = TokenManager::open(store.clone(), ["smb".into()], Instant::now())?;
    let authorization = |scope: &str| -> Result<String> {
        let (_, token) = tokens.create(
            TokenInput {
                name: format!("smb-{scope}"),
                scopes: vec![format!("smb:{scope}")],
                disabled: false,
                expires_at: None,
                group: None,
            },
            OffsetDateTime::now_utc(),
        )?;
        Ok(format!("Bearer {token}"))
    };
    let read = authorization("read")?;
    let write = authorization("write")?;
    drop(tokens);
    drop(reserved);

    let (mut fgate, _stderr, admin) = start_fgate(&config).await?;
    wait_for_smb(admin, smb, &read, false, 2).await?;
    let rendered = config.join("smb/smb.conf");
    let loaded = fs::read_to_string(&rendered)?;
    assert_eq!(rendered_read_only(&loaded, "first"), Some("no"));
    assert_eq!(rendered_read_only(&loaded, "second"), Some("no"));
    assert_eq!(
        api(admin, Method::GET, FIRST, None).await?.0,
        StatusCode::UNAUTHORIZED
    );

    let observe = async |admin, path: &str| -> Result<Value> {
        let (status, data) = api(admin, Method::GET, path, Some(&read)).await?;
        assert_eq!(status, StatusCode::OK);
        Ok(serde_json::from_slice(&data)?)
    };
    let initial = observe(admin, FIRST).await?;
    assert_eq!(
        initial,
        json!({"savedReadOnly":false,"loadedReadOnly":false,"revision":initial["revision"]})
    );
    assert_eq!(
        initial["revision"]
            .as_str()
            .context("share revision")?
            .len(),
        43
    );
    let request = |view: &Value, read_only| {
        json!({"revision": view["revision"], "readOnly": read_only}).to_string()
    };
    let body = request(&initial, true);
    let downgrade = request(&initial, false);
    let oversized = format!("{body}{}", " ".repeat(1024));
    let before = store.load_raw("smb")?;
    let history = store.versions("smb")?.len();
    for (path, auth, body, expected) in [
        (FIRST, None, body.as_str(), StatusCode::UNAUTHORIZED),
        (
            FIRST,
            Some(read.as_str()),
            body.as_str(),
            StatusCode::FORBIDDEN,
        ),
        (
            SECOND,
            Some(write.as_str()),
            body.as_str(),
            StatusCode::PRECONDITION_FAILED,
        ),
        (
            FIRST,
            Some(write.as_str()),
            downgrade.as_str(),
            StatusCode::BAD_REQUEST,
        ),
        (
            FIRST,
            Some(write.as_str()),
            oversized.as_str(),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        assert_eq!(
            api_with_body(admin, Method::PUT, path, auth, Some(body))
                .await?
                .0,
            expected
        );
    }
    assert_eq!(store.load_raw("smb")?, before);
    assert_eq!(store.versions("smb")?.len(), history);

    document["users"][0]["remark"] = json!("edited");
    store.save("smb", &document)?;
    assert_eq!(
        api_with_body(admin, Method::PUT, FIRST, Some(&write), Some(&body))
            .await?
            .0,
        StatusCode::PRECONDITION_FAILED
    );
    let refreshed = observe(admin, FIRST).await?;
    let body = request(&refreshed, true);
    let (status, data) =
        api_with_body(admin, Method::PUT, FIRST, Some(&write), Some(&body)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&data)?,
        json!({"readOnly":true})
    );
    document["users"][0]["mounts"][0]["readOnly"] = json!(true);
    assert_eq!(store.load("smb")?, fg_config::Loaded::Found(document));
    assert_eq!(fs::read_to_string(&rendered)?, loaded);

    let staged = observe(admin, FIRST).await?;
    assert_eq!(staged["savedReadOnly"], true);
    assert_eq!(staged["loadedReadOnly"], false);
    let sibling = observe(admin, SECOND).await?;
    assert_eq!(sibling["savedReadOnly"], false);
    assert_eq!(sibling["loadedReadOnly"], false);
    assert_eq!(
        api_with_body(admin, Method::PUT, FIRST, Some(&write), Some(&body))
            .await?
            .0,
        StatusCode::PRECONDITION_FAILED
    );
    let history = store.versions("smb")?.len();
    let idempotent = request(&staged, true);
    assert_eq!(
        api_with_body(admin, Method::PUT, FIRST, Some(&write), Some(&idempotent))
            .await?
            .0,
        StatusCode::OK
    );
    assert_eq!(store.versions("smb")?.len(), history);
    stop_fgate(&mut fgate, smb).await?;

    let (mut fgate, _stderr, admin) = start_fgate(&config).await?;
    wait_for_smb(admin, smb, &read, false, 2).await?;
    let conf = fs::read_to_string(&rendered)?;
    assert_eq!(rendered_read_only(&conf, "first"), Some("yes"));
    assert_eq!(rendered_read_only(&conf, "second"), Some("no"));
    let restarted = observe(admin, FIRST).await?;
    assert_eq!(restarted["savedReadOnly"], true);
    assert_eq!(restarted["loadedReadOnly"], true);
    assert_ne!(restarted["revision"], staged["revision"]);
    stop_fgate(&mut fgate, smb).await?;
    Ok(())
}

fn rendered_read_only<'a>(conf: &'a str, share: &str) -> Option<&'a str> {
    let header = format!("[{share}]\n");
    let (_, section) = conf.split_once(header.as_str())?;
    section
        .lines()
        .take_while(|line| !line.starts_with('['))
        .find_map(|line| line.trim().strip_prefix("read only = "))
}
