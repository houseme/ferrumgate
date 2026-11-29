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
use http_body_util::{BodyExt, Empty};
use hyper::{Method, Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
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
        assert_eq!(&args[3..], ["-s", "-a", "shared"]);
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
    assert!(conf.contains("read only = yes"));
    assert!(conf.contains("[shared]"));
    let port: u16 = conf.lines()
        .find_map(|line| line.trim().strip_prefix("smb ports = "))
        .unwrap().parse().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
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

async fn api(
    address: SocketAddr,
    method: Method,
    path: &str,
    authorization: Option<&str>,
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
        let response = sender
            .send_request(request.body(Empty::<Bytes>::new())?)
            .await?;
        Ok((
            response.status(),
            response.into_body().collect().await?.to_bytes(),
        ))
    })
    .await?
}

#[tokio::test]
async fn directory_smb_supervises_a_trusted_loopback_fixture_and_masks_settings() -> Result<()> {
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
    let tokens = TokenManager::open(store, ["smb".into()], Instant::now())?;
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
    drop(tokens);
    drop(reserved);

    let mut fgate = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(&config)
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

    timeout(DEADLINE, async {
        loop {
            let (code, body) = api(admin, Method::GET, "/api/smb/status", Some(&bearer)).await?;
            assert_eq!(code, StatusCode::OK);
            let state: Value = serde_json::from_slice(&body)?;
            assert!(state.get("lastError").is_none(), "{state}");
            if state["running"] == true
                && state["activeUsers"] == 1
                && state["activeShares"] == 1
                && let Ok(mut connection) = TcpStream::connect(smb).await
            {
                let mut fixture = [0; 11];
                connection.read_exact(&mut fixture).await?;
                assert_eq!(&fixture, b"smb-fixture");
                return Ok::<_, anyhow::Error>(());
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;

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
