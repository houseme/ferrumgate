#![cfg(all(unix, feature = "mod-filebrowser"))]

use std::{net::SocketAddr, path::Path, process::Stdio, time::Duration};

use anyhow::{Context, Result};
use fg_auth::{
    AccountManager,
    token::{TokenInput, TokenManager},
};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Empty};
use hyper::{Request, StatusCode, body::Bytes};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::TcpStream,
    process::Command,
    time::{sleep, timeout},
};

const DEADLINE: Duration = Duration::from_secs(8);

fn build_fixture(dir: &Path) -> Result<std::path::PathBuf> {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("crates/fg-filebrowser/tests/fixtures/filebrowser.rs");
    let executable = dir.join("filebrowser-fixture");
    let compiler = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let status = std::process::Command::new(compiler)
        .arg("--edition=2021")
        .arg(&source)
        .arg("-o")
        .arg(&executable)
        .status()?;
    anyhow::ensure!(status.success(), "compile File Browser fixture");
    Ok(executable)
}

async fn read(address: SocketAddr, path: &str, token: Option<&str>) -> Result<(StatusCode, Value)> {
    let request = async {
        let stream = TcpStream::connect(address).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let mut request = Request::builder().uri(path).header("Host", "localhost");
        if let Some(token) = token {
            request = request.header("Authorization", format!("Bearer {token}"));
        }
        let response = sender
            .send_request(request.body(Empty::<Bytes>::new())?)
            .await?;
        let status = response.status();
        let body = response.into_body().collect().await?.to_bytes();
        Ok::<_, anyhow::Error>((status, serde_json::from_slice(&body)?))
    };
    timeout(DEADLINE, request).await?
}

#[tokio::test]
async fn filebrowser_starts_only_the_configured_program_and_protects_management_reads() -> Result<()>
{
    let directory = tempfile::tempdir()?;
    let executable = build_fixture(directory.path())?;
    let shared = directory.path().join("shared");
    std::fs::create_dir(&shared)?;
    let store = ConfigStore::open(&directory.path().join("config"))?;
    AccountManager::open(store.clone(), Some("Fixture-filebrowser$321"))?;
    let tokens = TokenManager::open(
        store.clone(),
        ["filebrowser".into()],
        std::time::Instant::now(),
    )?;
    let (_, credential) = tokens.create(
        TokenInput {
            name: "filebrowser-reader".into(),
            scopes: vec!["filebrowser:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        time::OffsetDateTime::now_utc(),
    )?;
    drop(tokens);

    let probe = std::net::TcpListener::bind("127.0.0.1:0")?;
    let listener = probe.local_addr()?;
    drop(probe);
    let instance = json!({
        "key": "localfiles",
        "name": "local test",
        "enable": true,
        "port": listener.port(),
        "adminPassword": "fixture-filebrowser-secret",
        "sources": [{"path": shared}],
        "accessUrls": ["https://files.example.test/path?fixtureSecret=yes"]
    });
    let local_bin = store.data_dir("bin")?;
    std::fs::create_dir(&local_bin)?;
    std::fs::copy(&executable, local_bin.join("filebrowser"))?;

    for configured in [false, true] {
        let bin_path = if configured {
            executable.to_str().context("fixture path")?
        } else {
            ""
        };
        store.save(
            "filebrowser",
            &json!({
                "settings": {"binPath": bin_path},
                "install": {"proxy": "http://fixture:proxy-secret@localhost:9"},
                "instances": [instance.clone()]
            }),
        )?;
        let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
            .args(["run", "-c"])
            .arg(store.dir())
            .args(["--admin-listen", "127.0.0.1:0"])
            .env_remove("FERRUMGATE_APPLY_DIR")
            .env_remove("FERRUMGATE_LOG_LEVEL")
            .env_remove("FERRUMGATE_DEMO")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let mut lines = BufReader::new(child.stderr.take().context("bootstrap output")?).lines();
        let address = timeout(DEADLINE, async {
            while let Some(line) = lines.next_line().await? {
                if line.contains("management ready")
                    && let Some(address) = line
                        .split_whitespace()
                        .find_map(|word| word.strip_prefix("listen="))
                {
                    return Ok::<SocketAddr, anyhow::Error>(address.parse()?);
                }
            }
            anyhow::bail!("management listener did not start")
        })
        .await??;

        let path = "/api/filebrowser/instances";
        assert_eq!(read(address, path, None).await?.0, StatusCode::UNAUTHORIZED);
        let view = timeout(DEADLINE, async {
            loop {
                let (status, body) = read(address, path, Some(&credential)).await?;
                assert_eq!(status, StatusCode::OK);
                let view = &body["instances"][0];
                if view["running"] == true || view["failed"].is_string() {
                    return Ok::<Value, anyhow::Error>(view.clone());
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await??;
        assert_eq!(view["running"], configured, "{view}");
        assert_eq!(view["listenIp"], "127.0.0.1");
        assert_eq!(view["adminPassword"], "********");
        assert_eq!(view["effectiveUrl"], "https://files.example.test");
        let (status, settings) =
            read(address, "/api/filebrowser/settings", Some(&credential)).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(settings["install"]["proxy"], "********");

        if configured {
            timeout(DEADLINE, async {
                while TcpStream::connect(listener).await.is_err() {
                    sleep(Duration::from_millis(50)).await;
                }
            })
            .await?;
            let rendered =
                std::fs::read_to_string(store.dir().join("filebrowser/localfiles/config.json"))?;
            assert!(rendered.contains("${FILEBROWSER_ADMIN_PASSWORD}"));
            assert!(!rendered.contains("fixture-filebrowser-secret"));
        } else {
            assert!(
                view["failed"]
                    .as_str()
                    .is_some_and(|error| error.contains("binPath"))
            );
            assert!(TcpStream::connect(listener).await.is_err());
        }
        let pid = child.id().context("running process id")?.to_string();
        assert!(
            Command::new("/bin/kill")
                .args(["-TERM", &pid])
                .status()
                .await?
                .success()
        );
        assert!(timeout(DEADLINE, child.wait()).await??.success());
        assert!(TcpStream::connect(listener).await.is_err());
    }
    Ok(())
}
