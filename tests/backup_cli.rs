#![cfg(all(unix, feature = "mod-backup", feature = "mod-storage"))]

use std::{net::SocketAddr, process::Stdio, time::Instant};

use anyhow::{Context, Result};
use fg_auth::token::{TokenInput, TokenManager};
use fg_backup::unpack_and_validate;
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Empty};
use hyper::{Method, Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::TcpStream,
    process::Command,
    time::timeout,
};

#[tokio::test]
async fn local_backup_uses_protected_metadata_and_keeps_the_archive_private() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = ConfigStore::open(dir.path())?;
    store.save("storage", &json!({}))?;
    store.save(
        "backup",
        &json!({
            "settings": { "password": "fixture-backup-secret" }
        }),
    )?;
    store.save(
        "fixture",
        &json!({ "credential": "fixture-archive-secret" }),
    )?;

    let tokens = TokenManager::open(store, ["backup".into()], Instant::now())?;
    let create = |scope: &str| {
        tokens.create(
            TokenInput {
                name: scope.replace(':', "-"),
                scopes: vec![scope.to_owned()],
                disabled: false,
                expires_at: None,
                group: None,
            },
            OffsetDateTime::now_utc(),
        )
    };
    let reader = create("backup:read")?.1;
    let writer = create("backup:write")?.1;
    drop(tokens);

    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "--config-dir"])
        .arg(dir.path())
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_DEMO")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env("FERRUMGATE_INITIAL_PASSWORD", "Fixture-backup$123")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut logs = BufReader::new(child.stderr.take().context("fgate stderr")?).lines();
    let deadline = std::time::Duration::from_secs(10);
    let address = timeout(deadline, async {
        while let Some(line) = logs.next_line().await? {
            if line.contains("management ready") {
                let address = line
                    .split_whitespace()
                    .find_map(|field| field.strip_prefix("listen="))
                    .context("management listen address")?;
                return Ok::<SocketAddr, anyhow::Error>(address.parse()?);
            }
        }
        anyhow::bail!("management listener did not start")
    })
    .await??;

    let name = timeout(deadline, async {
        let stream = TcpStream::connect(address).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let request = |method: Method, path: &str, token: Option<&str>| {
            let mut request = Request::builder()
                .method(method)
                .uri(path)
                .header(header::HOST, address.to_string());
            if let Some(token) = token {
                request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
            }
            request.body(Empty::<Bytes>::new())
        };
        for (method, path, token, expected) in [
            (
                Method::GET,
                "/api/backup/settings",
                None,
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::POST,
                "/api/backup/run",
                Some(reader.as_str()),
                StatusCode::FORBIDDEN,
            ),
        ] {
            let response = sender.send_request(request(method, path, token)?).await?;
            assert_eq!(response.status(), expected);
            response.into_body().collect().await?;
        }

        let response = sender
            .send_request(request(Method::GET, "/api/backup/settings", Some(&reader))?)
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await?.to_bytes();
        assert!(!std::str::from_utf8(&bytes)?.contains("fixture-"));
        let settings: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(settings["password"], "********");
        assert_eq!(settings["enable"], false);

        let response = sender
            .send_request(request(Method::POST, "/api/backup/run", Some(&writer))?)
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let run: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
        assert_eq!(run["ok"], true);
        let name = run["entry"]["name"]
            .as_str()
            .context("backup filename")?
            .to_owned();

        let response = sender
            .send_request(request(Method::GET, "/api/backup/list", Some(&reader))?)
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let list: Value =
            serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
        assert_eq!(list["backups"][0]["name"], name);
        assert_eq!(list["backups"][0]["sha256"], "");

        let response = sender
            .send_request(request(Method::GET, "/api/openapi.json", Some(&writer))?)
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let doc: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
        assert_eq!(
            doc["paths"]["/api/backup/run"]["post"]["x-required-scope"],
            "backup:write"
        );
        for path in [
            "/api/backup/secrets",
            "/api/backup/download/{name}",
            "/api/backup/restore",
        ] {
            assert!(doc["paths"][path].is_null(), "sensitive route {path}");
        }
        Ok::<_, anyhow::Error>(name)
    })
    .await??;

    use std::os::unix::fs::PermissionsExt;
    let archive_dir = dir.path().join("backups");
    let archive = archive_dir.join(name);
    assert_eq!(
        std::fs::metadata(&archive_dir)?.permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&archive)?.permissions().mode() & 0o777,
        0o600
    );
    let contents = unpack_and_validate(&std::fs::read(&archive)?)?;
    let entry = contents
        .entries
        .iter()
        .find(|entry| entry.name == "fixture.json")
        .context("fixture archive entry")?;
    assert_eq!(
        serde_json::from_slice::<Value>(&entry.data)?["credential"],
        "fixture-archive-secret"
    );

    let child_pid = child.id().context("fgate pid")?.to_string();
    assert!(
        Command::new("kill")
            .args(["-TERM", &child_pid])
            .status()
            .await?
            .success()
    );
    assert!(timeout(deadline, child.wait()).await??.success());
    Ok(())
}
