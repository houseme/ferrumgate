#![cfg(all(unix, feature = "mod-storage"))]

use std::{
    net::SocketAddr,
    process::Stdio,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use fg_auth::token::{TokenInput, TokenManager};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Empty};
use hyper::{HeaderMap, Method, Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::TcpStream,
    process::Command,
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(8);
const LOCAL_FILES: &str = "/api/storage/files/local";
const MOUNTS: &str = "/api/storage/mounts";

async fn get(
    address: SocketAddr,
    path: &str,
    token: Option<&str>,
    range: Option<&str>,
) -> Result<(StatusCode, HeaderMap, Bytes)> {
    timeout(DEADLINE, async {
        let stream = TcpStream::connect(address).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let mut request = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(header::HOST, address.to_string())
            .header(header::CONNECTION, "close");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(range) = range {
            request = request.header(header::RANGE, range);
        }
        let response = sender
            .send_request(request.body(Empty::<Bytes>::new())?)
            .await?;
        let (parts, body) = response.into_parts();
        Ok((
            parts.status,
            parts.headers,
            body.collect().await?.to_bytes(),
        ))
    })
    .await?
}

fn token(manager: &TokenManager, level: &str) -> Result<String> {
    Ok(manager
        .create(
            TokenInput {
                name: format!("storage-{level}"),
                scopes: vec![format!("storage:{level}")],
                disabled: false,
                expires_at: None,
                group: None,
            },
            OffsetDateTime::now_utc(),
        )?
        .1)
}

#[tokio::test]
async fn directory_storage_browses_only_local_mounts_with_scoped_streaming() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let directory = fixture.path().join("private-config");
    let store = ConfigStore::open(&directory)?;
    fg_auth::AccountManager::open(store.clone(), Some("Storage-admin-fixture$123"))?;
    std::fs::write(fixture.path().join("visible.txt"), "0123456789")?;
    std::fs::write(directory.join("hidden.txt"), "protected fixture")?;
    let many = fixture.path().join("many");
    std::fs::create_dir(&many)?;
    for index in 0..5 {
        std::fs::write(many.join(index.to_string()), "")?;
    }

    store.save(
        "storage",
        &json!({
            "maxListEntries":4,
            "mounts":[
                {"key":"local","name":"Local fixture","enable":true,"path":fixture.path(),"readOnly":true},
                {"key":"dav","name":"Deferred remote","enable":true,"kind":"webdav",
                 "url":"http://remote-credential.example.test/","username":"remote-user","password":"remote-password"}
            ]
        }),
    )?;
    let tokens = TokenManager::open(store, ["storage".into()], Instant::now())?;
    let reader = token(&tokens, "read")?;
    let writer = token(&tokens, "write")?;
    drop(tokens);

    let mut fgate = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(&directory)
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
                    .find_map(|field| field.strip_prefix("listen="))
                    .context("management address")?
                    .parse()
                    .map_err(anyhow::Error::from);
            }
        }
        anyhow::bail!("fgate did not start management")
    })
    .await??;

    assert_eq!(
        get(admin, MOUNTS, None, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    let (status, _, data) = get(admin, MOUNTS, Some(&reader), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!String::from_utf8_lossy(&data).contains("remote-"));
    let inventory: Value = serde_json::from_slice(&data)?;
    assert_eq!(inventory["mounts"][0]["key"], "local");
    assert_eq!(inventory["mounts"][1]["kind"], "webdav");
    assert_eq!(inventory["mounts"][1]["password"], "********");

    let list = format!("{LOCAL_FILES}/list");
    assert_eq!(
        get(admin, &list, Some(&reader), None).await?.0,
        StatusCode::FORBIDDEN
    );
    let (status, _, data) = get(admin, &list, Some(&writer), None).await?;
    assert_eq!(status, StatusCode::OK);
    let listing: Value = serde_json::from_slice(&data)?;
    assert_eq!(listing["readOnly"], true);
    let names: Vec<_> = listing["entries"]
        .as_array()
        .context("listing entries")?
        .iter()
        .map(|entry| entry["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["many", "visible.txt"]);
    assert_eq!(
        get(admin, &format!("{list}?path=many"), Some(&writer), None)
            .await?
            .0,
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(
        get(admin, "/api/storage/files/dav/list", Some(&writer), None)
            .await?
            .0,
        StatusCode::NOT_IMPLEMENTED
    );

    let (status, headers, bytes) = get(
        admin,
        &format!("{LOCAL_FILES}/download?path=visible.txt"),
        Some(&writer),
        Some("bytes=2-5"),
    )
    .await?;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(bytes, "2345");
    assert_eq!(headers[header::CONTENT_RANGE], "bytes 2-5/10");
    assert!(
        headers[header::CONTENT_DISPOSITION]
            .to_str()?
            .starts_with("attachment")
    );
    assert_eq!(
        get(
            admin,
            &format!("{LOCAL_FILES}/download?path=private-config/hidden.txt"),
            Some(&writer),
            None,
        )
        .await?
        .0,
        StatusCode::NOT_FOUND
    );
    fgate.kill().await?;
    Ok(())
}
