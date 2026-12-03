use std::{
    net::SocketAddr,
    process::Stdio,
    time::{Duration, Instant},
};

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
    process::Command,
    time::timeout,
};

const PATH: &str = "/api/system/upgrade/artifact/verify";
const STAGE_PATH: &str = "/api/system/upgrade/artifact/stage";
const INSPECT_PATH: &str = "/api/system/upgrade/artifact/stage/inspect";
const PROOF_HEADER: &str = "x-ferrumgate-artifact-proof";
const DEADLINE: Duration = Duration::from_secs(10);

#[tokio::test]
async fn release_artifact_verification_requires_admin_session_and_build_trust() -> Result<()> {
    let config = tempfile::tempdir()?;
    let store = ConfigStore::open(config.path())?;
    store.save("ferrumgate", &json!({"restrictOutbound":true}))?;
    let (accounts, _) = AccountManager::open(store.clone(), Some("Fixture-release$123"))?;
    accounts.change_credentials(
        "Fixture-release$123",
        "operator",
        "Local-release$Fixture123",
    )?;
    let admin = accounts
        .login("operator", "Local-release$Fixture123")?
        .context("administrator session")?;
    accounts.add_readonly_user(&admin.token, "viewer", "Local-observe$Fixture123")?;
    let viewer = accounts
        .login("viewer", "Local-observe$Fixture123")?
        .context("read-only session")?;
    let admin = format!("gately_token={}", admin.token);
    let viewer = format!("gately_token={}", viewer.token);
    drop(accounts);
    let tokens = TokenManager::open(store, ["status".into()], Instant::now())?;
    let (_, token) = tokens.create(
        TokenInput {
            name: "fixture-wide-writer".into(),
            scopes: vec!["*:write".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    let token = format!("Bearer {token}");
    drop(tokens);
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "--config-dir"])
        .arg(config.path())
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env("FERRUMGATE_DEMO", "0")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut logs = BufReader::new(child.stderr.take().context("fgate stderr")?).lines();
    let address = timeout(DEADLINE, async {
        while let Some(line) = logs.next_line().await? {
            if line.contains("management ready") {
                let address = line
                    .split_whitespace()
                    .find_map(|field| field.strip_prefix("listen="))
                    .context("management listener address")?;
                return Ok::<SocketAddr, anyhow::Error>(address.parse()?);
            }
        }
        anyhow::bail!("management listener did not start")
    })
    .await??;
    let request = |method, path: &str| {
        Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, address.to_string())
    };
    let (status, schema) = send(
        address,
        request(Method::GET, "/api/openapi.json")
            .header(header::COOKIE, &admin)
            .body(Full::new(Bytes::new()))?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let operation = &schema["paths"][PATH]["post"];
    assert_eq!(operation["x-required-scope"], "!denied");
    assert_eq!(operation["x-token-allowed"], false);
    assert_eq!(operation["x-upload-max-bytes"], 128 << 20);
    assert_eq!(operation["requestBody"]["required"], true);
    assert_eq!(operation["parameters"][0]["name"], PROOF_HEADER);
    assert_eq!(operation["parameters"][0]["required"], true);
    for method in ["get", "post", "delete"] {
        let operation = &schema["paths"][STAGE_PATH][method];
        assert_eq!(operation["x-required-scope"], "!denied");
        assert_eq!(operation["x-token-allowed"], false);
    }
    assert_eq!(
        schema["paths"][STAGE_PATH]["post"]["x-upload-max-bytes"],
        128 << 20
    );
    let inspect = &schema["paths"][INSPECT_PATH]["post"];
    assert_eq!(inspect["x-required-scope"], "!denied");
    assert_eq!(inspect["x-token-allowed"], false);
    assert_eq!(inspect["x-upload-max-bytes"], 1024);
    let layout = &inspect["responses"]["200"]["content"]["application/json"]["schema"];
    assert_eq!(
        layout["properties"]["binaryFormat"]["enum"],
        json!(["elf", "mach-o", "pe"])
    );
    assert_eq!(
        layout["properties"]["binaryArchitecture"]["enum"],
        json!(["amd64", "arm64", "arm", "unknown"])
    );

    for identity in [
        None,
        Some((&header::COOKIE, &viewer)),
        Some((&header::AUTHORIZATION, &token)),
        Some((&header::COOKIE, &admin)),
    ] {
        let denial = match identity {
            None => Some(StatusCode::UNAUTHORIZED),
            Some((_, value)) if value != &admin => Some(StatusCode::FORBIDDEN),
            _ => None,
        };
        for path in [PATH, STAGE_PATH] {
            let mut request = request(Method::POST, path)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header(PROOF_HEADER, "malformed-fixture-proof");
            if let Some((header, value)) = identity {
                request = request.header(header, value);
            }
            let (status, body) = send(
                address,
                request.body(Full::new(Bytes::from_static(b"fixture bytes")))?,
            )
            .await?;
            let expected = denial.unwrap_or_else(|| {
                if fg_release_sig::trusted_keys().is_empty() || (path == STAGE_PATH && !cfg!(unix))
                {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::BAD_REQUEST
                }
            });
            assert_eq!(status, expected, "{path}");
            assert!(!body.to_string().contains("malformed-fixture-proof"));
            assert!(!body.to_string().contains("fixture bytes"));
        }
        let delete_path = format!("{STAGE_PATH}?id={}", "0".repeat(32));
        for (method, path) in [(Method::GET, STAGE_PATH), (Method::DELETE, &delete_path)] {
            let mut request = request(method, path);
            if let Some((header, value)) = identity {
                request = request.header(header, value);
            }
            let (status, _) = send(address, request.body(Full::new(Bytes::new()))?).await?;
            let expected = denial.unwrap_or_else(|| {
                if fg_release_sig::trusted_keys().is_empty() || !cfg!(unix) {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::NOT_FOUND
                }
            });
            assert_eq!(status, expected, "{path}");
        }
        let mut inspect =
            request(Method::POST, INSPECT_PATH).header(header::CONTENT_TYPE, "application/json");
        if let Some((header, value)) = identity {
            inspect = inspect.header(header, value);
        }
        let (status, _) = send(
            address,
            inspect.body(Full::new(Bytes::from(
                json!({"id":"0".repeat(32)}).to_string(),
            )))?,
        )
        .await?;
        assert_eq!(
            status,
            denial.unwrap_or_else(|| {
                if fg_release_sig::trusted_keys().is_empty() || !cfg!(unix) {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::NOT_FOUND
                }
            })
        );
    }
    child.kill().await?;
    Ok(())
}

async fn send(address: SocketAddr, request: Request<Full<Bytes>>) -> Result<(StatusCode, Value)> {
    timeout(DEADLINE, async {
        let stream = TcpStream::connect(address).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let (parts, body) = sender.send_request(request).await?.into_parts();
        Ok((
            parts.status,
            serde_json::from_slice(&body.collect().await?.to_bytes())?,
        ))
    })
    .await?
}
