#![cfg(feature = "mod-cloudflared")]

use std::{net::SocketAddr, process::Stdio, time::Duration};

use anyhow::{Context, Result};
use fg_auth::{
    AccountManager,
    token::{TokenInput, TokenManager},
};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Full};
use hyper::{HeaderMap, Method, Request, StatusCode, body::Bytes, header};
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
const TUNNELS: &str = "/api/cloudflared/tunnels";
const ACTIVATION: &str = "/api/cloudflared/settings/activation";

async fn start(store: &ConfigStore) -> Result<(Child, SocketAddr)> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(store.dir())
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env_remove("FERRUMGATE_DEMO")
        .env("FERRUMGATE_FIXTURE_INHERITED", "sentinel")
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
    let credentials = token.map(|token| (header::AUTHORIZATION, format!("Bearer {token}")));
    request_with_credentials(admin, method, path, credentials, None).await
}

async fn request_with_credentials(
    admin: SocketAddr,
    method: Method,
    path: &str,
    credentials: Option<(header::HeaderName, String)>,
    body: Option<Value>,
) -> Result<(StatusCode, Value)> {
    let (status, _, value) = request_with_headers(admin, method, path, credentials, body).await?;
    Ok((status, value))
}

async fn request_with_headers(
    admin: SocketAddr,
    method: Method,
    path: &str,
    credentials: Option<(header::HeaderName, String)>,
    body: Option<Value>,
) -> Result<(StatusCode, HeaderMap, Value)> {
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
        let (parts, body) = response.into_parts();
        let bytes = body.collect().await?.to_bytes();
        let json = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)?
        };
        Ok((parts.status, parts.headers, json))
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
async fn cloudflared_inventory_is_opt_in_scoped_and_excludes_tunnel_credentials() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    AccountManager::open(store.clone(), Some("Fixture-cloudflared$321"))?;
    let tokens = TokenManager::open(
        store.clone(),
        ["cloudflared".into(), "status".into()],
        std::time::Instant::now(),
    )?;
    let read = token(&tokens, "cloudflared-reader", "cloudflared:read")?;
    let write = token(&tokens, "cloudflared-writer", "cloudflared:write")?;
    let other = token(&tokens, "system-reader", "status:read")?;
    drop(tokens);

    let (mut child, admin) = start(&store).await?;
    let (status, openapi) = request(admin, Method::GET, "/api/openapi.json", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(openapi["paths"][TUNNELS].is_null());
    assert!(openapi["paths"][ACTIVATION].is_null());
    child.kill().await?;

    store.save(
        "cloudflared",
        &json!({
            "settings": {"binPath":"/fixture-secret/program"},
            "install": {"proxy":"http://fixture-secret:password@127.0.0.1:9000"},
            "tunnels":[{
                "key":"012345abcdef",
                "name":"Fixture tunnel",
                "group":"Fixture group",
                "enable":true,
                "mode":"quick",
                "token":"fixture-secret-token",
                "apiToken":"fixture-secret-api",
                "service":"http://fixture-secret:password@127.0.0.1:8080",
                "extraArgs":["--config","/fixture-secret/argument"],
                "extraEnv":[["TOKEN","fixture-secret-env"]],
                "remark":"fixture-secret-remark"
            }],
        }),
    )?;
    let original = store.load_raw("cloudflared")?;

    let (mut child, admin) = start(&store).await?;
    assert_eq!(
        request(admin, Method::GET, TUNNELS, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(admin, Method::GET, TUNNELS, Some(&other)).await?.0,
        StatusCode::FORBIDDEN
    );
    for bearer in [&read, &write] {
        let (status, tunnels) = request(admin, Method::GET, TUNNELS, Some(bearer)).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            tunnels,
            json!([{
                "key":"012345abcdef",
                "name":"Fixture tunnel",
                "group":"Fixture group",
                "enable":true,
                "mode":"quick"
            }])
        );
    }
    let (status, state) =
        request(admin, Method::GET, "/api/cloudflared/status", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        state,
        json!({"configured":true,"readOnly":true,"runtimeActive":false})
    );
    let (_, openapi) = request(admin, Method::GET, "/api/openapi.json", Some(&write)).await?;
    assert!(openapi["paths"][TUNNELS]["get"].is_object());
    assert!(openapi["paths"][TUNNELS]["post"].is_null());
    assert!(openapi["paths"]["/api/cloudflared/tunnels/{key}/secrets"].is_null());
    assert!(openapi["paths"]["/api/cloudflared/tunnels/{key}/ingress"].is_null());
    assert!(openapi["paths"]["/api/cloudflared/install"].is_null());
    assert_eq!(
        openapi["paths"][ACTIVATION]["get"]["x-required-scope"],
        "cloudflared:read"
    );
    assert_eq!(
        openapi["paths"][ACTIVATION]["put"]["x-token-allowed"],
        false
    );
    assert_eq!(store.load_raw("cloudflared")?, original);
    assert!(!store.dir().join("bin").exists());
    child.kill().await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn managed_cloudflared_isolates_the_token_and_drains_the_connector() -> Result<()> {
    managed_cloudflared(false).await
}

#[cfg(unix)]
#[tokio::test]
async fn managed_cloudflared_reports_quick_url_after_edge_registration() -> Result<()> {
    managed_cloudflared(true).await
}

#[cfg(unix)]
async fn managed_cloudflared(quick: bool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    use sha2::{Digest as _, Sha256};

    const STATUS: &str = "/api/cloudflared/status";
    const RESTART: &str = "/api/cloudflared/restart";
    const TUNNEL_TOKEN: &str = "eyJhIjoiZml4dHVyZS1hY2NvdW50IiwidCI6IjAxMjM0NTY3LTg5YWItY2RlZi0wMTIzLTQ1Njc4OWFiY2RlZiIsInMiOiJabUZyWlMxelpXTnlaWFF0Wm05eUxYUmxjM1J6TFc5dWJIaz0ifQ==";

    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let executable = directory.path().join("trusted-cloudflared");
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("crates/fg-cloudflared/tests/fixtures/cloudflared.rs");
    assert!(
        Command::new(rustc)
            .args(["--edition=2024", "-o"])
            .arg(&executable)
            .arg(fixture)
            .status()
            .await?
            .success()
    );
    let digest = hex::encode(Sha256::digest(std::fs::read(&executable)?));
    let (accounts, _) = AccountManager::open(store.clone(), Some("Fixture-cloudflared$321"))?;
    accounts.change_credentials(
        "Fixture-cloudflared$321",
        "operator",
        "Manage-cloudflared$123",
    )?;
    let session = accounts
        .login("operator", "Manage-cloudflared$123")?
        .context("fixture admin session")?;
    drop(accounts);
    let cookie = format!("gately_token={}", session.token);
    let tokens = TokenManager::open(
        store.clone(),
        ["cloudflared".into()],
        std::time::Instant::now(),
    )?;
    let read = token(&tokens, "cloudflared-reader", "cloudflared:read")?;
    let write = token(&tokens, "cloudflared-writer", "cloudflared:write")?;
    drop(tokens);
    store.save(
        "ferrumgate",
        &json!({"restrictOutbound": true, "disableUpdateCheck": true}),
    )?;
    let tunnel = if quick {
        json!({
            "key": "012345abcdef", "name": "fixture quick", "enable": true, "mode": "quick",
            "service": "http://127.0.0.1:8080"
        })
    } else {
        json!({
            "key": "012345abcdef", "name": "fixture connector", "enable": true, "mode": "token",
            "token": TUNNEL_TOKEN.trim_end_matches('='), "apiToken": "fixture-api-token"
        })
    };
    store.save(
        "cloudflared",
        &json!({
            "manageTunnel": quick, "settings": {"binPath": executable, "programSha256": digest},
            "tunnels": [tunnel],
        }),
    )?;

    if !quick {
        stage_connector_activation(&store, &read, &write, &cookie).await?;
    }

    let (mut child, admin) = start(&store).await?;
    let (code, blocked) = request(admin, Method::GET, STATUS, Some(&read)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(blocked["runtimeActive"], false);
    assert!(blocked["connector"]["pid"].is_null());
    assert_eq!(blocked["connector"]["programPinConfigured"], true);
    assert_eq!(blocked["connector"]["runningProgramVerified"], false);
    let (code, _) = request_with_credentials(
        admin,
        Method::POST,
        RESTART,
        Some((header::COOKIE, cookie.clone())),
        Some(json!({"expectedPid": 1, "expectedSince": "2026-01-01T00:00:00Z"})),
    )
    .await?;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    let private_dir = pinned_paths(store.dir())?;
    let [private_dir] = private_dir.as_slice() else {
        anyhow::bail!("expected only one private cloudflared program directory");
    };
    let snapshot = private_dir.join("cloudflared");
    assert_eq!(
        std::fs::metadata(private_dir)?.permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&snapshot)?.permissions().mode() & 0o777,
        0o500
    );
    assert_eq!(
        hex::encode(Sha256::digest(std::fs::read(&snapshot)?)),
        digest
    );
    // The running generation still owns the verified copy when outbound
    // policy subsequently opens, even if the configured file is replaced.
    std::fs::write(&executable, b"replaced after startup verification")?;
    let ingress = "/api/cloudflared/tunnels/012345abcdef/ingress-summary";
    assert_eq!(
        request(admin, Method::GET, ingress, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    let invalid_version = format!("{ingress}?expectedVersion=invalid");
    assert_eq!(
        request(admin, Method::GET, &invalid_version, Some(&read))
            .await?
            .0,
        StatusCode::BAD_REQUEST
    );
    let compare = format!("{ingress}?expectedVersion=0");
    assert_eq!(
        request(admin, Method::GET, &compare, Some(&read)).await?.0,
        if quick {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
    );
    let (code, response) = request(admin, Method::GET, ingress, Some(&read)).await?;
    assert_eq!(
        code,
        if quick {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        }
    );
    assert!(!response.to_string().contains("fixture-api-token"));
    let preflight = "/api/cloudflared/tunnels/012345abcdef/ingress-preflight";
    let candidate = json!({
        "expectedVersion": 0,
        "rules": [{"hostname": "app.example.test", "service": "https://127.0.0.1:8080/"}],
        "catchAllStatus": 404
    });
    let (code, _) = request_with_credentials(
        admin,
        Method::POST,
        preflight,
        Some((header::AUTHORIZATION, format!("Bearer {read}"))),
        Some(candidate.clone()),
    )
    .await?;
    assert_eq!(code, StatusCode::FORBIDDEN);
    let (_, catalog) = request(admin, Method::GET, "/api/openapi.json", Some(&read)).await?;
    let operation = &catalog["paths"]["/api/cloudflared/tunnels/{key}/ingress-preflight"]["post"];
    assert_eq!(operation["x-required-scope"], "cloudflared:write");
    assert_eq!(operation["x-upload-max-bytes"], 128 * 1024);
    let before = store.load_raw("cloudflared")?;
    let (code, body) = request_with_credentials(
        admin,
        Method::POST,
        preflight,
        Some((header::AUTHORIZATION, format!("Bearer {write}"))),
        Some(candidate),
    )
    .await?;
    assert_eq!(
        code,
        if quick {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        }
    );
    assert!(!body.to_string().contains("fixture-api-token"));
    let (code, body) = request_with_credentials(
        admin,
        Method::POST,
        preflight,
        Some((header::COOKIE, cookie.clone())),
        Some(json!({
            "expectedVersion": 0,
            "rules": [{"hostname": "app.example.test", "service": "https://fixture-secret@127.0.0.1"}],
            "catchAllStatus": 404
        })),
    )
    .await?;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert!(!body.to_string().contains("fixture-secret"));
    assert_eq!(store.load_raw("cloudflared")?, before);
    let (code, body) = request_with_credentials(
        admin,
        Method::PUT,
        "/api/system/settings",
        Some((header::COOKIE, cookie.clone())),
        Some(json!({"restrictOutbound": false})),
    )
    .await?;
    assert_eq!(code, StatusCode::OK, "{body}");
    let (mut pid, since, record) = timeout(DEADLINE, async {
        loop {
            let (_, status) = request(admin, Method::GET, STATUS, Some(&read)).await?;
            assert!(!status.to_string().contains(TUNNEL_TOKEN));
            assert!(!status.to_string().contains("fixture-api-token"));
            assert!(!status.to_string().contains(&digest));
            assert!(
                !status
                    .to_string()
                    .contains(snapshot.to_str().context("fixture path")?)
            );
            if status["connector"]["edgeRegistered"] == true
                && let Some(pid) = status["connector"]["pid"].as_u64()
            {
                if quick {
                    assert_eq!(
                        status["connector"]["quickUrl"],
                        "https://random-words-here.trycloudflare.com"
                    );
                } else {
                    assert!(status["connector"]["quickUrl"].is_null());
                }
                let record = std::fs::read_dir(store.dir())?
                    .collect::<std::io::Result<Vec<_>>>()?
                    .into_iter()
                    .find(|entry| {
                        entry
                            .file_name()
                            .to_string_lossy()
                            .ends_with(".fixture.json")
                    });
                if let Some(record) = record {
                    assert_eq!(status["runtimeActive"], true);
                    assert_eq!(status["connector"]["programPinConfigured"], true);
                    assert_eq!(status["connector"]["runningProgramVerified"], true);
                    let observation: Value =
                        serde_json::from_slice(&std::fs::read(record.path())?)?;
                    let since = status["connector"]["since"]
                        .as_str()
                        .context("connector start time")?
                        .to_owned();
                    return Ok::<_, anyhow::Error>((pid, since, observation));
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    assert_eq!(record["tunnelToken"], if quick { "" } else { TUNNEL_TOKEN });
    assert_eq!(record["inheritedEnvironment"], false);
    assert!(!record["args"].to_string().contains(TUNNEL_TOKEN));
    assert_eq!(record["args"][0], "tunnel");
    assert_eq!(record["args"][1], "--config");
    assert_eq!(
        std::fs::read(record["args"][2].as_str().context("isolated config path")?)?,
        b"{}\n"
    );
    assert_eq!(record["args"][3], "--no-autoupdate");
    assert_eq!(record["args"][4], "--metrics");
    assert_eq!(record["args"][5], "127.0.0.1:0");
    if quick {
        assert_eq!(record["args"][6], "--url");
        assert_eq!(record["args"][7], "http://127.0.0.1:8080/");
        let loaded_config =
            std::path::Path::new(record["args"][2].as_str().context("config path")?);
        for (suffix, registered) in [("fixture-edge-down", false), ("fixture-edge-up", true)] {
            std::fs::write(loaded_config.with_extension(suffix), b"")?;
            timeout(DEADLINE, async {
                loop {
                    let (code, status) = request(admin, Method::GET, STATUS, Some(&read)).await?;
                    assert_eq!(code, StatusCode::OK);
                    assert_eq!(status["runtimeActive"], true);
                    assert_eq!(status["connector"]["pid"], pid);
                    assert_eq!(status["connector"]["since"], since);
                    if status["connector"]["edgeRegistered"] == registered {
                        assert_eq!(
                            status["connector"]["quickUrl"],
                            "https://random-words-here.trycloudflare.com"
                        );
                        return Ok::<_, anyhow::Error>(());
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .with_context(|| format!("connector edge registration should become {registered}"))??;
        }
    } else {
        assert_eq!(record["args"][6], "run");
        let (code, view) = request(admin, Method::GET, ACTIVATION, Some(&read)).await?;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(view["savedManageTunnel"], true);
        assert_eq!(view["loadedManageTunnel"], true);
        let (code, headers, state) =
            set_activation(admin, Some((header::COOKIE, cookie.clone())), &view, false).await?;
        assert_eq!(code, StatusCode::OK, "{state}");
        assert_eq!(headers["x-ferrumgate-activation"], "restart");
        assert_eq!(
            state,
            json!({"savedManageTunnel":false,"loadedManageTunnel":true})
        );
        let (_, current) = request(admin, Method::GET, STATUS, Some(&read)).await?;
        assert_eq!(current["connector"]["pid"], pid);

        let observed = json!({"expectedPid": pid, "expectedSince": since});
        let restart = |credentials, observation| {
            request_with_credentials(admin, Method::POST, RESTART, credentials, Some(observation))
        };
        for (credentials, expected) in [
            (None, StatusCode::UNAUTHORIZED),
            (
                Some((header::AUTHORIZATION, format!("Bearer {write}"))),
                StatusCode::FORBIDDEN,
            ),
        ] {
            assert_eq!(restart(credentials, observed.clone()).await?.0, expected);
        }
        let session = || Some((header::COOKIE, cookie.clone()));
        assert_eq!(
            restart(
                session(),
                json!({"expectedPid": pid, "expectedSince": "2026-01-01T00:00:00Z"}),
            )
            .await?
            .0,
            StatusCode::CONFLICT
        );
        let (_, current) = request(admin, Method::GET, STATUS, Some(&read)).await?;
        assert_eq!(current["connector"]["pid"], pid);
        let loaded_record =
            std::path::Path::new(record["args"][2].as_str().context("config path")?)
                .with_extension("fixture.json");
        std::fs::remove_file(&loaded_record)?;
        let saved = store.load_raw("cloudflared")?;

        let (code, receipt) = restart(session(), observed.clone()).await?;
        assert_eq!(code, StatusCode::OK, "{receipt}");
        assert_eq!(receipt, json!({"ok": true}));
        assert_eq!(restart(session(), observed).await?.0, StatusCode::CONFLICT);
        let restarted = timeout(DEADLINE, async {
            loop {
                let (_, status) = request(admin, Method::GET, STATUS, Some(&read)).await?;
                if status["connector"]["edgeRegistered"] == true
                    && let Some(new_pid) = status["connector"]["pid"].as_u64()
                {
                    assert_eq!(status["connector"]["runningProgramVerified"], true);
                    assert_ne!(status["connector"]["since"], since);
                    return Ok::<_, anyhow::Error>(new_pid);
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await??;
        assert_ne!(restarted, pid);
        pid = restarted;
        let replacement: Value = serde_json::from_slice(&std::fs::read(loaded_record)?)?;
        assert_eq!(replacement, record);
        assert_eq!(store.load_raw("cloudflared")?, saved);
    }

    assert!(
        Command::new("kill")
            .args(["-TERM", &child.id().context("fgate pid")?.to_string()])
            .status()
            .await?
            .success()
    );
    assert!(timeout(DEADLINE, child.wait()).await??.success());
    assert!(pinned_paths(store.dir())?.is_empty());
    assert!(
        !Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stderr(Stdio::null())
            .status()
            .await?
            .success()
    );
    if !quick {
        let (mut restarted, admin) = start(&store).await?;
        let (code, view) = request(admin, Method::GET, ACTIVATION, Some(&read)).await?;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(view["savedManageTunnel"], false);
        assert_eq!(view["loadedManageTunnel"], false);
        let (_, current) = request(admin, Method::GET, STATUS, Some(&read)).await?;
        assert!(current["connector"].is_null());
        restarted.kill().await?;
    }
    Ok(())
}

#[cfg(unix)]
fn pinned_paths(dir: &std::path::Path) -> Result<Vec<std::path::PathBuf>> {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(".cloudflared-program-")
        {
            paths.push(entry.path());
        }
    }
    Ok(paths)
}

#[cfg(unix)]
async fn set_activation(
    admin: SocketAddr,
    credentials: Option<(header::HeaderName, String)>,
    view: &Value,
    manage_tunnel: bool,
) -> Result<(StatusCode, HeaderMap, Value)> {
    request_with_headers(
        admin,
        Method::PUT,
        ACTIVATION,
        credentials,
        Some(json!({"manageTunnel":manage_tunnel,"revision":view["revision"]})),
    )
    .await
}

#[cfg(unix)]
async fn stage_connector_activation(
    store: &ConfigStore,
    read: &str,
    write: &str,
    cookie: &str,
) -> Result<()> {
    let (mut child, admin) = start(store).await?;
    let session = Some((header::COOKIE, cookie.to_owned()));
    let (code, initial) = request(admin, Method::GET, ACTIVATION, Some(read)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(initial["savedManageTunnel"], false);
    assert_eq!(initial["loadedManageTunnel"], false);
    assert_eq!(initial["revision"].as_str().map(str::len), Some(43));

    let (code, _, _) = set_activation(admin, None, &initial, true).await?;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    let (code, _, _) = set_activation(
        admin,
        Some((header::AUTHORIZATION, format!("Bearer {write}"))),
        &initial,
        true,
    )
    .await?;
    assert_eq!(code, StatusCode::FORBIDDEN);
    let (code, headers, state) = set_activation(admin, session.clone(), &initial, false).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(
        state,
        json!({"savedManageTunnel":false,"loadedManageTunnel":false})
    );
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert!(store.versions("cloudflared")?.is_empty());

    let mut candidate: Value =
        serde_json::from_slice(&store.load_raw("cloudflared")?.context("configuration")?)?;
    candidate["tunnels"][0]["extraArgs"] = json!(["--fixture-invalid"]);
    store.save("cloudflared", &candidate)?;
    let (code, _, _) = set_activation(admin, session.clone(), &initial, true).await?;
    assert_eq!(code, StatusCode::PRECONDITION_FAILED);
    let (code, invalid) = request(admin, Method::GET, ACTIVATION, Some(read)).await?;
    assert_eq!(code, StatusCode::OK);
    let (code, _, error) = set_activation(admin, session.clone(), &invalid, true).await?;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert!(!error.to_string().contains("fixture-invalid"));
    let saved: Value =
        serde_json::from_slice(&store.load_raw("cloudflared")?.context("configuration")?)?;
    assert_eq!(saved, candidate);

    candidate["tunnels"][0]["extraArgs"] = json!([]);
    let configured_digest = std::mem::replace(
        &mut candidate["settings"]["programSha256"],
        json!("0".repeat(64)),
    );
    store.save("cloudflared", &candidate)?;
    let (code, invalid_pin) = request(admin, Method::GET, ACTIVATION, Some(read)).await?;
    assert_eq!(code, StatusCode::OK);
    let (code, _, error) = set_activation(admin, session.clone(), &invalid_pin, true).await?;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert!(!error.to_string().contains(&"0".repeat(64)));
    let saved: Value =
        serde_json::from_slice(&store.load_raw("cloudflared")?.context("configuration")?)?;
    assert_eq!(saved, candidate);
    assert!(pinned_paths(store.dir())?.is_empty());

    candidate["settings"]["programSha256"] = configured_digest;
    store.save("cloudflared", &candidate)?;
    let previous = store
        .load_raw("cloudflared")?
        .context("configuration before enable")?;
    let (code, ready) = request(admin, Method::GET, ACTIVATION, Some(read)).await?;
    assert_eq!(code, StatusCode::OK);
    let (code, headers, state) = set_activation(admin, session, &ready, true).await?;
    assert_eq!(code, StatusCode::OK, "{state}");
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(
        state,
        json!({"savedManageTunnel":true,"loadedManageTunnel":false})
    );
    let (_, status) = request(admin, Method::GET, "/api/cloudflared/status", Some(read)).await?;
    assert!(status["connector"].is_null());
    assert!(pinned_paths(store.dir())?.is_empty());
    let updated: Value =
        serde_json::from_slice(&store.load_raw("cloudflared")?.context("configuration")?)?;
    candidate["manageTunnel"] = true.into();
    assert_eq!(updated, candidate);
    let versions = store.versions("cloudflared")?;
    assert_eq!(versions.len(), 1);
    assert_eq!(
        store.read_version("cloudflared", &versions[0].id)?,
        previous
    );
    child.kill().await?;
    Ok(())
}
