use std::{
    net::SocketAddr,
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
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    process::Command,
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(10);
const RULES: &str = "/api/portforward/rules";
const SETTINGS: &str = "/api/portforward/settings";
const GROUP: &str = "/api/portforward/rules-group";

async fn call(
    address: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> Result<(StatusCode, Value)> {
    let (status, body, _) = call_with_activation(address, method, path, token, body).await?;
    Ok((status, body))
}

async fn call_with_activation(
    address: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> Result<(StatusCode, Value, Option<String>)> {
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
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let body = if let Some(body) = body {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Bytes::from(serde_json::to_vec(&body)?)
        } else {
            Bytes::new()
        };
        let response = sender.send_request(request.body(Full::new(body))?).await?;
        let status = response.status();
        let activation = response
            .headers()
            .get("x-ferrumgate-activation")
            .map(|value| value.to_str().map(str::to_owned))
            .transpose()?;
        let body = response.into_body().collect().await?.to_bytes();
        Ok((status, serde_json::from_slice(&body)?, activation))
    })
    .await?
}

#[tokio::test]
async fn portforward_admin_reads_saved_settings_and_groups_without_interrupting_a_live_relay()
-> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save(
        "account",
        &json!({
            "username": "operator",
            "passwordHash": bcrypt::hash("Fixture-portforward$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-port-forwarding-tests"
        }),
    )?;
    let tokens = TokenManager::open(
        store.clone(),
        ["portforward".into(), "status".into()],
        Instant::now(),
    )?;
    let issue = |scope: &str| -> Result<String> {
        Ok(tokens
            .create(
                TokenInput {
                    name: scope.replace(':', "-"),
                    scopes: vec![scope.to_owned()],
                    group: None,
                    disabled: false,
                    expires_at: None,
                },
                OffsetDateTime::now_utc(),
            )?
            .1)
    };
    let read = issue("portforward:read")?;
    let write = issue("portforward:write")?;
    let unrelated = issue("status:read")?;
    drop(tokens);

    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let udp_backend = UdpSocket::bind(backend.local_addr()?).await?;
    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let forwarding = reserved.local_addr()?;
    let reserved_udp = UdpSocket::bind(forwarding).await?;
    store.save(
        "portforward",
        &json!({
            "settings": {"default_max_connections": 0, "dial_timeout": 9},
            "rules": [{
                "key": "edge",
                "name": "loopback edge",
                "enable": true,
                "protocols": ["tcp", "udp"],
                "listen_address": "127.0.0.1",
                "listen_ports": forwarding.port().to_string(),
                "target_addresses": [backend.local_addr()?.to_string()],
            }],
        }),
    )?;
    drop(reserved);
    drop(reserved_udp);

    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "--config-dir"])
        .arg(directory.path())
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stderr.take().context("fgate stderr")?).lines();
    let admin = timeout(DEADLINE, async {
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

    assert_eq!(
        call(admin, Method::GET, RULES, None, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(admin, Method::GET, SETTINGS, Some(&unrelated), None)
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    let (status, before) = call(admin, Method::GET, RULES, Some(&read), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(before[0]["key"], "edge");
    let (status, settings) = call(admin, Method::GET, SETTINGS, Some(&read), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(settings["default_max_connections"], 256);
    assert_eq!(settings["dial_timeout"], 9);

    let (status, schema) = call(admin, Method::GET, "/api/openapi.json", Some(&read), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        schema["paths"][RULES]["get"]["x-required-scope"],
        "portforward:read"
    );
    assert_eq!(
        schema["paths"][RULES]["post"]["x-required-scope"],
        "portforward:write"
    );
    assert_eq!(
        schema["paths"][SETTINGS]["get"]["x-required-scope"],
        "portforward:read"
    );
    assert_eq!(
        schema["paths"][GROUP]["put"]["x-required-scope"],
        "portforward:write"
    );

    let mut forwarded = timeout(DEADLINE, TcpStream::connect(forwarding)).await??;
    forwarded.write_all(b"before").await?;
    let (mut upstream, _) = timeout(DEADLINE, backend.accept()).await??;
    let mut buffer = [0; 6];
    timeout(DEADLINE, upstream.read_exact(&mut buffer)).await??;
    assert_eq!(&buffer, b"before");
    let udp_client = UdpSocket::bind("127.0.0.1:0").await?;
    udp_client.connect(forwarding).await?;
    udp_client.send(b"before").await?;
    let (bytes, peer) = timeout(DEADLINE, udp_backend.recv_from(&mut buffer)).await??;
    assert_eq!(&buffer[..bytes], b"before");
    udp_backend.send_to(b"before", peer).await?;
    let bytes = timeout(DEADLINE, udp_client.recv(&mut buffer)).await??;
    assert_eq!(&buffer[..bytes], b"before");

    let group = json!({"keys": ["edge"], "group": "  Ops  "});
    let original = store.load_raw("portforward")?;
    assert_eq!(
        call(admin, Method::PUT, GROUP, Some(&read), Some(group.clone()))
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    let (status, _) = call(
        admin,
        Method::PUT,
        GROUP,
        Some(&write),
        Some(json!({"keys": ["edge", "missing"], "group": "broken"})),
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(store.load_raw("portforward")?, original);
    assert_eq!(
        call(admin, Method::PUT, GROUP, Some(&write), Some(group)).await?,
        (StatusCode::OK, json!({"ok": true}))
    );

    let (_, after) = call(admin, Method::GET, RULES, Some(&read), None).await?;
    let mut expected = before;
    expected[0]["group"] = json!("Ops");
    assert_eq!(after, expected);
    assert_eq!(store.versions("portforward")?.len(), 1);

    #[cfg(unix)]
    {
        let mut replacement = after[0].clone();
        replacement["deny"] = json!(["127.0.0.1"]);
        let path = "/api/portforward/rules/edge";
        let (status, saved, activation) = call_with_activation(
            admin,
            Method::PUT,
            path,
            Some(&write),
            Some(replacement.clone()),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(saved, replacement);
        assert_eq!(activation.as_deref(), Some("reload-or-restart"));
        assert_eq!(store.versions("portforward")?.len(), 2);
        assert_eq!(
            call_with_activation(admin, Method::PUT, path, Some(&write), Some(replacement)).await?,
            (StatusCode::OK, saved, None)
        );
        assert_eq!(store.versions("portforward")?.len(), 2);

        let pid = child.id().context("fgate pid")?;
        let sent = Command::new("kill")
            .args(["-HUP", &pid.to_string()])
            .status()
            .await?;
        assert!(sent.success());
        timeout(DEADLINE, async {
            while let Some(line) = lines.next_line().await? {
                if line.contains("configuration reloaded") {
                    return Ok(());
                }
                if line.contains("configuration reload rejected") {
                    anyhow::bail!("forwarding source policy reload rejected");
                }
            }
            anyhow::bail!("fgate exited before forwarding source policy reload")
        })
        .await??;

        forwarded.write_all(b"stayed").await?;
        timeout(DEADLINE, upstream.read_exact(&mut buffer)).await??;
        assert_eq!(&buffer, b"stayed");
        let mut denied = timeout(DEADLINE, TcpStream::connect(forwarding)).await??;
        let result = timeout(DEADLINE, denied.read(&mut buffer)).await?;
        match result {
            Ok(bytes) => assert_eq!(bytes, 0),
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset),
        }
        udp_client.send(b"denied").await?;
        assert!(
            timeout(
                Duration::from_millis(250),
                udp_backend.recv_from(&mut buffer)
            )
            .await
            .is_err()
        );
    }

    let mut draft = after[0].clone();
    draft["key"] = json!("draft");
    let original = store.load_raw("portforward")?;
    assert_eq!(
        call(admin, Method::POST, RULES, Some(&read), Some(draft.clone()))
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            admin,
            Method::POST,
            RULES,
            Some(&write),
            Some(draft.clone())
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(store.load_raw("portforward")?, original);

    draft["enable"] = json!(false);
    assert_eq!(
        call_with_activation(
            admin,
            Method::POST,
            RULES,
            Some(&write),
            Some(draft.clone())
        )
        .await?,
        (StatusCode::OK, draft.clone(), Some("restart".to_owned()))
    );
    assert_eq!(
        call(
            admin,
            Method::PUT,
            "/api/portforward/rules/draft/enable",
            Some(&write),
            Some(json!({"enable": true})),
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    let (status, copied) = call(
        admin,
        Method::POST,
        "/api/portforward/rules/draft/copy",
        Some(&write),
        Some(draft.clone()),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let copied_key = copied["key"].as_str().context("copied key")?;
    assert_eq!(copied_key.len(), 12);
    let order = json!({"keys": [copied_key, "draft", "edge"]});
    assert_eq!(
        call_with_activation(
            admin,
            Method::PUT,
            "/api/portforward/rules-order",
            Some(&write),
            Some(order)
        )
        .await?,
        (StatusCode::OK, json!({"ok": true}), None)
    );
    let (_, ordered) = call(admin, Method::GET, RULES, Some(&read), None).await?;
    assert_eq!(ordered[0]["key"], copied_key);
    assert_eq!(ordered[1]["key"], "draft");
    assert_eq!(ordered[2]["key"], "edge");

    draft["name"] = json!("New name");
    assert_eq!(
        call(
            admin,
            Method::PUT,
            "/api/portforward/rules/draft",
            Some(&write),
            Some(draft.clone())
        )
        .await?,
        (StatusCode::OK, draft)
    );
    assert_eq!(
        call(
            admin,
            Method::DELETE,
            "/api/portforward/rules/draft",
            Some(&write),
            None
        )
        .await?,
        (StatusCode::OK, json!({"removed": 1}))
    );
    assert_eq!(
        call(
            admin,
            Method::POST,
            "/api/portforward/rules-delete",
            Some(&write),
            Some(json!({"keys": [copied_key]}))
        )
        .await?,
        (StatusCode::OK, json!({"removed": 1}))
    );
    let (_, settings, activation) = call_with_activation(
        admin,
        Method::PUT,
        SETTINGS,
        Some(&write),
        Some(json!({"dial_timeout": 8})),
    )
    .await?;
    assert_eq!(settings["dial_timeout"], 8);
    assert_eq!(activation.as_deref(), Some("restart"));
    assert_eq!(
        call_with_activation(
            admin,
            Method::PUT,
            SETTINGS,
            Some(&write),
            Some(settings.clone())
        )
        .await?,
        (StatusCode::OK, settings, None)
    );

    forwarded.write_all(b"after!").await?;
    timeout(DEADLINE, upstream.read_exact(&mut buffer)).await??;
    assert_eq!(&buffer, b"after!");

    store.write_raw("portforward", br#"{"broken":"fixture-private"}"#)?;
    let (status, body) = call(admin, Method::GET, RULES, Some(&read), None).await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!body.to_string().contains("fixture-private"));
    store.remove("portforward")?;
    assert_eq!(
        call(admin, Method::GET, RULES, Some(&read), None).await?,
        (StatusCode::OK, json!([]))
    );
    child.kill().await?;
    Ok(())
}
