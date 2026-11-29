use std::{net::SocketAddr, process::Stdio};

use anyhow::{Context, Result};
use http_body_util::BodyExt;
use hyper::{Method, StatusCode, client::conn::http1::SendRequest, header};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
    time::timeout,
};

use super::common::{
    DEADLINE, Origin, TestBody, connect, free_tcp_ports, full, get, http_client, request, send,
};

const IMPORT: &str = "/api/webservice/import/nginx";

async fn import(
    client: &mut SendRequest<TestBody>,
    token: Option<&str>,
    config: &str,
    apply: bool,
    enable: bool,
) -> Result<(StatusCode, Value)> {
    let mut post = request(
        Method::POST,
        IMPORT,
        "localhost",
        full(json!({"config": config, "apply": apply, "enable": enable}).to_string()),
    );
    post.headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse()?);
    if let Some(token) = token {
        post.headers_mut()
            .insert(header::AUTHORIZATION, format!("Bearer {token}").parse()?);
    }
    let response = send(client, post).await?;
    let status = response.status();
    let bytes = response.into_body().collect().await?.to_bytes();
    Ok((status, serde_json::from_slice(&bytes)?))
}

#[tokio::test]
async fn nginx_import_previews_saves_and_serves_after_reload() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = fg_config::ConfigStore::open(directory.path())?;
    let token = "nginx-import-fixture-legacy-token";
    store.save("ferrumgate", &json!({"apiToken": token}))?;
    let ports = free_tcp_ports(2)?;
    let (active, staged) = (ports[0], ports[1]);
    store.save(
        "webservice",
        &json!({
            "settings": {"enable": true},
            "listeners": [{
                "key": "edge", "name": "Existing", "enable": true,
                "listenIp": "127.0.0.1", "port": active,
                "sites": [{"key": "base", "domains": ["base.test"], "siteType": "text", "textBody": "base"}],
            }],
        }),
    )?;
    let before = store.load_raw("webservice")?;
    let backend = Origin::http("Nginx import reached the backend").await?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["serve", "--config"])
        .arg(directory.path())
        .args(["--admin-listen", "127.0.0.1:0", "--admin-dir"])
        .arg(directory.path())
        .env(
            "FERRUMGATE_INITIAL_PASSWORD",
            "Nginx-test-fixture-password-42!",
        )
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .stderr(Stdio::piped())
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stderr.take().context("bootstrap output")?).lines();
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
    let mut client = http_client(connect(admin).await?).await?;
    let separate = format!(
        "# configuration file /etc/nginx/conf.d/sample.conf:\nserver {{ listen 127.0.0.1:{staged}; server_name staged.test; return 200 'staged'; }}"
    );
    assert_eq!(
        import(&mut client, None, &separate, true, false).await?.0,
        StatusCode::UNAUTHORIZED,
    );
    let (status, preview) = import(&mut client, Some(token), &separate, false, false).await?;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["applied"], false);
    assert_eq!(
        preview["listeners"][0]["sites"][0]["source"],
        "/etc/nginx/conf.d/sample.conf"
    );
    assert_eq!(store.load_raw("webservice")?, before);

    let (status, rejected) = import(&mut client, Some(token), &separate, true, true).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
    assert_eq!(store.load_raw("webservice")?, before);
    let (status, saved) = import(&mut client, Some(token), &separate, true, false).await?;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["applied"], true);
    let raw = store.load_raw("webservice")?.context("saved webservice")?;
    let saved: Value = serde_json::from_slice(&raw)?;
    assert_eq!(saved["listeners"][1]["enable"], false);
    assert_eq!(saved["listeners"][1]["sites"][0]["enable"], false);

    let merge = format!(
        "server {{ listen 127.0.0.1:{active}; server_name migrated.test; location / {{ proxy_pass http://{}; }} }}",
        backend.addr
    );
    let (status, saved) = import(&mut client, Some(token), &merge, true, true).await?;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["applied"], true);
    assert_eq!(saved["listeners"][0]["existingKey"], "edge");
    let configured = store.load_raw("webservice")?;
    let (status, duplicate) = import(&mut client, Some(token), &merge, true, true).await?;
    assert_eq!(status, StatusCode::OK, "{duplicate}");
    assert_eq!(duplicate["applied"], false);
    assert_eq!(duplicate["skipped"], 1);
    assert_eq!(store.load_raw("webservice")?, configured);

    let pid = child.id().context("gateway PID")?.to_string();
    assert!(
        Command::new("kill")
            .args(["-HUP", &pid])
            .status()
            .await?
            .success()
    );
    timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("configuration reloaded") {
                return Ok::<_, anyhow::Error>(());
            }
            assert!(!line.contains("configuration reload rejected"), "{line}");
        }
        anyhow::bail!("gateway did not reload")
    })
    .await??;
    let mut gateway =
        http_client(connect(SocketAddr::from(([127, 0, 0, 1], active))).await?).await?;
    assert_eq!(get(&mut gateway, "base.test", "/").await?.1, "base");
    assert_eq!(
        get(&mut gateway, "migrated.test", "/").await?.1,
        "Nginx import reached the backend"
    );
    assert!(
        Command::new("kill")
            .args(["-INT", &pid])
            .status()
            .await?
            .success()
    );
    assert!(timeout(DEADLINE, child.wait()).await??.success());
    Ok(())
}
