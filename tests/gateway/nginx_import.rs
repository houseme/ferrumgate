use std::{net::SocketAddr, process::Stdio};

use anyhow::{Context, Result};
use http_body_util::BodyExt;
use hyper::{Method, StatusCode, client::conn::http1::SendRequest, header};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    process::Command,
    time::timeout,
};

use super::common::{
    DEADLINE, Origin, TestBody, connect, free_tcp_ports, full, get, http_client, request, send,
};

const IMPORT: &str = "/api/webservice/import/nginx";
const NPM_IMPORT: &str = "/api/webservice/import/npm";

async fn import(
    client: &mut SendRequest<TestBody>,
    token: Option<&str>,
    config: &str,
    apply: bool,
    enable: bool,
) -> Result<(StatusCode, Value)> {
    send_import(
        client,
        token,
        json!({"config": config, "apply": apply, "enable": enable}),
    )
    .await
}

async fn send_import(
    client: &mut SendRequest<TestBody>,
    token: Option<&str>,
    payload: Value,
) -> Result<(StatusCode, Value)> {
    post_import(client, token, IMPORT, payload).await
}

async fn post_import(
    client: &mut SendRequest<TestBody>,
    token: Option<&str>,
    path: &str,
    payload: Value,
) -> Result<(StatusCode, Value)> {
    let mut post = request(Method::POST, path, "localhost", full(payload.to_string()));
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
        "# configuration file /etc/nginx/conf.d/sample.conf:\nserver {{ listen 127.0.0.1:{staged}; server_name staged.test; return 444; }}"
    );
    assert_eq!(
        import(&mut client, None, &separate, true, false).await?.0,
        StatusCode::UNAUTHORIZED,
    );
    let (status, preview) = import(&mut client, Some(token), &separate, false, false).await?;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["applied"], false);
    assert_eq!(preview["listeners"][0]["sites"][0]["kind"], "close");
    assert_eq!(
        preview["listeners"][0]["sites"][0]["source"],
        "/etc/nginx/conf.d/sample.conf"
    );
    assert_eq!(store.load_raw("webservice")?, before);

    let conflict =
        format!("server {{ listen 127.0.0.2:{active}; server_name conflict.test; return 444; }}");
    let (status, rejected) = import(&mut client, Some(token), &conflict, true, true).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
    assert_eq!(store.load_raw("webservice")?, before);
    let (status, saved) = import(&mut client, Some(token), &separate, true, false).await?;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["applied"], true);
    let raw = store.load_raw("webservice")?.context("saved webservice")?;
    let saved: Value = serde_json::from_slice(&raw)?;
    assert_eq!(saved["listeners"][1]["enable"], false);
    assert_eq!(saved["listeners"][1]["sites"][0]["enable"], false);
    assert_eq!(saved["listeners"][1]["sites"][0]["siteType"], "close");

    let before_bundle = store.load_raw("webservice")?;
    let mut bundle_request = json!({
        "bundle": {
            "entry": "nginx.conf",
            "files": {
                "nginx.conf": "http { include conf.d/*.conf; }",
                "conf.d/site.conf": format!(
                    "server {{ listen 127.0.0.1:{active}; server_name migrated.test; include proxy.inc; }}"
                ),
                "conf.d/proxy.inc": format!("location / {{ proxy_pass http://{}; }}", backend.addr)
            }
        },
        "enable": true
    });
    let (status, preview) = send_import(&mut client, Some(token), bundle_request.clone()).await?;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["applied"], false);
    assert_eq!(preview["sites"], 1);
    assert_eq!(
        preview["listeners"][0]["sites"][0]["source"],
        "conf.d/site.conf"
    );
    assert_eq!(store.load_raw("webservice")?, before_bundle);

    let mut cyclic = bundle_request.clone();
    cyclic["bundle"]["files"]["conf.d/proxy.inc"] = json!("include proxy.inc;");
    cyclic["apply"] = json!(true);
    let (status, report) = send_import(&mut client, Some(token), cyclic).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{report}");
    assert_eq!(store.load_raw("webservice")?, before_bundle);

    bundle_request["apply"] = json!(true);
    let (status, saved) = send_import(&mut client, Some(token), bundle_request.clone()).await?;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["applied"], true);
    assert_eq!(saved["listeners"][0]["existingKey"], "edge");
    let configured = store.load_raw("webservice")?;
    let (status, duplicate) = send_import(&mut client, Some(token), bundle_request).await?;
    assert_eq!(status, StatusCode::OK, "{duplicate}");
    assert_eq!(duplicate["applied"], false);
    assert_eq!(duplicate["skipped"], 1);
    assert_eq!(store.load_raw("webservice")?, configured);

    let mut npm_request = json!({
        "listener": "edge",
        "enable": true,
        "config": json!({
            "proxy_hosts": [
                {
                    "id": 1,
                    "domain_names": ["npm.test"],
                    "forward_host": backend.addr.ip().to_string(),
                    "forward_port": backend.addr.port()
                },
                {
                    "id": 2,
                    "domain_names": ["private.test"],
                    "forward_host": backend.addr.ip().to_string(),
                    "forward_port": backend.addr.port(),
                    "access_list_id": 5,
                    "advanced_config": "proxy_set_header Authorization NPM_FIXTURE_SECRET;"
                },
                {
                    "id": 3,
                    "domain_names": ["invalid.test"],
                    "forward_host": "fixture:NPM_FIXTURE_SECRET@127.0.0.1"
                }
            ],
            "access_lists": [{"id": 5, "clients": [{"directive": "deny", "address": "all"}]}]
        }).to_string()
    });
    let (status, _) = post_import(&mut client, None, NPM_IMPORT, npm_request.clone()).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, preview) =
        post_import(&mut client, Some(token), NPM_IMPORT, npm_request.clone()).await?;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["applied"], false);
    assert_eq!(preview["sites"], 1);
    assert_eq!(preview["skipped"], 2);
    assert_eq!(preview["listeners"][0]["existingKey"], "edge");
    assert!(!preview.to_string().contains("NPM_FIXTURE_SECRET"));
    assert_eq!(store.load_raw("webservice")?, configured);

    let mut invalid_listener = npm_request.clone();
    invalid_listener["listener"] = json!("missing");
    invalid_listener["apply"] = json!(true);
    let (status, rejected) =
        post_import(&mut client, Some(token), NPM_IMPORT, invalid_listener).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
    assert_eq!(store.load_raw("webservice")?, configured);

    npm_request["apply"] = json!(true);
    let (status, saved) =
        post_import(&mut client, Some(token), NPM_IMPORT, npm_request.clone()).await?;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["applied"], true);
    let previous = store.versions("webservice")?;
    assert_eq!(
        store.read_version("webservice", &previous[0].id)?,
        configured.context("configuration before NPM import")?
    );
    let written = store.load_raw("webservice")?;
    let (status, duplicate) =
        post_import(&mut client, Some(token), NPM_IMPORT, npm_request).await?;
    assert_eq!(status, StatusCode::OK, "{duplicate}");
    assert_eq!(duplicate["applied"], false);
    assert_eq!(duplicate["skipped"], 3);
    assert_eq!(store.load_raw("webservice")?, written);

    let close =
        format!("server {{ listen 127.0.0.1:{active}; server_name close.test; return 444; }}");
    let (status, applied) = import(&mut client, Some(token), &close, true, true).await?;
    assert_eq!(status, StatusCode::OK, "{applied}");
    assert_eq!(applied["applied"], true);
    assert_eq!(applied["listeners"][0]["existingKey"], "edge");
    assert_eq!(applied["listeners"][0]["sites"][0]["kind"], "close");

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
    assert_eq!(
        get(&mut gateway, "npm.test", "/").await?.1,
        "Nginx import reached the backend"
    );
    assert_eq!(
        get(&mut gateway, "private.test", "/").await?.0,
        StatusCode::NOT_FOUND.as_u16()
    );
    let mut closing = connect(SocketAddr::from(([127, 0, 0, 1], active))).await?;
    closing
        .write_all(b"GET / HTTP/1.1\r\nHost: close.test\r\n\r\n")
        .await?;
    assert_eq!(timeout(DEADLINE, closing.read(&mut [0])).await??, 0);
    assert_eq!(get(&mut gateway, "base.test", "/").await?.1, "base");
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
