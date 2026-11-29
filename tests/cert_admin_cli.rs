use std::{
    net::SocketAddr,
    process::Stdio,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use fg_auth::token::{TokenInput, TokenManager};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Empty};
use hyper::{Method, Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use rcgen::{CertificateParams, KeyPair};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::TcpStream,
    process::Command,
    time::timeout,
};

const CERTS: &str = "/api/ssl/certs";
const SETTINGS: &str = "/api/ssl/settings";
const DEADLINE: Duration = Duration::from_secs(10);

async fn call(
    address: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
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
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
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
async fn certificate_admin_reads_config_with_scopes_and_masks_all_credentials() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save(
        "account",
        &json!({
            "username": "operator",
            "passwordHash": bcrypt::hash("Fixture-ssl$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-ssl-tests",
        }),
    )?;
    let key = KeyPair::generate()?;
    let cert = CertificateParams::new(vec!["certificate.test".into(), "192.0.2.8".into()])?
        .self_signed(&key)?;
    store.save("ssl", &json!({
        "settings": {"enable": false, "renewBeforeDays": 11, "shortLivedRenewHours": 120},
        "certs": [
            {"key": "upload", "remark": "upload", "source": "upload", "enable": true,
                "certPem": cert.pem(), "keyPem": key.serialize_pem(), "issuerPem": "fixture-issuer-private"},
            {"key": "pending", "remark": "pending", "source": "acme", "acme": {
                "domains": ["acme.test", {"token": "fixture-nested-domain-private"}],
                "provider": "cloudflare", "directoryUrl": "https://user:fixture-url-private@acme.test/",
                "eabHmac": "fixture-eab-private", "credentials": {"Secret": "fixture-provider-private"}
            }}
        ],
        "accounts": {},
    }))?;
    let tokens = TokenManager::open(
        store.clone(),
        ["ssl".into(), "status".into()],
        Instant::now(),
    )?;
    let make_token = |scope: &str| -> Result<String> {
        Ok(tokens
            .create(
                TokenInput {
                    name: scope.replace(':', "-"),
                    scopes: vec![scope.to_owned()],
                    disabled: false,
                    expires_at: None,
                    group: None,
                },
                OffsetDateTime::now_utc(),
            )?
            .1)
    };
    let read = make_token("ssl:read")?;
    let writer = make_token("ssl:write")?;
    let unrelated = make_token("status:read")?;
    drop(tokens);

    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "--config-dir"])
        .arg(directory.path())
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env_remove("FERRUMGATE_INITIAL_PASSWORD")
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
                    .find_map(|part| part.strip_prefix("listen="))
            {
                return Ok::<SocketAddr, anyhow::Error>(address.parse()?);
            }
        }
        anyhow::bail!("management listener did not start")
    })
    .await??;

    assert_eq!(
        call(admin, Method::GET, CERTS, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(admin, Method::GET, CERTS, Some(&unrelated)).await?.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(admin, Method::POST, CERTS, Some(&writer)).await?.0,
        StatusCode::METHOD_NOT_ALLOWED
    );
    for (token, mask) in [(&read, fg_admin::SECRET_MASK), (&writer, "[masked]")] {
        let (status, body) = call(admin, Method::GET, CERTS, Some(token)).await?;
        assert_eq!(status, StatusCode::OK);
        let text = std::str::from_utf8(&body)?;
        assert!(!text.contains("fixture-") && !text.contains("-----BEGIN"));
        let view: Value = serde_json::from_slice(&body)?;
        assert_eq!(
            view["certs"][0]["domains"],
            json!(["certificate.test", "192.0.2.8"])
        );
        assert_eq!(view["certs"][0]["keyPem"], mask);
        assert_eq!(view["certs"][0]["needsRenewal"], false);
        assert_eq!(
            view["certs"][1]["acme"],
            json!({"provider": "cloudflare", "domains": ["acme.test"]})
        );
    }
    let (status, body) = call(admin, Method::GET, SETTINGS, Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    let settings: Value = serde_json::from_slice(&body)?;
    assert_eq!(settings["enable"], false);
    assert_eq!(settings["renewBeforeDays"], 11);
    assert_eq!(settings["shortLivedRenewHours"], 80);

    let (status, body) = call(admin, Method::GET, "/api/openapi.json", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    let docs: Value = serde_json::from_slice(&body)?;
    for path in [CERTS, SETTINGS] {
        assert_eq!(docs["paths"][path]["get"]["x-required-scope"], "ssl:read");
        assert!(docs["paths"][path]["post"].is_null());
    }

    store.write_raw("ssl", br#"{"broken": "fixture-malformed-private"}"#)?;
    let (status, body) = call(admin, Method::GET, CERTS, Some(&writer)).await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!std::str::from_utf8(&body)?.contains("fixture-malformed-private"));
    std::fs::remove_file(directory.path().join("ssl.json"))?;
    let (status, body) = call(admin, Method::GET, CERTS, Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"certs": []})
    );
    child.kill().await?;
    Ok(())
}
