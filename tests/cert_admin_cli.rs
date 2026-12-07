#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    net::SocketAddr,
    path::Path,
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use fg_auth::token::{TokenInput, TokenManager};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use rcgen::{CertificateParams, KeyPair};
use rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs, pki_types::ServerName};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, BufReader, Lines},
    net::{TcpListener, TcpStream},
    process::{Child, ChildStderr, Command},
    time::timeout,
};
use tokio_rustls::TlsConnector;

const CERTS: &str = "/api/ssl/certs";
const CERT_GROUP: &str = "/api/ssl/certs-group";
const CERT_ORDER: &str = "/api/ssl/certs-order";
const CERT_BATCH_DELETE: &str = "/api/ssl/certs-delete";
const SETTINGS: &str = "/api/ssl/settings";
const DEADLINE: Duration = Duration::from_secs(10);

async fn call(
    address: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
) -> Result<(StatusCode, Bytes)> {
    call_with_body(address, method, path, token, Bytes::new()).await
}

async fn call_with_body(
    address: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Bytes,
) -> Result<(StatusCode, Bytes)> {
    let (status, _, body) = call_with_headers(address, method, path, token, body).await?;
    Ok((status, body))
}

async fn call_with_headers(
    address: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Bytes,
) -> Result<(StatusCode, header::HeaderMap, Bytes)> {
    let mut headers = header::HeaderMap::new();
    if let Some(token) = token {
        headers.insert(header::AUTHORIZATION, format!("Bearer {token}").parse()?);
    }
    request(address, method, path, headers, body).await
}

async fn request(
    address: SocketAddr,
    method: Method,
    path: &str,
    headers: header::HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, header::HeaderMap, Bytes)> {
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
        if !body.is_empty() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        request
            .headers_mut()
            .context("certificate request headers")?
            .extend(headers);
        let response = sender.send_request(request.body(Full::new(body))?).await?;
        let (parts, body) = response.into_parts();
        Ok((
            parts.status,
            parts.headers,
            body.collect().await?.to_bytes(),
        ))
    })
    .await?
}

async fn start_gateway(
    directory: &Path,
) -> Result<(Child, SocketAddr, Lines<BufReader<ChildStderr>>)> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "--config-dir"])
        .arg(directory)
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env_remove("FERRUMGATE_INITIAL_PASSWORD")
        .env_remove("FERRUMGATE_DEMO")
        .env("TOKIO_WORKER_THREADS", "2")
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
    Ok((child, admin, lines))
}

#[cfg(unix)]
#[tokio::test]
async fn certificate_list_observes_acme_local_deployment_at_the_exact_saved_configuration()
-> Result<()> {
    let directory = tempfile::tempdir()?;
    let deployed = tempfile::tempdir()?;
    let blocked = tempfile::tempdir()?;
    let state = directory.path().join("issuer");
    std::fs::create_dir(&state)?;
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))?;
    let key = KeyPair::generate()?;
    let cert = CertificateParams::new(vec!["certificate.test".into()])?.self_signed(&key)?;
    let fingerprint = fg_gateway::certs::info::CertInfo::parse(&cert.pem())?.fingerprint;
    let identity = state.join("identity.pem");
    std::fs::write(
        &identity,
        format!("{}\n{}", cert.pem(), key.serialize_pem()),
    )?;
    std::fs::set_permissions(&identity, std::fs::Permissions::from_mode(0o600))?;
    std::fs::write(blocked.path().join("current"), b"existing external file")?;

    let store = ConfigStore::open(directory.path())?;
    store.save(
        "account",
        &json!({
            "username": "operator",
            "passwordHash": bcrypt::hash("Fixture-ssl$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-ssl-tests"
        }),
    )?;
    let mut config = json!({"settings":{"enable":false},"certs":[{
        "key":"issuer","remark":"issuer","enable":true,"source":"acme",
        "acme":{"challenge":"http","domains":["certificate.test"],"stateDir":"issuer",
            "email":"operator@certificate.test","acceptTerms":true,
            "directoryUrl":"https://127.0.0.1:9/directory","httpPort":18080},
        "deploys":[
            {"key":"primary","enable":true,"type":"local","dir":deployed.path()},
            {"key":"disabled","enable":false,"type":"local","dir":"/fixture-disabled-target"},
            {"key":"blocked","enable":true,"type":"local","dir":blocked.path()}
        ]
    }]});
    store.save("ssl", &config)?;
    store.save(
        "webservice",
        &json!({"settings":{"enable": true},"listeners":[{
            "key":"local","enable":true,"tls":true,"listenIp":"127.0.0.1","port":0
        }]}),
    )?;
    let tokens = TokenManager::open(store.clone(), ["ssl".into()], Instant::now())?;
    let (_, read) = tokens.create(
        TokenInput {
            name: "certificate deployment writer token".into(),
            scopes: vec!["ssl:write".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    drop(tokens);
    let (mut child, admin, _lines) = start_gateway(directory.path()).await?;
    let observation = async || -> Result<Value> {
        let (status, response) = call(admin, Method::GET, CERTS, Some(&read)).await?;
        assert_eq!(status, StatusCode::OK);
        let text = std::str::from_utf8(&response)?;
        assert!(!text.contains("-----BEGIN"));
        assert!(!text.contains("fixture-disabled-target"));
        assert!(!text.contains(deployed.path().to_str().context("deployment path")?));
        assert!(!text.contains(blocked.path().to_str().context("blocked path")?));
        Ok(serde_json::from_slice::<Value>(&response)?["certs"][0]["localDeployment"].clone())
    };
    let checked = timeout(DEADLINE, async {
        loop {
            let view = observation().await?;
            if view["state"] == "checked" {
                return Ok::<_, anyhow::Error>(view);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    assert_eq!(checked["targets"], 2);
    assert_eq!(checked["verified"], 1);
    assert_eq!(
        checked["targetResults"],
        json!(["verified", "retryPending"])
    );
    assert_eq!(checked["fingerprint"], fingerprint);
    assert!(
        checked["checkedAtUnix"]
            .as_i64()
            .is_some_and(|timestamp| timestamp > 0)
    );
    assert_eq!(
        std::fs::read(blocked.path().join("current"))?,
        b"existing external file"
    );
    let active = std::fs::read_link(deployed.path().join("current"))?;
    assert_eq!(
        std::fs::metadata(deployed.path().join("current/privkey.pem"))?
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let deploy = "/api/ssl/certs/issuer/deploy-local";
    let expected = || Bytes::from(json!({"fingerprint":fingerprint}).to_string());
    assert_eq!(
        call_with_body(admin, Method::POST, deploy, Some(&read), expected())
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    let (status, headers, _) = call_with_headers(
        admin,
        Method::POST,
        "/api/login",
        None,
        Bytes::from(json!({"username":"operator","password":"Fixture-ssl$123"}).to_string()),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let session = headers[header::SET_COOKIE]
        .to_str()?
        .split(';')
        .next()
        .context("certificate administrator cookie")?;
    let mut direct = header::HeaderMap::new();
    direct.insert(header::COOKIE, session.parse()?);
    assert_eq!(
        request(admin, Method::POST, deploy, direct.clone(), expected())
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    direct.insert(header::ORIGIN, format!("http://{admin}").parse()?);
    assert_eq!(
        request(
            admin,
            Method::POST,
            deploy,
            direct.clone(),
            Bytes::from(json!({"fingerprint":"0".repeat(64)}).to_string()),
        )
        .await?
        .0,
        StatusCode::PRECONDITION_FAILED
    );

    let chain = deployed.path().join("current/fullchain.pem");
    std::fs::remove_file(&chain)?;
    let (status, _, queued) =
        request(admin, Method::POST, deploy, direct.clone(), expected()).await?;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(
        serde_json::from_slice::<Value>(&queued)?,
        json!({"queued":true})
    );
    let repaired = timeout(DEADLINE, async {
        loop {
            if let Ok(bytes) = std::fs::read(&chain) {
                let info = fg_gateway::certs::info::CertInfo::parse(std::str::from_utf8(&bytes)?)?;
                let view = observation().await?;
                if info.fingerprint == fingerprint
                    && view["fingerprint"] == fingerprint
                    && view["verified"] == 1
                {
                    return Ok::<_, anyhow::Error>(std::fs::read_link(
                        deployed.path().join("current"),
                    )?);
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    assert_ne!(repaired, active);
    assert_eq!(
        std::fs::read(blocked.path().join("current"))?,
        b"existing external file"
    );

    std::fs::remove_file(blocked.path().join("current"))?;
    assert_eq!(
        request(admin, Method::POST, deploy, direct.clone(), expected())
            .await?
            .0,
        StatusCode::ACCEPTED
    );
    let all_verified = timeout(DEADLINE, async {
        loop {
            let view = observation().await?;
            if view["targetResults"] == json!(["verified", "verified"]) {
                return Ok::<_, anyhow::Error>(view);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    assert_eq!(all_verified["verified"], 2);
    assert_eq!(all_verified["fingerprint"], fingerprint);

    let saved_identity = state.join("fixture-saved-identity.pem");
    std::fs::rename(&identity, &saved_identity)?;
    assert_eq!(
        request(admin, Method::POST, deploy, direct.clone(), expected())
            .await?
            .0,
        StatusCode::ACCEPTED
    );
    let unavailable = timeout(DEADLINE, async {
        loop {
            let view = observation().await?;
            if view["targetResults"] == json!(["unavailable", "unavailable"]) {
                return Ok::<_, anyhow::Error>(view);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    assert_eq!(unavailable["verified"], 0);
    assert_eq!(unavailable["fingerprint"], fingerprint);
    assert_eq!(
        std::fs::read_link(deployed.path().join("current"))?,
        repaired
    );
    std::fs::rename(&saved_identity, &identity)?;

    config["certs"][0]["deploys"][0]["certName"] = "renamed.crt".into();
    config["certs"][0]["deploys"][0]["keyName"] = "renamed.key".into();
    store.save("ssl", &config)?;
    assert_eq!(
        observation().await?,
        json!({"state":"configurationChanged","targets":2})
    );
    assert_eq!(
        request(admin, Method::POST, deploy, direct, expected())
            .await?
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        std::fs::read_link(deployed.path().join("current"))?,
        repaired
    );
    child.kill().await?;
    Ok(())
}

#[tokio::test]
async fn certificate_admin_persists_settings_and_stages_valid_uploads() -> Result<()> {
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
    let initial = json!({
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
        "accounts": {
            "acme.test+operator@certificate.test": {
                "email": "operator@certificate.test",
                "directoryUrl": "https://acme.test/",
                "keyPem": "fixture-account-private",
                "registration": "https://acme.test/account/private"
            }
        }
    });
    store.save("ssl", &initial)?;
    let initial_bytes = store
        .load_raw("ssl")?
        .context("initial certificate config")?;
    let web_listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let tls_address = web_listener.local_addr()?;
    store.save(
        "webservice",
        &json!({
            "settings": {"enable": true},
            "listeners": [{
                "key": "fixture",
                "name": "fixture",
                "enable": true,
                "tls": true,
                "listenIp": "127.0.0.1",
                "port": tls_address.port()
            }]
        }),
    )?;
    drop(web_listener);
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

    let (mut child, admin, mut lines) = start_gateway(directory.path()).await?;

    assert_eq!(
        call(admin, Method::GET, CERTS, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(admin, Method::GET, CERTS, Some(&unrelated)).await?.0,
        StatusCode::FORBIDDEN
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
        assert!(view["certs"][0]["acmeRenewal"].is_null());
        assert_eq!(
            view["certs"][1]["acme"],
            json!({"provider": "cloudflare", "domains": ["acme.test"]})
        );
        assert_eq!(
            view["certs"][1]["acmeRenewal"],
            json!({"automaticEnabled": false, "issuerAvailable": false, "reason": "notIssued"})
        );
    }
    let (status, body) = call(admin, Method::GET, SETTINGS, Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    let settings: Value = serde_json::from_slice(&body)?;
    assert_eq!(settings["enable"], false);
    assert_eq!(settings["renewBeforeDays"], 11);
    assert_eq!(settings["shortLivedRenewHours"], 80);

    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone())?;
    let staged_key = KeyPair::generate()?;
    let staged_cert =
        CertificateParams::new(vec!["uploaded.test".into()])?.self_signed(&staged_key)?;
    roots.add(staged_cert.der().clone())?;
    #[cfg(unix)]
    let (rotated_cert, rotated_key) = {
        let key = KeyPair::generate()?;
        let cert = CertificateParams::new(vec!["uploaded.test".into()])?.self_signed(&key)?;
        roots.add(cert.der().clone())?;
        (cert, key)
    };
    #[cfg(unix)]
    let (activation_cert, activation_key) = {
        let key = KeyPair::generate()?;
        let cert = CertificateParams::new(vec!["activated.test".into()])?.self_signed(&key)?;
        roots.add(cert.der().clone())?;
        (cert, key)
    };
    let mut tls = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.resumption = rustls::client::Resumption::disabled();
    let connector = TlsConnector::from(Arc::new(tls));
    let check_certificate = async || -> Result<()> {
        let stream = timeout(DEADLINE, async {
            let tcp = TcpStream::connect(tls_address).await?;
            connector
                .connect(ServerName::try_from("certificate.test")?, tcp)
                .await
                .context("connect to the directory TLS listener")
        })
        .await??;
        assert_eq!(
            stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first()),
            Some(cert.der())
        );
        Ok(())
    };
    check_certificate().await?;

    let body = Bytes::from_static(
        br#"{"enable":false,"renewBeforeDays":0,"shortLivedRenewHours":120,"defaultEmail":"operator@certificate.test"}"#,
    );
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(read.as_str()), StatusCode::FORBIDDEN),
    ] {
        let (status, _) = call_with_body(admin, Method::PUT, SETTINGS, token, body.clone()).await?;
        assert_eq!(status, expected);
    }
    let (status, response) = call_with_body(
        admin,
        Method::PUT,
        SETTINGS,
        Some(&writer),
        Bytes::from_static(br#"{"certs":[{"keyPem":"fixture-rejected"}]}"#),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!std::str::from_utf8(&response)?.contains("fixture-rejected"));
    assert_eq!(
        store.load_raw("ssl")?.as_deref(),
        Some(initial_bytes.as_slice())
    );
    check_certificate().await?;

    for _ in 0..2 {
        let (status, response) =
            call_with_body(admin, Method::PUT, SETTINGS, Some(&writer), body.clone()).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&response)?,
            json!({"ok": true})
        );
        let versions = store.versions("ssl")?;
        assert_eq!(versions.len(), 1);
        assert_eq!(store.read_version("ssl", &versions[0].id)?, initial_bytes);
    }
    let saved: Value = serde_json::from_slice(&store.load_raw("ssl")?.context("saved SSL")?)?;
    assert_eq!(
        saved["settings"],
        json!({
            "enable": false, "renewBeforeDays": 30, "shortLivedRenewHours": 80,
            "defaultEmail": "operator@certificate.test"
        })
    );
    assert_eq!(saved["certs"][0]["certPem"], initial["certs"][0]["certPem"]);
    assert_eq!(saved["certs"][0]["keyPem"], initial["certs"][0]["keyPem"]);
    assert_eq!(saved["certs"][1]["acme"], initial["certs"][1]["acme"]);
    assert_eq!(saved["accounts"], initial["accounts"]);
    let (status, response) = call(admin, Method::GET, SETTINGS, Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&response)?,
        saved["settings"]
    );
    check_certificate().await?;

    let (status, body) = call(admin, Method::GET, "/api/openapi.json", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    let docs: Value = serde_json::from_slice(&body)?;
    for path in [CERTS, SETTINGS] {
        assert_eq!(docs["paths"][path]["get"]["x-required-scope"], "ssl:read");
    }
    assert_eq!(
        docs["paths"][CERTS]["post"]["x-required-scope"],
        "ssl:write"
    );
    assert_eq!(
        docs["paths"]["/api/ssl/certs/{key}"]["put"]["x-required-scope"],
        "ssl:write"
    );
    assert_eq!(
        docs["paths"]["/api/ssl/certs/{key}"]["delete"]["x-required-scope"],
        "ssl:write"
    );
    assert_eq!(
        docs["paths"]["/api/ssl/certs/{key}/copy"]["post"]["x-required-scope"],
        "ssl:write"
    );
    assert_eq!(
        docs["paths"]["/api/ssl/certs/{key}/enable"]["put"]["x-required-scope"],
        "ssl:write"
    );
    assert_eq!(
        docs["paths"][CERT_GROUP]["put"]["x-required-scope"],
        "ssl:write"
    );
    assert_eq!(
        docs["paths"][CERT_ORDER]["put"]["x-required-scope"],
        "ssl:write"
    );
    assert_eq!(
        docs["paths"][CERT_BATCH_DELETE]["post"]["x-required-scope"],
        "ssl:write"
    );
    assert_eq!(
        docs["paths"][SETTINGS]["put"]["x-required-scope"],
        "ssl:write"
    );

    let body = json!({
        "source": "upload",
        "remark": "uploaded.test",
        "group": "local",
        "certPem": staged_cert.pem(),
        "keyPem": staged_key.serialize_pem(),
    });
    let before_upload = store.load_raw("ssl")?;
    for (token, expected_status) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(read.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            call_with_body(admin, Method::POST, CERTS, token, body.to_string().into())
                .await?
                .0,
            expected_status
        );
    }
    let mut mismatched = body.clone();
    mismatched["keyPem"] = key.serialize_pem().into();
    let mut file_source = body.clone();
    file_source["source"] = "file".into();
    let mut bad_issuer = body.clone();
    bad_issuer["issuerPem"] = "fixture-unparseable-issuer".into();
    for invalid in [mismatched, file_source, bad_issuer] {
        let (status, response) = call_with_body(
            admin,
            Method::POST,
            CERTS,
            Some(&writer),
            invalid.to_string().into(),
        )
        .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!std::str::from_utf8(&response)?.contains("-----BEGIN"));
        assert!(!std::str::from_utf8(&response)?.contains("fixture-unparseable-issuer"));
    }
    assert_eq!(store.load_raw("ssl")?, before_upload);
    assert_eq!(store.versions("ssl")?.len(), 1);
    check_certificate().await?;

    let (status, response) = call_with_body(
        admin,
        Method::POST,
        CERTS,
        Some(&writer),
        body.to_string().into(),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);
    let uploaded: Value = serde_json::from_slice(&response)?;
    let entry_key = uploaded["key"].as_str().context("uploaded entry key")?;
    assert_eq!(entry_key.len(), 12);
    let (status, response) = call_with_body(
        admin,
        Method::POST,
        CERTS,
        Some(&writer),
        body.to_string().into(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&response)?, uploaded);
    assert_eq!(store.versions("ssl")?.len(), 2);

    let before_group = store.load_raw("ssl")?;
    assert_eq!(
        call_with_body(
            admin,
            Method::PUT,
            CERT_GROUP,
            Some(&read),
            json!({"keys": [entry_key], "group": "production"})
                .to_string()
                .into(),
        )
        .await?
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call_with_body(
            admin,
            Method::PUT,
            CERT_GROUP,
            Some(&writer),
            json!({"keys": [entry_key, "missing"], "group": "production"})
                .to_string()
                .into(),
        )
        .await?
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(store.load_raw("ssl")?, before_group);
    for _ in 0..2 {
        assert_eq!(
            call_with_body(
                admin,
                Method::PUT,
                CERT_GROUP,
                Some(&writer),
                json!({"keys": [entry_key, "pending"], "group": "production"})
                    .to_string()
                    .into(),
            )
            .await?
            .0,
            StatusCode::OK
        );
    }
    assert_eq!(store.versions("ssl")?.len(), 3);
    let grouped: Value = serde_json::from_slice(&store.load_raw("ssl")?.context("grouped SSL")?)?;
    assert_eq!(grouped["certs"][1]["acme"], initial["certs"][1]["acme"]);
    assert_eq!(grouped["certs"][2]["group"], "production");
    let (_, response) = call(admin, Method::GET, CERTS, Some(&read)).await?;
    let view: Value = serde_json::from_slice(&response)?;
    assert_eq!(view["certs"][2]["domains"], json!(["uploaded.test"]));
    assert_eq!(view["certs"][2]["keyPem"], fg_admin::SECRET_MASK);

    let entry_path = format!("{CERTS}/{entry_key}");
    let rename = json!({"remark": "uploaded-prod@fixture.test"});
    let before_rename = store.load_raw("ssl")?.context("SSL before rename")?;
    for (path, token, payload, expected) in [
        (
            entry_path.as_str(),
            None,
            rename.clone(),
            StatusCode::UNAUTHORIZED,
        ),
        (
            entry_path.as_str(),
            Some(read.as_str()),
            rename.clone(),
            StatusCode::FORBIDDEN,
        ),
        (
            "/api/ssl/certs/pending",
            Some(writer.as_str()),
            rename.clone(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/ssl/certs/not-found",
            Some(writer.as_str()),
            rename.clone(),
            StatusCode::NOT_FOUND,
        ),
        (
            entry_path.as_str(),
            Some(writer.as_str()),
            json!({"remark": "invalid/fixture"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            entry_path.as_str(),
            Some(writer.as_str()),
            json!({"remark": "a".repeat(129)}),
            StatusCode::BAD_REQUEST,
        ),
        (
            entry_path.as_str(),
            Some(writer.as_str()),
            json!({"remark": "upload", "certPem": "fixture-input-private", "keyPem": "[masked]"}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, response) =
            call_with_body(admin, Method::PUT, path, token, payload.to_string().into()).await?;
        assert_eq!(status, expected);
        assert!(!std::str::from_utf8(&response)?.contains("fixture-input-private"));
    }
    assert!(store.load_raw("ssl")?.as_deref() == Some(before_rename.as_slice()));
    assert_eq!(store.versions("ssl")?.len(), 3);

    for _ in 0..2 {
        let (status, headers, response) = call_with_headers(
            admin,
            Method::PUT,
            &entry_path,
            Some(&writer),
            rename.to_string().into(),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert!(!headers.contains_key("x-ferrumgate-activation"));
        assert_eq!(
            serde_json::from_slice::<Value>(&response)?,
            json!({"ok": true})
        );
        let versions = store.versions("ssl")?;
        assert_eq!(versions.len(), 4);
        assert!(store.read_version("ssl", &versions[0].id)? == before_rename);
    }
    let mut renamed = grouped;
    renamed["certs"][2]["remark"] = rename["remark"].clone();
    let actual: Value = serde_json::from_slice(&store.load_raw("ssl")?.context("renamed SSL")?)?;
    assert!(
        actual == renamed,
        "rename only changed the submitted remark"
    );
    let (_, response) = call(admin, Method::GET, CERTS, Some(&read)).await?;
    let view: Value = serde_json::from_slice(&response)?;
    assert_eq!(view["certs"][2]["remark"], rename["remark"]);
    assert_eq!(view["certs"][2]["keyPem"], fg_admin::SECRET_MASK);

    let connect_uploaded = async || -> Result<_> {
        timeout(DEADLINE, async {
            let tcp = TcpStream::connect(tls_address).await?;
            Ok(connector
                .connect(ServerName::try_from("uploaded.test")?, tcp)
                .await)
        })
        .await?
    };
    assert!(connect_uploaded().await?.is_err());
    check_certificate().await?;

    #[cfg(unix)]
    {
        let kid = child.id().context("fgate process id")?.to_string();
        let mut reload = async || -> Result<()> {
            assert!(
                Command::new("kill")
                    .args(["-HUP", &kid])
                    .status()
                    .await?
                    .success()
            );
            timeout(DEADLINE, async {
                while let Some(line) = lines.next_line().await? {
                    if line.contains("configuration reloaded") {
                        return Ok(());
                    }
                }
                anyhow::bail!("configuration did not reload")
            })
            .await?
        };
        reload().await?;
        let stream = connect_uploaded()
            .await?
            .context("connect to the uploaded certificate")?;
        assert_eq!(
            stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first()),
            Some(staged_cert.der())
        );
        check_certificate().await?;

        let rotated = json!({
            "certPem": rotated_cert.pem(),
            "keyPem": rotated_key.serialize_pem()
        });
        let before = store.load_raw("ssl")?.context("SSL before rotation")?;
        let mut metadata = rotated.clone();
        metadata["enable"] = false.into();
        let mut mismatch = rotated.clone();
        mismatch["keyPem"] = staged_key.serialize_pem().into();
        for (path, token, submitted, expected) in [
            (
                entry_path.as_str(),
                None,
                &rotated,
                StatusCode::UNAUTHORIZED,
            ),
            (
                entry_path.as_str(),
                Some(read.as_str()),
                &rotated,
                StatusCode::FORBIDDEN,
            ),
            (
                "/api/ssl/certs/pending",
                Some(writer.as_str()),
                &rotated,
                StatusCode::BAD_REQUEST,
            ),
            (
                "/api/ssl/certs/not-found",
                Some(writer.as_str()),
                &rotated,
                StatusCode::NOT_FOUND,
            ),
            (
                entry_path.as_str(),
                Some(writer.as_str()),
                &metadata,
                StatusCode::BAD_REQUEST,
            ),
            (
                entry_path.as_str(),
                Some(writer.as_str()),
                &mismatch,
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let (status, response) = call_with_body(
                admin,
                Method::PUT,
                path,
                token,
                submitted.to_string().into(),
            )
            .await?;
            assert_eq!(status, expected);
            assert!(!std::str::from_utf8(&response)?.contains("-----BEGIN"));
        }
        assert!(store.load_raw("ssl")?.as_deref() == Some(before.as_slice()));
        assert_eq!(store.versions("ssl")?.len(), 4);

        let (status, headers, response) = call_with_headers(
            admin,
            Method::PUT,
            &entry_path,
            Some(&writer),
            rotated.to_string().into(),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["x-ferrumgate-activation"], "reload-or-restart");
        assert_eq!(
            serde_json::from_slice::<Value>(&response)?,
            json!({"ok": true})
        );
        let versions = store.versions("ssl")?;
        assert_eq!(versions.len(), 5);
        assert!(store.read_version("ssl", &versions[0].id)? == before);
        let mut expected: Value = serde_json::from_slice(&before)?;
        expected["certs"][2]["certPem"] = rotated["certPem"].clone();
        expected["certs"][2]["keyPem"] = rotated["keyPem"].clone();
        let actual: Value =
            serde_json::from_slice(&store.load_raw("ssl")?.context("rotated SSL")?)?;
        assert!(
            actual == expected,
            "rotation only changed the submitted PEM"
        );

        let mut retry = rotated;
        retry["keyPem"] = "[masked]".into();
        let (status, headers, _) = call_with_headers(
            admin,
            Method::PUT,
            &entry_path,
            Some(&writer),
            retry.to_string().into(),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert!(!headers.contains_key("x-ferrumgate-activation"));
        assert_eq!(store.versions("ssl")?.len(), 5);

        let peer = |stream: &tokio_rustls::client::TlsStream<TcpStream>| {
            stream
                .get_ref()
                .1
                .peer_certificates()
                .map(|chain| chain[0].clone())
        };
        let live = connect_uploaded()
            .await?
            .context("connect before rotation reload")?;
        assert_eq!(peer(&live).as_ref(), Some(staged_cert.der()));
        reload().await?;
        let live = connect_uploaded()
            .await?
            .context("connect after rotation reload")?;
        assert_eq!(peer(&live).as_ref(), Some(rotated_cert.der()));
        check_certificate().await?;

        let before_order = store.load_raw("ssl")?.context("SSL before ordering")?;
        let versions_before = store.versions("ssl")?.len();
        for (scope, order, expected) in [
            (None, json!({"keys": [entry_key]}), StatusCode::UNAUTHORIZED),
            (
                Some(read.as_str()),
                json!({"keys": [entry_key]}),
                StatusCode::FORBIDDEN,
            ),
            (
                Some(writer.as_str()),
                json!({"keys": [entry_key, entry_key]}),
                StatusCode::BAD_REQUEST,
            ),
            (
                Some(writer.as_str()),
                json!({"keys": [entry_key, "missing"]}),
                StatusCode::NOT_FOUND,
            ),
        ] {
            let (status, _) = call_with_body(
                admin,
                Method::PUT,
                CERT_ORDER,
                scope,
                order.to_string().into(),
            )
            .await?;
            assert_eq!(status, expected);
        }
        assert!(store.load_raw("ssl")?.as_deref() == Some(before_order.as_slice()));
        assert_eq!(store.versions("ssl")?.len(), versions_before);

        let order_body = Bytes::from(json!({"keys": [entry_key]}).to_string());
        for _ in 0..2 {
            let (status, headers, response) = call_with_headers(
                admin,
                Method::PUT,
                CERT_ORDER,
                Some(&writer),
                order_body.clone(),
            )
            .await?;
            assert_eq!(status, StatusCode::OK);
            assert!(!headers.contains_key("x-ferrumgate-activation"));
            assert_eq!(
                serde_json::from_slice::<Value>(&response)?,
                json!({"ok": true})
            );
            let versions = store.versions("ssl")?;
            assert_eq!(versions.len(), versions_before + 1);
            assert!(store.read_version("ssl", &versions[0].id)? == before_order);
        }
        let mut expected: Value = serde_json::from_slice(&before_order)?;
        expected["certs"]
            .as_array_mut()
            .context("certificate entries")?
            .rotate_right(1);
        let saved: Value = serde_json::from_slice(&store.load_raw("ssl")?.context("ordered SSL")?)?;
        assert!(saved == expected, "ordering only changed entry positions");
        let (status, listed) = call(admin, Method::GET, CERTS, Some(&read)).await?;
        assert_eq!(status, StatusCode::OK);
        let listed: Value = serde_json::from_slice(&listed)?;
        assert_eq!(listed["certs"][0]["key"], entry_key);
        assert_eq!(listed["certs"][0]["keyPem"], fg_admin::SECRET_MASK);
        reload().await?;
        let live = connect_uploaded()
            .await?
            .context("connect after reloading the certificate order")?;
        assert_eq!(peer(&live).as_ref(), Some(rotated_cert.der()));
        check_certificate().await?;

        let mut with_deployment = saved;
        with_deployment["certs"][0]["deploys"] =
            json!([{"key": "existing-deploy", "enable": true}]);
        store.save("ssl", &with_deployment)?;
        let copy_path = format!("{entry_path}/copy");
        let before_copy = store.load_raw("ssl")?.context("SSL before copy")?;
        let versions_before = store.versions("ssl")?.len();
        let draft = json!({"remark": "draft.certificate.test", "group": "drafts"});
        for (path, token, body, expected) in [
            (
                copy_path.as_str(),
                None,
                draft.clone(),
                StatusCode::UNAUTHORIZED,
            ),
            (
                copy_path.as_str(),
                Some(read.as_str()),
                draft.clone(),
                StatusCode::FORBIDDEN,
            ),
            (
                "/api/ssl/certs/pending/copy",
                Some(writer.as_str()),
                draft.clone(),
                StatusCode::BAD_REQUEST,
            ),
            (
                "/api/ssl/certs/upload/copy",
                Some(writer.as_str()),
                draft.clone(),
                StatusCode::BAD_REQUEST,
            ),
            (
                "/api/ssl/certs/missing/copy",
                Some(writer.as_str()),
                draft.clone(),
                StatusCode::NOT_FOUND,
            ),
            (
                copy_path.as_str(),
                Some(writer.as_str()),
                json!({"remark": "bad/path"}),
                StatusCode::BAD_REQUEST,
            ),
            (
                copy_path.as_str(),
                Some(writer.as_str()),
                json!({"remark": "draft", "enable": true}),
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let (status, response) =
                call_with_body(admin, Method::POST, path, token, body.to_string().into()).await?;
            assert_eq!(status, expected);
            assert!(!std::str::from_utf8(&response)?.contains("-----BEGIN"));
        }
        assert!(store.load_raw("ssl")?.as_deref() == Some(before_copy.as_slice()));
        assert_eq!(store.versions("ssl")?.len(), versions_before);

        let (status, headers, response) = call_with_headers(
            admin,
            Method::POST,
            &copy_path,
            Some(&writer),
            draft.to_string().into(),
        )
        .await?;
        assert_eq!(status, StatusCode::CREATED);
        assert!(!headers.contains_key("x-ferrumgate-activation"));
        let response: Value = serde_json::from_slice(&response)?;
        let draft_key = response["key"].as_str().context("draft certificate key")?;
        assert_eq!(draft_key.len(), 12);
        assert_ne!(draft_key, entry_key);
        assert_eq!(response, json!({"ok": true, "key": draft_key}));
        let versions = store.versions("ssl")?;
        assert_eq!(versions.len(), versions_before + 1);
        assert!(store.read_version("ssl", &versions[0].id)? == before_copy);
        let mut expected: Value = serde_json::from_slice(&before_copy)?;
        let mut copy = expected["certs"][0].clone();
        copy["key"] = draft_key.into();
        copy["remark"] = draft["remark"].clone();
        copy["group"] = draft["group"].clone();
        copy["enable"] = false.into();
        copy["deploys"] = json!([]);
        expected["certs"]
            .as_array_mut()
            .context("certificate entries")?
            .insert(1, copy);
        let saved: Value = serde_json::from_slice(&store.load_raw("ssl")?.context("copied SSL")?)?;
        assert!(
            saved == expected,
            "copy only adds the disabled certificate draft"
        );
        let (status, listed) = call(admin, Method::GET, CERTS, Some(&read)).await?;
        assert_eq!(status, StatusCode::OK);
        let listed: Value = serde_json::from_slice(&listed)?;
        assert_eq!(listed["certs"][1]["key"], draft_key);
        assert_eq!(listed["certs"][1]["enable"], false);
        assert_eq!(listed["certs"][1]["keyPem"], fg_admin::SECRET_MASK);
        reload().await?;
        let live = connect_uploaded()
            .await?
            .context("connect after reloading the disabled certificate copy")?;
        assert_eq!(peer(&live).as_ref(), Some(rotated_cert.der()));
        check_certificate().await?;

        let delete_path = format!("{CERTS}/{draft_key}");
        let mut expected = saved;
        let mut deployed = expected["certs"][1].clone();
        deployed["key"] = "deployment-draft".into();
        deployed["deploys"] = json!([{"key": "existing", "enable": false}]);
        expected["certs"]
            .as_array_mut()
            .context("certificate entries")?
            .push(deployed);
        store.save("ssl", &expected)?;
        let before_delete = store.load_raw("ssl")?.context("SSL before delete")?;
        let versions_before = store.versions("ssl")?.len();
        for (path, token, expected_status) in [
            (delete_path.as_str(), None, StatusCode::UNAUTHORIZED),
            (
                delete_path.as_str(),
                Some(read.as_str()),
                StatusCode::FORBIDDEN,
            ),
            (
                entry_path.as_str(),
                Some(writer.as_str()),
                StatusCode::CONFLICT,
            ),
            (
                "/api/ssl/certs/deployment-draft",
                Some(writer.as_str()),
                StatusCode::CONFLICT,
            ),
            (
                "/api/ssl/certs/pending",
                Some(writer.as_str()),
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let (status, response) = call(admin, Method::DELETE, path, token).await?;
            assert_eq!(status, expected_status);
            assert!(!std::str::from_utf8(&response)?.contains("-----BEGIN"));
        }
        assert!(store.load_raw("ssl")?.as_deref() == Some(before_delete.as_slice()));
        assert_eq!(store.versions("ssl")?.len(), versions_before);

        let (status, headers, body) = call_with_headers(
            admin,
            Method::DELETE,
            &delete_path,
            Some(&writer),
            Bytes::new(),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert!(!headers.contains_key("x-ferrumgate-activation"));
        assert_eq!(serde_json::from_slice::<Value>(&body)?, json!({"ok": true}));
        let versions = store.versions("ssl")?;
        assert_eq!(versions.len(), versions_before + 1);
        assert!(store.read_version("ssl", &versions[0].id)? == before_delete);
        expected["certs"]
            .as_array_mut()
            .context("certificate entries")?
            .remove(1);
        let deleted = store.load_raw("ssl")?.context("SSL after delete")?;
        let saved: Value = serde_json::from_slice(&deleted)?;
        assert!(
            saved == expected,
            "deletion only removes the selected draft"
        );
        let (status, _) = call(admin, Method::DELETE, &delete_path, Some(&writer)).await?;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(store.load_raw("ssl")?.as_deref() == Some(deleted.as_slice()));
        assert_eq!(store.versions("ssl")?.len(), versions_before + 1);
        reload().await?;
        let live = connect_uploaded()
            .await?
            .context("connect after deleting and reloading the certificate copy")?;
        assert_eq!(peer(&live).as_ref(), Some(rotated_cert.der()));
        check_certificate().await?;

        let connect_activated = async || -> Result<_> {
            timeout(DEADLINE, async {
                let tcp = TcpStream::connect(tls_address).await?;
                Ok(connector
                    .connect(ServerName::try_from("activated.test")?, tcp)
                    .await)
            })
            .await?
        };
        let mut stage = saved;
        let mut draft = stage["certs"][0].clone();
        draft["key"] = "activation-draft".into();
        draft["remark"] = "activation-draft".into();
        draft["enable"] = false.into();
        draft["deploys"] = json!([]);
        draft["certPem"] = activation_cert.pem().into();
        draft["keyPem"] = activation_key.serialize_pem().into();
        let entries = stage["certs"].as_array_mut().context("SSL entries")?;
        let draft_index = entries.len();
        entries.push(draft);
        let mut redundant = entries[0].clone();
        redundant["key"] = "redundant-upload".into();
        redundant["deploys"] = json!([]);
        let redundant_index = entries.len();
        entries.push(redundant);
        store.save("ssl", &stage)?;

        let enable_path = "/api/ssl/certs/activation-draft/enable";
        let disable_path = "/api/ssl/certs/redundant-upload/enable";
        let enable_body = Bytes::from_static(br#"{"enable":true}"#);
        let disable_body = Bytes::from_static(br#"{"enable":false}"#);
        let before_stage = store.load_raw("ssl")?.context("pre-activation SSL")?;
        let versions_before = store.versions("ssl")?.len();
        for (path, token, body, expected) in [
            (
                enable_path,
                None,
                enable_body.clone(),
                StatusCode::UNAUTHORIZED,
            ),
            (
                enable_path,
                Some(read.as_str()),
                enable_body.clone(),
                StatusCode::FORBIDDEN,
            ),
            (
                enable_path,
                Some(writer.as_str()),
                Bytes::from_static(br#"{"enable":true,"remark":"unexpected"}"#),
                StatusCode::BAD_REQUEST,
            ),
            (
                "/api/ssl/certs/upload/enable",
                Some(writer.as_str()),
                disable_body.clone(),
                StatusCode::CONFLICT,
            ),
        ] {
            let (status, _) = call_with_body(admin, Method::PUT, path, token, body).await?;
            assert_eq!(status, expected);
        }
        assert_eq!(store.load_raw("ssl")?, Some(before_stage));
        assert_eq!(store.versions("ssl")?.len(), versions_before);

        for (path, index, enabled, body) in [
            (enable_path, draft_index, true, enable_body),
            (disable_path, redundant_index, false, disable_body),
        ] {
            let previous = store.load_raw("ssl")?.context("SSL before toggle")?;
            let version_count = store.versions("ssl")?.len();
            for changed in [true, false] {
                let (status, headers, response) =
                    call_with_headers(admin, Method::PUT, path, Some(&writer), body.clone())
                        .await?;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(
                    headers
                        .get("x-ferrumgate-activation")
                        .map(|value| value.as_bytes()),
                    changed.then_some(&b"reload-or-restart"[..])
                );
                assert_eq!(
                    serde_json::from_slice::<Value>(&response)?,
                    json!({"ok": true})
                );
                let versions = store.versions("ssl")?;
                assert_eq!(versions.len(), version_count + 1);
                assert_eq!(store.read_version("ssl", &versions[0].id)?, previous);
            }
            stage["certs"][index]["enable"] = enabled.into();
            let persisted = store.load_raw("ssl")?.context("staged SSL")?;
            assert!(serde_json::from_slice::<Value>(&persisted)? == stage);
        }
        assert!(connect_activated().await?.is_err());
        check_certificate().await?;
        reload().await?;
        let live = connect_activated()
            .await?
            .context("connect after activation reload")?;
        assert_eq!(peer(&live).as_ref(), Some(activation_cert.der()));
        check_certificate().await?;

        let mut dormant = stage["certs"][redundant_index].clone();
        dormant["key"] = "extra-draft".into();
        stage["certs"]
            .as_array_mut()
            .context("SSL entries")?
            .push(dormant);
        store.save("ssl", &stage)?;
        let before_batch = store.load_raw("ssl")?.context("SSL before batch delete")?;
        let versions_before = store.versions("ssl")?.len();
        let drafts = json!({"keys": ["redundant-upload", "extra-draft"]});
        let writer_scope = Some(writer.as_str());
        for (token, payload, expected) in [
            (None, drafts.clone(), StatusCode::UNAUTHORIZED),
            (Some(read.as_str()), drafts.clone(), StatusCode::FORBIDDEN),
            (writer_scope, json!({"keys": []}), StatusCode::BAD_REQUEST),
            (
                writer_scope,
                json!({"keys": [" "]}),
                StatusCode::BAD_REQUEST,
            ),
            (
                writer_scope,
                json!({"keys": ["extra-draft", "extra-draft"]}),
                StatusCode::BAD_REQUEST,
            ),
            (
                writer_scope,
                json!({"keys": (0..501).map(|n| n.to_string()).collect::<Vec<_>>()}),
                StatusCode::BAD_REQUEST,
            ),
            (
                writer_scope,
                json!({"keys": ["extra-draft", "missing"]}),
                StatusCode::NOT_FOUND,
            ),
            (
                writer_scope,
                json!({"keys": ["extra-draft", "pending"]}),
                StatusCode::BAD_REQUEST,
            ),
            (
                writer_scope,
                json!({"keys": ["extra-draft", "activation-draft"]}),
                StatusCode::CONFLICT,
            ),
            (
                writer_scope,
                json!({"keys": ["extra-draft", "deployment-draft"]}),
                StatusCode::CONFLICT,
            ),
        ] {
            let (status, response) = call_with_body(
                admin,
                Method::POST,
                CERT_BATCH_DELETE,
                token,
                payload.to_string().into(),
            )
            .await?;
            assert_eq!(status, expected);
            assert!(!std::str::from_utf8(&response)?.contains("-----BEGIN"));
            assert_eq!(
                store.load_raw("ssl")?.as_deref(),
                Some(before_batch.as_slice())
            );
            assert_eq!(store.versions("ssl")?.len(), versions_before);
        }
        let (status, headers, response) = call_with_headers(
            admin,
            Method::POST,
            CERT_BATCH_DELETE,
            writer_scope,
            drafts.to_string().into(),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert!(!headers.contains_key("x-ferrumgate-activation"));
        assert_eq!(
            serde_json::from_slice::<Value>(&response)?,
            json!({"ok": true})
        );
        let versions = store.versions("ssl")?;
        assert_eq!(versions.len(), versions_before + 1);
        assert_eq!(store.read_version("ssl", &versions[0].id)?, before_batch);
        stage["certs"]
            .as_array_mut()
            .context("SSL entries")?
            .retain(|cert| cert["key"] != "redundant-upload" && cert["key"] != "extra-draft");
        let persisted = store.load_raw("ssl")?.context("SSL after batch delete")?;
        assert!(serde_json::from_slice::<Value>(&persisted)? == stage);
        let (status, _) = call_with_body(
            admin,
            Method::POST,
            CERT_BATCH_DELETE,
            writer_scope,
            drafts.to_string().into(),
        )
        .await?;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(store.versions("ssl")?.len(), versions_before + 1);
        check_certificate().await?;
        reload().await?;
        let live = connect_activated()
            .await?
            .context("connect after reloading the deleted batch")?;
        assert_eq!(peer(&live).as_ref(), Some(activation_cert.der()));
        check_certificate().await?;

        let rotation_path = format!("{entry_path}/rotation");
        let preview_path = format!("{rotation_path}/preview");
        let read_rotation = async || -> Result<Value> {
            let (status, headers, response) = call_with_headers(
                admin,
                Method::GET,
                &rotation_path,
                Some(&read),
                Bytes::new(),
            )
            .await?;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(headers[header::CACHE_CONTROL], "no-store");
            assert!(!std::str::from_utf8(&response)?.contains("-----BEGIN"));
            let view: Value = serde_json::from_slice(&response)?;
            assert_eq!(view["key"], entry_key);
            assert_eq!(view["enabled"], true);
            assert!(view["notAfterUnix"].as_i64().is_some());
            assert_eq!(view["revision"].as_str().map(str::len), Some(43));
            Ok(view)
        };
        assert_eq!(
            call(admin, Method::GET, &rotation_path, None).await?.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(admin, Method::GET, &rotation_path, Some(&unrelated))
                .await?
                .0,
            StatusCode::FORBIDDEN
        );
        let previous = read_rotation().await?;
        let fingerprint =
            |pem: &str| fg_gateway::certs::info::CertInfo::parse(pem).map(|info| info.fingerprint);
        assert_eq!(previous["fingerprint"], fingerprint(&rotated_cert.pem())?);

        let mut guarded = json!({
            "revision": previous["revision"],
            "certPem": staged_cert.pem(),
            "keyPem": staged_key.serialize_pem()
        });
        let (status, _) = call_with_body(
            admin,
            Method::PUT,
            &rotation_path,
            writer_scope,
            guarded.to_string().into(),
        )
        .await?;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(store.load_raw("ssl")?.as_deref() == Some(persisted.as_slice()));
        let mut eligible: Value = serde_json::from_slice(&persisted)?;
        eligible["certs"]
            .as_array_mut()
            .context("certificate entries")?
            .iter_mut()
            .find(|cert| cert["key"] == entry_key)
            .context("rotation target")?["deploys"] = json!([]);
        store.save("ssl", &eligible)?;
        guarded["revision"] = read_rotation().await?["revision"].clone();
        let mut changed_raw = store.load_raw("ssl")?.context("eligible SSL")?;
        changed_raw.push(b'\n');
        store.write_raw("ssl", &changed_raw)?;
        let versions_before = store.versions("ssl")?.len();
        let (status, _) = call_with_body(
            admin,
            Method::PUT,
            &rotation_path,
            writer_scope,
            guarded.to_string().into(),
        )
        .await?;
        assert_eq!(status, StatusCode::PRECONDITION_FAILED);
        assert_eq!(
            call_with_body(
                admin,
                Method::POST,
                &preview_path,
                writer_scope,
                guarded.to_string().into()
            )
            .await?
            .0,
            StatusCode::PRECONDITION_FAILED
        );
        guarded["revision"] = read_rotation().await?["revision"].clone();
        let mut wrong_san = guarded.clone();
        wrong_san["certPem"] = activation_cert.pem().into();
        wrong_san["keyPem"] = activation_key.serialize_pem().into();
        let mut wrong_key = guarded.clone();
        wrong_key["keyPem"] = rotated_key.serialize_pem().into();
        for (path, token, body, expected) in [
            (
                rotation_path.as_str(),
                None,
                &guarded,
                StatusCode::UNAUTHORIZED,
            ),
            (
                rotation_path.as_str(),
                Some(read.as_str()),
                &guarded,
                StatusCode::FORBIDDEN,
            ),
            (
                "/api/ssl/certs/upload/rotation",
                writer_scope,
                &guarded,
                StatusCode::PRECONDITION_FAILED,
            ),
            (
                rotation_path.as_str(),
                writer_scope,
                &wrong_key,
                StatusCode::BAD_REQUEST,
            ),
            (
                rotation_path.as_str(),
                writer_scope,
                &wrong_san,
                StatusCode::CONFLICT,
            ),
        ] {
            let (status, body) =
                call_with_body(admin, Method::PUT, path, token, body.to_string().into()).await?;
            assert_eq!(status, expected);
            assert!(!std::str::from_utf8(&body)?.contains("-----BEGIN"));
        }
        for (token, body, expected) in [
            (None, &guarded, StatusCode::UNAUTHORIZED),
            (Some(read.as_str()), &guarded, StatusCode::FORBIDDEN),
            (writer_scope, &wrong_key, StatusCode::BAD_REQUEST),
            (writer_scope, &wrong_san, StatusCode::CONFLICT),
        ] {
            let (status, response) = call_with_body(
                admin,
                Method::POST,
                &preview_path,
                token,
                body.to_string().into(),
            )
            .await?;
            assert_eq!(status, expected);
            assert!(!std::str::from_utf8(&response)?.contains("-----BEGIN"));
        }
        let (status, headers, response) = call_with_headers(
            admin,
            Method::POST,
            &preview_path,
            writer_scope,
            guarded.to_string().into(),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert!(!headers.contains_key("x-ferrumgate-activation"));
        assert!(!std::str::from_utf8(&response)?.contains("-----BEGIN"));
        let preview: Value = serde_json::from_slice(&response)?;
        let info = fg_gateway::certs::info::CertInfo::parse(&staged_cert.pem())?;
        let expiry = info
            .not_after
            .context("fixture expiration")?
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        assert_eq!(preview["fingerprint"], info.fingerprint);
        assert_eq!(preview["notAfterUnix"], expiry);
        assert_eq!(preview["names"], json!(info.dns_names));
        assert_eq!(preview["nameCount"], info.dns_names.len());
        assert_eq!(preview["receipt"].as_str().map(str::len), Some(43));
        guarded["previewReceipt"] = preview["receipt"].clone();
        let mut substituted = guarded.clone();
        substituted["issuerPem"] = staged_cert.pem().into();
        assert_eq!(
            call_with_body(
                admin,
                Method::PUT,
                &rotation_path,
                writer_scope,
                substituted.to_string().into()
            )
            .await?
            .0,
            StatusCode::PRECONDITION_FAILED
        );
        assert!(store.load_raw("ssl")?.as_deref() == Some(changed_raw.as_slice()));
        assert_eq!(store.versions("ssl")?.len(), versions_before);

        let (status, headers, response) = call_with_headers(
            admin,
            Method::PUT,
            &rotation_path,
            writer_scope,
            guarded.to_string().into(),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["x-ferrumgate-activation"], "reload-or-restart");
        assert_eq!(
            serde_json::from_slice::<Value>(&response)?,
            json!({"ok": true})
        );
        let versions = store.versions("ssl")?;
        assert_eq!(versions.len(), versions_before + 1);
        assert!(store.read_version("ssl", &versions[0].id)? == changed_raw);
        let mut expected: Value = serde_json::from_slice(&changed_raw)?;
        let target = expected["certs"]
            .as_array_mut()
            .context("certificate entries")?
            .iter_mut()
            .find(|cert| cert["key"] == entry_key)
            .context("rotation target")?;
        target["certPem"] = guarded["certPem"].clone();
        target["keyPem"] = guarded["keyPem"].clone();
        target["issuerPem"] = "".into();
        let actual: Value = serde_json::from_slice(
            &store
                .load_raw("ssl")?
                .context("SSL after conditional rotation")?,
        )?;
        assert!(
            actual == expected,
            "conditional rotation changed unrelated fields"
        );
        let current = read_rotation().await?;
        assert_eq!(current["fingerprint"], fingerprint(&staged_cert.pem())?);
        assert_ne!(current["revision"], guarded["revision"]);
        guarded["revision"] = current["revision"].clone();
        assert_eq!(
            call_with_body(
                admin,
                Method::PUT,
                &rotation_path,
                writer_scope,
                guarded.to_string().into()
            )
            .await?
            .0,
            StatusCode::PRECONDITION_FAILED
        );
        guarded
            .as_object_mut()
            .context("rotation request")?
            .remove("previewReceipt");
        let (status, headers, _) = call_with_headers(
            admin,
            Method::PUT,
            &rotation_path,
            writer_scope,
            guarded.to_string().into(),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert!(!headers.contains_key("x-ferrumgate-activation"));
        assert_eq!(store.versions("ssl")?.len(), versions_before + 1);
        let live = connect_uploaded()
            .await?
            .context("connect before guarded reload")?;
        assert_eq!(peer(&live).as_ref(), Some(rotated_cert.der()));
        reload().await?;
        let live = connect_uploaded()
            .await?
            .context("connect after guarded reload")?;
        assert_eq!(peer(&live).as_ref(), Some(staged_cert.der()));
        check_certificate().await?;
    }

    let renewal_key = KeyPair::generate()?;
    let renewal_cert = CertificateParams::new(vec![
        "acme.example.test".into(),
        "192.0.2.20".into(),
        "2001:db8::20".into(),
    ])?
    .self_signed(&renewal_key)?;
    let mut renewal_config = json!({
        "settings": {"enable": true},
        "certs": [{
            "key": "mixed-san", "remark": "mixed-san", "enable": true, "source": "acme",
            "certPem": renewal_cert.pem(), "keyPem": renewal_key.serialize_pem(),
            "issuedProfile": "shortlived",
            "acme": {
                "domains": ["[2001:0DB8:0:0::20]", "ACME.EXAMPLE.TEST.", "192.0.2.20"],
                "profile": "shortlived",
                "directoryUrl": "https://fixture-directory-private.invalid/",
                "eabHmac": "fixture-hmac-private"
            }
        }]
    });
    for (domains, reason) in [
        (
            renewal_config["certs"][0]["acme"]["domains"].clone(),
            Value::Null,
        ),
        (
            json!(["192.0.2.20", "acme.example.test", "2001:db8::21"]),
            json!("identifiersChanged"),
        ),
    ] {
        renewal_config["certs"][0]["acme"]["domains"] = domains;
        store.save("ssl", &renewal_config)?;
        let (status, response) = call(admin, Method::GET, CERTS, Some(&read)).await?;
        assert_eq!(status, StatusCode::OK);
        let text = std::str::from_utf8(&response)?;
        assert!(!text.contains("-----BEGIN") && !text.contains("fixture-"));
        let view: Value = serde_json::from_slice(&response)?;
        assert_eq!(view["certs"][0]["needsRenewal"], !reason.is_null());
        assert_eq!(
            view["certs"][0]["acmeRenewal"],
            json!({"automaticEnabled": true, "issuerAvailable": false, "reason": reason})
        );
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
