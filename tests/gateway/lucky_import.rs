use std::{
    io::{Cursor, Write as _},
    net::SocketAddr,
    path::Path,
    process::Stdio,
};

use anyhow::{Context, Result};
use base64::Engine as _;
use http_body_util::BodyExt;
use hyper::{Method, StatusCode, client::conn::http1::SendRequest, header};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, BufReader, Lines},
    process::{Child, ChildStderr, Command},
    time::timeout,
};

use super::common::{
    DEADLINE, Origin, TestBody, connect, free_tcp_ports, full, get, http_client, request, send,
};

const IMPORT: &str = "/api/import/lucky";
const PASSWORD: &str = "Lucky-test-fixture-password-42!";
const REACHED: &str = "Lucky import reached the backend";
const DISABLED_MODULE: &str = "该功能模块已关闭，未导入；开启并重启后可重新导入";
/// Lucky 3.0.0's default DDNS configuration, as the application wrote it.
const REAL_V2: &[u8] = include_bytes!("../fixtures/lucky/lucky3_ddns_default.lkcf");

type LinesOf = Lines<BufReader<ChildStderr>>;

fn crc16_ccitt(bytes: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for byte in bytes {
        crc ^= u16::from(*byte) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                crc << 1 ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                crc >> 1 ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A Lucky 2.x .lkcf: 0x01, the key, the IV, then AES-256-CBC over the
/// PKCS#7-padded JSON.
fn lkcf_v1(plain: &[u8]) -> Vec<u8> {
    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    let (key, iv) = ([7u8; 32], [9u8; 16]);
    let pad = 16 - plain.len() % 16;
    let mut padded = plain.to_vec();
    padded.resize(padded.len() + pad, u8::try_from(pad).expect("pad"));
    let cipher = aes::Aes256::new((&key).into());
    let mut out = vec![0x01];
    out.extend_from_slice(&key);
    out.extend_from_slice(&iv);
    let mut previous = iv;
    for mut block in padded.as_chunks::<16>().0.iter().copied() {
        for (byte, prev) in block.iter_mut().zip(&previous) {
            *byte ^= prev;
        }
        cipher.encrypt_block((&mut block).into());
        previous = block;
        out.extend_from_slice(&block);
    }
    out
}

/// A Lucky 3.0 .lkcf: the CRC header, key + nonce + AES-256-GCM ciphertext,
/// then bytes standing in for the signature Lucky appends.
fn lkcf_v2(plain: &[u8]) -> Vec<u8> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let (key, nonce) = ([11u8; 32], [13u8; 12]);
    let cipher = aes_gcm::Aes256Gcm::new((&key).into());
    let sealed = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plain,
                aad: &[],
            },
        )
        .expect("seal");
    let mut payload = key.to_vec();
    payload.extend_from_slice(&nonce);
    payload.extend_from_slice(&sealed);
    let mut head = [0u8; 24];
    head[..4].copy_from_slice(b"LKCF");
    head[4] = 0x02;
    head[5] = 1;
    head[8..12].copy_from_slice(&u32::try_from(payload.len()).expect("len").to_be_bytes());
    head[12..16].copy_from_slice(&u32::try_from(plain.len()).expect("len").to_be_bytes());
    let checksum = crc16_ccitt(&head[..16]).to_be_bytes();
    head[16..18].copy_from_slice(&checksum);
    head[18..22].copy_from_slice(&crc32_ieee(&payload).to_be_bytes());
    let mut out = head.to_vec();
    out.extend_from_slice(&payload);
    out.extend(std::iter::repeat_n(0xab, 256));
    out
}

fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in entries {
        writer
            .start_file(
                *name,
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored),
            )
            .expect("zip entry");
        writer.write_all(data).expect("zip write");
    }
    writer.finish().expect("zip finish").into_inner()
}

fn file(name: &str, bytes: &[u8]) -> Value {
    json!({
        "name": name,
        "data": base64::engine::general_purpose::STANDARD.encode(bytes),
    })
}

fn text_file(name: &str, text: &str) -> Value {
    json!({ "name": name, "data": text })
}

fn lines_of(value: &Value) -> String {
    value
        .as_array()
        .expect("array")
        .iter()
        .map(|entry| entry.as_str().unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Posts an upload; the third element is the raw response text, so the test
/// can assert that no credential leaked into it.
async fn upload(
    client: &mut SendRequest<TestBody>,
    token: Option<&str>,
    files: Vec<Value>,
    apply: bool,
    enable: bool,
) -> Result<(StatusCode, Value, String)> {
    let payload = json!({ "files": files, "apply": apply, "enable": enable });
    let mut post = request(Method::POST, IMPORT, "localhost", full(payload.to_string()));
    post.headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse()?);
    if let Some(token) = token {
        post.headers_mut()
            .insert(header::AUTHORIZATION, format!("Bearer {token}").parse()?);
    }
    let response = send(client, post).await?;
    let status = response.status();
    let bytes = response.into_body().collect().await?.to_bytes();
    let text = String::from_utf8_lossy(&bytes).to_string();
    let value = serde_json::from_slice(&bytes).with_context(|| format!("not JSON: {text}"))?;
    Ok((status, value, text))
}

/// The reverse-proxy document behind most of the first test: one rule on
/// the saved listener's socket (so its sites merge there) and one HTTPS rule
/// of its own.
fn reverse_proxy(active: u16, staged: u16, backend: SocketAddr) -> Value {
    let target = format!("http://{backend}");
    json!({"ReverseProxyRuleList": [
        {
            "RuleName": "merge", "Enable": true, "ListenIP": "127.0.0.1", "ListenPort": active,
            "Network": "tcp",
            "ProxyList": [
                {"Enable": true, "Remark": "应用", "Domains": ["app.test"], "Locations": [target]},
                {"Enable": true, "Domains": ["jump.test"], "Locations": ["https://example.com/"],
                 "WebServiceType": "url"},
                {"Enable": true, "Domains": ["note.test"], "Locations": [],
                 "WebServiceType": "textoutput", "CustomOutputText": "lucky maintenance"},
                {"Enable": true, "Domains": ["auth.test"], "Locations": [target],
                 "EnableBasicAuth": true,
                 "BasicAuthUserList": ["a", "l", "i", "c", "e", ":", "s", "3", "c", "r", "e", "t"]},
                {"Enable": true, "Domains": ["sni.test"], "Locations": [target],
                 "WebServiceType": "SNIRouting", "OtherParams": {"ProxyProtocolV2": true}}
            ],
            "DefaultProxy": {"Locations": [target], "Remark": "fallback"}
        },
        {
            "RuleName": "extra", "Enable": true, "ListenPort": staged, "EnableTLS": true,
            "TLSMinVersion": 3, "Http3": true, "AutoOptionsFirewall": true,
            "ProxyList": [{"Enable": true, "Domains": ["secure.test"], "Locations": [target]}]
        }
    ]})
}

/// Saves a configuration directory that trusts `token` and runs the Web
/// service with the saved listener `edge` on `active`.
fn seeded_store(
    directory: &Path,
    token: &str,
    active: u16,
) -> Result<std::sync::Arc<fg_config::ConfigStore>> {
    let store = fg_config::ConfigStore::open(directory)?;
    store.save("ferrumgate", &json!({"apiToken": token}))?;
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
    Ok(store)
}

async fn start(directory: &Path) -> Result<(Child, LinesOf, SocketAddr)> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["serve", "--config"])
        .arg(directory)
        .args(["--admin-listen", "127.0.0.1:0", "--admin-dir"])
        .arg(directory)
        .env("FERRUMGATE_INITIAL_PASSWORD", PASSWORD)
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
    Ok((child, lines, admin))
}

async fn reload(child: &Child, lines: &mut LinesOf) -> Result<()> {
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
    Ok(())
}

async fn stop(mut child: Child) -> Result<()> {
    let pid = child.id().context("gateway PID")?.to_string();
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

fn site<'a>(config: &'a Value, listener: usize, domain: &str) -> Option<&'a Value> {
    config["listeners"][listener]["sites"]
        .as_array()?
        .iter()
        .find(|site| site["domains"][0] == domain)
}

#[tokio::test]
async fn lucky_import_web_parts() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let token = "lucky-import-fixture-legacy-token";
    let ports = free_tcp_ports(2)?;
    let (active, staged) = (ports[0], ports[1]);
    let store = seeded_store(directory.path(), token, active)?;
    let backend = Origin::http(REACHED).await?;
    let document = reverse_proxy(active, staged, backend.addr);
    let plain = document.to_string();
    let (child, mut lines, admin) = start(directory.path()).await?;
    let mut client = http_client(connect(admin).await?).await?;

    // Authentication.
    let (status, _, _) = upload(
        &mut client,
        None,
        vec![text_file("a.json", &plain)],
        false,
        false,
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Preview: nothing is written, the report shows the plan.
    let before = store.load_raw("webservice")?;
    let (status, preview, _) = upload(
        &mut client,
        Some(token),
        vec![text_file("lucky_reverseproxy.json", &plain)],
        false,
        false,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["applied"], false);
    assert_eq!(preview["files"].as_array().expect("files").len(), 1);
    let first = &preview["files"][0];
    assert!(first["error"].is_null(), "{first}");
    let report = &first["reports"][0];
    assert_eq!(
        (
            report["module"].as_str(),
            report["title"].as_str(),
            report["found"].as_u64(),
            report["imported"].as_u64(),
        ),
        (Some("webservice"), Some("Web 服务"), Some(2), Some(1))
    );
    let detail = &report["detail"];
    assert_eq!(detail["applied"], false);
    assert_eq!(
        (detail["sites"].as_u64(), detail["skipped"].as_u64()),
        (Some(5), Some(2))
    );
    let listeners = detail["listeners"].as_array().expect("listeners");
    assert_eq!(listeners.len(), 2);
    assert_eq!(
        (
            listeners[0]["existing"].as_str(),
            listeners[0]["existingKey"].as_str()
        ),
        (Some("Existing"), Some("edge")),
        "{}",
        listeners[0]
    );
    let sites = listeners[0]["sites"].as_array().expect("sites");
    let kinds: Vec<&str> = sites
        .iter()
        .map(|site| site["kind"].as_str().expect("kind"))
        .collect();
    assert_eq!(
        kinds,
        ["proxy", "redirect", "text", "proxy", "proxy", "proxy"]
    );
    let names: Vec<&str> = sites
        .iter()
        .map(|site| site["name"].as_str().expect("name"))
        .collect();
    assert_eq!(
        names,
        [
            "应用",
            "jump.test",
            "note.test",
            "auth.test",
            "sni.test",
            "fallback"
        ]
    );
    assert!(
        sites[4]["skipped"]
            .as_str()
            .is_some_and(|reason| reason.contains("SNIRouting"))
    );
    assert_eq!(sites[5]["default"], true);
    assert_eq!(sites[5]["domains"], json!(["*"]));
    // The listener model carries no HTTP/3, so a rule that switched it on
    // is held for manual migration as a whole (the Nginx import's rule).
    assert_eq!(listeners[1]["http3"], true);
    assert!(listeners[1]["existingKey"].is_null());
    assert_eq!(
        listeners[1]["sites"][0]["certMissing"],
        json!(["secure.test"])
    );
    assert!(
        listeners[1]["sites"][0]["skipped"]
            .as_str()
            .is_some_and(|reason| reason.contains("manual migration"))
    );
    let warnings = lines_of(&detail["warnings"]);
    assert!(warnings.contains("默认停用"), "{warnings}");
    assert_eq!(store.load_raw("webservice")?, before);

    // Apply through a 2.x .lkcf. An API token cannot keep Lucky's enabled
    // state, so everything lands disabled and the report says why.
    let (status, saved, text) = upload(
        &mut client,
        Some(token),
        vec![file("lucky_reverseproxy.lkcf", &lkcf_v1(plain.as_bytes()))],
        true,
        true,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["applied"], true);
    assert!(lines_of(&saved["warnings"]).contains("API 令牌"), "{saved}");
    assert_eq!(saved["files"][0]["reports"][0]["detail"]["applied"], true);
    assert!(
        !text.contains("s3cret"),
        "the site password leaked into the report"
    );
    let raw = store.load_raw("webservice")?.context("saved")?;
    let written: Value = serde_json::from_slice(&raw)?;
    let saved_listeners = written["listeners"].as_array().expect("listeners");
    // Only the rule that merged into the saved listener landed.
    assert_eq!(saved_listeners.len(), 1);
    let merged = &saved_listeners[0];
    assert_eq!(
        (
            merged["key"].as_str(),
            merged["enable"].as_bool(),
            merged["sites"].as_array().expect("sites").len()
        ),
        (Some("edge"), Some(true), 6)
    );
    let domains: Vec<&str> = merged["sites"]
        .as_array()
        .expect("sites")
        .iter()
        .map(|site| site["domains"][0].as_str().expect("domain"))
        .collect();
    assert_eq!(
        domains,
        [
            "base.test",
            "app.test",
            "jump.test",
            "note.test",
            "auth.test",
            "*"
        ]
    );
    let auth = site(&written, 0, "auth.test").context("auth site")?;
    assert_eq!(auth["basicAuth"], true);
    let users = auth["users"].as_array().expect("users");
    assert_eq!(users.len(), 1);
    assert!(
        users[0]
            .as_str()
            .is_some_and(|user| user.starts_with("alice:$2")),
        "plaintext password saved: {users:?}"
    );
    assert!(!String::from_utf8_lossy(&raw).contains("s3cret"));
    assert!(
        merged["sites"]
            .as_array()
            .expect("sites")
            .iter()
            .skip(1)
            .all(|site| site["enable"] == false)
    );

    // The imported sites serve once they are enabled on the running listener.
    let mut enabled = written.clone();
    for entry in enabled["listeners"][0]["sites"]
        .as_array_mut()
        .expect("sites")
    {
        if entry["key"] != "base" {
            entry["enable"] = json!(true);
        }
    }
    store.save("webservice", &enabled)?;
    reload(&child, &mut lines).await?;
    let mut gateway =
        http_client(connect(SocketAddr::from(([127, 0, 0, 1], active))).await?).await?;
    assert_eq!(get(&mut gateway, "base.test", "/").await?.1, "base");
    assert_eq!(
        get(&mut gateway, "note.test", "/").await?.1,
        "lucky maintenance"
    );
    assert_eq!(get(&mut gateway, "app.test", "/").await?.1, REACHED);
    // The default rule takes every host no site names.
    assert_eq!(get(&mut gateway, "unlisted.test", "/").await?.1, REACHED);
    let redirect = send(
        &mut gateway,
        request(Method::GET, "/deep/link", "jump.test", full("")),
    )
    .await?;
    assert_eq!(redirect.status(), StatusCode::FOUND);
    assert_eq!(
        redirect
            .headers()
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok()),
        Some("https://example.com/deep/link")
    );
    assert_eq!(get(&mut gateway, "auth.test", "/").await?.0, 401);
    let mut authorized = request(Method::GET, "/", "auth.test", full(""));
    authorized.headers_mut().insert(
        header::AUTHORIZATION,
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("alice:s3cret")
        )
        .parse()?,
    );
    let response = send(&mut gateway, authorized).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.into_body().collect().await?.to_bytes(), REACHED);

    // A full-site backup zip: only the .lkcf members are read, each gets its
    // own line in the report, and one save lands them all.
    let ports = free_tcp_ports(1)?;
    let extra = json!({"ReverseProxyRuleList": [{
        "RuleName": "from-zip", "ListenPort": ports[0], "EnableTLS": true,
        "TLSMinVersion": 3, "AutoOptionsFirewall": true, "Network": "tcp",
        "ProxyList": [{
            "Enable": true, "Domains": ["zip.test"],
            "Locations": [format!("http://{}", backend.addr)]
        }]
    }]});
    let base = br#"{"ProxyProtocolTrustedCIDRs": "10.0.0.0/8\n192.168.1.0/24", "DDNSConfigure": {"Enable": false}}"#;
    let archive = zip_of(&[
        ("backup/", b""),
        ("__MACOSX/._lucky_base.lkcf", b"junk"),
        ("readme.txt", b"not a configuration file"),
        ("lucky_base.lkcf", base),
        (
            "lucky_reverseproxy.lkcf",
            &lkcf_v2(extra.to_string().as_bytes()),
        ),
    ]);
    let configured = store.load_raw("webservice")?.context("saved")?;
    let previous: Value = serde_json::from_slice(&configured)?;
    let (status, saved, _) = upload(
        &mut client,
        Some(token),
        vec![file("backup.zip", &archive)],
        true,
        false,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["applied"], true);
    let files = saved["files"].as_array().expect("files");
    assert_eq!(files.len(), 2);
    assert_eq!(files[0]["file"], "backup.zip/lucky_base.lkcf");
    assert!(files[0]["reports"].as_array().expect("reports").is_empty());
    let notes = lines_of(&files[0]["notes"]);
    assert!(
        notes.contains("DDNSConfigure") && notes.contains("ProxyProtocolTrustedCIDRs"),
        "{notes}"
    );
    assert_eq!(files[1]["file"], "backup.zip/lucky_reverseproxy.lkcf");
    assert_eq!(files[1]["reports"][0]["imported"], 1);
    let written: Value = serde_json::from_slice(&store.load_raw("webservice")?.context("saved")?)?;
    let saved_listeners = written["listeners"].as_array().expect("listeners");
    assert_eq!(saved_listeners.len(), 2);
    // A rule of its own becomes a new listener that keeps Lucky's settings.
    let created = &saved_listeners[1];
    assert_eq!(
        (
            created["name"].as_str(),
            created["enable"].as_bool(),
            created["tls"].as_bool(),
            created["minTls"].as_str(),
            created["autoFirewall"].as_bool(),
            created["network"].as_str(),
        ),
        (
            Some("from-zip"),
            Some(false),
            Some(true),
            Some("1.3"),
            Some(true),
            Some("tcp")
        )
    );
    // The enabled listener keeps exactly what the previous step set up.
    assert_eq!(saved_listeners[0], previous["listeners"][0]);
    let configured = store.load_raw("webservice")?.context("saved")?;

    // Importing the same content again duplicates nothing.
    let (status, again, _) = upload(
        &mut client,
        Some(token),
        vec![file("backup.zip", &archive)],
        true,
        false,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["applied"], false);
    assert_eq!(again["files"][1]["reports"][0]["detail"]["skipped"], 1);
    assert_eq!(store.load_raw("webservice")?, Some(configured));

    // A real Lucky 3.0 file of another module, a damaged file and a valid
    // one in the same upload: each is reported on its own.
    let (status, mixed, _) = upload(
        &mut client,
        Some(token),
        vec![
            file("lucky_ddns.lkcf", REAL_V2),
            text_file("broken.lkcf", "%%% not base64 %%%"),
            file("again.lkcf", &lkcf_v2(extra.to_string().as_bytes())),
        ],
        true,
        false,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{mixed}");
    let files = mixed["files"].as_array().expect("files");
    assert!(
        files[0]["error"].is_null() && files[0]["reports"].as_array().expect("reports").is_empty()
    );
    assert!(lines_of(&files[0]["notes"]).contains("DDNSConfigure"));
    assert!(
        files[1]["error"]
            .as_str()
            .is_some_and(|error| error.contains("base64"))
    );
    assert!(files[2]["error"].is_null());
    assert_eq!(mixed["applied"], false);

    // Requests that are not an upload at all fail as a whole.
    let (status, rejected, _) = upload(&mut client, Some(token), vec![], false, false).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
    let too_many = vec![text_file("a.json", "{}"); 65];
    let (status, rejected, _) = upload(&mut client, Some(token), too_many, false, false).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
    stop(child).await?;
    Ok(())
}

#[tokio::test]
async fn lucky_import_disabled_module_reported() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let token = "lucky-import-fixture-legacy-token";
    let store = fg_config::ConfigStore::open(directory.path())?;
    store.save("ferrumgate", &json!({"apiToken": token}))?;
    // The Web service is switched off and has no listener yet.
    store.save("webservice", &json!({"settings": {"enable": false}}))?;
    let document = json!({"ReverseProxyRuleList": [{
        "RuleName": "waiting", "ListenPort": 8080,
        "ProxyList": [{
            "Enable": true, "Domains": ["app.test"], "Locations": ["http://127.0.0.1:9000"]
        }]
    }]});
    let before = store.load_raw("webservice")?;
    let (child, _lines, admin) = start(directory.path()).await?;
    let mut client = http_client(connect(admin).await?).await?;

    let (status, saved, _) = upload(
        &mut client,
        Some(token),
        vec![file(
            "lucky_reverseproxy.lkcf",
            &lkcf_v2(document.to_string().as_bytes()),
        )],
        true,
        false,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["applied"], false);
    let report = &saved["files"][0]["reports"][0];
    assert_eq!(
        (report["found"].as_u64(), report["imported"].as_u64()),
        (Some(1), Some(0))
    );
    assert_eq!(report["warnings"], json!([DISABLED_MODULE]));
    assert!(report["detail"].is_null());
    // The import neither wrote rules nor switched the module on.
    assert_eq!(store.load_raw("webservice")?, before);

    // A document that belongs to other modules yields no Web service report.
    let (status, others, _) = upload(
        &mut client,
        Some(token),
        vec![file("lucky_ddns.lkcf", REAL_V2)],
        true,
        false,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{others}");
    assert!(
        others["files"][0]["reports"]
            .as_array()
            .expect("reports")
            .is_empty()
    );
    assert_eq!(store.load_raw("webservice")?, before);
    stop(child).await?;
    Ok(())
}
