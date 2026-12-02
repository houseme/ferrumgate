use anyhow::Result;
use http_body_util::BodyExt;
use hyper::{
    Method,
    header::{
        CONTENT_LENGTH, CONTENT_TYPE, ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED,
        LOCATION,
    },
};

use super::common::*;

#[cfg(unix)]
#[tokio::test]
async fn directory_proxy_applies_direct_source_rules_before_authentication() -> Result<()> {
    use serde_json::json;

    let origin =
        Origin::spawn(|stream| serve_http(stream, |_| async { response("origin reached") }))
            .await?;
    let directory = tempfile::tempdir()?;
    let upstream = format!("http://{}", origin.addr);
    let config = json!({
        "settings": {"enable": true},
        "listeners": [{
            "key": "edge", "enable": true, "listenIp": "127.0.0.1", "port": 0,
            "sites": [
                {"domains": ["unrestricted.test"], "siteType": "proxy", "targets": [upstream]},
                {"domains": ["allowed.test"], "siteType": "proxy", "targets": [upstream],
                 "accessAllow": ["127.0.0.0/8"]},
                {"domains": ["blocked.test"], "siteType": "proxy", "targets": [upstream],
                 "accessAllow": ["127.0.0.0/8"], "accessDeny": ["127.0.0.1"],
                 "basicAuth": true, "users": ["fixture:local-password"]},
                {"domains": ["outside.test"], "siteType": "proxy", "targets": [upstream],
                 "accessAllow": ["192.0.2.0/24"]},
                {"domains": ["protected.test"], "siteType": "proxy", "targets": [upstream],
                 "accessAllow": ["127.0.0.0/8"],
                 "basicAuth": true, "users": ["fixture:local-password"]}
            ]
        }]
    });
    std::fs::write(
        directory.path().join("webservice.json"),
        serde_json::to_vec(&config)?,
    )?;
    let gateway = Gateway::spawn_directory(directory).await?;
    let mut client = http_client(connect(gateway.addr).await?).await?;
    for host in ["unrestricted.test", "allowed.test"] {
        let (status, body) = get(&mut client, host, "/").await?;
        assert_eq!(status, 200);
        assert_eq!(body, "origin reached");
    }
    for (host, expected) in [
        ("blocked.test", 403),
        ("outside.test", 403),
        ("protected.test", 401),
    ] {
        assert_eq!(get(&mut client, host, "/").await?.0, expected, "{host}");
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn close_site_aborts_http1_without_sending_a_response() -> Result<()> {
    use serde_json::json;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::time::timeout;

    let directory = tempfile::tempdir()?;
    let config = json!({
        "settings": {"enable": true, "statsEnabled": true},
        "listeners": [{
            "key": "edge", "enable": true, "listenIp": "127.0.0.1", "port": 0,
            "sites": [
                {"key": "disconnect", "domains": ["close.test"], "siteType": "close",
                 "accessLog": true, "accessDeny": ["127.0.0.0/8"],
                 "rateLimit": {"enable": true, "rate": 0.001, "burst": 1}},
                {"key": "text", "domains": ["text.test"], "siteType": "text",
                 "textBody": "still a response", "textStatusCode": 444}
            ]
        }]
    });
    std::fs::write(
        directory.path().join("webservice.json"),
        serde_json::to_vec(&config)?,
    )?;
    let mut gateway = Gateway::spawn_directory(directory).await?;
    // Repeated requests from the same denied source still disconnect.
    for _ in 0..2 {
        let mut stream = connect(gateway.addr).await?;
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: close.test\r\n\r\n")
            .await?;
        let mut byte = [0];
        assert_eq!(timeout(DEADLINE, stream.read(&mut byte)).await??, 0);
        let log = gateway.wait_log("site access response headers in").await?;
        assert!(log.contains("status=444"), "{log}");
    }
    let mut client = http_client(connect(gateway.addr).await?).await?;
    let (status, body) = get(&mut client, "text.test", "/").await?;
    assert_eq!(status, 444);
    assert_eq!(body, "still a response");
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn directory_locations_route_after_site_authentication_and_rewrite() -> Result<()> {
    use hyper::header::AUTHORIZATION;
    use serde_json::{Value, json};

    async fn echo(label: &'static str) -> Result<Origin> {
        Origin::spawn(move |stream| {
            serve_http(stream, move |request| async move {
                let header = |name: &str| {
                    request
                        .headers()
                        .get(name)
                        .and_then(|value| value.to_str().ok())
                };
                hyper::Response::new(full(
                    json!({
                        "backend": label, "path": request.uri().to_string(),
                        "host": header("host"), "layer": header("x-test-layer"),
                    })
                    .to_string(),
                ))
            })
        })
        .await
    }

    let main = echo("main").await?;
    let api = echo("api").await?;
    let directory = tempfile::tempdir()?;
    let config = json!({
        "settings": {"enable": true},
        "listeners": [{
            "key": "edge", "enable": true, "listenIp": "127.0.0.1", "port": 0,
            "sites": [{
                "domains": ["paths.test"], "siteType": "proxy",
                "targets": [format!("http://{}", main.addr)],
                "basicAuth": true, "users": ["fixture:location-pass"],
                "requestHeaders": ["X-Test-Layer: site"],
                "rewrites": [{"pattern": "^/alias/(.*)$", "to": "/api/$1"}],
                "locations": [
                    {"prefix": "/api/", "stripPrefix": true,
                     "targets": [format!("http://{}/base/", api.addr)],
                     "requestHeaders": ["X-Test-Layer: location"]},
                    {"prefix": "/api/admin", "requestHeaders": ["X-Test-Layer: nested"]}
                ]
            }]
        }]
    });
    std::fs::write(
        directory.path().join("webservice.json"),
        serde_json::to_vec(&config)?,
    )?;
    let gateway = Gateway::spawn_directory(directory).await?;
    let mut client = http_client(connect(gateway.addr).await?).await?;
    assert_eq!(get(&mut client, "paths.test", "/api").await?.0, 401);
    let credentials = "Basic Zml4dHVyZTpsb2NhdGlvbi1wYXNz";
    for (path, expected) in [
        (
            "/api/docs//./guide/?a=x%2By",
            ("api", "/base/docs/guide/?a=x%2By", "location"),
        ),
        ("/api", ("api", "/base/", "location")),
        ("/api/admin/status", ("main", "/api/admin/status", "nested")),
        ("/apix", ("main", "/apix", "site")),
        ("/alias/readme", ("api", "/base/readme", "location")),
    ] {
        let mut request = request(Method::GET, path, "paths.test", full(""));
        request
            .headers_mut()
            .insert(AUTHORIZATION, credentials.parse()?);
        let response = send(&mut client, request).await?;
        assert_eq!(response.status(), 200);
        let data: Value =
            serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
        assert_eq!(data["backend"], expected.0);
        assert_eq!(data["path"], expected.1);
        assert_eq!(data["layer"], expected.2);
        assert_eq!(data["host"], "paths.test");
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn directory_redirect_templates_expand_and_keep_literal_redirects() -> Result<()> {
    use serde_json::json;

    let directory = tempfile::tempdir()?;
    let config = json!({
        "settings": {"enable": true},
        "listeners": [{
            "key": "edge", "enable": true, "listenIp": "127.0.0.1", "port": 0,
            "sites": [
                {"domains": ["*.old.test"], "siteType": "redirect", "keepPath": true,
                 "redirectCode": 308,
                 "redirectTo": "https://{1}.new.test:{port}/saved/{pathPart2}?transport={args}"},
                {"domains": ["plain.test"], "siteType": "redirect",
                 "redirectTo": "https://target.test/literal"},
                {"domains": ["missing.test"], "siteType": "redirect",
                 "redirectTo": "https://{domainPart3}.target.test"},
                {"domains": ["base.test"], "siteType": "redirect", "keepPath": true,
                 "redirectTo": "https://{hostAndPort}/base?client={ClientIP}"}
            ]
        }]
    });
    std::fs::write(
        directory.path().join("webservice.json"),
        serde_json::to_vec(&config)?,
    )?;
    let gateway = Gateway::spawn_directory(directory).await?;
    let mut client = http_client(connect(gateway.addr).await?).await?;
    for (host, path, status, location) in [
        (
            "MIXED-CASE.OLD.TEST.:8123",
            "/drop/kept?raw=x%20y",
            308,
            Some("https://mixed-case.new.test:8123/saved/kept?transport=raw=x%20y"),
        ),
        (
            "plain.test",
            "/not-preserved?q=1",
            302,
            Some("https://target.test/literal"),
        ),
        (
            "base.test:8123",
            "/a%2Fb?ignored=1",
            302,
            Some("https://base.test:8123/base/a%2Fb?client=127.0.0.1"),
        ),
        ("missing.test", "/", 400, None),
    ] {
        let response = send(&mut client, request(Method::GET, path, host, full(""))).await?;
        assert_eq!(response.status().as_u16(), status);
        assert_eq!(
            response
                .headers()
                .get(LOCATION)
                .map(|value| value.to_str())
                .transpose()?,
            location
        );
        response.into_body().collect().await?;
    }
    Ok(())
}

#[tokio::test]
async fn redirects_preserve_raw_path_and_use_the_validated_host() -> Result<()> {
    let routes = r#"
[[routes]]
host = "app.test"

[routes.response]
type = "redirect"
target = "https://{host}:8443/base"
status = 308
keep_path = true

[[routes]]
host = "app.test"
path_prefix = "/fixed"

[routes.response]
type = "redirect"
target = "https://example.test/final?keep=target"
keep_path = true
"#;
    let gateway = Gateway::spawn(&config(routes, "", "")).await?;
    let mut client = http_client(connect(gateway.addr).await?).await?;
    let response = send(
        &mut client,
        request(Method::GET, "/%2F/a?key=x%20y", "APP.TEST.:9000", full("")),
    )
    .await?;
    assert_eq!(response.status(), 308);
    assert_eq!(
        response.headers()[LOCATION],
        "https://app.test:8443/base/%2F/a?key=x%20y"
    );
    assert!(response.into_body().collect().await?.to_bytes().is_empty());
    let response = send(
        &mut client,
        request(Method::GET, "/fixed?drop=original", "app.test", full("")),
    )
    .await?;
    assert_eq!(response.status(), 302);
    assert_eq!(
        response.headers()[LOCATION],
        "https://example.test/final/fixed?keep=target"
    );
    assert_eq!(get(&mut client, "unconfigured.test", "/").await?.0, 404);
    Ok(())
}

#[tokio::test]
async fn fixed_text_returns_typed_utf8_and_head_metadata() -> Result<()> {
    let routes = r#"
[[routes]]
host = "app.test"
[routes.response]
type = "text"
body = "服务暂不可用"
status = 503
content_type = "text/plain; charset=utf-8"
"#;
    let gateway = Gateway::spawn(&config(routes, "", "")).await?;
    let mut client = http_client(connect(gateway.addr).await?).await?;
    for method in [Method::GET, Method::HEAD] {
        let reply = send(
            &mut client,
            request(method.clone(), "/", "app.test", full("")),
        )
        .await?;
        assert_eq!(reply.status(), 503);
        assert_eq!(reply.headers()[CONTENT_TYPE], "text/plain; charset=utf-8");
        assert_eq!(
            reply.headers()[CONTENT_LENGTH],
            "服务暂不可用".len().to_string()
        );
        let expected = if method == Method::HEAD {
            ""
        } else {
            "服务暂不可用"
        };
        assert_eq!(reply.into_body().collect().await?.to_bytes(), expected);
    }
    Ok(())
}

#[tokio::test]
async fn rejects_invalid_and_conflicting_site_actions() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let route = "[[routes]]\nhost = \"app.test\"\n";
    for action in [
        "[routes.response]\ntype = 'redirect'\ntarget = '//example.test'\n",
        "[routes.response]\ntype = 'redirect'\ntarget = 'https://user@example.test'\n",
        "[routes.response]\ntype = 'redirect'\ntarget = 'https://{host}@example.test'\n",
        "[routes.response]\ntype = 'redirect'\ntarget = 'https://example.test'\nstatus = 305\n",
        "[routes.response]\ntype = 'text'\nbody = 'forbidden body'\nstatus = 204\n",
        "[routes.response]\ntype = 'text'\nbody = 'ok'\ncontent_type = 'bad type'\n",
        "upstream = 'http://127.0.0.1:9000'\n[routes.response]\ntype = 'text'\nbody = 'ambiguous'\n",
    ] {
        let routes = route.to_owned() + action;
        assert!(
            !Gateway::check(dir.path(), &config(&routes, "", "")).await?,
            "{action}"
        );
    }
    Ok(())
}

fn static_route(root: &std::path::Path) -> String {
    format!(
        r#"
[[routes]]
host = "app.test"
path_prefix = "/assets"
[routes.response]
type = "static"
root = "{}"
clean_urls = true
not_found = "404.html"
"#,
        root.display()
    )
}

#[cfg(unix)]
#[tokio::test]
async fn migrate_static_options_are_applied_by_the_directory_runtime() -> Result<()> {
    let asset_root = tempfile::tempdir()?;
    std::fs::write(asset_root.path().join("about.html"), "extensionless")?;
    std::fs::write(asset_root.path().join("404.html"), "missing asset")?;
    let input = tempfile::NamedTempFile::new()?;
    let destination = tempfile::tempdir()?;
    let routes = static_route(asset_root.path()).replace("path_prefix = \"/assets\"\n", "");
    let source = config(&routes, "", "");
    std::fs::write(input.path(), &source)?;

    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["migrate", "--config"])
        .arg(input.path())
        .arg("--dir")
        .arg(destination.path())
        .output()
        .await?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(std::fs::read_to_string(input.path())?, source);

    let gateway = Gateway::spawn_directory(destination).await?;
    let mut client = http_client(connect(gateway.addr).await?).await?;
    let (status, body) = get(&mut client, "app.test", "/about").await?;
    assert_eq!(status, 200);
    assert_eq!(&body[..], b"extensionless");
    let (status, body) = get(&mut client, "app.test", "/unknown").await?;
    assert_eq!(status, 404);
    assert_eq!(&body[..], b"missing asset");
    Ok(())
}

#[tokio::test]
async fn migrate_rejects_unrepresentable_prefix_without_touching_destination() -> Result<()> {
    let root = tempfile::tempdir()?;
    let input = tempfile::NamedTempFile::new()?;
    let destination = tempfile::tempdir()?;
    let settings_path = destination.path().join("webservice.json");
    std::fs::write(&settings_path, "original")?;
    let source = config(&static_route(root.path()), "", "");
    std::fs::write(input.path(), &source)?;

    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["migrate", "--force", "--config"])
        .arg(input.path())
        .arg("--dir")
        .arg(destination.path())
        .output()
        .await?;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("routes[0].path_prefix"), "{stderr}");
    assert_eq!(std::fs::read_to_string(input.path())?, source);
    assert_eq!(std::fs::read_to_string(settings_path)?, "original");
    assert_eq!(std::fs::read_dir(destination.path())?.count(), 1);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn migrate_preserves_globals_and_reads_source_relative_ca_from_the_directory() -> Result<()> {
    let source_dir = tempfile::tempdir()?;
    let destination = tempfile::tempdir()?;
    let ca = Ca::new()?;
    ca.write(source_dir.path())?;
    let ca_link = source_dir.path().join("trusted.pem");
    std::os::unix::fs::symlink("ca.pem", &ca_link)?;
    let upstream = Origin::spawn({
        let acceptor = ca.identity("localhost")?.acceptor(b"http/1.1")?;
        move |socket| {
            let acceptor = acceptor.clone();
            async move {
                let stream = acceptor.accept(socket).await?;
                serve_http(stream, |_| async { response("trusted") }).await
            }
        }
    })
    .await?;
    let source_path = source_dir.path().join("legacy.toml");
    let settings_path = destination.path().join("ferrumgate.json");
    let original_settings = br#"{"language":"en"}"#;
    std::fs::write(&settings_path, original_settings)?;
    let source = config(
        &format!(
            "[[routes]]\nhost = \"app.test\"\nupstream = \"https://localhost:{}\"\n",
            upstream.addr.port()
        ),
        "shutdown_timeout_ms = 1250",
        "disabled_modules = [\"portforward\"]\nupstream_ca_file = \"trusted.pem\"",
    );
    std::fs::write(&source_path, &source)?;
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["migrate", "--force", "--config"])
        .arg(&source_path)
        .arg("--dir")
        .arg(destination.path())
        .output()
        .await?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(std::fs::read_to_string(&source_path)?, source);
    let settings: serde_json::Value = serde_json::from_slice(&std::fs::read(settings_path)?)?;
    assert_eq!(
        settings,
        serde_json::json!({
            "disabledModules": ["portforward"],
            "shutdownTimeoutMs": 1250,
            "upstreamCaFile": std::path::absolute(ca_link)?
        })
    );
    let backup = std::fs::read_dir(destination.path())?
        .filter_map(std::result::Result::ok)
        .find(|entry| entry.file_name().to_string_lossy().starts_with("backup-"))
        .expect("migration backup");
    assert_eq!(
        std::fs::read(backup.path().join("ferrumgate.json"))?,
        original_settings
    );
    let gateway = Gateway::spawn_directory(destination).await?;
    let mut client = http_client(connect(gateway.addr).await?).await?;
    let (status, body) = get(&mut client, "app.test", "/").await?;
    assert_eq!((status, body.as_ref()), (200, b"trusted".as_slice()));
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn migrate_keeps_source_relative_tls_files_and_rotation_links() -> Result<()> {
    use std::os::unix::fs::symlink;

    let source_dir = tempfile::tempdir()?;
    let destination = tempfile::tempdir()?;
    let ca = Ca::new()?;
    ca.identity("app.test")?.write(source_dir.path(), "leaf")?;
    symlink("leaf.pem", source_dir.path().join("current.pem"))?;
    symlink("leaf.key", source_dir.path().join("current.key"))?;
    let routes = concat!(
        "[[routes]]\nhost = 'app.test'\n",
        "response = { type = 'text', body = 'secure migration' }\n",
    );
    let source = config(
        &format!("{routes}{}", certificate("app.test", "current")),
        "tls = true",
        "",
    );
    let source_path = source_dir.path().join("legacy.toml");
    std::fs::write(&source_path, &source)?;

    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["migrate", "--config"])
        .arg(&source_path)
        .arg("--dir")
        .arg(destination.path())
        .output()
        .await?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(std::fs::read_to_string(&source_path)?, source);
    let ssl: serde_json::Value =
        serde_json::from_slice(&std::fs::read(destination.path().join("ssl.json"))?)?;
    assert_eq!(
        ssl["certs"][0]["certFile"],
        serde_json::json!(std::path::absolute(source_dir.path().join("current.pem"))?)
    );
    assert_eq!(
        ssl["certs"][0]["keyFile"],
        serde_json::json!(std::path::absolute(source_dir.path().join("current.key"))?)
    );

    let gateway = Gateway::spawn_directory(destination).await?;
    let mut client = http_client(ca.connect(gateway.addr, "app.test", b"http/1.1").await?).await?;
    let (status, body) = get(&mut client, "app.test", "/").await?;
    assert_eq!(
        (status, body.as_ref()),
        (200, b"secure migration".as_slice())
    );
    Ok(())
}

#[tokio::test]
async fn migrate_rejects_missing_or_overlapping_tls_files_before_replacing_target() -> Result<()> {
    let source_dir = tempfile::tempdir()?;
    let destination = tempfile::tempdir()?;
    let source_path = source_dir.path().join("legacy.toml");
    let original_target = destination.path().join("ssl.json");
    std::fs::write(&original_target, b"original settings")?;
    let ca = Ca::new()?;
    ca.identity("app.test")?.write(source_dir.path(), "leaf")?;
    let report_path = source_dir.path().join("leaf.pem");
    let original_cert = std::fs::read(&report_path)?;
    let mut migration = tokio::process::Command::new(env!("CARGO_BIN_EXE_fgate"));
    migration
        .args(["migrate", "--force", "--config"])
        .arg(&source_path)
        .arg("--dir")
        .arg(destination.path())
        .arg("--report")
        .arg(&report_path);
    let routes = concat!(
        "[[routes]]\nhost = 'app.test'\n",
        "response = { type = 'text', body = 'secure migration' }\n",
    );
    for (name, expected) in [
        ("missing", "certificates[0].cert_file"),
        ("leaf", "迁移报告路径"),
    ] {
        let source = config(
            &format!("{routes}{}", certificate("app.test", name)),
            "tls = true",
            "",
        );
        std::fs::write(&source_path, &source)?;
        let output = migration.output().await?;
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{stderr}");
        assert_eq!(std::fs::read_to_string(&source_path)?, source);
        assert_eq!(std::fs::read(&report_path)?, original_cert);
        assert_eq!(std::fs::read(&original_target)?, b"original settings");
        assert_eq!(std::fs::read_dir(destination.path())?.count(), 1);
    }
    Ok(())
}

#[tokio::test]
async fn migrate_invalid_global_settings_leave_forced_destination_untouched() -> Result<()> {
    let source_dir = tempfile::tempdir()?;
    let destination = tempfile::tempdir()?;
    let source_path = source_dir.path().join("legacy.toml");
    std::fs::write(source_dir.path().join("invalid-ca.pem"), "invalid PEM")?;
    let routes = route("app.test", "127.0.0.1:1234".parse()?, "/");
    let settings = destination.path().join("ferrumgate.json");
    let ssl = destination.path().join("ssl.json");
    std::fs::write(&settings, "original settings")?;
    std::fs::write(&ssl, "original ssl")?;
    for (source, expected) in [
        (
            config(&routes, "shutdown_timeout_ms = 0", ""),
            "server.shutdown_timeout_ms",
        ),
        (
            config(&routes, "", "disabled_modules = [\"unknown-fixture\"]"),
            "disabled_modules",
        ),
        (
            config(&routes, "", "upstream_ca_file = \"missing.pem\""),
            "upstream_ca_file",
        ),
        (
            config(&routes, "", "upstream_ca_file = \"invalid-ca.pem\""),
            "upstream_ca_file",
        ),
    ] {
        std::fs::write(&source_path, &source)?;
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_fgate"))
            .args(["migrate", "--force", "--config"])
            .arg(&source_path)
            .arg("--dir")
            .arg(destination.path())
            .output()
            .await?;
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{stderr}");
        assert_eq!(std::fs::read_to_string(&source_path)?, source);
        assert_eq!(std::fs::read_to_string(&settings)?, "original settings");
        assert_eq!(std::fs::read_to_string(&ssl)?, "original ssl");
        assert_eq!(std::fs::read_dir(destination.path())?.count(), 2);
    }
    let source = config(&routes, "", "");
    std::fs::write(&source_path, &source)?;
    for report in [
        &source_path,
        &settings,
        &destination.path().join("webservice.json"),
    ] {
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_fgate"))
            .args(["migrate", "--force", "--config"])
            .arg(&source_path)
            .arg("--dir")
            .arg(destination.path())
            .arg("--report")
            .arg(report)
            .output()
            .await?;
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("迁移报告路径"), "{stderr}");
        assert_eq!(std::fs::read_to_string(&source_path)?, source);
        assert_eq!(std::fs::read_to_string(&settings)?, "original settings");
        assert_eq!(std::fs::read_to_string(&ssl)?, "original ssl");
        assert_eq!(std::fs::read_dir(destination.path())?.count(), 2);
    }
    Ok(())
}

#[tokio::test]
async fn serves_static_indexes_clean_urls_ranges_and_head() -> Result<()> {
    let root = tempfile::tempdir()?;
    std::fs::create_dir(root.path().join("guide"))?;
    std::fs::write(root.path().join("index.html"), "home")?;
    std::fs::write(root.path().join("guide/index.html"), "guide")?;
    std::fs::write(root.path().join("about.html"), "about")?;
    let asset = root.path().join("hello world.txt");
    std::fs::write(&asset, "0123456789")?;
    std::fs::File::open(&asset)?.set_modified(
        std::time::UNIX_EPOCH + std::time::Duration::from_millis(1_700_000_000_750),
    )?;
    std::fs::write(root.path().join("404.html"), "custom missing")?;
    let gateway = Gateway::spawn(&config(&static_route(root.path()), "", "")).await?;
    let mut client = http_client(connect(gateway.addr).await?).await?;
    for (path, expected) in [
        ("/assets", "home"),
        ("/assets/", "home"),
        ("/assets/guide/", "guide"),
        ("/assets/about?source=test", "about"),
    ] {
        let (status, body) = get(&mut client, "app.test", path).await?;
        assert_eq!((status, body.as_ref()), (200, expected.as_bytes()));
    }

    let path = "/assets/hello%20world.txt";
    let head = send(
        &mut client,
        request(Method::HEAD, path, "app.test", full("")),
    )
    .await?;
    assert_eq!(head.status(), 200);
    assert_eq!(head.headers()[CONTENT_LENGTH], "10");
    assert_eq!(head.headers()[CONTENT_TYPE], "text/plain");
    let last_modified = head.headers()[LAST_MODIFIED].clone();
    assert_eq!(last_modified, "Tue, 14 Nov 2023 22:13:20 GMT");
    #[cfg(unix)]
    let etag = head.headers()[ETAG].clone();
    assert!(head.into_body().collect().await?.to_bytes().is_empty());

    let mut wildcard = request(Method::GET, path, "app.test", full(""));
    wildcard.headers_mut().insert(IF_NONE_MATCH, "*".parse()?);
    let reply = send(&mut client, wildcard).await?;
    assert_eq!(reply.status(), 304);
    assert!(reply.into_body().collect().await?.to_bytes().is_empty());

    #[cfg(unix)]
    {
        let strong = etag
            .to_str()?
            .strip_prefix("W/")
            .expect("weak static validator");
        let mut req = request(Method::GET, path, "app.test", full(""));
        req.headers_mut().insert(
            IF_NONE_MATCH,
            format!("\"different,tag\", {strong}").parse()?,
        );
        req.headers_mut().append(IF_NONE_MATCH, ",".parse()?);
        req.headers_mut()
            .insert(IF_MODIFIED_SINCE, "Mon, 13 Nov 2023 22:13:20 GMT".parse()?);
        let reply = send(&mut client, req).await?;
        assert_eq!(reply.status(), 304);
        assert_eq!(reply.headers()[ETAG], etag);
        assert!(reply.into_body().collect().await?.to_bytes().is_empty());

        for values in [
            vec![etag.clone(), "*, \"other\"".parse()?],
            vec![format!("{strong}, *, \"other\"").parse()?],
        ] {
            let mut req = request(Method::GET, path, "app.test", full(""));
            for value in values {
                req.headers_mut().append(IF_NONE_MATCH, value);
            }
            let reply = send(&mut client, req).await?;
            assert_eq!(reply.status(), 200);
            assert_eq!(reply.into_body().collect().await?.to_bytes(), "0123456789");
        }
    }

    let mut stale_range = request(Method::GET, path, "app.test", full(""));
    stale_range.headers_mut().insert(
        "if-unmodified-since",
        "Mon, 13 Nov 2023 22:13:20 GMT".parse()?,
    );
    stale_range
        .headers_mut()
        .insert(IF_NONE_MATCH, "*".parse()?);
    stale_range
        .headers_mut()
        .insert("range", "bytes=0-1,8-9".parse()?);
    let reply = send(&mut client, stale_range).await?;
    assert_eq!(reply.status(), 412);
    assert_eq!(reply.headers()[LAST_MODIFIED], last_modified);
    assert!(!reply.headers().contains_key("content-range"));
    assert!(reply.into_body().collect().await?.to_bytes().is_empty());

    let mut current_range = request(Method::GET, path, "app.test", full(""));
    current_range
        .headers_mut()
        .insert("if-unmodified-since", last_modified.clone());
    current_range
        .headers_mut()
        .insert("range", "bytes=2-5".parse()?);
    let reply = send(&mut client, current_range).await?;
    assert_eq!(reply.status(), 206);
    assert_eq!(reply.into_body().collect().await?.to_bytes(), "2345");

    let mut tagged = request(Method::GET, path, "app.test", full(""));
    tagged.headers_mut().insert(
        "if-unmodified-since",
        "Mon, 13 Nov 2023 22:13:20 GMT".parse()?,
    );
    tagged.headers_mut().insert("if-match", "*".parse()?);
    let reply = send(&mut client, tagged).await?;
    assert_eq!(reply.status(), 200);
    assert_eq!(reply.into_body().collect().await?.to_bytes(), "0123456789");

    let mut stale = request(Method::HEAD, path, "app.test", full(""));
    stale.headers_mut().insert("if-match", "\"other\"".parse()?);
    stale.headers_mut().append("if-match", ",".parse()?);
    stale.headers_mut().insert(IF_NONE_MATCH, "*".parse()?);
    let reply = send(&mut client, stale).await?;
    assert_eq!(reply.status(), 412);
    assert!(reply.into_body().collect().await?.to_bytes().is_empty());

    #[cfg(unix)]
    {
        let mut weak = request(Method::GET, path, "app.test", full(""));
        weak.headers_mut().insert("if-match", etag.clone());
        let reply = send(&mut client, weak).await?;
        assert_eq!(reply.status(), 412);
        assert_eq!(reply.headers()[ETAG], etag);
        assert!(reply.into_body().collect().await?.to_bytes().is_empty());
    }

    for method in [Method::GET, Method::HEAD] {
        let mut req = request(method, path, "app.test", full(""));
        req.headers_mut()
            .insert(IF_MODIFIED_SINCE, last_modified.clone());
        req.headers_mut().insert("range", "bytes=20-".parse()?);
        let reply = send(&mut client, req).await?;
        assert_eq!(reply.status(), 304);
        assert_eq!(reply.headers()[LAST_MODIFIED], last_modified);
        assert!(!reply.headers().contains_key("content-range"));
        assert!(reply.into_body().collect().await?.to_bytes().is_empty());
    }
    for dates in [
        vec!["Mon, 13 Nov 2023 22:13:20 GMT"],
        vec!["invalid date"],
        vec![
            "Tue, 14 Nov 2023 22:13:20 GMT",
            "Tue, 14 Nov 2023 22:13:20 GMT",
        ],
    ] {
        let mut req = request(Method::GET, path, "app.test", full(""));
        for date in dates {
            req.headers_mut().append(IF_MODIFIED_SINCE, date.parse()?);
        }
        let reply = send(&mut client, req).await?;
        assert_eq!(reply.status(), 200);
        assert_eq!(reply.into_body().collect().await?.to_bytes(), "0123456789");
    }
    let mut req = request(Method::GET, path, "app.test", full(""));
    req.headers_mut()
        .insert(IF_MODIFIED_SINCE, last_modified.clone());
    req.headers_mut()
        .insert(IF_NONE_MATCH, "\"other\"".parse()?);
    let reply = send(&mut client, req).await?;
    assert_eq!(reply.status(), 200);
    assert_eq!(reply.into_body().collect().await?.to_bytes(), "0123456789");

    for (range, expected) in [
        ("bytes=2-5", "2345"),
        ("bytes=-2", "89"),
        ("bytes=8-", "89"),
        ("bytes=8-184467440737095516160", "89"),
    ] {
        let mut req = request(Method::GET, path, "app.test", full(""));
        req.headers_mut().insert("range", range.parse()?);
        let reply = send(&mut client, req).await?;
        assert_eq!(reply.status(), 206);
        assert_eq!(reply.headers()[LAST_MODIFIED], last_modified);
        assert_eq!(reply.headers()["accept-ranges"], "bytes");
        let content_range = if expected == "2345" {
            "bytes 2-5/10"
        } else {
            "bytes 8-9/10"
        };
        assert_eq!(reply.headers()["content-range"], content_range);
        assert_eq!(reply.into_body().collect().await?.to_bytes(), expected);
    }
    let mut multiple = request(Method::GET, path, "app.test", full(""));
    multiple
        .headers_mut()
        .insert("range", "Bytes=,8-9, ,0-1,184467440737095516160-,".parse()?);
    let reply = send(&mut client, multiple).await?;
    assert_eq!(reply.status(), 206);
    assert!(!reply.headers().contains_key("content-range"));
    assert_eq!(reply.headers()[LAST_MODIFIED], last_modified);
    let boundary = reply.headers()[CONTENT_TYPE]
        .to_str()?
        .strip_prefix("multipart/byteranges; boundary=")
        .expect("multipart boundary");
    let expected = format!(
        "--{boundary}\r\nContent-Type: text/plain\r\nContent-Range: bytes 8-9/10\r\n\r\n89\r\n--{boundary}\r\nContent-Type: text/plain\r\nContent-Range: bytes 0-1/10\r\n\r\n01\r\n--{boundary}--\r\n"
    );
    assert_eq!(reply.headers()[CONTENT_LENGTH], expected.len().to_string());
    assert_eq!(
        reply.into_body().collect().await?.to_bytes(),
        expected.as_bytes()
    );

    for range in [
        "bytes=0-3,3-5",
        "bytes=0-4,5-9",
        "bytes=0-0,1-1,2-2,3-3,4-4,5-5,6-6,7-7,8-8",
    ] {
        let mut req = request(Method::GET, path, "app.test", full(""));
        req.headers_mut().insert("range", range.parse()?);
        let reply = send(&mut client, req).await?;
        assert_eq!(reply.status(), 200);
        assert_eq!(reply.into_body().collect().await?.to_bytes(), "0123456789");
    }
    let mut out_of_range = request(Method::GET, path, "app.test", full(""));
    out_of_range
        .headers_mut()
        .insert("range", "bytes=20-,30-".parse()?);
    let reply = send(&mut client, out_of_range).await?;
    assert_eq!(reply.status(), 416);
    assert_eq!(reply.headers()["content-range"], "bytes */10");
    reply.into_body().collect().await?;

    let mut missing = request(Method::GET, "/assets/missing", "app.test", full(""));
    missing
        .headers_mut()
        .insert(IF_MODIFIED_SINCE, "Fri, 06 Nov 2099 00:00:00 GMT".parse()?);
    let reply = send(&mut client, missing).await?;
    assert_eq!(reply.status(), 404);
    assert!(!reply.headers().contains_key(LAST_MODIFIED));
    assert!(!reply.headers().contains_key(ETAG));
    assert_eq!(
        reply.into_body().collect().await?.to_bytes(),
        "custom missing"
    );
    let post = send(
        &mut client,
        request(Method::POST, path, "app.test", full("")),
    )
    .await?;
    assert_eq!(post.status(), 405);
    assert_eq!(post.headers()["allow"], "GET, HEAD");

    #[cfg(unix)]
    {
        // A replacement can preserve length and the modification date.
        let replacement = root.path().join("replacement");
        std::fs::write(&replacement, "abcdefghij")?;
        std::fs::File::open(&replacement)?.set_modified(std::fs::metadata(&asset)?.modified()?)?;
        std::fs::rename(replacement, &asset)?;
        let mut req = request(Method::GET, path, "app.test", full(""));
        req.headers_mut().insert(IF_NONE_MATCH, etag.clone());
        let reply = send(&mut client, req).await?;
        assert_eq!(reply.status(), 200);
        assert_ne!(reply.headers()[ETAG], etag);
        assert_eq!(reply.headers()[LAST_MODIFIED], last_modified);
        assert_eq!(reply.into_body().collect().await?.to_bytes(), "abcdefghij");
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn confines_static_files_to_the_published_root() -> Result<()> {
    let root = tempfile::tempdir()?;
    let private = tempfile::tempdir()?;
    std::fs::write(private.path().join("private.txt"), "private path")?;
    std::os::unix::fs::symlink(
        private.path().join("private.txt"),
        root.path().join("outside.txt"),
    )?;
    std::fs::write(root.path().join("404.html"), "missing")?;
    assert!(!Gateway::check(root.path(), &config(&static_route(root.path()), "", "")).await?);

    let private_cfg = tempfile::tempdir()?;
    let ca = Ca::new()?;
    ca.identity("app.test")?.write(private.path(), "private")?;
    let certificate = format!(
        "[[certificates]]\nhost = 'app.test'\ncert_file = '{}'\nkey_file = '{}'\n",
        private.path().join("private.pem").display(),
        private.path().join("private.key").display()
    );
    assert!(
        !Gateway::check(
            private_cfg.path(),
            &config(
                &(static_route(private.path()) + &certificate),
                "tls = true",
                ""
            )
        )
        .await?
    );

    let gateway = Gateway::spawn(&config(&static_route(root.path()), "", "")).await?;
    let mut client = http_client(connect(gateway.addr).await?).await?;
    let (status, body) = get(&mut client, "app.test", "/assets/outside.txt").await?;
    assert_eq!((status, body.as_ref()), (404, b"missing".as_slice()));
    assert_eq!(
        get(&mut client, "app.test", "/assets/%2Fmissing").await?.0,
        400
    );
    Ok(())
}

#[tokio::test]
async fn chooses_exact_hosts_then_the_longest_wildcard_then_fallback() -> Result<()> {
    let mut routes = String::new();
    for (pattern, label) in [
        ("*", "fallback"),
        ("*.example.test", "suffix"),
        ("api-*.example.test", "specific"),
        ("store.*.example.test", "middle"),
        ("tools.*", "leading"),
        ("api-fixed.example.test", "exact"),
    ] {
        routes.push_str(&format!("\n[[routes]]\nhost = \"{pattern}\"\n[routes.response]\ntype = \"text\"\nbody = \"{label}\"\n"));
    }
    let gateway = Gateway::spawn(&config(&routes, "", "")).await?;
    let mut client = http_client(connect(gateway.addr).await?).await?;
    for (host, expected) in [
        ("api-fixed.example.test", "exact"),
        ("API-preview.example.test.", "specific"),
        ("api.a.example.test", "suffix"),
        ("store.one.example.test", "middle"),
        ("store.one.two.example.test", "suffix"),
        ("tools.home.lan", "leading"),
        ("example.test", "fallback"),
        ("other.test", "fallback"),
    ] {
        assert_eq!(get(&mut client, host, "/").await?.1, expected, "{host}");
    }
    Ok(())
}
