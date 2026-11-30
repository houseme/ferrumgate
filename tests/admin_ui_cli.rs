#![cfg(unix)]

use std::{net::SocketAddr, path::Path, process::Stdio, time::Duration};

use anyhow::{Context, Result};
use http_body_util::{BodyExt, Empty};
use hyper::{Method, Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader},
    net::{TcpStream, UnixStream},
    process::Command,
    time::timeout,
};

const WAIT: Duration = Duration::from_secs(10);
const INDEX: &str = "<html><head><link rel=\"stylesheet\" href=\"./assets/styles/theme/dark/main.css\"></head><body>local fixture</body></html>";
const CSS_GZIP: &[u8] = &[
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x4b, 0xca, 0x4f, 0xa9, 0xac, 0xae,
    0x05, 0x00, 0x59, 0x71, 0x87, 0xe2, 0x06, 0x00, 0x00, 0x00,
];

fn command(config: &Path, ui: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fgate"));
    command
        .args(["run", "-c"])
        .arg(config)
        .arg("--admin-ui-dir")
        .arg(ui)
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_DEMO")
        .env("FERRUMGATE_INITIAL_PASSWORD", "Fixture-ui-test$123")
        .env("FERRUMGATE_LOG_LEVEL", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

async fn request<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
) -> Result<(StatusCode, hyper::HeaderMap, Bytes)> {
    let (mut sender, driver) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(driver);
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "localhost");
    for &(name, value) in headers {
        request = request.header(name, value);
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
}

#[tokio::test]
async fn check_validates_management_assets_without_writing_configuration() -> Result<()> {
    let config = tempfile::tempdir()?;
    let ui = tempfile::tempdir()?;
    let assets = ui.path().join("assets/styles/theme/dark");
    std::fs::create_dir_all(&assets)?;
    std::fs::write(ui.path().join("index.html"), INDEX)?;
    std::fs::write(assets.join("main.css"), "body{}")?;
    std::fs::write(assets.join("main.css.gz"), CSS_GZIP)?;
    let check = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_fgate"));
        command
            .args(["check", "--dir"])
            .arg(config.path())
            .arg("--admin-ui-dir")
            .arg(ui.path())
            .args(["--gateway-prefix", "/app/admin"])
            .kill_on_drop(true);
        command
    };
    let output = timeout(WAIT, check().output()).await??;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    std::fs::write(assets.join("main.css"), "html{}")?;
    let output = timeout(WAIT, check().output()).await??;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("validate management UI assets"), "{stderr}");
    assert!(
        stderr.contains("management gzip companion does not match asset"),
        "{stderr}"
    );
    assert!(std::fs::read_dir(config.path())?.next().is_none());
    assert_eq!(std::fs::read(assets.join("main.css.gz"))?, CSS_GZIP);
    Ok(())
}

#[tokio::test]
async fn ui_directory_mount_keeps_tcp_and_gateway_prefixes_distinct() -> Result<()> {
    let config = tempfile::tempdir()?;
    let ui = tempfile::tempdir()?;
    let socket_dir = tempfile::tempdir()?;
    let socket = socket_dir.path().join("test.sock");
    std::fs::write(ui.path().join("index.html"), INDEX)?;
    std::fs::create_dir_all(ui.path().join("assets/styles/theme/dark"))?;
    let css = ui.path().join("assets/styles/theme/dark/main.css");
    let gzip = ui.path().join("assets/styles/theme/dark/main.css.gz");
    std::fs::write(&css, "body{}")?;
    std::fs::write(&gzip, CSS_GZIP)?;
    std::fs::write(ui.path().join("assets/app.wasm"), b"\0asm\x01\0\0\0")?;
    let mut child = command(config.path(), ui.path())
        .arg("--gateway-socket")
        .arg(&socket)
        .args(["--gateway-prefix", "/ui"])
        .spawn()?;
    let stderr = child.stderr.take().context("management startup log")?;
    let mut lines = BufReader::new(stderr).lines();
    let admin: SocketAddr = timeout(WAIT, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("management ready") {
                let listen = line
                    .split_whitespace()
                    .find_map(|field| field.strip_prefix("listen="))
                    .context("management address")?;
                return Ok::<_, anyhow::Error>(listen.parse()?);
            }
        }
        anyhow::bail!("management listener never became ready");
    })
    .await??;

    let (status, headers, index) =
        request(TcpStream::connect(admin).await?, Method::GET, "/", &[]).await?;
    assert_eq!(status, StatusCode::OK);
    let direct_etag = headers[header::ETAG].to_str()?;
    let index = std::str::from_utf8(&index)?;
    assert!(index.contains("<base href=\"/\">"));
    assert!(index.contains("name=\"gately-base\" content=\"\""));

    let (status, headers, via_gateway) = request(
        UnixStream::connect(&socket).await?,
        Method::GET,
        "/ui/",
        &[],
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let gateway_etag = headers[header::ETAG].to_str()?;
    assert_ne!(gateway_etag, direct_etag);
    let expected_length = via_gateway.len();
    let via_gateway = std::str::from_utf8(&via_gateway)?;
    assert!(via_gateway.contains("<base href=\"/ui/\">"));
    assert!(via_gateway.contains("name=\"gately-base\" content=\"/ui\""));
    assert_eq!(via_gateway.matches("name=\"gately-base\"").count(), 1);
    assert_eq!(headers[header::CONTENT_LENGTH], expected_length.to_string());
    assert!(
        headers[header::CONTENT_SECURITY_POLICY]
            .to_str()?
            .contains("script-src 'self' 'wasm-unsafe-eval'")
    );

    let (status, headers, body) = request(
        UnixStream::connect(&socket).await?,
        Method::HEAD,
        "/ui/",
        &[],
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_LENGTH], expected_length.to_string());
    assert!(body.is_empty());

    let (status, headers, body) = request(
        UnixStream::connect(&socket).await?,
        Method::HEAD,
        "/ui/",
        &[("if-none-match", gateway_etag)],
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_MODIFIED);
    assert_eq!(headers[header::ETAG], gateway_etag);
    assert_eq!(headers[header::CACHE_CONTROL], "no-cache");
    assert_eq!(headers[header::CONTENT_LENGTH], expected_length.to_string());
    assert!(body.is_empty());

    std::fs::remove_file(css)?;
    std::fs::remove_file(gzip)?;
    let (status, headers, body) = request(
        UnixStream::connect(&socket).await?,
        Method::GET,
        "/ui/assets/styles/theme/dark/main.css",
        &[],
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "text/css; charset=utf-8");
    assert_eq!(headers[header::VARY], "Accept-Encoding");
    assert!(!headers.contains_key(header::CONTENT_ENCODING));
    assert_eq!(body.as_ref(), b"body{}");
    let identity_etag = headers[header::ETAG].to_str()?;

    for (method, expected) in [(Method::GET, CSS_GZIP), (Method::HEAD, &[][..])] {
        let (status, headers, body) = request(
            UnixStream::connect(&socket).await?,
            method.clone(),
            "/ui/assets/styles/theme/dark/main.css",
            &[
                ("accept-encoding", "gzip"),
                ("if-none-match", identity_etag),
            ],
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::CONTENT_ENCODING], "gzip");
        assert_eq!(headers[header::CONTENT_LENGTH], CSS_GZIP.len().to_string());
        assert_eq!(body.as_ref(), expected);
        let gzip_etag = headers[header::ETAG].to_str()?;
        assert_ne!(gzip_etag, identity_etag);
        let weak_list = format!("\"different,opaque\", W/{gzip_etag}");
        let (status, headers, body) = request(
            UnixStream::connect(&socket).await?,
            method.clone(),
            "/ui/assets/styles/theme/dark/main.css",
            &[("accept-encoding", "gzip"), ("if-none-match", &weak_list)],
        )
        .await?;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert_eq!(headers[header::ETAG], gzip_etag);
        assert_eq!(headers[header::VARY], "Accept-Encoding");
        assert_eq!(headers[header::CACHE_CONTROL], "no-cache");
        if method == Method::HEAD {
            assert_eq!(headers[header::CONTENT_LENGTH], CSS_GZIP.len().to_string());
        } else {
            assert!(!headers.contains_key(header::CONTENT_LENGTH));
        }
        assert!(body.is_empty());
    }

    let (status, headers, body) = request(
        TcpStream::connect(admin).await?,
        Method::GET,
        "/assets/styles/theme/dark/main.css",
        &[
            ("accept-encoding", "gzip"),
            ("range", "bytes=0-3"),
            ("if-range", identity_etag),
        ],
    )
    .await?;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(headers[header::CONTENT_RANGE], "bytes 0-3/6");
    assert_eq!(headers[header::ETAG], identity_etag);
    assert!(!headers.contains_key(header::CONTENT_ENCODING));
    assert_eq!(body.as_ref(), b"body");

    let weak_if_range = format!("W/{identity_etag}");
    let (status, headers, body) = request(
        TcpStream::connect(admin).await?,
        Method::GET,
        "/assets/styles/theme/dark/main.css",
        &[("range", "bytes=0-3"), ("if-range", &weak_if_range)],
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key(header::CONTENT_RANGE));
    assert_eq!(body.as_ref(), b"body{}");

    let (status, headers, body) = request(
        TcpStream::connect(admin).await?,
        Method::GET,
        "/assets/styles/theme/dark/main.css",
        &[("range", "bytes=0-3"), ("if-none-match", "*")],
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_MODIFIED);
    assert!(!headers.contains_key(header::CONTENT_RANGE));
    assert!(!headers.contains_key(header::CONTENT_LENGTH));
    assert!(body.is_empty());

    let (status, _, _) = request(
        TcpStream::connect(admin).await?,
        Method::GET,
        "/assets/styles/theme/dark/main.css.gz",
        &[],
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = request(
        TcpStream::connect(admin).await?,
        Method::GET,
        "/api/status",
        &[],
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    child.kill().await?;
    Ok(())
}

#[tokio::test]
async fn ui_directory_rejects_invalid_gzip_companions() -> Result<()> {
    let config = tempfile::tempdir()?;
    let ui = tempfile::tempdir()?;
    std::fs::write(ui.path().join("index.html"), INDEX)?;
    let css = ui.path().join("main.css");
    let gzip = ui.path().join("main.css.gz");
    let mut trailing = CSS_GZIP.to_vec();
    trailing.push(0);
    for (identity, companion, error) in [
        (None, CSS_GZIP, "requires an identity asset"),
        (Some("html{}"), CSS_GZIP, "does not match asset"),
        (
            Some("body{}"),
            &CSS_GZIP[..15],
            "invalid management gzip companion",
        ),
        (Some("body{}"), trailing.as_slice(), "has extra data"),
    ] {
        if let Some(identity) = identity {
            std::fs::write(&css, identity)?;
        }
        std::fs::write(&gzip, companion)?;
        let output = timeout(WAIT, command(config.path(), ui.path()).output()).await??;
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(error), "{stderr}");
    }

    std::fs::remove_file(&gzip)?;
    std::os::unix::fs::symlink(&css, &gzip)?;
    let output = timeout(WAIT, command(config.path(), ui.path()).output()).await??;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("must be regular files with one link"),
        "{stderr}"
    );
    Ok(())
}

#[tokio::test]
async fn ui_directory_rejects_protected_overlap_and_asset_links() -> Result<()> {
    let config = tempfile::tempdir()?;
    let ui = tempfile::tempdir()?;
    let symlinks = tempfile::tempdir()?;
    let linked_ui = symlinks.path().join("linked-ui");
    std::os::unix::fs::symlink(ui.path(), &linked_ui)?;
    let linked_ui = linked_ui.join("");
    std::fs::write(ui.path().join("index.html"), INDEX)?;
    std::os::unix::fs::symlink(
        config.path().join("account.json"),
        ui.path().join("linked.js"),
    )?;
    for (path, expected) in [
        (config.path(), "overlaps the data configuration"),
        (ui.path(), "must be regular files with one link"),
        (linked_ui.as_path(), "must be a real directory"),
    ] {
        let output = timeout(WAIT, command(config.path(), path).output()).await??;
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("load management UI assets"), "{stderr}");
        assert!(stderr.contains(expected), "{stderr}");
    }
    Ok(())
}

#[tokio::test]
async fn ui_directory_bounds_nested_assets_and_rejects_directory_links() -> Result<()> {
    let config = tempfile::tempdir()?;
    let ui = tempfile::tempdir()?;
    std::fs::write(ui.path().join("index.html"), INDEX)?;
    let assets = ui.path().join("assets");
    std::fs::create_dir_all(assets.join("themes"))?;
    let link = assets.join("themes/linked.js");
    std::os::unix::fs::symlink(config.path(), &link)?;
    let output = timeout(WAIT, command(config.path(), ui.path()).output()).await??;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("must be regular files with one link"),
        "{stderr}"
    );
    std::fs::remove_file(link)?;

    std::fs::create_dir_all(assets.join("themes/dark/v1/icons"))?;
    let output = timeout(WAIT, command(config.path(), ui.path()).output()).await??;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("directory nesting limit exceeded"),
        "{stderr}"
    );
    std::fs::remove_dir_all(assets.join("themes"))?;

    for index in 0..128 {
        std::fs::create_dir(assets.join(format!("theme-{index}")))?;
    }
    let output = timeout(WAIT, command(config.path(), ui.path()).output()).await??;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("too many management asset directories"),
        "{stderr}"
    );
    Ok(())
}
