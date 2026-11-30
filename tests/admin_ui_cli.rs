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
const INDEX: &str = "<html><head><link rel=\"stylesheet\" href=\"./assets/main.css\"></head><body>local fixture</body></html>";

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
) -> Result<(StatusCode, hyper::HeaderMap, Bytes)> {
    let (mut sender, driver) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(driver);
    let response = sender
        .send_request(
            Request::builder()
                .method(method)
                .uri(path)
                .header(header::HOST, "localhost")
                .body(Empty::<Bytes>::new())?,
        )
        .await?;
    let (parts, body) = response.into_parts();
    Ok((
        parts.status,
        parts.headers,
        body.collect().await?.to_bytes(),
    ))
}

#[tokio::test]
async fn ui_directory_mount_keeps_tcp_and_gateway_prefixes_distinct() -> Result<()> {
    let config = tempfile::tempdir()?;
    let ui = tempfile::tempdir()?;
    let socket_dir = tempfile::tempdir()?;
    let socket = socket_dir.path().join("test.sock");
    std::fs::write(ui.path().join("index.html"), INDEX)?;
    std::fs::create_dir(ui.path().join("assets"))?;
    let css = ui.path().join("assets/main.css");
    std::fs::write(&css, "body{}")?;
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

    let (status, _, index) = request(TcpStream::connect(admin).await?, Method::GET, "/").await?;
    assert_eq!(status, StatusCode::OK);
    let index = std::str::from_utf8(&index)?;
    assert!(index.contains("<base href=\"/\">"));
    assert!(index.contains("name=\"gately-base\" content=\"\""));

    let (status, headers, via_gateway) =
        request(UnixStream::connect(&socket).await?, Method::GET, "/ui/").await?;
    assert_eq!(status, StatusCode::OK);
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

    let (status, headers, body) =
        request(UnixStream::connect(&socket).await?, Method::HEAD, "/ui/").await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_LENGTH], expected_length.to_string());
    assert!(body.is_empty());

    std::fs::remove_file(css)?;
    let (status, headers, body) = request(
        UnixStream::connect(&socket).await?,
        Method::GET,
        "/ui/assets/main.css",
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "text/css; charset=utf-8");
    assert_eq!(body.as_ref(), b"body{}");

    let (status, _, _) =
        request(TcpStream::connect(admin).await?, Method::GET, "/api/status").await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    child.kill().await?;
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
