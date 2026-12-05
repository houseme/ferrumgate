use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result};
use futures_util::{StreamExt, stream};
use http_body_util::{BodyExt, StreamBody};
use hyper::{
    Method, Response, StatusCode,
    body::{Bytes, Frame},
};
use serde_json::json;
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    net::TcpSocket,
    time::{sleep, timeout},
};

use super::common::*;

#[tokio::test]
async fn listener_http1_write_idle_closes_only_the_stalled_transport() -> Result<()> {
    const FILE_BYTES: u64 = 8 * 1024 * 1024;
    let directory = tempfile::tempdir()?;
    let files = tempfile::tempdir()?;
    std::fs::File::create(files.path().join("body.bin"))?.set_len(FILE_BYTES)?;
    let slow = Origin::spawn(|socket| {
        serve_http(socket, |_| async {
            // The gateway is waiting on upstream data for longer than the
            // write-idle limit, with nothing queued for the client socket.
            sleep(Duration::from_millis(1_250)).await;
            Response::new(full("slow origin"))
        })
    })
    .await?;
    let config = json!({
        "settings": {"enable": true},
        "listeners": [{
            "key": "edge", "enable": true, "listenIp": "127.0.0.1", "port": 0,
            "clientIdleWriteSecs": 1,
            "sites": [
                {"domains": ["static.test"], "siteType": "static", "root": files.path()},
                {"domains": ["proxy.test"], "siteType": "proxy", "targets": [format!("http://{}", slow.addr)]}
            ]
        }]
    });
    std::fs::write(
        directory.path().join("webservice.json"),
        serde_json::to_vec(&config)?,
    )?;
    let gateway = Gateway::spawn_directory(directory).await?;
    let mut healthy = http_client(connect(gateway.addr).await?).await?;
    let (status, bytes) = get(&mut healthy, "proxy.test", "/").await?;
    assert_eq!(status, 200);
    assert_eq!(bytes, "slow origin");

    let socket = TcpSocket::new_v4()?;
    socket.set_recv_buffer_size(4 * 1024)?;
    let mut blocked = BufReader::new(timeout(DEADLINE, socket.connect(gateway.addr)).await??);
    blocked
        .write_all(b"GET /body.bin HTTP/1.1\r\nHost: static.test\r\n\r\n")
        .await?;
    let headers = timeout(DEADLINE, async {
        let mut headers = String::new();
        loop {
            let mut line = String::new();
            let bytes = blocked.read_line(&mut line).await?;
            if bytes == 0 || line == "\r\n" {
                return Ok::<_, std::io::Error>(headers);
            }
            headers.push_str(&line);
        }
    })
    .await??;
    assert!(headers.starts_with("HTTP/1.1 200 "), "{headers:?}");
    assert!(
        headers.contains(&format!("content-length: {FILE_BYTES}")),
        "{headers:?}"
    );
    // Leave the small receive window full until the gateway aborts the write.
    sleep(Duration::from_millis(1_500)).await;
    let mut received = Vec::new();
    let outcome = timeout(DEADLINE, blocked.read_to_end(&mut received)).await?;
    if let Err(error) = outcome {
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    }
    assert!((received.len() as u64) < FILE_BYTES);

    // Other connections and idle keep-alives retain their own lifetimes.
    let (status, bytes) = get(&mut healthy, "proxy.test", "/").await?;
    assert_eq!(status, 200);
    assert_eq!(bytes, "slow origin");
    Ok(())
}

#[tokio::test]
async fn directory_proxy_upload_idle_times_out_streams_and_replay_buffers() -> Result<()> {
    let completed = Arc::new(AtomicUsize::new(0));
    let origin = Origin::spawn({
        let completed = completed.clone();
        move |socket| {
            let completed = completed.clone();
            serve_http(socket, move |request| {
                let completed = completed.clone();
                async move {
                    match request.into_body().collect().await {
                        Ok(body) => {
                            completed.fetch_add(1, Ordering::Relaxed);
                            Response::new(full(body.to_bytes()))
                        }
                        Err(_) => Response::builder()
                            .status(StatusCode::BAD_REQUEST)
                            .body(full(""))
                            .unwrap(),
                    }
                }
            })
        }
    })
    .await?;
    let backup = Origin::http("fallback").await?;
    let directory = tempfile::tempdir()?;
    let upstream = format!("http://{}", origin.addr);
    std::fs::write(
        directory.path().join("webservice.json"),
        serde_json::to_vec(&json!({
            "settings":{"enable":true},
            "listeners":[{"enable":true, "listenIp":"127.0.0.1", "port":0, "sites":[
                {"domains":["stream.test"], "siteType":"proxy", "targets":[upstream],
                 "clientIdleReadSecs":1},
                {"domains":["replay.test"], "siteType":"proxy",
                 "targets":[upstream, format!("http://{}", backup.addr)], "clientIdleReadSecs":1}
            ]}]
        }))?,
    )?;
    let gateway = Gateway::spawn_directory(directory).await?;
    let addr = gateway.addr;
    let stalled = |head: &'static [u8]| async move {
        let mut client = connect(addr).await?;
        client.write_all(head).await?;
        let mut wire = String::new();
        timeout(DEADLINE, client.read_to_string(&mut wire)).await??;
        assert!(wire.starts_with("HTTP/1.1 408 "), "{wire:?}");
        assert!(wire.contains("connection: close\r\n"), "{wire:?}");
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(
        stalled(
            b"POST / HTTP/1.1\r\nHost: stream.test\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n"
                .as_slice()
        ),
        stalled(b"POST / HTTP/1.1\r\nHost: replay.test\r\nContent-Length: 4\r\n\r\na".as_slice()),
    )?;
    assert_eq!(completed.load(Ordering::Relaxed), 0);

    // Progress resets the read timer. The total upload outlives the
    // configured idle limit, but each individual gap remains shorter.
    let mut client = connect(gateway.addr).await?;
    client.write_all(b"POST / HTTP/1.1\r\nHost: stream.test\r\nContent-Length: 3\r\nConnection: close\r\n\r\na").await?;
    for byte in *b"bc" {
        sleep(Duration::from_millis(600)).await;
        client.write_all(&[byte]).await?;
    }
    let mut response = String::new();
    timeout(DEADLINE, client.read_to_string(&mut response)).await??;
    assert!(response.starts_with("HTTP/1.1 200 "), "{response:?}");
    assert!(response.ends_with("\r\n\r\nabc"), "{response:?}");
    assert_eq!(completed.load(Ordering::Relaxed), 1);
    Ok(())
}

#[tokio::test]
async fn directory_proxy_upstream_body_idle_applies_to_only_the_configured_site() -> Result<()> {
    let origin = Origin::spawn(|socket| {
        serve_http(socket, |request| async move {
            let (count, delay) = if request.uri().path() == "/paced" {
                (4, Duration::from_millis(400))
            } else {
                (2, Duration::from_millis(1_600))
            };
            let frames = stream::iter(0..count).then(move |index| async move {
                if index > 0 {
                    sleep(delay).await;
                }
                Ok(Frame::data(Bytes::from_static(b"x")))
            });
            Response::builder()
                .header("content-length", count)
                .body(StreamBody::new(frames).boxed_unsync())
                .expect("fixture response")
        })
    })
    .await?;
    let directory = tempfile::tempdir()?;
    let upstream = format!("http://{}", origin.addr);
    std::fs::write(
        directory.path().join("webservice.json"),
        serde_json::to_vec(&json!({
            "settings":{"enable":true},
            "listeners":[{"enable":true, "listenIp":"127.0.0.1", "port":0, "sites":[
                {"domains":["bounded.test"], "siteType":"proxy", "targets":[upstream],
                 "upstreamIdleReadSecs":1},
                {"domains":["default.test"], "siteType":"proxy", "targets":[upstream]}
            ]}]
        }))?,
    )?;
    let gateway = Gateway::spawn_directory(directory).await?;
    let mut client = http_client(connect(gateway.addr).await?).await?;
    let reply = send(
        &mut client,
        request(Method::GET, "/", "bounded.test", full("")),
    )
    .await?;
    assert_eq!(reply.status(), StatusCode::OK);
    let mut body = reply.into_body();
    let prefix = timeout(DEADLINE, body.frame())
        .await?
        .context("upstream prefix")??
        .into_data()
        .expect("prefix data");
    assert_eq!(prefix, "x");
    assert!(
        timeout(DEADLINE, body.frame())
            .await?
            .context("framing error after an upstream stall")?
            .is_err()
    );

    let mut client = http_client(connect(gateway.addr).await?).await?;
    // Progress resets the idle timer even when the total body transfer takes longer.
    assert_eq!(
        get(&mut client, "bounded.test", "/paced").await?,
        (200, Bytes::from_static(b"xxxx"))
    );
    // A sibling site uses the original unbounded streaming behavior.
    assert_eq!(
        get(&mut client, "default.test", "/").await?,
        (200, Bytes::from_static(b"xx"))
    );
    Ok(())
}
