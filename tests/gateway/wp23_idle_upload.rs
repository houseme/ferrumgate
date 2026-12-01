use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use anyhow::Result;
use http_body_util::BodyExt;
use hyper::{Response, StatusCode};
use serde_json::json;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    time::{sleep, timeout},
};

use super::common::*;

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
    for byte in [b'b', b'c'] {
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
