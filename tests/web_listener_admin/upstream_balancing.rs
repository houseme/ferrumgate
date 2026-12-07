use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use futures_util::{StreamExt, stream};
use http_body_util::StreamBody;
use hyper::{Response, body::Frame};
use tokio::sync::Notify;

use super::*;

const SITE: &str = "/api/webservice/listeners/edge/sites/primary/upstream-balancing";
const SIBLING: &str = "/api/webservice/listeners/edge/sites/sibling/upstream-balancing";

#[tokio::test]
async fn upstream_backup_serves_first_dial_failure() -> Result<()> {
    let primary = common::Origin::http("primary").await?;
    let backup_hits = Arc::new(AtomicUsize::new(0));
    let backup = common::Origin::spawn({
        let backup_hits = Arc::clone(&backup_hits);
        move |stream| {
            let backup_hits = Arc::clone(&backup_hits);
            common::serve_http(stream, move |request| {
                backup_hits.fetch_add(1, Ordering::Relaxed);
                async {
                    assert_eq!(request.method(), Method::POST);
                    let body = request.into_body().collect().await.expect("backup upload");
                    hyper::Response::new(full(body.to_bytes()))
                }
            })
        }
    })
    .await?;
    let closed_port = std::net::TcpListener::bind("127.0.0.1:0")?;
    let closed = closed_port.local_addr()?;
    let port = free_tcp_ports(1)?[0];
    let web_address = ([127, 0, 0, 1], port).into();
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save(
        "webservice",
        &json!({"settings":{"enable":true},"listeners":[{
            "key":"edge","enable":true,"listenIp":"127.0.0.1","port":port,"sites":[
                {"key":"failover","domains":["failover.test"],"siteType":"proxy","targets":[
                    closed.to_string(), format!("http://{} backup", backup.addr)
                ]},
                {"key":"primary","domains":["primary.test"],"siteType":"proxy","targets":[
                    closed.to_string(), format!("http://{} backup", backup.addr), primary.addr.to_string()
                ]}
            ]
        }]}),
    )?;
    let (_child, _logs, _) = start(directory.path()).await.context("start gateway")?;
    let mut web = http_client(connect(web_address).await?).await?;
    // Release the reserved port immediately before sending the failed dial.
    drop(closed_port);

    let (status, body) = get(&mut web, "primary.test", "/")
        .await
        .context("try the healthy primary before the standby")?;
    assert_eq!(status, 200);
    assert_eq!(body, "primary");
    assert_eq!(backup_hits.load(Ordering::Relaxed), 0);

    let upload = Bytes::from_static(b"bounded upload");
    let response = send(
        &mut web,
        request(Method::POST, "/", "failover.test", full(upload.clone())),
    )
    .await
    .context("send the bounded upload through standby")?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = timeout(DEADLINE, response.into_body().collect()).await??;
    assert_eq!(body.to_bytes(), upload);
    assert_eq!(backup_hits.load(Ordering::Relaxed), 1);
    Ok(())
}

#[tokio::test]
async fn least_conn_counts_streams_until_completion_or_disconnect() -> Result<()> {
    const HOST: &str = "least-conn.test";
    let release = Arc::new(Notify::new());
    let primary = common::Origin::spawn({
        let release = Arc::clone(&release);
        move |stream| {
            let release = Arc::clone(&release);
            common::serve_http(stream, move |request| {
                let release = Arc::clone(&release);
                async move {
                    if request.uri().path() != "/held" {
                        return common::response("primary");
                    }
                    let frames = stream::once(async { Ok(Frame::data(Bytes::from_static(b"a"))) })
                        .chain(stream::once(async move {
                            release.notified().await;
                            Ok(Frame::data(Bytes::from_static(b"b")))
                        }));
                    Response::builder()
                        .header("content-length", "2")
                        .body(StreamBody::new(frames).boxed_unsync())
                        .expect("fixture streaming response")
                }
            })
        }
    })
    .await?;
    let secondary = common::Origin::http("secondary").await?;
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let port = free_tcp_ports(1)?[0];
    let address = ([127, 0, 0, 1], port).into();
    store.save(
        "webservice",
        &json!({"settings":{"enable":true},"listeners":[{
            "key":"edge","enable":true,"listenIp":"127.0.0.1","port":port,"sites":[{
                "key":"least-conn","domains":[HOST],"siteType":"proxy","lbPolicy":"least_conn",
                "targets":[primary.addr.to_string(),secondary.addr.to_string()]
            }]
        }]}),
    )?;
    let (_child, _logs, _) = start(directory.path()).await?;
    let mut probe = http_client(connect(address).await?).await?;

    for complete in [true, false] {
        let mut held = http_client(connect(address).await?).await?;
        let response = send(&mut held, request(Method::GET, "/held", HOST, full(""))).await?;
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        let first = timeout(DEADLINE, body.frame())
            .await?
            .context("the primary response should still be streaming")??;
        assert_eq!(first.into_data().expect("first data frame"), "a");
        assert_eq!(
            get(&mut probe, HOST, "/").await?,
            (200, Bytes::from_static(b"secondary")),
            "the first backend stays occupied after sending response headers"
        );

        if complete {
            release.notify_one();
            let end = timeout(DEADLINE, body.collect()).await??;
            assert_eq!(end.to_bytes(), "b");
            assert_eq!(
                get(&mut probe, HOST, "/").await?,
                (200, Bytes::from_static(b"primary"))
            );
        } else {
            drop(body);
            drop(held);
            timeout(DEADLINE, async {
                loop {
                    if get(&mut probe, HOST, "/").await? == (200, Bytes::from_static(b"primary")) {
                        return Ok::<_, anyhow::Error>(());
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .context("the disconnected stream should release its backend")??;
        }
    }
    Ok(())
}

async fn distribution(address: SocketAddr) -> Result<BTreeMap<Bytes, usize>> {
    let mut web = http_client(connect(address).await?).await?;
    let mut counts = BTreeMap::new();
    for _ in 0..4 {
        let (status, body) = get(&mut web, "balance.test", "/").await?;
        assert_eq!(status, 200);
        *counts.entry(body).or_default() += 1;
    }
    Ok(counts)
}

#[tokio::test]
async fn upstream_balancing_preserves_addresses_and_applies_only_after_reload() -> Result<()> {
    let a = common::Origin::spawn(|stream| {
        common::serve_http(stream, |_| async { common::response("first") })
    })
    .await?;
    let b = common::Origin::spawn(|stream| {
        common::serve_http(stream, |_| async { common::response("second") })
    })
    .await?;
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let read = token(&tokens, "read")?;
    let write = token(&tokens, "write")?;
    drop(tokens);
    let port = free_tcp_ports(1)?[0];
    let web_address = ([127, 0, 0, 1], port).into();
    let config = json!({"settings":{"enable":true},"listeners":[{
        "key":"edge","enable":true,"listenIp":"127.0.0.1","port":port,"sites":[
            {"key":"primary","domains":["balance.test"],"siteType":"proxy","targets":[
                format!("http://fixture:local-only@{}/", a.addr), b.addr.to_string()
            ]},
            {"key":"sibling","domains":["sibling.test"],"siteType":"proxy","targets":[
                format!("http://{}", b.addr)
            ]}
        ]
    }]});
    store.save("webservice", &config)?;
    let before = store.load_raw("webservice")?;
    let (child, mut logs, address) = start(directory.path()).await?;
    let read_saved = async |path: &str| {
        let mut admin = http_client(connect(address).await?).await?;
        api(&mut admin, Method::GET, path, Some(&read), Value::Null).await
    };
    let (status, _, saved) = read_saved(SITE).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(saved["policy"], "round_robin");
    assert_eq!(
        saved["backends"],
        json!([
            {"address":format!("http://{}", a.addr),"weight":1,"backup":false},
            {"address":format!("http://{}", b.addr),"weight":1,"backup":false}
        ])
    );
    assert!(!saved.to_string().contains("local-only"));
    let revision = saved["revision"]
        .as_str()
        .context("saved balancing revision")?;
    let change = json!({"policy":"round_robin","backends":[
        {"weight":3,"backup":true},{"weight":1,"backup":false}
    ],"revision":revision});
    let submit = async |path: &str, credential: &str, input| {
        // A permission rejection can close a connection with an unread request body.
        let mut admin = http_client(connect(address).await?).await?;
        api(&mut admin, Method::PUT, path, Some(credential), input).await
    };
    let unchanged = json!({"policy":"round_robin","backends":[
        {"weight":1,"backup":false},{"weight":1,"backup":false}
    ],"revision":revision});
    let (status, activated, receipt) = submit(SITE, &write, unchanged).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!activated);
    assert_eq!(receipt, json!({"changed":false}));
    assert_eq!(store.load_raw("webservice")?, before);
    assert_eq!(
        submit(SITE, &read, change.clone()).await?.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        submit(SIBLING, &write, change.clone()).await?.0,
        StatusCode::CONFLICT
    );
    let mut out_of_range = change.clone();
    out_of_range["backends"][0]["weight"] = json!(101);
    assert_eq!(
        submit(SITE, &write, out_of_range).await?.0,
        StatusCode::BAD_REQUEST
    );
    let mut no_primary = change.clone();
    no_primary["backends"][1]["backup"] = json!(true);
    assert_eq!(
        submit(SITE, &write, no_primary).await?.0,
        StatusCode::BAD_REQUEST
    );
    let mut wrong_count = change.clone();
    wrong_count["backends"] = json!([{"weight":1,"backup":false}]);
    assert_eq!(
        submit(SITE, &write, wrong_count).await?.0,
        StatusCode::BAD_REQUEST
    );
    let mut injected = change.clone();
    injected["backends"][0]["address"] = json!(format!("http://{}", b.addr));
    assert_eq!(
        submit(SITE, &write, injected).await?.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(store.load_raw("webservice")?, before);
    let (status, activated, _) = submit(SITE, &write, change.clone()).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(activated);
    assert_eq!(submit(SITE, &write, change).await?.0, StatusCode::CONFLICT);
    let (_, _, updated) = read_saved(SITE).await?;
    assert_eq!(updated["backends"][0]["backup"], true);
    let updated_file: Value = serde_json::from_slice(
        &store
            .load_raw("webservice")?
            .context("updated Web configuration")?,
    )?;
    assert_eq!(
        updated_file["listeners"][0]["sites"][0]["targets"],
        json!([
            format!("http://fixture:local-only@{}/ weight=3 backup", a.addr),
            b.addr.to_string()
        ])
    );
    assert_eq!(
        updated_file["listeners"][0]["sites"][1]["targets"],
        config["listeners"][0]["sites"][1]["targets"]
    );
    assert_eq!(
        distribution(web_address).await?,
        BTreeMap::from([
            (Bytes::from_static(b"first"), 2),
            (Bytes::from_static(b"second"), 2)
        ])
    );

    assert!(
        Command::new("kill")
            .args(["-HUP", &child.id().context("fgate PID")?.to_string()])
            .status()
            .await?
            .success()
    );
    timeout(DEADLINE, async {
        while let Some(line) = logs.next_line().await? {
            if line.contains("configuration reloaded") {
                return Ok::<_, anyhow::Error>(());
            }
        }
        anyhow::bail!("gateway exited before new balancing settings loaded")
    })
    .await??;
    assert_eq!(
        distribution(web_address).await?,
        BTreeMap::from([(Bytes::from_static(b"second"), 4)])
    );
    Ok(())
}
