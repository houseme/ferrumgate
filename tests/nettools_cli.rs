#![cfg(all(unix, feature = "mod-nettools"))]

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use fg_auth::token::{TokenInput, TokenManager};
use fg_config::ConfigStore;
use hickory_proto::{
    op::{Message, MessageType, OpCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{A, AAAA, CNAME, MX, NS, PTR, TXT},
    },
};
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, BufReader, Lines},
    net::{TcpStream, UdpSocket},
    process::{Child, ChildStderr, Command},
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(5);
const START: &str = "/api/nettools/run";
const PING_LOOPBACK: &str = "/api/nettools/ping-loopback";
const INTERFACES: &str = "/api/nettools/interfaces";

async fn finished_job(admin: SocketAddr, token: &str, path: &str) -> Result<Value> {
    timeout(DEADLINE, async {
        loop {
            let (status, job) = request(admin, Some(token), Method::GET, path, Value::Null).await?;
            assert_eq!(status, StatusCode::OK);
            if job["status"] != "running" {
                return Ok(job);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?
}

async fn launch(directory: &Path) -> Result<(Child, Lines<BufReader<ChildStderr>>, SocketAddr)> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(directory)
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_DEMO")
        .env_remove("FERRUMGATE_INITIAL_PASSWORD")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut output = BufReader::new(child.stderr.take().context("fgate stderr")?).lines();
    let admin = timeout(DEADLINE, async {
        while let Some(line) = output.next_line().await? {
            if line.contains("management ready") {
                return line
                    .split_whitespace()
                    .find_map(|field| field.strip_prefix("listen="))
                    .context("management address")?
                    .parse::<SocketAddr>()
                    .map_err(anyhow::Error::from);
            }
            if line.starts_with("Error:") {
                anyhow::bail!("fgate startup failed: {line}");
            }
        }
        anyhow::bail!("management listener did not start")
    })
    .await??;
    Ok((child, output, admin))
}

async fn request(
    admin: SocketAddr,
    token: Option<&str>,
    method: Method,
    path: &str,
    input: Value,
) -> Result<(StatusCode, Value)> {
    timeout(DEADLINE, async {
        let stream = TcpStream::connect(admin).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, admin.to_string())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONNECTION, "close");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let response = sender
            .send_request(request.body(Full::new(Bytes::from(input.to_string())))?)
            .await?;
        let status = response.status();
        let bytes = response.into_body().collect().await?.to_bytes();
        Ok((status, serde_json::from_slice(&bytes)?))
    })
    .await?
}

fn diagnostic_tokens(store: &Arc<ConfigStore>) -> Result<(String, String)> {
    store.save(
        "account",
        &json!({
            "username": "operator",
            "passwordHash": bcrypt::hash("Fixture-nettools$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-managed-dns"
        }),
    )?;
    let tokens = TokenManager::open(Arc::clone(store), ["nettools".into()], Instant::now())?;
    let (_, writer) = tokens.create(
        TokenInput {
            name: "diagnostics-writer".into(),
            scopes: vec!["nettools:write".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    let (_, reader) = tokens.create(
        TokenInput {
            name: "diagnostics-reader".into(),
            scopes: vec!["nettools:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    Ok((writer, reader))
}

#[tokio::test]
async fn directory_dns_routes_query_only_the_configured_resolver() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    store.save(
        "nettools",
        &json!({"settings": {
            "dnsServer": udp.local_addr()?.to_string(),
            "denyList": ["_blocked.example.test."],
        }}),
    )?;
    let (writer, reader) = diagnostic_tokens(&store)?;

    let (mut child, _output, admin) = launch(directory.path()).await?;
    assert_eq!(
        request(admin, Some(&writer), Method::POST, PING_LOOPBACK, json!({}),)
            .await?
            .0,
        StatusCode::NOT_FOUND
    );
    let query = json!({"tool": "dns", "name": "fixture.example.test", "record": "A"});
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(reader.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            request(admin, token, Method::POST, START, query.clone())
                .await?
                .0,
            expected
        );
    }
    for rejected in [
        json!({"tool": "ping", "name": "fixture.example.test"}),
        json!({"tool": "dns", "name": "fixture.example.test", "server": "127.0.0.1"}),
        json!({"tool": "dns", "name": "_dmarc\\046example.test", "record": "TXT"}),
        json!({"tool": "dns", "name": "_dmarc.example.test", "record": "PTR"}),
    ] {
        assert_eq!(
            request(admin, Some(&writer), Method::POST, START, rejected)
                .await?
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        request(
            admin,
            Some(&writer),
            Method::POST,
            START,
            json!({"tool": "dns", "name": "_BLOCKED.Example.Test", "record": "TXT"}),
        )
        .await?
        .0,
        StatusCode::FORBIDDEN
    );
    assert!(
        timeout(Duration::from_millis(75), udp.recv_from(&mut [0; 512]))
            .await
            .is_err(),
        "rejected requests contacted the resolver"
    );

    let (status, job) = request(admin, Some(&writer), Method::POST, START, query.clone()).await?;
    assert!(status.is_success(), "{status} {job}");
    let id = job["id"].as_str().context("job id")?;
    let mut wire = [0; 512];
    let (size, source) = timeout(DEADLINE, udp.recv_from(&mut wire)).await??;
    let received = Message::from_vec(&wire[..size])?;
    let question = received.queries.first().context("DNS question")?;
    assert_eq!(question.name.to_utf8(), "fixture.example.test.");
    let mut reply = Message::new(received.metadata.id, MessageType::Response, OpCode::Query);
    reply.add_query(question.clone());
    reply.answers.push(Record::from_rdata(
        question.name.clone(),
        60,
        RData::A(A(Ipv4Addr::LOCALHOST)),
    ));
    udp.send_to(&reply.to_vec()?, source).await?;

    let path = format!("/api/nettools/tasks/{id}");
    let final_job = finished_job(admin, &reader, &path).await?;
    assert_eq!(final_job["status"], "done", "{final_job}");
    assert!(final_job["lines"].to_string().contains("A 127.0.0.1"));
    assert!(
        timeout(Duration::from_millis(75), udp.recv_from(&mut wire))
            .await
            .is_err(),
        "managed DNS performed more than one exchange"
    );
    for (name, kind, answer, expected) in [
        (
            "fixture.example.test",
            RecordType::AAAA,
            RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
            "AAAA ::1",
        ),
        (
            "selector._domainkey.example.test",
            RecordType::CNAME,
            RData::CNAME(CNAME(Name::from_ascii("alias._domainkey.example.test.")?)),
            "CNAME alias._domainkey.example.test.",
        ),
        (
            "fixture.example.test",
            RecordType::MX,
            RData::MX(MX::new(10, Name::from_ascii("mail.example.test.")?)),
            "MX 10 mail.example.test.",
        ),
        (
            "_dmarc.example.test",
            RecordType::TXT,
            RData::TXT(TXT::try_new(std::iter::once(b"fixture text".as_slice()))?),
            "TXT fixture text",
        ),
        (
            "fixture.example.test",
            RecordType::NS,
            RData::NS(NS(Name::from_ascii("ns.example.test.")?)),
            "NS ns.example.test.",
        ),
        (
            "2001:db8::36",
            RecordType::PTR,
            RData::PTR(PTR(Name::from_ascii("host.example.test.")?)),
            "PTR host.example.test.",
        ),
    ] {
        let (status, job) = request(
            admin,
            Some(&writer),
            Method::POST,
            START,
            json!({"tool":"dns","name":name,"record":kind.to_string()}),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{job}");
        let path = format!(
            "/api/nettools/tasks/{}",
            job["id"].as_str().context("job id")?
        );
        let (size, source) = timeout(DEADLINE, udp.recv_from(&mut wire)).await??;
        let query = Message::from_vec(&wire[..size])?;
        let question = query.queries.first().context("DNS question")?;
        assert_eq!(question.query_type, kind);
        let queried_name = question.name.to_utf8();
        if kind == RecordType::PTR {
            assert!(queried_name.starts_with("6.3."), "{queried_name}");
            assert!(queried_name.ends_with(".ip6.arpa."), "{queried_name}");
        } else {
            assert_eq!(queried_name, format!("{name}."));
        }
        let mut reply = Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
        reply.add_query(question.clone());
        reply
            .answers
            .push(Record::from_rdata(question.name.clone(), 60, answer));
        udp.send_to(&reply.to_vec()?, source).await?;

        let final_job = finished_job(admin, &reader, &path).await?;
        assert_eq!(final_job["status"], "done", "{final_job}");
        assert!(
            final_job["lines"]
                .as_array()
                .context("output lines")?
                .iter()
                .any(|line| line.as_str().is_some_and(|line| line.ends_with(expected))),
            "{final_job}"
        );
    }
    let (_, pending) = request(admin, Some(&writer), Method::POST, START, query.clone()).await?;
    let pending = format!(
        "/api/nettools/tasks/{}",
        pending["id"].as_str().context("pending job id")?
    );
    timeout(DEADLINE, udp.recv_from(&mut wire)).await??;
    assert_eq!(
        request(admin, Some(&writer), Method::DELETE, &pending, Value::Null)
            .await?
            .0,
        StatusCode::OK
    );
    timeout(DEADLINE, async {
        loop {
            let (status, job) =
                request(admin, Some(&reader), Method::GET, &pending, Value::Null).await?;
            assert_eq!(status, StatusCode::OK);
            if job["status"] != "running" {
                assert_eq!(job["status"], "cancelled", "{job}");
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    child.kill().await?;

    store.save("ferrumgate", &json!({"restrictOutbound": true}))?;
    let (mut child, _output, admin) = launch(directory.path()).await?;
    assert_eq!(
        request(admin, Some(&writer), Method::POST, START, query)
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    assert!(
        timeout(Duration::from_millis(75), udp.recv_from(&mut wire))
            .await
            .is_err(),
        "restricted query contacted the resolver"
    );
    child.kill().await?;
    Ok(())
}

#[tokio::test]
async fn loopback_ping_is_configured_scoped_and_has_no_target_argument() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let (writer, reader) = diagnostic_tokens(&store)?;
    store.save("nettools", &json!({"settings": {"loopbackPing": true}}))?;
    let (mut child, _output, admin) = launch(directory.path()).await?;
    let (status, settings) = request(
        admin,
        Some(&reader),
        Method::GET,
        "/api/nettools/settings",
        Value::Null,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(settings["tools"], json!(["ping"]));
    assert_eq!(settings["resolverConfigured"], false);
    assert_eq!(settings["loopbackPingTimeoutSeconds"], 2);
    assert_eq!(settings["loopbackPingFamilies"], json!(["ipv4", "ipv6"]));
    assert_eq!(settings["localInterfaces"], false);
    assert_eq!(
        request(admin, Some(&reader), Method::GET, INTERFACES, Value::Null)
            .await?
            .0,
        StatusCode::NOT_FOUND
    );
    for (token, body, expected) in [
        (None, json!({}), StatusCode::UNAUTHORIZED),
        (
            Some(reader.as_str()),
            json!({"family": "ipv6"}),
            StatusCode::FORBIDDEN,
        ),
        (
            Some(writer.as_str()),
            json!({"target": "::1"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer.as_str()),
            json!({"count": 2}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer.as_str()),
            json!({"family": "ipv6", "target": "::1"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer.as_str()),
            json!({"family": "::1"}),
            StatusCode::BAD_REQUEST,
        ),
        (Some(writer.as_str()), json!([]), StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(
            request(admin, token, Method::POST, PING_LOOPBACK, body)
                .await?
                .0,
            expected
        );
    }
    assert_eq!(
        request(
            admin,
            Some(&writer),
            Method::POST,
            START,
            json!({"tool": "dns", "name": "fixture.example.test"}),
        )
        .await?
        .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    for (body, target) in [
        (json!({}), IpAddr::from(Ipv4Addr::LOCALHOST)),
        (json!({"family": "ipv6"}), IpAddr::from(Ipv6Addr::LOCALHOST)),
    ] {
        let (status, started) =
            request(admin, Some(&writer), Method::POST, PING_LOOPBACK, body).await?;
        assert_eq!(status, StatusCode::OK, "{started}");
        assert_eq!(started["kind"], "ping");
        assert_eq!(started["name"], format!("ping {target}"));
        let path = format!(
            "/api/nettools/tasks/{}",
            started["id"].as_str().context("job id")?
        );
        let job = finished_job(admin, &reader, &path).await?;
        if job["status"] == "failed" {
            // Only a confirmed platform-level socket restriction is accepted.
            use fg_nettools::ping::{EchoError, ping_once};
            use std::io::ErrorKind;
            let echo = ping_once(target, Duration::from_secs(2)).await;
            match echo {
                Err(ref error @ EchoError::Io(ref source))
                    if source.kind() == ErrorKind::PermissionDenied
                        || target.is_ipv6()
                            && matches!(
                                source.kind(),
                                ErrorKind::AddrNotAvailable | ErrorKind::Unsupported
                            ) =>
                {
                    assert_eq!(job["error"], format!("loopback ping failed: {error}"));
                    eprintln!("kernel echo unavailable for {target}: {error}");
                }
                echo => {
                    anyhow::bail!("unexpected {target} echo failure: {job}; direct echo: {echo:?}")
                }
            }
        } else {
            assert_eq!(job["status"], "done", "{job}");
            let lines = job["lines"].as_array().context("loopback output")?;
            assert_eq!(lines.len(), 1);
            assert!(lines[0].as_str().is_some_and(|line| {
                line.starts_with(&format!("{target} ")) && line.ends_with(" ms")
            }));
        }
    }
    child.kill().await?;
    store.save(
        "nettools",
        &json!({"settings": {"loopbackPing": true, "denyList": ["127.0.0.0/8", "::1/128"]}}),
    )?;
    let (mut child, _output, admin) = launch(directory.path()).await?;
    for body in [json!({}), json!({"family": "ipv6"})] {
        assert_eq!(
            request(admin, Some(&writer), Method::POST, PING_LOOPBACK, body)
                .await?
                .0,
            StatusCode::FORBIDDEN
        );
    }
    let (_, inventory) = request(
        admin,
        Some(&reader),
        Method::GET,
        "/api/nettools/tasks",
        Value::Null,
    )
    .await?;
    assert_eq!(inventory["tasks"], json!([]));
    child.kill().await?;
    Ok(())
}

#[tokio::test]
async fn interface_inventory_is_opt_in_read_only_and_works_without_outbound_access() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let (_, reader) = diagnostic_tokens(&store)?;
    store.save("nettools", &json!({"settings": {"localInterfaces": true}}))?;
    store.save("ferrumgate", &json!({"restrictOutbound": true}))?;
    let tokens = TokenManager::open(
        Arc::clone(&store),
        ["nettools".into(), "status".into()],
        Instant::now(),
    )?;
    let (_, unrelated) = tokens.create(
        TokenInput {
            name: "diagnostic-unrelated".into(),
            scopes: vec!["status:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    drop(tokens);
    let (mut child, _output, admin) = launch(directory.path()).await?;
    let (status, settings) = request(
        admin,
        Some(&reader),
        Method::GET,
        "/api/nettools/settings",
        Value::Null,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(settings["localInterfaces"], true);
    assert_eq!(settings["resolverConfigured"], false);
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(unrelated.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            request(admin, token, Method::GET, INTERFACES, Value::Null)
                .await?
                .0,
            expected
        );
    }
    let (status, inventory) =
        request(admin, Some(&reader), Method::GET, INTERFACES, Value::Null).await?;
    assert_eq!(status, StatusCode::OK, "{inventory}");
    let addresses = inventory["addresses"].as_array().context("address rows")?;
    assert!(addresses.len() <= 256);
    assert!(inventory["truncated"].is_boolean());
    assert!(
        addresses
            .iter()
            .any(|entry| { entry["address"] == "127.0.0.1" && entry["loopback"] == true })
    );
    for entry in addresses {
        let address: IpAddr = entry["address"].as_str().context("IP address")?.parse()?;
        assert!(
            entry["prefixLength"].as_u64().context("prefix length")?
                <= if address.is_ipv4() { 32 } else { 128 }
        );
        assert_eq!(entry["loopback"], address.is_loopback());
        assert!(matches!(
            entry["state"].as_str(),
            Some("up" | "down" | "unknown")
        ));
        assert_eq!(entry.as_object().context("address row")?.len(), 6);
    }
    child.kill().await?;
    Ok(())
}
