use super::*;

const PREFLIGHT: &str = "/api/system/changeset/listeners/preflight";

async fn preflight(
    address: SocketAddr,
    credential: Option<&str>,
    body: Value,
) -> Result<(StatusCode, Value)> {
    // An early upload rejection may close the connection without consuming
    // the request. Use a new connection for each preflight.
    let mut client = http_client(connect(address).await?).await?;
    let (status, _, body) = api(&mut client, Method::POST, PREFLIGHT, credential, body).await?;
    Ok((status, body))
}

#[tokio::test]
async fn grouped_listener_preflight_checks_each_candidate_without_writing() -> Result<()> {
    const PASSWORD: &str = "Fixture-grouped-preview$321";
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save(
        "account",
        &json!({
            "username": "operator",
            "passwordHash": bcrypt::hash(PASSWORD, 4)?,
            "sessionSecret": "fixture-session-secret-for-grouped-preflight"
        }),
    )?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let write = token(&tokens, "write")?;
    drop(tokens);

    let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let busy_port = occupied.local_addr()?.port();
    let ports = free_tcp_ports(2)?;
    let port = ports[0];
    store.save(
        "webservice",
        &json!({
            "settings": {"enable":true},
            "listeners": [
                {"key":"edge","enable":true,"listenIp":"127.0.0.1","port":ports[1],
                 "sites":[{"key":"keep","enable":true,"domains":["keep.test"],
                           "siteType":"text","textBody":"still serving"}]},
                {"key":"busy","enable":false,"listenIp":"127.0.0.1","port":busy_port},
                {"key":"shared","enable":false,"listenIp":"127.0.0.1","port":port}
            ]
        }),
    )?;
    store.save(
        "portforward",
        &json!({"rules":[
            {"key":"shared","enable":false,"protocols":["tcp"],
             "listen_address":"127.0.0.1","listen_ports":port.to_string(),
             "target_addresses":[occupied.local_addr()?.to_string()]},
            {"key":"datagrams","enable":false,"protocols":["udp"],
             "listen_address":"127.0.0.1","listen_ports":port.to_string(),
             "target_addresses":[occupied.local_addr()?.to_string()]}
        ]}),
    )?;
    let original_web = store.load_raw("webservice")?.context("Web configuration")?;
    let original_forward = store.load_raw("portforward")?;

    let (mut child, _logs, address) = start(directory.path()).await?;
    let mut admin = http_client(connect(address).await?).await?;
    let login = api_response(
        &mut admin,
        Method::POST,
        "/api/login",
        None,
        json!({"username":"operator","password":PASSWORD}),
        None,
    )
    .await?;
    assert_eq!(login.status(), StatusCode::OK);
    let session = login.headers()[header::SET_COOKIE]
        .to_str()?
        .split(';')
        .next()
        .and_then(|value| value.strip_prefix("gately_token="))
        .context("administrator session")?
        .to_owned();
    login.into_body().collect().await?;

    let forward = json!({"module":"portforward","keys":["shared"],"enable":true});
    let web = |key: &str| json!({"module":"webservice","keys":[key],"enable":true});
    let batch = |key| json!({"candidates":[forward,web(key)]});
    for (credential, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(write.as_str()), StatusCode::FORBIDDEN),
    ] {
        let (status, _) = preflight(address, credential, batch("busy")).await?;
        assert_eq!(status, expected);
    }
    for rejected in [
        json!({"candidates":[]}),
        json!({"candidates":[web("busy"),web("shared")]}),
        json!({"candidates":[{"module":"settings","keys":["shared"],"enable":true}]}),
    ] {
        let (status, _) = preflight(address, Some(&session), rejected).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    let (status, _) = preflight(
        address,
        Some(&session),
        json!({"candidates":[web(&"x".repeat(33 * 1024))]}),
    )
    .await?;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    let (status, view) = preflight(address, Some(&session), batch("busy")).await?;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["scope"], "individualCandidates");
    let results = &view["results"];
    assert_eq!(results[0]["module"], "portforward");
    assert_eq!(results[0]["status"], "ready");
    assert_eq!(
        results[0]["receiptHeader"],
        "x-ferrumgate-portforward-preview"
    );
    assert_eq!(results[1]["module"], "webservice");
    assert_eq!(results[1]["status"], "findings");
    assert_eq!(
        results[1]["risks"][0]["addr"],
        occupied.local_addr()?.to_string()
    );
    assert!(results[1].get("receipt").is_none());

    let (status, missing) = preflight(address, Some(&session), batch("absent")).await?;
    assert_eq!(status, StatusCode::OK, "{missing}");
    assert_eq!(missing["results"][0]["status"], "ready");
    assert_eq!(missing["results"][1]["status"], "missing");

    // Both candidates use the same port. The response explicitly reports
    // independent checks, and carries the regular Web save receipt.
    let (status, ready) = preflight(address, Some(&session), batch("shared")).await?;
    assert_eq!(status, StatusCode::OK, "{ready}");
    assert_eq!(ready["scope"], "individualCandidates");
    assert_eq!(ready["results"][0]["status"], "ready");
    assert_eq!(ready["results"][1]["status"], "ready");
    assert_eq!(ready["results"][1]["receiptHeader"], WEB_PREVIEW);
    let receipt = ready["results"][1]["receipt"]
        .as_str()
        .context("Web receipt")?;

    let combined = |first: Value, second: Value| json!({"scope":"combinedCandidates","candidates":[first,second]});
    for request in [
        combined(forward.clone(), web("shared")),
        combined(web("shared"), forward.clone()),
    ] {
        let (status, view) = preflight(address, Some(&session), request.clone()).await?;
        assert_eq!(status, StatusCode::OK, "{view}");
        assert_eq!(view["scope"], "combinedCandidates");
        let findings = &view["results"][1];
        assert_eq!(
            view["results"][0]["module"],
            request["candidates"][0]["module"]
        );
        assert_eq!(findings["module"], request["candidates"][1]["module"]);
        assert_eq!(view["results"][0]["status"], "checked");
        assert_eq!(findings["status"], "findings");
        assert_eq!(findings["risks"][0]["addr"], format!("127.0.0.1:{port}"));
        assert!(view["results"][0].get("receipt").is_none());
        assert!(findings.get("receipt").is_none());
    }

    // Checks retain tentative sockets only until this response. TCP and UDP
    // at the same address are independent bindings.
    let (status, separate) = preflight(
        address,
        Some(&session),
        combined(
            web("shared"),
            json!({"module":"portforward","keys":["datagrams"],"enable":true}),
        ),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{separate}");
    for entry in separate["results"].as_array().context("combined results")? {
        assert_eq!(entry["status"], "checked");
        assert!(entry.get("receipt").is_none());
    }
    let (status, _) = preflight(
        address,
        Some(&session),
        json!({"scope":"combinedCandidates","candidates":[web("shared")]}),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    assert_eq!(
        store.load_raw("webservice")?.as_deref(),
        Some(original_web.as_slice())
    );
    assert_eq!(store.load_raw("portforward")?, original_forward);
    assert!(store.versions("webservice")?.is_empty());
    assert!(store.versions("portforward")?.is_empty());
    assert!(fg_config::confirm::read_state(directory.path()).is_none());

    let mut drifted = original_web;
    drifted.push(b'\n');
    store.write_raw("webservice", &drifted)?;
    let rejected = api_response(
        &mut admin,
        Method::PUT,
        "/api/webservice/listeners-enable",
        Some(&session),
        json!({"keys":["shared"],"enable":true}),
        Some(receipt),
    )
    .await?;
    assert_eq!(rejected.status(), StatusCode::CONFLICT);
    assert_eq!(store.load_raw("webservice")?, Some(drifted));

    // An edit can leave a saved TCP reservation that the running gateway does
    // not hold yet. A successful socket bind alone misses this collision.
    let mut saved_forward: Value = serde_json::from_slice(
        original_forward
            .as_deref()
            .context("forward configuration")?,
    )?;
    saved_forward["rules"][0]["enable"] = json!(true);
    store.save("portforward", &saved_forward)?;
    let (status, result) = preflight(
        address,
        Some(&session),
        combined(web("shared"), forward.clone()),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["results"][0]["status"], "findings");
    assert_eq!(
        result["results"][0]["risks"][0]["addr"],
        format!("127.0.0.1:{port}")
    );
    assert_eq!(
        result["results"][0]["risks"][0]["error"],
        format!("TCP: conflicts with saved portforward listener 127.0.0.1:{port}")
    );
    assert_eq!(result["results"][1]["status"], "checked");

    let mut disabled_forward = forward.clone();
    disabled_forward["enable"] = json!(false);
    let (status, result) = preflight(
        address,
        Some(&session),
        combined(web("shared"), disabled_forward),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["results"][0]["status"], "checked");
    assert_eq!(result["results"][1]["status"], "checked");

    saved_forward["rules"][0]["enable"] = json!(false);
    store.save("portforward", &saved_forward)?;
    let mut saved_web: Value =
        serde_json::from_slice(&store.load_raw("webservice")?.context("Web configuration")?)?;
    saved_web["listeners"][2]["enable"] = json!(true);
    saved_web["listeners"][2]["listenIp"] = json!("0.0.0.0");
    store.save("webservice", &saved_web)?;
    let (status, result) = preflight(
        address,
        Some(&session),
        combined(forward.clone(), web("shared")),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["results"][0]["status"], "findings");
    assert_eq!(
        result["results"][0]["risks"][0]["error"],
        format!("TCP: conflicts with saved webservice listener 0.0.0.0:{port}")
    );
    assert_eq!(result["results"][1]["status"], "checked");

    match std::net::TcpListener::bind("[::1]:0") {
        Ok(_) => {
            use socket2::{Domain, Protocol, Socket, Type};

            let default_dual_stack =
                !Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?.only_v6()?;
            for (network, ip, overlaps) in [
                ("tcp", "::", default_dual_stack),
                ("tcp6", "::", false),
                ("tcp", "::1", false),
            ] {
                saved_web["listeners"][2]["network"] = json!(network);
                saved_web["listeners"][2]["listenIp"] = json!(ip);
                store.save("webservice", &saved_web)?;
                let (status, result) = preflight(
                    address,
                    Some(&session),
                    combined(forward.clone(), web("shared")),
                )
                .await?;
                assert_eq!(status, StatusCode::OK, "{result}");
                assert_eq!(result["results"][1]["status"], "checked");
                let added = &result["results"][0];
                if overlaps {
                    assert_eq!(added["status"], "findings", "{result}");
                    assert_eq!(
                        added["risks"][0]["error"],
                        format!("TCP: conflicts with saved webservice listener [::]:{port}")
                    );
                } else {
                    assert_eq!(added["status"], "checked", "{result}");
                }
            }

            saved_web["listeners"][2]["enable"] = json!(false);
            saved_web["listeners"][2]["network"] = json!("tcp4");
            saved_web["listeners"][2]["listenIp"] = json!("127.0.0.1");
            store.save("webservice", &saved_web)?;
            saved_forward["rules"][0]["enable"] = json!(true);
            saved_forward["rules"][0]["listen_address"] = json!("::");
            store.save("portforward", &saved_forward)?;
            let (status, result) =
                preflight(address, Some(&session), combined(forward, web("shared"))).await?;
            assert_eq!(status, StatusCode::OK, "{result}");
            assert_eq!(result["results"][0]["status"], "checked");
            let added = &result["results"][1];
            if default_dual_stack {
                assert_eq!(added["status"], "findings", "{result}");
                assert_eq!(
                    added["risks"][0]["error"],
                    format!("TCP: conflicts with saved portforward listener [::]:{port}")
                );
            } else {
                assert_eq!(added["status"], "checked", "{result}");
            }
        }
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::Unsupported | std::io::ErrorKind::AddrNotAvailable
            ) => {}
        Err(error) => return Err(error.into()),
    }

    // The currently running process started with neither forwarding rule
    // enabled. Only the saved snapshot reserves the wildcard address.
    saved_web["listeners"][2]["enable"] = json!(false);
    store.save("webservice", &saved_web)?;
    let forwarding = json!({"module":"portforward","keys":["candidate"],"enable":true});
    for (protocol, label) in [("tcp", "TCP"), ("udp", "UDP")] {
        let config = json!({"rules":[
            {"key":"retained","enable":true,"protocols":[protocol],
             "listen_address":"0.0.0.0","listen_ports":port.to_string(),
             "target_addresses":[occupied.local_addr()?.to_string()]},
            {"key":"candidate","enable":false,"protocols":[protocol],
             "listen_address":"127.0.0.1","listen_ports":port.to_string(),
             "target_addresses":[occupied.local_addr()?.to_string()]}
        ]});
        store.save("portforward", &config)?;
        let saved_bytes = store.load_raw("portforward")?;
        let (status, result) = preflight(
            address,
            Some(&session),
            combined(web("edge"), forwarding.clone()),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{result}");
        assert_eq!(result["results"][0]["status"], "checked", "{result}");
        let candidate = &result["results"][1];
        assert_eq!(candidate["status"], "findings", "{result}");
        assert_eq!(candidate["risks"][0]["addr"], format!("127.0.0.1:{port}"));
        assert_eq!(
            candidate["risks"][0]["error"],
            format!("{label}: conflicts with saved portforward listener 0.0.0.0:{port}")
        );
        assert_eq!(store.load_raw("portforward")?, saved_bytes);
    }

    // The added primary replaces no listener. An HTTP companion saved on
    // another listener reserves the same address even before it starts.
    saved_web["listeners"][0]["tls"] = json!(true);
    saved_web["listeners"][0]["httpPort"] = json!(port.to_string());
    saved_web["listeners"][2]["listenIp"] = json!("127.0.0.1");
    saved_web["listeners"][2]["network"] = json!("tcp4");
    store.save("webservice", &saved_web)?;
    let saved_bytes = store.load_raw("webservice")?;
    let disabled_forward = json!({"module":"portforward","keys":["candidate"],"enable":false});
    for request in [
        json!({"candidates":[web("shared")]}),
        combined(web("shared"), disabled_forward.clone()),
    ] {
        let (status, result) = preflight(address, Some(&session), request).await?;
        assert_eq!(status, StatusCode::OK, "{result}");
        let candidate = &result["results"][0];
        assert_eq!(candidate["status"], "findings", "{result}");
        assert_eq!(candidate["risks"][0]["addr"], format!("127.0.0.1:{port}"));
        assert!(candidate.get("receipt").is_none());
    }
    assert_eq!(store.load_raw("webservice")?, saved_bytes);

    saved_web["listeners"][0]["httpPort"] = json!("");
    store.save("webservice", &saved_web)?;
    let (status, result) = preflight(
        address,
        Some(&session),
        combined(web("shared"), disabled_forward),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["results"][0]["status"], "checked", "{result}");
    child.kill().await?;
    child.wait().await?;
    Ok(())
}
