#![cfg(all(target_os = "linux", feature = "mod-protoroute", feature = "mod-stun"))]

use std::{process::Stdio, time::Duration};

use anyhow::{Context, Result, ensure};
use fg_config::ConfigStore;
use serde_json::json;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::{TcpListener, UdpSocket},
    process::Command,
};

async fn nft(args: &[&str]) -> Result<String> {
    let output = Command::new("nft").args(args).output().await?;
    ensure!(
        output.status.success(),
        "nft {:?}: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?)
}

#[tokio::test]
#[ignore = "requires nft and CAP_NET_ADMIN inside an isolated Linux network namespace"]
async fn directory_firewall_opens_only_successful_opted_in_listeners() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = ConfigStore::open(dir.path())?;
    store.save(
        "account",
        &json!({
            "username": "operator",
            "passwordHash": bcrypt::hash("Fixture-Open$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-firewall-test",
        }),
    )?;
    let web = TcpListener::bind("0.0.0.0:0").await?;
    let web_port = web.local_addr()?.port();
    let relay = TcpListener::bind("0.0.0.0:0").await?;
    let forward = loop {
        let candidate = TcpListener::bind("0.0.0.0:0").await?;
        if candidate.local_addr()?.port().abs_diff(web_port) > 1 {
            break candidate;
        }
    };
    let occupied = TcpListener::bind("0.0.0.0:0").await?;
    let loopback = TcpListener::bind("127.0.0.1:0").await?;
    let stun = UdpSocket::bind("0.0.0.0:0").await?;
    let udp = UdpSocket::bind("0.0.0.0:0").await?;
    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    let relay_port = relay.local_addr()?.port();
    let occupied_port = occupied.local_addr()?.port();
    let loopback_port = loopback.local_addr()?.port();
    let forward_port = forward.local_addr()?.port();
    let udp_port = udp.local_addr()?.port();
    let stun_port = stun.local_addr()?.port();
    store.save("webservice", &json!({
        "settings": {"enable":true},
        "listeners": [
            {"key":"web", "enable":true, "listenIp":"0.0.0.0", "port":web_port, "autoFirewall":true},
            {"key":"loopback", "enable":true, "listenIp":"127.0.0.1", "port":loopback_port, "autoFirewall":true}
        ]
    }))?;
    store.save(
        "protoroute",
        &json!({"rules":[{
            "key":"relay", "name":"Relay", "enable":true, "autoFirewall":true,
            "protocols":["tcp4"], "listenAddress":"0.0.0.0",
            "listenPorts":format!("{relay_port},{occupied_port}"),
            "targetAddresses":["127.0.0.1:1"]
        }]}),
    )?;
    store.save(
        "portforward",
        &json!({"settings":{"enable":true},"rules":[
        {"key":"tcp", "name":"TCP", "enable":true, "auto_firewall":true, "protocols":["tcp"],
            "listen_address":"0.0.0.0", "listen_ports":forward_port.to_string(),
            "target_addresses":["127.0.0.1:1"]},
        {"key":"udp", "name":"UDP", "enable":true, "auto_firewall":true, "protocols":["udp"],
            "listen_address":"0.0.0.0", "listen_ports":udp_port.to_string(),
            "target_addresses":[peer.local_addr()?.to_string()]}
        ]}),
    )?;
    store.save(
        "stun",
        &json!({
            "settings":{"enable":true,"stunServers":[peer.local_addr()?.to_string()]},
            "rules":[{
                "key":"stun", "name":"STUN forward", "enable":true, "autoFirewall":true,
                "protocol":"udp", "bind":{"mode":"ip","ip":"0.0.0.0"}, "localPort":stun_port,
            "useGlobalServers":true, "disableCheck":true, "disableForward":false, "autoRetry":true,
            "targetAddresses":["127.0.0.1"], "targetPort":peer.local_addr()?.port()
            }]
        }),
    )?;
    drop((web, relay, loopback, forward, udp, stun));

    let table = format!("fg_test_wp37_{}", std::process::id());
    nft(&[&format!(
        "add table inet {table}; add chain inet {table} input {{ type filter hook input priority 0; policy drop; }}; add rule inet {table} input iifname \"lo\" accept comment \"fixture-foreign\""
    )]).await?;
    let binary = std::env::var_os("FERRUMGATE_TEST_BINARY")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_fgate").into());
    let mut process = Command::new(binary)
        .args(["run", "-c"])
        .arg(store.dir())
        .args(["--admin-listen", "127.0.0.1:0"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut logs = BufReader::new(process.stderr.take().context("fgate stderr")?).lines();
    let pid = process.id().context("running fgate PID")?.to_string();
    let rules = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            ensure!(
                process.try_wait()?.is_none(),
                "fgate exited before firewall publication"
            );
            let rules = nft(&["list", "chain", "inet", &table, "input"]).await?;
            if rules.matches("ferrumgate-open:").count() >= 5 {
                return Ok::<_, anyhow::Error>(rules);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .context("ports did not appear in the real nftables chain")??;
    let owned = rules
        .lines()
        .filter(|line| line.contains("ferrumgate-open:"))
        .collect::<Vec<_>>();
    assert_eq!(owned.len(), 5);
    for (protocol, port) in [
        ("tcp", web_port),
        ("tcp", relay_port),
        ("tcp", forward_port),
        ("udp", udp_port),
        ("udp", stun_port),
    ] {
        assert!(
            owned
                .iter()
                .any(|line| line.contains(&format!("{protocol} dport {port} "))),
            "{rules}"
        );
    }
    assert!(
        owned.iter().all(|line| line.contains("meta nfproto ipv4")),
        "{rules}"
    );
    assert!(
        !owned
            .iter()
            .any(|line| line.contains(&format!("tcp dport {occupied_port} "))
                || line.contains(&format!("tcp dport {loopback_port} ")))
    );
    assert!(rules.contains("fixture-foreign"));
    assert!(fg_net::fwopen::Group::scoped(store.dir(), "gateway", true).is_err());
    nft(&[&format!(
        "flush chain inet {table} input; add rule inet {table} input iifname \"lo\" accept comment \"fixture-reload\""
    )])
    .await?;
    tokio::time::timeout(Duration::from_secs(35), async {
        loop {
            let current = nft(&["list", "chain", "inet", &table, "input"]).await?;
            if current.matches("ferrumgate-open:").count() == 5 {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .context("firewall reload did not restore the owned rules")??;

    let mut web: serde_json::Value =
        serde_json::from_slice(&store.load_raw("webservice")?.context("Web configuration")?)?;
    let secondary = TcpListener::bind("0.0.0.0:0").await?;
    let secondary_port = secondary.local_addr()?.port();
    web["listeners"][1]["listenIp"] = json!("0.0.0.0");
    web["listeners"][1]["port"] = json!(secondary_port);
    store.save("webservice", &web)?;
    drop(secondary);
    ensure!(
        Command::new("kill")
            .args(["-HUP", &pid])
            .status()
            .await?
            .success(),
        "reload Web listener"
    );
    let secondary_rule = format!("tcp dport {secondary_port} ");
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let rules = nft(&["list", "chain", "inet", &table, "input"]).await?;
            if rules
                .lines()
                .any(|line| line.contains(&secondary_rule) && line.contains("ferrumgate-open:"))
            {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .context("the newly bound secondary Web port did not open")??;

    web["listeners"][1]["port"] = json!(occupied_port);
    store.save("webservice", &web)?;
    ensure!(
        Command::new("kill")
            .args(["-HUP", &pid])
            .status()
            .await?
            .success(),
        "reload conflicting Web candidate"
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(line) = logs.next_line().await? {
            if line.contains("configuration reload rejected")
                && line.contains("bind candidate Web listener")
            {
                return Ok::<_, anyhow::Error>(());
            }
        }
        anyhow::bail!("fgate exited before rejecting the conflicting Web candidate")
    })
    .await
    .context("the conflicting Web candidate was not rejected")??;
    let unchanged = nft(&["list", "chain", "inet", &table, "input"]).await?;
    assert!(unchanged.contains(&secondary_rule), "{unchanged}");
    assert!(
        !unchanged.contains(&format!("tcp dport {occupied_port} ")),
        "{unchanged}"
    );

    web["listeners"][1]["enable"] = json!(false);
    store.save("webservice", &web)?;
    ensure!(
        Command::new("kill")
            .args(["-HUP", &pid])
            .status()
            .await?
            .success(),
        "remove secondary Web listener"
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let rules = nft(&["list", "chain", "inet", &table, "input"]).await?;
            if !rules.contains(&secondary_rule) && rules.matches("ferrumgate-open:").count() == 5 {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .context("the retired secondary Web port remained open")??;

    ensure!(
        Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .await?
            .success(),
        "send SIGTERM"
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(6), process.wait())
            .await??
            .success()
    );
    let after = nft(&["list", "chain", "inet", &table, "input"]).await?;
    assert!(!after.contains("ferrumgate-open:"), "{after}");
    assert!(after.contains("fixture-reload"));
    nft(&["delete", "table", "inet", &table]).await?;
    Ok(())
}
