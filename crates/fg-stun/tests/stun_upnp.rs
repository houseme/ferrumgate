//! UPnP IGD / NAT-PMP contract and lifecycle tests (WP-42 §6): a fake
//! SOAP gateway (HTTP), a fake SSDP responder (UDP), a fake NAT-PMP
//! gateway (UDP) and — for the rule-loop lifecycle — the fake STUN server,
//! all written in Rust and bound to loopback. No real network is touched:
//! the SSDP probes run unicast against the fake responder, the SOAP calls
//! hit a local HTTP server and the gateways never leave 127.0.0.1.

mod fake_stun_server;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fake_stun_server::FakeStun;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{RwLock as AsyncRwLock, watch};
use tokio_util::sync::CancellationToken;

use fg_stun::model::{Bind, BindMode, FileConfig, Proto, Rule, Settings};
use fg_stun::runtime::Runtime;
use fg_stun::upnp::natpmp;
use fg_stun::upnp::soap::{Gateway, MappingRequest};
use fg_stun::upnp::{self, UpnpError};
use fg_stun::validate::normalize;

/// Polls `check` for up to ten seconds.
async fn wait_until(mut check: impl FnMut() -> bool) -> bool {
    for _ in 0..100 {
        if check() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    check()
}

// -- fake SOAP gateway ---------------------------------------------------

/// Recorded SOAP control state of the fake gateway.
#[derive(Default)]
struct GatewayState {
    requests: Vec<String>,
    mappings: HashMap<(u16, String), (String, u16)>,
    allow_add_response: Option<CancellationToken>,
    allow_delete_response: Option<CancellationToken>,
}

/// A fake UPnP gateway: serves the device description and the WANIPConnection
/// control endpoint over plain HTTP on loopback.
struct FakeGateway {
    base_url: String,
    state: Arc<Mutex<GatewayState>>,
    task: tokio::task::JoinHandle<()>,
}

impl FakeGateway {
    /// Spawns the gateway; `permanent_only` makes timed leases fail with
    /// UPnP error 725 (the fallback path), `external_ip` is the WAN
    /// address it reports.
    async fn spawn(permanent_only: bool, external_ip: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let base_url = format!("http://{addr}");
        let state = Arc::new(Mutex::new(GatewayState::default()));
        let description = format!(
            "<?xml version=\"1.0\"?>\
             <root><URLBase>{base_url}</URLBase>\
             <device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>\
             <serviceList>\
             <service>\
             <serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>\
             <controlURL>{base_url}/ctl/IPConn</controlURL>\
             </service>\
             <service>\
             <serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>\
             <controlURL>{base_url}/ctl/PPP</controlURL>\
             </service>\
             </serviceList></device></root>"
        );
        let description = Arc::new(description);
        let state_for_task = Arc::clone(&state);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let state = Arc::clone(&state_for_task);
                let description = Arc::clone(&description);
                tokio::spawn(async move {
                    let _ = handle_http(
                        &mut stream,
                        state,
                        permanent_only,
                        external_ip,
                        &description,
                    )
                    .await;
                });
            }
        });
        Self {
            base_url,
            state,
            task,
        }
    }

    /// The control URL handed to clients.
    fn control_url(&self) -> String {
        format!("{}/ctl/IPConn", self.base_url)
    }

    /// The description URL for `gateway_from_location`.
    fn location(&self) -> String {
        format!("{}/desc.xml", self.base_url)
    }

    fn requests(&self) -> Vec<String> {
        self.state.lock().expect("state").requests.clone()
    }

    fn mappings(&self) -> Vec<((u16, String), (String, u16))> {
        self.state
            .lock()
            .expect("state")
            .mappings
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect()
    }

    fn stop(self) {
        self.task.abort();
    }
}

/// Reads one HTTP request and answers it.
async fn handle_http(
    stream: &mut TcpStream,
    state: Arc<Mutex<GatewayState>>,
    permanent_only: bool,
    external_ip: &str,
    description: &str,
) -> std::io::Result<()> {
    // Read the head.
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        let read = stream.read(&mut chunk).await?;
        buf.extend_from_slice(&chunk[..read]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || read == 0 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    let (head, rest) = match text.split("\r\n\r\n").next() {
        Some(head) => (head, &text[head.len() + 4..]),
        _ => (text.as_str(), ""),
    };
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or_default().to_owned();
    let mut content_length = 0usize;
    let mut action = String::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => content_length = value.trim().parse().unwrap_or(0),
            // The SOAPACTION value is a quoted string; strip the quotes for
            // action matching.
            "soapaction" => action = value.trim().trim_matches('"').to_owned(),
            _ => {}
        }
    }
    // Read the body to its declared length.
    let mut body = rest.to_owned();
    while body.len() < content_length {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        body.push_str(&String::from_utf8_lossy(&chunk[..read]));
    }
    let response = route(
        &request_line,
        &action,
        &body,
        &state,
        permanent_only,
        external_ip,
        description,
    );
    let allow = {
        let state = state.lock().expect("state");
        if action.ends_with("#AddPortMapping") {
            state.allow_add_response.clone()
        } else if action.ends_with("#DeletePortMapping") {
            state.allow_delete_response.clone()
        } else {
            None
        }
    };
    if let Some(allow) = allow {
        allow.cancelled().await;
    }
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

/// Builds the SOAP action answer for the fake gateway.
fn route(
    request_line: &str,
    action: &str,
    body: &str,
    state: &Arc<Mutex<GatewayState>>,
    permanent_only: bool,
    external_ip: &str,
    description: &str,
) -> String {
    let respond_xml = |status: &str, payload: String| {
        format!(
            "HTTP/1.1 {status}\r\n\
             Content-Type: text/xml; charset=\"utf-8\"\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             \r\n{}",
            payload.len(),
            payload
        )
    };
    let fault = |code: u32, text: &str| {
        respond_xml(
            "500 Internal Server Error",
            format!(
                "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>\
                 <s:Fault><detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\">\
                 <errorCode>{code}</errorCode><errorDescription>{text}</errorDescription>\
                 </UPnPError></detail></s:Fault></s:Body></s:Envelope>"
            ),
        )
    };
    if request_line.starts_with("GET ") {
        return respond_xml("200 OK", description.to_owned());
    }
    {
        let mut state = state.lock().expect("state");
        state.requests.push(format!("{action} {body}"));
    }
    let field = |name: &str| {
        body.split('<')
            .find(|chunk| chunk.starts_with(&format!("{name}>")))
            .and_then(|chunk| chunk.split(&format!("</{name}>")).next())
            .and_then(|chunk| chunk.strip_prefix(&format!("{name}>")))
            .unwrap_or_default()
            .to_owned()
    };
    if action.ends_with("#AddPortMapping") {
        let lease = field("NewLeaseDuration");
        if permanent_only && lease != "0" {
            return fault(725, "OnlyPermanentLeasesSupported");
        }
        let key = (
            field("NewExternalPort").parse().unwrap_or(0),
            field("NewProtocol"),
        );
        state.lock().expect("state").mappings.insert(
            key,
            (
                field("NewInternalClient"),
                field("NewInternalPort").parse().unwrap_or(0),
            ),
        );
        return respond_xml("200 OK", String::new());
    }
    if action.ends_with("#GetExternalIPAddress") {
        return respond_xml(
            "200 OK",
            format!(
                "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>\
                 <u:GetExternalIPAddressResponse xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">\
                 <NewExternalIPAddress>{external_ip}</NewExternalIPAddress>\
                 </u:GetExternalIPAddressResponse></s:Body></s:Envelope>"
            ),
        );
    }
    if action.ends_with("#GetSpecificPortMappingEntry") {
        let key = (
            field("NewExternalPort").parse().unwrap_or(0),
            field("NewProtocol"),
        );
        let stored = state.lock().expect("state").mappings.get(&key).cloned();
        return match stored {
            Some((client, internal)) => respond_xml(
                "200 OK",
                format!(
                    "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>\
                     <u:GetSpecificPortMappingEntryResponse xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">\
                     <NewInternalClient>{client}</NewInternalClient>\
                     <NewInternalPort>{internal}</NewInternalPort>\
                     </u:GetSpecificPortMappingEntryResponse></s:Body></s:Envelope>"
                ),
            ),
            None => fault(714, "NoSuchEntryInArray"),
        };
    }
    if action.ends_with("#DeletePortMapping") {
        let key = (
            field("NewExternalPort").parse().unwrap_or(0),
            field("NewProtocol"),
        );
        state.lock().expect("state").mappings.remove(&key);
        return respond_xml("200 OK", String::new());
    }
    fault(402, "InvalidArgs")
}

fn mapping_request(external_port: u16, internal_port: u16, lease: u32) -> MappingRequest {
    MappingRequest {
        external_port,
        protocol: Proto::Tcp,
        internal_port,
        internal_client: "127.0.0.1".into(),
        description: "ferrumgate".into(),
        lease_secs: lease,
    }
}

// -- fake SSDP responder --------------------------------------------------

/// A fake SSDP responder: answers unicast `M-SEARCH` probes with one
/// announcement pointing at `location`.
async fn spawn_fake_ssdp(location: String) -> (SocketAddrPair, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind ssdp");
    let addr = socket.local_addr().expect("ssdp addr");
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_for_task = Arc::clone(&seen);
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            let Ok((size, from)) = socket.recv_from(&mut buf).await else {
                return;
            };
            let packet = String::from_utf8_lossy(&buf[..size]).to_string();
            if !packet.starts_with("M-SEARCH") {
                continue;
            }
            seen_for_task.lock().expect("seen").push(packet);
            let answer = format!(
                "HTTP/1.1 200 OK\r\n\
                 CACHE-CONTROL: max-age=1800\r\n\
                 ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
                 USN: uuid:ferrumgate-test::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
                 EXT:\r\n\
                 SERVER: fake/1.0 UPnP/1.0\r\n\
                 LOCATION: {location}\r\n\
                 \r\n"
            );
            let _ = socket.send_to(answer.as_bytes(), from).await;
        }
    });
    ((addr, seen), task)
}

type SocketAddrPair = (std::net::SocketAddr, Arc<Mutex<Vec<String>>>);

// -- fake NAT-PMP gateway --------------------------------------------------

/// A fake NAT-PMP gateway: opcode 0 answers the WAN address, map requests
/// assign ports (echoing a requested port, else base + counter) and a
/// zero lifetime removes the mapping.
struct FakeNatPmp {
    addr: std::net::SocketAddr,
    state: Arc<Mutex<NatPmpState>>,
    task: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
struct NatPmpState {
    requests: Vec<Vec<u8>>,
    mappings: HashMap<u16, u16>,
    lease_limit: Option<u32>,
    reject_mapping: bool,
    hold_next_grant: Option<(tokio::sync::oneshot::Sender<()>, CancellationToken)>,
}

impl FakeNatPmp {
    async fn spawn(external_ip: [u8; 4], base_port: u16) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind natpmp");
        let addr = socket.local_addr().expect("natpmp addr");
        let state = Arc::new(Mutex::new(NatPmpState::default()));
        let state_for_task = Arc::clone(&state);
        let task = tokio::spawn(async move {
            let mut counter = 0u16;
            let mut buf = vec![0u8; 64];
            loop {
                let Ok((size, from)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                let request = buf[..size].to_vec();
                if request.first() != Some(&0) || request.len() < 2 {
                    continue;
                }
                let opcode = request[1];
                state_for_task
                    .lock()
                    .expect("state")
                    .requests
                    .push(request.clone());
                let answer = match opcode {
                    0 => {
                        let mut out = vec![0, 0x80, 0, 0];
                        out.extend_from_slice(&1234u32.to_be_bytes());
                        out.extend_from_slice(&external_ip);
                        out
                    }
                    1 | 2 => {
                        let internal = u16::from_be_bytes([request[4], request[5]]);
                        let requested = u16::from_be_bytes([request[6], request[7]]);
                        let mut lifetime =
                            u32::from_be_bytes([request[8], request[9], request[10], request[11]]);
                        if lifetime > 0 {
                            let (reject, limit) = {
                                let state = state_for_task.lock().expect("state");
                                (state.reject_mapping, state.lease_limit)
                            };
                            if reject {
                                let mut refused = vec![0, opcode | 0x80];
                                refused.extend_from_slice(
                                    &natpmp::RESULT_NOT_AUTHORIZED.to_be_bytes(),
                                );
                                refused.extend_from_slice(&1234u32.to_be_bytes());
                                let _ = socket.send_to(&refused, from).await;
                                continue;
                            }
                            lifetime = lifetime.min(limit.unwrap_or(lifetime));
                        }
                        let external = if lifetime == 0 {
                            state_for_task
                                .lock()
                                .expect("state")
                                .mappings
                                .remove(&internal);
                            0
                        } else if requested != 0 {
                            state_for_task
                                .lock()
                                .expect("state")
                                .mappings
                                .insert(internal, requested);
                            requested
                        } else {
                            counter += 1;
                            let assigned = base_port.wrapping_add(counter);
                            state_for_task
                                .lock()
                                .expect("state")
                                .mappings
                                .insert(internal, assigned);
                            assigned
                        };
                        let mut out = vec![0, opcode | 0x80, 0, 0];
                        out.extend_from_slice(&1234u32.to_be_bytes());
                        out.extend_from_slice(&internal.to_be_bytes());
                        out.extend_from_slice(&external.to_be_bytes());
                        out.extend_from_slice(&lifetime.to_be_bytes());
                        if lifetime > 0 {
                            let hold = state_for_task.lock().expect("state").hold_next_grant.take();
                            if let Some((applied, release)) = hold {
                                let _ = applied.send(());
                                release.cancelled().await;
                            }
                        }
                        out
                    }
                    _ => vec![0, opcode | 0x80, 0x00, 0x05, 0, 0, 0, 1],
                };
                let _ = socket.send_to(&answer, from).await;
            }
        });
        Self { addr, state, task }
    }

    fn mappings(&self) -> Vec<(u16, u16)> {
        self.state
            .lock()
            .expect("state")
            .mappings
            .iter()
            .map(|(key, value)| (*key, *value))
            .collect()
    }

    fn requests(&self) -> Vec<Vec<u8>> {
        self.state.lock().expect("state").requests.clone()
    }

    fn stop(self) {
        self.task.abort();
    }
}

fn token() -> CancellationToken {
    CancellationToken::new()
}

// -- §6 contract tests ------------------------------------------------------

#[tokio::test]
async fn soap_add_port_mapping_request_matches_upstream_contract() {
    let gateway_server = FakeGateway::spawn(false, "203.0.113.1").await;
    let gateway = Gateway::new(
        gateway_server.control_url(),
        "urn:schemas-upnp-org:service:WANIPConnection:1".into(),
    );
    gateway
        .add_port_mapping(
            &mapping_request(45_001, 10_000, 3600),
            Duration::from_secs(3),
            &token(),
        )
        .await
        .expect("add succeeds");
    let requests = gateway_server.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    let request = &requests[0];
    assert!(
        request.contains("urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping"),
        "SOAPACTION header: {request}"
    );
    assert!(
        request.contains(
            "<u:AddPortMapping xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">"
        ),
        "namespaced action: {request}"
    );
    assert!(
        request.contains("<NewRemoteHost></NewRemoteHost>"),
        "{request}"
    );
    assert!(
        request.contains("<NewExternalPort>45001</NewExternalPort>"),
        "{request}"
    );
    assert!(
        request.contains("<NewProtocol>TCP</NewProtocol>"),
        "{request}"
    );
    assert!(
        request.contains("<NewInternalPort>10000</NewInternalPort>"),
        "{request}"
    );
    assert!(
        request.contains("<NewInternalClient>127.0.0.1</NewInternalClient>"),
        "{request}"
    );
    assert!(request.contains("<NewEnabled>1</NewEnabled>"), "{request}");
    assert!(
        request.contains("<NewLeaseDuration>3600</NewLeaseDuration>"),
        "{request}"
    );
    // The gateway stored the mapping.
    assert_eq!(
        gateway_server.mappings(),
        vec![((45_001, "TCP".into()), ("127.0.0.1".into(), 10_000))],
    );
    // The external IP query reads the WAN address back.
    let ip = gateway
        .external_ip(Duration::from_secs(3), &token())
        .await
        .expect("external ip");
    assert_eq!(ip.to_string(), "203.0.113.1");
    // Deleting removes it again.
    gateway
        .delete_port_mapping(45_001, Proto::Tcp, Duration::from_secs(3), &token())
        .await
        .expect("delete succeeds");
    assert!(gateway_server.mappings().is_empty());
    // Querying an absent mapping reports None instead of failing.
    let stored = gateway
        .specific_mapping(45_001, Proto::Tcp, Duration::from_secs(3), &token())
        .await
        .expect("query succeeds");
    assert_eq!(stored, None);
    gateway_server.stop();
}

#[tokio::test]
async fn soap_error_725_falls_back_to_permanent_lease() {
    let gateway_server = FakeGateway::spawn(true, "203.0.113.1").await;
    let gateway = Gateway::new(
        gateway_server.control_url(),
        "urn:schemas-upnp-org:service:WANIPConnection:1".into(),
    );
    let permanent = gateway
        .add_port_mapping(
            &mapping_request(45_002, 10_000, 3600),
            Duration::from_secs(3),
            &token(),
        )
        .await
        .expect("725 fallback succeeds");
    assert!(permanent, "the gateway forced a permanent lease");
    let requests = gateway_server.requests();
    assert_eq!(
        requests.len(),
        2,
        "timed lease refused, permanent retried: {requests:?}"
    );
    assert!(
        requests[0].contains("<NewLeaseDuration>3600</NewLeaseDuration>"),
        "{requests:?}"
    );
    assert!(
        requests[1].contains("<NewLeaseDuration>0</NewLeaseDuration>"),
        "{requests:?}"
    );
    assert_eq!(gateway_server.mappings().len(), 1, "mapping stored");
    gateway_server.stop();
}

#[tokio::test]
async fn soap_external_ip_for_multi_nat_detection() {
    let server = FakeGateway::spawn(false, "203.0.113.9").await;
    let target = upnp::MappingTarget {
        upnp_gateway: None,
        upnp_control_url: Some(server.control_url()),
        natpmp_gateway: None,
        protocol: Proto::Udp,
        internal_ip: "127.0.0.1".parse().expect("ip"),
        internal_host: None,
        channel_port: 41_000,
        upnp_internal_port: 0,
        description: "multi-nat".into(),
    };
    let public: std::net::SocketAddr = "198.51.100.7:45000".parse().expect("public");
    // Gateway WAN IP (203.0.113.9) differs from the STUN public IP: second
    // NAT layer — only the channel port is mapped.
    let result = upnp::setup_mapping(
        &target,
        Some(public),
        true,
        Duration::from_secs(3),
        &token(),
    )
    .await
    .expect("mapping up");
    assert!(result.multi_nat);
    assert_eq!(
        result.external_port, 41_000,
        "channel port, not the public port"
    );
    assert_eq!(
        result.gateway_wan_ip,
        Some("203.0.113.9".parse().expect("ip"))
    );
    assert_eq!(result.backend, "upnp");
    server.stop();

    // Same WAN IP as the public source: the observed public port is used.
    let server = FakeGateway::spawn(false, "198.51.100.7").await;
    let target = upnp::MappingTarget {
        upnp_control_url: Some(server.control_url()),
        ..target
    };
    let result = upnp::setup_mapping(
        &target,
        Some(public),
        true,
        Duration::from_secs(3),
        &token(),
    )
    .await
    .expect("mapping up");
    assert!(!result.multi_nat);
    assert_eq!(result.external_port, 45_000, "the observed public port");
    assert_eq!(result.lease_secs, upnp::UPNP_LEASE_SECS);
    assert!(!result.permanent);
    server.stop();
}

#[tokio::test]
async fn natpmp_map_unmap_external_ip_roundtrip() {
    let server = FakeNatPmp::spawn([203, 0, 113, 7], 40_000).await;
    let token = token();
    // Opcode 0: the gateway's WAN address.
    let public = natpmp::public_address(server.addr, Duration::from_secs(3), &token)
        .await
        .expect("public address");
    assert_eq!(public.address.to_string(), "203.0.113.7");
    // Map with a requested port: it is granted verbatim.
    let answer = natpmp::map_port(
        server.addr,
        Proto::Udp,
        41_000,
        45_100,
        natpmp::SUGGESTED_LIFETIME_SECS,
        Duration::from_secs(3),
        &token,
    )
    .await
    .expect("map");
    assert_eq!(answer.internal_port, 41_000);
    assert_eq!(answer.external_port, 45_100);
    assert_eq!(answer.lifetime_secs, natpmp::SUGGESTED_LIFETIME_SECS);
    // Map with request 0: the gateway assigns one.
    let answer = natpmp::map_port(
        server.addr,
        Proto::Udp,
        41_001,
        0,
        natpmp::SUGGESTED_LIFETIME_SECS,
        Duration::from_secs(3),
        &token,
    )
    .await
    .expect("map");
    assert_eq!(answer.external_port, 40_001, "base + counter");
    let mut mappings = server.mappings();
    mappings.sort();
    assert_eq!(mappings, vec![(41_000, 45_100), (41_001, 40_001)]);
    // Lifetime 0 removes the mapping again.
    natpmp::unmap_port(
        server.addr,
        Proto::Udp,
        41_000,
        45_100,
        Duration::from_secs(3),
        &token,
    )
    .await
    .expect("unmap");
    assert_eq!(server.mappings(), vec![(41_001, 40_001)]);
    // The wire saw the delete as a zero-lifetime map request.
    let requests = server.requests();
    let delete = requests.last().expect("delete request");
    assert_eq!(&delete[8..12], &0u32.to_be_bytes());
    server.stop();
}

#[tokio::test]
async fn ssdp_unicast_search_finds_fake_responder() {
    let gateway_server = FakeGateway::spawn(false, "203.0.113.1").await;
    let ((ssdp_addr, seen), ssdp_task) = spawn_fake_ssdp(gateway_server.location()).await;
    let responses = upnp::ssdp::unicast_search(
        "127.0.0.1:0".parse().expect("bind"),
        ssdp_addr,
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        Duration::from_secs(2),
        &token(),
    )
    .await;
    assert_eq!(responses.len(), 1, "deduplicated to one location");
    assert_eq!(responses[0].location, gateway_server.location());
    let searches = seen.lock().expect("seen");
    assert_eq!(searches.len(), 1, "{searches:?}");
    assert!(searches[0].contains("M-SEARCH * HTTP/1.1"));
    assert!(
        searches[0].contains("HOST: 239.255.255.250:1900"),
        "{}",
        searches[0]
    );
    assert!(searches[0].contains("ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1"));
    ssdp_task.abort();
    gateway_server.stop();
}

#[tokio::test]
async fn gateway_from_location_selects_service_and_resolves_control_url() {
    let gateway_server = FakeGateway::spawn(false, "203.0.113.1").await;
    let gateway = upnp::gateway_from_location(
        &gateway_server.location(),
        "127.0.0.1".parse().expect("ip"),
        &token(),
    )
    .await
    .expect("gateway resolved");
    // WANIPConnection:2 beats WANPPPConnection:1 in the fake description.
    assert_eq!(
        gateway.service_type,
        "urn:schemas-upnp-org:service:WANIPConnection:2"
    );
    assert_eq!(gateway.control_url, gateway_server.control_url());
    gateway_server.stop();

    // A description whose control URL points elsewhere is rejected.
    let hostile = FakeGateway::spawn(false, "203.0.113.1").await;
    let base = hostile.base_url.clone();
    // Serve the hostile description through a direct control URL check:
    // resolving against a foreign gateway IP must fail.
    let error = upnp::gateway_from_location(
        &format!("{base}/desc.xml"),
        "203.0.113.50".parse().expect("ip"),
        &token(),
    )
    .await
    .expect_err("foreign gateway rejected");
    assert!(matches!(error, UpnpError::ForeignControlUrl(_)), "{error}");
    hostile.stop();
}

#[tokio::test]
async fn gateway_description_requires_a_direct_response() -> anyhow::Result<()> {
    let gateway = FakeGateway::spawn(false, "203.0.113.1").await;
    let location = gateway.location();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let response = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        let mut request = [0; 1024];
        assert!(socket.read(&mut request).await? > 0);
        socket
            .write_all(
                format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
    });
    let outcome = upnp::gateway_from_location(
        &format!("http://{address}/desc.xml"),
        "127.0.0.1".parse()?,
        &token(),
    )
    .await;
    response.await??;
    gateway.stop();
    assert!(matches!(outcome, Err(UpnpError::Http(_))), "{outcome:?}");
    Ok(())
}

#[tokio::test]
async fn gateway_description_bounds_a_chunked_response() -> anyhow::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let response = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        let mut request = [0; 1024];
        assert!(socket.read(&mut request).await? > 0);
        socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )
            .await?;
        let descriptor = format!(
            "<root><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>http://{address}/ctl</controlURL></service></root>"
        );
        let mut body = format!("{:x}\r\n{descriptor}\r\n", descriptor.len()).into_bytes();
        let padding = vec![b' '; 32 * 1024];
        for _ in 0..9 {
            body.extend_from_slice(b"8000\r\n");
            body.extend_from_slice(&padding);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(b"0\r\n\r\n");
        // The client may close the connection before the padding finishes.
        let _ = socket.write_all(&body).await;
        Ok::<_, std::io::Error>(())
    });
    let outcome = upnp::gateway_from_location(
        &format!("http://{address}/desc.xml"),
        "127.0.0.1".parse()?,
        &token(),
    )
    .await;
    response.await??;
    assert!(
        matches!(outcome, Err(UpnpError::Description { .. })),
        "{outcome:?}"
    );
    Ok(())
}

// -- runtime lifecycle tests -------------------------------------------------

fn channel_rule(upnp: bool, natpmp: bool) -> Rule {
    Rule {
        key: "ch1".into(),
        name: "channel".into(),
        enable: true,
        protocol: Proto::Udp,
        bind: Bind {
            mode: BindMode::Ip,
            ip: "127.0.0.1".into(),
            ..Bind::default()
        },
        local_port: 0,
        use_global_servers: false,
        stun_servers: vec!["placeholder".into()],
        heartbeat_interval: 500,
        stun_timeout: 800,
        retry_interval: 500,
        auto_retry: true,
        disable_check: true,
        upnp,
        natpmp,
        ..Rule::default()
    }
}

/// Starts a runtime with one rule over an enabled normalized config.
async fn started(
    rule: Rule,
) -> (
    Arc<Runtime>,
    watch::Sender<bool>,
    tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let config = normalize(FileConfig {
        settings: Settings {
            enable: true,
            addr_check_interval: 60,
            ..Settings::default()
        },
        rules: vec![rule],
    });
    let config = Arc::new(AsyncRwLock::new(config));
    let runtime = Arc::new(Runtime::new(config, None, None));
    let (drain_tx, drain_rx) = watch::channel(false);
    let task = tokio::spawn(Arc::clone(&runtime).run(drain_rx));
    (runtime, drain_tx, task)
}

#[tokio::test]
async fn upnp_mapping_lifecycle_maps_channel_port_and_cleans_up() {
    let gateway_server = FakeGateway::spawn(false, "127.0.0.1").await;
    let stun = FakeStun::udp().await;
    let mut rule = channel_rule(true, false);
    rule.stun_servers = vec![stun.udp_server()];
    rule.upnp_control_url = gateway_server.control_url();
    rule.upnp_local_host = "127.0.0.1".into();
    let (runtime, drain_tx, task) = started(rule).await;
    // The mapping appears at the gateway once the channel is mapped.
    let mapped = wait_until(|| !gateway_server.mappings().is_empty()).await;
    assert!(
        mapped,
        "UPnP mapping was never created: {:?}",
        gateway_server.mappings()
    );
    let public = runtime
        .snapshot()
        .entries
        .iter()
        .find(|entry| entry.key == "ch1")
        .and_then(|entry| entry.public_addr)
        .expect("channel mapped");
    let mappings = gateway_server.mappings();
    let ((external, proto), (client, internal)) = &mappings[0];
    assert_eq!(proto, "UDP");
    assert_eq!(
        *external,
        public.port(),
        "the observed public port is mapped"
    );
    assert_eq!(
        *internal,
        public.port(),
        "loopback echo: internal equals the channel port"
    );
    assert_eq!(client, "127.0.0.1");
    // Draining the module deletes the mapping again.
    drain_tx.send(true).expect("drain");
    task.await.expect("run task").expect("run ok");
    let cleaned = wait_until(|| gateway_server.mappings().is_empty()).await;
    assert!(
        cleaned,
        "mapping was never deleted: {:?}",
        gateway_server.mappings()
    );
    stun.stop();
    gateway_server.stop();
}

#[tokio::test]
async fn upnp_preserves_the_applied_mapping_when_shutdown_precedes_acknowledgment() {
    let gateway = FakeGateway::spawn(false, "127.0.0.1").await;
    let allow_add_response = CancellationToken::new();
    gateway.state.lock().expect("state").allow_add_response = Some(allow_add_response.clone());
    let local = "127.0.0.1:43210".parse().expect("local address");
    let target = upnp::MappingTarget {
        upnp_gateway: None,
        upnp_control_url: Some(gateway.control_url()),
        natpmp_gateway: None,
        protocol: Proto::Udp,
        internal_ip: std::net::Ipv4Addr::LOCALHOST.into(),
        internal_host: None,
        channel_port: 43210,
        upnp_internal_port: 0,
        description: "fixture mapping".into(),
    };
    let stopping = CancellationToken::new();
    let add = upnp::setup_mapping(
        &target,
        Some(local),
        true,
        upnp::control_timeout(),
        &stopping,
    );
    let stop = async {
        assert!(wait_until(|| !gateway.mappings().is_empty()).await);
        stopping.cancel();
        allow_add_response.cancel();
    };
    let (result, ()) = tokio::join!(add, stop);
    let applied = result.expect("keep acknowledgment of the already applied mapping");
    upnp::teardown_mapping(&target, &applied, upnp::control_timeout(), &token()).await;
    assert!(gateway.mappings().is_empty());
    gateway.stop();
}

#[tokio::test]
async fn tcp_rule_shutdown_joins_inflight_mapping_and_cleanup() -> anyhow::Result<()> {
    let gateway = FakeGateway::spawn(false, "127.0.0.1").await;
    let stun = FakeStun::tcp().await;
    let keep_alive = TcpListener::bind("127.0.0.1:0").await?;
    let add = CancellationToken::new();
    let delete = CancellationToken::new();
    {
        let mut state = gateway.state.lock().expect("state");
        state.allow_add_response = Some(add.clone());
        state.allow_delete_response = Some(delete.clone());
    }
    let mut rule = channel_rule(true, false);
    rule.protocol = Proto::Tcp;
    rule.stun_servers = vec![stun.tcp_addr().to_string()];
    rule.keep_alive_servers = vec![keep_alive.local_addr()?.to_string()];
    rule.upnp_control_url = gateway.control_url();
    let (runtime, drain, task) = started(rule).await;
    let (mut held, _) = tokio::time::timeout(Duration::from_secs(5), keep_alive.accept()).await??;
    assert!(wait_until(|| !gateway.mappings().is_empty()).await);
    let snapshot = runtime.snapshot();
    let local = snapshot.entries[0].local_addr.expect("bound TCP listener");
    let public = snapshot.entries[0].public_addr.expect("STUN response");
    assert_eq!(
        gateway.mappings(),
        vec![(
            (public.port(), "TCP".into()),
            ("127.0.0.1".into(), local.port())
        )]
    );

    drain.send(true)?;
    add.cancel();
    assert!(
        wait_until(|| gateway
            .requests()
            .iter()
            .any(|request| request.contains("#DeletePortMapping")))
        .await
    );
    assert!(
        !task.is_finished(),
        "shutdown must still own the pending delete"
    );
    assert!(TcpListener::bind(local).await.is_err());
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), held.read(&mut [0])).await??,
        0
    );
    delete.cancel();
    tokio::time::timeout(Duration::from_secs(10), task).await???;
    assert!(gateway.mappings().is_empty());
    assert!(runtime.snapshot().entries.is_empty());
    let _listener = TcpListener::bind(local).await?;
    stun.stop();
    gateway.stop();
    Ok(())
}

#[tokio::test]
async fn tcp_rule_replacements_wait_for_old_cleanup() -> anyhow::Result<()> {
    let gateway = FakeGateway::spawn(false, "127.0.0.1").await;
    let stun = FakeStun::tcp().await;
    let other = FakeStun::udp().await;
    let mut rule = channel_rule(true, false);
    rule.protocol = Proto::Tcp;
    rule.stun_servers = vec![stun.tcp_addr().to_string()];
    rule.upnp_control_url = gateway.control_url();
    let mut other_rule = channel_rule(false, false);
    other_rule.key = "other".into();
    other_rule.stun_servers = vec![other.udp_server()];
    let config = Arc::new(AsyncRwLock::new(normalize(FileConfig {
        settings: Settings {
            enable: true,
            ..Settings::default()
        },
        rules: vec![rule, other_rule],
    })));
    let runtime = Arc::new(Runtime::new(config.clone(), None, None));
    let (drain, stopping) = watch::channel(false);
    let task = tokio::spawn(runtime.clone().run(stopping));
    let count_actions = |action: &str| {
        gateway
            .requests()
            .iter()
            .filter(|request| request.contains(action))
            .count()
    };
    assert!(wait_until(|| count_actions("#AddPortMapping") == 1).await);
    assert!(wait_until(|| runtime.mapped_endpoint("other").is_some()).await);
    let other_endpoint = runtime.mapped_endpoint("other");

    let delete = CancellationToken::new();
    gateway.state.lock().expect("state").allow_delete_response = Some(delete.clone());
    let restart = tokio::spawn({
        let runtime = runtime.clone();
        async move { runtime.restart("ch1").await }
    });
    assert!(wait_until(|| count_actions("#DeletePortMapping") == 1).await);
    assert!(
        !restart.is_finished(),
        "restart must await its rule's delete"
    );
    assert_eq!(count_actions("#AddPortMapping"), 1);
    assert_eq!(runtime.mapped_endpoint("other"), other_endpoint);
    delete.cancel();
    assert!(tokio::time::timeout(Duration::from_secs(10), restart).await??);
    assert!(wait_until(|| count_actions("#AddPortMapping") == 2).await);
    assert_eq!(runtime.mapped_endpoint("other"), other_endpoint);

    let delete = CancellationToken::new();
    gateway.state.lock().expect("state").allow_delete_response = Some(delete.clone());
    config.write().await.rules[0].name = "replacement".into();
    (runtime.on_change_handle())();
    assert!(wait_until(|| count_actions("#DeletePortMapping") == 2).await);
    assert_eq!(runtime.snapshot().entries[0].name, "channel");
    assert_eq!(count_actions("#AddPortMapping"), 2);
    delete.cancel();
    assert!(wait_until(|| count_actions("#AddPortMapping") == 3).await);
    assert_eq!(runtime.snapshot().entries[0].name, "replacement");

    drain.send(true)?;
    tokio::time::timeout(Duration::from_secs(10), task).await???;
    assert!(gateway.mappings().is_empty());
    stun.stop();
    other.stop();
    gateway.stop();
    Ok(())
}

#[tokio::test]
async fn upnp_shutdown_does_not_retry_with_a_permanent_lease() {
    let gateway = FakeGateway::spawn(true, "127.0.0.1").await;
    let allow_add_response = CancellationToken::new();
    gateway.state.lock().expect("state").allow_add_response = Some(allow_add_response.clone());
    let control = Gateway::new(
        gateway.control_url(),
        "urn:schemas-upnp-org:service:WANIPConnection:1".into(),
    );
    let stopping = CancellationToken::new();
    let request = mapping_request(43210, 43210, upnp::UPNP_LEASE_SECS);
    let add = control.add_port_mapping(&request, upnp::control_timeout(), &stopping);
    let stop = async {
        assert!(wait_until(|| !gateway.requests().is_empty()).await);
        stopping.cancel();
        allow_add_response.cancel();
    };
    let (result, ()) = tokio::join!(add, stop);
    assert_eq!(result, Err(UpnpError::Cancelled));
    assert_eq!(gateway.requests().len(), 1);
    assert!(gateway.mappings().is_empty());
    gateway.stop();
}

#[tokio::test]
async fn natpmp_mapping_lifecycle_maps_channel_port_and_cleans_up() {
    let natpmp_server = FakeNatPmp::spawn([127, 0, 0, 1], 40_000).await;
    let stun = FakeStun::udp().await;
    let mut rule = channel_rule(false, true);
    rule.stun_servers = vec![stun.udp_server()];
    rule.natpmp_gateway = format!("127.0.0.1:{}", natpmp_server.addr.port());
    let (runtime, drain_tx, task) = started(rule).await;
    let mapped = wait_until(|| !natpmp_server.mappings().is_empty()).await;
    assert!(mapped, "NAT-PMP mapping was never created");
    let public = runtime
        .snapshot()
        .entries
        .iter()
        .find(|entry| entry.key == "ch1")
        .and_then(|entry| entry.public_addr)
        .expect("channel mapped");
    assert_eq!(
        natpmp_server.mappings(),
        vec![(public.port(), public.port())],
        "the requested public port is granted"
    );
    // The map request announced the observed public port.
    let requests = natpmp_server.requests();
    let map_request = requests
        .iter()
        .find(|request| request.len() == 12 && request[1] == natpmp::OP_MAP_UDP)
        .expect("map request seen");
    assert_eq!(
        &map_request[6..8],
        &public.port().to_be_bytes(),
        "requested external port"
    );
    drain_tx.send(true).expect("drain");
    task.await.expect("run task").expect("run ok");
    let cleaned = wait_until(|| natpmp_server.mappings().is_empty()).await;
    assert!(cleaned, "mapping was never deleted");
    stun.stop();
    natpmp_server.stop();
}

#[tokio::test]
async fn natpmp_shutdown_releases_an_inflight_grant_without_retransmitting() -> anyhow::Result<()> {
    // With a different gateway WAN address, the gateway chooses the port.
    // The release must use that granted port from the delayed reply.
    let gateway = FakeNatPmp::spawn([192, 0, 2, 5], 40_000).await;
    let stun = FakeStun::udp().await;
    let (applied, observed) = tokio::sync::oneshot::channel();
    let release = CancellationToken::new();
    gateway.state.lock().expect("gateway state").hold_next_grant = Some((applied, release.clone()));
    let mut rule = channel_rule(false, true);
    rule.stun_servers = vec![stun.udp_server()];
    rule.natpmp_gateway = gateway.addr.to_string();
    let (runtime, drain, mut task) = started(rule).await;
    tokio::time::timeout(Duration::from_secs(5), observed).await??;
    assert_eq!(gateway.mappings().len(), 1);
    let (internal, external) = gateway.mappings()[0];
    assert_eq!(external, 40_001);

    drain.send(true)?;
    // Hold the positive reply past the first retransmit interval.
    assert!(
        tokio::time::timeout(Duration::from_millis(300), &mut task)
            .await
            .is_err(),
        "drain returned before the gateway provided the grant"
    );
    release.cancel();
    tokio::time::timeout(Duration::from_secs(10), task).await???;

    let requests = gateway.requests();
    let port_writes: Vec<_> = requests
        .iter()
        .filter(|request| request.len() == 12)
        .collect();
    let expected = [
        natpmp::encode_map_request(Proto::Udp, internal, 0, natpmp::SUGGESTED_LIFETIME_SECS)
            .to_vec(),
        natpmp::encode_map_request(Proto::Udp, internal, external, 0).to_vec(),
    ];
    assert_eq!(port_writes, expected.iter().collect::<Vec<_>>());
    assert!(gateway.mappings().is_empty());
    assert!(runtime.snapshot().entries.is_empty());
    stun.stop();
    gateway.stop();
    Ok(())
}

#[tokio::test]
async fn upnp_permanent_lease_gateway_maps_after_725_fallback() {
    let gateway_server = FakeGateway::spawn(true, "127.0.0.1").await;
    let stun = FakeStun::udp().await;
    let mut rule = channel_rule(true, false);
    rule.stun_servers = vec![stun.udp_server()];
    rule.upnp_control_url = gateway_server.control_url();
    rule.upnp_local_host = "127.0.0.1".into();
    let (_runtime, drain_tx, task) = started(rule).await;
    let mapped = wait_until(|| !gateway_server.mappings().is_empty()).await;
    assert!(mapped, "mapping never appeared despite the 725 fallback");
    let requests = gateway_server.requests();
    assert!(
        requests
            .iter()
            .any(|r| r.contains("<NewLeaseDuration>0</NewLeaseDuration>")),
        "permanent lease retried: {requests:?}"
    );
    drain_tx.send(true).expect("drain");
    task.await.expect("run task").expect("run ok");
    stun.stop();
    gateway_server.stop();
}

#[tokio::test]
async fn configured_natpmp_releases_the_lease_before_resuming_outbound() -> anyhow::Result<()> {
    let gateway = FakeNatPmp::spawn([127, 0, 0, 1], 40_000).await;
    gateway.state.lock().expect("gateway state").lease_limit = Some(4);
    let stun = FakeStun::udp().await;
    let directory = tempfile::tempdir()?;
    let store = fg_config::ConfigStore::open(directory.path())?;
    let policy_for = |restricted| {
        let mut policy = fg_core::settings::Settings::default();
        policy.restrict_outbound = restricted;
        Arc::new(policy)
    };
    let (policy_tx, policy_rx) = watch::channel(policy_for(true));
    let (drain_tx, drain_rx) = watch::channel(false);
    let mut rule = channel_rule(false, true);
    rule.disable_forward = true;
    rule.stun_servers = vec![stun.udp_server()];
    rule.natpmp_gateway = gateway.addr.to_string();
    store.save(
        fg_stun::CONFIG_NAME,
        &FileConfig {
            settings: Settings {
                enable: true,
                ..Default::default()
            },
            rules: vec![rule],
        },
    )?;
    let module =
        fg_stun::Module::configured(store, fg_core::events::EventBus::default(), policy_rx)?
            .expect("explicit configuration");
    let runtime = module.runtime();
    let routes = module.routes_state();
    let task = tokio::spawn(fg_core::module::Module::run(module, drain_rx));
    assert!(runtime.mapped_endpoint("ch1").is_none());
    assert!(gateway.requests().is_empty());

    let restrict = |restricted| policy_tx.send_replace(policy_for(restricted));
    let lease_status = |expected| {
        let routes = Arc::clone(&routes);
        async move {
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    let rules = fg_stun::routes::managed_rules(Arc::clone(&routes)).await;
                    let rule = serde_json::to_value(&rules.0[0])?;
                    let lease = &rule["status"]["gatewayMapping"];
                    if lease["state"] == expected {
                        return Ok::<_, anyhow::Error>(lease.clone());
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await?
        }
    };
    assert!(lease_status("stopped").await?["externalPort"].is_null());
    restrict(false);
    let active = lease_status("active").await?;
    assert!(runtime.mapped_endpoint("ch1").is_some());
    assert_eq!(active["backend"], "natpmp");
    assert!(active["expiresAt"].is_string());
    let remaining = active["leaseRemainingMs"]
        .as_u64()
        .expect("remaining lease");
    let until_renewal = active["nextAttemptInMs"]
        .as_u64()
        .expect("renewal schedule");
    assert!((1..=4_000).contains(&remaining));
    assert!((1..=2_000).contains(&until_renewal));
    assert!(until_renewal < remaining);
    assert_eq!(
        active["externalPort"].as_u64(),
        gateway.mappings().first().map(|(_, port)| u64::from(*port))
    );
    gateway.state.lock().expect("gateway state").reject_mapping = true;
    let retry = lease_status("renewalRetry").await?;
    assert_eq!(retry["expiresAt"], active["expiresAt"]);
    assert!(
        retry["leaseRemainingMs"]
            .as_u64()
            .is_some_and(|ms| ms < remaining)
    );
    assert!(
        retry["nextAttemptInMs"]
            .as_u64()
            .is_some_and(|ms| ms <= 2_000)
    );
    let expired = lease_status("expired").await?;
    assert_eq!(expired["expiresAt"], active["expiresAt"]);
    assert!(expired["externalPort"].is_null());
    assert!(expired.get("leaseRemainingMs").is_none());
    restrict(true);
    assert!(
        wait_until(|| gateway.mappings().is_empty() && runtime.mapped_endpoint("ch1").is_none())
            .await
    );
    let stopped = lease_status("stopped").await?;
    assert!(stopped["expiresAt"].is_null());
    assert!(stopped.get("leaseRemainingMs").is_none());
    assert!(stopped.get("nextAttemptInMs").is_none());
    gateway.state.lock().expect("gateway state").reject_mapping = false;
    restrict(false);
    assert!(lease_status("active").await?["externalPort"].is_number());
    drain_tx.send(true)?;
    tokio::time::timeout(Duration::from_secs(10), task).await???;
    assert!(gateway.mappings().is_empty());
    stun.stop();
    gateway.stop();
    Ok(())
}

#[tokio::test]
async fn configured_upnp_maps_the_bound_channel_and_releases_it_on_pause() -> anyhow::Result<()> {
    let gateway = FakeGateway::spawn(false, "127.0.0.1").await;
    let stun = FakeStun::udp().await;
    let directory = tempfile::tempdir()?;
    let store = fg_config::ConfigStore::open(directory.path())?;
    let (policy, subscription) = watch::channel(Arc::new(fg_core::settings::Settings::default()));
    let (drain, stopping) = watch::channel(false);
    let mut rule = channel_rule(true, false);
    rule.name = "local <&> service".into();
    rule.disable_forward = true;
    rule.upnp_control_url = gateway.control_url();
    rule.upnp_gateway = "127.0.0.1".into();
    rule.stun_servers = vec![stun.udp_server()];
    store.save(
        fg_stun::CONFIG_NAME,
        &FileConfig {
            settings: Settings {
                enable: true,
                ..Default::default()
            },
            rules: vec![rule],
        },
    )?;
    let module =
        fg_stun::Module::configured(store, fg_core::events::EventBus::default(), subscription)?
            .expect("explicit configuration");
    let runtime = module.runtime();
    let task = tokio::spawn(fg_core::module::Module::run(module, stopping));
    assert!(wait_until(|| !gateway.mappings().is_empty()).await);
    let port = runtime
        .mapped_endpoint("ch1")
        .expect("mapped channel")
        .port();
    assert_eq!(
        gateway.mappings(),
        vec![((port, "UDP".into()), ("127.0.0.1".into(), port))]
    );
    assert!(
        gateway
            .requests()
            .iter()
            .any(|req| req.contains("local &lt;&amp;&gt; service"))
    );
    policy.send_modify(|settings| Arc::make_mut(settings).restrict_outbound = true);
    assert!(
        wait_until(|| gateway.mappings().is_empty() && runtime.mapped_endpoint("ch1").is_none())
            .await
    );
    drain.send(true)?;
    tokio::time::timeout(Duration::from_secs(10), task).await???;
    stun.stop();
    gateway.stop();
    Ok(())
}

#[tokio::test]
async fn upnp_keeps_an_external_port_owned_by_another_service() {
    let gateway = FakeGateway::spawn(false, "127.0.0.1").await;
    let existing = ((43210, "UDP".into()), ("127.0.0.2".into(), 33333));
    gateway
        .state
        .lock()
        .unwrap()
        .mappings
        .insert(existing.0.clone(), existing.1.clone());
    let mapping = upnp::MappingTarget {
        upnp_gateway: Some("127.0.0.1".parse().unwrap()),
        upnp_control_url: Some(gateway.control_url()),
        natpmp_gateway: None,
        protocol: Proto::Udp,
        internal_ip: "127.0.0.1".parse().unwrap(),
        internal_host: None,
        channel_port: 12345,
        upnp_internal_port: 0,
        description: "local service".into(),
    };
    let result = upnp::setup_mapping(
        &mapping,
        Some("127.0.0.1:43210".parse().unwrap()),
        true,
        Duration::from_secs(2),
        &CancellationToken::new(),
    )
    .await;
    assert!(matches!(result, Err(UpnpError::Soap(718, _))));
    assert_eq!(gateway.mappings(), vec![existing]);
    assert!(
        !gateway
            .requests()
            .iter()
            .any(|request| request.contains("AddPortMapping"))
    );
    gateway.stop();
}
