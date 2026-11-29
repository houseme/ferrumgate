//! Pure-Rust mDNS / DNS-SD packet encoder and responder advertising
//! `_smb._tcp.local.` on UDP `224.0.0.251:5353` (RFC 6762 / RFC 6763, WP-65).
//!
//! Gracefully degrades if multicast socket binding is unavailable (e.g. in
//! sandboxed environments or containers without host networking).

use std::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::{net::UdpSocket, task::JoinHandle};
use tokio_util::sync::CancellationToken;

use crate::model::limits;

/// DNS record types emitted for SMB DNS-SD discovery.
pub const DNS_TYPE_A: u16 = 1;
pub const DNS_TYPE_PTR: u16 = 12;
pub const DNS_TYPE_TXT: u16 = 16;
pub const DNS_TYPE_AAAA: u16 = 28;
pub const DNS_TYPE_SRV: u16 = 33;
pub const DNS_TYPE_ANY: u16 = 255;

/// DNS IN class (`0x0001`).
pub const DNS_CLASS_IN: u16 = 0x0001;
/// mDNS IN class with cache-flush bit set (`0x8001`, RFC 6762 §10.2).
pub const DNS_CLASS_IN_FLUSH: u16 = 0x8001;
/// DNS response flags: QR=1 (Response), AA=1 (Authoritative Answer).
pub const MDNS_RESPONSE_FLAGS: u16 = 0x8400;
/// DNS-SD service enumeration meta-query name (RFC 6763 §9).
pub const DNS_SD_SERVICES_ENUM: &str = "_services._dns-sd._udp.local.";

/// Parameters describing the SMB service advertised over mDNS / Bonjour.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MdnsConfig {
    /// Human-readable Bonjour instance name (e.g. `"FerrumGate"`).
    pub instance_name: String,
    /// Hostname label without `.local.` suffix (e.g. `"ferrumgate"`).
    pub hostname: String,
    /// SMB TCP port advertised in the SRV record.
    pub port: u16,
    /// IPv4 addresses published as `A` records.
    pub ipv4_addrs: Vec<Ipv4Addr>,
    /// IPv6 addresses published as `AAAA` records.
    pub ipv6_addrs: Vec<Ipv6Addr>,
    /// TXT record key/value strings (RFC 6763 §6).
    pub txt_records: Vec<String>,
    /// Record TTL in seconds (default 120s).
    pub ttl_secs: u32,
}

impl MdnsConfig {
    /// Builds a default mDNS configuration for the given port and addresses.
    pub fn new(
        instance_name: impl Into<String>,
        hostname: impl Into<String>,
        port: u16,
        ipv4_addrs: Vec<Ipv4Addr>,
        ipv6_addrs: Vec<Ipv6Addr>,
    ) -> Self {
        Self {
            instance_name: sanitize_label(instance_name.into(), "FerrumGate"),
            hostname: sanitize_hostname(hostname.into()),
            port,
            ipv4_addrs,
            ipv6_addrs,
            txt_records: Vec::new(),
            ttl_secs: limits::MDNS_TTL_SECS,
        }
    }

    /// Full DNS-SD service instance name: `<instance>._smb._tcp.local.`.
    pub fn service_instance_fqdn(&self) -> String {
        format!("{}.{}", self.instance_name, limits::MDNS_SERVICE_TYPE)
    }

    /// Full `.local.` host FQDN: `<hostname>.local.`.
    pub fn host_fqdn(&self) -> String {
        format!("{}.local.", self.hostname)
    }
}

/// Errors encountered when encoding a DNS-SD / mDNS wire packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MdnsEncodeError {
    EmptyName,
    LabelTooLong(usize),
    NameTooLong(usize),
    TxtEntryTooLong(usize),
}

impl fmt::Display for MdnsEncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyName => write!(f, "DNS name cannot be empty"),
            Self::LabelTooLong(n) => write!(f, "DNS label length {n} exceeds 63 bytes"),
            Self::NameTooLong(n) => write!(f, "DNS name length {n} exceeds 255 bytes"),
            Self::TxtEntryTooLong(n) => write!(f, "TXT record string length {n} exceeds 255 bytes"),
        }
    }
}

impl std::error::Error for MdnsEncodeError {}

/// Encodes a dotted DNS name (e.g. `_smb._tcp.local.`) into RFC 1035 wire labels.
pub fn encode_dns_name(name: &str, out: &mut Vec<u8>) -> Result<(), MdnsEncodeError> {
    let trimmed = name.trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(MdnsEncodeError::EmptyName);
    }
    let start = out.len();
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() {
            return Err(MdnsEncodeError::EmptyName);
        }
        if bytes.len() > 63 {
            return Err(MdnsEncodeError::LabelTooLong(bytes.len()));
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
    let written = out.len() - start;
    if written > 255 {
        return Err(MdnsEncodeError::NameTooLong(written));
    }
    Ok(())
}

/// Encodes an unsolicited mDNS DNS-SD announcement packet advertising
/// `_smb._tcp.local.` (PTR, SRV, TXT, A, and AAAA records).
pub fn encode_announcement(cfg: &MdnsConfig) -> Result<Vec<u8>, MdnsEncodeError> {
    encode_response(cfg, cfg.ttl_secs)
}

/// Encodes an mDNS goodbye packet (RFC 6762 §10.1, TTL = 0) withdrawing
/// `_smb._tcp.local.` records on shutdown.
pub fn encode_goodbye(cfg: &MdnsConfig) -> Result<Vec<u8>, MdnsEncodeError> {
    encode_response(cfg, 0)
}

fn encode_response(cfg: &MdnsConfig, ttl: u32) -> Result<Vec<u8>, MdnsEncodeError> {
    let instance_fqdn = cfg.service_instance_fqdn();
    let host_fqdn = cfg.host_fqdn();

    let mut answers = Vec::new();
    let mut ancount: u16 = 0;

    // 1. PTR: _services._dns-sd._udp.local. -> _smb._tcp.local. (shared, no cache-flush)
    {
        let mut rdata = Vec::new();
        encode_dns_name(limits::MDNS_SERVICE_TYPE, &mut rdata)?;
        push_rr(
            &mut answers,
            DNS_SD_SERVICES_ENUM,
            DNS_TYPE_PTR,
            DNS_CLASS_IN,
            ttl,
            &rdata,
        )?;
        ancount += 1;
    }

    // 2. PTR: _smb._tcp.local. -> <instance>._smb._tcp.local. (shared, no cache-flush)
    {
        let mut rdata = Vec::new();
        encode_dns_name(&instance_fqdn, &mut rdata)?;
        push_rr(
            &mut answers,
            limits::MDNS_SERVICE_TYPE,
            DNS_TYPE_PTR,
            DNS_CLASS_IN,
            ttl,
            &rdata,
        )?;
        ancount += 1;
    }

    // 3. SRV: <instance>._smb._tcp.local. -> priority 0, weight 0, port, <hostname>.local.
    {
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&0u16.to_be_bytes()); // priority
        rdata.extend_from_slice(&0u16.to_be_bytes()); // weight
        rdata.extend_from_slice(&cfg.port.to_be_bytes()); // port
        encode_dns_name(&host_fqdn, &mut rdata)?;
        push_rr(
            &mut answers,
            &instance_fqdn,
            DNS_TYPE_SRV,
            DNS_CLASS_IN_FLUSH,
            ttl,
            &rdata,
        )?;
        ancount += 1;
    }

    // 4. TXT: <instance>._smb._tcp.local. (RFC 6763 §6.1: single 0x00 byte if empty)
    {
        let mut rdata = Vec::new();
        if cfg.txt_records.is_empty() {
            rdata.push(0);
        } else {
            for entry in &cfg.txt_records {
                let bytes = entry.as_bytes();
                if bytes.len() > 255 {
                    return Err(MdnsEncodeError::TxtEntryTooLong(bytes.len()));
                }
                rdata.push(bytes.len() as u8);
                rdata.extend_from_slice(bytes);
            }
        }
        push_rr(
            &mut answers,
            &instance_fqdn,
            DNS_TYPE_TXT,
            DNS_CLASS_IN_FLUSH,
            ttl,
            &rdata,
        )?;
        ancount += 1;
    }

    // 5. A records: <hostname>.local. -> IPv4
    for v4 in &cfg.ipv4_addrs {
        push_rr(
            &mut answers,
            &host_fqdn,
            DNS_TYPE_A,
            DNS_CLASS_IN_FLUSH,
            ttl,
            &v4.octets(),
        )?;
        ancount += 1;
    }

    // 6. AAAA records: <hostname>.local. -> IPv6
    for v6 in &cfg.ipv6_addrs {
        push_rr(
            &mut answers,
            &host_fqdn,
            DNS_TYPE_AAAA,
            DNS_CLASS_IN_FLUSH,
            ttl,
            &v6.octets(),
        )?;
        ancount += 1;
    }

    let mut packet = Vec::with_capacity(12 + answers.len());
    packet.extend_from_slice(&0u16.to_be_bytes()); // ID = 0 for mDNS
    packet.extend_from_slice(&MDNS_RESPONSE_FLAGS.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes()); // QDCOUNT = 0
    packet.extend_from_slice(&ancount.to_be_bytes()); // ANCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    packet.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    packet.extend_from_slice(&answers);
    Ok(packet)
}

fn push_rr(
    out: &mut Vec<u8>,
    name: &str,
    rtype: u16,
    rclass: u16,
    ttl: u32,
    rdata: &[u8],
) -> Result<(), MdnsEncodeError> {
    encode_dns_name(name, out)?;
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&rclass.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    let rdlen =
        u16::try_from(rdata.len()).map_err(|_| MdnsEncodeError::NameTooLong(rdata.len()))?;
    out.extend_from_slice(&rdlen.to_be_bytes());
    out.extend_from_slice(rdata);
    Ok(())
}

/// Parses an incoming DNS query packet (QR=0) and returns `true` if any
/// question matches `_smb._tcp.local.`, `_services._dns-sd._udp.local.`,
/// `<instance>._smb._tcp.local.`, or `<hostname>.local.`.
pub fn matches_smb_query(packet: &[u8], cfg: &MdnsConfig) -> bool {
    if packet.len() < 12 {
        return false;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    // Must be a query (QR bit 15 == 0).
    if flags & 0x8000 != 0 {
        return false;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return false;
    }

    let instance_fqdn = cfg.service_instance_fqdn().to_lowercase();
    let host_fqdn = cfg.host_fqdn().to_lowercase();

    let mut offset = 12usize;
    for _ in 0..qdcount {
        let Some((qname, next_off)) = decode_dns_name(packet, offset, 0) else {
            return false;
        };
        if next_off + 4 > packet.len() {
            return false;
        }
        let qtype = u16::from_be_bytes([packet[next_off], packet[next_off + 1]]);
        offset = next_off + 4;

        let lower = qname.to_lowercase();
        let matched = match lower.as_str() {
            s if s == limits::MDNS_SERVICE_TYPE => {
                matches!(qtype, DNS_TYPE_PTR | DNS_TYPE_ANY)
            }
            s if s == DNS_SD_SERVICES_ENUM => matches!(qtype, DNS_TYPE_PTR | DNS_TYPE_ANY),
            s if s == instance_fqdn => {
                matches!(qtype, DNS_TYPE_SRV | DNS_TYPE_TXT | DNS_TYPE_ANY)
            }
            s if s == host_fqdn => matches!(qtype, DNS_TYPE_A | DNS_TYPE_AAAA | DNS_TYPE_ANY),
            _ => false,
        };
        if matched {
            return true;
        }
    }
    false
}

/// Decodes a DNS wire name (supporting RFC 1035 compression pointers with loop
/// guard) and returns `(fqdn_with_trailing_dot, offset_after_name_field)`.
pub fn decode_dns_name(packet: &[u8], start: usize, depth: usize) -> Option<(String, usize)> {
    if depth > 16 || start >= packet.len() {
        return None;
    }
    let mut labels = Vec::new();
    let mut pos = start;

    loop {
        let len = *packet.get(pos)?;
        if len == 0 {
            let after = pos + 1;
            if labels.is_empty() {
                return Some((".".to_string(), after));
            }
            return Some((format!("{}.", labels.join(".")), after));
        }
        if len & 0xC0 == 0xC0 {
            let next = *packet.get(pos + 1)?;
            let ptr = (usize::from(len & 0x3F) << 8) | usize::from(next);
            if ptr >= packet.len() {
                return None;
            }
            let (suffix, _) = decode_dns_name(packet, ptr, depth + 1)?;
            let suffix = suffix.trim_end_matches('.');
            if !suffix.is_empty() {
                labels.push(suffix.to_string());
            }
            return Some((format!("{}.", labels.join(".")), pos + 2));
        }
        if len & 0xC0 != 0 {
            return None;
        }
        let label_len = usize::from(len);
        pos += 1;
        let slice = packet.get(pos..pos + label_len)?;
        labels.push(String::from_utf8_lossy(slice).into_owned());
        pos += label_len;
        if pos > packet.len() {
            return None;
        }
    }
}

/// Live handle for the mDNS responder background task.
pub struct MdnsResponder {
    active: bool,
    error: Option<String>,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl MdnsResponder {
    /// Starts an mDNS responder advertising `cfg` on `224.0.0.251:5353`.
    ///
    /// Never returns an error if multicast UDP bind/join is blocked by the
    /// host or sandbox: instead records `active = false` and `error = Some(...)`
    /// for graceful degradation.
    pub fn start(cfg: MdnsConfig, parent_cancel: CancellationToken) -> Self {
        let cancel = parent_cancel.child_token();
        let announcement = match encode_announcement(&cfg) {
            Ok(pkt) => pkt,
            Err(err) => {
                return Self {
                    active: false,
                    error: Some(format!("mDNS packet encoding failed: {err}")),
                    cancel,
                    task: None,
                };
            }
        };
        let goodbye = encode_goodbye(&cfg).unwrap_or_default();

        let socket = match bind_mdns_socket() {
            Ok(sock) => sock,
            Err(err) => {
                tracing::warn!(%err, "mDNS multicast bind unavailable; continuing without Bonjour broadcast");
                return Self {
                    active: false,
                    error: Some(err),
                    cancel,
                    task: None,
                };
            }
        };

        let task_cancel = cancel.clone();
        let dest = SocketAddr::V4(SocketAddrV4::new(
            limits::MDNS_MULTICAST_V4,
            limits::MDNS_PORT,
        ));
        let refresh_interval = Duration::from_secs((u64::from(cfg.ttl_secs) / 2).max(15));

        let task = tokio::spawn(async move {
            let _ = socket.send_to(&announcement, dest).await;
            let mut buf = [0u8; 4096];
            let mut ticker = tokio::time::interval(refresh_interval);
            ticker.tick().await; // consume immediate first tick

            loop {
                tokio::select! {
                    () = task_cancel.cancelled() => {
                        if !goodbye.is_empty() {
                            let _ = socket.send_to(&goodbye, dest).await;
                        }
                        break;
                    }
                    _ = ticker.tick() => {
                        let _ = socket.send_to(&announcement, dest).await;
                    }
                    recv = socket.recv_from(&mut buf) => {
                        if let Ok((n, _src)) = recv
                            && matches_smb_query(&buf[..n], &cfg)
                        {
                            let _ = socket.send_to(&announcement, dest).await;
                        }
                    }
                }
            }
        });

        Self {
            active: true,
            error: None,
            cancel,
            task: Some(task),
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Stops the responder task and waits for its goodbye broadcast to finish.
    pub async fn stop(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
    }
}

fn bind_mdns_socket() -> Result<UdpSocket, String> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| format!("create mDNS UDP socket: {e}"))?;
    sock.set_reuse_address(true)
        .map_err(|e| format!("SO_REUSEADDR: {e}"))?;
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "linux"))]
    {
        let _ = sock.set_reuse_port(true);
    }
    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, limits::MDNS_PORT);
    sock.bind(&bind_addr.into())
        .map_err(|e| format!("bind 0.0.0.0:5353: {e}"))?;
    sock.join_multicast_v4(&limits::MDNS_MULTICAST_V4, &Ipv4Addr::UNSPECIFIED)
        .map_err(|e| format!("join multicast 224.0.0.251: {e}"))?;
    let _ = sock.set_multicast_ttl_v4(255);
    let _ = sock.set_multicast_loop_v4(true);
    sock.set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking: {e}"))?;

    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock).map_err(|e| format!("tokio UdpSocket::from_std: {e}"))
}

fn sanitize_label(raw: String, fallback: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control() && *c != '.')
        .take(63)
        .collect();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

fn sanitize_hostname(raw: String) -> String {
    let stripped = raw
        .trim()
        .trim_end_matches(".local.")
        .trim_end_matches(".local");
    let cleaned: String = stripped
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(63)
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "ferrumgate".to_string()
    } else {
        trimmed.to_lowercase()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper to walk all answer RRs in an encoded mDNS response packet.
    #[derive(Debug)]
    struct ParsedRr {
        name: String,
        rtype: u16,
        rclass: u16,
        ttl: u32,
        rdata: Vec<u8>,
    }

    fn parse_response_rrs(pkt: &[u8]) -> (u16, Vec<ParsedRr>) {
        assert!(pkt.len() >= 12);
        let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
        let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
        let mut off = 12;
        let mut rrs = Vec::new();
        for _ in 0..ancount {
            let (name, next) = decode_dns_name(pkt, off, 0).expect("valid rr name");
            let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
            let rclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
            let ttl =
                u32::from_be_bytes([pkt[next + 4], pkt[next + 5], pkt[next + 6], pkt[next + 7]]);
            let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
            let rdata = pkt[next + 10..next + 10 + rdlen].to_vec();
            off = next + 10 + rdlen;
            rrs.push(ParsedRr {
                name,
                rtype,
                rclass,
                ttl,
                rdata,
            });
        }
        assert_eq!(off, pkt.len(), "no trailing garbage bytes");
        (flags, rrs)
    }

    #[test]
    fn mdns_announcement_encodes_ptr_srv_txt_a_aaaa() {
        let mut cfg = MdnsConfig::new(
            "FerrumGate",
            "nas01",
            445,
            vec![Ipv4Addr::new(192, 168, 1, 10)],
            vec![Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)],
        );
        cfg.txt_records = vec!["path=/".to_string()];

        let pkt = encode_announcement(&cfg).expect("encode announcement");
        let (flags, rrs) = parse_response_rrs(&pkt);
        assert_eq!(flags, MDNS_RESPONSE_FLAGS);
        assert_eq!(rrs.len(), 6);

        // 0: _services._dns-sd._udp.local. PTR _smb._tcp.local.
        assert_eq!(rrs[0].name, DNS_SD_SERVICES_ENUM);
        assert_eq!(rrs[0].rtype, DNS_TYPE_PTR);
        assert_eq!(rrs[0].rclass, DNS_CLASS_IN);
        assert_eq!(rrs[0].ttl, 120);

        // 1: _smb._tcp.local. PTR FerrumGate._smb._tcp.local.
        assert_eq!(rrs[1].name, "_smb._tcp.local.");
        assert_eq!(rrs[1].rtype, DNS_TYPE_PTR);
        assert_eq!(rrs[1].rclass, DNS_CLASS_IN);
        let (ptr_target, _) = decode_dns_name(&rrs[1].rdata, 0, 0).unwrap();
        assert_eq!(ptr_target, "FerrumGate._smb._tcp.local.");

        // 2: SRV port 445 -> nas01.local.
        assert_eq!(rrs[2].name, "FerrumGate._smb._tcp.local.");
        assert_eq!(rrs[2].rtype, DNS_TYPE_SRV);
        assert_eq!(rrs[2].rclass, DNS_CLASS_IN_FLUSH);
        let srv_port = u16::from_be_bytes([rrs[2].rdata[4], rrs[2].rdata[5]]);
        assert_eq!(srv_port, 445);
        let (srv_target, _) = decode_dns_name(&rrs[2].rdata, 6, 0).unwrap();
        assert_eq!(srv_target, "nas01.local.");

        // 3: TXT
        assert_eq!(rrs[3].rtype, DNS_TYPE_TXT);
        assert_eq!(rrs[3].rdata, b"\x06path=/");

        // 4: A -> 192.168.1.10
        assert_eq!(rrs[4].name, "nas01.local.");
        assert_eq!(rrs[4].rtype, DNS_TYPE_A);
        assert_eq!(rrs[4].rdata, [192, 168, 1, 10]);

        // 5: AAAA -> fe80::1
        assert_eq!(rrs[5].name, "nas01.local.");
        assert_eq!(rrs[5].rtype, DNS_TYPE_AAAA);
        assert_eq!(
            rrs[5].rdata,
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).octets()
        );
    }

    #[test]
    fn mdns_goodbye_sets_zero_ttl() {
        let cfg = MdnsConfig::new(
            "FerrumGate",
            "nas01",
            4445,
            vec![Ipv4Addr::LOCALHOST],
            vec![],
        );
        let pkt = encode_goodbye(&cfg).expect("encode goodbye");
        let (_, rrs) = parse_response_rrs(&pkt);
        assert!(rrs.iter().all(|rr| rr.ttl == 0));
    }

    #[test]
    fn mdns_query_matching_distinguishes_smb_and_other_services() {
        let cfg = MdnsConfig::new(
            "FerrumGate",
            "nas01",
            445,
            vec![Ipv4Addr::LOCALHOST],
            vec![],
        );

        let make_query = |qname: &str, qtype: u16| -> Vec<u8> {
            let mut pkt = vec![
                0x00, 0x00, // ID
                0x00, 0x00, // Flags: standard query (QR=0)
                0x00, 0x01, // QDCOUNT=1
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ];
            encode_dns_name(qname, &mut pkt).unwrap();
            pkt.extend_from_slice(&qtype.to_be_bytes());
            pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
            pkt
        };

        assert!(matches_smb_query(
            &make_query("_smb._tcp.local.", DNS_TYPE_PTR),
            &cfg
        ));
        assert!(matches_smb_query(
            &make_query("ferrumgate._smb._tcp.local.", DNS_TYPE_SRV),
            &cfg
        ));
        assert!(matches_smb_query(
            &make_query("nas01.local.", DNS_TYPE_A),
            &cfg
        ));
        assert!(!matches_smb_query(
            &make_query("_http._tcp.local.", DNS_TYPE_PTR),
            &cfg
        ));

        // Response packet (QR=1) is ignored to prevent broadcast storms.
        let resp = encode_announcement(&cfg).unwrap();
        assert!(!matches_smb_query(&resp, &cfg));
    }

    #[test]
    fn encode_dns_name_rejects_overlong_and_empty_labels() {
        let mut buf = Vec::new();
        assert_eq!(
            encode_dns_name("", &mut buf),
            Err(MdnsEncodeError::EmptyName)
        );
        assert_eq!(
            encode_dns_name(&format!("{}.local.", "a".repeat(64)), &mut buf),
            Err(MdnsEncodeError::LabelTooLong(64))
        );
    }
}
