//! Magic packet construction, MAC parsing, broadcast discovery, and UDP wake sender.

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::Arc;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::OnceCell;

use crate::model::limits;

/// A validated 6-byte Ethernet MAC address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    pub const fn bytes(self) -> [u8; 6] {
        self.0
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

/// Errors returned during MAC parsing or packet transmission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WakeError {
    InvalidMac(String),
    EmptyMacs,
    EmptyTargets,
    InvalidRepeat(u8),
    SendFailed(String),
}

impl fmt::Display for WakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMac(raw) => write!(f, "invalid MAC address: {raw}"),
            Self::EmptyMacs => write!(f, "at least one MAC address is required"),
            Self::EmptyTargets => write!(f, "at least one broadcast target is required"),
            Self::InvalidRepeat(n) => {
                write!(
                    f,
                    "repeat must be between 1 and {}, got {n}",
                    limits::MAX_REPEAT
                )
            }
            Self::SendFailed(msg) => write!(f, "failed to send magic packet: {msg}"),
        }
    }
}

impl std::error::Error for WakeError {}

/// Parse a MAC address in `AA:BB:CC:DD:EE:FF`, `AA-BB-CC-DD-EE-FF`,
/// `AABB.CCDD.EEFF`, or bare 12-hex `AABBCCDDEEFF` format.
pub fn parse_mac(raw: &str) -> Result<Mac, WakeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(WakeError::InvalidMac(raw.to_string()));
    }

    let hex: String = if trimmed.len() == 17 && (trimmed.contains(':') || trimmed.contains('-')) {
        let sep = if trimmed.contains(':') { ':' } else { '-' };
        let parts: Vec<&str> = trimmed.split(sep).collect();
        if parts.len() != 6 || parts.iter().any(|p| p.len() != 2) {
            return Err(WakeError::InvalidMac(raw.to_string()));
        }
        parts.concat()
    } else if trimmed.len() == 14 && trimmed.contains('.') {
        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.len() != 3 || parts.iter().any(|p| p.len() != 4) {
            return Err(WakeError::InvalidMac(raw.to_string()));
        }
        parts.concat()
    } else if trimmed.len() == 12 {
        trimmed.to_string()
    } else {
        return Err(WakeError::InvalidMac(raw.to_string()));
    };

    if hex.len() != 12 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(WakeError::InvalidMac(raw.to_string()));
    }

    let mut out = [0u8; 6];
    for (idx, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let pair =
            std::str::from_utf8(chunk).map_err(|_| WakeError::InvalidMac(raw.to_string()))?;
        out[idx] =
            u8::from_str_radix(pair, 16).map_err(|_| WakeError::InvalidMac(raw.to_string()))?;
    }
    Ok(Mac(out))
}

/// Build the 102-byte Wake-on-LAN magic packet: 6 × `0xFF` followed by 16 × MAC.
pub fn magic_packet(mac: [u8; 6]) -> [u8; 102] {
    let mut pkt = [0u8; 102];
    pkt[..6].fill(0xFF);
    for i in 0..16 {
        let offset = 6 + i * 6;
        pkt[offset..offset + 6].copy_from_slice(&mac);
    }
    pkt
}

/// Discover broadcast IPv4 addresses: always includes `255.255.255.255` plus
/// every non-loopback active interface's IPv4 broadcast address.
pub fn discover_broadcast_ips() -> Vec<Ipv4Addr> {
    let mut set = BTreeSet::new();
    set.insert(Ipv4Addr::BROADCAST);

    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if iface.is_loopback() {
                continue;
            }
            if let if_addrs::IfAddr::V4(v4) = iface.addr {
                if let Some(bcast) = v4.broadcast {
                    if !bcast.is_unspecified() && !bcast.is_loopback() {
                        set.insert(bcast);
                    }
                } else {
                    // Fallback: compute directed broadcast from addr | !netmask.
                    let addr_bits = u32::from(v4.ip);
                    let mask_bits = u32::from(v4.netmask);
                    if mask_bits != 0 && mask_bits != u32::MAX {
                        let bcast = Ipv4Addr::from(addr_bits | !mask_bits);
                        if !bcast.is_unspecified() && !bcast.is_loopback() {
                            set.insert(bcast);
                        }
                    }
                }
            }
        }
    }

    set.into_iter().collect()
}

/// Resolve target socket addresses for a device's configured `broadcast_ips` and `port`.
/// When `broadcast_ips` is empty, discovers `255.255.255.255` and active interface broadcasts.
pub fn resolve_targets(broadcast_ips: &[String], port: u16) -> Result<Vec<SocketAddr>, WakeError> {
    let port = if port == 0 {
        limits::DEFAULT_PORT
    } else {
        port
    };
    if broadcast_ips.is_empty() {
        return Ok(discover_broadcast_ips()
            .into_iter()
            .map(|ip| SocketAddr::V4(SocketAddrV4::new(ip, port)))
            .collect());
    }

    let mut targets = Vec::with_capacity(broadcast_ips.len());
    for raw in broadcast_ips {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(sock) = trimmed.parse::<SocketAddr>() {
            targets.push(sock);
        } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
            targets.push(SocketAddr::new(ip, port));
        } else {
            return Err(WakeError::SendFailed(format!(
                "invalid broadcast address: {trimmed}"
            )));
        }
    }
    if targets.is_empty() {
        return Ok(discover_broadcast_ips()
            .into_iter()
            .map(|ip| SocketAddr::V4(SocketAddrV4::new(ip, port)))
            .collect());
    }
    Ok(targets)
}

/// Summary of a wake attempt.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WakeResult {
    pub packets_sent: usize,
    pub targets: Vec<String>,
    pub macs: Vec<String>,
    pub repeat: u8,
}

/// Boxed future helper for injectable async senders.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Abstraction for sending UDP magic packets, injectable for deterministic tests.
pub trait PacketSender: Send + Sync {
    fn send_packet<'a>(
        &'a self,
        target: SocketAddr,
        packet: &'a [u8; 102],
    ) -> BoxFuture<'a, Result<(), WakeError>>;
}

/// Real UDP broadcast sender using `socket2` with `SO_BROADCAST`.
#[derive(Debug)]
pub struct UdpBroadcastSender {
    ipv4: OnceCell<UdpSocket>,
    ipv6: OnceCell<UdpSocket>,
    broadcast: bool,
}

impl Default for UdpBroadcastSender {
    fn default() -> Self {
        Self::new(true)
    }
}

impl UdpBroadcastSender {
    fn new(broadcast: bool) -> Self {
        Self {
            ipv4: OnceCell::new(),
            ipv6: OnceCell::new(),
            broadcast,
        }
    }

    pub(crate) fn unicast() -> Self {
        Self::new(false)
    }

    fn create_udp_socket(&self, is_v6: bool) -> Result<UdpSocket, WakeError> {
        let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
            .map_err(|e| WakeError::SendFailed(format!("create socket: {e}")))?;
        socket
            .set_nonblocking(true)
            .map_err(|e| WakeError::SendFailed(format!("set nonblocking: {e}")))?;
        if !is_v6 && self.broadcast {
            socket
                .set_broadcast(true)
                .map_err(|e| WakeError::SendFailed(format!("set SO_BROADCAST: {e}")))?;
        }
        let bind_addr: SocketAddr = if is_v6 {
            SocketAddr::from(([0u16; 8], 0))
        } else {
            SocketAddr::from(([0u8; 4], 0))
        };
        socket
            .bind(&bind_addr.into())
            .map_err(|e| WakeError::SendFailed(format!("bind socket: {e}")))?;
        let std_sock: std::net::UdpSocket = socket.into();
        UdpSocket::from_std(std_sock)
            .map_err(|e| WakeError::SendFailed(format!("tokio udp socket: {e}")))
    }
}

impl PacketSender for UdpBroadcastSender {
    fn send_packet<'a>(
        &'a self,
        target: SocketAddr,
        packet: &'a [u8; 102],
    ) -> BoxFuture<'a, Result<(), WakeError>> {
        Box::pin(async move {
            let ipv6 = target.is_ipv6();
            let socket = if ipv6 { &self.ipv6 } else { &self.ipv4 };
            let socket = socket
                .get_or_try_init(|| async { self.create_udp_socket(ipv6) })
                .await?;
            let written = socket
                .send_to(packet, target)
                .await
                .map_err(|e| WakeError::SendFailed(format!("send_to {target}: {e}")))?;
            if written != packet.len() {
                return Err(WakeError::SendFailed(format!(
                    "short UDP send to {target}: wrote {written} of {}",
                    packet.len()
                )));
            }
            Ok(())
        })
    }
}

/// Send Wake-on-LAN magic packets using the real UDP broadcast sender.
pub async fn wake(
    macs: &[Mac],
    broadcast: &[SocketAddr],
    repeat: u8,
) -> Result<WakeResult, WakeError> {
    let sender = UdpBroadcastSender::default();
    wake_with_sender(&sender, macs, broadcast, repeat).await
}

/// Send Wake-on-LAN magic packets using a caller-supplied `PacketSender`.
///
/// Sends each MAC `repeat` times to each broadcast target. Succeeds as long as
/// at least one target succeeds (matching multi-interface best-effort behavior)
/// and returns an error only if every send fails.
pub async fn wake_with_sender(
    sender: &dyn PacketSender,
    macs: &[Mac],
    broadcast: &[SocketAddr],
    repeat: u8,
) -> Result<WakeResult, WakeError> {
    if macs.is_empty() {
        return Err(WakeError::EmptyMacs);
    }
    if broadcast.is_empty() {
        return Err(WakeError::EmptyTargets);
    }
    if repeat == 0 || repeat > limits::MAX_REPEAT {
        return Err(WakeError::InvalidRepeat(repeat));
    }

    let mut packets_sent = 0usize;
    let mut last_err: Option<WakeError> = None;

    for mac in macs {
        let packet = magic_packet(mac.bytes());
        for _ in 0..repeat {
            for &target in broadcast {
                match sender.send_packet(target, &packet).await {
                    Ok(()) => packets_sent += 1,
                    Err(err) => last_err = Some(err),
                }
            }
        }
    }

    if packets_sent == 0 {
        return Err(last_err.unwrap_or_else(|| WakeError::SendFailed("no packets sent".into())));
    }

    Ok(WakeResult {
        packets_sent,
        targets: broadcast.iter().map(ToString::to_string).collect(),
        macs: macs.iter().map(ToString::to_string).collect(),
        repeat,
    })
}

/// Convenience helper for wrapping a custom sender in an `Arc`.
pub fn default_sender() -> Arc<dyn PacketSender> {
    Arc::new(UdpBroadcastSender::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn parse_mac_formats() {
        let expected = Mac([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        assert_eq!(parse_mac("aa:bb:cc:dd:ee:ff").unwrap(), expected);
        assert_eq!(parse_mac("AA-BB-CC-DD-EE-FF").unwrap(), expected);
        assert_eq!(parse_mac("aabbccddeeff").unwrap(), expected);
        assert_eq!(parse_mac("AABB.CCDD.EEFF").unwrap(), expected);
        assert_eq!(expected.to_string(), "AA:BB:CC:DD:EE:FF");

        assert!(parse_mac("").is_err());
        assert!(parse_mac("AA:BB:CC:DD:EE").is_err());
        assert!(parse_mac("GG:BB:CC:DD:EE:FF").is_err());
        assert!(parse_mac("AA:BB-CC:DD:EE:FF").is_err());
    }

    #[test]
    fn magic_packet_bytes() {
        let mac = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB];
        let pkt = magic_packet(mac);
        assert_eq!(pkt.len(), 102);
        assert_eq!(&pkt[..6], &[0xFF; 6]);
        for i in 0..16 {
            let start = 6 + i * 6;
            assert_eq!(&pkt[start..start + 6], &mac);
        }
    }

    #[test]
    fn discover_broadcast_includes_global_broadcast() {
        let ips = discover_broadcast_ips();
        assert!(ips.contains(&Ipv4Addr::BROADCAST));
    }

    struct RecordingSender {
        sent: Mutex<Vec<(SocketAddr, [u8; 102])>>,
    }

    impl PacketSender for RecordingSender {
        fn send_packet<'a>(
            &'a self,
            target: SocketAddr,
            packet: &'a [u8; 102],
        ) -> BoxFuture<'a, Result<(), WakeError>> {
            self.sent.lock().unwrap().push((target, *packet));
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn wake_with_injectable_sender_counts_macs_targets_repeat() {
        let sender = RecordingSender {
            sent: Mutex::new(Vec::new()),
        };
        let macs = vec![
            parse_mac("00:11:22:33:44:55").unwrap(),
            parse_mac("66:77:88:99:AA:BB").unwrap(),
        ];
        let targets = vec![
            "127.0.0.1:9".parse().unwrap(),
            "255.255.255.255:9".parse().unwrap(),
        ];
        let res = wake_with_sender(&sender, &macs, &targets, 3).await.unwrap();
        assert_eq!(res.packets_sent, 12);
        assert_eq!(sender.sent.lock().unwrap().len(), 12);
    }
}
