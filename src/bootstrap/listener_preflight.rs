use std::net::SocketAddr;

use fg_core::access_path::{PathRisk, RiskKind};
use socket2::{Domain, Protocol, Socket, Type};

/// Holds successful binds until the whole batch has been checked. TCP
/// sockets are never put into the listening state.
pub(super) fn probe(
    module: &str,
    fields: &[&str],
    tcp: Vec<SocketAddr>,
    udp: Vec<SocketAddr>,
) -> Vec<PathRisk> {
    probe_with_tcp_families(
        module,
        fields,
        tcp.into_iter().map(|addr| (addr, false)),
        udp,
    )
}

/// Applies the same IPv6-only policy as the directory Web listener.
pub(super) fn probe_with_tcp_families(
    module: &str,
    fields: &[&str],
    tcp: impl IntoIterator<Item = (SocketAddr, bool)>,
    udp: Vec<SocketAddr>,
) -> Vec<PathRisk> {
    let sockets = tcp
        .into_iter()
        .map(|(addr, ipv6_only)| (addr, ipv6_only, Type::STREAM, Protocol::TCP, "TCP"))
        .chain(
            udp.into_iter()
                .map(|addr| (addr, false, Type::DGRAM, Protocol::UDP, "UDP")),
        );
    let mut held = Vec::with_capacity(sockets.size_hint().0);
    let mut findings = Vec::new();
    for (address, ipv6_only, kind, protocol, name) in sockets {
        let reason = if address.port() == 0 {
            "port 0 selects a dynamic port and cannot be preflighted".to_owned()
        } else {
            let attempt = Socket::new(Domain::for_address(address), kind, Some(protocol)).and_then(
                |socket| {
                    if ipv6_only {
                        socket.set_only_v6(true)?;
                    }
                    socket.bind(&address.into())?;
                    Ok(socket)
                },
            );
            match attempt {
                Ok(socket) => {
                    held.push(socket);
                    continue;
                }
                Err(error) => error.to_string(),
            }
        };
        findings.push(PathRisk {
            kind: RiskKind::ListenUnavailable,
            hop: 0,
            module: module.to_owned(),
            fields: fields.iter().map(|field| (*field).to_owned()).collect(),
            addr: address.to_string(),
            error: format!("{name}: {reason}"),
        });
    }
    findings
}
