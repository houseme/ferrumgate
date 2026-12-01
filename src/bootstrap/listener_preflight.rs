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
    let mut held = Vec::with_capacity(tcp.len() + udp.len());
    let mut findings = Vec::new();
    for (addresses, kind, protocol, name) in [
        (tcp, Type::STREAM, Protocol::TCP, "TCP"),
        (udp, Type::DGRAM, Protocol::UDP, "UDP"),
    ] {
        for address in addresses {
            let reason = if address.port() == 0 {
                "port 0 selects a dynamic port and cannot be preflighted".to_owned()
            } else {
                let attempt = Socket::new(Domain::for_address(address), kind, Some(protocol))
                    .and_then(|socket| {
                        socket.bind(&address.into())?;
                        Ok(socket)
                    });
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
    }
    findings
}
