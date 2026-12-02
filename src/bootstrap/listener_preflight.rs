use std::net::SocketAddr;

use axum::http::{HeaderMap, HeaderValue, StatusCode};
use data_encoding::BASE64URL_NOPAD;
use fg_admin::ApiError;
use fg_core::access_path::{PathRisk, RiskKind};
use hmac::{KeyInit, Mac, SimpleHmac};
use sha2::Sha256;
use socket2::{Domain, Protocol, Socket, Type};

pub(super) fn preview_mac(
    domain: &[u8],
    key: &[u8],
    raw: Option<&[u8]>,
    enable: bool,
    keys: &[String],
) -> SimpleHmac<Sha256> {
    let mut mac = SimpleHmac::<Sha256>::new_from_slice(key).expect("HMAC key");
    mac.update(domain);
    mac.update(&[u8::from(raw.is_some()), u8::from(enable)]);
    let raw = raw.unwrap_or_default();
    mac.update(&(raw.len() as u64).to_be_bytes());
    mac.update(raw);
    for key in keys {
        mac.update(&(key.len() as u64).to_be_bytes());
        mac.update(key.as_bytes());
    }
    mac
}

pub(super) fn preview_header(
    headers: &HeaderMap,
    name: &'static str,
    message: &'static str,
) -> Result<Option<[u8; 32]>, ApiError> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let invalid = || ApiError::new(StatusCode::BAD_REQUEST, message);
    if values.next().is_some() || value.as_bytes().len() != 43 {
        return Err(invalid());
    }
    let mut tag = [0; 32];
    BASE64URL_NOPAD
        .decode_mut(value.as_bytes(), &mut tag)
        .map_err(|_| invalid())?;
    Ok(Some(tag))
}

pub(super) fn receipt(mac: SimpleHmac<Sha256>) -> HeaderValue {
    HeaderValue::from_str(&BASE64URL_NOPAD.encode(&mac.finalize().into_bytes()))
        .expect("base64url is a valid header value")
}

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
