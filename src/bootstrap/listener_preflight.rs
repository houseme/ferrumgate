use std::{
    cell::LazyCell,
    net::{IpAddr, SocketAddr},
};

use axum::http::{HeaderMap, HeaderValue, StatusCode};
use data_encoding::BASE64URL_NOPAD;
use fg_admin::{ApiError, ListenerPreflightCandidate, ListenerPreflightModule};
use fg_core::access_path::{PathRisk, RiskKind};
use fg_gateway::web::model::ListenerBind;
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
    probe_bindings(&mut Vec::new(), module, fields, tcp, udp)
}

fn probe_bindings(
    held: &mut Vec<Socket>,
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
    held.reserve(sockets.size_hint().0);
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
        findings.push(listen_risk(
            module,
            fields,
            address,
            format!("{name}: {reason}"),
        ));
    }
    findings
}

fn listen_risk(module: &str, fields: &[&str], address: SocketAddr, error: String) -> PathRisk {
    PathRisk {
        kind: RiskKind::ListenUnavailable,
        hop: 0,
        module: module.to_owned(),
        fields: fields.iter().map(|field| (*field).to_owned()).collect(),
        addr: address.to_string(),
        error,
    }
}

type Bindings = (Vec<ListenerBind>, Vec<SocketAddr>);
type CombinedFindings = [Result<Vec<PathRisk>, ApiError>; 2];

struct CandidateBindings {
    added: Bindings,
    retained: Bindings,
}

fn default_family(address: SocketAddr) -> ListenerBind {
    ListenerBind {
        address,
        ipv6_only: false,
    }
}

fn shares_fixed_address(
    left: ListenerBind,
    right: ListenerBind,
    default_dual_stack: impl FnOnce() -> bool,
) -> bool {
    if left.address.port() == 0 || left.address.port() != right.address.port() {
        return false;
    }
    let left_ip = left.address.ip().to_canonical();
    let right_ip = right.address.ip().to_canonical();
    match (left_ip, right_ip) {
        (IpAddr::V6(ip), IpAddr::V4(_)) => {
            ip.is_unspecified() && !left.ipv6_only && default_dual_stack()
        }
        (IpAddr::V4(_), IpAddr::V6(ip)) => {
            ip.is_unspecified() && !right.ipv6_only && default_dual_stack()
        }
        _ => left_ip == right_ip || left_ip.is_unspecified() || right_ip.is_unspecified(),
    }
}

fn supports_dual_stack(kind: Type, protocol: Protocol) -> bool {
    Socket::new(Domain::IPV6, kind, Some(protocol))
        .and_then(|socket| socket.only_v6())
        .is_ok_and(|ipv6_only| !ipv6_only)
}

/// Socket-only probes cannot see listeners reserved by saved rules this
/// process has not loaded yet. Filter those conflicts before the bind probe.
pub(super) fn exclude_saved_tcp_conflicts<'a>(
    module: &str,
    fields: &[&str],
    added: &mut Vec<ListenerBind>,
    retained: impl Iterator<Item = (&'a str, &'a ListenerBind)> + Clone,
) -> Vec<PathRisk> {
    let dual_stack = LazyCell::new(|| supports_dual_stack(Type::STREAM, Protocol::TCP));
    let mut findings = Vec::new();
    added.retain(|&binding| {
        let Some((saved_module, saved)) = retained
            .clone()
            .find(|(_, saved)| shares_fixed_address(binding, **saved, || *dual_stack))
        else {
            return true;
        };
        findings.push(listen_risk(
            module,
            fields,
            binding.address,
            format!(
                "TCP: conflicts with saved {saved_module} listener {}",
                saved.address
            ),
        ));
        false
    });
    findings
}

pub(super) fn check_combined(
    store: &fg_config::ConfigStore,
    candidates: &[ListenerPreflightCandidate; 2],
) -> Result<CombinedFindings, ApiError> {
    let mut held = Vec::new();
    check_combined_with(store, candidates, |module, fields, (tcp, udp)| {
        probe_bindings(
            &mut held,
            module,
            fields,
            tcp.into_iter().map(|bind| (bind.address, bind.ipv6_only)),
            udp,
        )
    })
}

fn check_combined_with(
    store: &fg_config::ConfigStore,
    candidates: &[ListenerPreflightCandidate; 2],
    mut probe: impl FnMut(&str, &[&str], Bindings) -> Vec<PathRisk>,
) -> Result<CombinedFindings, ApiError> {
    use ListenerPreflightModule::{Portforward, Webservice};

    let details = |module| match module {
        Webservice => ("webservice", &["listenIp", "port"]),
        Portforward => ("portforward", &["listen_address", "listen_ports"]),
    };
    let first_name = details(candidates[0].module).0;
    let second_name = details(candidates[1].module).0;
    let read_failed = |_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not read saved listener configurations",
        )
    };
    let first = store.load_raw(first_name).map_err(read_failed)?;
    let second = store.load_raw(second_name).map_err(read_failed)?;
    let snapshots = [
        (first_name, first.as_deref()),
        (second_name, second.as_deref()),
    ];
    // Compile both edits before holding any addresses.
    let compile = |candidate: &ListenerPreflightCandidate, raw| {
        let ListenerPreflightCandidate {
            module,
            keys,
            enable,
        } = candidate;
        let (added, retained): (Bindings, Bindings) = match module {
            Webservice => {
                let batch = || fg_gateway::web::routes::BatchEnable {
                    keys: keys.clone(),
                    enable: *enable,
                };
                let (added, retained) = match super::web_admin::batch_listener_delta(raw, batch())?
                {
                    Some(delta) => (delta.added, delta.retained),
                    None => (
                        Vec::new(),
                        super::web_admin::batch_enabled_tcp_bindings(raw, batch())?,
                    ),
                };
                ((added, Vec::new()), (retained, Vec::new()))
            }
            Portforward => {
                let batch = || fg_gateway::l4::portforward::routes::BatchEnable {
                    keys: keys.clone(),
                    enable: *enable,
                };
                let (added_tcp, udp) =
                    super::portforward_admin::batch_listener_bindings(raw, batch())?;
                let (mut retained_tcp, mut retained_udp) =
                    super::portforward_admin::batch_enabled_addresses(raw, batch())?;
                retained_tcp.retain(|address| !added_tcp.contains(address));
                retained_udp.retain(|address| !udp.contains(address));
                (
                    (added_tcp.into_iter().map(default_family).collect(), udp),
                    (
                        retained_tcp.into_iter().map(default_family).collect(),
                        retained_udp,
                    ),
                )
            }
        };
        Ok::<_, ApiError>(CandidateBindings { added, retained })
    };
    let mut compiled = [
        compile(&candidates[0], snapshots[0].1),
        compile(&candidates[1], snapshots[1].1),
    ];
    let [first_retained, second_retained] = compiled.each_mut().map(|candidate| {
        candidate
            .as_mut()
            .map(|candidate| std::mem::take(&mut candidate.retained))
            .unwrap_or_default()
    });
    // Wildcard listeners without an explicit family use the kernel's default.
    let dual_stack_udp = LazyCell::new(|| supports_dual_stack(Type::DGRAM, Protocol::UDP));
    let mut check = |index: usize,
                     candidate: Result<_, ApiError>,
                     retained: &Bindings,
                     other_retained_tcp: &[ListenerBind]| {
        let CandidateBindings { mut added, .. } = candidate?;
        let (name, fields) = details(candidates[index].module);
        let (other_name, _) = details(candidates[1 - index].module);
        let mut findings = exclude_saved_tcp_conflicts(
            name,
            fields,
            &mut added.0,
            other_retained_tcp
                .iter()
                .map(|binding| (other_name, binding))
                .chain(retained.0.iter().map(|binding| (name, binding))),
        );
        added.1.retain(|&address| {
            if let Some(saved) = retained.1.iter().find(|&&saved| {
                shares_fixed_address(default_family(address), default_family(saved), || {
                    *dual_stack_udp
                })
            }) {
                findings.push(listen_risk(
                    name,
                    fields,
                    address,
                    format!("UDP: conflicts with saved {name} listener {saved}"),
                ));
                false
            } else {
                true
            }
        });
        findings.extend(probe(name, fields, added));
        Ok(findings)
    };
    let [first, second] = compiled;
    let findings = [
        check(0, first, &first_retained, &second_retained.0),
        check(1, second, &second_retained, &first_retained.0),
    ];
    if !store.raw_matches_all(&snapshots).map_err(read_failed)? {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "a saved listener configuration changed during combined preflight",
        ));
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ListenerPreflightModule::{Portforward, Webservice};
    use fg_config::ConfigStore;
    use serde_json::json;

    fn save_pair(store: &ConfigStore, port: u16, network: &str) -> anyhow::Result<()> {
        store.save(
            "webservice",
            &json!({"settings":{"enable":true}, "listeners":[{
                "key":"edge", "enable":false, "network":network, "listenIp":"::", "port":port
            }]}),
        )?;
        store.save(
            "portforward",
            &json!({"rules":[{
                "key":"edge", "enable":false, "protocols":["tcp"], "listen_address":"127.0.0.1",
                "listen_ports":port.to_string(), "target_addresses":["127.0.0.1:1"]
            }]}),
        )?;
        Ok(())
    }

    fn candidates() -> [ListenerPreflightCandidate; 2] {
        [Webservice, Portforward].map(|module| ListenerPreflightCandidate {
            module,
            keys: vec!["edge".into()],
            enable: true,
        })
    }

    #[test]
    fn combined_preflight_rejects_either_saved_snapshot_drifting() -> anyhow::Result<()> {
        for changed in ["webservice", "portforward"] {
            let directory = tempfile::tempdir()?;
            let store = ConfigStore::open(directory.path())?;
            save_pair(&store, 12345, "tcp6")?;
            let mut edited = store.load_raw(changed)?.expect("saved fixture");
            let last = edited.last_mut().expect("serialized fixture");
            assert_eq!(*last, b'\n');
            *last = b' ';
            let mut calls = 0;
            let result = check_combined_with(&store, &candidates(), |_, _, _| {
                calls += 1;
                if calls == 2 {
                    store.write_raw(changed, &edited).expect("concurrent save");
                }
                Vec::new()
            });
            assert_eq!(calls, 2);
            assert_eq!(
                result.expect_err("drifted snapshots").status,
                StatusCode::CONFLICT
            );
        }
        Ok(())
    }

    #[test]
    fn saved_wildcard_overlap_uses_the_ipv6_bind_policy_in_either_order() -> anyhow::Result<()> {
        let ipv4 = ListenerBind {
            address: "127.0.0.1:12345".parse()?,
            ipv6_only: false,
        };
        for (ipv6_only, default_dual_stack, overlaps) in [
            (false, true, true),
            (true, true, false),
            (false, false, false),
        ] {
            let ipv6 = ListenerBind {
                address: "[::]:12345".parse()?,
                ipv6_only,
            };
            for (left, right) in [(ipv4, ipv6), (ipv6, ipv4)] {
                assert_eq!(
                    shares_fixed_address(left, right, || default_dual_stack),
                    overlaps,
                    "{left:?} and {right:?} with dual-stack default {default_dual_stack}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn combined_preflight_respects_ipv6_only_and_dual_stack_wildcards() -> anyhow::Result<()> {
        match std::net::TcpListener::bind("[::1]:0") {
            Ok(socket) => drop(socket),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::Unsupported | std::io::ErrorKind::AddrNotAvailable
                ) =>
            {
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        }
        let tcp = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
        let platform_ipv6_only = tcp.only_v6()?;
        let reserve = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = reserve.local_addr()?.port();
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        drop(reserve);
        for (network, conflict) in [("tcp6", false), ("tcp", !platform_ipv6_only)] {
            save_pair(&store, port, network)?;
            let [web, forward] = check_combined(&store, &candidates()).expect("combined preflight");
            assert!(web.expect("valid Web listener").is_empty());
            let risks = forward.expect("valid forwarding rule");
            assert_eq!(risks.len(), usize::from(conflict), "{network}: {risks:?}");
        }
        Ok(())
    }
}
