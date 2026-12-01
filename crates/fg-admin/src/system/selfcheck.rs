//! The user-triggered system self-check reports local findings as ids,
//! statuses and machine parameters.

use std::{
    collections::BTreeMap,
    io,
    net::IpAddr,
    sync::Arc,
    time::{Duration, SystemTime},
};

use axum::{
    Json,
    http::{Method, StatusCode},
};
use schemars::JsonSchema;
use serde::Serialize;
use tokio::{net::TcpListener, sync::Semaphore};

use crate::{ApiError, ApiRouter, RouteModels, http::run_blocking};
use fg_core::check::{CheckEnv, CheckResult, Status};

/// Overlay interface names that should not count as direct or carrier NAT.
const OVERLAY_PREFIXES: [&str; 11] = [
    "tailscale",
    "ts",
    "netbird",
    "wt",
    "easytier",
    "zerotier",
    "100.100",
    "100.115",
    "100.72",
    "100.84",
    "fd7a",
];

/// Ports whose availability decides whether the host can serve public
/// traffic directly.
const SERVED_PORTS: [(u16, &str); 2] = [(80, "port.80"), (443, "port.443")];

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SelfcheckResponse {
    pub results: Vec<CheckResult>,
}

pub(super) fn mount(router: ApiRouter) -> ApiRouter {
    let workers = Arc::new(Semaphore::new(1));
    router.modeled_route(
        Method::POST,
        "/api/system/selfcheck",
        "Run local system self-checks",
        RouteModels::default().response::<SelfcheckResponse>(),
        move || async move {
            let mut results = run_blocking(
                &workers,
                ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "self-check is busy"),
                || sampled_address_checks(local_interfaces()),
            )
            .await?;
            results.push(clock_check(None));
            results.extend(port_checks().await);
            Ok::<_, ApiError>(Json(SelfcheckResponse { results }))
        },
    )
}

/// One local interface address, already resolved by the caller.
pub struct InterfaceAddress {
    pub address: IpAddr,
    pub name: String,
}

fn local_interfaces() -> io::Result<Vec<InterfaceAddress>> {
    Ok(if_addrs::get_if_addrs()?
        .into_iter()
        .map(|interface| InterfaceAddress {
            address: interface.ip(),
            name: interface.name,
        })
        .collect())
}

fn sampled_address_checks(interfaces: io::Result<Vec<InterfaceAddress>>) -> Vec<CheckResult> {
    match interfaces {
        Ok(interfaces) => address_checks(&interfaces, &CheckEnv::default()),
        Err(_) => vec![CheckResult::info("net.interfaces.unavailable")],
    }
}

/// Checks direct public ownership per family and the CGNAT situation,
/// skipping overlay interfaces by name heuristics.
pub fn address_checks(interfaces: &[InterfaceAddress], env: &CheckEnv) -> Vec<CheckResult> {
    let mut results = Vec::new();
    let ipv4_interfaces = || {
        interfaces
            .iter()
            .filter(|item| item.address.is_ipv4() && !is_overlay_name(&item.name))
    };
    results.push(
        if let Some(address) = ipv4_interfaces().find(|item| is_public_v4(item.address)) {
            CheckResult::ok("net.direct").param("interface", &address.name)
        } else if let Some(address) = ipv4_interfaces().find(|item| is_cgnat(item.address)) {
            CheckResult::info("net.cgnat")
                .param("interface", &address.name)
                .param("ip", address.address.to_string())
        } else {
            CheckResult::info("net.private")
        },
    );
    if env.public_ipv4.is_some() {
        results.push(CheckResult::ok("net.reachable4"));
    }
    let has_public_v6 = interfaces
        .iter()
        .any(|item| is_public_v6(item.address) && !is_overlay_name(&item.name));
    results.push(if has_public_v6 {
        CheckResult::ok("net.direct6")
    } else {
        CheckResult::info("net.no6")
    });
    results
}

fn is_overlay_name(name: &str) -> bool {
    let starts_with = |prefix: &str| {
        name.get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
    };
    name.len() > 4 && starts_with("utun") || OVERLAY_PREFIXES.into_iter().any(starts_with)
}

fn is_public_v4(address: IpAddr) -> bool {
    let IpAddr::V4(ip) = address else {
        return false;
    };
    let [first, second, ..] = ip.octets();
    // Exclude this-network, multicast, reserved and benchmarking space.
    (1..224).contains(&first)
        && !matches!((first, second), (198, 18 | 19))
        && !fg_net::client_addr::is_internal(address)
        && !ip.is_documentation()
}

/// Carrier-grade NAT range 100.64.0.0/10.
fn is_cgnat(address: IpAddr) -> bool {
    matches!(address, IpAddr::V4(ip) if fg_net::client_addr::is_cgnat(ip))
}

fn is_public_v6(address: IpAddr) -> bool {
    let IpAddr::V6(ip) = address else {
        return false;
    };
    let segments = ip.segments();
    // IANA currently allocates global unicast in 2000::/3. Exclude
    // the documentation and benchmarking allocations inside that block.
    (0x2000..0x4000).contains(&segments[0])
        && !matches!(
            segments,
            [0x2001, 0xdb8, ..] | [0x3fff, 0..=0x0fff, ..] | [0x2001, 2, 0, ..]
        )
}

fn clock_check(skew: Option<Duration>) -> CheckResult {
    let Some(skew) = skew else {
        return CheckResult::info("time.unavailable");
    };
    let seconds = skew.as_secs();
    if seconds < 90 {
        CheckResult::ok("time.clock").param("skewSeconds", seconds)
    } else if seconds < 600 {
        CheckResult::warn("time.drift").param("skewSeconds", seconds)
    } else {
        CheckResult::fail("time.drift").param("skewSeconds", seconds)
    }
}

/// Checks whether ports 80 and 443 can bind to the IPv4 wildcard address.
pub async fn port_checks() -> Vec<CheckResult> {
    let mut results = Vec::new();
    for (port, id) in SERVED_PORTS {
        let bound = TcpListener::bind(("0.0.0.0", port)).await.map(drop);
        results.push(port_check_result(id, bound));
    }
    results
}

fn port_check_result(id: &'static str, bound: io::Result<()>) -> CheckResult {
    match bound.map_err(|error| error.kind()) {
        Ok(()) => CheckResult::ok(id),
        // The host may already run a web server on purpose.
        Err(io::ErrorKind::AddrInUse) => CheckResult::info(id).param("reason", "inuse"),
        Err(io::ErrorKind::PermissionDenied) => CheckResult::warn(id).param("reason", "permission"),
        Err(_) => CheckResult::warn(id).param("reason", "error"),
    }
}

/// Estimates clock skew from an HTTP `Date` header captured by the caller;
/// the probe's response hook supplies the header once wired end to end.
#[cfg_attr(not(test), allow(dead_code))]
pub fn skew_from_date_header(header: &str, now: SystemTime) -> Option<Duration> {
    let parsed = time::OffsetDateTime::parse(
        header.trim(),
        &time::format_description::well_known::Rfc3339,
    )
    .ok()?;
    let server = parsed.into();
    now.duration_since(server).ok().or_else(|| {
        server
            .duration_since(now)
            .ok()
            .map(|delta| Duration::from_secs(delta.as_secs()))
    })
}

/// Parameters stay deterministic for tests.
#[allow(dead_code)]
fn _params_shape() -> BTreeMap<&'static str, String> {
    BTreeMap::new()
}

#[allow(dead_code)]
fn _status_shape() -> Status {
    Status::Ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_interface_sampling_reports_unavailable() {
        let failure = io::Error::new(io::ErrorKind::Unsupported, "platform detail");
        assert_eq!(
            sampled_address_checks(Err(failure)),
            vec![CheckResult::info("net.interfaces.unavailable")]
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn samples_ipv4_from_local_interfaces() -> io::Result<()> {
        assert!(
            local_interfaces()?
                .iter()
                .any(|item| item.address.is_ipv4() && item.address.is_loopback()),
            "the platform interface snapshot includes the local IPv4 loopback"
        );
        Ok(())
    }

    #[test]
    fn nat_checks_ignore_overlay_interfaces() {
        let interfaces = |list: &[(&str, IpAddr)]| {
            list.iter()
                .map(|(name, address)| InterfaceAddress {
                    name: (*name).to_owned(),
                    address: *address,
                })
                .collect::<Vec<_>>()
        };
        // A Tailscale CGNAT address on its interface must not read as CGNAT.
        let overlay = interfaces(&[
            ("Tailscale", "100.115.92.1".parse().unwrap()),
            ("eth0", "192.168.1.10".parse().unwrap()),
        ]);
        let results = address_checks(&overlay, &CheckEnv::default());
        assert!(
            results.iter().all(|result| result.id != "net.cgnat"),
            "{results:?}"
        );

        // A non-overlay CGNAT address is reported.
        let cgnat = interfaces(&[
            ("eth0", "100.64.1.2".parse().unwrap()),
            ("eth1", "0.0.1.2".parse().unwrap()),
            ("eth1", "198.18.0.0".parse().unwrap()),
            ("eth1", "198.19.255.255".parse().unwrap()),
            ("eth1", "203.0.113.7".parse().unwrap()),
            ("eth1", "224.0.0.10".parse().unwrap()),
            ("eth1", "240.0.0.1".parse().unwrap()),
        ]);
        let results = address_checks(&cgnat, &CheckEnv::default());
        assert!(
            results.iter().any(|result| result.id == "net.cgnat"),
            "{results:?}"
        );

        // A direct public address is reported with its interface.
        let public = interfaces(&[("eth0", "1.1.1.1".parse().unwrap())]);
        let results = address_checks(&public, &CheckEnv::default());
        assert!(
            results.iter().any(|result| result.id == "net.direct"),
            "{results:?}"
        );
    }

    #[test]
    fn direct_ipv6_check_excludes_special_use_and_overlay_addresses() {
        let mut interfaces: Vec<_> = [
            "::",
            "::1",
            "fe80::1",
            "fd00::1",
            "ff02::1",
            "::ffff:10.0.0.1",
            "::192.0.2.1",
            "100::1",
            "2001:2::1",
            "2001:db8::1",
            "3fff:fff:ffff::1",
            "5f00::1",
            "fec0::1",
        ]
        .into_iter()
        .map(|address| InterfaceAddress {
            address: address.parse().unwrap(),
            name: "eth0".into(),
        })
        .collect();
        let public = "2001:4860::1".parse().unwrap();
        interfaces.push(InterfaceAddress {
            address: public,
            name: "tailscale0".into(),
        });
        assert!(
            address_checks(&interfaces, &CheckEnv::default())
                .iter()
                .any(|result| result.id == "net.no6")
        );
        interfaces.last_mut().unwrap().name = "eth0".into();
        assert!(
            address_checks(&interfaces, &CheckEnv::default())
                .iter()
                .any(|result| result.id == "net.direct6")
        );
    }

    #[test]
    fn port_check_reports_only_address_in_use_as_occupied() {
        const ID: &str = "port.80";
        assert_eq!(port_check_result(ID, Ok(())), CheckResult::ok(ID));

        for (kind, status, reason) in [
            (io::ErrorKind::AddrInUse, Status::Info, "inuse"),
            (io::ErrorKind::PermissionDenied, Status::Warn, "permission"),
            (io::ErrorKind::AddrNotAvailable, Status::Warn, "error"),
        ] {
            let result = port_check_result(ID, Err(io::Error::new(kind, "OS detail")));
            assert_eq!(
                result,
                CheckResult::with(ID, status).param("reason", reason)
            );
        }
    }

    #[test]
    fn clock_check_uses_thresholds() {
        assert_eq!(clock_check(None).id, "time.unavailable");
        assert_eq!(clock_check(Some(Duration::from_secs(5))).id, "time.clock");
        let warning = clock_check(Some(Duration::from_secs(120)));
        assert_eq!(warning.id, "time.drift");
        assert_eq!(warning.status, Status::Warn);
        assert_eq!(
            clock_check(Some(Duration::from_secs(700))).status,
            Status::Fail
        );
    }

    #[test]
    fn date_header_skew_is_measured() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let fresh = "1970-01-12T13:46:40Z"; // 1_000_000 seconds
        assert_eq!(
            skew_from_date_header(fresh, now),
            Some(Duration::from_secs(0))
        );
        let stale = "1970-01-12T13:46:30Z"; // ten seconds behind
        assert_eq!(
            skew_from_date_header(stale, now),
            Some(Duration::from_secs(10))
        );
        assert_eq!(skew_from_date_header("not a date", now), None);
    }
}
