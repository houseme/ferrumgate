//! A bounded, read-only projection of local interfaces with assigned IP addresses.

use std::{collections::BTreeSet, io, net::IpAddr};

use if_addrs::{IfAddr, IfOperStatus, Interface};
use schemars::JsonSchema;
use serde::Serialize;

const MAX_ADDRESSES: usize = 256;
const MAX_NAME_BYTES: usize = 128;

/// A snapshot of addresses assigned to this host's interfaces.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Inventory {
    /// Ordered and deduplicated by interface, address and associated metadata.
    #[schemars(length(max = MAX_ADDRESSES))]
    addresses: Vec<InterfaceAddress>,
    /// Indicates more valid addresses exist than the response limit allows.
    truncated: bool,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct InterfaceAddress {
    #[schemars(length(min = 1, max = MAX_NAME_BYTES))]
    name: String,
    address: IpAddr,
    #[schemars(range(max = 128))]
    prefix_length: u8,
    /// Kernel interface index, when available. It can identify an IPv6 zone.
    index: Option<u32>,
    loopback: bool,
    state: State,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
enum State {
    Up,
    Down,
    Unknown,
}

/// Reads assigned local addresses from the operating system.
///
/// # Errors
/// Returns an I/O error when the operating system cannot enumerate interfaces.
pub fn read() -> io::Result<Inventory> {
    Ok(project(if_addrs::get_if_addrs()?))
}

fn project(interfaces: impl IntoIterator<Item = Interface>) -> Inventory {
    let mut addresses = BTreeSet::new();
    let mut truncated = false;
    for interface in interfaces {
        let address = interface.ip();
        let prefix_length = match &interface.addr {
            IfAddr::V4(addr) if addr.prefixlen <= 32 => addr.prefixlen,
            IfAddr::V6(addr) if addr.prefixlen <= 128 => addr.prefixlen,
            _ => continue,
        };
        if address.is_unspecified()
            || address.is_multicast()
            || interface.name.is_empty()
            || interface.name.len() > MAX_NAME_BYTES
            || interface.name.chars().any(char::is_control)
        {
            continue;
        }
        addresses.insert(InterfaceAddress {
            name: interface.name,
            address,
            prefix_length,
            index: interface.index.filter(|index| *index != 0),
            loopback: address.is_loopback(),
            state: match interface.oper_status {
                IfOperStatus::Up => State::Up,
                IfOperStatus::Down => State::Down,
                _ => State::Unknown,
            },
        });
        if addresses.len() > MAX_ADDRESSES {
            addresses.pop_last();
            truncated = true;
        }
    }
    Inventory {
        addresses: addresses.into_iter().collect(),
        truncated,
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use if_addrs::Ifv4Addr;

    use super::*;

    fn interface(name: String, address: Ipv4Addr) -> Interface {
        Interface {
            name,
            addr: IfAddr::V4(Ifv4Addr {
                ip: address,
                netmask: Ipv4Addr::new(255, 0, 0, 0),
                prefixlen: 8,
                broadcast: None,
            }),
            index: Some(1),
            oper_status: IfOperStatus::Up,
            is_p2p: false,
            mac_addr: Some(if_addrs::MacAddr([0x02, 0, 0, 0, 0, 1])),
            #[cfg(windows)]
            adapter_name: "fixture-private-adapter".to_owned(),
        }
    }

    #[test]
    fn projects_only_valid_addresses_and_deduplicates_before_the_limit() {
        let loopback = interface("lo".to_owned(), Ipv4Addr::LOCALHOST);
        let snapshot = project([
            loopback.clone(),
            interface("unspecified".to_owned(), Ipv4Addr::UNSPECIFIED),
            interface("multicast".to_owned(), Ipv4Addr::new(224, 0, 0, 1)),
            interface("invalid\nname".to_owned(), Ipv4Addr::LOCALHOST),
            loopback,
        ]);
        assert!(!snapshot.truncated);
        assert_eq!(
            serde_json::to_value(snapshot).expect("serialize inventory")["addresses"],
            serde_json::json!([{
                "name": "lo", "address": "127.0.0.1", "prefixLength": 8,
                "index": 1, "loopback": true, "state": "up"
            }])
        );
    }

    #[test]
    fn keeps_the_same_ordered_prefix_when_truncated() {
        let entries = (0..MAX_ADDRESSES + 2)
            .map(|index| interface(format!("if{index:03}"), Ipv4Addr::LOCALHOST));
        let forward = project(entries.clone());
        let reverse = project(entries.rev());
        assert!(forward.truncated && reverse.truncated);
        assert_eq!(forward.addresses.len(), MAX_ADDRESSES);
        assert_eq!(forward.addresses, reverse.addresses);
        assert_eq!(forward.addresses[0].name, "if000");
    }
}
