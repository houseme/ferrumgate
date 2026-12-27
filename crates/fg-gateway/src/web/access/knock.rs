//! Knock grants (WP-26 敲门准入与登录后放行): authenticated visitors
//! register their source address (IPv6: a configurable prefix bucket,
//! default /64) for a rule; the access chain admits addresses covered by
//! an unexpired grant. Loopback, private, link-local and CGNAT addresses
//! are never granted — every visitor behind them already shares one
//! address. Each user holds at most 16 grants per rule; the earliest
//! expiring one is replaced.
#![allow(dead_code)]

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

/// Grants per user per rule (upstream 16).
pub const MAX_PER_USER: usize = 16;
/// The default IPv6 grant prefix.
pub const DEFAULT_V6_PREFIX: u8 = 64;
/// The address classes that must never receive a grant.
pub fn grantable(address: IpAddr) -> bool {
    !address.is_loopback()
        && !matches!(address, IpAddr::V4(v4) if v4.is_private() || v4.is_link_local())
        && !matches!(
            address,
            IpAddr::V6(v6) if v6.is_unique_local() || (v6.segments()[0] & 0xffc0) == 0xfe80
        )
        && !is_cgnat(address)
}

fn is_cgnat(address: IpAddr) -> bool {
    matches!(address, IpAddr::V4(v4) if v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 0x40)
}

/// One grant: the bucket address (the granted network), its owner and
/// expiry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub bucket: IpAddr,
    pub prefix: u8,
    pub owner: String,
    pub expires: SystemTime,
}

#[derive(Default)]
pub struct KnockGrants {
    /// rule key → the live grants.
    entries: Mutex<HashMap<String, Vec<Grant>>>,
}

impl KnockGrants {
    pub fn new() -> Self {
        Self::default()
    }

    /// The bucket address for `address` at `prefix` (network address):
    /// IPv6 keeps the top `prefix` bits; IPv4 uses /32.
    pub fn bucket(address: IpAddr, prefix: u8) -> IpAddr {
        match address {
            IpAddr::V4(v4) => IpAddr::V4(v4),
            IpAddr::V6(v6) => {
                let bits = u128::from_be_bytes(v6.octets());
                let keep = prefix.min(128);
                let masked = if keep == 0 {
                    0
                } else {
                    bits & (u128::MAX << (128 - keep))
                };
                IpAddr::V6(std::net::Ipv6Addr::from(masked.to_be_bytes()))
            }
        }
    }

    /// Registers a grant for the address's bucket. Non-grantable address
    /// classes return false (§3.3: 回环、内网、链路本地与 100.64/10).
    /// The per-user cap of [`MAX_PER_USER`] replaces the earliest
    /// expiring grant.
    pub fn register(
        &self,
        rule: &str,
        address: IpAddr,
        owner: &str,
        minutes: u32,
        v6_prefix: u8,
        now: SystemTime,
    ) -> bool {
        if !grantable(address) {
            return false;
        }
        let prefix = if address.is_ipv6() {
            v6_prefix.min(128)
        } else {
            32
        };
        let bucket = Self::bucket(address, prefix);
        let expires = now + Duration::from_secs(u64::from(minutes) * 60);
        let mut table = self.entries.lock().expect("knock grants");
        let grants = table.entry(rule.to_owned()).or_default();
        // Replace the oldest grant of the same bucket+owner (renewal).
        grants.retain(|grant| !(grant.bucket == bucket && grant.owner == owner));
        // Drop expired entries while counting the owner's live grants.
        grants.retain(|grant| grant.expires > now);
        let mine = grants.iter().filter(|grant| grant.owner == owner).count();
        if mine >= MAX_PER_USER {
            let oldest = grants
                .iter()
                .enumerate()
                .filter(|(_, grant)| grant.owner == owner)
                .min_by_key(|(_, grant)| grant.expires)
                .map(|(index, _)| index);
            if let Some(index) = oldest {
                grants.remove(index);
            } else {
                return false;
            }
        }
        grants.push(Grant {
            bucket,
            prefix,
            owner: owner.to_owned(),
            expires,
        });
        true
    }

    /// Is the address covered by an unexpired grant for the rule?
    pub fn open(&self, rule: &str, address: IpAddr, now: SystemTime) -> bool {
        let table = self.entries.lock().expect("knock grants");
        table.get(rule).is_some_and(|grants| {
            grants
                .iter()
                .any(|grant| grant.expires > now && Self::covers(grant, address))
        })
    }

    /// Does the grant's bucket contain the address?
    pub fn covers(grant: &Grant, address: IpAddr) -> bool {
        match (grant.bucket, address) {
            (IpAddr::V4(bucket), IpAddr::V4(ip)) => bucket == ip,
            (IpAddr::V6(bucket), IpAddr::V6(ip)) => {
                let prefix = grant.prefix.min(128);
                let bucket_bits = u128::from_be_bytes(bucket.octets());
                let ip_bits = u128::from_be_bytes(ip.octets());
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                bucket_bits & mask == ip_bits & mask
            }
            _ => false,
        }
    }

    /// The live grants for one rule (optionally one owner), expired
    /// entries dropped.
    pub fn list(&self, rule: &str, owner: Option<&str>, now: SystemTime) -> Vec<Grant> {
        let mut table = self.entries.lock().expect("knock grants");
        table
            .get_mut(rule)
            .map(|grants| {
                grants.retain(|grant| grant.expires > now);
                let mut listed: Vec<Grant> = grants
                    .iter()
                    .filter(|grant| owner.is_none_or(|name| grant.owner == name))
                    .cloned()
                    .collect();
                listed.sort_by_key(|a| a.expires);
                listed
            })
            .unwrap_or_default()
    }

    /// Revokes the owner's grant covering the address's bucket; returns
    /// how many were removed.
    pub fn revoke(&self, rule: &str, address: IpAddr, owner: &str, v6_prefix: u8) -> usize {
        let bucket = Self::bucket(
            address,
            if address.is_ipv6() {
                v6_prefix.min(128)
            } else {
                32
            },
        );
        let mut table = self.entries.lock().expect("knock grants");
        table
            .get_mut(rule)
            .map(|grants| {
                let before = grants.len();
                grants.retain(|grant| !(grant.owner == owner && grant.bucket == bucket));
                before - grants.len()
            })
            .unwrap_or(0)
    }

    /// Revokes every grant of the owner across all rules (logout,
    /// password change, removal from the allow list).
    pub fn revoke_all_for_user(&self, owner: &str) -> usize {
        let mut table = self.entries.lock().expect("knock grants");
        let mut removed = 0;
        for grants in table.values_mut() {
            let before = grants.len();
            grants.retain(|grant| grant.owner != owner);
            removed += before - grants.len();
        }
        removed
    }

    /// Drops expired grants (periodic cleanup).
    pub fn expire(&self, now: SystemTime) {
        let mut table = self.entries.lock().expect("knock grants");
        for grants in table.values_mut() {
            grants.retain(|grant| grant.expires > now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("valid ip")
    }

    #[test]
    fn register_open_and_expiry() {
        let grants = KnockGrants::new();
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        assert!(
            grants.register("gate", ip("198.51.100.7"), "alice", 360, 64, now),
            "public address grants"
        );
        assert!(grants.open("gate", ip("198.51.100.7"), now));
        assert!(grants.open("gate", ip("198.51.100.7"), now + Duration::from_secs(21599)));
        assert!(
            !grants.open("gate", ip("198.51.100.7"), now + Duration::from_secs(21600)),
            "expired exactly at the boundary"
        );
        assert!(!grants.open("gate", ip("198.51.100.8"), now), "/32 for v4");
    }

    #[test]
    fn non_grantable_address_classes_refused() {
        let grants = KnockGrants::new();
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        for address in ["127.0.0.1", "192.168.1.5", "169.254.1.2", "100.64.0.1"] {
            assert!(
                !grants.register("gate", ip(address), "alice", 360, 64, now),
                "{address} must not grant"
            );
        }
        assert!(
            !grants.register("gate", ip("fe80::1"), "alice", 360, 64, now),
            "link-local v6 must not grant"
        );
    }

    #[test]
    fn ipv6_prefix_bucket_covers_neighbors() {
        let grants = KnockGrants::new();
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        assert!(grants.register("gate", ip("2001:db8:aaaa::5"), "alice", 360, 64, now));
        // Same /64 → covered; different /64 → not.
        assert!(grants.open("gate", ip("2001:db8:aaaa::9"), now));
        assert!(!grants.open("gate", ip("2001:db8:bbbb::5"), now));
        // /128 grants only the exact address.
        let strict = KnockGrants::new();
        assert!(strict.register("gate", ip("2001:db8::5"), "alice", 360, 128, now));
        assert!(strict.open("gate", ip("2001:db8::5"), now));
        assert!(!strict.open("gate", ip("2001:db8::6"), now));
    }

    #[test]
    fn per_user_cap_replaces_the_earliest_expiring() {
        let grants = KnockGrants::new();
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        for index in 0..MAX_PER_USER as u32 {
            grants.register(
                "gate",
                ip(&format!("198.51.100.{index}")),
                "alice",
                60 + index,
                32,
                now,
            );
        }
        assert_eq!(grants.list("gate", Some("alice"), now).len(), MAX_PER_USER);
        // One more: the earliest expiring (the 60-minute one) is replaced.
        grants.register("gate", ip("198.51.100.99"), "alice", 60, 32, now);
        let listed = grants.list("gate", Some("alice"), now);
        assert_eq!(listed.len(), MAX_PER_USER);
        assert!(
            !grants.open("gate", ip("198.51.100.0"), now),
            "oldest replaced"
        );
        assert!(grants.open("gate", ip("198.51.100.99"), now));
    }

    #[test]
    fn revoke_and_revoke_all() {
        let grants = KnockGrants::new();
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        grants.register("gate", ip("198.51.100.7"), "alice", 360, 64, now);
        grants.register("gate", ip("2001:db8::7"), "alice", 360, 64, now);
        grants.register("gate", ip("198.51.100.8"), "bob", 360, 32, now);
        assert_eq!(grants.revoke("gate", ip("198.51.100.7"), "alice", 64), 1);
        assert!(!grants.open("gate", ip("198.51.100.7"), now));
        // Bob's grant survives alice's revocations.
        assert!(grants.open("gate", ip("198.51.100.8"), now));
        assert_eq!(grants.revoke_all_for_user("alice"), 1, "the v6 grant left");
        assert!(!grants.open("gate", ip("2001:db8::7"), now));
    }
}
