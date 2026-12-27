use std::{
    collections::{HashSet, hash_map::DefaultHasher},
    hash::{Hash, Hasher},
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering::Relaxed},
    },
    time::Instant,
};

use anyhow::{Context, Result, ensure};
use hyper::{
    Uri,
    header::HeaderValue,
    http::uri::{Authority, Scheme},
};
use serde::Deserialize;

use crate::{
    config::{canonical_host, valid_authority},
    web::upstream::{MAX_ATTEMPTS, Policy},
};

const MAX_PER_ROUTE: usize = 32;
const FAILURE_THRESHOLD: u64 = 3;
const COOLDOWN_MS: u64 = 30_000;

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct RawBackend {
    upstream: String,
    #[serde(default = "default_weight")]
    weight: u16,
    #[serde(default)]
    backup: bool,
    #[serde(skip)]
    base_path: String,
}

impl RawBackend {
    pub(crate) fn with_base_path(mut self, path: &str) -> Self {
        self.base_path = path.trim_end_matches('/').to_owned();
        self
    }
}

fn default_weight() -> u16 {
    1
}

pub(crate) struct Backend {
    pub scheme: Scheme,
    pub authority: Authority,
    pub host: HeaderValue,
    pub base_path: String,
    weight: u16,
    // Values below FAILURE_THRESHOLD count failures. Other values are deadlines.
    health: AtomicU64,
    active_down: AtomicBool,
    /// In-flight request count for `least_conn` (WP-23).
    conns: Arc<AtomicI32>,
}

/// Keeps the in-flight count alive even after its route generation is retired.
pub(crate) struct BackendAttempt(Arc<AtomicI32>);

impl Drop for BackendAttempt {
    fn drop(&mut self) {
        // Match the owning request or stream, including cancellation.
        let _ = self
            .0
            .try_update(Relaxed, Relaxed, |conns| (conns > 0).then(|| conns - 1));
    }
}

#[derive(serde::Serialize)]
pub(crate) struct BackendHealth {
    pub healthy: bool,
    pub weight: u16,
    pub backup: bool,
    pub conns: u32,
}

pub(crate) struct BackendPool {
    primary: Vec<Backend>,
    backup: Vec<Backend>,
    cursor: AtomicU64,
    started: Instant,
    /// WP-23 load policy (`round_robin` | `random` | `ip_hash` |
    /// `least_conn`); the TOML path always compiles the default.
    policy: Policy,
}

impl BackendPool {
    pub fn compile(
        upstream: Option<String>,
        mut backends: Vec<RawBackend>,
        h2c: bool,
        policy: Policy,
    ) -> Result<Self> {
        if let Some(upstream) = upstream {
            ensure!(backends.is_empty(), "specify upstream or backends");
            backends.push(RawBackend {
                upstream,
                weight: default_weight(),
                backup: false,
                base_path: String::new(),
            });
        }
        ensure!(
            (1..=MAX_PER_ROUTE).contains(&backends.len()),
            "expected 1..={MAX_PER_ROUTE} backends"
        );

        let mut primary = Vec::new();
        let mut backup = Vec::new();
        let mut origins = HashSet::new();
        for (index, raw) in backends.into_iter().enumerate() {
            ensure!(
                (1..=100).contains(&raw.weight),
                "backends[{index}].weight must be in 1..=100"
            );
            let parts = raw
                .upstream
                .parse::<Uri>()
                .ok()
                .filter(|uri| {
                    matches!(uri.scheme_str(), Some("http" | "https"))
                        && uri.path() == "/"
                        && uri.query().is_none()
                        && !raw.upstream.contains('#')
                })
                .map(Uri::into_parts)
                .with_context(|| {
                    format!("invalid backends[{index}].upstream (expected HTTP(S) origin)")
                })?;
            let authority = parts
                .authority
                .filter(valid_authority)
                .with_context(|| format!("invalid backends[{index}].upstream authority"))?;
            let scheme = parts.scheme.context("missing upstream scheme")?;
            ensure!(
                !h2c || scheme == Scheme::HTTP,
                "upstream_h2c requires an http:// upstream"
            );
            let normalized_host = canonical_host(authority.host())
                .expect("validated authority")
                .into_owned();
            let port =
                authority
                    .port_u16()
                    .unwrap_or(if scheme == Scheme::HTTP { 80 } else { 443 });
            ensure!(
                origins.insert((scheme.clone(), normalized_host, port, raw.base_path.clone())),
                "duplicate backends[{index}].upstream"
            );
            let host = HeaderValue::from_str(authority.as_str())?;
            let backend = Backend {
                scheme,
                authority,
                host,
                base_path: raw.base_path,
                weight: raw.weight,
                health: AtomicU64::new(0),
                active_down: AtomicBool::new(false),
                conns: Arc::new(AtomicI32::new(0)),
            };
            if raw.backup {
                backup.push(backend);
            } else {
                primary.push(backend);
            }
        }
        ensure!(!primary.is_empty(), "expected at least one primary backend");
        Ok(Self {
            primary,
            backup,
            cursor: AtomicU64::new(0),
            started: Instant::now(),
            policy,
        })
    }

    pub fn len(&self) -> usize {
        self.primary.len() + self.backup.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Backend> {
        self.primary.iter().chain(&self.backup)
    }

    pub(crate) fn health(&self, active: bool) -> impl Iterator<Item = BackendHealth> {
        let now = if active { 0 } else { self.now_ms() };
        self.primary
            .iter()
            .map(|backend| (backend, false))
            .chain(self.backup.iter().map(|backend| (backend, true)))
            .map(move |(backend, backup)| BackendHealth {
                healthy: self.available(backend, now),
                weight: backend.weight,
                backup,
                conns: backend.conns.load(Relaxed).max(0) as u32,
            })
    }

    pub fn select(&self, active: bool) -> Option<&Backend> {
        if !active && self.len() == 1 {
            return self.primary.first();
        }
        let now = if active { 0 } else { self.now_ms() };
        self.select_group(&self.primary, now)
            .or_else(|| self.select_group(&self.backup, now))
    }

    fn select_group<'a>(&self, group: &'a [Backend], now: u64) -> Option<&'a Backend> {
        let mut eligible = 0u32;
        let mut total = 0u64;
        for (index, backend) in group.iter().enumerate() {
            let health = backend.health.load(Relaxed);
            if !backend.active_down.load(Relaxed) && (health < FAILURE_THRESHOLD || health <= now) {
                eligible |= 1 << index;
                total += u64::from(backend.weight);
            }
        }
        if total == 0 {
            return None;
        }
        if eligible.is_power_of_two() {
            return group.get(eligible.trailing_zeros() as usize);
        }
        let mut ticket = self.cursor.fetch_add(1, Relaxed) % total;
        group.iter().enumerate().find_map(|(index, backend)| {
            if eligible & (1 << index) == 0 {
                return None;
            }
            let weight = u64::from(backend.weight);
            if ticket < weight {
                Some(backend)
            } else {
                ticket -= weight;
                None
            }
        })
    }

    /// The retry plan for one request (WP-23): at most [`MAX_ATTEMPTS`]
    /// backends, led by the policy pick among the available primaries.
    /// After those primaries, use the available backups to fill the
    /// remaining budget. If only backups are available, apply the policy
    /// to them. If none are available, try the primaries again.
    pub fn attempts(&self, active: bool, client: IpAddr) -> Vec<&Backend> {
        let now = if active { 0 } else { self.now_ms() };
        let mut candidates: Vec<&Backend> = self
            .primary
            .iter()
            .filter(|backend| self.available(backend, now))
            .collect();
        let has_primary = !candidates.is_empty();
        if !has_primary {
            candidates = self
                .backup
                .iter()
                .filter(|backend| self.available(backend, now))
                .collect();
            if candidates.is_empty() {
                candidates = self.primary.iter().collect();
            }
        }
        let lead = self.pick(&candidates, client);
        let remaining = candidates
            .into_iter()
            .filter(|&candidate| !std::ptr::eq(lead, candidate));
        let backups = self
            .backup
            .iter()
            .filter(|backend| has_primary && self.available(backend, now));
        std::iter::once(lead)
            .chain(remaining)
            .chain(backups)
            .take(MAX_ATTEMPTS)
            .collect()
    }

    /// Is `backend` in rotation? Mirrors the `select_group` eligibility.
    fn available(&self, backend: &Backend, now: u64) -> bool {
        !backend.active_down.load(Relaxed) && {
            let health = backend.health.load(Relaxed);
            health < FAILURE_THRESHOLD || health <= now
        }
    }

    /// Applies the pool policy to a non-empty candidate list. Semantics
    /// mirror `web::upstream::select`, re-implemented for the legacy
    /// `Backend` type.
    fn pick<'a>(&self, candidates: &[&'a Backend], client: IpAddr) -> &'a Backend {
        debug_assert!(!candidates.is_empty(), "attempts hands in candidates");
        if candidates.len() == 1 {
            return candidates[0];
        }
        match self.policy {
            Policy::RoundRobin => {
                let ticket = self.cursor.fetch_add(1, Relaxed);
                pick_by_ticket(&weighted_expand(candidates), ticket)
            }
            Policy::Random => pick_by_ticket(&weighted_expand(candidates), random_u64()),
            Policy::IpHash => {
                let mut hasher = DefaultHasher::new();
                client.hash(&mut hasher);
                pick_by_ticket(&weighted_expand(candidates), hasher.finish())
            }
            Policy::LeastConn => {
                // conns / weight, ties resolved by the earlier candidate.
                let mut best = candidates[0];
                let mut best_score = f64::INFINITY;
                for backend in candidates {
                    let score = f64::from(backend.conns.load(Relaxed)) / f64::from(backend.weight);
                    if score < best_score {
                        best_score = score;
                        best = backend;
                    }
                }
                best
            }
        }
    }

    pub fn connected(&self, backend: &Backend, active: bool) {
        if self.len() > 1 {
            if active {
                let _ = backend.health.try_update(Relaxed, Relaxed, |value| {
                    (value < FAILURE_THRESHOLD).then_some(0)
                });
            } else {
                backend.health.store(0, Relaxed);
            }
        }
    }

    pub fn connection_failed(&self, backend: &Backend) {
        if self.len() > 1 {
            backend.connection_failed(self.now_ms());
        }
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }
}

/// Expands candidates by weight so a weighted ticket maps proportionally
/// (same shape as `web::upstream::select`).
fn weighted_expand<'a>(candidates: &[&'a Backend]) -> Vec<&'a Backend> {
    candidates
        .iter()
        .flat_map(|backend| std::iter::repeat_n(*backend, usize::from(backend.weight)))
        .collect()
}

/// Maps an arbitrary ticket onto the expanded list; `expanded` is never
/// empty because every weight is 1..=100.
fn pick_by_ticket<'a>(expanded: &[&'a Backend], ticket: u64) -> &'a Backend {
    expanded[(ticket % expanded.len() as u64) as usize]
}

/// Random u64 without pulling in the `rand` crate (workspace getrandom).
fn random_u64() -> u64 {
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_err() {
        // Entropy failure is practically impossible; fall back to a
        // counter-ish value so selection still rotates.
        return std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.subsec_nanos() as u64)
            .unwrap_or(0);
    }
    u64::from_le_bytes(bytes)
}

impl Backend {
    /// Counts one in-flight attempt for least-connections and status.
    pub(crate) fn enter(&self) -> BackendAttempt {
        self.conns.fetch_add(1, Relaxed);
        BackendAttempt(Arc::clone(&self.conns))
    }

    pub fn mark_active(&self, healthy: bool) -> bool {
        if healthy {
            let was_passively_down = self.health.swap(0, Relaxed) >= FAILURE_THRESHOLD;
            self.active_down.swap(false, Relaxed) || was_passively_down
        } else {
            !self.active_down.swap(true, Relaxed)
        }
    }

    fn connection_failed(&self, now: u64) {
        let _ = self.health.try_update(Relaxed, Relaxed, |state| {
            if state < FAILURE_THRESHOLD - 1 {
                Some(state + 1)
            } else if state < FAILURE_THRESHOLD || state <= now {
                Some(now.saturating_add(COOLDOWN_MS))
            } else {
                None
            }
        });
    }
}

/// WP-23 出站 PROXY v2: the 16-byte fixed header followed by the
/// address sequence — signature, version+command (0x21 = v2 PROXY),
/// family+protocol, the address length, then source and destination
/// addresses and ports. The visitor is the source, the backend the
/// destination. Non-IP transports have no representation here (the
/// compiled site options forbid them together with SNI-from-host).
/// 下一批次接线：proxy-protocol 站点在 http1 握手前写入该前导。
#[allow(dead_code)] // the connection path lands next; tests pin the format
pub fn proxy_v2_header(source: std::net::SocketAddr, destination: std::net::SocketAddr) -> Vec<u8> {
    const SIGNATURE: [u8; 12] = [
        0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
    ];
    let (family_protocol, address_len) = match (source, destination) {
        (std::net::SocketAddr::V4(_), std::net::SocketAddr::V4(_)) => (0x11_u8, 4_u16),
        _ => (0x21, 16),
    };
    let to_bytes = |address: &std::net::SocketAddr| match address {
        std::net::SocketAddr::V4(v4) => v4.ip().octets().to_vec(),
        std::net::SocketAddr::V6(v6) => v6.ip().octets().to_vec(),
    };
    let mut header = Vec::with_capacity(16 + usize::from(address_len) * 2 + 4);
    header.extend_from_slice(&SIGNATURE);
    header.push(0x21);
    header.push(family_protocol);
    header.extend_from_slice(&(address_len * 2).to_be_bytes());
    header.extend_from_slice(&to_bytes(&source));
    header.extend_from_slice(&to_bytes(&destination));
    header.extend_from_slice(&source.port().to_be_bytes());
    header.extend_from_slice(&destination.port().to_be_bytes());
    header
}

#[cfg(test)]
mod proxy_v2_tests {
    use super::proxy_v2_header;
    use std::net::SocketAddr;

    #[test]
    fn ipv4_header_carries_the_wire_sequence() {
        let header = proxy_v2_header(
            "198.51.100.7:51000".parse::<SocketAddr>().expect("source"),
            "203.0.113.9:80".parse::<SocketAddr>().expect("target"),
        );
        // 16 fixed + 8 addresses + 4 ports = 28 bytes.
        assert_eq!(header.len(), 28);
        assert_eq!(
            &header[..12],
            &[
                0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
            ]
        );
        assert_eq!(&header[12..14], &[0x21, 0x11], "v2 PROXY over TCP/IPv4");
        assert_eq!(&header[14..16], &[0x00, 0x08], "8 bytes of addresses");
        assert_eq!(&header[16..20], &[198, 51, 100, 7], "source address");
        assert_eq!(&header[20..24], &[203, 0, 113, 9], "destination address");
        assert_eq!(&header[24..26], &[0xC7, 0x38], "51000");
        assert_eq!(&header[26..28], &[0x00, 0x50], "80");
    }

    #[test]
    fn ipv6_header_widens_the_address_block() {
        let header = proxy_v2_header(
            "[2001:db8::5]:42000".parse::<SocketAddr>().expect("source"),
            "[2001:db8::9]:443".parse::<SocketAddr>().expect("target"),
        );
        assert_eq!(header.len(), 52);
        assert_eq!(&header[12..14], &[0x21, 0x21], "v2 PROXY over TCP/IPv6");
        assert_eq!(&header[14..16], &[0x00, 0x20], "32 bytes of addresses");
        assert_eq!(
            &header[16..32],
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5]
        );
        assert_eq!(&header[48..50], &[0xA4, 0x10], "42000");
        assert_eq!(&header[50..52], &[0x01, 0xBB], "443");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(port: u16, weight: u16, backup: bool) -> RawBackend {
        RawBackend {
            upstream: format!("http://127.0.0.1:{port}"),
            weight,
            backup,
            base_path: String::new(),
        }
    }

    fn pool(backends: Vec<RawBackend>, policy: Policy) -> BackendPool {
        BackendPool::compile(None, backends, false, policy).unwrap()
    }

    fn port(backend: &Backend) -> u16 {
        backend
            .authority
            .port_u16()
            .expect("test backends have ports")
    }

    #[test]
    fn cooldown_and_recovery_are_scoped_to_the_selected_backend() {
        let pool = pool(
            vec![raw(8001, 1, false), raw(8002, 1, true)],
            Policy::default(),
        );
        let primary = &pool.primary[0];
        let now = 100;
        for _ in 0..2 {
            primary.connection_failed(now);
            assert!(pool.select_group(&pool.primary, now).is_some());
        }
        primary.connection_failed(now);
        assert!(
            pool.select_group(&pool.primary, now + COOLDOWN_MS - 1)
                .is_none()
        );
        assert_eq!(pool.select(false).unwrap().authority.port_u16(), Some(8002));
        let health: Vec<_> = pool.health(false).collect();
        assert!(!health[0].healthy);
        assert!(!health[0].backup);
        assert!(health[1].healthy);
        assert!(health[1].backup);
        assert!(
            pool.select_group(&pool.primary, now + COOLDOWN_MS)
                .is_some()
        );
        pool.connected(primary, false);
        assert_eq!(pool.select(false).unwrap().authority.port_u16(), Some(8001));
    }

    #[test]
    fn attempts_never_exceed_three_and_deduplicate() {
        let pool = pool(
            vec![
                raw(8004, 1, true),
                raw(8001, 1, false),
                raw(8002, 1, false),
                raw(8003, 1, false),
            ],
            Policy::default(),
        );
        let order: Vec<u16> = pool
            .attempts(false, "192.0.2.7".parse().unwrap())
            .iter()
            .map(|backend| port(backend))
            .collect();
        assert_eq!(order.len(), 3);
        assert!(
            order.iter().all(|port| [8001, 8002, 8003].contains(port)),
            "every attempt is a distinct pool member: {order:?}"
        );
        assert!(
            order.windows(2).all(|pair| pair[0] != pair[1]),
            "no backend is tried twice: {order:?}"
        );

        let four = BackendPool::compile(
            None,
            (0..4)
                .map(|index| raw(8100 + index as u16, 1, false))
                .collect(),
            false,
            Policy::default(),
        )
        .unwrap();
        assert_eq!(four.attempts(false, "192.0.2.7".parse().unwrap()).len(), 3);
    }

    #[test]
    fn attempts_prefer_available_then_backup_then_all_primaries() {
        let pool = pool(
            vec![raw(8001, 1, false), raw(8002, 1, true)],
            Policy::default(),
        );
        // While the primary is available it leads, followed by standby.
        let healthy: Vec<u16> = pool
            .attempts(false, "192.0.2.7".parse().unwrap())
            .iter()
            .map(|backend| port(backend))
            .collect();
        assert_eq!(healthy, [8001, 8002]);

        // After the passive threshold the backup takes over.
        for _ in 0..FAILURE_THRESHOLD {
            pool.connection_failed(&pool.primary[0]);
        }
        let failed_over: Vec<u16> = pool
            .attempts(false, "192.0.2.7".parse().unwrap())
            .iter()
            .map(|backend| port(backend))
            .collect();
        assert_eq!(failed_over, [8002]);

        // Backup down too: fall back to all primaries — better to try.
        for _ in 0..FAILURE_THRESHOLD {
            pool.connection_failed(&pool.backup[0]);
        }
        let last_resort: Vec<u16> = pool
            .attempts(false, "192.0.2.7".parse().unwrap())
            .iter()
            .map(|backend| port(backend))
            .collect();
        assert_eq!(last_resort, [8001]);
    }

    #[test]
    fn round_robin_attempts_rotate_with_weights() {
        let pool = pool(
            vec![raw(8001, 3, false), raw(8002, 1, false)],
            Policy::RoundRobin,
        );
        let client = "192.0.2.7".parse().unwrap();
        let mut heavy = 0;
        for _ in 0..8 {
            if port(pool.attempts(false, client)[0]) == 8001 {
                heavy += 1;
            }
        }
        // Weight 3:1 expanded over a shared cursor: exactly 6:2 in 8 leads.
        assert_eq!(heavy, 6);
    }

    #[test]
    fn ip_hash_attempts_map_a_client_stably() {
        let pool = pool(
            vec![raw(8001, 1, false), raw(8002, 1, false)],
            Policy::IpHash,
        );
        let client = "192.0.2.7".parse().unwrap();
        let lead = port(pool.attempts(false, client)[0]);
        for _ in 0..5 {
            assert_eq!(port(pool.attempts(false, client)[0]), lead);
        }
    }

    #[test]
    fn least_conn_attempts_prefer_the_idle_backend() {
        let pool = pool(
            vec![raw(8001, 1, false), raw(8002, 1, false)],
            Policy::LeastConn,
        );
        let client = "192.0.2.7".parse().unwrap();
        // Both idle: the earlier candidate wins the tie.
        assert_eq!(port(pool.attempts(false, client)[0]), 8001);
        let attempt = pool.primary[0].enter();
        assert_eq!(port(pool.attempts(false, client)[0]), 8002);
        assert_eq!(pool.health(false).next().unwrap().conns, 1);
        drop(attempt);
        assert_eq!(port(pool.attempts(false, client)[0]), 8001);
        assert_eq!(pool.health(false).next().unwrap().conns, 0);
    }

    #[test]
    fn single_backend_pool_returns_that_backend() {
        let pool = pool(vec![raw(8001, 1, false)], Policy::default());
        let client = "192.0.2.7".parse().unwrap();
        for _ in 0..3 {
            let order = pool.attempts(false, client);
            assert_eq!(order.len(), 1);
            assert_eq!(port(order[0]), 8001);
        }
        assert_eq!(
            pool.cursor.load(Relaxed),
            0,
            "no ticket work for one backend"
        );
    }
}
