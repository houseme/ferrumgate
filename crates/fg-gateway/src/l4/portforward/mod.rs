//! Port forwarding aligned to the upstream model (WP-34): portforward.json
//! with settings + rules, upstream defaults, collection API.
pub mod bridge;
pub mod compile;
pub mod lucky;
pub mod model;
pub mod routes;
pub mod runtime;
pub mod validate;

pub use crate::{forward_metrics::TcpRelayUsage, udp_forward::SharedSessionBudget};
pub use compile::{CompiledRule, Limits, RuleStats, compile};
pub use model::{FileConfig, Protocol, ProxyProtocol, Rule, Settings};
pub use routes::{RoutesState, mount};
pub use runtime::{Runtime, UdpBudget, UdpLease};
pub use validate::{Problem, normalize, validate};

/// The shared UDP budget a saved setting would use on startup.
pub fn startup_udp_session_limit(configured: u32) -> usize {
    let limit = if configured == 0 {
        validate::MAX_UDP_SESSIONS
    } else {
        configured
    };
    (limit as usize).min(crate::udp_forward::MAX_SESSIONS)
}
