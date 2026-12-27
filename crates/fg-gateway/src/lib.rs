//! FerrumGate data plane and configuration lifecycle.

#![forbid(unsafe_code)]

mod acme;
mod backend;
mod cert_deploy;
pub mod certs;
mod config;
pub mod dir_config;
pub use dir_config::AdminBridgeValidator;
mod dns01;
mod domains;
mod forward_metrics;
mod forward_ports;
mod health;
pub mod l4;
pub mod legacy_config;
mod proxy;
mod server;
mod site;
mod source_policy;
mod source_quota;
mod static_files;
mod tcp_forward;
mod tls;
mod udp_forward;
#[cfg(feature = "waf")]
mod waf;
pub mod web;
mod websocket;
#[cfg(feature = "waf")]
pub use waf::WafRuntime;

use std::path::Path;

pub use server::{
    DirectoryCertificates, GuardOptions, GuardedListener, GuardedListenerStartupError,
    CacheAdmin, ManagementReady, PasskeyAdmin, REGISTRY, WebObservations, serve,
    serve_managed,
    serve_managed_with_confirmation, serve_management_only, serve_with_management,
    serve_with_management_events, serve_with_ready,
};

/// Load and validate the gateway configuration and referenced TLS material.
/// The path is the legacy TOML file or (WP-39) a configuration directory.
pub async fn check_config(path: &Path) -> anyhow::Result<()> {
    let config = if path.is_dir() {
        dir_config::check(path).await?
    } else {
        config::load(path, std::sync::Arc::default()).await?
    };
    server::REGISTRY.validate_disabled(&config.disabled_modules, false)
}
