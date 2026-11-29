//! WP-72 Wake-on-LAN (`fg-wol`) optional module crate.
//!
//! Provides Wake-on-LAN magic packet dispatch, TCP/agent online detection,
//! remote shutdown via embedded cross-platform agent / SSH / HTTP, Bemfa Cloud
//! MQTT 3.1.1 over TLS voice control, and the management + public agent HTTP API.

#![forbid(unsafe_code)]

pub mod agent;
pub mod bemfa;
pub mod magic;
mod managed;
pub mod model;
pub mod online;
pub mod routes;
pub mod shutdown;
pub mod validate;

pub use managed::{ManagedDevice, ManagedWakeError, ManagedWol};

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use arc_swap::ArcSwap;
use axum::Router;
use fg_config::{ConfigStore, Loaded};
use fg_net as _;
use tokio::sync::{Mutex, watch};

use crate::agent::hub::AgentHub;
use crate::bemfa::{BemfaAction, BemfaClientConfig, BemfaCommandHandler, BemfaRunner};
use crate::magic::{
    BoxFuture, PacketSender, WakeResult, default_sender, parse_mac, resolve_targets,
    wake_with_sender,
};
use crate::model::{
    Action, BemfaStatus, CONFIG_NAME, DeviceStatus, FileConfig, ShutdownMode, constant_time_eq,
    generate_agent_token, generate_key, limits,
};
use crate::online::{TcpProbeFn, check_device_status_with_prober, default_tcp_prober};
use crate::routes::ApiError;
use crate::shutdown::ssh::{ListSshTargetsFn, SshExecFn};
use crate::shutdown::{ShutdownManager, ShutdownOutcome};
use crate::validate::{normalize_file_config, validate_file_config};

/// External capabilities injected by the host binary (or tests).
pub struct Deps {
    /// Execute a single-shot SSH command via Web Terminal (`WP-61`).
    pub ssh_exec: Option<SshExecFn>,
    /// List available Web Terminal SSH connections.
    pub list_ssh_targets: Option<ListSshTargetsFn>,
    /// UDP magic packet sender (defaults to real `SO_BROADCAST` UDP sockets).
    pub packet_sender: Arc<dyn PacketSender>,
    /// TCP reachability prober (defaults to real `tokio::net::TcpStream::connect`).
    pub tcp_prober: TcpProbeFn,
    /// Bemfa MQTT client settings.
    pub bemfa_config: BemfaClientConfig,
    /// Optional custom TLS config for Bemfa MQTT (defaults to `webpki-roots`).
    pub bemfa_tls_config: Option<Arc<rustls::ClientConfig>>,
    /// TCP online probe timeout.
    pub online_probe_timeout: Duration,
    /// Long-poll wait duration for `/api/wol/public/agent/poll` (default 25s).
    pub agent_poll_wait: Duration,
    /// Maximum execution duration for remote shutdown (default 30s).
    pub shutdown_timeout: Duration,
}

impl Default for Deps {
    fn default() -> Self {
        Self {
            ssh_exec: None,
            list_ssh_targets: None,
            packet_sender: default_sender(),
            tcp_prober: default_tcp_prober(),
            bemfa_config: BemfaClientConfig::default(),
            bemfa_tls_config: None,
            online_probe_timeout: limits::ONLINE_PROBE_TIMEOUT,
            agent_poll_wait: limits::AGENT_POLL_WAIT,
            shutdown_timeout: limits::SHUTDOWN_TIMEOUT,
        }
    }
}

/// Shared runtime state backing both the HTTP API and the Bemfa background loop.
pub struct WolState {
    pub store: Arc<ConfigStore>,
    pub config: ArcSwap<FileConfig>,
    pub write_lock: Mutex<()>,
    pub cfg_tx: watch::Sender<FileConfig>,
    pub hub: Arc<AgentHub>,
    pub shutdown_mgr: Arc<ShutdownManager>,
    pub bemfa_status: Arc<RwLock<BemfaStatus>>,
    pub deps: Deps,
}

impl WolState {
    /// Load `wol.json` (or initialize defaults), normalize, validate, and build `WolState`.
    pub fn load_or_init(store: Arc<ConfigStore>, deps: Deps) -> Result<Arc<Self>> {
        let mut cfg = match store
            .load::<FileConfig>(CONFIG_NAME)
            .context("load wol.json")?
        {
            Loaded::Found(c) => c,
            Loaded::Missing => FileConfig::default(),
        };

        normalize_file_config(&mut cfg);
        for dev in &mut cfg.devices {
            if dev.key.is_empty() {
                dev.key = generate_key();
            }
            if dev.shutdown_mode == ShutdownMode::Agent && dev.agent_token.is_empty() {
                dev.agent_token = generate_agent_token();
            }
        }
        validate_file_config(&cfg).map_err(|e| anyhow!("invalid wol.json: {e}"))?;

        let (cfg_tx, _cfg_rx) = watch::channel(cfg.clone());
        let shutdown_mgr = Arc::new(ShutdownManager::with_timeout(deps.shutdown_timeout));
        let bemfa_status = Arc::new(RwLock::new(BemfaStatus::default()));

        Ok(Arc::new(Self {
            store,
            config: ArcSwap::from_pointee(cfg),
            write_lock: Mutex::new(()),
            cfg_tx,
            hub: Arc::new(AgentHub::new()),
            shutdown_mgr,
            bemfa_status,
            deps,
        }))
    }

    /// Lock-free read of the current configuration snapshot.
    pub fn snapshot(&self) -> Arc<FileConfig> {
        self.config.load_full()
    }

    /// Persist a validated configuration atomically and notify hot-reload watchers.
    pub fn save_config(&self, cfg: FileConfig) -> Result<(), ApiError> {
        validate_file_config(&cfg).map_err(|e| ApiError::bad_request(e.to_string()))?;
        self.store
            .save(CONFIG_NAME, &cfg)
            .map_err(|e| ApiError::internal(format!("failed to save wol.json: {e}")))?;
        self.config.store(Arc::new(cfg.clone()));
        self.cfg_tx.send_replace(cfg);
        Ok(())
    }

    /// Send Wake-on-LAN magic packets for the specified device key.
    pub async fn wake_device(&self, key: &str) -> Result<WakeResult, ApiError> {
        let cfg = self.snapshot();
        let dev = cfg
            .devices
            .iter()
            .find(|d| d.key == key)
            .cloned()
            .ok_or_else(|| ApiError::not_found(format!("device '{key}' not found")))?;

        let mut macs = Vec::with_capacity(dev.macs.len());
        for raw in &dev.macs {
            macs.push(parse_mac(raw).map_err(|e| ApiError::bad_request(e.to_string()))?);
        }
        let targets = resolve_targets(&dev.broadcast_ips, dev.port)
            .map_err(|e| ApiError::bad_request(e.to_string()))?;
        let repeat = if dev.repeat == 0 {
            limits::DEFAULT_REPEAT
        } else {
            dev.repeat
        };

        wake_with_sender(self.deps.packet_sender.as_ref(), &macs, &targets, repeat)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))
    }

    /// Execute remote shutdown (`shutdown` / `reboot` / `sleep`) for the specified device key.
    pub async fn shutdown_device(
        &self,
        key: &str,
        action: Action,
    ) -> Result<ShutdownOutcome, ApiError> {
        let cfg = self.snapshot();
        let dev = cfg
            .devices
            .iter()
            .find(|d| d.key == key)
            .ok_or_else(|| ApiError::not_found(format!("device '{key}' not found")))?;

        self.shutdown_configured_device(dev, action).await
    }

    async fn shutdown_configured_device(
        &self,
        device: &model::Device,
        action: Action,
    ) -> Result<ShutdownOutcome, ApiError> {
        self.shutdown_mgr
            .execute(device, action, &self.hub, self.deps.ssh_exec.as_ref())
            .await
            .map_err(ApiError::from)
    }

    /// Check online status for a single device.
    pub async fn device_status(&self, key: &str) -> Result<DeviceStatus, ApiError> {
        let cfg = self.snapshot();
        let dev = cfg
            .devices
            .iter()
            .find(|d| d.key == key)
            .cloned()
            .ok_or_else(|| ApiError::not_found(format!("device '{key}' not found")))?;

        Ok(check_device_status_with_prober(
            &dev,
            &self.hub,
            self.deps.online_probe_timeout,
            &self.deps.tcp_prober,
        )
        .await)
    }

    /// Check online status for all configured devices.
    pub async fn all_device_statuses(&self) -> BTreeMap<String, DeviceStatus> {
        let cfg = self.snapshot();
        let mut out = BTreeMap::new();
        for dev in &cfg.devices {
            let st = check_device_status_with_prober(
                dev,
                &self.hub,
                self.deps.online_probe_timeout,
                &self.deps.tcp_prober,
            )
            .await;
            out.insert(dev.key.clone(), st);
        }
        out
    }

    /// Authenticate a raw agent token across all configured `agent` devices using
    /// constant-time comparison (`subtle`), returning `(device_key, current_hub_generation)`.
    pub async fn find_device_by_agent_token(&self, token: &str) -> Option<(String, u64)> {
        if token.is_empty() {
            return None;
        }
        // Read the token and generation together with respect to configuration
        // updates, which persist the new token before revoking the old generation.
        let _guard = self.write_lock.lock().await;
        let cfg = self.snapshot();
        let mut matched: Option<String> = None;
        for dev in &cfg.devices {
            if dev.shutdown_mode != ShutdownMode::Agent || dev.agent_token.is_empty() {
                continue;
            }
            if constant_time_eq(&dev.agent_token, token) {
                matched = Some(dev.key.clone());
            }
        }
        matched.map(|key| {
            let generation = self.hub.generation(&key);
            (key, generation)
        })
    }
}

struct StateBemfaHandler {
    state: Arc<WolState>,
}

impl BemfaCommandHandler for StateBemfaHandler {
    fn handle(&self, device_key: String, action: BemfaAction) -> BoxFuture<'static, Result<()>> {
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            match action {
                BemfaAction::Wake => state
                    .wake_device(&device_key)
                    .await
                    .map(|_| ())
                    .map_err(|e| anyhow!(e.message)),
                BemfaAction::Shutdown => state
                    .shutdown_device(&device_key, Action::Shutdown)
                    .await
                    .map(|_| ())
                    .map_err(|e| anyhow!(e.message)),
            }
        })
    }
}

/// Wake-on-LAN module implementing `fg_core::module::Module`.
pub struct Module {
    state: Arc<WolState>,
}

impl Module {
    pub fn new(store: Arc<ConfigStore>, deps: Deps) -> Result<Self> {
        let state = WolState::load_or_init(store, deps)?;
        Ok(Self { state })
    }

    pub fn state(&self) -> Arc<WolState> {
        Arc::clone(&self.state)
    }

    pub fn router(&self) -> Router {
        routes::router(Arc::clone(&self.state))
    }

    pub fn management_router(&self) -> Router {
        routes::management_router(Arc::clone(&self.state))
    }

    pub fn public_router(&self) -> Router {
        routes::public_router(Arc::clone(&self.state))
    }
}

impl fg_core::module::Module for Module {
    const ID: &'static str = "wol";

    async fn run(self, drain: watch::Receiver<bool>) -> Result<()> {
        let runner = match self.state.deps.bemfa_tls_config.clone() {
            Some(tls) => BemfaRunner::with_tls_config(self.state.deps.bemfa_config.clone(), tls),
            None => BemfaRunner::new(self.state.deps.bemfa_config.clone())?,
        }
        .with_status_handle(Arc::clone(&self.state.bemfa_status));

        let cfg_rx = self.state.cfg_tx.subscribe();
        let handler: Arc<dyn BemfaCommandHandler> = Arc::new(StateBemfaHandler {
            state: Arc::clone(&self.state),
        });

        runner.run(cfg_rx, handler, drain).await;
        Ok(())
    }
}
