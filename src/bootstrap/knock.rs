use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use anyhow::{Result, ensure};
use axum::{Json, http::Method, response::IntoResponse as _};
use fg_admin::{ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_core::events::EventBus;
use fg_knock::{Engine, Hooks, KnockInventory};
use serde_json::json;
use tokio::sync::watch;

pub(super) struct ManagedKnock {
    inventory: KnockInventory,
    pub engine: Option<Arc<Engine>>,
    udp_listening: Arc<AtomicBool>,
}

pub(super) fn prepare(
    store: &ConfigStore,
    settings: &SettingsState,
    demo: bool,
    events: EventBus,
    bans: Option<Arc<fg_net::banlist::BanTable>>,
) -> Result<Option<ManagedKnock>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|id| id == "knock")
    {
        return Ok(None);
    }
    let Some((inventory, config)) = KnockInventory::load(store)? else {
        return Ok(None);
    };
    let engine = if config.settings.runtime_enable {
        ensure!(
            fg_knock::validate(&config).is_empty(),
            "invalid knock runtime configuration"
        );
        ensure!(
            !config.settings.auto_firewall
                && !config.rules.iter().any(|rule| rule.enable && rule.firewall),
            "managed knock requires autoFirewall and rule firewall disabled"
        );
        Some(Engine::from_config(
            &config,
            Hooks {
                events: Some(events),
                bans,
                ..Hooks::default()
            },
            None,
        ))
    } else {
        None
    };
    Ok(Some(ManagedKnock {
        inventory,
        engine,
        udp_listening: Arc::default(),
    }))
}

pub(super) fn mount(router: ApiRouter, module: &ManagedKnock) -> ApiRouter {
    let inventory = &module.inventory;
    let rules = Arc::new(inventory.clone());
    let settings = rules.clone();
    let engine = module.engine.clone();
    let udp_listening = module.udp_listening.clone();
    let count = inventory.rules.len();
    let enabled = inventory.rules.iter().filter(|rule| rule.enable).count();
    router
        .route(
            Method::GET,
            "/api/knock/rules",
            "List configured port authorization rule metadata",
            move || async move { Json(&rules.rules).into_response() },
        )
        .route(
            Method::GET,
            "/api/knock/settings",
            "Get port authorization settings metadata",
            move || async move { Json(&settings.settings).into_response() },
        )
        .route(
            Method::GET,
            "/api/knock/status",
            "Get port authorization inventory status",
            move || async move { Json(json!({
                "configured": true,
                "readOnly": true,
                "runtimeActive": engine.as_ref().is_some_and(|engine| !engine.snapshot().keys.is_empty()),
                "udpListening": udp_listening.load(Ordering::Acquire),
                "rules": count,
                "enabledRules": enabled,
                "grants": engine.as_ref().map_or(0, |engine| engine.grants().active_count(engine.now())),
            })) },
        )
}

impl ManagedKnock {
    pub(super) async fn run(self, mut drain: watch::Receiver<bool>) -> Result<()> {
        let Some(engine) = self.engine else {
            return Ok(());
        };
        let config = engine.snapshot();
        let port = config.settings.port;
        let result = if port != 0 && !config.keys.is_empty() && !*drain.borrow() {
            match fg_knock::listen::bind(port).await {
                Ok(socket) => {
                    self.udp_listening.store(true, Ordering::Release);
                    let result =
                        fg_knock::listen::serve_until_drain(engine.clone(), socket, drain).await;
                    self.udp_listening.store(false, Ordering::Release);
                    result
                }
                Err(error) => Err(error),
            }
        } else {
            let _ = drain.wait_for(|stop| *stop).await;
            Ok(())
        };
        engine.shutdown().await;
        result
    }
}

#[cfg(feature = "mod-protoroute")]
pub(super) struct KnockProvider(pub Arc<Engine>);

#[cfg(feature = "mod-protoroute")]
impl fg_protoroute::KnockProvider for KnockProvider {
    fn has_rule(&self, rule_key: &str) -> bool {
        self.0.grants().has_rule(rule_key)
    }

    fn is_open(&self, rule_key: &str, peer: std::net::IpAddr, listen_port: u16) -> bool {
        self.0.grants().admitted_port(
            peer,
            rule_key,
            fg_knock::Access::new(fg_knock::Proto::Tcp, listen_port),
            self.0.now(),
        )
    }

    fn handle_spa<'a>(
        &'a self,
        peer: std::net::SocketAddr,
        _listen_port: u16,
        packet: &'a [u8],
    ) -> fg_core::check::BoxFut<'a, ()> {
        // The protocol router retains the TCP line delimiter in the sniffed bytes.
        let packet = packet
            .strip_suffix(b"\r\n")
            .or_else(|| packet.strip_suffix(b"\n"))
            .unwrap_or(packet);
        Box::pin(async move {
            self.0.submit(packet, peer).await;
        })
    }
}
