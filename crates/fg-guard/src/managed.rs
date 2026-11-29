//! The bounded directory-mode guard runtime. Only administrator auth-failure
//! events feed the in-memory table. This runtime does not enforce the table.

use std::{future, sync::Arc};

use anyhow::{Context, Result, ensure};
use fg_config::ConfigStore;
use fg_core::events::{Event, EventBus, Kind};
use tokio::sync::watch;

use crate::{
    bans::GuardService,
    jail::{JailEngine, JailSource, event_source::event_ip},
    model::{FILE_NAME, FileConfig},
    validate,
};

const MAX_CONFIG_BYTES: usize = 256 * 1024;
const MAX_JAILS: usize = 8;

pub struct ManagedGuard {
    config: Arc<FileConfig>,
    engine: Arc<JailEngine>,
    events: EventBus,
}

impl ManagedGuard {
    /// Loads the explicit production configuration without opening a persistent
    /// ban file or starting unsupported event sources, listeners, and firewall jobs.
    pub fn configured(store: &ConfigStore, events: EventBus) -> Result<Option<Self>> {
        let Some(raw) = store.load_raw(FILE_NAME)? else {
            return Ok(None);
        };
        ensure!(
            raw.len() <= MAX_CONFIG_BYTES,
            "guard.json exceeds the 256 KiB managed configuration limit"
        );
        let raw: FileConfig = serde_json::from_slice(&raw).context("parse guard.json")?;
        if !raw.settings.enable {
            return Ok(None);
        }

        ensure!(
            !raw.settings.firewall && !raw.settings.trap.enable && !raw.settings.scan.enable,
            "managed guard requires firewall, decoy ports and scan detection disabled"
        );
        ensure!(
            raw.jails.len() <= MAX_JAILS,
            "managed guard accepts at most {MAX_JAILS} jail rules"
        );
        ensure!(
            raw.jails.iter().all(|rule| !rule.enable
                || (rule.source == JailSource::Event && rule.target.trim() == "auth.failed")),
            "managed guard supports only auth.failed event jails"
        );
        let config = validate::normalize(raw);
        if let Some(problem) = validate::validate(&config).first() {
            anyhow::bail!("invalid guard configuration field {}", problem.field);
        }
        let service = GuardService::open_memory(&config.settings, events.clone());
        let engine = Arc::new(JailEngine::new(service, fg_net::banlist::system_clock()));
        engine.reload(&config).context("compile guard jails")?;
        Ok(Some(Self {
            config: Arc::new(config),
            engine,
            events,
        }))
    }

    pub fn config(&self) -> Arc<FileConfig> {
        Arc::clone(&self.config)
    }

    pub fn engine(&self) -> Arc<JailEngine> {
        Arc::clone(&self.engine)
    }
}

fn observe(engine: &JailEngine, event: &Event) {
    if event.kind == Kind::AuthFailed
        && event.module == "auth"
        && let Some(peer) = event_ip(event)
    {
        engine.on_event(event.kind.info().name, peer, event.time);
    }
}

impl fg_core::module::Module for ManagedGuard {
    const ID: &'static str = "guard";

    async fn run(self, mut drain: watch::Receiver<bool>) -> Result<()> {
        if *drain.borrow() {
            return Ok(());
        }
        let _subscription = if self.config.jails.iter().any(|jail| jail.enable) {
            let engine = self.engine();
            Some(self.events.subscribe(move |event| {
                observe(&engine, &event);
                future::ready(())
            })?)
        } else {
            None
        };
        let _ = drain.wait_for(|stop| *stop).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn configured_guard_requires_opt_in_and_supports_only_auth_events() -> Result<()> {
        let path = tempfile::tempdir()?;
        let store = ConfigStore::open(path.path())?;
        let events = EventBus::default();
        assert!(ManagedGuard::configured(&store, events.clone())?.is_none());
        store.save(
            FILE_NAME,
            &serde_json::json!({"settings": {"enable":false}}),
        )?;
        assert!(ManagedGuard::configured(&store, events.clone())?.is_none());
        store.save(
            FILE_NAME,
            &serde_json::json!({"settings": {"enable":true,"firewall":true}}),
        )?;
        assert!(ManagedGuard::configured(&store, events.clone()).is_err());
        store.save(
            FILE_NAME,
            &serde_json::json!({
                "settings": {"enable": true},
                "jails": [{"enable": true, "source": "command", "target": "forbidden"}],
            }),
        )?;
        assert!(ManagedGuard::configured(&store, events.clone()).is_err());
        store.save(
            FILE_NAME,
            &serde_json::json!({
                "settings": {"enable": true},
                "jails": [{
                    "key":"cafecafe1234", "name":"Failed logins", "enable": true,
                    "source":"event", "target":"auth.failed", "maxRetry":2
                }],
            }),
        )?;
        let guard = ManagedGuard::configured(&store, events)?.context("enabled guard")?;
        let engine = guard.engine();
        let address = "203.0.113.4";
        let mut event = Event::new(Kind::AuthFailed, "another-module");
        event.fields.push(("ip", address.to_owned()));
        observe(&engine, &event);
        event.module = "auth";
        observe(&engine, &event);
        assert!(!engine.service().is_banned(address.parse()?));
        observe(&engine, &event);
        assert!(engine.service().is_banned(address.parse()?));
        assert!(!store.data_dir("guard")?.exists());
        Ok(())
    }
}
