//! The bounded directory-mode guard runtime. Enabled event rules consume
//! administrator, Web password, and supported file-service login failures.

use std::{
    future,
    sync::{Arc, Mutex},
};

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
    /// Loads the explicit production configuration and the optional ban file.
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
                || (rule.source == JailSource::Event
                    && matches!(
                        rule.target.trim(),
                        "auth.failed" | "web.auth.failed" | "fileauth.failed"
                    ))),
            "managed guard supports only auth.failed, web.auth.failed and fileauth.failed event jails"
        );
        let config = validate::normalize(raw);
        if let Some(problem) = validate::validate(&config).first() {
            anyhow::bail!("invalid guard configuration field {}", problem.field);
        }
        let service = if config.settings.persist_bans {
            GuardService::open(store, &config.settings, events.clone())?
        } else {
            GuardService::open_memory(&config.settings, events.clone())
        };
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

    pub fn observes_web_auth_failures(&self) -> bool {
        self.config.jails.iter().any(|rule| {
            rule.enable && rule.source == JailSource::Event && rule.target == "web.auth.failed"
        })
    }
}

fn observe(engine: &JailEngine, event: &Event) {
    if matches!(
        (event.kind, event.module),
        (Kind::AuthFailed, "auth")
            | (Kind::WebAuthFailed, "webservice")
            | (Kind::FileAuthFailed, "ftp" | "webdav")
    ) && let Some(peer) = event_ip(event)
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
        let stopped = Arc::new(Mutex::new(false));
        let subscription = if self.config.jails.iter().any(|jail| jail.enable) {
            let engine = self.engine();
            let stopped = stopped.clone();
            Some(self.events.subscribe(move |event| {
                let stopped = stopped.lock().expect("guard event lock");
                if !*stopped {
                    observe(&engine, &event);
                }
                future::ready(())
            })?)
        } else {
            None
        };
        let _ = drain.wait_for(|stop| *stop).await;
        drop(subscription);
        if self.config.settings.persist_bans {
            tokio::task::spawn_blocking(move || {
                // Finish a running handler before taking the final snapshot.
                *stopped.lock().expect("guard event lock") = true;
                self.engine.service().flush()
            })
            .await
            .context("join guard shutdown flush")??;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use fg_core::module::Module;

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

    #[tokio::test]
    async fn web_password_events_only_feed_the_site_password_jail() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        store.save(
            FILE_NAME,
            &serde_json::json!({
                "settings": {"enable": true},
                "jails": [{
                    "key": "cafecafe1234", "name": "Web passwords", "enable": true,
                    "source": "event", "target": "web.auth.failed", "maxRetry": 1
                }],
            }),
        )?;
        let guard =
            ManagedGuard::configured(&store, EventBus::default())?.context("guard config")?;
        assert!(guard.observes_web_auth_failures());
        let engine = guard.engine();
        let source: std::net::IpAddr = "203.0.113.42".parse()?;
        for (kind, module) in [(Kind::AuthFailed, "auth"), (Kind::WebAuthFailed, "auth")] {
            let mut event = Event::new(kind, module);
            event.fields.push(("ip", source.to_string()));
            observe(&engine, &event);
            assert!(!engine.service().is_banned(source));
        }
        let mut event = Event::new(Kind::WebAuthFailed, "webservice");
        event.fields.push(("ip", source.to_string()));
        observe(&engine, &event);
        assert!(engine.service().is_banned(source));
        Ok(())
    }

    #[tokio::test]
    async fn file_service_events_require_known_publishers_and_share_the_cooldown() -> Result<()> {
        use std::time::SystemTime;

        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        store.save(
            FILE_NAME,
            &serde_json::json!({
                "settings": {"enable": true},
                "jails": [{
                    "key": "file-auth", "name": "File login", "enable": true,
                    "source": "event", "target": "fileauth.failed", "maxRetry": 2
                }],
            }),
        )?;
        let guard =
            ManagedGuard::configured(&store, EventBus::default())?.context("guard config")?;
        let engine = guard.engine();
        let source: std::net::IpAddr = "203.0.113.42".parse()?;
        let mut event = Event::new(Kind::FileAuthFailed, "smb");
        event.time = SystemTime::UNIX_EPOCH;
        event.fields.push(("ip", source.to_string()));
        observe(&engine, &event);
        assert_eq!(
            engine.event_jail_stats("file-auth").unwrap().events_matched,
            0
        );
        event.module = "ftp";
        observe(&engine, &event);
        event.module = "webdav";
        observe(&engine, &event);
        assert!(!engine.service().is_banned(source));
        assert_eq!(
            engine.event_jail_stats("file-auth").unwrap().events_matched,
            1
        );
        event.time += Duration::from_secs(5);
        observe(&engine, &event);
        assert!(engine.service().is_banned(source));
        assert_eq!(engine.event_jail_stats("file-auth").unwrap().bans, 1);
        Ok(())
    }

    #[tokio::test]
    async fn persistent_guard_flushes_auth_event_bans_on_drain() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        let events = EventBus::default();
        store.save(
            FILE_NAME,
            &serde_json::json!({
                "settings": {"enable": true, "persistBans": true},
                "jails": [{
                    "key": "cafecafe1234", "name": "Failed logins", "enable": true,
                    "source": "event", "target": "auth.failed", "maxRetry": 1
                }],
            }),
        )?;
        let guard = ManagedGuard::configured(&store, events.clone())?.context("enabled guard")?;
        let engine = guard.engine();
        let (signal, drain) = watch::channel(false);
        let task = tokio::spawn(guard.run(drain));
        let address: std::net::IpAddr = "203.0.113.42".parse()?;
        tokio::time::timeout(Duration::from_secs(3), async {
            while !engine.service().is_banned(address) {
                let mut event = Event::new(Kind::AuthFailed, "auth");
                event.fields.push(("ip", address.to_string()));
                events.publish(event);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        signal.send(true)?;
        task.await??;
        let restored = ManagedGuard::configured(&store, events)?.context("restart guard")?;
        assert!(restored.engine().service().is_banned(address));
        Ok(())
    }
}
