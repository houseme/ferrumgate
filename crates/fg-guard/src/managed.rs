//! Bounded directory-mode guard event and file jail runtime.

use std::{
    future,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use fg_config::ConfigStore;
use fg_core::events::{Event, EventBus, Kind};
use tokio::{sync::watch, task::JoinSet};

use crate::{
    bans::GuardService,
    firewall::FirewallSync,
    jail::{JailEngine, JailSource, command_source, event_source::event_ip, file_source, journal},
    model::{FILE_NAME, FileConfig},
    validate,
};

const MAX_CONFIG_BYTES: usize = 256 * 1024;
const MAX_JAILS: usize = 8;

pub struct ManagedGuard {
    config: Arc<FileConfig>,
    engine: Arc<JailEngine>,
    events: EventBus,
    firewall: Option<(PathBuf, Vec<ipnet::IpNet>)>,
}

impl ManagedGuard {
    /// Loads the explicit production configuration and the optional ban file.
    pub fn configured(store: &ConfigStore, events: EventBus) -> Result<Option<Self>> {
        Self::configured_with_protected(store, events, &[])
    }

    pub fn configured_with_protected(
        store: &ConfigStore,
        events: EventBus,
        protected_ranges: &[String],
    ) -> Result<Option<Self>> {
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
            !raw.settings.trap.enable && !raw.settings.scan.enable,
            "managed guard requires decoy ports and scan detection disabled"
        );
        ensure!(
            raw.jails.len() <= MAX_JAILS,
            "managed guard accepts at most {MAX_JAILS} jail rules"
        );
        ensure!(
            raw.jails
                .iter()
                .filter(|rule| rule.enable)
                .all(|rule| match rule.source {
                    JailSource::File => crate::jail::split_lines(&rule.target).len() <= 4,
                    JailSource::Journal =>
                        cfg!(target_os = "linux")
                            && crate::jail::split_lines(&rule.target).len() <= 4,
                    JailSource::Event => matches!(
                        rule.target.trim(),
                        "auth.failed"
                            | "web.auth.failed"
                            | "fileauth.failed"
                            | "waf.blocked"
                            | "knock.failed"
                    ),
                    _ => false,
                }),
            "unsupported managed guard jail source, target or event"
        );
        let config = validate::normalize(raw);
        if let Some(problem) = validate::validate(&config).first() {
            anyhow::bail!("invalid guard configuration field {}", problem.field);
        }
        let mut policy = config.settings.clone();
        let protected = protected_ranges
            .iter()
            .filter_map(|range| validate::parse_net(range))
            .map(|net| match net {
                ipnet::IpNet::V6(v6) if v6.prefix_len() >= 96 => {
                    match v6.network().to_ipv4_mapped() {
                        Some(v4) => ipnet::IpNet::new(v4.into(), v6.prefix_len() - 96)
                            .expect("valid mapped prefix"),
                        None => net.trunc(),
                    }
                }
                _ => net.trunc(),
            })
            .collect::<Vec<_>>();
        policy
            .ignore_list
            .extend(protected.iter().map(ToString::to_string));
        let service = if policy.persist_bans {
            GuardService::open_with_runtime(store, &policy, events.clone(), false)?
        } else {
            GuardService::open_memory(&policy, events.clone())
        };
        let engine = Arc::new(JailEngine::new(service, fg_net::banlist::system_clock()));
        engine.reload(&config).context("compile guard jails")?;
        let firewall = config
            .settings
            .firewall
            .then(|| (store.dir().to_path_buf(), protected));
        Ok(Some(Self {
            config: Arc::new(config),
            engine,
            events,
            firewall,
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

impl Drop for ManagedGuard {
    fn drop(&mut self) {
        if let Some(sync) = self.engine.service().firewall() {
            sync.stop();
        }
    }
}

fn observe(engine: &JailEngine, event: &Event) {
    let trusted = matches!(
        (event.kind, event.module),
        (Kind::AuthFailed, "auth")
            | (Kind::WebAuthFailed, "webservice")
            | (Kind::FileAuthFailed, "ftp" | "webdav")
            | (Kind::WafBlocked, "waf")
    ) || event.kind == Kind::KnockFailed
        && event.module == "knock"
        && event
            .fields
            .iter()
            .any(|(key, value)| *key == "via" && value == "tcp");
    if trusted && let Some(peer) = event_ip(event) {
        engine.on_event(event.kind.info().name, peer, event.time);
    }
}

impl fg_core::module::Module for ManagedGuard {
    const ID: &'static str = "guard";

    async fn run(mut self, mut drain: watch::Receiver<bool>) -> Result<()> {
        if *drain.borrow() {
            return Ok(());
        }
        let mut sources = JoinSet::new();
        for jail in self.config.jails.iter().filter(|jail| jail.enable) {
            match jail.source {
                JailSource::File => {
                    let paths: std::collections::BTreeSet<_> =
                        crate::jail::split_lines(&jail.target).into_iter().collect();
                    for path in paths {
                        sources.spawn(file_source::run(
                            self.engine(),
                            jail.key.clone(),
                            path,
                            file_source::POLL_INTERVAL,
                        ));
                    }
                }
                JailSource::Journal => {
                    sources.spawn(journal::run(
                        self.engine(),
                        jail.key.clone(),
                        crate::jail::split_lines(&jail.target),
                        command_source::RETRY_BACKOFF,
                        command_source::MAX_BACKOFF,
                    ));
                }
                _ => {}
            }
        }
        let stopped = Arc::new(Mutex::new(false));
        let subscription = if self
            .config
            .jails
            .iter()
            .any(|jail| jail.enable && jail.source == JailSource::Event)
        {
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
        let sync = self.firewall.take().map(|(dir, protected)| {
            let service = self.engine.service();
            let sync = FirewallSync::start_owned(service.table(), dir, protected);
            service.set_firewall(Some(sync.clone()));
            sync
        });
        let _ = drain.wait_for(|stop| *stop).await;
        if let Some(sync) = &sync {
            sync.stop();
        }
        drop(subscription);
        sources.shutdown().await;
        let service = self.engine.service().clone();
        let flush = async {
            if !self.config.settings.persist_bans {
                return Ok(());
            }
            tokio::task::spawn_blocking(move || {
                // Finish a running handler before taking the final snapshot.
                *stopped.lock().expect("guard event lock") = true;
                service.flush()
            })
            .await
            .context("join guard shutdown flush")?
        };
        let cleanup = async {
            if let Some(sync) = sync
                && tokio::time::timeout(Duration::from_secs(3), async {
                    while !sync.cleared() {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                })
                .await
                .is_err()
            {
                tracing::warn!("guard firewall cleanup exceeded the shutdown deadline");
            }
        };
        let (result, ()) = tokio::join!(flush, cleanup);
        result
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use fg_core::module::Module;

    use super::*;

    #[tokio::test]
    async fn managed_file_jail_skips_history_and_protects_trusted_sources() -> Result<()> {
        use std::io::Write as _;

        let path = tempfile::tempdir()?;
        let store = ConfigStore::open(path.path())?;
        let log = path.path().join("fixture.log");
        std::fs::write(&log, "login denied from 203.0.113.1\n")?;
        store.save(
            FILE_NAME,
            &serde_json::json!({
                "settings":{"enable":true},
                "jails":[{"key":"fixture-log","name":"Fixture log","enable":true,"source":"file",
                    "target":log,"filter":"login denied from <HOST>","maxRetry":1}]
            }),
        )?;
        let guard = ManagedGuard::configured_with_protected(
            &store,
            EventBus::default(),
            &["203.0.113.2".into()],
        )?
        .context("enable file jail")?;
        let service = guard.engine().service().clone();
        let (stop, drain) = watch::channel(false);
        let running = tokio::spawn(guard.run(drain));
        let mut file = std::fs::OpenOptions::new().append(true).open(log)?;
        let source = "203.0.113.3".parse()?;
        tokio::time::timeout(Duration::from_secs(5), async {
            while !service.is_banned(source) {
                writeln!(file, "login denied from 203.0.113.2")?;
                writeln!(file, "login denied from 203.0.113.3")?;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        stop.send(true)?;
        running.await??;
        assert!(!service.is_banned("203.0.113.1".parse()?));
        assert!(!service.is_banned("203.0.113.2".parse()?));
        Ok(())
    }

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
        let guard =
            ManagedGuard::configured(&store, events.clone())?.context("opt in to firewall")?;
        assert!(guard.config().settings.firewall);
        assert!(guard.engine().service().firewall().is_none());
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
