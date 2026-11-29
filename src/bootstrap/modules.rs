use std::sync::Arc;

use anyhow::{Context, Result};
use fg_admin::{ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_core::events::EventBus;
use tokio::sync::watch;

#[cfg(all(feature = "mod-backup", feature = "mod-storage"))]
use super::backup;
#[cfg(feature = "mod-ddns")]
use super::ddns;
#[cfg(feature = "mod-ftp")]
use super::ftp;
#[cfg(feature = "mod-notify")]
use super::notify;
#[cfg(feature = "mod-protoroute")]
use super::protoroute;
#[cfg(feature = "mod-webdav")]
use super::webdav;

pub(super) const MANAGEMENT_REGISTRY: fg_core::registry::Registry =
    fg_core::registry::Registry::new(&[
        "portforward",
        "ssl",
        "webservice",
        #[cfg(feature = "mod-cron")]
        "cron",
        #[cfg(feature = "mod-notify")]
        "notify",
        #[cfg(feature = "mod-perf")]
        "perf",
        #[cfg(feature = "mod-ddns")]
        "ddns",
        #[cfg(feature = "mod-webdav")]
        "webdav",
        #[cfg(feature = "mod-filebrowser")]
        "filebrowser",
        #[cfg(feature = "mod-protoroute")]
        "protoroute",
        #[cfg(feature = "mod-ftp")]
        "ftp",
        #[cfg(feature = "mod-storage")]
        "storage",
        #[cfg(all(feature = "mod-backup", feature = "mod-storage"))]
        "backup",
    ]);

pub(super) struct ManagementModules {
    #[cfg(feature = "mod-cron")]
    cron: Option<fg_cron::Module>,
    #[cfg(feature = "mod-notify")]
    notify: Option<fg_notify::Module>,
    #[cfg(feature = "mod-perf")]
    perf: Option<fg_perf::Module>,
    #[cfg(feature = "mod-ddns")]
    ddns: Option<fg_ddns::Module>,
    #[cfg(feature = "mod-webdav")]
    webdav: Option<fg_webdav::Module>,
    #[cfg(feature = "mod-filebrowser")]
    filebrowser: Option<fg_filebrowser::Module>,
    #[cfg(feature = "mod-protoroute")]
    protoroute: Option<fg_protoroute::Module>,
    #[cfg(feature = "mod-ftp")]
    ftp: Option<fg_ftp::Module>,
    #[cfg(feature = "mod-storage")]
    storage: Option<fg_storage::Module>,
    #[cfg(all(feature = "mod-backup", feature = "mod-storage"))]
    backup: Option<fg_backup::Module>,
}

impl ManagementModules {
    pub(super) fn prepare(
        store: &Arc<ConfigStore>,
        settings: &SettingsState,
        events: &EventBus,
        demo: bool,
    ) -> Result<Self> {
        let snapshot = settings.snapshot();
        let disabled = |id: &str| snapshot.disabled_modules.iter().any(|entry| entry == id);
        let _ = (store, events, demo, &disabled);
        #[cfg(feature = "mod-storage")]
        let storage = if demo || disabled("storage") {
            None
        } else {
            fg_storage::Module::configured(store.clone()).context("prepare storage mounts")?
        };
        #[cfg(all(feature = "mod-backup", feature = "mod-storage"))]
        let backup = if storage.is_some() {
            backup::prepare(store.clone(), settings, events.clone(), demo)
                .context("prepare configuration backup")?
        } else {
            None
        };
        Ok(Self {
            #[cfg(feature = "mod-cron")]
            cron: crate::cron::prepare(store.clone(), settings).context("prepare Cron")?,
            #[cfg(feature = "mod-notify")]
            notify: notify::prepare(store.clone(), events.clone(), settings)
                .context("prepare notifications")?,
            #[cfg(feature = "mod-perf")]
            perf: if disabled("perf") {
                None
            } else {
                fg_perf::Module::configured(store.clone(), events.clone())
                    .context("prepare performance monitoring")?
            },
            #[cfg(feature = "mod-ddns")]
            ddns: ddns::prepare(store.clone(), events.clone(), settings)
                .context("prepare dynamic DNS")?,
            #[cfg(feature = "mod-webdav")]
            webdav: webdav::prepare(store.clone(), settings, events.clone(), demo)
                .context("prepare WebDAV")?,
            #[cfg(feature = "mod-filebrowser")]
            filebrowser: if demo || disabled("filebrowser") {
                None
            } else {
                fg_filebrowser::Module::configured(store.clone()).context("prepare File Browser")?
            },
            #[cfg(feature = "mod-protoroute")]
            protoroute: protoroute::prepare(store.clone(), settings, demo)
                .context("prepare protocol routing")?,
            #[cfg(feature = "mod-ftp")]
            ftp: ftp::prepare(store.clone(), settings, events.clone(), demo)
                .context("prepare FTP")?,
            #[cfg(feature = "mod-storage")]
            storage,
            #[cfg(all(feature = "mod-backup", feature = "mod-storage"))]
            backup,
        })
    }

    pub(super) fn enabled(
        &self,
        gateway: &fg_core::registry::Enabled,
    ) -> fg_core::registry::Enabled {
        let disabled: Vec<_> = [
            ("portforward", gateway.contains("portforward")),
            ("ssl", gateway.contains("ssl")),
            ("webservice", gateway.contains("webservice")),
            #[cfg(feature = "mod-cron")]
            ("cron", self.cron.is_some()),
            #[cfg(feature = "mod-notify")]
            ("notify", self.notify.is_some()),
            #[cfg(feature = "mod-perf")]
            ("perf", self.perf.is_some()),
            #[cfg(feature = "mod-ddns")]
            ("ddns", self.ddns.is_some()),
            #[cfg(feature = "mod-webdav")]
            ("webdav", self.webdav.is_some()),
            #[cfg(feature = "mod-filebrowser")]
            ("filebrowser", self.filebrowser.is_some()),
            #[cfg(feature = "mod-protoroute")]
            ("protoroute", self.protoroute.is_some()),
            #[cfg(feature = "mod-ftp")]
            ("ftp", self.ftp.is_some()),
            #[cfg(feature = "mod-storage")]
            ("storage", self.storage.is_some()),
            #[cfg(all(feature = "mod-backup", feature = "mod-storage"))]
            ("backup", self.backup.is_some()),
        ]
        .into_iter()
        .filter(|(_, enabled)| !enabled)
        .map(|(id, _)| id.to_owned())
        .collect();
        MANAGEMENT_REGISTRY.resolve_enabled(&disabled, false)
    }

    pub(super) fn mount(&self, router: ApiRouter) -> ApiRouter {
        #[cfg(feature = "mod-cron")]
        let router = match &self.cron {
            Some(module) => module.mount_admin(router),
            None => router,
        };
        #[cfg(feature = "mod-notify")]
        let router = match &self.notify {
            Some(module) => module.mount_admin(router),
            None => router,
        };
        #[cfg(feature = "mod-perf")]
        let router = match &self.perf {
            Some(module) => module.mount_admin(router),
            None => router,
        };
        #[cfg(feature = "mod-ddns")]
        let router = match &self.ddns {
            Some(module) => module.mount_admin(router),
            None => router,
        };
        #[cfg(feature = "mod-webdav")]
        let router = match &self.webdav {
            Some(module) => webdav::mount(router, module),
            None => router,
        };
        #[cfg(feature = "mod-filebrowser")]
        let router = match &self.filebrowser {
            Some(module) => module.mount_admin(router),
            None => router,
        };
        #[cfg(feature = "mod-protoroute")]
        let router = match &self.protoroute {
            Some(module) => protoroute::mount(router, module),
            None => router,
        };
        #[cfg(feature = "mod-ftp")]
        let router = match &self.ftp {
            Some(module) => ftp::mount(router, module),
            None => router,
        };
        #[cfg(feature = "mod-storage")]
        let router = match &self.storage {
            Some(module) => module.mount_admin(router),
            None => router,
        };
        #[cfg(all(feature = "mod-backup", feature = "mod-storage"))]
        let router = match &self.backup {
            Some(module) => backup::mount(router, module),
            None => router,
        };
        router
    }

    pub(super) async fn run(self, drain: watch::Receiver<bool>) -> Result<()> {
        let mut tasks = tokio::task::JoinSet::<Result<()>>::new();
        #[cfg(feature = "mod-cron")]
        if let Some(module) = self.cron {
            tasks.spawn(fg_core::module::Module::run(module, drain.clone()));
        }
        #[cfg(feature = "mod-notify")]
        if let Some(module) = self.notify {
            tasks.spawn(fg_core::module::Module::run(module, drain.clone()));
        }
        #[cfg(feature = "mod-perf")]
        if let Some(module) = self.perf {
            tasks.spawn(fg_core::module::Module::run(module, drain.clone()));
        }
        #[cfg(feature = "mod-ddns")]
        if let Some(module) = self.ddns {
            tasks.spawn(fg_core::module::Module::run(module, drain.clone()));
        }
        #[cfg(feature = "mod-webdav")]
        if let Some(module) = self.webdav {
            tasks.spawn(fg_core::module::Module::run(module, drain.clone()));
        }
        #[cfg(feature = "mod-filebrowser")]
        if let Some(module) = self.filebrowser {
            tasks.spawn(fg_core::module::Module::run(module, drain.clone()));
        }
        #[cfg(feature = "mod-protoroute")]
        if let Some(module) = self.protoroute {
            tasks.spawn(fg_core::module::Module::run(module, drain.clone()));
        }
        #[cfg(feature = "mod-ftp")]
        if let Some(module) = self.ftp {
            tasks.spawn(fg_core::module::Module::run(module, drain.clone()));
        }
        #[cfg(feature = "mod-storage")]
        if let Some(module) = self.storage {
            tasks.spawn(fg_core::module::Module::run(module, drain.clone()));
        }
        #[cfg(all(feature = "mod-backup", feature = "mod-storage"))]
        if let Some(module) = self.backup {
            tasks.spawn(fg_core::module::Module::run(module, drain.clone()));
        }
        drop(drain);
        while let Some(result) = tasks.join_next().await {
            result.context("join management module")??;
        }
        Ok(())
    }
}
