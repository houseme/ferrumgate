use std::sync::Arc;

use anyhow::{Context, Result};
use fg_admin::{ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_core::events::EventBus;
use tokio::sync::watch;

#[cfg(feature = "mod-perf")]
mod perf;

#[cfg(all(feature = "mod-backup", feature = "mod-storage"))]
use super::backup;
#[cfg(feature = "mod-cloudflared")]
use super::cloudflared;
#[cfg(feature = "mod-ddns")]
use super::ddns;
#[cfg(feature = "mod-easytier")]
use super::easytier;
#[cfg(feature = "mod-frp")]
use super::frp;
#[cfg(feature = "mod-ftp")]
use super::ftp;
#[cfg(feature = "mod-guard")]
use super::guard;
#[cfg(feature = "mod-knock")]
use super::knock;
#[cfg(feature = "mod-netbird")]
use super::netbird;
#[cfg(feature = "mod-nettools")]
use super::nettools;
#[cfg(feature = "mod-notify")]
use super::notify;
#[cfg(feature = "mod-protoroute")]
use super::protoroute;
#[cfg(feature = "mod-smb")]
use super::smb;
#[cfg(feature = "mod-stun")]
use super::stun;
#[cfg(feature = "mod-tailscale")]
use super::tailscale;
#[cfg(feature = "mod-waf")]
use super::waf;
#[cfg(feature = "mod-webdav")]
use super::webdav;
#[cfg(feature = "mod-webterminal")]
use super::webterminal;
#[cfg(feature = "mod-wol")]
use super::wol;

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
        #[cfg(feature = "mod-stun")]
        "stun",
        #[cfg(feature = "mod-webterminal")]
        "webterminal",
        #[cfg(feature = "mod-docker")]
        "docker",
        #[cfg(feature = "mod-smb")]
        "smb",
        #[cfg(feature = "mod-nettools")]
        "nettools",
        #[cfg(feature = "mod-guard")]
        "guard",
        #[cfg(feature = "mod-waf")]
        "waf",
        #[cfg(feature = "mod-knock")]
        "knock",
        #[cfg(feature = "mod-wol")]
        "wol",
        #[cfg(feature = "mod-frp")]
        "frp",
        #[cfg(feature = "mod-tailscale")]
        "tailscale",
        #[cfg(feature = "mod-netbird")]
        "netbird",
        #[cfg(feature = "mod-easytier")]
        "easytier",
        #[cfg(feature = "mod-cloudflared")]
        "cloudflared",
    ])
    .with_inventory_only(&["waf"]);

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
    #[cfg(feature = "mod-webdav")]
    fileusers: Option<Arc<fg_webdav::FileUsersStore>>,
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
    #[cfg(feature = "mod-stun")]
    stun: Option<fg_stun::Module>,
    #[cfg(feature = "mod-webterminal")]
    webterminal: Option<fg_webterminal::WebTerminalInventory>,
    #[cfg(feature = "mod-docker")]
    docker: Option<fg_docker::Inventory>,
    #[cfg(feature = "mod-smb")]
    smb: Option<fg_smb::Module>,
    #[cfg(feature = "mod-nettools")]
    nettools: Option<fg_nettools::DnsDiagnostics>,
    #[cfg(feature = "mod-guard")]
    guard: Option<fg_guard::ManagedGuard>,
    #[cfg(feature = "mod-waf")]
    waf: Option<waf::ManagedWaf>,
    #[cfg(feature = "mod-knock")]
    knock: Option<knock::ManagedKnock>,
    #[cfg(feature = "mod-wol")]
    wol: Option<fg_wol::ManagedWol>,
    #[cfg(feature = "mod-frp")]
    frp: Option<frp::Module>,
    #[cfg(feature = "mod-tailscale")]
    tailscale: Option<tailscale::Module>,
    #[cfg(feature = "mod-netbird")]
    netbird: Option<netbird::Module>,
    #[cfg(feature = "mod-easytier")]
    easytier: Option<easytier::Module>,
    #[cfg(feature = "mod-cloudflared")]
    cloudflared: Option<cloudflared::Module>,
}

impl ManagementModules {
    pub(super) fn metric_samples(&self) -> Option<fg_admin::ModuleSamples> {
        #[cfg(feature = "mod-stun")]
        if let Some(module) = &self.stun {
            let runtime = module.runtime();
            return Some(Arc::new(move || runtime.metrics()));
        }
        None
    }

    /// WP-29 STUN 联动: resolves `{STUN_规则名_PORT}` variables in
    /// panel links against the live STUN runtime (the mapped endpoint's
    /// port). None when the module is off.
    #[cfg(feature = "mod-stun")]
    fn panel_stun_lookup(
        &self,
    ) -> Option<std::sync::Arc<fg_gateway::web::panel::routes::StunLookupFn>> {
        use fg_gateway::web::site::redirect::StunPart;
        let runtime = self.stun.as_ref()?.runtime();
        Some(Arc::new(move |rule: &str, part: StunPart| {
            runtime.mapped_endpoint(rule).map(|endpoint| match part {
                StunPart::Port => endpoint.port().to_string(),
                StunPart::Ip => endpoint.ip().to_string(),
                StunPart::Addr => endpoint.to_string(),
            })
        }))
    }

    pub(super) fn module_selfchecks(&self) -> Option<fg_admin::ModuleSelfchecks> {
        #[cfg(feature = "mod-stun")]
        if let Some(module) = &self.stun {
            let runtime = module.runtime();
            return Some(Arc::new(move || {
                let check = fg_stun::StunCheck {
                    runtime: runtime.clone(),
                };
                Box::pin(async move { Vec::from(check.runtime_checks().await) })
            }));
        }
        None
    }

    #[cfg(any(feature = "mod-webdav", feature = "mod-ftp"))]
    pub(super) fn attach_directory_tls(&self, certificates: fg_gateway::DirectoryCertificates) {
        let certificates = Arc::new(certificates);
        #[cfg(feature = "mod-ftp")]
        if let Some(module) = &self.ftp {
            let lookup = certificates.clone();
            let available = certificates.clone();
            module.runtime().set_directory_certificate_lookup(
                move |name| lookup.select(name),
                move || available.has_valid_dns_certificate(),
            );
        }
        #[cfg(feature = "mod-webdav")]
        if let Some(module) = &self.webdav {
            module
                .runtime()
                .set_directory_certificate_lookup(move |name| certificates.select(name));
        }
    }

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
            fg_storage::Module::configured(store.clone())
                .context("prepare storage mounts")?
                .map(|module| module.with_outbound_policy(settings.subscribe()))
        };
        #[cfg(all(feature = "mod-backup", feature = "mod-storage"))]
        let backup = if storage.is_some() {
            backup::prepare(store.clone(), settings, events.clone(), demo)
                .context("prepare configuration backup")?
        } else {
            None
        };
        #[cfg(feature = "mod-webdav")]
        let webdav = webdav::prepare(store.clone(), settings, events.clone(), demo)
            .context("prepare WebDAV")?;
        #[cfg(feature = "mod-stun")]
        let stun =
            stun::prepare(store.clone(), settings, events.clone(), demo).context("prepare STUN")?;
        #[cfg(all(feature = "mod-ddns", feature = "mod-stun"))]
        let stun_lookup = stun.as_ref().map(stun::ddns_lookup);
        #[cfg(all(feature = "mod-ddns", not(feature = "mod-stun")))]
        let stun_lookup = None;
        #[cfg(feature = "mod-guard")]
        let guard =
            guard::prepare(store, settings, events.clone(), demo).context("prepare guard")?;
        #[cfg(feature = "mod-knock")]
        let knock = {
            #[cfg(feature = "mod-guard")]
            let bans = guard.as_ref().map(|guard| guard.engine().service().table());
            #[cfg(not(feature = "mod-guard"))]
            let bans = None;
            knock::prepare(store, settings, demo, events.clone(), bans).context("prepare knock")?
        };
        #[cfg(feature = "mod-protoroute")]
        let protoroute = protoroute::prepare(
            store.clone(),
            settings,
            demo,
            fg_protoroute::Deps {
                #[cfg(feature = "mod-knock")]
                knock: knock
                    .as_ref()
                    .and_then(|module| module.engine.clone())
                    .map(|engine| {
                        Arc::new(knock::KnockProvider(engine))
                            as Arc<dyn fg_protoroute::KnockProvider>
                    }),
                #[cfg(feature = "mod-guard")]
                ban: guard
                    .as_ref()
                    .filter(|guard| guard.config().settings.enforce_proto_route_bans)
                    .map(|guard| {
                        guard.engine().service().table() as Arc<dyn fg_net::source_rule::BanCheck>
                    }),
                ..fg_protoroute::Deps::default()
            },
        )
        .context("prepare protocol routing")?;
        Ok(Self {
            #[cfg(feature = "mod-cron")]
            cron: if demo {
                None
            } else {
                crate::cron::prepare(store.clone(), settings).context("prepare Cron")?
            },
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
            ddns: ddns::prepare(store.clone(), events.clone(), settings, stun_lookup)
                .context("prepare dynamic DNS")?,
            #[cfg(feature = "mod-webdav")]
            fileusers: webdav::prepare_fileusers(store.clone(), webdav.as_ref(), demo),
            #[cfg(feature = "mod-webdav")]
            webdav,
            #[cfg(feature = "mod-filebrowser")]
            filebrowser: if demo || disabled("filebrowser") {
                None
            } else {
                fg_filebrowser::Module::configured(store.clone()).context("prepare File Browser")?
            },
            #[cfg(feature = "mod-protoroute")]
            protoroute,
            #[cfg(feature = "mod-ftp")]
            ftp: ftp::prepare(store.clone(), settings, events.clone(), demo)
                .context("prepare FTP")?,
            #[cfg(feature = "mod-storage")]
            storage,
            #[cfg(all(feature = "mod-backup", feature = "mod-storage"))]
            backup,
            #[cfg(feature = "mod-stun")]
            stun,
            #[cfg(feature = "mod-webterminal")]
            webterminal: webterminal::prepare(store, settings, demo)
                .context("prepare Web terminal inventory")?,
            #[cfg(feature = "mod-docker")]
            docker: if demo || disabled("docker") {
                None
            } else {
                fg_docker::Inventory::configured(store).context("prepare Docker inventory")?
            },
            #[cfg(feature = "mod-smb")]
            smb: smb::prepare(store.clone(), settings, events.clone(), demo)
                .context("prepare SMB")?,
            #[cfg(feature = "mod-nettools")]
            nettools: nettools::prepare(store.clone(), settings, demo)
                .context("prepare DNS diagnostics")?,
            #[cfg(feature = "mod-guard")]
            guard,
            #[cfg(feature = "mod-waf")]
            waf: waf::prepare(store, settings, demo, events.clone()).context("prepare waf")?,
            #[cfg(feature = "mod-knock")]
            knock,
            #[cfg(feature = "mod-wol")]
            wol: wol::prepare(store, settings, demo).context("prepare wol")?,
            #[cfg(feature = "mod-frp")]
            frp: frp::prepare(store, settings, demo).context("prepare frp")?,
            #[cfg(feature = "mod-tailscale")]
            tailscale: tailscale::prepare(store, settings, demo).context("prepare tailscale")?,
            #[cfg(feature = "mod-netbird")]
            netbird: netbird::prepare(store, settings, demo).context("prepare netbird")?,
            #[cfg(feature = "mod-easytier")]
            easytier: easytier::prepare(store, settings, demo).context("prepare easytier")?,
            #[cfg(feature = "mod-cloudflared")]
            cloudflared: cloudflared::prepare(store, settings, demo)
                .context("prepare Cloudflare Tunnel inventory")?,
        })
    }

    pub(super) fn gateway_guard_options(&self) -> fg_gateway::GuardOptions {
        let options = fg_gateway::GuardOptions {
            #[cfg(feature = "mod-stun")]
            panel_stun_lookup: self.panel_stun_lookup(),
            #[cfg(feature = "mod-waf")]
            waf: self.waf.as_ref().and_then(|waf| waf.runtime.clone()),
            ..Default::default()
        };
        #[cfg(feature = "mod-guard")]
        if let Some(guard) = &self.guard {
            let config = guard.config();
            let table = || guard.engine().service().table();
            return fg_gateway::GuardOptions {
                portforward_bans: config.settings.enforce_port_forward_bans.then(table),
                web_bans: config.settings.enforce_web_bans.then(table),
                observe_web_auth_failures: guard.observes_web_auth_failures(),
                ..options
            };
        }
        options
    }

    #[cfg(feature = "mod-perf")]
    pub(super) fn attach_perf_sites(&self, observations: fg_gateway::WebObservations) {
        if let Some(module) = &self.perf {
            let installed = module
                .service()
                .set_site_stats(perf::site_reader(observations));
            debug_assert!(installed);
        }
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
            #[cfg(feature = "mod-stun")]
            ("stun", self.stun.is_some()),
            #[cfg(feature = "mod-webterminal")]
            ("webterminal", self.webterminal.is_some()),
            #[cfg(feature = "mod-docker")]
            ("docker", self.docker.is_some()),
            #[cfg(feature = "mod-smb")]
            ("smb", self.smb.is_some()),
            #[cfg(feature = "mod-nettools")]
            ("nettools", self.nettools.is_some()),
            #[cfg(feature = "mod-guard")]
            ("guard", self.guard.is_some()),
            #[cfg(feature = "mod-waf")]
            ("waf", self.waf.is_some()),
            #[cfg(feature = "mod-knock")]
            ("knock", self.knock.is_some()),
            #[cfg(feature = "mod-wol")]
            ("wol", self.wol.is_some()),
            #[cfg(feature = "mod-frp")]
            ("frp", self.frp.is_some()),
            #[cfg(feature = "mod-tailscale")]
            ("tailscale", self.tailscale.is_some()),
            #[cfg(feature = "mod-netbird")]
            ("netbird", self.netbird.is_some()),
            #[cfg(feature = "mod-easytier")]
            ("easytier", self.easytier.is_some()),
            #[cfg(feature = "mod-cloudflared")]
            ("cloudflared", self.cloudflared.is_some()),
        ]
        .into_iter()
        .filter(|(_, enabled)| !enabled)
        .map(|(id, _)| id.to_owned())
        .collect();
        MANAGEMENT_REGISTRY.resolve_enabled(&disabled, false)
    }

    pub(super) fn mount(
        &self,
        router: ApiRouter,
        _portforward_bans_active: bool,
        _web_bans_active: bool,
        _trusted_proxies: &[String],
        _preview_key: [u8; 32],
        _guarded: Option<(Arc<SettingsState>, Arc<fg_auth::AccountManager>)>,
    ) -> ApiRouter {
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
        let router = webdav::mount(router, self.webdav.as_ref(), self.fileusers.as_ref());
        #[cfg(feature = "mod-filebrowser")]
        let router = match &self.filebrowser {
            Some(module) => module.mount_admin(router),
            None => router,
        };
        #[cfg(feature = "mod-protoroute")]
        let router = match &self.protoroute {
            Some(module) => protoroute::mount(router, module, Some(_preview_key), _guarded),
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
        #[cfg(feature = "mod-stun")]
        let router = match &self.stun {
            Some(module) => stun::mount(router, module),
            None => router,
        };
        #[cfg(feature = "mod-webterminal")]
        let router = match &self.webterminal {
            Some(module) => webterminal::mount(router, module),
            None => router,
        };
        #[cfg(feature = "mod-docker")]
        let router = match &self.docker {
            Some(module) => module.mount_admin(router),
            None => router,
        };
        #[cfg(feature = "mod-smb")]
        let router = match &self.smb {
            Some(module) => smb::mount(router, module),
            None => router,
        };
        #[cfg(feature = "mod-nettools")]
        let router = match &self.nettools {
            Some(module) => nettools::mount(router, module),
            None => router,
        };
        #[cfg(feature = "mod-guard")]
        let protoroute_bans_active = {
            #[cfg(feature = "mod-protoroute")]
            {
                self.protoroute
                    .as_ref()
                    .is_some_and(|module| module.manager().deps().ban.is_some())
            }
            #[cfg(not(feature = "mod-protoroute"))]
            {
                false
            }
        };
        #[cfg(feature = "mod-guard")]
        let router = match &self.guard {
            Some(module) => guard::mount(
                router,
                module,
                _portforward_bans_active,
                _web_bans_active,
                protoroute_bans_active,
                _trusted_proxies,
            ),
            None => router,
        };
        #[cfg(feature = "mod-waf")]
        let router = match &self.waf {
            Some(module) => waf::mount(router, module),
            None => router,
        };
        #[cfg(feature = "mod-knock")]
        let router = match &self.knock {
            Some(module) => knock::mount(router, module),
            None => router,
        };
        #[cfg(feature = "mod-wol")]
        let router = match &self.wol {
            Some(module) => wol::mount(router, module),
            None => router,
        };
        #[cfg(feature = "mod-frp")]
        let router = match &self.frp {
            Some(module) => module.mount(router),
            None => router,
        };
        #[cfg(feature = "mod-tailscale")]
        let router = match &self.tailscale {
            Some(module) => module.mount(router),
            None => router,
        };
        #[cfg(feature = "mod-netbird")]
        let router = match &self.netbird {
            Some(module) => module.mount(router),
            None => router,
        };
        #[cfg(feature = "mod-easytier")]
        let router = match &self.easytier {
            Some(module) => module.mount(router),
            None => router,
        };
        #[cfg(feature = "mod-cloudflared")]
        let router = match &self.cloudflared {
            Some(module) => module.mount(router),
            None => router,
        };
        router
    }

    pub(super) async fn start_guarded_protoroute(&mut self) -> Result<()> {
        #[cfg(feature = "mod-protoroute")]
        {
            self.protoroute
                .as_mut()
                .context("protocol routing is unavailable")?
                .start_guarded()
                .await
        }
        #[cfg(not(feature = "mod-protoroute"))]
        anyhow::bail!("protocol routing is unavailable");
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
        #[cfg(feature = "mod-stun")]
        if let Some(module) = self.stun {
            tasks.spawn(fg_core::module::Module::run(module, drain.clone()));
        }
        #[cfg(feature = "mod-frp")]
        if let Some(module) = self.frp {
            tasks.spawn(module.run(drain.clone()));
        }
        #[cfg(feature = "mod-cloudflared")]
        if let Some(module) = self.cloudflared {
            tasks.spawn(module.run(drain.clone()));
        }
        #[cfg(feature = "mod-easytier")]
        if let Some(module) = self.easytier {
            tasks.spawn(module.run(drain.clone()));
        }
        #[cfg(feature = "mod-netbird")]
        if let Some(module) = self.netbird {
            tasks.spawn(module.run(drain.clone()));
        }
        #[cfg(feature = "mod-tailscale")]
        if let Some(module) = self.tailscale {
            tasks.spawn(module.run(drain.clone()));
        }
        #[cfg(feature = "mod-smb")]
        if let Some(module) = self.smb {
            tasks.spawn(fg_core::module::Module::run(module, drain.clone()));
        }
        #[cfg(feature = "mod-nettools")]
        if let Some(module) = self.nettools {
            tasks.spawn(fg_core::module::Module::run(module, drain.clone()));
        }
        #[cfg(feature = "mod-guard")]
        if let Some(module) = self.guard {
            tasks.spawn(fg_core::module::Module::run(module, drain.clone()));
        }
        #[cfg(feature = "mod-knock")]
        if let Some(module) = self.knock {
            tasks.spawn(module.run(drain.clone()));
        }
        drop(drain);
        while let Some(result) = tasks.join_next().await {
            result.context("join management module")??;
        }
        Ok(())
    }
}
