use std::sync::Arc;

use anyhow::{Result, ensure};
use axum::{Json, http::Method, response::IntoResponse as _};
use fg_admin::{ApiRouter, SettingsState};
use fg_config::{ConfigStore, Loaded};
use fg_core::events::EventBus;
use fg_gateway::WafRuntime;
use fg_waf::{SystemTransport, WafInventory, WafManager};
use serde_json::json;

pub(super) struct ManagedWaf {
    inventory: WafInventory,
    pub runtime: Option<Arc<WafRuntime>>,
    active: bool,
}

pub(super) fn prepare(
    store: &ConfigStore,
    settings: &SettingsState,
    demo: bool,
    events: EventBus,
) -> Result<Option<ManagedWaf>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|id| id == "waf")
    {
        return Ok(None);
    }
    let Some((mut inventory, config)) = WafInventory::load(store)? else {
        return Ok(None);
    };
    let mut active = false;
    let runtime = if let Loaded::Found(web) =
        store.load::<fg_gateway::web::model::FileConfig>("webservice")?
        && web.settings.enable
        && !settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|module| module == "webservice")
    {
        let keys: std::collections::HashSet<_> = web
            .listeners
            .iter()
            .filter(|listener| listener.enable)
            .flat_map(|listener| &listener.sites)
            .filter(|site| site.enable && site.site_type == "proxy" && !site.waf.trim().is_empty())
            .map(|site| site.waf.trim())
            .collect();
        if keys.is_empty() {
            None
        } else {
            let config = fg_waf::normalize(config);
            let config = fg_waf::FileConfig {
                instances: config
                    .instances
                    .into_iter()
                    .filter(|instance| keys.contains(instance.key.as_str()))
                    .collect(),
            };
            ensure!(
                fg_waf::validate(&config).is_empty(),
                "invalid referenced WAF configuration"
            );
            for instance in config.instances.iter().filter(|instance| instance.enable) {
                ensure!(
                    !instance.safeline.enable,
                    "directory Web WAF currently uses the native engine"
                );
                ensure!(
                    instance.effective_body_limit_bytes() <= WafRuntime::MAX_BODY_BYTES,
                    "directory Web WAF bodyLimitMb exceeds 16 MiB"
                );
            }
            let manager = Arc::new(WafManager::from_config(
                &config,
                Some(events),
                Arc::new(SystemTransport),
            ));
            for instance in &mut inventory.instances {
                let status = manager.instance_status(instance.key());
                ensure!(
                    status.last_error.is_none() || !config.instances.iter().any(|configured| configured.key == instance.key() && configured.enable),
                    "could not compile referenced WAF instance {}",
                    instance.key()
                );
                instance.set_active(status.active);
                active |= status.active;
            }
            Some(Arc::new(WafRuntime::new(manager)))
        }
    } else {
        None
    };
    Ok(Some(ManagedWaf {
        inventory,
        runtime,
        active,
    }))
}

pub(super) fn mount(router: ApiRouter, waf: &ManagedWaf) -> ApiRouter {
    let instance_count = waf.inventory.instances.len();
    let instances = Arc::new(waf.inventory.clone());
    let active = waf.active;
    router
        .route(
            Method::GET,
            "/api/waf/instances",
            "List configured WAF instance metadata",
            move || async move { Json(&instances.instances).into_response() },
        )
        .route(
            Method::GET,
            "/api/waf/status",
            "Get WAF inventory status",
            move || async move {
                Json(json!({
                    "configured": true,
                    "instanceCount": instance_count,
                    "readOnly": true,
                    "enforcementAvailable": active,
                    "externalProviderAvailable": false,
                }))
            },
        )
        .route(
            Method::GET,
            "/api/waf/crs",
            "List built-in WAF rule catalog metadata",
            || async {
                Json(json!({
                    "version": fg_waf::CRS_VERSION,
                    "files": fg_waf::crs::list_files(),
                }))
            },
        )
}
