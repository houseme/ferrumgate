use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
};

use anyhow::{Context, Result, ensure};
use axum::{
    Json,
    extract::Path,
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::IntoResponse as _,
};
use data_encoding::BASE64URL_NOPAD;
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels, SettingsState};
use fg_config::{ConfigStore, Loaded};
use fg_core::events::EventBus;
use fg_gateway::WafRuntime;
use fg_waf::{
    CONFIG_NAME, FileConfig, Instance, Mode, SystemTransport, WafInventory, WafManager,
    is_valid_key, provider::NativeRuleSwapError, validate::normalize_instance,
};
use hmac::{Mac, SimpleHmac};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::sync::Semaphore;

use super::listener_preflight::preview_mac;

const ENFORCEMENT_PATH: &str = "/api/waf/instances/{key}/enforcement";
const APPLY_ENFORCEMENT_PATH: &str = "/api/waf/instances/{key}/enforcement/apply";
const RULES_PATH: &str = "/api/waf/instances/{key}/rules";
const APPLY_RULES_PATH: &str = "/api/waf/instances/{key}/rules/apply";
const ACTIVATION_HEADER: &str = "x-ferrumgate-activation";
const REVISION_DOMAIN: &[u8] = b"ferrumgate:waf-enforcement:v2\0";
const RULES_REVISION_DOMAIN: &[u8] = b"ferrumgate:waf-rules:v1\0";

pub(super) struct ManagedWaf {
    inventory: WafInventory,
    pub runtime: Option<Arc<WafRuntime>>,
    active: bool,
    enforcement: Arc<SavedEnforcement>,
}

struct SavedEnforcement {
    store: Arc<ConfigStore>,
    loaded: HashMap<String, Mutex<LoadedInstance>>,
    manager: Option<Arc<WafManager>>,
    revision_key: [u8; 32],
    worker: Arc<Semaphore>,
}

struct LoadedInstance {
    config: Instance,
    rules_generation: u64,
}

#[derive(Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
struct EnforcementState {
    saved_mode: &'static str,
    loaded_mode: &'static str,
}

#[derive(Serialize, schemars::JsonSchema)]
struct EnforcementInspection {
    #[serde(flatten)]
    state: EnforcementState,
    revision: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct EnforcementChange {
    /// Enforcement mode must be `block`.
    mode: String,
    /// Exact saved-document and runtime revision from a recent inspection.
    revision: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Activation {
    /// Exact revision from a recent inspection of the saved and loaded policies.
    revision: String,
}

#[derive(Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
struct RulesState {
    pending: bool,
    loaded_rule_count: usize,
}

#[derive(Serialize, schemars::JsonSchema)]
struct RulesInspection {
    #[serde(flatten)]
    state: RulesState,
    revision: String,
}

pub(super) fn prepare(
    store: &Arc<ConfigStore>,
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
    let mut loaded = HashMap::new();
    let mut active_manager = None;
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
            let config = FileConfig {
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
            loaded.extend(config.instances.into_iter().filter_map(|instance| {
                manager.instance_status(&instance.key).active.then(|| {
                    (
                        instance.key.clone(),
                        Mutex::new(LoadedInstance {
                            config: instance,
                            rules_generation: 0,
                        }),
                    )
                })
            }));
            active_manager = Some(Arc::clone(&manager));
            Some(Arc::new(WafRuntime::new(manager)))
        }
    } else {
        None
    };
    let mut revision_key = [0; 32];
    getrandom::fill(&mut revision_key).context("generate WAF configuration revision key")?;
    Ok(Some(ManagedWaf {
        inventory,
        runtime,
        active,
        enforcement: Arc::new(SavedEnforcement {
            store: store.clone(),
            loaded,
            manager: active_manager,
            revision_key,
            worker: Arc::new(Semaphore::new(1)),
        }),
    }))
}

pub(super) fn mount(router: ApiRouter, waf: &ManagedWaf) -> ApiRouter {
    let instance_count = waf.inventory.instances.len();
    let instances = Arc::new(waf.inventory.clone());
    let active = waf.active;
    let read_enforcement = waf.enforcement.clone();
    let write_enforcement = waf.enforcement.clone();
    let apply_enforcement = waf.enforcement.clone();
    let inspect_rules = waf.enforcement.clone();
    let apply_rules = waf.enforcement.clone();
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
        .modeled_route(
            Method::GET,
            ENFORCEMENT_PATH,
            "Read saved and loaded enforcement modes of an active native WAF instance",
            RouteModels::default().response::<EnforcementInspection>(),
            move |Path(key): Path<String>| async move {
                with_enforcement(read_enforcement, move |saved| saved.inspect(&key)).await
            },
        )
        .modeled_upload_route(
            Method::PUT,
            ENFORCEMENT_PATH,
            "Conditionally stage blocking enforcement for an active native WAF instance",
            1024,
            RouteModels::default()
                .request::<EnforcementChange>()
                .response::<EnforcementState>()
                .response_header(ACTIVATION_HEADER, "Restart required after a saved change")
                .error_response(StatusCode::CONFLICT, "Saved WAF configuration is unavailable for changes")
                .error_response(StatusCode::PRECONDITION_FAILED, "Saved or loaded WAF configuration changed since inspection"),
            move |Path(key): Path<String>, ApiJson(request): ApiJson<EnforcementChange>| async move {
                with_enforcement(write_enforcement, move |saved| saved.stage(&key, request)).await
            },
        )
        .modeled_upload_route(
            Method::POST,
            APPLY_ENFORCEMENT_PATH,
            "Apply saved blocking enforcement to an active native WAF instance",
            1024,
            RouteModels::default()
                .request::<Activation>()
                .response::<EnforcementState>()
                .error_response(StatusCode::CONFLICT, "Saved blocking enforcement cannot be applied to the active instance")
                .error_response(StatusCode::PRECONDITION_FAILED, "Saved or loaded WAF configuration changed since inspection"),
            move |Path(key): Path<String>, ApiJson(request): ApiJson<Activation>| async move {
                with_enforcement(apply_enforcement, move |saved| saved.apply(&key, request)).await
            },
        )
        .modeled_route(
            Method::GET,
            RULES_PATH,
            "Inspect saved rule changes for an active native WAF instance",
            RouteModels::default().response::<RulesInspection>(),
            move |Path(key): Path<String>| async move {
                with_enforcement(inspect_rules, move |saved| saved.inspect_rules(&key)).await
            },
        )
        .modeled_upload_route(
            Method::POST,
            APPLY_RULES_PATH,
            "Apply the saved rule sets to an active native WAF instance",
            1024,
            RouteModels::default()
                .request::<Activation>()
                .response::<RulesState>()
                .error_response(StatusCode::CONFLICT, "Saved WAF policy requires a configuration restart")
                .error_response(StatusCode::PRECONDITION_FAILED, "Saved or loaded WAF configuration changed since inspection")
                .error_response(StatusCode::UNPROCESSABLE_ENTITY, "Could not compile saved native WAF rule sets"),
            move |Path(key): Path<String>, ApiJson(request): ApiJson<Activation>| async move {
                with_enforcement(apply_rules, move |saved| saved.apply_rules(&key, request)).await
            },
        )
}

async fn with_enforcement<T: Send + 'static>(
    saved: Arc<SavedEnforcement>,
    operation: impl FnOnce(&SavedEnforcement) -> Result<T, ApiError> + Send + 'static,
) -> Result<T, ApiError> {
    let permit = saved
        .worker
        .clone()
        .try_acquire_owned()
        .map_err(|_| busy())?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        operation(&saved)
    })
    .await
    .map_err(|_| store_error())?
}

impl SavedEnforcement {
    fn loaded_instance(&self, key: &str) -> Result<MutexGuard<'_, LoadedInstance>, ApiError> {
        if !is_valid_key(key) {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid WAF instance key",
            ));
        }
        self.loaded
            .get(key)
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    "active native WAF instance not found",
                )
            })?
            .lock()
            .map_err(|_| store_error())
    }

    fn saved_instance(&self, key: &str) -> Result<(Vec<u8>, usize, Instance), ApiError> {
        let raw = self
            .store
            .load_raw(CONFIG_NAME)
            .map_err(|_| store_error())?
            .ok_or_else(unavailable)?;
        let config = WafInventory::decode_config(&raw).map_err(|_| unavailable())?;
        let (index, saved) = config
            .instances
            .into_iter()
            .enumerate()
            .find(|(_, instance)| instance.key.trim() == key)
            .ok_or_else(unavailable)?;
        Ok((raw, index, normalize_instance(saved)))
    }

    fn snapshot(&self, key: &str) -> Result<(Vec<u8>, usize, EnforcementState, u64), ApiError> {
        let loaded = self.loaded_instance(key)?;
        let live_mode = self
            .manager
            .as_ref()
            .and_then(|manager| manager.native_enforcement_mode(key))
            .ok_or_else(unavailable)?;
        let (raw, index, mut saved) = self.saved_instance(key)?;
        let saved_mode = saved.mode;
        saved.mode = loaded.config.mode;
        if saved != loaded.config {
            return Err(unavailable());
        }
        Ok((
            raw,
            index,
            EnforcementState {
                saved_mode: saved_mode.as_str(),
                loaded_mode: live_mode.as_str(),
            },
            loaded.rules_generation,
        ))
    }

    fn revision(
        &self,
        domain: &[u8],
        key: &str,
        raw: &[u8],
        loaded_mode: &str,
        rules_generation: u64,
    ) -> SimpleHmac<Sha256> {
        preview_mac(
            domain,
            &self.revision_key,
            Some(raw),
            true,
            &[
                key.to_owned(),
                loaded_mode.to_owned(),
                rules_generation.to_string(),
            ],
        )
    }

    fn inspect(&self, key: &str) -> Result<(HeaderMap, Json<EnforcementInspection>), ApiError> {
        let (raw, _, state, generation) = self.snapshot(key)?;
        let revision = BASE64URL_NOPAD.encode(
            &self
                .revision(REVISION_DOMAIN, key, &raw, state.loaded_mode, generation)
                .finalize()
                .into_bytes(),
        );
        Ok((no_store(), Json(EnforcementInspection { state, revision })))
    }

    fn lock_change(&self) -> Result<fg_config::confirm::RestoreGuard<'_>, ApiError> {
        let transaction =
            fg_config::confirm::lock_for_restore(self.store.dir()).map_err(|_| busy())?;
        if fg_config::confirm::read_status(self.store.dir())
            .map_err(|_| store_error())?
            .is_some_and(|pending| pending.modules().any(|name| name == CONFIG_NAME))
        {
            return Err(unavailable());
        }
        Ok(transaction)
    }

    fn stage(
        &self,
        key: &str,
        request: EnforcementChange,
    ) -> Result<(HeaderMap, Json<EnforcementState>), ApiError> {
        if request.mode != Mode::Block.as_str() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "WAF enforcement can only be strengthened to block",
            ));
        }
        let tag = parse_revision(&request.revision)?;
        let _transaction = self.lock_change()?;
        let (raw, index, mut state, generation) = self.snapshot(key)?;
        self.revision(REVISION_DOMAIN, key, &raw, state.loaded_mode, generation)
            .verify_slice(&tag)
            .map_err(|_| stale())?;
        let mut headers = no_store();
        if state.saved_mode == Mode::Detect.as_str() {
            let mut document: Value = serde_json::from_slice(&raw).map_err(|_| store_error())?;
            document["instances"][index]["mode"] = json!(Mode::Block);
            let mut encoded = serde_json::to_vec_pretty(&document).map_err(|_| store_error())?;
            encoded.push(b'\n');
            WafInventory::decode_config(&encoded).map_err(|_| unavailable())?;
            self.store
                .save_if_unchanged(CONFIG_NAME, Some(&raw), &document)
                .map_err(|_| store_error())?
                .ok_or_else(stale)?;
            state.saved_mode = Mode::Block.as_str();
            headers.insert(ACTIVATION_HEADER, HeaderValue::from_static("restart"));
        } else if !self
            .store
            .raw_matches(CONFIG_NAME, Some(&raw))
            .map_err(|_| store_error())?
        {
            return Err(stale());
        }
        Ok((headers, Json(state)))
    }

    fn apply(
        &self,
        key: &str,
        request: Activation,
    ) -> Result<(HeaderMap, Json<EnforcementState>), ApiError> {
        let tag = parse_revision(&request.revision)?;
        let _transaction = self.lock_change()?;
        let (raw, _, mut state, generation) = self.snapshot(key)?;
        self.revision(REVISION_DOMAIN, key, &raw, state.loaded_mode, generation)
            .verify_slice(&tag)
            .map_err(|_| stale())?;
        if state.saved_mode != Mode::Block.as_str() {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "save blocking enforcement before applying it",
            ));
        }
        if !self
            .store
            .raw_matches(CONFIG_NAME, Some(&raw))
            .map_err(|_| store_error())?
        {
            return Err(stale());
        }
        if state.loaded_mode == Mode::Detect.as_str() {
            if !self
                .manager
                .as_ref()
                .is_some_and(|manager| manager.strengthen_native_enforcement(key))
            {
                return Err(unavailable());
            }
            state.loaded_mode = Mode::Block.as_str();
        }
        Ok((no_store(), Json(state)))
    }

    fn rule_candidate(
        &self,
        key: &str,
        loaded: &LoadedInstance,
    ) -> Result<(&WafManager, Vec<u8>, Instance, RulesState), ApiError> {
        let manager = self.manager.as_deref().ok_or_else(unavailable)?;
        let live_mode = manager
            .native_enforcement_mode(key)
            .ok_or_else(unavailable)?;
        let (raw, _, mut candidate) = self.saved_instance(key)?;
        let mut expected = loaded.config.clone();
        expected.mode = live_mode;
        let pending = candidate.rule_sets != expected.rule_sets;
        expected.rule_sets.clear();
        let rules = std::mem::take(&mut candidate.rule_sets);
        if candidate != expected {
            return Err(unavailable());
        }
        candidate.rule_sets = rules;
        let state = RulesState {
            pending,
            loaded_rule_count: manager.instance_status(key).rule_count,
        };
        Ok((manager, raw, candidate, state))
    }

    fn inspect_rules(&self, key: &str) -> Result<(HeaderMap, Json<RulesInspection>), ApiError> {
        let loaded = self.loaded_instance(key)?;
        let (_, raw, candidate, state) = self.rule_candidate(key, &loaded)?;
        let revision = BASE64URL_NOPAD.encode(
            &self
                .revision(
                    RULES_REVISION_DOMAIN,
                    key,
                    &raw,
                    candidate.mode.as_str(),
                    loaded.rules_generation,
                )
                .finalize()
                .into_bytes(),
        );
        Ok((no_store(), Json(RulesInspection { state, revision })))
    }

    fn apply_rules(
        &self,
        key: &str,
        request: Activation,
    ) -> Result<(HeaderMap, Json<RulesState>), ApiError> {
        let tag = parse_revision(&request.revision)?;
        let mut loaded = self.loaded_instance(key)?;
        let (manager, raw, candidate, mut state) = self.rule_candidate(key, &loaded)?;
        self.revision(
            RULES_REVISION_DOMAIN,
            key,
            &raw,
            candidate.mode.as_str(),
            loaded.rules_generation,
        )
        .verify_slice(&tag)
        .map_err(|_| stale())?;
        let update = if state.pending {
            Some(
                manager
                    .prepare_native_rule_swap(&candidate)
                    .map_err(|error| match error {
                        NativeRuleSwapError::Unavailable => unavailable(),
                        NativeRuleSwapError::InvalidRules => ApiError::new(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "could not compile saved native WAF rule sets",
                        ),
                    })?,
            )
        } else {
            None
        };
        let _transaction = self.lock_change()?;
        if !self
            .store
            .raw_matches(CONFIG_NAME, Some(&raw))
            .map_err(|_| store_error())?
        {
            return Err(stale());
        }
        if let Some(update) = update {
            if !manager.publish_native_rule_swap(update) {
                return Err(stale());
            }
            loaded.config.rule_sets = candidate.rule_sets;
            loaded.rules_generation += 1;
            state.pending = false;
            state.loaded_rule_count = manager.instance_status(key).rule_count;
        }
        Ok((no_store(), Json(state)))
    }
}

fn parse_revision(revision: &str) -> Result<[u8; 32], ApiError> {
    let mut tag = [0; 32];
    if revision.len() != 43
        || BASE64URL_NOPAD
            .decode_mut(revision.as_bytes(), &mut tag)
            .is_err()
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid WAF configuration revision",
        ));
    }
    Ok(tag)
}

fn no_store() -> HeaderMap {
    HeaderMap::from_iter([(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))])
}

fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "saved WAF policy no longer matches the active configuration",
    )
}

fn stale() -> ApiError {
    ApiError::new(
        StatusCode::PRECONDITION_FAILED,
        "saved or loaded WAF configuration changed since inspection",
    )
}

fn busy() -> ApiError {
    ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "WAF configuration is busy")
}

fn store_error() -> ApiError {
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "could not access WAF configuration",
    )
}
