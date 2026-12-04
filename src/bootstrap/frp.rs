use std::{
    num::NonZeroU32,
    sync::Arc,
    time::{Duration, SystemTime},
};

use anyhow::{Context as _, Result};
use axum::{
    Json,
    extract::{FromRequest, Path, Request},
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    response::IntoResponse as _,
};
use data_encoding::BASE64URL_NOPAD;
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels, SettingsState};
use fg_config::ConfigStore;
use fg_frp::{
    CONFIG_NAME, FileConfig, FrpInventory, ManagedClients, ObservedRestartError,
    import::{PreviewError, preview_metadata},
};
use hmac::{Mac, SimpleHmac};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::sync::{Semaphore, watch};

use super::listener_preflight::preview_mac;

const MAX_PREVIEW_UPLOAD: u64 = 1 << 20;
const SAVED_ENABLE: &str = "/api/frp/clients/{key}/enabled";
const REVISION_DOMAIN: &[u8] = b"ferrumgate-frpc-enable-v1";
const ACTIVATION: &str = "x-ferrumgate-activation";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviewRequest {
    content: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct EnableCandidate {
    enable: bool,
    revision: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RestartObservation {
    /// PID from the selected process row in the status response.
    expected_pid: NonZeroU32,
    /// UTC start time from the same process row, including fractional seconds.
    #[schemars(extend("format" = "date-time"))]
    expected_since: String,
}

#[derive(Serialize, JsonSchema)]
struct RestartReceipt {
    /// The supervisor has spawned the replacement process.
    ok: bool,
}

struct SavedClients {
    store: Arc<ConfigStore>,
    revision_key: [u8; 32],
    worker: Arc<Semaphore>,
}

pub(super) struct Module {
    inventory: FrpInventory,
    managed: Option<Arc<ManagedClients>>,
    saved_clients: Arc<SavedClients>,
    outbound: watch::Receiver<Arc<fg_core::settings::Settings>>,
}

impl Module {
    pub(super) fn mount(&self, router: ApiRouter) -> ApiRouter {
        mount_with_saved_clients(
            router,
            &self.inventory,
            self.managed.clone(),
            Some(self.saved_clients.clone()),
        )
    }

    pub(super) async fn run(self, drain: watch::Receiver<bool>) -> Result<()> {
        if let Some(managed) = self.managed {
            managed.run(self.outbound, drain).await?;
        }
        Ok(())
    }
}

pub(super) fn prepare(
    store: &Arc<ConfigStore>,
    settings: &SettingsState,
    demo: bool,
) -> Result<Option<Module>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|id| id == "frp")
    {
        return Ok(None);
    }
    let Some((inventory, managed)) = FrpInventory::prepare(store)? else {
        return Ok(None);
    };
    let mut revision_key = [0; 32];
    getrandom::fill(&mut revision_key).context("generate FRP configuration revision key")?;
    Ok(Some(Module {
        inventory,
        managed: managed.map(Arc::new),
        saved_clients: Arc::new(SavedClients {
            store: store.clone(),
            revision_key,
            worker: Arc::new(Semaphore::new(1)),
        }),
        outbound: settings.subscribe(),
    }))
}

pub(super) fn mount(
    router: ApiRouter,
    inventory: &FrpInventory,
    runtime: Option<Arc<ManagedClients>>,
) -> ApiRouter {
    mount_with_saved_clients(router, inventory, runtime, None)
}

fn mount_with_saved_clients(
    mut router: ApiRouter,
    inventory: &FrpInventory,
    runtime: Option<Arc<ManagedClients>>,
    saved_clients: Option<Arc<SavedClients>>,
) -> ApiRouter {
    let clients = Arc::new(inventory.clone());
    let servers = clients.clone();
    let proxies = clients.clone();
    let settings = clients.clone();
    let import_worker = Arc::new(Semaphore::new(1));
    let read = saved_clients.clone();
    let restart_worker = Arc::new(Semaphore::new(1));
    for (path, kind) in [
        ("/api/frp/clients/{key}/restart", "frpc"),
        ("/api/frp/servers/{key}/restart", "frps"),
    ] {
        let runtime = runtime.clone();
        let worker = restart_worker.clone();
        router = router.modeled_upload_route(
            Method::POST,
            path,
            "Restart the observed managed frp process from its verified executable",
            1024,
            RouteModels::default()
                .request::<RestartObservation>()
                .response::<RestartReceipt>()
                .error_response(StatusCode::BAD_REQUEST, "Invalid process observation")
                .error_response(
                    StatusCode::CONFLICT,
                    "Observation is stale or no running verified process exists",
                )
                .error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Restart JSON exceeds 1024 bytes",
                )
                .error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Supervisor could not finish the restart",
                )
                .error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "FRP restart is busy, paused or draining",
                ),
            move |Path(key): Path<String>, ApiJson(observation): ApiJson<RestartObservation>| {
                restart_instance(runtime, worker, kind, key, observation)
            },
        );
    }
    router
        .route(
            Method::GET,
            "/api/frp/clients",
            "List configured frp clients",
            move || async move { Json(&clients.clients).into_response() },
        )
        .route(
            Method::GET,
            SAVED_ENABLE,
            "Inspect the saved enable state and revision of a managed frp client",
            move |Path(key): Path<String>| async move {
                with_saved_clients(read, move |controls| controls.inspect(&key)).await
            },
        )
        .modeled_upload_route(
            Method::PUT,
            SAVED_ENABLE,
            "Conditionally stage the enable state of a managed frp client for restart",
            4096,
            RouteModels::default()
                .request::<EnableCandidate>()
                .response_header(ACTIVATION, "Restart required after a saved change")
                .error_response(
                    StatusCode::PRECONDITION_FAILED,
                    "Saved FRP configuration changed",
                )
                .error_response(
                    StatusCode::CONFLICT,
                    "The FRP configuration cannot be changed",
                )
                .error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "FRP configuration worker is unavailable",
                ),
            move |Path(key): Path<String>, ApiJson(request): ApiJson<EnableCandidate>| async move {
                with_saved_clients(saved_clients, move |controls| controls.stage(&key, request))
                    .await
            },
        )
        .route(
            Method::GET,
            "/api/frp/servers",
            "List configured frp servers",
            move || async move { Json(&servers.servers).into_response() },
        )
        .route(
            Method::GET,
            "/api/frp/proxies",
            "List configured frp proxies",
            move || async move { Json(&proxies.proxies).into_response() },
        )
        .route(
            Method::GET,
            "/api/frp/settings",
            "Get frp settings metadata",
            move || async move { Json(&settings.settings).into_response() },
        )
        .upload_route(
            Method::POST,
            "/api/frp/import",
            "Preview an offline frp configuration import",
            MAX_PREVIEW_UPLOAD,
            move |request: Request| preview(import_worker, request),
        )
        .route(
            Method::GET,
            "/api/frp/status",
            "Get frp inventory status",
            move || async move {
                let mut status = json!({
                    "configured": true, "readOnly": true, "runtimeAvailable": runtime.is_some()
                });
                if let Some(runtime) = runtime {
                    let instances = runtime.status().await;
                    for (kind, field, count) in [
                        ("frpc", "clients", "runningClients"),
                        ("frps", "servers", "runningServers"),
                    ] {
                        let entries = instances.iter().filter(|instance| instance.kind == kind);
                        status[count] =
                            json!(entries.clone().filter(|instance| instance.running).count());
                        status[field] = json!(entries.map(|instance| json!({
                            "key": instance.key, "running": instance.running, "pid": instance.pid,
                            "since": instance.since, "restarts": instance.restarts,
                            "restartAvailable": instance.running && runtime.program_pinned(kind)
                        })).collect::<Vec<_>>());
                    }
                }
                Json(status)
            },
        )
}

async fn restart_instance(
    runtime: Option<Arc<ManagedClients>>,
    worker: Arc<Semaphore>,
    kind: &'static str,
    key: String,
    observation: RestartObservation,
) -> Result<Json<RestartReceipt>, ApiError> {
    let since = time::OffsetDateTime::parse(
        &observation.expected_since,
        &time::format_description::well_known::Rfc3339,
    )
    .ok()
    .filter(|timestamp| timestamp.offset().is_utc())
    .and_then(|timestamp| {
        let seconds = u64::try_from(timestamp.unix_timestamp()).ok()?;
        SystemTime::UNIX_EPOCH.checked_add(Duration::new(seconds, timestamp.nanosecond()))
    })
    .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid process start time"))?;
    let runtime = runtime.ok_or_else(stale_instance)?;
    let permit = worker
        .try_acquire_owned()
        .map_err(|_| restart_unavailable())?;

    // Finish the supervisor operation even if the management request disconnects.
    tokio::spawn(async move {
        let _permit = permit;
        runtime
            .restart_observed(kind, &key, observation.expected_pid, since)
            .await
    })
    .await
    .unwrap_or(Err(ObservedRestartError::Failed))
    .map_err(|error| match error {
        ObservedRestartError::Stale => stale_instance(),
        ObservedRestartError::Unavailable => restart_unavailable(),
        ObservedRestartError::Failed => {
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "FRP restart failed")
        }
    })?;
    Ok(Json(RestartReceipt { ok: true }))
}

fn stale_instance() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "FRP process changed or has no running verified executable",
    )
}

fn restart_unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "FRP restart is busy, paused or draining",
    )
}

async fn with_saved_clients<T: Send + 'static>(
    controls: Option<Arc<SavedClients>>,
    action: impl FnOnce(&SavedClients) -> Result<T, ApiError> + Send + 'static,
) -> Result<T, ApiError> {
    let controls = controls.ok_or_else(configuration_busy)?;
    let permit = controls
        .worker
        .clone()
        .try_acquire_owned()
        .map_err(|_| configuration_busy())?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        action(&controls)
    })
    .await
    .map_err(|_| configuration_error())?
}

impl SavedClients {
    fn snapshot(&self, key: &str) -> Result<(Vec<u8>, FileConfig, usize), ApiError> {
        let raw = self
            .store
            .load_raw(CONFIG_NAME)
            .map_err(|_| configuration_error())?
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "frp configuration is missing"))?;
        let config = FrpInventory::decode_config(&raw).map_err(|_| {
            ApiError::new(StatusCode::CONFLICT, "saved frp configuration is invalid")
        })?;
        if !config.manage_clients {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "managed frp clients are disabled",
            ));
        }
        let mut matches = config
            .clients
            .iter()
            .enumerate()
            .filter(|(_, client)| client.key.trim() == key);
        let (index, _) = matches
            .next()
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "frp client is missing"))?;
        if key.is_empty() || matches.next().is_some() {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "frp client identity is ambiguous",
            ));
        }
        Ok((raw, config, index))
    }

    fn revision(&self, raw: &[u8], key: &str, enable: bool) -> SimpleHmac<Sha256> {
        preview_mac(
            REVISION_DOMAIN,
            &self.revision_key,
            Some(raw),
            enable,
            &[key.to_owned()],
        )
    }

    fn inspect(&self, key: &str) -> Result<Json<Value>, ApiError> {
        let (raw, config, index) = self.snapshot(key)?;
        let enable = config.clients[index].enable;
        let revision =
            BASE64URL_NOPAD.encode(&self.revision(&raw, key, enable).finalize().into_bytes());
        Ok(Json(json!({"enable": enable, "revision": revision})))
    }

    fn stage(
        &self,
        key: &str,
        request: EnableCandidate,
    ) -> Result<(HeaderMap, Json<Value>), ApiError> {
        let mut tag = [0; 32];
        if request.revision.len() != 43
            || BASE64URL_NOPAD
                .decode_mut(request.revision.as_bytes(), &mut tag)
                .is_err()
        {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid frp revision",
            ));
        }
        let _transaction = fg_config::confirm::lock_for_restore(self.store.dir())
            .map_err(|_| configuration_busy())?;
        if fg_config::confirm::read_status(self.store.dir())
            .map_err(|_| configuration_error())?
            .is_some_and(|pending| pending.modules().any(|name| name == CONFIG_NAME))
        {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "frp configuration has a pending confirmation",
            ));
        }

        let (raw, config, index) = self.snapshot(key)?;
        let enable = config.clients[index].enable;
        self.revision(&raw, key, enable)
            .verify_slice(&tag)
            .map_err(|_| configuration_drift())?;
        let mut headers = HeaderMap::new();
        if enable != request.enable {
            let mut document: Value =
                serde_json::from_slice(&raw).map_err(|_| configuration_error())?;
            document["clients"][index]["enable"] = json!(request.enable);
            // Match the config store's encoding so the resulting file still meets startup limits.
            let mut candidate =
                serde_json::to_vec_pretty(&document).map_err(|_| configuration_error())?;
            candidate.push(b'\n');
            let candidate =
                FrpInventory::decode_config(&candidate).map_err(|_| invalid_candidate())?;
            ManagedClients::validate_startup(&self.store, candidate)
                .map_err(|_| invalid_candidate())?;
            self.store
                .save_if_unchanged(CONFIG_NAME, Some(&raw), &document)
                .map_err(|_| configuration_error())?
                .ok_or_else(configuration_drift)?;
            headers.insert(ACTIVATION, HeaderValue::from_static("restart"));
        } else if !self
            .store
            .raw_matches(CONFIG_NAME, Some(&raw))
            .map_err(|_| configuration_error())?
        {
            return Err(configuration_drift());
        }
        Ok((headers, Json(json!({"enable": request.enable}))))
    }
}

fn configuration_drift() -> ApiError {
    ApiError::new(
        StatusCode::PRECONDITION_FAILED,
        "saved frp configuration changed",
    )
}

fn invalid_candidate() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid managed frp startup candidate",
    )
}

fn configuration_busy() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "frp configuration worker is busy or unavailable",
    )
}

fn configuration_error() -> ApiError {
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "frp configuration operation failed",
    )
}

async fn preview(worker: Arc<Semaphore>, request: Request) -> Result<Json<Value>, ApiError> {
    let permit = worker.try_acquire_owned().map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "frp import preview is busy",
        )
    })?;
    let ApiJson(PreviewRequest { content }) = ApiJson::from_request(request, &()).await?;
    let metadata = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        preview_metadata(&content)
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "frp import preview failed",
        )
    })?
    .map_err(|error| match error {
        PreviewError::Limit => ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "frp import preview exceeds the content or entry limit",
        ),
        PreviewError::Invalid => ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid or unrecognized frp configuration",
        ),
    })?;
    Ok(Json(metadata))
}
