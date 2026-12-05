use std::{num::NonZeroU32, sync::Arc, time::SystemTime};

use anyhow::Result;
use axum::{
    Json,
    http::{Method, StatusCode},
    response::IntoResponse as _,
};
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels, SettingsState};
use fg_config::ConfigStore;
use fg_core::settings::Settings;
use fg_tailscale::{ManagedInstance, ObservedRestartError, TailscaleInventory};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::format_description::well_known::Rfc3339;
use tokio::sync::{Semaphore, watch};

const RESTART_PATH: &str = "/api/tailscale/instance/restart";

pub(super) struct Module {
    inventory: TailscaleInventory,
    managed: Option<Arc<ManagedInstance>>,
    outbound: watch::Receiver<Arc<Settings>>,
}

impl Module {
    pub(super) fn mount(&self, router: ApiRouter) -> ApiRouter {
        mount(
            router,
            &self.inventory,
            self.managed.clone(),
            Some(self.outbound.clone()),
        )
    }

    pub(super) async fn run(self, drain: watch::Receiver<bool>) -> Result<()> {
        if let Some(instance) = self.managed {
            instance.run(self.outbound, drain).await?;
        }
        Ok(())
    }
}

pub(super) fn prepare(
    store: &ConfigStore,
    settings: &SettingsState,
    demo: bool,
) -> Result<Option<Module>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|id| id == "tailscale")
    {
        return Ok(None);
    }
    Ok(
        TailscaleInventory::prepare(store)?.map(|(inventory, managed)| Module {
            inventory,
            managed: managed.map(Arc::new),
            outbound: settings.subscribe(),
        }),
    )
}

pub(super) fn mount(
    router: ApiRouter,
    inventory: &TailscaleInventory,
    managed: Option<Arc<ManagedInstance>>,
    outbound: Option<watch::Receiver<Arc<Settings>>>,
) -> ApiRouter {
    let instance_count = inventory.instances().len();
    let enabled_count = inventory.enabled_count();
    let inventory = Arc::new(inventory.clone());
    let pause_instance = managed.clone();
    let restart = managed.clone().zip(outbound);
    let restart_permits = Arc::new(Semaphore::new(1));
    router
        .route(
            Method::GET,
            "/api/tailscale/instances",
            "List configured Tailscale instance metadata",
            move || async move { Json(inventory.instances()).into_response() },
        )
        .route(
            Method::GET,
            "/api/tailscale/status",
            "Get Tailscale inventory status",
            move || async move {
                let mut status = json!({
                    "configured": true,
                    "readOnly": managed.is_none(),
                    "runtimeAvailable": managed.is_some(),
                    "instanceCount": instance_count,
                    "enabledCount": enabled_count,
                });
                if let Some(instance) = managed {
                    let (sample, since) = instance.observed_status();
                    let pinned = instance.program_pin_configured();
                    let verified = pinned && sample.running && sample.pid.is_some();
                    let mut process = json!(sample);
                    let since = since
                        .and_then(|since| time::OffsetDateTime::from(since).format(&Rfc3339).ok());
                    process["since"] = json!(since);
                    process["paused"] = json!(instance.paused());
                    process["programPinConfigured"] = json!(pinned);
                    process["runningProgramVerified"] = json!(verified);
                    status["instance"] = process;
                }
                Json(status)
            },
        )
        .modeled_route(
            Method::PUT,
            "/api/tailscale/instance/pause",
            "Request a temporary pause or resume for the managed Tailscale daemon",
            RouteModels::default()
                .request::<PauseState>()
                .response::<PauseState>(),
            move |ApiJson(request): ApiJson<PauseState>| async move {
                let instance = pause_instance.ok_or_else(|| {
                    ApiError::new(
                        StatusCode::NOT_FOUND,
                        "managed Tailscale instance is unavailable",
                    )
                })?;
                instance.set_paused(request.paused);
                Ok::<_, ApiError>(Json(request))
            },
        )
        .modeled_upload_route(
            Method::POST,
            RESTART_PATH,
            "Restart the observed Tailscale daemon from its verified program snapshot",
            1024,
            RouteModels::default()
                .request::<RestartObservation>()
                .response::<RestartReceipt>()
                .error_response(StatusCode::BAD_REQUEST, "Invalid process observation")
                .error_response(
                    StatusCode::CONFLICT,
                    "Observation is stale or no running verified daemon exists",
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
                    "Daemon restart is busy, paused or draining",
                ),
            move |ApiJson(observation): ApiJson<RestartObservation>| {
                restart_instance(restart, restart_permits, observation)
            },
        )
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct PauseState {
    paused: bool,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RestartObservation {
    /// PID from the Tailscale instance status.
    expected_pid: NonZeroU32,
    /// UTC start time from the same status response, including fractional seconds.
    #[schemars(extend("format" = "date-time"))]
    expected_since: String,
}

#[derive(Serialize, schemars::JsonSchema)]
struct RestartReceipt {
    /// The supervisor has spawned the replacement daemon.
    ok: bool,
}

async fn restart_instance(
    restart: Option<(Arc<ManagedInstance>, watch::Receiver<Arc<Settings>>)>,
    permits: Arc<Semaphore>,
    observation: RestartObservation,
) -> Result<Json<RestartReceipt>, ApiError> {
    let since = time::OffsetDateTime::parse(&observation.expected_since, &Rfc3339)
        .ok()
        .filter(|timestamp| timestamp.offset().is_utc())
        .and_then(|timestamp| {
            let seconds = u64::try_from(timestamp.unix_timestamp()).ok()?;
            SystemTime::UNIX_EPOCH
                .checked_add(std::time::Duration::new(seconds, timestamp.nanosecond()))
        })
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid process start time"))?;
    let stale = || {
        ApiError::new(
            StatusCode::CONFLICT,
            "Tailscale daemon changed or has no running verified program",
        )
    };
    let unavailable = || {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Tailscale daemon restart is busy, paused or draining",
        )
    };
    let (instance, outbound) = restart.ok_or_else(stale)?;
    let permit = permits.try_acquire_owned().map_err(|_| unavailable())?;

    // Keep ownership and finish an accepted restart even when the HTTP client disconnects.
    tokio::spawn(async move {
        let _permit = permit;
        instance
            .restart_observed(observation.expected_pid, since, outbound)
            .await
    })
    .await
    .unwrap_or(Err(ObservedRestartError::Failed))
    .map_err(|error| match error {
        ObservedRestartError::Unavailable => unavailable(),
        ObservedRestartError::Stale => stale(),
        ObservedRestartError::Failed => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Tailscale daemon restart failed",
        ),
    })?;
    Ok(Json(RestartReceipt { ok: true }))
}
