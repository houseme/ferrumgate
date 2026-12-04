use std::{
    num::NonZeroU32,
    sync::Arc,
    time::{Duration, SystemTime},
};

use anyhow::{Context as _, Result, ensure};
use axum::{
    Json,
    extract::{Path, Query, rejection::QueryRejection},
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    response::IntoResponse as _,
};
use data_encoding::BASE64URL_NOPAD;
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels, SettingsState};
use fg_cloudflared::{
    CONFIG_NAME, CloudflaredInventory, FetchFn, FileConfig, IngressCandidate, IngressObservation,
    ManagedConnector, ObservedRestartError, Rule, Service,
};
use fg_config::ConfigStore;
use hmac::{Mac, SimpleHmac};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{Request, body::Bytes, header};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::sync::{Semaphore, SemaphorePermit, watch};

use super::listener_preflight::preview_mac;

const ACTIVATION_PATH: &str = "/api/cloudflared/settings/activation";
const ACTIVATION_HEADER: &str = "x-ferrumgate-activation";
const REVISION_DOMAIN: &[u8] = b"ferrumgate-cloudflared-activation-v1";

pub(super) struct Module {
    inventory: CloudflaredInventory,
    managed: Option<Arc<ManagedConnector>>,
    saved: Arc<SavedActivation>,
    outbound: watch::Receiver<Arc<fg_core::settings::Settings>>,
}

struct SavedActivation {
    store: Arc<ConfigStore>,
    revision_key: [u8; 32],
    loaded_manage_tunnel: bool,
    worker: Arc<Semaphore>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ActivationCandidate {
    manage_tunnel: bool,
    revision: String,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct ActivationState {
    saved_manage_tunnel: bool,
    loaded_manage_tunnel: bool,
}

#[derive(Serialize, JsonSchema)]
struct ActivationInspection {
    #[serde(flatten)]
    state: ActivationState,
    revision: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RestartObservation {
    /// PID from the connector state in the status response.
    expected_pid: NonZeroU32,
    /// UTC start time from the same status response, including fractional seconds.
    #[schemars(extend("format" = "date-time"))]
    expected_since: String,
}

#[derive(Serialize, JsonSchema)]
struct RestartReceipt {
    /// The supervisor has spawned the replacement connector.
    ok: bool,
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct IngressSummaryQuery {
    /// Compare the expected version with the currently observed remote configuration.
    expected_version: Option<u64>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IngressPlanRequest {
    /// Version reported by the current remotely managed configuration.
    expected_version: u64,
    /// Full ordered list of explicit routes. An empty list keeps only the fallback.
    rules: Vec<IngressRuleInput>,
    /// HTTP status used if no explicit rule matches.
    catch_all_status: u16,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct IngressRuleInput {
    #[serde(default)]
    hostname: String,
    path: Option<String>,
    service: String,
}

#[derive(Clone)]
struct IngressRead {
    connector: Option<Arc<ManagedConnector>>,
    fetch: Option<FetchFn>,
    policy: Option<watch::Receiver<Arc<fg_core::settings::Settings>>>,
    inflight: Arc<Semaphore>,
}

impl IngressRead {
    fn permit(&self) -> Result<SemaphorePermit<'_>, ApiError> {
        self.inflight.try_acquire().map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "Cloudflare ingress query is busy",
            )
        })
    }

    async fn observe(&self, key: &str) -> Result<IngressObservation, ApiError> {
        let (Some(connector), Some(fetch), Some(mut policy)) = (
            self.connector.as_ref(),
            self.fetch.clone(),
            self.policy.clone(),
        ) else {
            return Err(ingress_unavailable());
        };
        if !connector.has_ingress(key) {
            return Err(ingress_unavailable());
        }
        tokio::select! {
            biased;
            () = async { let _ = policy.wait_for(|settings| settings.restrict_outbound).await; } => {
                Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "Cloudflare ingress outbound request is restricted"))
            }
            result = connector.observe_ingress(key, fetch) => match result {
                Ok(Some(observation)) => Ok(observation),
                Ok(None) => Err(ingress_unavailable()),
                Err(_) => Err(ApiError::new(StatusCode::BAD_GATEWAY, "Cloudflare ingress query failed")),
            },
        }
    }
}

impl Module {
    pub(super) fn mount(&self, router: ApiRouter) -> ApiRouter {
        let router = mount_inventory(
            router,
            &self.inventory,
            self.managed.clone(),
            Some(self.outbound.clone()),
        );
        mount_activation(router, Some(self.saved.clone()))
    }

    pub(super) async fn run(self, drain: watch::Receiver<bool>) -> Result<()> {
        if let Some(connector) = self.managed {
            connector.run(self.outbound, drain).await?;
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
            .any(|id| id == fg_cloudflared::MODULE_ID)
    {
        return Ok(None);
    }
    let Some((inventory, managed)) = CloudflaredInventory::prepare(store)? else {
        return Ok(None);
    };
    let mut revision_key = [0; 32];
    getrandom::fill(&mut revision_key)
        .context("generate cloudflared configuration revision key")?;
    Ok(Some(Module {
        inventory,
        saved: Arc::new(SavedActivation {
            store: store.clone(),
            revision_key,
            loaded_manage_tunnel: managed.is_some(),
            worker: Arc::new(Semaphore::new(1)),
        }),
        managed: managed.map(Arc::new),
        outbound: settings.subscribe(),
    }))
}

pub(super) fn mount(
    router: ApiRouter,
    inventory: &CloudflaredInventory,
    managed: Option<Arc<ManagedConnector>>,
    policy: Option<watch::Receiver<Arc<fg_core::settings::Settings>>>,
) -> ApiRouter {
    mount_activation(mount_inventory(router, inventory, managed, policy), None)
}

fn mount_inventory(
    router: ApiRouter,
    inventory: &CloudflaredInventory,
    managed: Option<Arc<ManagedConnector>>,
    policy: Option<watch::Receiver<Arc<fg_core::settings::Settings>>>,
) -> ApiRouter {
    let inventory = Arc::new(inventory.clone());
    let ingress = IngressRead {
        connector: managed.clone(),
        fetch: managed.as_ref().map(|_| ingress_fetcher()),
        policy,
        inflight: Arc::new(Semaphore::new(4)),
    };
    let preflight = ingress.clone();
    let restart = managed.clone();
    let restart_workers = Arc::new(Semaphore::new(1));
    router
        .route(
            Method::GET,
            "/api/cloudflared/tunnels",
            "List configured Cloudflare Tunnel metadata",
            move || async move { Json(&inventory.tunnels).into_response() },
        )
        .route(
            Method::GET,
            "/api/cloudflared/status",
            "Get Cloudflare Tunnel inventory status",
            move || async move {
                let mut status = json!({
                    "configured": true,
                    "readOnly": true,
                    "runtimeActive": false,
                });
                if let Some(connector) = managed {
                    let state = connector.status();
                    status["runtimeActive"] = json!(state.process.running);
                    status["connector"] = json!(state);
                }
                Json(status)
            },
        )
        .modeled_upload_route(
            Method::POST,
            "/api/cloudflared/restart",
            "Restart the observed Cloudflare connector from its verified program snapshot",
            1024,
            RouteModels::default()
                .request::<RestartObservation>()
                .response::<RestartReceipt>()
                .error_response(StatusCode::BAD_REQUEST, "Invalid process observation")
                .error_response(
                    StatusCode::CONFLICT,
                    "Observation is stale or no running verified connector exists",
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
                    "Connector restart is busy, paused or draining",
                ),
            move |ApiJson(observation): ApiJson<RestartObservation>| {
                restart_connector(restart, restart_workers, observation)
            },
        )
        .modeled_route(
            Method::GET,
            "/api/cloudflared/tunnels/{key}/ingress-summary",
            "Get Cloudflare Tunnel ingress metadata",
            RouteModels::default().query::<IngressSummaryQuery>(),
            move |Path(key): Path<String>, query: Result<Query<IngressSummaryQuery>, QueryRejection>| async move {
                let Query(query) = query.map_err(|_| {
                    ApiError::new(StatusCode::BAD_REQUEST, "invalid Cloudflare ingress query")
                })?;
                let _permit = ingress.permit()?;
                let summary = ingress.observe(&key).await?.summary();
                if query.expected_version.is_some_and(|expected| !summary.matches_expected_version(expected)) {
                    return Err(ingress_version_conflict());
                }
                Ok(Json(summary))
            },
        )
        .modeled_upload_route(
            Method::POST,
            "/api/cloudflared/tunnels/{key}/ingress-preflight",
            "Validate a candidate and preview redacted Cloudflare ingress changes",
            128 * 1024,
            RouteModels::default().request::<IngressPlanRequest>(),
            move |Path(key): Path<String>, ApiJson(request): ApiJson<IngressPlanRequest>| async move {
                let _permit = preflight.permit()?;
                let rules = request
                    .rules
                    .into_iter()
                    .map(|rule| Rule {
                        hostname: rule.hostname,
                        path: rule.path,
                        service: Service::parse(&rule.service),
                        origin_request: None,
                    })
                    .collect();
                let candidate =
                    IngressCandidate::checked(request.expected_version, rules, request.catch_all_status)
                        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid Cloudflare ingress candidate"))?;
                let preview = preflight
                    .observe(&key)
                    .await?
                    .preflight(candidate)
                    .ok_or_else(ingress_version_conflict)?;
                Ok::<_, ApiError>(([(header::CACHE_CONTROL, "no-store")], Json(preview)))
            },
        )
}

async fn restart_connector(
    connector: Option<Arc<ManagedConnector>>,
    workers: Arc<Semaphore>,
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
    let connector = connector.ok_or_else(stale_connector)?;
    let permit = workers
        .try_acquire_owned()
        .map_err(|_| connector_restart_unavailable())?;

    // A disconnected management client must not cancel a stop already sent to the child.
    tokio::spawn(async move {
        let _permit = permit;
        connector
            .restart_observed(observation.expected_pid, since)
            .await
    })
    .await
    .unwrap_or(Err(ObservedRestartError::Failed))
    .map_err(|error| match error {
        ObservedRestartError::Stale => stale_connector(),
        ObservedRestartError::Unavailable => connector_restart_unavailable(),
        ObservedRestartError::Failed => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Cloudflare connector restart failed",
        ),
    })?;
    Ok(Json(RestartReceipt { ok: true }))
}

fn stale_connector() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "Cloudflare connector changed or has no running verified program",
    )
}

fn connector_restart_unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "Cloudflare connector restart is busy, paused or draining",
    )
}

fn mount_activation(router: ApiRouter, saved: Option<Arc<SavedActivation>>) -> ApiRouter {
    let read = saved.clone();
    router
        .modeled_route(
            Method::GET,
            ACTIVATION_PATH,
            "Read saved and loaded Cloudflare Tunnel connector activation",
            RouteModels::default().response::<ActivationInspection>(),
            move || async move { with_saved_activation(read, SavedActivation::inspect).await },
        )
        .modeled_upload_route(
            Method::PUT,
            ACTIVATION_PATH,
            "Conditionally stage Cloudflare Tunnel connector activation for restart",
            1024,
            RouteModels::default()
                .request::<ActivationCandidate>()
                .response::<ActivationState>()
                .response_header(ACTIVATION_HEADER, "Restart required after a saved change")
                .error_response(
                    StatusCode::PRECONDITION_FAILED,
                    "Saved connector configuration changed",
                )
                .error_response(
                    StatusCode::CONFLICT,
                    "Saved connector configuration is unavailable for changes",
                ),
            move |ApiJson(candidate): ApiJson<ActivationCandidate>| async move {
                with_saved_activation(saved, move |configuration| configuration.stage(candidate))
                    .await
            },
        )
}

async fn with_saved_activation<T: Send + 'static>(
    configuration: Option<Arc<SavedActivation>>,
    operation: impl FnOnce(&SavedActivation) -> Result<T, ApiError> + Send + 'static,
) -> Result<T, ApiError> {
    let configuration = configuration.ok_or_else(activation_busy)?;
    let permit = configuration
        .worker
        .clone()
        .try_acquire_owned()
        .map_err(|_| activation_busy())?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        operation(&configuration)
    })
    .await
    .map_err(|_| activation_error())?
}

impl SavedActivation {
    fn snapshot(&self) -> Result<(Vec<u8>, FileConfig), ApiError> {
        let raw = self
            .store
            .load_raw(CONFIG_NAME)
            .map_err(|_| activation_error())?
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    "cloudflared configuration is missing",
                )
            })?;
        let config = CloudflaredInventory::decode_config(&raw).map_err(|_| {
            ApiError::new(
                StatusCode::CONFLICT,
                "saved cloudflared configuration is invalid",
            )
        })?;
        Ok((raw, config))
    }

    fn revision(&self, raw: &[u8], manage_tunnel: bool) -> SimpleHmac<Sha256> {
        preview_mac(
            REVISION_DOMAIN,
            &self.revision_key,
            Some(raw),
            manage_tunnel,
            &[],
        )
    }

    fn state(&self, saved_manage_tunnel: bool) -> ActivationState {
        ActivationState {
            saved_manage_tunnel,
            loaded_manage_tunnel: self.loaded_manage_tunnel,
        }
    }

    fn inspect(&self) -> Result<(HeaderMap, Json<ActivationInspection>), ApiError> {
        let (raw, config) = self.snapshot()?;
        let tag = self.revision(&raw, config.manage_tunnel).finalize();
        let mut headers = HeaderMap::new();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        Ok((
            headers,
            Json(ActivationInspection {
                state: self.state(config.manage_tunnel),
                revision: BASE64URL_NOPAD.encode(&tag.into_bytes()),
            }),
        ))
    }

    fn stage(
        &self,
        request: ActivationCandidate,
    ) -> Result<(HeaderMap, Json<ActivationState>), ApiError> {
        let mut tag = [0; 32];
        if request.revision.len() != 43
            || BASE64URL_NOPAD
                .decode_mut(request.revision.as_bytes(), &mut tag)
                .is_err()
        {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid cloudflared activation revision",
            ));
        }
        let _transaction = fg_config::confirm::lock_for_restore(self.store.dir())
            .map_err(|_| activation_busy())?;
        if fg_config::confirm::read_status(self.store.dir())
            .map_err(|_| activation_error())?
            .is_some_and(|pending| pending.modules().any(|name| name == CONFIG_NAME))
        {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "cloudflared configuration has a pending confirmation",
            ));
        }
        let (raw, config) = self.snapshot()?;
        self.revision(&raw, config.manage_tunnel)
            .verify_slice(&tag)
            .map_err(|_| activation_drift())?;
        let mut headers = HeaderMap::new();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if config.manage_tunnel != request.manage_tunnel {
            let mut document: Value =
                serde_json::from_slice(&raw).map_err(|_| activation_error())?;
            document["manageTunnel"] = json!(request.manage_tunnel);
            // Match the store's persisted encoding before applying the startup size limit.
            let mut bytes = serde_json::to_vec_pretty(&document).map_err(|_| activation_error())?;
            bytes.push(b'\n');
            let config =
                CloudflaredInventory::decode_config(&bytes).map_err(|_| invalid_activation())?;
            ManagedConnector::validate_startup(&self.store, config)
                .map_err(|_| invalid_activation())?;
            self.store
                .save_if_unchanged(CONFIG_NAME, Some(&raw), &document)
                .map_err(|_| activation_error())?
                .ok_or_else(activation_drift)?;
            headers.insert(ACTIVATION_HEADER, HeaderValue::from_static("restart"));
        } else if !self
            .store
            .raw_matches(CONFIG_NAME, Some(&raw))
            .map_err(|_| activation_error())?
        {
            return Err(activation_drift());
        }
        Ok((headers, Json(self.state(request.manage_tunnel))))
    }
}

fn activation_busy() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "cloudflared configuration worker is busy or unavailable",
    )
}

fn activation_drift() -> ApiError {
    ApiError::new(
        StatusCode::PRECONDITION_FAILED,
        "saved cloudflared configuration changed",
    )
}

fn invalid_activation() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid managed cloudflared startup candidate",
    )
}

fn activation_error() -> ApiError {
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "cloudflared configuration operation failed",
    )
}

fn ingress_version_conflict() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "Cloudflare ingress version changed or could not be verified",
    )
}

fn ingress_unavailable() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "Cloudflare ingress metadata is not configured",
    )
}

fn ingress_fetcher() -> fg_cloudflared::FetchFn {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("default protocol versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let client = Client::builder(TokioExecutor::new())
        .retry_canceled_requests(false)
        .build(
            HttpsConnectorBuilder::new()
                .with_tls_config(tls)
                .https_only()
                .enable_http1()
                .build(),
        );
    Arc::new(move |request| {
        let client = client.clone();
        Box::pin(async move {
            ensure!(
                request.method == "GET"
                    && request.body.is_none()
                    && request.url.origin().ascii_serialization() == "https://api.cloudflare.com",
                "invalid Cloudflare ingress query",
            );
            let message = Request::get(request.url.as_str())
                .header(header::AUTHORIZATION, request.auth)
                .header(header::ACCEPT, "application/json")
                .header(header::USER_AGENT, "FerrumGate")
                .body(Empty::<Bytes>::new())?;
            let response = client.request(message).await?;
            let status = response.status();
            let body = if status.is_success() {
                Limited::new(
                    response.into_body(),
                    fg_cloudflared::model::limits::CF_RESPONSE_MAX_BYTES as usize,
                )
                .collect()
                .await
                .map_err(|_| anyhow::anyhow!("invalid or oversized Cloudflare response"))?
                .to_bytes()
                .to_vec()
            } else {
                Vec::new()
            };
            Ok(fg_cloudflared::cf_api::FetchResponse {
                status: status.as_u16(),
                body,
            })
        })
    })
}
