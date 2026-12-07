use std::sync::Arc;

use axum::{
    Extension,
    extract::Path,
    http::{HeaderMap, Method, StatusCode, Uri},
};
use fg_admin::{
    ApiError, ApiJson, ApiRouter, RouteModels, SettingsState, access::listener::TcpAcceptedAt,
};
use fg_auth::AccountManager;
use fg_config::ConfigStore;
use fg_gateway::{DirectoryCertificates, certs::LocalDeploymentRequestError};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use super::{certificate_entry_index, with_config};

const ROUTE: &str = "/api/ssl/certs/{key}/deploy-local";

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct DeploymentRequest {
    /// Lowercase SHA-256 fingerprint from the latest local deployment observation.
    #[schemars(length(min = 64, max = 64), regex(pattern = "^[0-9a-f]{64}$"))]
    fingerprint: String,
}

#[derive(Serialize, JsonSchema)]
struct DeploymentQueued {
    queued: bool,
}

pub(super) fn mount(
    router: ApiRouter,
    store: Arc<ConfigStore>,
    workers: Arc<Semaphore>,
    runtime: Option<DirectoryCertificates>,
    direct_admin: Option<(Arc<SettingsState>, Arc<AccountManager>)>,
) -> ApiRouter {
    router.modeled_upload_route(
        Method::POST,
        ROUTE,
        "Queue local ACME certificate deployment recheck from a direct administrator session",
        1024,
        RouteModels::default()
            .request::<DeploymentRequest>()
            .response::<DeploymentQueued>()
            .response_status(StatusCode::ACCEPTED)
            .error_response(
                StatusCode::CONFLICT,
                "The observed local deployment is unavailable",
            )
            .error_response(
                StatusCode::NOT_FOUND,
                "The certificate entry does not exist",
            )
            .error_response(
                StatusCode::PRECONDITION_FAILED,
                "The certificate fingerprint has changed",
            ),
        move |Path(key): Path<String>,
              accepted: Option<Extension<TcpAcceptedAt>>,
              source: Option<Extension<fg_net::ClientAddr>>,
              uri: Uri,
              headers: HeaderMap,
              ApiJson(request): ApiJson<DeploymentRequest>| async move {
            if !direct_admin.is_some_and(|(settings, accounts)| {
                settings.direct_confirmation_session(accepted, source, &uri, &headers, &accounts)
            }) {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "direct administrator session required for certificate deployment",
                ));
            }
            if request.fingerprint.len() != 64
                || !request
                    .fingerprint
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid certificate fingerprint",
                ));
            }
            let queued = with_config(store, workers, move |_, _, config| {
                let index = certificate_entry_index(&config, &key)?;
                let current = runtime
                    .ok_or_else(|| deployment_error(LocalDeploymentRequestError::Unavailable))?;
                current
                    .request_local_deployment(&config.certs[index], &request.fingerprint)
                    .map_err(deployment_error)?;
                Ok(DeploymentQueued { queued: true })
            })
            .await?;
            Ok::<_, ApiError>((StatusCode::ACCEPTED, queued))
        },
    )
}

fn deployment_error(error: LocalDeploymentRequestError) -> ApiError {
    let (status, message) = match error {
        LocalDeploymentRequestError::Unavailable => (
            StatusCode::CONFLICT,
            "local certificate deployment is unavailable",
        ),
        LocalDeploymentRequestError::ConfigurationChanged => (
            StatusCode::CONFLICT,
            "saved certificate deployment differs from the running deployment",
        ),
        LocalDeploymentRequestError::PendingObservation => (
            StatusCode::CONFLICT,
            "the local deployment has not checked the current certificate",
        ),
        LocalDeploymentRequestError::StaleFingerprint => (
            StatusCode::PRECONDITION_FAILED,
            "the observed certificate fingerprint has changed",
        ),
    };
    ApiError::new(status, message)
}
