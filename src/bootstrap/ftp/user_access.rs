use std::sync::Arc;

use axum::{
    Json,
    extract::Path,
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use data_encoding::BASE64URL_NOPAD;
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels};
use fg_ftp::{CONFIG_NAME, RoutesState, Settings};
use hmac::Mac;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Semaphore;

use super::{super::listener_preflight::preview_mac, validate_candidate};

const PATH: &str = "/api/ftp/users/{name}/access";
const DOMAIN: &[u8] = b"ferrumgate:ftp-local-access:v1\0";

#[derive(Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
struct AccessView {
    saved_read_only: bool,
    loaded_read_only: Option<bool>,
    revision: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AccessUpdate {
    read_only: bool,
    #[schemars(length(min = 43, max = 43))]
    revision: String,
}

#[derive(Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
struct AccessReceipt {
    read_only: bool,
}

pub(super) fn mount(
    router: ApiRouter,
    state: Arc<RoutesState>,
    workers: Arc<Semaphore>,
) -> ApiRouter {
    let mut revision_key = [0; 32];
    let revision_key = getrandom::fill(&mut revision_key)
        .ok()
        .map(|()| revision_key);
    let reader = state.clone();
    let read_workers = workers.clone();
    router
        .modeled_route(
            Method::GET,
            PATH,
            "Read the saved and loaded access policy of a single-root FTP local account",
            RouteModels::default()
                .response::<AccessView>()
                .response_header("cache-control", "Account policy metadata is not cached")
                .error_response(StatusCode::NOT_FOUND, "FTP local account not found")
                .error_response(
                    StatusCode::CONFLICT,
                    "FTP account does not have one local root",
                ),
            move |Path(name): Path<String>| access(reader, read_workers, revision_key, name, None),
        )
        .modeled_upload_route(
            Method::PUT,
            PATH,
            "Conditionally stage a single-root FTP local account access policy",
            1024,
            RouteModels::default()
                .request::<AccessUpdate>()
                .response::<AccessReceipt>()
                .response_header(
                    "x-ferrumgate-activation",
                    "Changed policy applies on restart",
                )
                .error_response(StatusCode::NOT_FOUND, "FTP local account not found")
                .error_response(
                    StatusCode::CONFLICT,
                    "FTP account does not have one local root",
                )
                .error_response(
                    StatusCode::PRECONDITION_FAILED,
                    "Saved FTP configuration changed",
                ),
            move |Path(name): Path<String>, ApiJson(update): ApiJson<AccessUpdate>| {
                access(state, workers, revision_key, name, Some(update))
            },
        )
}

async fn access(
    state: Arc<RoutesState>,
    workers: Arc<Semaphore>,
    revision_key: Option<[u8; 32]>,
    name: String,
    update: Option<AccessUpdate>,
) -> Result<Response, ApiError> {
    let key = revision_key.ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "FTP account policy is unavailable",
        )
    })?;
    let permit = workers.try_acquire_owned().map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "FTP configuration workers are busy",
        )
    })?;
    let name = name.to_lowercase();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let failed = || {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "FTP account policy operation failed",
            )
        };
        let raw = state
            .store
            .load_raw(CONFIG_NAME)
            .map_err(|_| failed())?
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "FTP configuration is missing"))?;
        let mut config: Settings = serde_json::from_slice(&raw).map_err(|_| failed())?;
        let mut matches = config
            .users
            .iter()
            .enumerate()
            .filter(|(_, user)| user.name.to_lowercase() == name);
        let (index, user) = matches
            .next()
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "FTP local account not found"))?;
        if matches.next().is_some() || !user.mounts.is_empty() || user.root.is_empty() {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "FTP account policy requires an unambiguous single-root local account",
            ));
        }
        let revision = preview_mac(DOMAIN, &key, Some(&raw), false, std::slice::from_ref(&name));
        let Some(update) = update else {
            let loaded_read_only = state
                .settings
                .blocking_read()
                .users
                .iter()
                .find(|account| {
                    account.name.to_lowercase() == name
                        && account.mounts.is_empty()
                        && !account.root.is_empty()
                })
                .map(|account| account.read_only);
            return Ok((
                [(header::CACHE_CONTROL, "no-store")],
                Json(AccessView {
                    saved_read_only: user.read_only,
                    loaded_read_only,
                    revision: BASE64URL_NOPAD.encode(&revision.finalize().into_bytes()),
                }),
            )
                .into_response());
        };

        let mut tag = [0; 32];
        if update.revision.len() != 43
            || BASE64URL_NOPAD
                .decode_mut(update.revision.as_bytes(), &mut tag)
                .is_err()
        {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid FTP account policy revision",
            ));
        }
        let stale = || {
            ApiError::new(
                StatusCode::PRECONDITION_FAILED,
                "FTP configuration changed; read it and retry",
            )
        };
        revision.verify_slice(&tag).map_err(|_| stale())?;
        let mut headers = HeaderMap::new();
        if user.read_only != update.read_only {
            config.users[index].read_only = update.read_only;
            validate_candidate(&state, &config)?;
            drop(config);
            // Preserve omitted defaults and existing credential fields in the saved draft.
            let mut document: Value = serde_json::from_slice(&raw).map_err(|_| failed())?;
            document["users"][index]["readOnly"] = Value::Bool(update.read_only);
            let saved = state
                .store
                .save_if_unchanged(CONFIG_NAME, Some(&raw), &document)
                .map_err(|_| failed())?
                .ok_or_else(stale)?;
            if saved.changed {
                headers.insert(
                    "x-ferrumgate-activation",
                    HeaderValue::from_static("restart"),
                );
            }
        }
        Ok((
            headers,
            Json(AccessReceipt {
                read_only: update.read_only,
            }),
        )
            .into_response())
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "FTP account policy operation failed",
        )
    })?
}
