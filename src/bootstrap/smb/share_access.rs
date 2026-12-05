use std::{path::Path as FsPath, sync::Arc};

use axum::{
    Json,
    extract::Path,
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
};
use data_encoding::BASE64URL_NOPAD;
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels};
use fg_smb::{CONFIG_NAME, RoutesState, Settings, validate};
use hmac::Mac;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Semaphore;

use super::{super::listener_preflight::preview_mac, with_settings};

const PATH: &str = "/api/smb/users/{name}/shares/{share}/access";
const DOMAIN: &[u8] = b"ferrumgate:smb-share-access:v1\0";

#[derive(Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
struct AccessView {
    saved_read_only: bool,
    /// Policy for the same share path in the loaded settings, when present.
    loaded_read_only: Option<bool>,
    revision: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AccessUpdate {
    /// Must be true to strengthen the share policy.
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
    let mut key = [0; 32];
    let key = getrandom::fill(&mut key).ok().map(|()| key);
    let reader = state.clone();
    let read_workers = workers.clone();
    router
        .modeled_route(
            Method::GET,
            PATH,
            "Read the saved and loaded access policy for a local SMB share",
            RouteModels::default()
                .response::<AccessView>()
                .response_header("cache-control", "Share policy metadata is not cached")
                .error_response(StatusCode::NOT_FOUND, "SMB local share not found")
                .error_response(StatusCode::CONFLICT, "SMB local share is ambiguous"),
            move |Path((owner, name)): Path<(String, String)>| async move {
                let revision_key = revision_key(key)?;
                let keys = share_keys(owner, name)?;
                let view = with_settings(reader, read_workers, move |state, raw, config| {
                    let saved = find_share(&config, &keys)?;
                    let loaded = state.runtime.snapshot();
                    let loaded_read_only = find_share(&loaded, &keys)
                        .ok()
                        .filter(|loaded| loaded.root == saved.root)
                        .map(|loaded| loaded.read_only);
                    Ok(AccessView {
                        saved_read_only: saved.read_only,
                        loaded_read_only,
                        revision: BASE64URL_NOPAD.encode(
                            &preview_mac(DOMAIN, &revision_key, Some(raw), true, &keys)
                                .finalize()
                                .into_bytes(),
                        ),
                    })
                })
                .await?;
                Ok::<_, ApiError>(([(header::CACHE_CONTROL, "no-store")], view))
            },
        )
        .modeled_upload_route(
            Method::PUT,
            PATH,
            "Conditionally stage read-only access for a local SMB share",
            1024,
            RouteModels::default()
                .request::<AccessUpdate>()
                .response::<AccessReceipt>()
                .response_header(
                    "x-ferrumgate-activation",
                    "Changed share policy applies after restarting the gateway",
                )
                .error_response(StatusCode::NOT_FOUND, "SMB local share not found")
                .error_response(StatusCode::CONFLICT, "SMB local share is ambiguous")
                .error_response(
                    StatusCode::PRECONDITION_FAILED,
                    "Saved SMB configuration changed",
                ),
            move |Path((owner, name)): Path<(String, String)>,
                  ApiJson(update): ApiJson<AccessUpdate>| async move {
                let revision_key = revision_key(key)?;
                let keys = share_keys(owner, name)?;
                let mut tag = [0; 32];
                if !update.read_only
                    || update.revision.len() != 43
                    || BASE64URL_NOPAD
                        .decode_mut(update.revision.as_bytes(), &mut tag)
                        .is_err()
                {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "SMB share policy requires readOnly=true and a valid revision",
                    ));
                }
                let Json(changed) = with_settings(state, workers, move |state, raw, config| {
                    stage_read_only(state, raw, config, &keys, &revision_key, &tag)
                })
                .await?;
                let mut headers = HeaderMap::new();
                if changed {
                    headers.insert(
                        "x-ferrumgate-activation",
                        HeaderValue::from_static("restart"),
                    );
                }
                Ok::<_, ApiError>((headers, Json(AccessReceipt { read_only: true })))
            },
        )
}

fn revision_key(key: Option<[u8; 32]>) -> Result<[u8; 32], ApiError> {
    key.ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "SMB share policy is unavailable",
        )
    })
}

fn share_keys(owner: String, name: String) -> Result<[String; 2], ApiError> {
    if !validate::valid_name(&owner) || !validate::valid_name(&name) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid SMB account or share name",
        ));
    }
    Ok([owner.to_lowercase(), name.to_lowercase()])
}

struct Share<'a> {
    owner_index: usize,
    mount_index: Option<usize>,
    root: &'a FsPath,
    read_only: bool,
}

fn find_share<'a>(
    config: &'a Settings,
    [owner, share]: &[String; 2],
) -> Result<Share<'a>, ApiError> {
    let missing = || ApiError::new(StatusCode::NOT_FOUND, "SMB local share not found");
    let ambiguous = || ApiError::new(StatusCode::CONFLICT, "SMB local share is ambiguous");
    let mut owners = config
        .users
        .iter()
        .enumerate()
        .filter(|(_, user)| user.name.to_lowercase() == *owner);
    let (owner_index, user) = owners.next().ok_or_else(missing)?;
    if owners.next().is_some() {
        return Err(ambiguous());
    }
    if user.mounts.is_empty() {
        if owner != share || user.root.is_empty() {
            return Err(missing());
        }
        return Ok(Share {
            owner_index,
            mount_index: None,
            root: FsPath::new(&user.root),
            read_only: user.read_only,
        });
    }
    let mut mounts = user
        .mounts
        .iter()
        .enumerate()
        .filter(|(_, mount)| mount.name.to_lowercase() == *share);
    let (index, mount) = mounts.next().ok_or_else(missing)?;
    if mounts.next().is_some() {
        return Err(ambiguous());
    }
    Ok(Share {
        owner_index,
        mount_index: Some(index),
        root: &mount.path,
        read_only: mount.read_only,
    })
}

fn stage_read_only(
    state: &RoutesState,
    raw: &[u8],
    mut config: Settings,
    keys: &[String; 2],
    revision_key: &[u8; 32],
    tag: &[u8; 32],
) -> Result<bool, ApiError> {
    let stale = || {
        ApiError::new(
            StatusCode::PRECONDITION_FAILED,
            "SMB configuration changed; read it and retry",
        )
    };
    preview_mac(DOMAIN, revision_key, Some(raw), true, keys)
        .verify_slice(tag)
        .map_err(|_| stale())?;
    let Share {
        owner_index,
        mount_index,
        read_only,
        ..
    } = find_share(&config, keys)?;
    if read_only {
        return Ok(false);
    }
    let failed = || {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not save SMB share policy",
        )
    };
    // Project the policy onto the original document so defaults and credentials are preserved.
    let mut document: Value = serde_json::from_slice(raw).map_err(|_| failed())?;
    if let Some(index) = mount_index {
        config.users[owner_index].mounts[index].read_only = true;
        document["users"][owner_index]["mounts"][index]["readOnly"] = Value::Bool(true);
    } else {
        config.users[owner_index].read_only = true;
        document["users"][owner_index]["readOnly"] = Value::Bool(true);
    }
    let shared = state.shared_users.snapshot();
    if !validate::validate_settings(&config, &shared.users, false).is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid staged SMB settings",
        ));
    }
    let saved = state
        .store
        .save_if_unchanged(CONFIG_NAME, Some(raw), &document)
        .map_err(|_| failed())?
        .ok_or_else(stale)?;
    Ok(saved.changed)
}
