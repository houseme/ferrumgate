use std::sync::Arc;

use axum::{
    Json,
    extract::Path,
    http::{Method, StatusCode},
    response::Response,
};
use data_encoding::BASE64URL_NOPAD;
use fg_admin::{ApiJson, ApiRouter, RouteModels};
use fg_gateway::web::{Site, routes::Failure};
use hmac::Mac;
use serde::{Deserialize, Serialize};

use super::{
    ConfigChange, WebAdmin, edit_config_with_snapshot, preview_mac,
    upstream_ca::{enabled_proxy_site, read_proxy_setting},
};

const READ_IDLE_PATH: &str = "/api/webservice/listeners/{listener}/sites/{site}/upstream-read-idle";
const RESPONSE_HEADERS_PATH: &str =
    "/api/webservice/listeners/{listener}/sites/{site}/upstream-response-headers";
const MAX_READ_IDLE_SECONDS: u32 = 3_600;
const MAX_RESPONSE_HEADER_SECONDS: u32 = 86_400;

#[derive(Clone, Copy)]
enum Timeout {
    ReadIdle,
    ResponseHeaders,
}

impl Timeout {
    fn domain(self) -> &'static [u8] {
        match self {
            Self::ReadIdle => b"ferrumgate:web-site-upstream-read-idle:v1\0",
            Self::ResponseHeaders => b"ferrumgate:web-site-upstream-response-headers:v1\0",
        }
    }

    fn max_seconds(self) -> u32 {
        match self {
            Self::ReadIdle => MAX_READ_IDLE_SECONDS,
            Self::ResponseHeaders => MAX_RESPONSE_HEADER_SECONDS,
        }
    }

    fn ineligible(self) -> &'static str {
        match self {
            Self::ReadIdle => "upstream idle timeout edits require an enabled proxy site",
            Self::ResponseHeaders => {
                "upstream response header timeout edits require an enabled proxy site"
            }
        }
    }

    fn seconds(self, site: &Site) -> u32 {
        match self {
            Self::ReadIdle => site.upstream_idle_read_secs.unwrap_or_default(),
            Self::ResponseHeaders => site.timeouts_response_secs,
        }
    }

    fn set_seconds(self, site: &mut Site, seconds: u32) {
        match self {
            Self::ReadIdle => site.upstream_idle_read_secs = (seconds != 0).then_some(seconds),
            Self::ResponseHeaders => site.timeouts_response_secs = seconds,
        }
    }
}

#[derive(Serialize, schemars::JsonSchema)]
struct Saved {
    seconds: u32,
    revision: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Update {
    /// Upstream response body idle timeout in seconds. Zero disables it.
    #[schemars(range(max = MAX_READ_IDLE_SECONDS))]
    seconds: u32,
    revision: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct UpdateResponseHeaders {
    /// Upstream response header timeout in seconds. Zero inherits the gateway default.
    #[schemars(range(max = MAX_RESPONSE_HEADER_SECONDS))]
    seconds: u32,
    revision: String,
}

#[derive(Serialize, schemars::JsonSchema)]
struct Receipt {
    seconds: u32,
}

pub(super) fn mount(router: ApiRouter, state: Arc<WebAdmin>) -> ApiRouter {
    let reader = state.clone();
    let header_reader = state.clone();
    let header_writer = state.clone();
    router
        .modeled_route(
            Method::GET,
            READ_IDLE_PATH,
            "Read the saved upstream response body idle timeout and site revision",
            RouteModels::default().response::<Saved>(),
            move |Path((listener, site)): Path<(String, String)>| async move {
                read_timeout(reader, [listener, site], Timeout::ReadIdle).await
            },
        )
        .modeled_upload_route(
            Method::PUT,
            READ_IDLE_PATH,
            "Conditionally save the upstream response body idle timeout of a proxy site",
            1024,
            RouteModels::default()
                .request::<Update>()
                .response::<Receipt>()
                .error_response(StatusCode::CONFLICT, "Site or configuration changed"),
            move |Path((listener, site)): Path<(String, String)>,
                  ApiJson(update): ApiJson<Update>| {
                update_timeout(
                    state,
                    [listener, site],
                    Timeout::ReadIdle,
                    update.seconds,
                    update.revision,
                )
            },
        )
        .modeled_route(
            Method::GET,
            RESPONSE_HEADERS_PATH,
            "Read the saved upstream response header timeout and site revision",
            RouteModels::default().response::<Saved>(),
            move |Path((listener, site)): Path<(String, String)>| async move {
                read_timeout(header_reader, [listener, site], Timeout::ResponseHeaders).await
            },
        )
        .modeled_upload_route(
            Method::PUT,
            RESPONSE_HEADERS_PATH,
            "Conditionally save the upstream response header timeout of a proxy site",
            1024,
            RouteModels::default()
                .request::<UpdateResponseHeaders>()
                .response::<Receipt>()
                .error_response(StatusCode::CONFLICT, "Site or configuration changed"),
            move |Path((listener, site)): Path<(String, String)>,
                  ApiJson(update): ApiJson<UpdateResponseHeaders>| {
                update_timeout(
                    header_writer,
                    [listener, site],
                    Timeout::ResponseHeaders,
                    update.seconds,
                    update.revision,
                )
            },
        )
}

async fn read_timeout(
    state: Arc<WebAdmin>,
    keys: [String; 2],
    policy: Timeout,
) -> Result<Json<Saved>, fg_admin::ApiError> {
    read_proxy_setting(
        state,
        keys,
        policy.domain(),
        move |config, keys, revision| {
            let site = enabled_proxy_site(config, keys, policy.ineligible())?;
            Ok(Saved {
                seconds: policy.seconds(site),
                revision,
            })
        },
    )
    .await
}

async fn update_timeout(
    state: Arc<WebAdmin>,
    keys: [String; 2],
    policy: Timeout,
    seconds: u32,
    revision: String,
) -> Response {
    let key = state.preview_key;
    edit_config_with_snapshot(state, None, move |config, raw| {
        let key = key.ok_or(Failure::Api(
            StatusCode::SERVICE_UNAVAILABLE,
            match policy {
                Timeout::ReadIdle => "upstream idle timeout edits unavailable",
                Timeout::ResponseHeaders => "upstream response header timeout edits unavailable",
            },
        ))?;
        let mut tag = [0; 32];
        if seconds > policy.max_seconds()
            || revision.len() != 43
            || BASE64URL_NOPAD
                .decode_mut(revision.as_bytes(), &mut tag)
                .is_err()
        {
            return Err(Failure::Api(
                StatusCode::BAD_REQUEST,
                match policy {
                    Timeout::ReadIdle => "invalid upstream idle timeout or revision",
                    Timeout::ResponseHeaders => {
                        "invalid upstream response header timeout or revision"
                    }
                },
            ));
        }
        let site = enabled_proxy_site(config, &keys, policy.ineligible())?;
        if preview_mac(policy.domain(), &key, raw, false, &keys)
            .verify_slice(&tag)
            .is_err()
        {
            return Err(Failure::Api(
                StatusCode::CONFLICT,
                "Web site configuration changed; read it and retry",
            ));
        }
        let changed = if policy.seconds(site) != seconds {
            policy.set_seconds(site, seconds);
            ConfigChange::Runtime
        } else {
            ConfigChange::Unchanged
        };
        Ok((Json(Receipt { seconds }), changed))
    })
    .await
}
