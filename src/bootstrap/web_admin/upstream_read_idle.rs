use std::sync::Arc;

use axum::{
    Json,
    extract::Path,
    http::{Method, StatusCode},
    response::Response,
};
use data_encoding::BASE64URL_NOPAD;
use fg_admin::{ApiJson, ApiRouter, RouteModels};
use fg_gateway::web::routes::Failure;
use hmac::Mac;
use serde::{Deserialize, Serialize};

use super::{
    ConfigChange, WebAdmin, edit_config_with_snapshot, preview_mac,
    upstream_ca::{enabled_proxy_site, read_proxy_setting},
};

const PATH: &str = "/api/webservice/listeners/{listener}/sites/{site}/upstream-read-idle";
const DOMAIN: &[u8] = b"ferrumgate:web-site-upstream-read-idle:v1\0";
const INELIGIBLE: &str = "upstream idle timeout edits require an enabled proxy site";
const MAX_SECONDS: u32 = 3_600;

#[derive(Serialize, schemars::JsonSchema)]
struct Saved {
    seconds: u32,
    revision: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Update {
    /// Upstream response body idle timeout in seconds. Zero disables it.
    #[schemars(range(max = MAX_SECONDS))]
    seconds: u32,
    revision: String,
}

#[derive(Serialize, schemars::JsonSchema)]
struct Receipt {
    seconds: u32,
}

pub(super) fn mount(router: ApiRouter, state: Arc<WebAdmin>) -> ApiRouter {
    let reader = state.clone();
    router
        .modeled_route(
            Method::GET,
            PATH,
            "Read the saved upstream response body idle timeout and site revision",
            RouteModels::default().response::<Saved>(),
            move |Path((listener, site)): Path<(String, String)>| {
                read_proxy_setting(
                    reader,
                    [listener, site],
                    DOMAIN,
                    |config, keys, revision| {
                        let site = enabled_proxy_site(config, keys, INELIGIBLE)?;
                        Ok(Saved {
                            seconds: site.upstream_idle_read_secs.unwrap_or_default(),
                            revision,
                        })
                    },
                )
            },
        )
        .modeled_upload_route(
            Method::PUT,
            PATH,
            "Conditionally save the upstream response body idle timeout of a proxy site",
            1024,
            RouteModels::default()
                .request::<Update>()
                .response::<Receipt>()
                .error_response(StatusCode::CONFLICT, "Site or configuration changed"),
            move |Path((listener, site)): Path<(String, String)>,
                  ApiJson(update): ApiJson<Update>| {
                update_idle(state, [listener, site], update)
            },
        )
}

async fn update_idle(state: Arc<WebAdmin>, keys: [String; 2], update: Update) -> Response {
    let key = state.preview_key;
    edit_config_with_snapshot(state, None, move |config, raw| {
        let key = key.ok_or(Failure::Api(
            StatusCode::SERVICE_UNAVAILABLE,
            "upstream idle timeout edits unavailable",
        ))?;
        let mut tag = [0; 32];
        if update.seconds > MAX_SECONDS
            || update.revision.len() != 43
            || BASE64URL_NOPAD
                .decode_mut(update.revision.as_bytes(), &mut tag)
                .is_err()
        {
            return Err(Failure::Api(
                StatusCode::BAD_REQUEST,
                "invalid upstream idle timeout or revision",
            ));
        }
        let site = enabled_proxy_site(config, &keys, INELIGIBLE)?;
        if preview_mac(DOMAIN, &key, raw, false, &keys)
            .verify_slice(&tag)
            .is_err()
        {
            return Err(Failure::Api(
                StatusCode::CONFLICT,
                "Web site configuration changed; read it and retry",
            ));
        }
        let changed = if site.upstream_idle_read_secs.unwrap_or_default() != update.seconds {
            site.upstream_idle_read_secs = (update.seconds != 0).then_some(update.seconds);
            ConfigChange::Runtime
        } else {
            ConfigChange::Unchanged
        };
        Ok((
            Json(Receipt {
                seconds: update.seconds,
            }),
            changed,
        ))
    })
    .await
}
