use std::{borrow::Cow, sync::Arc};

use axum::{
    Json,
    extract::Path,
    http::{Method, StatusCode},
    response::Response,
};
use data_encoding::BASE64URL_NOPAD;
use fg_admin::{ApiJson, ApiRouter, RouteModels};
use fg_gateway::web::{
    Site,
    routes::Failure,
    upstream::{MAX_BACKENDS, Policy, Target, display_url, parse_target},
};
use hmac::Mac;
use serde::{Deserialize, Serialize};

use super::{
    ConfigChange, WebAdmin, edit_config_with_snapshot, preview_mac,
    upstream_ca::{enabled_proxy_site, read_proxy_setting},
};

const PATH: &str = "/api/webservice/listeners/{listener}/sites/{site}/upstream-balancing";
const DOMAIN: &[u8] = b"ferrumgate:web-site-upstream-balancing:v1\0";
const INELIGIBLE: &str = "upstream balancing requires an enabled proxy site";

#[derive(Serialize, schemars::JsonSchema)]
struct Saved {
    policy: &'static str,
    backends: Vec<BackendView>,
    revision: Option<String>,
}

#[derive(Serialize, schemars::JsonSchema)]
struct BackendView {
    address: String,
    weight: u32,
    backup: bool,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct BackendPolicy {
    #[schemars(range(min = 1, max = 100))]
    weight: u32,
    backup: bool,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Update {
    #[schemars(regex(pattern = "^(round_robin|random|ip_hash|least_conn)$"))]
    policy: String,
    /// Policies in the exact backend order returned by the preceding read.
    #[schemars(length(min = 1, max = MAX_BACKENDS))]
    backends: Vec<BackendPolicy>,
    revision: String,
}

#[derive(Serialize, schemars::JsonSchema)]
struct Receipt {
    changed: bool,
}

pub(super) fn mount(router: ApiRouter, state: Arc<WebAdmin>) -> ApiRouter {
    let reader = state.clone();
    router
        .modeled_route(
            Method::GET,
            PATH,
            "Read saved balancing policy and redacted proxy backend rows",
            RouteModels::default().response::<Saved>(),
            move |Path((listener, site)): Path<(String, String)>| {
                read_proxy_setting(
                    reader,
                    [listener, site],
                    DOMAIN,
                    |config, keys, revision| {
                        let site = enabled_proxy_site(config, keys, INELIGIBLE)?;
                        let policy = saved_policy(site)?;
                        let backends = saved_targets(site)?
                            .map(|target| {
                                target.map(|target| BackendView {
                                    address: display_url(&target),
                                    weight: target.weight,
                                    backup: target.backup,
                                })
                            })
                            .collect::<Result<_, _>>()?;
                        Ok(Saved {
                            policy: policy.as_str(),
                            backends,
                            revision,
                        })
                    },
                )
            },
        )
        .modeled_upload_route(
            Method::PUT,
            PATH,
            "Conditionally save the balancing policy of existing proxy backends",
            4096,
            RouteModels::default()
                .request::<Update>()
                .response::<Receipt>()
                .error_response(
                    StatusCode::BAD_REQUEST,
                    "Invalid balancing settings or backend count",
                )
                .error_response(StatusCode::CONFLICT, "Site or configuration changed"),
            move |Path((listener, site)): Path<(String, String)>,
                  ApiJson(update): ApiJson<Update>| {
                save(state, [listener, site], update)
            },
        )
}

fn saved_policy(site: &Site) -> Result<Policy, Failure> {
    Policy::parse(&site.lb_policy).ok_or(Failure::Api(
        StatusCode::CONFLICT,
        "saved proxy balancing policy is invalid",
    ))
}

fn saved_targets(
    site: &Site,
) -> Result<impl Iterator<Item = Result<Target, Failure>> + '_, Failure> {
    if !(1..=MAX_BACKENDS).contains(&site.targets.len()) {
        return Err(Failure::Api(
            StatusCode::CONFLICT,
            "saved proxy backend count is outside the supported range",
        ));
    }
    Ok(site.targets.iter().map(|line| {
        // Match the gateway's compatibility rule for legacy bare host:port lines.
        let line = line.trim();
        let normalized =
            if line.is_empty() || line.contains("://") || line.contains(char::is_whitespace) {
                Cow::Borrowed(line)
            } else {
                Cow::Owned(format!("http://{line}"))
            };
        parse_target(&normalized)
            .map_err(|_| Failure::Api(StatusCode::CONFLICT, "saved proxy backend is invalid"))
    }))
}

async fn save(state: Arc<WebAdmin>, keys: [String; 2], update: Update) -> Response {
    let key = state.preview_key;
    edit_config_with_snapshot(state, None, move |config, raw| {
        let key = key.ok_or(Failure::Api(
            StatusCode::SERVICE_UNAVAILABLE,
            "upstream balancing edits unavailable",
        ))?;
        let mut tag = [0; 32];
        let invalid = Failure::Api(
            StatusCode::BAD_REQUEST,
            "invalid upstream balancing settings or revision",
        );
        let Some(policy) =
            Policy::parse(&update.policy).filter(|policy| policy.as_str() == update.policy)
        else {
            return Err(invalid);
        };
        if update.revision.len() != 43
            || BASE64URL_NOPAD
                .decode_mut(update.revision.as_bytes(), &mut tag)
                .is_err()
            || !(1..=MAX_BACKENDS).contains(&update.backends.len())
            || !update.backends.iter().any(|backend| !backend.backup)
            || update
                .backends
                .iter()
                .any(|backend| !(1..=100).contains(&backend.weight))
        {
            return Err(invalid);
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
        if site.targets.len() != update.backends.len() {
            return Err(Failure::Api(
                StatusCode::BAD_REQUEST,
                "balancing updates must cover the existing backends in order",
            ));
        }
        let policy_changed = saved_policy(site)? != policy;
        let mut changed = policy_changed;
        let targets = saved_targets(site)?.collect::<Result<Vec<_>, _>>()?;
        for ((line, original), update) in site.targets.iter_mut().zip(targets).zip(update.backends)
        {
            if original.weight != update.weight || original.backup != update.backup {
                // Reuse the original address token so credentials and explicit port
                // spelling survive. The parsed origin adds a scheme for legacy addresses.
                let address = line
                    .split_whitespace()
                    .next()
                    .expect("parsed backend address");
                let mut rewritten = if address.contains("://") {
                    address.to_owned()
                } else {
                    format!("http://{address}")
                };
                if update.weight != 1 {
                    rewritten.push_str(&format!(" weight={}", update.weight));
                }
                if update.backup {
                    rewritten.push_str(" backup");
                }
                *line = rewritten;
                changed = true;
            }
        }
        if policy_changed {
            site.lb_policy = policy.as_str().into();
        }
        let change = if changed {
            ConfigChange::Runtime
        } else {
            ConfigChange::Unchanged
        };
        Ok((Json(Receipt { changed }), change))
    })
    .await
}
