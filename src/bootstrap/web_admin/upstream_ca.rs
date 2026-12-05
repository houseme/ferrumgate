use std::sync::Arc;

use axum::{
    Json,
    extract::Path,
    http::{Method, StatusCode, Uri},
    response::Response,
};
use data_encoding::BASE64URL_NOPAD;
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels};
use fg_gateway::web::{FileConfig, routes::Failure};
use hmac::Mac;
use serde::{Deserialize, Serialize};

use super::{
    CONFIG, ConfigChange, WebAdmin, busy, edit_config_with_snapshot, internal, preview_mac,
};

const PATH: &str = "/api/webservice/listeners/{listener}/sites/{site}/upstream-ca";
const DOMAIN: &[u8] = b"ferrumgate:web-site-upstream-ca:v1\0";

#[derive(Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
struct SavedCa {
    ca_file: String,
    revision: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Update {
    ca_file: String,
    revision: String,
}

#[derive(Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
struct Receipt {
    ca_file: String,
}

pub(super) fn mount(router: ApiRouter, state: Arc<WebAdmin>) -> ApiRouter {
    let reader = state.clone();
    router
        .modeled_route(
            Method::GET,
            PATH,
            "Read the saved CA filename and revision of an enabled HTTPS proxy site",
            RouteModels::default().response::<SavedCa>(),
            move |Path((listener, site)): Path<(String, String)>| read(reader, [listener, site]),
        )
        .modeled_upload_route(
            Method::PUT,
            PATH,
            "Conditionally save only the CA filename of an enabled HTTPS proxy site",
            1024,
            RouteModels::default()
                .request::<Update>()
                .response::<Receipt>()
                .error_response(StatusCode::CONFLICT, "Site or configuration changed"),
            move |Path((listener, site)): Path<(String, String)>,
                  ApiJson(update): ApiJson<Update>| {
                update_ca(state, [listener, site], update)
            },
        )
}

async fn read(state: Arc<WebAdmin>, keys: [String; 2]) -> Result<Json<SavedCa>, ApiError> {
    read_proxy_setting(state, keys, DOMAIN, |config, keys, revision| {
        Ok(SavedCa {
            ca_file: eligible_site(config, keys)?
                .upstream_ca_file
                .trim()
                .to_owned(),
            revision,
        })
    })
    .await
}

pub(super) async fn read_proxy_setting<T: Send + 'static>(
    state: Arc<WebAdmin>,
    keys: [String; 2],
    domain: &'static [u8],
    read: impl FnOnce(&mut FileConfig, &[String; 2], Option<String>) -> Result<T, Failure>
    + Send
    + 'static,
) -> Result<Json<T>, ApiError> {
    let permit = state
        .workers
        .clone()
        .try_acquire_owned()
        .map_err(|_| busy())?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let raw = state.store.load_raw(CONFIG).map_err(|_| internal())?;
        let mut config = raw
            .as_deref()
            .map(serde_json::from_slice::<FileConfig>)
            .transpose()
            .map_err(|_| internal())?
            .unwrap_or_default();
        let revision = state.preview_key.map(|key| {
            BASE64URL_NOPAD.encode(
                &preview_mac(domain, &key, raw.as_deref(), false, &keys)
                    .finalize()
                    .into_bytes(),
            )
        });
        read(&mut config, &keys, revision)
            .map(Json)
            .map_err(|failure| match failure {
                Failure::Api(status, reason) => ApiError::new(status, reason),
                Failure::Problems(_) => internal(),
            })
    })
    .await
    .map_err(|_| internal())?
}

async fn update_ca(state: Arc<WebAdmin>, keys: [String; 2], update: Update) -> Response {
    let key = state.preview_key;
    edit_config_with_snapshot(state, None, move |config, raw| {
        let key = key.ok_or(Failure::Api(
            StatusCode::SERVICE_UNAVAILABLE,
            "upstream CA edits unavailable",
        ))?;
        let mut tag = [0; 32];
        if update.revision.len() != 43
            || BASE64URL_NOPAD
                .decode_mut(update.revision.as_bytes(), &mut tag)
                .is_err()
            || !valid_file(&update.ca_file)
        {
            return Err(Failure::Api(
                StatusCode::BAD_REQUEST,
                "invalid upstream CA filename or revision",
            ));
        }
        let site = eligible_site(config, &keys)?;
        if preview_mac(DOMAIN, &key, raw, false, &keys)
            .verify_slice(&tag)
            .is_err()
        {
            return Err(Failure::Api(
                StatusCode::CONFLICT,
                "Web site configuration changed; read it and retry",
            ));
        }
        let changed = site.upstream_ca_file.trim() != update.ca_file;
        if changed {
            site.upstream_ca_file.clone_from(&update.ca_file);
        }
        Ok((
            Json(Receipt {
                ca_file: update.ca_file,
            }),
            if changed {
                ConfigChange::Runtime
            } else {
                ConfigChange::Unchanged
            },
        ))
    })
    .await
}

pub(super) fn enabled_proxy_site<'a>(
    config: &'a mut FileConfig,
    [listener, site]: &[String; 2],
    ineligible: &'static str,
) -> Result<&'a mut fg_gateway::web::Site, Failure> {
    if [listener, site].into_iter().any(|key| {
        !(1..=64).contains(&key.len())
            || key == "batch-delete"
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    }) {
        return Err(Failure::Api(
            StatusCode::BAD_REQUEST,
            "invalid Web listener or site key",
        ));
    }
    let mut matches = config
        .listeners
        .iter_mut()
        .filter(|entry| entry.key == *listener);
    let found = matches.next().ok_or(Failure::Api(
        StatusCode::NOT_FOUND,
        "Web listener does not exist",
    ))?;
    if matches.next().is_some() {
        return Err(Failure::Api(
            StatusCode::CONFLICT,
            "ambiguous Web listener key",
        ));
    }
    let mut matches = found.sites.iter_mut().filter(|entry| entry.key == *site);
    let site = matches.next().ok_or(Failure::Api(
        StatusCode::NOT_FOUND,
        "Web site does not exist",
    ))?;
    if matches.next().is_some() {
        return Err(Failure::Api(StatusCode::CONFLICT, "ambiguous Web site key"));
    }
    if !config.settings.enable || !found.enable || !site.enable || site.site_type.trim() != "proxy"
    {
        return Err(Failure::Api(StatusCode::CONFLICT, ineligible));
    }
    Ok(site)
}

fn eligible_site<'a>(
    config: &'a mut FileConfig,
    keys: &[String; 2],
) -> Result<&'a mut fg_gateway::web::Site, Failure> {
    const INELIGIBLE: &str = "upstream CA edits require an enabled, verified HTTPS proxy";
    let site = enabled_proxy_site(config, keys, INELIGIBLE)?;
    if site.upstream_h2c
        || site.insecure_skip_verify
        || site.upstream_sni_from_host
        || site.targets.is_empty()
        || !valid_file(site.upstream_ca_file.trim())
        || !site
            .targets
            .iter()
            .chain(site.locations.iter().flat_map(|location| &location.targets))
            .all(|target| {
                target
                    .split_whitespace()
                    .next()
                    .and_then(|value| value.parse::<Uri>().ok())
                    .is_some_and(|uri| uri.scheme_str() == Some("https"))
            })
    {
        return Err(Failure::Api(StatusCode::CONFLICT, INELIGIBLE));
    }
    Ok(site)
}

fn valid_file(file: &str) -> bool {
    file.is_empty()
        || file.strip_suffix(".pem").is_some_and(|name| {
            (1..=60).contains(&name.len())
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
}
