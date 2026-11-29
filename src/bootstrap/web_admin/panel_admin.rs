use std::sync::Arc;

use axum::{
    Json,
    extract::Path,
    http::{Method, StatusCode},
};
use fg_admin::{ApiError, ApiJson, ApiRouter};
use fg_gateway::web::{
    FileConfig,
    panel::{BUILTIN_ICONS, is_valid_key},
    routes::{Change, Enable, Failure},
};
use serde::Serialize;
use serde_json::{Value, json};

use super::{WebAdmin, change_config, read_config};

const PANELS: &str = "/api/webservice/panels";

/// Inventory deliberately contains only panel metadata. In particular, a
/// reader must not get LAN destinations, hidden links or auth-only links.
#[derive(Serialize)]
struct Summary {
    key: String,
    name: String,
    group: String,
    enable: bool,
}

pub(super) fn mount(router: ApiRouter, state: Arc<WebAdmin>) -> ApiRouter {
    let list = state.clone();
    router
        .route(
            Method::GET,
            PANELS,
            "List navigation panel metadata",
            move || async move {
                let file = read_config(list).await?;
                let panels = file
                    .panels
                    .into_iter()
                    .map(|panel| Summary {
                        key: panel.key,
                        name: panel.name,
                        group: panel.group,
                        enable: panel.enable,
                    })
                    .collect::<Vec<_>>();
                Ok::<_, ApiError>(Json(panels))
            },
        )
        .route(
            Method::GET,
            "/api/webservice/panels/icons",
            "List built-in navigation panel icons",
            || async { Json(BUILTIN_ICONS) },
        )
        .route(
            Method::PUT,
            "/api/webservice/panels/{key}/enable",
            "Enable or disable a navigation panel",
            move |Path(key): Path<String>, ApiJson(Enable { enable }): ApiJson<Enable>| {
                change_config(state, move |file| set_enabled(file, &key, enable))
            },
        )
}

fn set_enabled(file: &mut FileConfig, key: &str, enable: bool) -> Change<Json<Value>> {
    if !is_valid_key(key) {
        return Err(Failure::Api(StatusCode::BAD_REQUEST, "invalid panel key"));
    }
    let panel = file
        .panels
        .iter_mut()
        .find(|panel| panel.key == key)
        .ok_or(Failure::Api(StatusCode::NOT_FOUND, "panel not found"))?;
    let changed = panel.enable != enable;
    panel.enable = enable;
    Ok((Json(json!({"ok": true})), changed))
}
