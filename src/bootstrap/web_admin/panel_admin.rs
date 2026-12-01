use std::{
    collections::{HashMap, HashSet},
    fmt::Write,
    sync::Arc,
};

use axum::{
    Extension, Json,
    body::Bytes,
    extract::Path,
    http::{Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use fg_admin::{ApiError, ApiJson, ApiRouter};
use fg_auth::{Identity, Role};
use fg_gateway::web::{
    FileConfig,
    identity::Visitor,
    panel::{
        BUILTIN_ICONS, Panel, PanelLink, is_valid_key,
        limits::{
            MAX_LINKS_PER_PANEL, MAX_NAME_CHARS, MAX_PANELS, MAX_TEXT_CHARS, MAX_TITLE_CHARS,
            MAX_URL_BYTES,
        },
        normalize_panel,
        render::{RenderCtx, render_html},
        validate_panel, validate_panels, validate_safe_url,
    },
    routes::{Change, Enable, Failure, Keys},
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{ConfigChange, WebAdmin, busy, change_config, edit_config, internal, read_config};

const PANELS: &str = "/api/webservice/panels";
const APPEARANCE: &str = "/api/webservice/panels/{key}/appearance";
const APPEARANCE_REVISION_HEADER: &str = "x-ferrumgate-panel-appearance-revision";
const APPEARANCE_FIELDS: usize = 5;
const LINKS: &str = "/api/webservice/panels/{key}/links";
const LINKS_REVISION_HEADER: &str = "x-ferrumgate-panel-links-revision";
const PANEL_PREVIEW_LIMIT: u64 = 128 * 1024;
const PANEL_APPEARANCE_LIMIT: u64 = 8 * 1024;
const PANEL_COPY_LIMIT: u64 = 1024;
const PANEL_PREVIEW_POLICY: &str = "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">\n";

/// Inventory deliberately contains only panel metadata. In particular, a
/// reader must not get LAN destinations, hidden links or auth-only links.
#[derive(Serialize)]
struct Summary {
    key: String,
    name: String,
    group: String,
    enable: bool,
}

impl From<&Panel> for Summary {
    fn from(panel: &Panel) -> Self {
        Self {
            key: panel.key.clone(),
            name: panel.name.clone(),
            group: panel.group.clone(),
            enable: panel.enable,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PanelCreate {
    key: Option<String>,
    name: String,
    #[serde(default)]
    group: String,
    #[serde(default)]
    remark: String,
    #[serde(default)]
    links: Vec<PlainLink>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct PlainLink {
    name: String,
    url: String,
}

#[derive(Serialize, schemars::JsonSchema)]
struct PanelLinks {
    links: Vec<PlainLink>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct PanelLinksUpdate {
    links: Vec<PlainLink>,
    /// Optional 64-digit lowercase revision from the link read response header.
    #[serde(default, deserialize_with = "deserialize_links_revision")]
    #[schemars(with = "String", regex(pattern = "^[0-9a-f]{64}$"))]
    revision: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PanelPreview {
    name: String,
    #[serde(default)]
    links: Vec<PlainLink>,
}

#[derive(Serialize)]
struct PanelPreviewDocument {
    html: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PanelMetadata {
    name: Option<String>,
    remark: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PanelAppearance {
    title: Option<String>,
    subtitle: Option<String>,
    description: Option<String>,
    columns: Option<u8>,
    mobile_columns: Option<u8>,
    #[serde(default, deserialize_with = "deserialize_appearance_revision")]
    revision: Option<String>,
}

#[derive(Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
struct PanelAppearanceView<'a> {
    title: &'a str,
    subtitle: &'a str,
    description: &'a str,
    columns: u8,
    mobile_columns: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    plain_links_editable: Option<bool>,
}

pub(super) fn mount(router: ApiRouter, state: Arc<WebAdmin>) -> ApiRouter {
    let list = state.clone();
    let create = state.clone();
    let copy = state.clone();
    let delete = state.clone();
    let metadata = state.clone();
    let links_read = state.clone();
    let links = state.clone();
    let preview = state.clone();
    let order = state.clone();
    let appearance_read = state.clone();
    let appearance = state.clone();
    router
        .route(
            Method::GET,
            PANELS,
            "List navigation panel metadata",
            move || async move {
                let file = read_config(list).await?;
                let panels = file.panels.iter().map(Summary::from).collect::<Vec<_>>();
                Ok::<_, ApiError>(Json(panels))
            },
        )
        .route(
            Method::POST,
            PANELS,
            "Create a disabled navigation panel with plain links",
            move |ApiJson(request): ApiJson<PanelCreate>| {
                edit_config(create, move |file| create_panel(file, request))
            },
        )
        .upload_route(
            Method::POST,
            "/api/webservice/panels/{key}/copy",
            "Copy a navigation panel as a disabled draft",
            PANEL_COPY_LIMIT,
            move |Path(key): Path<String>, body: Bytes| async move {
                if let Err(error) = validate_panel_key(&key) {
                    return error.into_response();
                }
                if !body.is_empty()
                    && !matches!(
                        serde_json::from_slice::<Value>(&body),
                        Ok(Value::Object(fields)) if fields.is_empty()
                    )
                {
                    return ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "panel copy accepts an empty body or JSON object",
                    )
                    .into_response();
                }
                change_config(copy, move |file| copy_panel(file, &key)).await
            },
        )
        .route(
            Method::GET,
            "/api/webservice/panels/icons",
            "List built-in navigation panel icons",
            || async { Json(BUILTIN_ICONS) },
        )
        .upload_route(
            Method::POST,
            "/api/webservice/panels-preview",
            "Preview a navigation panel with plain links without saving",
            PANEL_PREVIEW_LIMIT,
            move |ApiJson(request): ApiJson<PanelPreview>| preview_panel(preview, request),
        )
        .route(
            Method::PUT,
            "/api/webservice/panels-order",
            "Reorder navigation panels",
            move |ApiJson(Keys { keys }): ApiJson<Keys>| {
                edit_config(order, move |file| reorder_panels(file, &keys))
            },
        )
        .route(
            Method::PUT,
            "/api/webservice/panels/{key}",
            "Update a navigation panel name or remark",
            move |Path(key): Path<String>, ApiJson(update): ApiJson<PanelMetadata>| {
                edit_config(metadata, move |file| set_metadata(file, &key, update))
            },
        )
        .route(
            Method::DELETE,
            "/api/webservice/panels/{key}",
            "Delete a disabled unreferenced navigation panel",
            move |Path(key): Path<String>| async move {
                if let Err(error) = validate_panel_key(&key) {
                    return error.into_response();
                }
                change_config(delete, move |file| delete_panel(file, &key)).await
            },
        )
        .modeled_route(
            Method::GET,
            LINKS,
            "Read plain links on a disabled navigation panel (administrator session)",
            fg_admin::RouteModels::default().response::<PanelLinks>(),
            move |Path(key): Path<String>, identity: Option<Extension<Identity>>| async move {
                if !writable_admin(identity) {
                    return ApiError::new(StatusCode::FORBIDDEN, "administrator session required")
                        .into_response();
                }
                read_plain_links(links_read, key).await
            },
        )
        .modeled_route(
            Method::PUT,
            LINKS,
            "Replace plain links on a disabled navigation panel",
            fg_admin::RouteModels::default().request::<PanelLinksUpdate>(),
            move |Path(key): Path<String>, ApiJson(update): ApiJson<PanelLinksUpdate>| {
                edit_config(links, move |file| replace_plain_links(file, &key, update))
            },
        )
        .modeled_route(
            Method::GET,
            APPEARANCE,
            "Read navigation panel appearance",
            fg_admin::RouteModels::default().response::<PanelAppearanceView<'static>>(),
            move |Path(key): Path<String>, identity: Option<Extension<Identity>>| {
                read_appearance(appearance_read, key, writable_admin(identity))
            },
        )
        .upload_route(
            Method::PUT,
            APPEARANCE,
            "Stage the appearance of a disabled navigation panel",
            PANEL_APPEARANCE_LIMIT,
            move |Path(key): Path<String>, ApiJson(update): ApiJson<PanelAppearance>| {
                change_config(appearance, move |file| set_appearance(file, &key, update))
            },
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

fn writable_admin(identity: Option<Extension<Identity>>) -> bool {
    identity.is_some_and(|Extension(identity)| {
        identity.role == Role::Admin && identity.password_issue().is_empty()
    })
}

async fn read_appearance(state: Arc<WebAdmin>, key: String, writable_admin: bool) -> Response {
    if let Err(error) = validate_panel_key(&key) {
        return error.into_response();
    }
    let file = match read_config(state).await {
        Ok(file) => file,
        Err(error) => return error.into_response(),
    };
    let panel = match panel_index(&file.panels, &key) {
        Ok(index) => &file.panels[index],
        Err(error) => return error.into_response(),
    };
    // A file changed outside the API may not have passed candidate validation.
    // Bound the projected text using the maximum UTF-8 size at each field limit.
    if panel.title.len() > 4 * MAX_TITLE_CHARS
        || panel.subtitle.len() > 4 * MAX_TEXT_CHARS
        || panel.description.len() > 4 * MAX_TEXT_CHARS
    {
        return internal().into_response();
    }
    let view = Json(PanelAppearanceView {
        title: &panel.title,
        subtitle: &panel.subtitle,
        description: &panel.description,
        columns: panel.columns,
        mobile_columns: panel.mobile_columns,
        plain_links_editable: writable_admin.then(|| plain_links_editable(panel)),
    });
    if panel.enable {
        view.into_response()
    } else {
        (
            [(APPEARANCE_REVISION_HEADER, appearance_revision(panel))],
            view,
        )
            .into_response()
    }
}

async fn read_plain_links(state: Arc<WebAdmin>, key: String) -> Response {
    if let Err(error) = validate_panel_key(&key) {
        return error.into_response();
    }
    let mut file = match read_config(state).await {
        Ok(file) => file,
        Err(error) => return error.into_response(),
    };
    let index = match panel_index(&file.panels, &key) {
        Ok(index) => index,
        Err(error) => return error.into_response(),
    };
    let panel = file.panels.swap_remove(index);
    let Some(revision) = plain_links_revision(&panel) else {
        return ApiError::new(
            StatusCode::CONFLICT,
            "panel cannot be edited as a disabled plain-link draft",
        )
        .into_response();
    };
    (
        [(LINKS_REVISION_HEADER, revision)],
        Json(PanelLinks {
            links: panel
                .links
                .into_iter()
                .map(|link| PlainLink {
                    name: link.name,
                    url: link.url,
                })
                .collect(),
        }),
    )
        .into_response()
}

async fn preview_panel(state: Arc<WebAdmin>, request: PanelPreview) -> Response {
    let Ok(permit) = state.workers.clone().try_acquire_owned() else {
        return busy().into_response();
    };
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let panel = normalize_panel(Panel {
            name: request.name,
            links: plain_links(request.links)?,
            ..Panel::default()
        });
        let problems = validate_panel(&panel);
        if !problems.is_empty() {
            return Err(Failure::Problems(problems));
        }
        let visitor = Visitor::default();
        let mut html = render_html(&RenderCtx::simple(&panel, false, false, &visitor, "en"));
        // The policy must travel with the HTML when it is inserted into srcdoc.
        let head = "<head>\n";
        let start = html.find(head).ok_or(Failure::Api(
            StatusCode::INTERNAL_SERVER_ERROR,
            "panel preview rendering failed",
        ))?;
        html.insert_str(start + head.len(), PANEL_PREVIEW_POLICY);
        Ok(Json(PanelPreviewDocument { html }))
    })
    .await
    {
        Ok(Ok(document)) => document.into_response(),
        Ok(Err(error)) => error.into(),
        Err(_) => internal().into_response(),
    }
}

fn create_panel(
    file: &mut FileConfig,
    request: PanelCreate,
) -> Result<(Json<Summary>, ConfigChange), Failure> {
    let key = if let Some(key) = request.key {
        validate_panel_key(&key)?;
        key
    } else {
        new_key(&file.panels)?
    };
    let mut panel = normalize_panel(Panel {
        key,
        name: request.name,
        group: request.group,
        remark: request.remark,
        enable: false,
        ..Panel::default()
    });
    panel.links = plain_links(request.links)?;

    let mut matches = file.panels.iter().filter(|saved| saved.key == panel.key);
    if let Some(saved) = matches.next() {
        if matches.next().is_some() || *saved != panel {
            return Err(Failure::Api(
                StatusCode::CONFLICT,
                "panel key is already in use",
            ));
        }
        let problems = validate_panel(&panel);
        if !problems.is_empty() {
            return Err(Failure::Problems(problems));
        }
        return Ok((Json(Summary::from(saved)), ConfigChange::Unchanged));
    }

    let summary = Summary::from(&panel);
    file.panels.push(panel);
    Ok((Json(summary), ConfigChange::Runtime))
}

fn copy_panel(file: &mut FileConfig, key: &str) -> Change<Json<Summary>> {
    let index = panel_index(&file.panels, key)?;
    if file.panels.len() >= MAX_PANELS {
        return Err(Failure::Api(StatusCode::CONFLICT, "panel library is full"));
    }

    const SUFFIX: &str = " (copy)";
    let source = &file.panels[index];
    let mut name: String = source
        .name
        .trim()
        .chars()
        .take(MAX_NAME_CHARS - SUFFIX.len())
        .collect();
    name.push_str(SUFFIX);
    let draft = Panel {
        key: new_key(&file.panels)?,
        name,
        enable: false,
        favicon: None,
        ..source.clone()
    };
    let summary = Summary::from(&draft);
    file.panels.insert(index + 1, draft);
    Ok((Json(summary), true))
}

fn delete_panel(file: &mut FileConfig, key: &str) -> Change<Json<Value>> {
    let index = panel_index(&file.panels, key)?;
    if file.panels[index].enable {
        return Err(Failure::Api(
            StatusCode::CONFLICT,
            "disable the panel before deleting it",
        ));
    }
    if file
        .listeners
        .iter()
        .flat_map(|listener| &listener.sites)
        .any(|site| site.panel.trim() == key)
    {
        return Err(Failure::Api(
            StatusCode::CONFLICT,
            "panel is referenced by a configured site",
        ));
    }
    file.panels.remove(index);
    Ok((Json(json!({"removed": 1})), true))
}

fn replace_plain_links(
    file: &mut FileConfig,
    key: &str,
    update: PanelLinksUpdate,
) -> Result<(Json<Summary>, ConfigChange), Failure> {
    let panel = panel_by_key_mut(file, key)?;
    if panel.enable {
        return Err(Failure::Api(
            StatusCode::CONFLICT,
            "disable the panel before replacing its links",
        ));
    }
    if let Some(expected) = update.revision {
        let current = plain_links_revision(panel).ok_or(Failure::Api(
            StatusCode::CONFLICT,
            "panel cannot be edited as a disabled plain-link draft",
        ))?;
        if expected != current {
            return Err(Failure::Api(
                StatusCode::PRECONDITION_FAILED,
                "panel links have changed; read them again",
            ));
        }
    } else if !panel.groups.is_empty() || !panel.links.iter().all(is_plain_link) {
        return Err(Failure::Api(
            StatusCode::CONFLICT,
            "panel contains links outside the plain draft format",
        ));
    }
    let links = plain_links(update.links)?;
    let summary = Json(Summary::from(&*panel));
    if panel.links == links {
        return Ok((summary, ConfigChange::Unchanged));
    }
    panel.links = links;
    Ok((summary, ConfigChange::Runtime))
}

fn is_plain_link(link: &PanelLink) -> bool {
    is_plain_link_url(&link.url)
        && *link
            == (PanelLink {
                name: link.name.clone(),
                url: link.url.clone(),
                ..PanelLink::default()
            })
}

fn plain_links_editable(panel: &Panel) -> bool {
    check_editable_plain_links(panel, |_| {})
}

fn check_editable_plain_links(panel: &Panel, mut visit: impl FnMut(&PanelLink)) -> bool {
    !panel.enable
        && panel.groups.is_empty()
        && panel.links.len() <= MAX_LINKS_PER_PANEL
        && panel.links.iter().all(|link| {
            let valid = !link.name.is_empty()
                && link.name.len() <= 4 * MAX_NAME_CHARS
                && link.name == link.name.trim()
                && link.name.chars().count() <= MAX_NAME_CHARS
                && link.url.len() <= MAX_URL_BYTES
                && link.url == link.url.trim()
                && validate_safe_url(&link.url, false).is_ok()
                && is_plain_link(link);
            if valid {
                visit(link);
            }
            valid
        })
}

fn plain_links_revision(panel: &Panel) -> Option<String> {
    let mut hash = Sha256::new();
    // Lengths frame the panel key and every name/URL in saved order.
    hash.update(b"ferrumgate/panel-plain-links/v1\0");
    hash.update((panel.links.len() as u64).to_be_bytes());
    let mut field = |value: &str| {
        hash.update((value.len() as u64).to_be_bytes());
        hash.update(value.as_bytes());
    };
    field(&panel.key);
    if !check_editable_plain_links(panel, |link| {
        field(&link.name);
        field(&link.url);
    }) {
        return None;
    }
    let mut revision = String::with_capacity(64);
    for byte in hash.finalize() {
        let _ = write!(revision, "{byte:02x}");
    }
    Some(revision)
}

fn deserialize_links_revision<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    let revision = String::deserialize(deserializer)?;
    if revision.len() != 64
        || !revision
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return Err(serde::de::Error::custom("invalid panel links revision"));
    }
    Ok(Some(revision))
}

fn set_appearance(
    file: &mut FileConfig,
    key: &str,
    update: PanelAppearance,
) -> Change<Json<Summary>> {
    let panel = panel_by_key_mut(file, key)?;
    if panel.enable {
        return Err(Failure::Api(
            StatusCode::CONFLICT,
            "disable the panel before editing its appearance",
        ));
    }
    let submitted = [
        update.title.is_some(),
        update.subtitle.is_some(),
        update.description.is_some(),
        update.columns.is_some(),
        update.mobile_columns.is_some(),
    ];
    if !submitted.contains(&true) {
        return Err(Failure::Api(
            StatusCode::BAD_REQUEST,
            "specify a panel appearance field",
        ));
    }
    if let Some(expected) = update.revision {
        let mut current = String::with_capacity(64);
        for (index, ((submitted, saved), expected)) in submitted
            .into_iter()
            .zip(appearance_values(panel))
            .zip(expected.split('.'))
            .enumerate()
        {
            if submitted {
                current.clear();
                append_appearance_field_revision(&mut current, panel, index, saved);
                if expected != current {
                    return Err(Failure::Api(
                        StatusCode::PRECONDITION_FAILED,
                        "panel appearance has changed; read it again",
                    ));
                }
            }
        }
    }

    let mut changed = false;
    for (value, field) in [
        (update.title, &mut panel.title),
        (update.subtitle, &mut panel.subtitle),
        (update.description, &mut panel.description),
    ] {
        if let Some(value) = value.as_deref().map(str::trim)
            && value != field.as_str()
        {
            field.clear();
            field.push_str(value);
            changed = true;
        }
    }
    for (value, field) in [
        (update.columns, &mut panel.columns),
        (update.mobile_columns, &mut panel.mobile_columns),
    ] {
        if let Some(value) = value
            && value != *field
        {
            *field = value;
            changed = true;
        }
    }

    Ok((Json(Summary::from(&*panel)), changed))
}

fn appearance_values(panel: &Panel) -> [&[u8]; APPEARANCE_FIELDS] {
    [
        panel.title.as_bytes(),
        panel.subtitle.as_bytes(),
        panel.description.as_bytes(),
        std::slice::from_ref(&panel.columns),
        std::slice::from_ref(&panel.mobile_columns),
    ]
}

fn appearance_revision(panel: &Panel) -> String {
    let mut revision = String::with_capacity(65 * APPEARANCE_FIELDS - 1);
    for (index, saved) in appearance_values(panel).into_iter().enumerate() {
        if index > 0 {
            revision.push('.');
        }
        append_appearance_field_revision(&mut revision, panel, index, saved);
    }
    revision
}

fn append_appearance_field_revision(
    output: &mut String,
    panel: &Panel,
    index: usize,
    saved: &[u8],
) {
    let mut hash = Sha256::new();
    hash.update(b"ferrumgate/panel-appearance-field/v1\0");
    hash.update([index as u8, u8::from(panel.enable)]);
    hash.update((panel.key.len() as u64).to_be_bytes());
    hash.update(panel.key.as_bytes());
    hash.update(saved);
    for byte in hash.finalize() {
        let _ = write!(output, "{byte:02x}");
    }
}

fn deserialize_appearance_revision<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    let revision = String::deserialize(deserializer)?;
    let valid = revision.len() == 65 * APPEARANCE_FIELDS - 1
        && revision.split('.').all(|part| {
            part.len() == 64
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        });
    if !valid {
        return Err(serde::de::Error::custom(
            "invalid panel appearance revision",
        ));
    }
    Ok(Some(revision))
}

fn plain_links(inputs: Vec<PlainLink>) -> Result<Vec<PanelLink>, Failure> {
    if inputs.len() > MAX_LINKS_PER_PANEL {
        return Err(Failure::Api(
            StatusCode::BAD_REQUEST,
            "too many panel links",
        ));
    }
    inputs
        .into_iter()
        .map(|link| {
            let url = link.url.trim();
            if !is_plain_link_url(url) {
                return Err(Failure::Api(
                    StatusCode::BAD_REQUEST,
                    "panel links require an absolute HTTP or HTTPS URL without credentials, queries or fragments",
                ));
            }
            Ok(PanelLink {
                name: link.name.trim().to_owned(),
                url: url.to_owned(),
                ..PanelLink::default()
            })
        })
        .collect()
}

fn is_plain_link_url(url: &str) -> bool {
    url.len() <= MAX_URL_BYTES
        && !url.contains(['{', '}', '#', '\\'])
        && url.parse::<Uri>().is_ok_and(|uri| {
            matches!(uri.scheme_str(), Some("http" | "https"))
                && uri.query().is_none()
                && uri.authority().is_some_and(|authority| {
                    !authority.host().is_empty() && !authority.as_str().contains(['@', '%'])
                })
        })
}

fn new_key(panels: &[Panel]) -> Result<String, Failure> {
    for _ in 0..8 {
        let mut bytes = [0; 6];
        if getrandom::fill(&mut bytes).is_err() {
            break;
        }
        let key: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        if panels.iter().all(|panel| panel.key != key) {
            return Ok(key);
        }
    }
    Err(Failure::Api(
        StatusCode::INTERNAL_SERVER_ERROR,
        "could not generate panel key",
    ))
}

fn reorder_panels(
    file: &mut FileConfig,
    keys: &[String],
) -> Result<(Json<Value>, ConfigChange), Failure> {
    let invalid = || {
        Failure::Api(
            StatusCode::BAD_REQUEST,
            "order must include every panel once",
        )
    };
    if keys.len() != file.panels.len() || keys.len() > MAX_PANELS {
        return Err(invalid());
    }
    let order: HashMap<&str, usize> = keys
        .iter()
        .enumerate()
        .map(|(index, key)| (key.as_str(), index))
        .collect();
    let mut seen = HashSet::with_capacity(file.panels.len());
    if order.len() != keys.len()
        || !file.panels.iter().all(|panel| {
            let key = panel.key.as_str();
            seen.insert(key) && order.contains_key(key)
        })
    {
        return Err(invalid());
    }
    let result = Json(json!({"ok": true}));
    if file
        .panels
        .iter()
        .zip(keys)
        .all(|(panel, key)| panel.key == *key)
    {
        return Ok((result, ConfigChange::Unchanged));
    }
    let problems = validate_panels(&file.panels);
    if !problems.is_empty() {
        return Err(Failure::Problems(problems));
    }
    // Public rendering looks up the referenced panel by key. Reordering
    // only changes the saved inventory and keeps the runtime snapshot.
    file.panels
        .sort_unstable_by_key(|panel| order[panel.key.as_str()]);
    Ok((result, ConfigChange::Metadata))
}

fn set_enabled(file: &mut FileConfig, key: &str, enable: bool) -> Change<Json<Value>> {
    let panel = panel_by_key_mut(file, key)?;
    let changed = panel.enable != enable;
    panel.enable = enable;
    Ok((Json(json!({"ok": true})), changed))
}

fn set_metadata(
    file: &mut FileConfig,
    key: &str,
    update: PanelMetadata,
) -> Result<(Json<Value>, ConfigChange), Failure> {
    if update.name.is_none() && update.remark.is_none() {
        return Err(Failure::Api(
            StatusCode::BAD_REQUEST,
            "specify a panel name or remark",
        ));
    }
    let panel = panel_by_key_mut(file, key)?;
    let name = update
        .name
        .as_deref()
        .map(str::trim)
        .filter(|&name| name != panel.name);
    let remark = update
        .remark
        .as_deref()
        .map(str::trim)
        .filter(|&remark| remark != panel.remark);
    if let Some(remark) = remark {
        panel.remark.clear();
        panel.remark.push_str(remark);
    }
    let changed = if let Some(name) = name {
        panel.name.clear();
        panel.name.push_str(name);
        ConfigChange::Runtime
    } else if remark.is_some() {
        // Remarks are management metadata. Validate their bounds without
        // rebuilding gateway routes or the public panel snapshots.
        let problems = validate_panel(panel);
        if !problems.is_empty() {
            return Err(Failure::Problems(problems));
        }
        ConfigChange::Metadata
    } else {
        ConfigChange::Unchanged
    };
    Ok((Json(json!({"ok": true})), changed))
}

fn panel_by_key_mut<'a>(file: &'a mut FileConfig, key: &str) -> Result<&'a mut Panel, Failure> {
    validate_panel_key(key)?;
    let index = panel_index(&file.panels, key)?;
    Ok(&mut file.panels[index])
}

fn validate_panel_key(key: &str) -> Result<(), Failure> {
    if is_valid_key(key) {
        Ok(())
    } else {
        Err(Failure::Api(StatusCode::BAD_REQUEST, "invalid panel key"))
    }
}

fn panel_index(panels: &[Panel], key: &str) -> Result<usize, Failure> {
    let mut matches = panels
        .iter()
        .enumerate()
        .filter(|(_, panel)| panel.key == key);
    let (index, _) = matches
        .next()
        .ok_or(Failure::Api(StatusCode::NOT_FOUND, "panel not found"))?;
    if matches.next().is_some() {
        return Err(Failure::Api(StatusCode::CONFLICT, "ambiguous panel key"));
    }
    Ok(index)
}
