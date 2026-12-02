use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use leptos::prelude::*;
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use wasm_bindgen_futures::spawn_local;

use crate::{
    api::{self, Error},
    list::{DEFAULT_PAGE_SIZE, filter_sorted, paginate},
};

const DOCUMENT_PATH: &str = "api/openapi.json";

#[derive(Deserialize)]
struct Document {
    openapi: String,
    paths: BTreeMap<String, PathItem>,
}

#[derive(Deserialize)]
struct PathItem {
    get: Option<Operation>,
    head: Option<Operation>,
    post: Option<Operation>,
    put: Option<Operation>,
    patch: Option<Operation>,
    delete: Option<Operation>,
    options: Option<Operation>,
    trace: Option<Operation>,
}

impl PathItem {
    fn operations(self) -> impl Iterator<Item = (&'static str, Operation)> {
        [
            ("GET", self.get),
            ("HEAD", self.head),
            ("POST", self.post),
            ("PUT", self.put),
            ("PATCH", self.patch),
            ("DELETE", self.delete),
            ("OPTIONS", self.options),
            ("TRACE", self.trace),
        ]
        .into_iter()
        .filter_map(|(method, operation)| operation.map(|operation| (method, operation)))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Operation {
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    parameters: Vec<Parameter>,
    request_body: Option<RequestBody>,
    #[serde(default)]
    responses: BTreeMap<String, Response>,
    #[serde(rename = "x-required-scope")]
    scope: Option<String>,
    #[serde(rename = "x-token-allowed")]
    token_allowed: Option<bool>,
    #[serde(rename = "x-stream")]
    stream: Option<bool>,
    #[serde(rename = "x-upload-max-bytes")]
    upload_limit: Option<u64>,
}

impl Operation {
    fn token_support(&self) -> &'static str {
        match self.token_allowed {
            Some(true) => "支持令牌",
            Some(false) => "不支持令牌",
            None => "未声明令牌支持",
        }
    }

    fn upload_limit(&self) -> Option<u64> {
        self.upload_limit.filter(|&limit| limit > 0)
    }

    fn transport(&self) -> &'static str {
        match (self.stream, self.upload_limit().is_some()) {
            (Some(true), true) => "流式响应与限额上传",
            (_, true) => "上传",
            (Some(true), false) => "流式",
            (Some(false), false) => "普通",
            (None, false) => "未声明",
        }
    }
}

#[derive(Deserialize)]
struct Parameter {
    name: String,
    #[serde(rename = "in")]
    location: String,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    schema: Value,
}

#[derive(Deserialize)]
struct RequestBody {
    #[serde(default)]
    required: bool,
    #[serde(default)]
    content: BTreeMap<String, RequestMedia>,
}

#[derive(Deserialize)]
struct RequestMedia {
    #[serde(default)]
    schema: Value,
}

#[derive(Deserialize)]
struct Response {
    #[serde(default)]
    description: String,
    #[serde(default)]
    content: BTreeMap<String, ResponseMedia>,
}

#[derive(Deserialize)]
struct ResponseMedia {
    schema: Option<ResponseShape>,
}

#[derive(Deserialize)]
struct ResponseShape {
    #[serde(
        rename = "type",
        default,
        deserialize_with = "deserialize_schema_token"
    )]
    kind: Option<String>,
    #[serde(default, deserialize_with = "deserialize_schema_token")]
    format: Option<String>,
    items: Option<ResponseItem>,
}

#[derive(Deserialize)]
struct ResponseItem {
    #[serde(
        rename = "type",
        default,
        deserialize_with = "deserialize_schema_token"
    )]
    kind: Option<String>,
}

impl ResponseShape {
    fn label(&self) -> Option<String> {
        let kind = self.kind.as_deref()?;
        if kind == "array"
            && let Some(item) = self.items.as_ref().and_then(|item| item.kind.as_deref())
        {
            return Some(format!("array · 成员 {item}"));
        }
        Some(match self.format.as_deref() {
            Some(format) => format!("{kind} ({format})"),
            None => kind.to_owned(),
        })
    }
}

fn deserialize_schema_token<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    Ok(match Value::deserialize(deserializer)? {
        Value::String(value)
            if !value.is_empty()
                && value.len() <= 32
                && value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
                }) =>
        {
            Some(value)
        }
        _ => None,
    })
}

struct Entry {
    method: &'static str,
    path: String,
    module: String,
    operation: Operation,
}

impl Entry {
    fn access(&self) -> &str {
        match self.operation.scope.as_deref() {
            Some("!denied") => "仅限会话",
            Some("!public") => "模块凭证",
            Some("") => "已认证",
            Some(scope) => scope,
            None => "未声明",
        }
    }

    fn scope_domains(&self) -> impl Iterator<Item = &str> {
        self.operation
            .scope
            .as_deref()
            .into_iter()
            .flat_map(|scopes| scopes.split(','))
            .filter_map(|scope| {
                let (domain, level) = scope.split_once(':')?;
                (matches!(level, "read" | "write")
                    && (1..=64).contains(&domain.len())
                    && domain.bytes().all(|byte| {
                        byte.is_ascii_lowercase()
                            || byte.is_ascii_digit()
                            || matches!(byte, b'-' | b'_')
                    }))
                .then_some(domain)
            })
    }
}

struct Catalogue {
    entries: Vec<Entry>,
    modules: BTreeSet<String>,
    methods: BTreeSet<String>,
    access: BTreeSet<String>,
    tokens: BTreeSet<String>,
    domains: BTreeSet<String>,
    transports: BTreeSet<String>,
}

impl Catalogue {
    fn from_document(document: Document) -> Result<Self, Error> {
        if !document.openapi.starts_with("3.") {
            return Err(Error::BadResponse);
        }
        let mut entries = Vec::new();
        let mut modules = BTreeSet::new();
        let mut methods = BTreeSet::new();
        let mut access = BTreeSet::new();
        let mut tokens = BTreeSet::new();
        let mut domains = BTreeSet::new();
        let mut transports = BTreeSet::new();
        for (path, item) in document.paths {
            let Some(module) = path
                .strip_prefix("/api/")
                .and_then(|rest| rest.split('/').next())
                .filter(|module| !module.is_empty())
            else {
                continue;
            };
            for (method, mut operation) in item.operations() {
                // The generator gives each operation a single module tag.
                let module = operation
                    .tags
                    .drain(..)
                    .next()
                    .filter(|tag| !tag.is_empty())
                    .unwrap_or_else(|| module.to_owned());
                modules.insert(module.clone());
                let entry = Entry {
                    method,
                    path: path.clone(),
                    module,
                    operation,
                };
                if !methods.contains(method) {
                    methods.insert(method.to_owned());
                }
                let required = entry.access();
                if !access.contains(required) {
                    access.insert(required.to_owned());
                }
                let token = entry.operation.token_support();
                if !tokens.contains(token) {
                    tokens.insert(token.to_owned());
                }
                let transport = entry.operation.transport();
                if !transports.contains(transport) {
                    transports.insert(transport.to_owned());
                }
                for domain in entry.scope_domains() {
                    if !domains.contains(domain) {
                        domains.insert(domain.to_owned());
                    }
                }
                entries.push(entry);
            }
        }
        Ok(Self {
            entries,
            modules,
            methods,
            access,
            tokens,
            domains,
            transports,
        })
    }

    fn matching(
        &self,
        query: &str,
        [module, method, access, token, domain, transport]: [&str; 6],
    ) -> Vec<usize> {
        let candidates = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                (module.is_empty() || row.module == module)
                    && (method.is_empty() || row.method == method)
                    && (access.is_empty() || row.access() == access)
                    && (token.is_empty() || row.operation.token_support() == token)
                    && (domain.is_empty() || row.scope_domains().any(|scope| scope == domain))
                    && (transport.is_empty() || row.operation.transport() == transport)
            })
            .collect::<Vec<_>>();
        filter_sorted(
            &candidates,
            query,
            |(_, row)| [row.method, &row.path, &row.operation.summary, &row.module],
            |_, _| Ordering::Equal,
        )
        .into_iter()
        .map(|(index, _)| *index)
        .collect()
    }
}

type CatalogueSnapshot = RwSignal<Option<Catalogue>>;

#[derive(Clone, Copy)]
enum DocumentRead {
    Pending,
    Ready,
    Failed(&'static str),
}

fn load_document(
    snapshot: CatalogueSnapshot,
    read: RwSignal<DocumentRead>,
    filters: [RwSignal<String>; 6],
    page: RwSignal<usize>,
) {
    read.set(DocumentRead::Pending);
    spawn_local(async move {
        let result = api::get(DOCUMENT_PATH)
            .await
            .and_then(Catalogue::from_document);
        finish_document_load(snapshot, read, filters, page, result);
    });
}

fn finish_document_load(
    snapshot: CatalogueSnapshot,
    read: RwSignal<DocumentRead>,
    filters: [RwSignal<String>; 6],
    page: RwSignal<usize>,
    result: Result<Catalogue, Error>,
) {
    batch(|| {
        let status = match result {
            Ok(catalogue) => {
                for (selected, options) in filters.into_iter().zip([
                    &catalogue.modules,
                    &catalogue.methods,
                    &catalogue.access,
                    &catalogue.tokens,
                    &catalogue.domains,
                    &catalogue.transports,
                ]) {
                    if selected
                        .try_with_untracked(|value| !value.is_empty() && !options.contains(value))
                        == Some(true)
                    {
                        let _ = selected.try_set(String::new());
                    }
                }
                let _ = page.try_set(1);
                let _ = snapshot.try_set(Some(catalogue));
                DocumentRead::Ready
            }
            Err(error) => {
                if !matches!(error, Error::Connection | Error::Http(429 | 500..=599)) {
                    let _ = snapshot.try_set(None);
                    let _ = page.try_set(1);
                    for filter in filters {
                        let _ = filter.try_set(String::new());
                    }
                }
                DocumentRead::Failed(read_notice(&error))
            }
        };
        let _ = read.try_set(status);
    });
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无权读取管理 API 文档。",
        Error::Http(404) => "此实例未提供管理 API 文档。",
        _ => error.notice(),
    }
}

fn clear_filters(
    query: RwSignal<String>,
    filters: [RwSignal<String>; 6],
    requested: RwSignal<usize>,
) {
    batch(|| {
        query.set(String::new());
        for filter in filters {
            filter.set(String::new());
        }
        requested.set(1);
    });
}

#[component]
pub fn OpenApiView() -> impl IntoView {
    let snapshot = CatalogueSnapshot::new(None);
    let read = RwSignal::new(DocumentRead::Pending);
    let query = RwSignal::new(String::new());
    let module = RwSignal::new(String::new());
    let method = RwSignal::new(String::new());
    let access = RwSignal::new(String::new());
    let token = RwSignal::new(String::new());
    let domain = RwSignal::new(String::new());
    let transport = RwSignal::new(String::new());
    let filters = [module, method, access, token, domain, transport];
    let requested = RwSignal::new(1_usize);
    let matching = Memo::new(move |_| {
        let selected = filters.map(|filter| filter.get());
        let query = query.get();
        snapshot.with(|catalogue| {
            catalogue.as_ref().map_or_else(Vec::new, |catalogue| {
                catalogue.matching(&query, selected.each_ref().map(String::as_str))
            })
        })
    });
    load_document(snapshot, read, filters, requested);

    view! {
        <section class="overview configuration-view" aria-labelledby="openapi-heading">
            <div class="overview-heading">
                <h1 id="openapi-heading">"管理 API 文档"</h1>
                <button type="button" class="quiet" disabled=move || matches!(read.get(), DocumentRead::Pending)
                    on:click=move |_| {
                        if !matches!(read.get_untracked(), DocumentRead::Pending) {
                            load_document(snapshot, read, filters, requested);
                        }
                    }>"刷新文档"</button>
            </div>
            <section class="module-panel configuration-panel" aria-label="API 目录">
                <div class="list-toolbar">
                    <label for="openapi-filter">"筛选操作"</label>
                    <input id="openapi-filter" type="search" maxlength="128"
                        prop:value=move || query.get()
                        on:input=move |event| batch(|| {
                            query.set(event_target_value(&event));
                            requested.set(1);
                        })/>
                    {catalogue_filter("openapi-module", "模块", "全部模块", snapshot, module, requested, |catalogue| &catalogue.modules)}
                    {catalogue_filter("openapi-method", "方法", "全部方法", snapshot, method, requested, |catalogue| &catalogue.methods)}
                    {catalogue_filter("openapi-domain", "权限域", "全部权限域", snapshot, domain, requested, |catalogue| &catalogue.domains)}
                    {catalogue_filter("openapi-access", "权限要求", "全部权限要求", snapshot, access, requested, |catalogue| &catalogue.access)}
                    {catalogue_filter("openapi-token", "令牌支持", "全部操作", snapshot, token, requested, |catalogue| &catalogue.tokens)}
                    {catalogue_filter("openapi-transport", "传输方式", "全部传输方式", snapshot, transport, requested, |catalogue| &catalogue.transports)}
                    <button id="openapi-reset-filters" type="button" class="quiet"
                        disabled=move || query.with(String::is_empty)
                            && filters.iter().all(|filter| filter.with(String::is_empty))
                        on:click=move |_| clear_filters(query, filters, requested)>"清除筛选"</button>
                    {move || matches!(read.get(), DocumentRead::Ready).then(|| view! {
                        <a href=DOCUMENT_PATH download="openapi.json">"下载 OpenAPI 规范"</a>
                    })}
                </div>
                <div role="status">
                    {move || {
                        let has_snapshot = snapshot.with(Option::is_some);
                        let message = match read.get() {
                            DocumentRead::Pending if has_snapshot => "正在刷新管理 API 文档…",
                            DocumentRead::Pending => "正在读取管理 API 文档…",
                            DocumentRead::Failed(reason) => reason,
                            DocumentRead::Ready => return None,
                        };
                        Some(view! {
                            <p class="list-empty">{message}{has_snapshot.then_some(" 当前显示上次成功读取的文档。")}</p>
                        })
                    }}
                </div>
                {move || matching.with(|matched| snapshot.with(|value| match value {
                    None => ().into_any(),
                    Some(catalogue) if catalogue.entries.is_empty() => status("当前文档没有管理 API 操作。").into_any(),
                    Some(_) if matched.is_empty() => status("没有匹配的 API 操作。").into_any(),
                    Some(catalogue) => catalogue_table(catalogue, matched, requested, snapshot),
                }))}
            </section>
        </section>
    }
}

fn catalogue_filter(
    id: &'static str,
    label: &'static str,
    all: &'static str,
    snapshot: CatalogueSnapshot,
    selected: RwSignal<String>,
    requested: RwSignal<usize>,
    options: fn(&Catalogue) -> &BTreeSet<String>,
) -> impl IntoView {
    view! {
        <label for=id>{label}</label>
        <select id=id prop:value=move || selected.get()
            disabled=move || snapshot.with(Option::is_none)
            on:change=move |event| {
                let value = event_target::<web_sys::HtmlSelectElement>(&event).value();
                batch(|| {
                    selected.set(value);
                    requested.set(1);
                });
            }>
            <option value="">{all}</option>
            {move || snapshot.with(|value| match value {
                Some(catalogue) => options(catalogue).iter().map(|name| {
                    let current = selected.with_untracked(|value| value == name);
                    let name = name.clone();
                    let value = name.clone();
                    view! { <option value=value selected=current>{name}</option> }
                }).collect_view(),
                None => Vec::new(),
            })}
        </select>
    }
}

fn status(message: &'static str) -> impl IntoView {
    view! { <p class="list-empty" role="status">{message}</p> }
}

fn catalogue_table(
    catalogue: &Catalogue,
    matching: &[usize],
    requested: RwSignal<usize>,
    snapshot: CatalogueSnapshot,
) -> AnyView {
    let page = paginate(matching, requested.get(), DEFAULT_PAGE_SIZE);
    let (number, count) = (page.number, page.count);
    let summary = format!("第 {number} / {count} 页，共 {} 项", matching.len());
    let rows = page
        .rows
        .iter()
        .map(|&index| operation_row(&catalogue.entries[index], index, snapshot))
        .collect_view();
    view! {
        <div class="table-scroll">
            <table aria-label="管理 API 操作">
                <thead><tr>
                    <th scope="col">"方法"</th><th scope="col">"接口路径"</th>
                    <th scope="col">"模块"</th><th scope="col">"摘要"</th>
                    <th scope="col">"权限要求"</th><th scope="col">"详情"</th>
                </tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        <nav aria-label="API 文档分页" class="list-pagination">
            <span role="status">{summary}</span>
            <button type="button" class="quiet" disabled={number <= 1}
                on:click=move |_| requested.set(number.saturating_sub(1))>"上一页"</button>
            <button type="button" class="quiet" disabled={number >= count}
                on:click=move |_| requested.set(number.saturating_add(1))>"下一页"</button>
        </nav>
    }
    .into_any()
}

fn operation_row(
    entry: &Entry,
    index: usize,
    snapshot: CatalogueSnapshot,
) -> impl IntoView + use<> {
    let method = entry.method;
    let path = entry.path.clone();
    let detail_path = path.clone();
    let module = entry.module.clone();
    let summary = entry.operation.summary.clone();
    let access = entry.access().to_owned();
    let open = RwSignal::new(false);
    view! {
        <tr>
            <td>{method}</td><th scope="row"><code>{path}</code></th><td>{module}</td>
            <td>{summary}</td><td>{access}</td>
            <td><details on:toggle=move |event| {
                let element = event_target::<web_sys::Element>(&event);
                let _ = open.try_set(element.has_attribute("open"));
            }>
                <summary>"查看操作"</summary>
                {move || open.get().then(|| snapshot.with_untracked(|value| {
                    value.as_ref()?.entries.get(index)
                        .filter(|entry| entry.method == method && entry.path == detail_path)
                        .map(|entry| details(&entry.operation))
                })).flatten()}
            </details></td>
        </tr>
    }
}

fn details(operation: &Operation) -> impl IntoView + use<> {
    let token = match operation.token_allowed {
        Some(true) => "接口支持令牌认证。",
        Some(false) => "接口不接受令牌。",
        None => "未声明令牌认证支持。",
    };
    let stream = (operation.stream == Some(true)).then_some("流式接口。");
    let upload = operation
        .upload_limit()
        .map(|limit| format!("上传上限 {limit} 字节。"));
    let parameters = operation
        .parameters
        .iter()
        .filter_map(|parameter| {
            let location = match parameter.location.as_str() {
                "path" => "路径",
                "query" => "查询",
                _ => return None,
            };
            let value_type = schema_type(&parameter.schema);
            let label = format!(
                "{} · {location} · {value_type} · {}",
                parameter.name,
                requirement(parameter.required)
            );
            let constraints = request_constraints(&parameter.schema);
            Some(view! { <li>{label}{constraints}</li> })
        })
        .collect_view();
    let request = operation.request_body.as_ref().map(render_body);
    let responses = operation
        .responses
        .iter()
        .map(|(code, response)| {
            let label = format!("{code} {}", response.description);
            let media = response
                .content
                .iter()
                .map(|(mime, response)| {
                    let mime = mime.clone();
                    let shape = response
                        .schema
                        .as_ref()
                        .and_then(ResponseShape::label)
                        .unwrap_or_else(|| "未提供简要类型".into());
                    view! { <li><code>{mime}</code>" · "{shape}</li> }
                })
                .collect_view();
            let has_media = !media.is_empty();
            view! {
                <li>
                    {label}
                    {has_media.then(|| view! { <ul>{media}</ul> })}
                    {(!has_media).then_some(" · 未声明正文媒体类型")}
                </li>
            }
        })
        .collect_view();
    view! {
        <p>{token} {stream} {upload}</p>
        {(!parameters.is_empty()).then(|| view! { <p>"参数"</p><ul>{parameters}</ul> })}
        {request}
        {(!responses.is_empty()).then(|| view! { <p>"响应"</p><ul>{responses}</ul> })}
    }
}

fn render_body(body: &RequestBody) -> impl IntoView + use<> {
    let content = body
        .content
        .iter()
        .map(|(media, request)| {
            let label = format!("{media} · {}", schema_type(&request.schema));
            let constraints = request_constraints(&request.schema);
            let fields = request.schema["properties"].as_object().map(|fields| {
                let required = request.schema["required"].as_array();
                let rows = fields
                    .iter()
                    .map(|(name, schema)| {
                        let required = required
                            .is_some_and(|keys| keys.iter().any(|key| key.as_str() == Some(name)));
                        let label = format!(
                            "{name} · {} · {}",
                            schema_type(schema),
                            requirement(required)
                        );
                        let constraints = request_constraints(schema);
                        view! { <li>{label}{constraints}</li> }
                    })
                    .collect_view();
                view! { <ul>{rows}</ul> }
            });
            view! { <li>{label}{constraints}{fields}</li> }
        })
        .collect_view();
    let required = requirement(body.required);
    view! { <p>"请求体 · " {required}</p><ul>{content}</ul> }
}

fn schema_type(schema: &Value) -> &str {
    schema["type"].as_str().unwrap_or("类型未声明")
}

fn request_constraints(schema: &Value) -> Option<String> {
    let mut labels = Vec::new();
    for (bound, exclusive, inclusive_label, exclusive_label) in [
        ("minimum", "exclusiveMinimum", "≥", ">"),
        ("maximum", "exclusiveMaximum", "≤", "<"),
    ] {
        if let Some(value) = schema[bound].as_number() {
            let comparison = if schema[exclusive].as_bool() == Some(true) {
                exclusive_label
            } else {
                inclusive_label
            };
            labels.push(format!("数值 {comparison} {value}"));
        }
        if let Some(value) = schema[exclusive].as_number() {
            labels.push(format!("数值 {exclusive_label} {value}"));
        }
    }
    for (field, label, unit) in [
        ("minLength", "长度 ≥", " 字符"),
        ("maxLength", "长度 ≤", " 字符"),
        ("minItems", "项数 ≥", ""),
        ("maxItems", "项数 ≤", ""),
    ] {
        if let Some(value) = schema[field].as_u64() {
            labels.push(format!("{label} {value}{unit}"));
        }
    }
    (!labels.is_empty()).then(|| format!(" · {}", labels.join(" · ")))
}

fn requirement(required: bool) -> &'static str {
    if required { "必填" } else { "可选" }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_constraints_show_declared_numeric_and_size_boundaries() {
        use serde_json::json;

        assert_eq!(
            request_constraints(&json!({"type":"integer","minimum":0,"maximum":20_000})).as_deref(),
            Some(" · 数值 ≥ 0 · 数值 ≤ 20000")
        );
        assert_eq!(request_constraints(&json!({"type":"number","minimum":-2,"exclusiveMinimum":true,"exclusiveMaximum":5.5})).as_deref(),
            Some(" · 数值 > -2 · 数值 < 5.5"));
        assert_eq!(
            request_constraints(&json!({"minLength":1,"maxLength":64,"minItems":0,"maxItems":50}))
                .as_deref(),
            Some(" · 长度 ≥ 1 字符 · 长度 ≤ 64 字符 · 项数 ≥ 0 · 项数 ≤ 50")
        );
        assert_eq!(
            request_constraints(&json!({
                "maximum":"/private/fixture", "minLength":-1, "maxItems":true,
                "default":99, "examples":["discard"], "pattern":"discard",
            })),
            None
        );
    }

    #[test]
    fn document_refresh_retains_transient_snapshots_but_purges_on_access_loss() {
        let catalogue = || {
            Catalogue::from_document(
                serde_json::from_str(
                    r#"{"openapi":"3.0.3","paths":{
                "/api/system/info":{"get":{"x-required-scope":"system:read","x-token-allowed":true,"x-stream":false}}
            }}"#,
                )
                .unwrap(),
            )
            .unwrap()
        };
        Owner::new().with(|| {
            let snapshot = CatalogueSnapshot::new(Some(catalogue()));
            let read = RwSignal::new(DocumentRead::Pending);
            let filters = ["system", "GET", "system:read", "支持令牌", "system", "普通"]
                .map(|value| RwSignal::new(value.to_owned()));
            let page = RwSignal::new(3);

            for error in [Error::Connection, Error::Http(429), Error::Http(503)] {
                finish_document_load(snapshot, read, filters, page, Err(error));
                assert!(matches!(read.get_untracked(), DocumentRead::Failed(_)));
                assert!(snapshot.with_untracked(Option::is_some));
                assert_eq!(page.get_untracked(), 3);
                assert_eq!(filters[0].get_untracked(), "system");
                assert_eq!(filters[4].get_untracked(), "system");
                assert_eq!(filters[5].get_untracked(), "普通");
            }
            filters[1].set("POST".into());
            filters[4].set("removed".into());
            filters[5].set("上传".into());
            finish_document_load(snapshot, read, filters, page, Ok(catalogue()));
            assert!(matches!(read.get_untracked(), DocumentRead::Ready));
            assert_eq!(page.get_untracked(), 1);
            assert_eq!(
                filters.map(|filter| filter.get_untracked()),
                ["system", "", "system:read", "支持令牌", "", ""]
            );

            for error in [
                Error::Http(401),
                Error::Http(403),
                Error::Http(404),
                Error::BadResponse,
            ] {
                snapshot.set(Some(catalogue()));
                page.set(2);
                filters[0].set("system".into());
                filters[4].set("system".into());
                filters[5].set("普通".into());
                finish_document_load(snapshot, read, filters, page, Err(error));
                assert!(matches!(read.get_untracked(), DocumentRead::Failed(_)));
                assert!(snapshot.with_untracked(Option::is_none));
                assert!(
                    filters
                        .into_iter()
                        .all(|filter| filter.with_untracked(String::is_empty))
                );
                assert_eq!(page.get_untracked(), 1);
            }
        });
    }

    #[test]
    fn clearing_catalogue_filters_resets_the_query_and_page() {
        Owner::new().with(|| {
            let query = RwSignal::new("logs".to_owned());
            let filters = ["system", "GET", "logs:read", "支持令牌", "logs", "流式"]
                .map(|value| RwSignal::new(value.to_owned()));
            let page = RwSignal::new(3);

            clear_filters(query, filters, page);
            assert!(query.with_untracked(String::is_empty));
            assert!(
                filters
                    .iter()
                    .all(|filter| filter.with_untracked(String::is_empty))
            );
            assert_eq!(page.get_untracked(), 1);
        });
    }

    #[test]
    fn permission_domain_filter_matches_individual_and_combined_scopes() {
        let document = serde_json::from_str(
            r#"{"openapi":"3.0.3","paths":{
                "/api/system/info":{"get":{"x-required-scope":"status:read","x-token-allowed":true}},
                "/api/webterminal/connections":{"get":{"x-required-scope":"webterminal:read","x-token-allowed":true}},
                "/api/webterminal/security":{"get":{"x-required-scope":"!denied","x-token-allowed":false}},
                "/api/wol/ssh-targets":{"get":{"x-required-scope":"wol:read,webterminal:read","x-token-allowed":true}},
                "/api/z-fixture":{"get":{"x-required-scope":"invalid:exec,/private:read,bad:read:extra"}}
            }}"#,
        )
        .unwrap();
        let catalogue = Catalogue::from_document(document).unwrap();
        assert_eq!(
            catalogue.domains.iter().collect::<Vec<_>>(),
            ["status", "webterminal", "wol"]
        );
        let matching = |rows: Vec<usize>| {
            rows.into_iter()
                .map(|index| catalogue.entries[index].path.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            matching(catalogue.matching("", ["", "", "", "", "webterminal", ""])),
            ["/api/webterminal/connections", "/api/wol/ssh-targets"]
        );
        assert_eq!(
            matching(catalogue.matching(
                "ssh",
                [
                    "wol",
                    "GET",
                    "wol:read,webterminal:read",
                    "支持令牌",
                    "webterminal",
                    ""
                ]
            )),
            ["/api/wol/ssh-targets"]
        );
        assert!(
            catalogue
                .matching("", ["", "", "", "", "terminal", ""])
                .is_empty()
        );
        assert!(
            catalogue
                .matching("", ["", "", "", "不支持令牌", "webterminal", ""])
                .is_empty()
        );
        assert_eq!(catalogue.matching("", [""; 6]).len(), 5);
    }

    #[test]
    fn transport_filter_uses_only_production_metadata_and_combines_with_other_filters() {
        let document = serde_json::from_str(
            r#"{"openapi":"3.0.3","paths":{
                "/api/system/backup":{"get":{"x-stream":true}},
                "/api/metrics":{"get":{"x-stream":true}},
                "/api/example/download":{"get":{"x-stream":false,"responses":{"200":{"content":{"application/zip":{"schema":{"type":"string","format":"binary"}}}}}}},
                "/api/example/upload":{"post":{"summary":"Check upload","x-required-scope":"example:write","x-token-allowed":true,"x-stream":true,"x-upload-max-bytes":4096}},
                "/api/example/upload-only":{"put":{"x-upload-max-bytes":1024}},
                "/api/example/zero":{"put":{"x-upload-max-bytes":0}},
                "/api/legacy":{"get":{}}
            }}"#,
        )
        .unwrap();
        let catalogue = Catalogue::from_document(document).unwrap();
        let paths = |indices: Vec<usize>| {
            indices
                .into_iter()
                .map(|index| catalogue.entries[index].path.as_str())
                .collect::<Vec<_>>()
        };
        let transport = |value| paths(catalogue.matching("", ["", "", "", "", "", value]));
        assert_eq!(catalogue.transports.len(), 5);
        assert_eq!(transport("普通"), ["/api/example/download"]);
        assert_eq!(transport("流式"), ["/api/metrics", "/api/system/backup"]);
        assert_eq!(transport("上传"), ["/api/example/upload-only"]);
        assert_eq!(transport("流式响应与限额上传"), ["/api/example/upload"]);
        assert_eq!(transport("未声明"), ["/api/example/zero", "/api/legacy"]);
        assert!(transport("下载").is_empty());
        assert!(transport("流").is_empty());
        assert_eq!(
            paths(catalogue.matching(
                "check",
                [
                    "example",
                    "POST",
                    "example:write",
                    "支持令牌",
                    "example",
                    "流式响应与限额上传"
                ]
            )),
            ["/api/example/upload"]
        );
        assert_eq!(transport("").len(), 7);
    }

    #[test]
    fn response_media_uses_only_declared_shallow_schema_labels() {
        let response: Response = serde_json::from_str(r#"{"description":"Success","content":{
            "application/json":{"schema":{"type":"array","items":{"type":"string","example":"ignored"}}},
            "application/octet-stream":{"schema":{"type":"string","format":"binary"}},
            "text/plain":{},
            "text/csv":{"schema":{"type":"string","format":"/private/fixture"}},
            "application/example":{"schema":{"type":["object","array"]}}
        }}"#).unwrap();
        let label = |mime: &str| {
            response.content[mime]
                .schema
                .as_ref()
                .and_then(ResponseShape::label)
        };
        assert_eq!(
            label("application/json").as_deref(),
            Some("array · 成员 string")
        );
        assert_eq!(
            label("application/octet-stream").as_deref(),
            Some("string (binary)")
        );
        assert_eq!(label("text/plain"), None);
        assert_eq!(label("text/csv").as_deref(), Some("string"));
        assert_eq!(label("application/example"), None);
        let unmodeled: Response =
            serde_json::from_str(r#"{"description":"Authentication required"}"#).unwrap();
        assert!(unmodeled.content.is_empty());
    }

    #[test]
    fn filters_generated_operations_and_distinguishes_access_modes() {
        let document = serde_json::from_str(
            r#"{
                "openapi":"3.0.3",
                "components":{"securitySchemes":{"sessionCookie":{"name":"unused"}}},
                "paths":{
                    "/api/openapi.json":{"get":{"tags":["system"],"summary":"Read schema",
                        "x-required-scope":"","x-token-allowed":true}},
                    "/api/system/logs/export":{"get":{"tags":["system"],"summary":"Export logs",
                        "x-required-scope":"!denied","x-token-allowed":false,"x-stream":true,
                        "responses":{"200":{"description":"Success","content":{"text/plain":{}}}}},
                        "parameters":[],"x-example":{"summary":"Ignored"}},
                    "/api/example/public/status":{"get":{"summary":"Module status","tags":["example"],
                        "x-required-scope":"!public","x-token-allowed":false}},
                    "/api/example/{key}":{"put":{"summary":"Replace fixture","tags":["example"],
                        "x-required-scope":"example:write","x-token-allowed":true,"x-upload-max-bytes":4096,
                        "parameters":[{"name":"key","in":"path","required":true,"schema":{"type":"string"}}],
                        "requestBody":{"required":true,"content":{"application/json":{"schema":{
                            "type":"object","properties":{"name":{"type":"string"}},"required":["name"]}}}}}},
                    "/api/z-legacy":{"get":{"summary":"Legacy schema","tags":["legacy"]}},
                    "/foreign":{"get":{"summary":"Ignored"}}
                }
            }"#,
        )
        .unwrap();
        let catalogue = Catalogue::from_document(document).unwrap();
        assert_eq!(catalogue.entries.len(), 5);
        assert_eq!(
            catalogue.modules.iter().collect::<Vec<_>>(),
            ["example", "legacy", "system"]
        );
        assert_eq!(catalogue.methods.iter().collect::<Vec<_>>(), ["GET", "PUT"]);
        assert_eq!(catalogue.access.len(), 5);
        assert!(catalogue.access.contains("仅限会话"));
        assert!(catalogue.access.contains("example:write"));
        let matching = |query, module, method, access| {
            catalogue.matching(query, [module, method, access, "", "", ""])
        };
        assert_eq!(matching("EXPORT", "", "", ""), vec![3]);
        assert_eq!(matching("/API/", "example", "", ""), vec![0, 1]);
        assert_eq!(matching("/API/", "example", "GET", ""), vec![0]);
        assert_eq!(
            matching("fixture", "example", "PUT", "example:write"),
            vec![1]
        );
        assert_eq!(matching("", "", "GET", "仅限会话"), vec![3]);
        assert_eq!(matching("", "", "GET", "模块凭证"), vec![0]);
        assert!(matching("", "", "GET", "example:write").is_empty());
        assert!(matching("", "", "PUT", "example").is_empty());
        assert!(matching("", "", "GE", "").is_empty());
        assert!(matching("ignored", "", "", "").is_empty());
        assert_eq!(catalogue.tokens.len(), 3);
        assert_eq!(
            catalogue.matching("", ["", "", "", "支持令牌", "", ""]),
            vec![1, 2]
        );
        assert_eq!(
            catalogue.matching("", ["", "GET", "", "不支持令牌", "", ""]),
            vec![0, 3]
        );
        assert_eq!(
            catalogue.matching("", ["", "GET", "", "未声明令牌支持", "", ""]),
            vec![4]
        );
        assert!(
            catalogue
                .matching("EXPORT", ["system", "GET", "仅限会话", "支持令牌", "", ""])
                .is_empty()
        );
        let entries = &catalogue.entries;
        assert_eq!(entries[0].access(), "模块凭证");
        let put = &entries[1];
        assert_eq!(put.access(), "example:write");
        assert_eq!(put.operation.upload_limit, Some(4096));
        assert_eq!(schema_type(&put.operation.parameters[0].schema), "string");
        let body = put.operation.request_body.as_ref().unwrap();
        assert_eq!(
            schema_type(&body.content["application/json"].schema),
            "object"
        );
        assert_eq!(entries[2].access(), "已认证");
        assert_eq!(entries[3].access(), "仅限会话");
        assert_eq!(entries[3].operation.stream, Some(true));
        assert_eq!(entries[3].operation.token_allowed, Some(false));
        assert!(
            entries[3].operation.responses["200"]
                .content
                .contains_key("text/plain")
        );
    }
}
