use leptos::prelude::*;
use serde::Deserialize;
use wasm_bindgen_futures::spawn_local;

use crate::{
    api::{self, Error},
    list::{Page, paginate},
};

const MAX_CONFIGS: usize = 256;
const MAX_VERSIONS: usize = 30;
const VERSIONS_PER_PAGE: usize = 10;

#[derive(Deserialize)]
struct ConfigList {
    configs: Vec<Config>,
}

#[derive(Deserialize)]
struct Config {
    name: String,
}

impl ConfigList {
    fn bounded(mut self) -> Self {
        self.configs.retain(|config| valid_name(&config.name));
        self.configs
            .sort_unstable_by(|left, right| left.name.cmp(&right.name));
        self.configs.dedup_by(|left, right| left.name == right.name);
        self.configs.truncate(MAX_CONFIGS);
        self
    }
}

#[derive(Deserialize)]
struct VersionList {
    versions: Vec<Version>,
    truncated: bool,
}

#[derive(Deserialize)]
struct Version {
    id: String,
    time: String,
    size: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Comparison {
    current_exists: bool,
    added: u64,
    removed: u64,
    changed: u64,
    unchanged: u64,
}

struct ComparisonLoad {
    version: String,
    result: Option<Result<Comparison, Error>>,
}

impl VersionList {
    fn bounded(mut self) -> Self {
        self.truncated |= self.versions.len() > MAX_VERSIONS;
        self.versions.truncate(MAX_VERSIONS);
        self.versions.retain(Version::has_safe_labels);
        self
    }

    fn page(&self, requested: usize) -> Page<'_, Version> {
        paginate(&self.versions, requested, VERSIONS_PER_PAGE)
    }
}

impl Version {
    fn has_safe_labels(&self) -> bool {
        valid_version(&self.id)
            && (20..=35).contains(&self.time.len())
            && self.time.as_bytes()[10] == b'T'
            && self
                .time
                .bytes()
                .all(|byte| byte.is_ascii_digit() || b"-T:.+Z".contains(&byte))
    }
}

fn valid_version(version: &str) -> bool {
    version.len() == 26
        && version
            .bytes()
            .enumerate()
            .all(|(index, byte)| match index {
                8 => byte == b'T',
                15 => byte == b'.',
                25 => byte == b'Z',
                _ => byte.is_ascii_digit(),
            })
}

fn valid_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let alphanumeric = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    name.len() <= 64
        && bytes.next().is_some_and(alphanumeric)
        && bytes.all(|byte| alphanumeric(byte) || matches!(byte, b'_' | b'-'))
}

fn versions_path(name: &str) -> Option<String> {
    // Configuration names contain only URI-unreserved bytes.
    valid_name(name).then(|| format!("api/history/versions?name={name}"))
}

fn comparison_path(name: &str, version: &str) -> Option<String> {
    (valid_name(name) && valid_version(version))
        .then(|| format!("api/history/compare?name={name}&version={version}"))
}

fn comparing(load: &Option<ComparisonLoad>) -> bool {
    load.as_ref().is_some_and(|load| load.result.is_none())
}

fn compare_version(comparison: RwSignal<Option<ComparisonLoad>>, name: &str, version: &str) {
    let Some(path) = comparison_path(name, version) else {
        return;
    };
    if comparison.with_untracked(comparing) {
        return;
    }
    comparison.set(Some(ComparisonLoad {
        version: version.to_owned(),
        result: None,
    }));
    spawn_local(async move {
        let result = api::get::<Comparison>(&path).await;
        let _ = comparison.try_update(|state| {
            if let Some(load) = state {
                load.result = Some(result);
            }
        });
    });
}

#[component]
pub fn HistoryView() -> impl IntoView {
    let configs = Action::new_local(|_: &()| async {
        api::get::<ConfigList>("api/history")
            .await
            .map(ConfigList::bounded)
    });
    let versions = Action::new_local(|name: &String| {
        let path = versions_path(name);
        async move {
            let path = path.ok_or(Error::BadResponse)?;
            api::get::<VersionList>(&path)
                .await
                .map(VersionList::bounded)
        }
    });
    let selected = RwSignal::new(String::new());
    let page = RwSignal::new(1_usize);
    let comparison = RwSignal::new(None);
    let busy =
        move || configs.pending().get() || versions.pending().get() || comparison.with(comparing);
    configs.dispatch(());
    Effect::new(move |_| {
        if versions.pending().get() {
            return;
        }
        let requested = page.get_untracked();
        let current = versions.value().with(|value| {
            value
                .as_ref()
                .and_then(|result| result.as_ref().ok())
                .map(|list| list.page(requested).number)
        });
        if let Some(current) = current.filter(|current| *current != requested) {
            page.set(current);
        }
    });

    view! {
        <section class="overview" aria-labelledby="history-heading">
            <div class="overview-heading">
                <h1 id="history-heading">"配置历史"</h1>
                <button class="quiet" type="button" disabled=busy
                    on:click=move |_| {
                        if !configs.pending().get_untracked() && !versions.pending().get_untracked()
                            && !comparison.with_untracked(comparing)
                        {
                            batch(|| {
                                comparison.set(None);
                                selected.set(String::new());
                                versions.value().set(None);
                                page.set(1);
                                configs.dispatch(());
                            });
                        }
                    }>"刷新配置列表"</button>
            </div>
            <section class="module-panel configuration-panel">
                {move || {
                    let loading = view! { <p class="list-empty" role="status">"正在读取配置列表…"</p> };
                    if configs.pending().get() {
                        return loading.into_any();
                    }
                    configs.value().with(|value| match value.as_ref() {
                        None => loading.into_any(),
                        Some(Err(error)) => view! {
                            <p class="list-empty" role="status">{read_notice(error)}</p>
                        }.into_any(),
                        Some(Ok(list)) if list.configs.is_empty() => view! {
                            <p class="list-empty" role="status">"暂无有历史版本的配置。"</p>
                        }.into_any(),
                        Some(Ok(list)) => {
                            let options = list.configs.iter().map(|config| {
                                let name = config.name.clone();
                                let value = name.clone();
                                view! { <option value=value>{name}</option> }
                            }).collect_view();
                            view! {
                                <div class="list-toolbar">
                                    <label for="history-config">"配置"</label>
                                    <select id="history-config" prop:value=move || selected.get()
                                        disabled=move || versions.pending().get() || comparison.with(comparing)
                                        on:change=move |event| {
                                            let name = event_target_value(&event);
                                            let known = configs.value().with_untracked(|current| {
                                                matches!(current.as_ref(), Some(Ok(list))
                                                    if list.configs.iter().any(|config| config.name == name))
                                            });
                                            if known && !configs.pending().get_untracked()
                                                && !versions.pending().get_untracked()
                                                && !comparison.with_untracked(comparing)
                                            {
                                                batch(|| {
                                                    comparison.set(None);
                                                    versions.value().set(None);
                                                    page.set(1);
                                                    selected.set(name.clone());
                                                    versions.dispatch(name);
                                                });
                                            }
                                        }>
                                        <option value="" disabled>"请选择配置"</option>
                                        {options}
                                    </select>
                                    <button class="quiet" type="button"
                                        disabled=move || selected.with(String::is_empty)
                                            || versions.pending().get() || comparison.with(comparing)
                                        on:click=move |_| {
                                            let name = selected.get_untracked();
                                            if !name.is_empty() && !configs.pending().get_untracked()
                                                && !versions.pending().get_untracked()
                                                && !comparison.with_untracked(comparing)
                                            {
                                                comparison.set(None);
                                                versions.dispatch(name);
                                            }
                                        }>"刷新版本"</button>
                                </div>
                            }.into_any()
                        }
                    })
                }}
                {move || {
                    if selected.with(String::is_empty) || configs.pending().get() {
                        return ().into_any();
                    }
                    if versions.pending().get() {
                        return view! { <p class="list-empty" role="status">"正在读取历史版本…"</p> }.into_any();
                    }
                    versions.value().with(|value| match value.as_ref() {
                        None => ().into_any(),
                        Some(Err(error)) => view! {
                            <p class="list-empty" role="status">{read_notice(error)}</p>
                        }.into_any(),
                        Some(Ok(list)) if list.versions.is_empty() => view! {
                            <p class="list-empty" role="status">"此配置暂无历史版本。"</p>
                        }.into_any(),
                        Some(Ok(list)) => version_table(list, &selected.get_untracked(), page, comparison).into_any(),
                    })
                }}
                <div id="history-comparison">
                    {move || comparison.with(|state| state.as_ref().map(comparison_view))}
                </div>
            </section>
        </section>
    }
}

fn version_table(
    list: &VersionList,
    name: &str,
    page: RwSignal<usize>,
    comparison: RwSignal<Option<ComparisonLoad>>,
) -> impl IntoView + use<> {
    let truncated = list.truncated;
    let window = list.page(page.get());
    let current = window.number;
    let count = window.count;
    let total = list.versions.len();
    let rows = window.rows
        .iter()
        .map(|version| {
            let id = version.id.clone();
            let time = version.time.clone();
            let datetime = time.clone();
            let size = format!("{} 字节", version.size);
            let query_name = name.to_owned();
            let query_version = id.clone();
            let selected_id = id.clone();
            let compare_label = format!("对比当前配置 · {id}");
            let selected = Memo::new(move |_| {
                comparison.with(|state| state.as_ref().is_some_and(|load| load.version == selected_id))
            });
            view! {
                <tr>
                    <th scope="row"><code>{id}</code></th>
                    <td><time datetime=datetime>{time}</time></td>
                    <td>{size}</td>
                    <td>
                        <button class="quiet" type="button" aria-label=compare_label
                            aria-controls="history-comparison" aria-current=move || selected.get().then_some("true")
                            disabled=move || comparison.with(comparing)
                            on:click=move |_| compare_version(comparison, &query_name, &query_version)
                        >"对比当前配置"</button>
                        {move || selected.get().then(|| view! { <small class="help">"当前对比版本"</small> })}
                    </td>
                </tr>
            }
        })
        .collect_view();
    view! {
        {truncated.then(|| view! {
            <p class="help" role="status">{format!("仅显示最近 {MAX_VERSIONS} 个版本。")}</p>
        })}
        <div class="table-scroll">
            <table aria-label="配置历史版本">
                <thead><tr>
                    <th scope="col">"版本"</th><th scope="col">"保存时间"</th>
                    <th scope="col">"大小"</th><th scope="col">"对比"</th>
                </tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        {(count > 1).then(|| view! {
            <nav class="list-pagination" aria-label="历史版本分页">
                <button type="button" class="quiet" disabled={current <= 1}
                    on:click=move |_| page.set(current.saturating_sub(1))>"上一页"</button>
                <span role="status">{format!("第 {current}/{count} 页，共 {total} 个版本")}</span>
                <button type="button" class="quiet" disabled={current >= count}
                    on:click=move |_| page.set(current.saturating_add(1))>"下一页"</button>
            </nav>
        })}
    }
}

fn comparison_view(load: &ComparisonLoad) -> impl IntoView + use<> {
    let version = load.version.clone();
    let details = match &load.result {
        None => view! { <p class="help" role="status">"正在对比配置…"</p> }.into_any(),
        Some(Err(Error::Http(404))) => view! {
            <p class="help" role="status">"该历史版本已不可用，请刷新版本。"</p>
        }
        .into_any(),
        Some(Err(error)) => {
            view! { <p class="help" role="status">{read_notice(error)}</p> }.into_any()
        }
        Some(Ok(comparison)) => {
            let current = if comparison.current_exists {
                "当前配置存在。"
            } else {
                "当前配置不存在。"
            };
            let Comparison {
                added,
                removed,
                changed,
                unchanged,
                ..
            } = *comparison;
            view! {
                <p class="help" role="status">{current}</p>
                <dl class="metrics system-details">
                    <div><dt>"新增字段"</dt><dd>{added}</dd></div>
                    <div><dt>"移除字段"</dt><dd>{removed}</dd></div>
                    <div><dt>"变更字段"</dt><dd>{changed}</dd></div>
                    <div><dt>"未变字段"</dt><dd>{unchanged}</dd></div>
                </dl>
            }
            .into_any()
        }
    };
    view! {
        <section aria-labelledby="history-comparison-heading">
            <h2 id="history-comparison-heading">"配置对比摘要"</h2>
            <p class="help">"当前配置相对此历史版本的顶层字段变化 "<code>{version}</code></p>
            {details}
        </section>
    }
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "配置历史仅供管理员查看。",
        Error::Http(503) => "配置历史暂不可用，请刷新重试。",
        _ => error.notice(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_deduplicates_names_and_rejects_query_delimiters() {
        let catalog = serde_json::from_value::<ConfigList>(serde_json::json!({
            "configs":[{"name":"z_a-1"},{"name":"other"},{"name":"z_a-1"},{"name":"bad&name=account"}]
        })).unwrap().bounded();
        assert_eq!(
            catalog
                .configs
                .iter()
                .map(|config| config.name.as_str())
                .collect::<Vec<_>>(),
            ["other", "z_a-1"]
        );
        assert_eq!(
            versions_path("z_a-1").as_deref(),
            Some("api/history/versions?name=z_a-1")
        );
        for bad in ["", "../config", "x?next", "x&name=account", "x%26", "账户"] {
            assert_eq!(versions_path(bad), None);
        }
    }

    #[test]
    fn comparison_uses_only_valid_selection_and_decodes_only_aggregate_counts() {
        let id = "20261201T012345.000000000Z";
        assert_eq!(
            comparison_path("cron", id).as_deref(),
            Some("api/history/compare?name=cron&version=20261201T012345.000000000Z")
        );
        assert!(comparison_path("cron&extra=1", id).is_none());
        assert!(comparison_path("cron", "20261201T012345/000000000Z").is_none());
        let comparison = serde_json::from_value::<Comparison>(serde_json::json!({
            "currentExists":false,"added":0,"removed":3,"changed":0,"unchanged":0,
            "fieldNames":["private"],"values":["private"]
        }))
        .unwrap();
        assert!(!comparison.current_exists);
        assert_eq!(
            (
                comparison.added,
                comparison.removed,
                comparison.changed,
                comparison.unchanged
            ),
            (0, 3, 0, 0)
        );
    }

    #[test]
    fn versions_keep_latest_order_and_render_safe_metadata_only() {
        let mut versions = (0..MAX_VERSIONS + 1)
            .rev()
            .map(|index| {
                serde_json::json!({
                    "id":format!("20261201T012345.{index:09}Z"),
                    "time":"2026-12-01T01:23:45Z",
                    "size":index,
                    "contents":"/private/configuration"
                })
            })
            .collect::<Vec<_>>();
        versions[1]["time"] = serde_json::json!("/private/configuration");
        let list = serde_json::from_value::<VersionList>(serde_json::json!({
            "versions":versions,"truncated":false
        }))
        .unwrap()
        .bounded();
        assert!(list.truncated);
        assert_eq!(list.versions.len(), MAX_VERSIONS - 1);
        assert_eq!(list.versions[0].id, "20261201T012345.000000030Z");
        assert_eq!(list.versions[0].size, 30);
        assert_eq!(list.versions[1].id, "20261201T012345.000000028Z");
    }

    #[test]
    fn history_pages_keep_version_order_and_clamp_after_refresh() {
        let mut list = VersionList {
            versions: (1..=MAX_VERSIONS)
                .rev()
                .map(|index| Version {
                    id: format!("20261201T012345.{index:09}Z"),
                    time: "2026-12-01T01:23:45Z".into(),
                    size: index as u64,
                })
                .collect(),
            truncated: true,
        };
        assert_eq!(list.page(1).rows.len(), VERSIONS_PER_PAGE);
        assert_eq!(list.page(1).rows[0].size, 30);
        assert_eq!(list.page(3).rows[0].size, 10);

        let removed = list.versions.split_off(17);
        let clamped = list.page(3);
        assert_eq!(
            (clamped.number, clamped.count, clamped.rows.len()),
            (2, 2, 7)
        );
        let remembered = clamped.number;
        list.versions.extend(removed);
        assert_eq!(list.page(remembered).rows[0].size, 20);
    }
}
