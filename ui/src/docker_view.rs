use leptos::prelude::*;
use serde::{Deserialize, de::DeserializeOwned};
use wasm_bindgen::JsValue;
use wasm_bindgen_futures::spawn_local;
use web_sys::js_sys::Date;

use crate::{
    api::{self, Error},
    list::{DEFAULT_PAGE_SIZE, filter_sorted, paginate},
};

const CONTAINERS_PATH: &str = "api/docker/containers";
const IMAGES_PATH: &str = "api/docker/images";
const IMAGE_DISK_USAGE_PATH: &str = "api/docker/disk-usage/images";
const VOLUMES_PATH: &str = "api/docker/volumes";
const NETWORKS_PATH: &str = "api/docker/networks";
const VISIBLE_IMAGE_TAGS: usize = 3;

#[derive(Deserialize)]
struct Container {
    id: String,
    names: Vec<String>,
    image: String,
    state: String,
}

impl Container {
    fn label(&self) -> &str {
        self.names
            .first()
            .map(|name| name.trim_start_matches('/'))
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| self.id.get(..12).unwrap_or("未命名容器"))
    }

    fn state_label(&self) -> &'static str {
        match self.state.as_str() {
            "created" => "已创建",
            "restarting" => "重启中",
            "running" => "运行中",
            "removing" => "移除中",
            "paused" => "已暂停",
            "exited" => "已退出",
            "dead" => "已停止",
            _ => "未知",
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Stats {
    cpu_percent: f64,
    mem_usage: u64,
    mem_limit: u64,
    mem_percent: f64,
    net_rx_bytes: u64,
    net_tx_bytes: u64,
    blk_read_bytes: u64,
    blk_write_bytes: u64,
    pids: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Image {
    id: String,
    repo_tags: Option<Vec<String>>,
    size: i64,
    containers: i64,
    dangling: bool,
}

impl Image {
    fn tags(&self) -> impl Iterator<Item = &str> {
        self.repo_tags
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|tag| tag.trim())
            .filter(|tag| !tag.is_empty() && *tag != "<none>:<none>")
    }

    fn visible_tags(&self) -> [&str; VISIBLE_IMAGE_TAGS] {
        let mut tags = self.tags();
        std::array::from_fn(|_| tags.next().unwrap_or_default())
    }

    fn state_label(&self) -> &'static str {
        if self.dangling { "悬空" } else { "带标签" }
    }
}

#[derive(Deserialize)]
struct Volume {
    name: String,
    driver: String,
}

#[derive(Deserialize)]
struct Network {
    name: String,
    driver: String,
    scope: String,
    internal: bool,
}

impl Network {
    fn internal_label(&self) -> &'static str {
        if self.internal { "是" } else { "否" }
    }
}

enum Load<T> {
    Pending,
    Ready(T),
    Failed(&'static str),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InventoryRead {
    Idle,
    Pending,
    Ready,
    Failed(&'static str),
}

struct Selection {
    name: String,
    path: String,
    snapshot: Load<Stats>,
}

#[derive(Deserialize)]
struct ImageHistoryEntry {
    created: i64,
    size: i64,
}

struct ImageHistory {
    image_index: usize,
    entries: Load<Vec<ImageHistoryEntry>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImageDiskUsage {
    total_bytes: u64,
    image_count: u64,
}

fn stats_path(id: &str) -> Option<String> {
    ((12..=64).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| format!("{CONTAINERS_PATH}/{id}/stats"))
}

fn image_history_path(id: &str) -> Option<String> {
    let id = id.strip_prefix("sha256:").unwrap_or(id);
    (id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| format!("{IMAGES_PATH}/sha256:{}/history", id.to_ascii_lowercase()))
}

fn notice(error: Error, not_found: &'static str) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "Docker 模块未启用，或当前会话无读取权限。",
        Error::Http(404) => not_found,
        Error::Http(502) => "本地 Docker 服务不可用。",
        Error::Http(503) => "Docker 读取繁忙，请稍后重试。",
        Error::Http(504) => "Docker 读取超时。",
        _ => error.notice(),
    }
}

fn load_inventory<T: DeserializeOwned + Send + Sync + 'static>(
    snapshot: RwSignal<Option<T>>,
    read: RwSignal<InventoryRead>,
    path: &'static str,
    not_found: &'static str,
) {
    if read.get_untracked() == InventoryRead::Pending {
        return;
    }
    read.set(InventoryRead::Pending);
    spawn_local(async move {
        let result = api::get(path).await;
        finish_inventory_read(snapshot, read, result, not_found);
    });
}

fn finish_inventory_read<T: Send + Sync + 'static>(
    snapshot: RwSignal<Option<T>>,
    read: RwSignal<InventoryRead>,
    result: Result<T, Error>,
    not_found: &'static str,
) {
    batch(|| {
        let state = match result {
            Ok(value) => {
                let _ = snapshot.try_set(Some(value));
                InventoryRead::Ready
            }
            Err(error) => {
                if matches!(error, Error::Http(401 | 403 | 404)) {
                    let _ = snapshot.try_set(None);
                }
                InventoryRead::Failed(notice(error, not_found))
            }
        };
        let _ = read.try_set(state);
    });
}

fn inventory_status(
    read: InventoryRead,
    has_snapshot: bool,
    loading: &'static str,
) -> impl IntoView {
    let message = match read {
        InventoryRead::Pending => Some(loading),
        InventoryRead::Failed(reason) => Some(reason),
        InventoryRead::Idle | InventoryRead::Ready => None,
    };
    message.map(|message| {
        view! {
            <p class="list-empty">{message}{has_snapshot.then_some(" 当前显示上次成功读取的结果。")}</p>
        }
    })
}

fn remember_inventory_page(filtered: Option<&[usize]>, requested_page: RwSignal<usize>) {
    let Some(filtered) = filtered else { return };
    let requested = requested_page.get_untracked();
    let page = paginate(filtered, requested, DEFAULT_PAGE_SIZE).number;
    if page != requested {
        requested_page.set(page);
    }
}

fn load_stats(
    selected: RwSignal<Option<Selection>>,
    busy: RwSignal<bool>,
    name: String,
    path: String,
) {
    busy.set(true);
    selected.set(Some(Selection {
        name: name.clone(),
        path: path.clone(),
        snapshot: Load::Pending,
    }));
    spawn_local(async move {
        let snapshot = match api::get(&path).await {
            Ok(stats) => Load::Ready(stats),
            Err(error) => Load::Failed(notice(error, "容器或统计接口不存在。")),
        };
        let _ = selected.try_set(Some(Selection {
            name,
            path,
            snapshot,
        }));
        let _ = busy.try_set(false);
    });
}

fn load_image_history(
    history: RwSignal<Option<ImageHistory>>,
    busy: RwSignal<bool>,
    image_index: usize,
    path: String,
) {
    busy.set(true);
    history.set(Some(ImageHistory {
        image_index,
        entries: Load::Pending,
    }));
    spawn_local(async move {
        let entries = match api::get(&path).await {
            Ok(entries) => Load::Ready(entries),
            Err(error) => Load::Failed(notice(error, "镜像不存在或此实例未提供层历史。")),
        };
        // Close and refresh may clear the selection while this request finishes.
        let _ = history.try_update(|history| {
            if let Some(history) = history
                && history.image_index == image_index
            {
                history.entries = entries;
            }
        });
        let _ = busy.try_set(false);
    });
}

#[component]
pub fn DockerView() -> impl IntoView {
    let containers = RwSignal::new(None::<Vec<Container>>);
    let read = RwSignal::new(InventoryRead::Idle);
    let selected = RwSignal::new(None::<Selection>);
    let stats_busy = RwSignal::new(false);
    let can_read_stats =
        Memo::new(move |_| read.get() == InventoryRead::Ready && !stats_busy.get());
    let query = RwSignal::new(String::new());
    let requested_page = RwSignal::new(1_usize);
    let matching = Memo::new(move |_| {
        containers.with(|rows| {
            rows.as_ref().map(|rows| {
                let query = query.get();
                let indexed = rows.iter().enumerate().collect::<Vec<_>>();
                filter_sorted(
                    &indexed,
                    &query,
                    |(_, row)| {
                        [
                            row.label(),
                            &row.id,
                            &row.image,
                            &row.state,
                            row.state_label(),
                        ]
                    },
                    |(_, left), (_, right)| {
                        left.label().cmp(right.label()).then(left.id.cmp(&right.id))
                    },
                )
                .into_iter()
                .map(|(index, _)| *index)
                .collect::<Vec<_>>()
            })
        })
    });
    Effect::new(move |_| {
        matching.with(|filtered| remember_inventory_page(filtered.as_deref(), requested_page));
    });
    let refresh = move || {
        load_inventory(
            containers,
            read,
            CONTAINERS_PATH,
            "此实例未提供 Docker 清单接口。",
        )
    };
    refresh();

    view! {
        <section class="overview configuration-view">
            <div class="overview-heading">
                <h1>"Docker"</h1>
                <button type="button" class="quiet" disabled=move || read.get() == InventoryRead::Pending || stats_busy.get()
                    on:click=move |_| {
                        if read.get_untracked() != InventoryRead::Pending && !stats_busy.get_untracked() {
                            selected.set(None);
                            refresh();
                        }
                    }>"刷新容器"</button>
            </div>
            <section class="module-panel configuration-panel">
                <h2>"容器"</h2>
                <div class="list-toolbar">
                    <label for="docker-container-filter">"筛选容器"</label>
                    <input id="docker-container-filter" type="search" maxlength="128"
                        prop:value=move || query.get()
                        on:input=move |event| batch(|| {
                            query.set(event_target_value(&event));
                            requested_page.set(1);
                        })/>
                </div>
                <div role="status">
                    {move || inventory_status(read.get(), containers.with(Option::is_some), "正在读取容器…")}
                </div>
                {move || matching.with(|filtered| containers.with(|rows| rows.as_ref().map(|rows|
                    container_table(rows, filtered.as_deref().unwrap_or_default(), requested_page, selected, stats_busy, can_read_stats),
                )))}
            </section>
            {move || selected.with(|selection| {
                selection.as_ref().map(|selection| {
                    let name = selection.name.clone();
                    let path = selection.path.clone();
                    let snapshot = match &selection.snapshot {
                        Load::Pending => view! { <p role="status">"正在读取统计…"</p> }.into_any(),
                        Load::Failed(reason) => view! { <p role="status">{*reason}</p> }.into_any(),
                        Load::Ready(stats) => stats_view(stats).into_any(),
                    };
                    let refresh_name = name.clone();
                    view! {
                        <section class="module-panel configuration-panel">
                            <h2>"容器统计 · "{name}</h2>
                            <div class="perf-card-body">
                                <button type="button" class="quiet" disabled=move || !can_read_stats.get()
                                    on:click=move |_| {
                                        if can_read_stats.get_untracked() {
                                            load_stats(selected, stats_busy, refresh_name.clone(), path.clone());
                                        }
                                    }>"刷新统计"</button>
                                {snapshot}
                            </div>
                        </section>
                    }
                })
            })}
            <ImageInventory/>
            <VolumeInventory/>
            <NetworkInventory/>
        </section>
    }
}

#[component]
fn ImageInventory() -> impl IntoView {
    let images = RwSignal::new(None::<Vec<Image>>);
    let read = RwSignal::new(InventoryRead::Idle);
    let disk_usage = RwSignal::new(None::<ImageDiskUsage>);
    let disk_read = RwSignal::new(InventoryRead::Idle);
    let history = RwSignal::new(None::<ImageHistory>);
    let history_busy = RwSignal::new(false);
    let history_page = RwSignal::new(1_usize);
    let query = RwSignal::new(String::new());
    let requested_page = RwSignal::new(1_usize);
    let matching = Memo::new(move |_| {
        images.with(|rows| {
            rows.as_ref()
                .map(|rows| query.with(|query| matching_images(rows, query)))
        })
    });
    Effect::new(move |_| {
        matching.with(|filtered| remember_inventory_page(filtered.as_deref(), requested_page));
    });
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="docker-images-heading">
            <h2 id="docker-images-heading">"镜像"</h2>
            <div class="list-toolbar">
                <button type="button" class="quiet" disabled=move || read.get() == InventoryRead::Pending
                    on:click=move |_| {
                        history.set(None);
                        load_inventory(images, read, IMAGES_PATH, "此实例未提供镜像清单接口。");
                    }>
                    {move || if read.get() == InventoryRead::Idle { "读取镜像" } else { "刷新镜像" }}
                </button>
                <button type="button" class="quiet"
                    disabled=move || disk_read.get() == InventoryRead::Pending
                    on:click=move |_| load_inventory(
                        disk_usage, disk_read, IMAGE_DISK_USAGE_PATH, "此实例未提供镜像磁盘占用接口。",
                    )>
                    {move || if disk_read.get() == InventoryRead::Idle { "读取磁盘占用" } else { "刷新磁盘占用" }}
                </button>
                <Show when=move || read.get() != InventoryRead::Idle>
                    <label for="docker-image-filter">"筛选镜像"</label>
                    <input id="docker-image-filter" type="search" maxlength="128"
                        prop:value=move || query.get()
                        on:input=move |event| batch(|| {
                            history.set(None);
                            query.set(event_target_value(&event));
                            requested_page.set(1);
                        })/>
                </Show>
            </div>
            <div role="status">
                {move || inventory_status(disk_read.get(), disk_usage.with(Option::is_some), "正在读取镜像磁盘占用…")}
                {move || disk_usage.with(|usage| usage.as_ref().map(|usage| view! {
                        <p>{format!("镜像磁盘占用 {}，共 {} 个镜像。", bytes_label(usage.total_bytes), usage.image_count)}</p>
                }))}
            </div>
            <div role="status">
                {move || inventory_status(read.get(), images.with(Option::is_some), "正在读取镜像…")}
            </div>
            {move || matching.with(|filtered| images.with(|rows| rows.as_ref().map(|rows|
                image_table(
                    rows, filtered.as_deref().unwrap_or_default(), requested_page,
                    read, history, history_busy, history_page,
                ),
            )))}
        </section>
    }
}

fn matching_images(images: &[Image], query: &str) -> Vec<usize> {
    let indexed = images.iter().enumerate().collect::<Vec<_>>();
    filter_sorted(
        &indexed,
        query,
        |(_, row)| {
            let [first, second, third] = row.visible_tags();
            [first, second, third, &row.id, row.state_label()]
        },
        |(_, left), (_, right)| {
            left.dangling
                .cmp(&right.dangling)
                .then_with(|| left.tags().next().cmp(&right.tags().next()))
                .then_with(|| left.id.cmp(&right.id))
        },
    )
    .into_iter()
    .map(|(index, _)| *index)
    .collect()
}

fn image_table(
    rows: &[Image],
    filtered: &[usize],
    requested: RwSignal<usize>,
    read: RwSignal<InventoryRead>,
    history: RwSignal<Option<ImageHistory>>,
    history_busy: RwSignal<bool>,
    history_page: RwSignal<usize>,
) -> AnyView {
    if rows.is_empty() {
        return view! { <p class="list-empty" role="status">"暂无镜像。"</p> }.into_any();
    }
    if filtered.is_empty() {
        return view! { <p class="list-empty" role="status">"没有匹配的镜像。"</p> }.into_any();
    }
    let page = paginate(filtered, requested.get(), DEFAULT_PAGE_SIZE);
    let rendered = page
        .rows
        .iter()
        .map(|&index| {
            let row = &rows[index];
            let id = row.id.chars().take(128).collect::<String>();
            let history_path = image_history_path(&row.id);
            let valid_id = history_path.is_some();
            let label_id = id.clone();
            let expanded = move || {
                history.with(|selection| {
                    selection.as_ref().is_some_and(|item| item.image_index == index)
                })
            };
            let action = move || if expanded() { "关闭层历史" } else { "读取层历史" };
            let tags = row
                .visible_tags()
                .into_iter()
                .filter(|tag| !tag.is_empty())
                .map(|tag| tag.chars().take(128).collect::<String>())
                .collect::<Vec<_>>();
            let tags = if tags.is_empty() {
                "—".to_owned()
            } else {
                tags.join(", ")
            };
            let more = row.tags().nth(VISIBLE_IMAGE_TAGS).is_some();
            let size = u64::try_from(row.size)
                .map(bytes_label)
                .unwrap_or_else(|_| "未知".to_owned());
            let containers = u64::try_from(row.containers)
                .map(|count| count.to_string())
                .unwrap_or_else(|_| "未知".to_owned());
            view! {
                <tr>
                    <th scope="row">{id}</th>
                    <td>{tags}{more.then(|| view! { <small>"（另有标签）"</small> })}</td>
                    <td>{size}</td><td>{containers}</td><td>{row.state_label()}</td>
                    <td>
                        <button type="button" class="quiet"
                            aria-label=move || format!("{} · {label_id}", action())
                            aria-expanded=move || expanded().to_string()
                            disabled=move || !valid_id || read.get() == InventoryRead::Pending
                                || (history_busy.get() && !expanded())
                            on:click=move |_| batch(|| {
                                if expanded() {
                                    history.set(None);
                                } else if read.get_untracked() != InventoryRead::Pending
                                    && !history_busy.get_untracked() && let Some(path) = &history_path {
                                    history_page.set(1);
                                    load_image_history(history, history_busy, index, path.clone());
                                }
                            })>{action}</button>
                    </td>
                </tr>
                {move || history.with(|selection| selection.as_ref()
                    .filter(|item| item.image_index == index)
                    .map(|item| view! {
                        <tr><td colspan="6">{image_history_view(&item.entries, history_page)}</td></tr>
                    }))}
            }
        })
        .collect_view();
    view! {
        <div class="table-scroll configuration-panel">
            <table>
                <thead><tr><th scope="col">"镜像 ID"</th><th scope="col">"标签"</th>
                    <th scope="col">"大小"</th><th scope="col">"容器数"</th><th scope="col">"状态"</th>
                    <th scope="col">"层历史"</th></tr></thead>
                <tbody>{rendered}</tbody>
            </table>
        </div>
        {list_pagination(requested, page.number, page.count, filtered.len(), "镜像分页")}
    }
    .into_any()
}

fn image_history_view(
    entries: &Load<Vec<ImageHistoryEntry>>,
    requested: RwSignal<usize>,
) -> AnyView {
    let entries = match entries {
        Load::Pending => return view! { <p role="status">"正在读取镜像层历史…"</p> }.into_any(),
        Load::Failed(reason) => return view! { <p role="status">{*reason}</p> }.into_any(),
        Load::Ready(entries) if entries.is_empty() => {
            return view! { <p role="status">"暂无镜像层历史。"</p> }.into_any();
        }
        Load::Ready(entries) => entries,
    };
    let page = paginate(entries, requested.get(), DEFAULT_PAGE_SIZE);
    let rendered = page
        .rows
        .iter()
        .map(|entry| {
            let seconds = entry.created;
            let created = (seconds != 0 && seconds.unsigned_abs() <= 8_640_000_000_000)
                .then(|| Date::new(&JsValue::from_f64(seconds as f64 * 1000.0)))
                .and_then(|date| date.to_iso_string().as_string());
            let size = u64::try_from(entry.size)
                .map(bytes_label)
                .unwrap_or_else(|_| "未知".to_owned());
            view! {
                <tr><td>{created.map_or_else(
                    || "未知".into_any(),
                    |created| {
                        let label = created.clone();
                        view! { <time datetime=created>{label}</time> }.into_any()
                    },
                )}</td><td>{size}</td></tr>
            }
        })
        .collect_view();
    view! {
        <table aria-label="镜像层历史">
            <thead><tr><th scope="col">"创建时间（UTC）"</th><th scope="col">"大小"</th></tr></thead>
            <tbody>{rendered}</tbody>
        </table>
        {list_pagination(requested, page.number, page.count, entries.len(), "镜像层历史分页")}
    }.into_any()
}

#[component]
fn VolumeInventory() -> impl IntoView {
    let volumes = RwSignal::new(None::<Vec<Volume>>);
    let read = RwSignal::new(InventoryRead::Idle);
    let query = RwSignal::new(String::new());
    let requested_page = RwSignal::new(1_usize);
    let matching = Memo::new(move |_| {
        volumes.with(|rows| {
            rows.as_ref()
                .map(|rows| query.with(|query| matching_volumes(rows, query)))
        })
    });
    Effect::new(move |_| {
        matching.with(|filtered| remember_inventory_page(filtered.as_deref(), requested_page));
    });

    view! {
        <section class="module-panel configuration-panel" aria-labelledby="docker-volumes-heading">
            <h2 id="docker-volumes-heading">"卷"</h2>
            <div class="list-toolbar">
                <button type="button" class="quiet"
                    disabled=move || read.get() == InventoryRead::Pending
                    on:click=move |_| load_inventory(volumes, read, VOLUMES_PATH, "此实例未提供卷清单接口。")>
                    {move || if read.get() == InventoryRead::Idle { "读取卷" } else { "刷新卷" }}
                </button>
                <Show when=move || read.get() != InventoryRead::Idle>
                    <label for="docker-volume-filter">"筛选卷"</label>
                    <input id="docker-volume-filter" type="search" maxlength="128"
                        prop:value=move || query.get()
                        on:input=move |event| batch(|| {
                            query.set(event_target_value(&event));
                            requested_page.set(1);
                        })/>
                </Show>
            </div>
            <div role="status">
                {move || inventory_status(read.get(), volumes.with(Option::is_some), "正在读取卷…")}
            </div>
            {move || matching.with(|filtered| volumes.with(|rows| rows.as_ref().map(|rows|
                volume_table(rows, filtered.as_deref().unwrap_or_default(), requested_page),
            )))}
        </section>
    }
}

fn matching_volumes(volumes: &[Volume], query: &str) -> Vec<usize> {
    let indexed = volumes.iter().enumerate().collect::<Vec<_>>();
    filter_sorted(
        &indexed,
        query,
        |(_, row)| [row.name.as_str(), row.driver.as_str()],
        |(_, left), (_, right)| {
            left.name
                .cmp(&right.name)
                .then_with(|| left.driver.cmp(&right.driver))
        },
    )
    .into_iter()
    .map(|(index, _)| *index)
    .collect()
}

fn volume_table(rows: &[Volume], filtered: &[usize], requested: RwSignal<usize>) -> AnyView {
    if rows.is_empty() {
        return view! { <p class="list-empty" role="status">"暂无卷。"</p> }.into_any();
    }
    if filtered.is_empty() {
        return view! { <p class="list-empty" role="status">"没有匹配的卷。"</p> }.into_any();
    }
    let page = paginate(filtered, requested.get(), DEFAULT_PAGE_SIZE);
    let rendered = page
        .rows
        .iter()
        .map(|&index| {
            let row = &rows[index];
            let name = row.name.chars().take(255).collect::<String>();
            let driver = row.driver.chars().take(255).collect::<String>();
            view! { <tr><th scope="row">{name}</th><td>{driver}</td></tr> }
        })
        .collect_view();
    view! {
        <div class="table-scroll configuration-panel">
            <table>
                <thead><tr><th scope="col">"卷名称"</th><th scope="col">"驱动"</th></tr></thead>
                <tbody>{rendered}</tbody>
            </table>
        </div>
        {list_pagination(requested, page.number, page.count, filtered.len(), "卷分页")}
    }
    .into_any()
}

#[component]
fn NetworkInventory() -> impl IntoView {
    let networks = RwSignal::new(None::<Vec<Network>>);
    let read = RwSignal::new(InventoryRead::Idle);
    let query = RwSignal::new(String::new());
    let requested_page = RwSignal::new(1_usize);
    let matching = Memo::new(move |_| {
        networks.with(|rows| {
            rows.as_ref()
                .map(|rows| query.with(|query| matching_networks(rows, query)))
        })
    });
    Effect::new(move |_| {
        matching.with(|filtered| remember_inventory_page(filtered.as_deref(), requested_page));
    });

    view! {
        <section class="module-panel configuration-panel" aria-labelledby="docker-networks-heading">
            <h2 id="docker-networks-heading">"网络"</h2>
            <div class="list-toolbar">
                <button type="button" class="quiet"
                    disabled=move || read.get() == InventoryRead::Pending
                    on:click=move |_| load_inventory(networks, read, NETWORKS_PATH, "此实例未提供网络清单接口。")>
                    {move || if read.get() == InventoryRead::Idle { "读取网络" } else { "刷新网络" }}
                </button>
                <Show when=move || read.get() != InventoryRead::Idle>
                    <label for="docker-network-filter">"筛选网络"</label>
                    <input id="docker-network-filter" type="search" maxlength="128"
                        prop:value=move || query.get()
                        on:input=move |event| batch(|| {
                            query.set(event_target_value(&event));
                            requested_page.set(1);
                        })/>
                </Show>
            </div>
            <div role="status">
                {move || inventory_status(read.get(), networks.with(Option::is_some), "正在读取网络…")}
            </div>
            {move || matching.with(|filtered| networks.with(|rows| rows.as_ref().map(|rows|
                network_table(rows, filtered.as_deref().unwrap_or_default(), requested_page),
            )))}
        </section>
    }
}

fn matching_networks(networks: &[Network], query: &str) -> Vec<usize> {
    let indexed = networks.iter().enumerate().collect::<Vec<_>>();
    filter_sorted(
        &indexed,
        query,
        |(_, row)| {
            [
                row.name.as_str(),
                row.driver.as_str(),
                row.scope.as_str(),
                row.internal_label(),
            ]
        },
        |(_, left), (_, right)| {
            left.name
                .cmp(&right.name)
                .then_with(|| left.driver.cmp(&right.driver))
                .then_with(|| left.scope.cmp(&right.scope))
        },
    )
    .into_iter()
    .map(|(index, _)| *index)
    .collect()
}

fn network_table(rows: &[Network], filtered: &[usize], requested: RwSignal<usize>) -> AnyView {
    if rows.is_empty() {
        return view! { <p class="list-empty" role="status">"暂无网络。"</p> }.into_any();
    }
    if filtered.is_empty() {
        return view! { <p class="list-empty" role="status">"没有匹配的网络。"</p> }.into_any();
    }
    let page = paginate(filtered, requested.get(), DEFAULT_PAGE_SIZE);
    let rendered = page.rows.iter().map(|&index| {
        let row = &rows[index];
        let name = row.name.chars().take(255).collect::<String>();
        let driver = row.driver.chars().take(255).collect::<String>();
        let scope = row.scope.chars().take(255).collect::<String>();
        view! {
            <tr><th scope="row">{name}</th><td>{driver}</td><td>{scope}</td><td>{row.internal_label()}</td></tr>
        }
    }).collect_view();
    view! {
        <div class="table-scroll configuration-panel">
            <table>
                <thead><tr><th scope="col">"网络名称"</th><th scope="col">"驱动"</th>
                    <th scope="col">"作用域"</th><th scope="col">"内部网络"</th></tr></thead>
                <tbody>{rendered}</tbody>
            </table>
        </div>
        {list_pagination(requested, page.number, page.count, filtered.len(), "网络分页")}
    }
    .into_any()
}

fn container_table(
    rows: &[Container],
    filtered: &[usize],
    requested: RwSignal<usize>,
    selected: RwSignal<Option<Selection>>,
    stats_busy: RwSignal<bool>,
    can_read_stats: Memo<bool>,
) -> AnyView {
    if rows.is_empty() {
        return view! { <p class="list-empty" role="status">"暂无容器。"</p> }.into_any();
    }
    if filtered.is_empty() {
        return view! { <p class="list-empty" role="status">"没有匹配的容器。"</p> }.into_any();
    }
    let page = paginate(filtered, requested.get(), DEFAULT_PAGE_SIZE);
    let rendered = page
        .rows
        .iter()
        .map(|&index| &rows[index])
        .map(|item| {
            let name = item.label().chars().take(255).collect::<String>();
            let selected_name = name.clone();
            let image = item.image.chars().take(255).collect::<String>();
            let state = item.state_label();
            let path = stats_path(&item.id);
            let valid = path.is_some();
            let action_label = format!("读取统计 · {name}");
            view! {
                <tr>
                    <th scope="row">{name}</th><td>{image}</td><td>{state}</td>
                    <td>
                        <button type="button" class="quiet" aria-label=action_label
                            disabled=move || !valid || !can_read_stats.get()
                            on:click=move |_| {
                                if can_read_stats.get_untracked() && let Some(path) = &path {
                                    load_stats(selected, stats_busy, selected_name.clone(), path.clone());
                                }
                            }>"读取统计"</button>
                    </td>
                </tr>
            }
        })
        .collect_view();
    view! {
        <div class="table-scroll configuration-panel">
            <table>
                <thead><tr><th scope="col">"容器名称"</th><th scope="col">"镜像"</th>
                    <th scope="col">"状态"</th><th scope="col">"统计"</th></tr></thead>
                <tbody>{rendered}</tbody>
            </table>
        </div>
        {list_pagination(requested, page.number, page.count, filtered.len(), "容器分页")}
    }
    .into_any()
}

fn list_pagination(
    requested: RwSignal<usize>,
    current: usize,
    count: usize,
    total: usize,
    label: &'static str,
) -> impl IntoView {
    let summary = format!("第 {current} / {count} 页，共 {total} 项");
    view! {
        <div class="list-pagination" aria-label=label>
            <span role="status">{summary}</span>
            <button type="button" class="quiet" disabled={current <= 1}
                on:click=move |_| requested.set(current.saturating_sub(1))>"上一页"</button>
            <button type="button" class="quiet" disabled={current >= count}
                on:click=move |_| requested.set(current.saturating_add(1))>"下一页"</button>
        </div>
    }
}

fn bytes_label(bytes: u64) -> String {
    let unit = [
        (1_u64 << 40, "TiB"),
        (1 << 30, "GiB"),
        (1 << 20, "MiB"),
        (1 << 10, "KiB"),
    ];
    unit.into_iter()
        .find(|(scale, _)| bytes >= *scale)
        .map_or_else(
            || format!("{bytes} B"),
            |(scale, unit)| format!("{:.1} {unit}", bytes as f64 / scale as f64),
        )
}

fn stats_view(stats: &Stats) -> impl IntoView + use<> {
    let memory = if stats.mem_limit == 0 {
        bytes_label(stats.mem_usage)
    } else {
        format!(
            "{} / {} ({:.1}%)",
            bytes_label(stats.mem_usage),
            bytes_label(stats.mem_limit),
            stats.mem_percent
        )
    };
    let network = format!(
        "接收 {} / 发送 {}",
        bytes_label(stats.net_rx_bytes),
        bytes_label(stats.net_tx_bytes)
    );
    let io = format!(
        "读取 {} / 写入 {}",
        bytes_label(stats.blk_read_bytes),
        bytes_label(stats.blk_write_bytes)
    );
    view! {
        <dl class="perf-readings">
            <div><dt>"CPU"</dt><dd>{format!("{:.1}%", stats.cpu_percent)}</dd></div>
            <div><dt>"内存"</dt><dd>{memory}</dd></div>
            <div><dt>"网络"</dt><dd>{network}</dd></div>
            <div><dt>"块 I/O"</dt><dd>{io}</dd></div>
            <div><dt>"进程数"</dt><dd>{stats.pids}</dd></div>
        </dl>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_retains_the_clamped_page_across_failures_and_growth() {
        Owner::new().with(|| {
            let requested_page = RwSignal::new(3);
            let matches = (0..125).collect::<Vec<_>>();

            remember_inventory_page(None, requested_page);
            assert_eq!(requested_page.get_untracked(), 3);
            remember_inventory_page(Some(&matches[..75]), requested_page);
            assert_eq!(requested_page.get_untracked(), 2);
            remember_inventory_page(Some(&matches), requested_page);
            assert_eq!(requested_page.get_untracked(), 2);
            remember_inventory_page(Some(&[]), requested_page);
            assert_eq!(requested_page.get_untracked(), 1);
        });
    }

    #[test]
    fn inventory_preserves_snapshots_on_failure_and_clears_on_access_or_endpoint_loss() {
        Owner::new().with(|| {
            let snapshot = RwSignal::new(None::<Vec<u8>>);
            let read = RwSignal::new(InventoryRead::Pending);
            let not_found = "fixture not found";
            finish_inventory_read(snapshot, read, Err(Error::Http(502)), not_found);
            assert_eq!(snapshot.get_untracked(), None);

            finish_inventory_read(snapshot, read, Ok(vec![1, 2]), not_found);
            for error in [
                Error::Http(502),
                Error::Http(503),
                Error::Http(504),
                Error::Connection,
            ] {
                finish_inventory_read(snapshot, read, Err(error), not_found);
                assert_eq!(snapshot.get_untracked(), Some(vec![1, 2]));
                assert!(matches!(read.get_untracked(), InventoryRead::Failed(_)));
            }

            for status in [401, 403, 404] {
                finish_inventory_read(snapshot, read, Ok(vec![3]), not_found);
                finish_inventory_read(snapshot, read, Err(Error::Http(status)), not_found);
                assert_eq!(snapshot.get_untracked(), None);
            }
            finish_inventory_read(snapshot, read, Ok(Vec::new()), not_found);
            assert_eq!(snapshot.get_untracked(), Some(Vec::new()));
            assert!(matches!(read.get_untracked(), InventoryRead::Ready));
        });
    }

    #[test]
    fn stats_requests_only_use_hexadecimal_container_ids() {
        assert_eq!(
            stats_path("0123456789ab").as_deref(),
            Some("api/docker/containers/0123456789ab/stats")
        );
        assert!(stats_path(&"F".repeat(64)).is_some());
        for bad in [
            "",
            "0123456789a",
            "0123456789a/extra",
            "0123456789a%2f",
            "0123456789ag",
        ] {
            assert!(stats_path(bad).is_none());
        }
        assert!(stats_path(&"0".repeat(65)).is_none());
    }

    #[test]
    fn image_history_requests_only_use_full_sha256_ids() {
        let hex = "aF".repeat(32);
        let expected = format!(
            "api/docker/images/sha256:{}/history",
            hex.to_ascii_lowercase()
        );
        assert_eq!(image_history_path(&hex).as_deref(), Some(expected.as_str()));
        assert_eq!(
            image_history_path(&format!("sha256:{hex}")).as_deref(),
            Some(expected.as_str())
        );
        for invalid in [
            "local/image:latest".to_owned(),
            format!("sha512:{hex}"),
            hex[..63].to_owned(),
            format!("{hex}/history"),
            format!("{}%2f", &hex[..61]),
            format!("{}?", &hex[..63]),
        ] {
            assert!(image_history_path(&invalid).is_none());
        }
    }

    #[test]
    fn image_disk_usage_uses_the_engine_aggregate() {
        let usage: ImageDiskUsage = serde_json::from_str(
            r#"{"totalBytes":49152,"imageCount":2,"images":[{"size":32768},{"size":32768}]}"#,
        )
        .unwrap();
        assert_eq!(bytes_label(usage.total_bytes), "48.0 KiB");
        assert_eq!(usage.image_count, 2);
    }

    #[test]
    fn image_inventory_filters_only_visible_tags_and_safe_metadata() {
        let rows: Vec<Image> = serde_json::from_str(
            r#"[
                {"id":"sha256:b","repoTags":["beta:latest"],"size":5,"containers":2,"dangling":false},
                {"id":"sha256:a","repoTags":["<none>:<none>","alpha:stable","alpha:latest","alpha:backup","alpha:hidden"],"size":4,"containers":1,"dangling":false},
                {"id":"sha256:c","repoTags":null,"size":3,"containers":-1,"dangling":true}
            ]"#,
        )
        .unwrap();
        assert_eq!(
            rows[1].visible_tags(),
            ["alpha:stable", "alpha:latest", "alpha:backup"]
        );
        assert!(rows[1].tags().nth(VISIBLE_IMAGE_TAGS).is_some());
        assert_eq!(matching_images(&rows, ""), [1, 0, 2]);
        assert_eq!(matching_images(&rows, "LATEST"), [1, 0]);
        assert_eq!(matching_images(&rows, "sha256:c"), [2]);
        assert_eq!(matching_images(&rows, "悬空"), [2]);
        assert!(matching_images(&rows, "hidden").is_empty());
    }

    #[test]
    fn volume_inventory_filters_and_orders_only_visible_metadata() {
        let rows: Vec<Volume> = serde_json::from_str(
            r#"[
                {"name":"z-cache","driver":"local","mountpoint":"/private/fixture"},
                {"name":"archive","driver":"vendor/plugin:1"},
                {"name":"a-cache","driver":"local"}
            ]"#,
        )
        .unwrap();
        assert_eq!(matching_volumes(&rows, ""), [2, 1, 0]);
        assert_eq!(matching_volumes(&rows, " CACHE "), [2, 0]);
        assert_eq!(matching_volumes(&rows, "vendor/plugin:1"), [1]);
        assert!(matching_volumes(&rows, "fixture").is_empty());
    }

    #[test]
    fn network_inventory_filters_and_orders_only_visible_metadata() {
        let rows: Vec<Network> = serde_json::from_str(
            r#"[
                {"name":"z-public","driver":"bridge","scope":"local","internal":false},
                {"name":"a-overlay","driver":"overlay","scope":"swarm","internal":true,
                    "ipam":{"subnet":"192.0.2.0/24"},"containers":["private-fixture"]},
                {"name":"a-local","driver":"bridge","scope":"local","internal":true}
            ]"#,
        )
        .unwrap();
        assert_eq!(matching_networks(&rows, ""), [2, 1, 0]);
        assert_eq!(matching_networks(&rows, " BRIDGE "), [2, 0]);
        assert_eq!(matching_networks(&rows, "SWARM"), [1]);
        assert_eq!(matching_networks(&rows, "是"), [2, 1]);
        assert!(matching_networks(&rows, "192.0.2").is_empty());
        assert!(matching_networks(&rows, "fixture").is_empty());
    }
}
