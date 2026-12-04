use std::{cmp::Ordering, num::NonZeroU32};

use leptos::prelude::*;
use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use wasm_bindgen::JsValue;
use wasm_bindgen_futures::spawn_local;
use web_sys::js_sys::Date;

use crate::{
    api::{self, Error},
    list::{DEFAULT_PAGE_SIZE, filter_sorted, paginate},
};

mod compose;
mod stop;

const CONTAINERS_PATH: &str = "api/docker/containers";
const CONTAINER_LIST_NOT_FOUND: &str = "此实例未提供 Docker 清单接口。";
const ENGINE_PATH: &str = "api/docker/info";
const IMAGES_PATH: &str = "api/docker/images";
const IMAGE_LIST_NOT_FOUND: &str = "此实例未提供镜像清单接口。";
const IMAGE_DISK_USAGE_PATH: &str = "api/docker/disk-usage/images";
const VOLUMES_PATH: &str = "api/docker/volumes";
const NETWORKS_PATH: &str = "api/docker/networks";
const VISIBLE_IMAGE_TAGS: usize = 3;
const MAX_VISIBLE_CONTAINER_PORTS: usize = 50;
const MAX_CONTAINER_PROCESSES: usize = 1_000;
const MAX_CONTAINER_EVENTS: usize = 32;

#[derive(Deserialize)]
struct Container {
    id: String,
    names: Vec<String>,
    image: String,
    #[serde(default, rename = "imageId", deserialize_with = "read_image_digest")]
    image_id: Option<String>,
    created: Option<i64>,
    state: String,
    #[serde(default, deserialize_with = "classify_container_status")]
    status: ContainerStatus,
    #[serde(default, deserialize_with = "read_container_ports")]
    ports: Option<ContainerPorts>,
}

impl Container {
    fn label(&self) -> &str {
        self.names
            .first()
            .map(|name| name.trim_start_matches('/'))
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| self.id.get(..12).unwrap_or("未命名容器"))
    }
}

#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
struct ContainerPort {
    #[serde(default)]
    private_port: u16,
    #[serde(default)]
    kind: PortProtocol,
    public_port: Option<u16>,
}

#[derive(Default, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
enum PortProtocol {
    Tcp,
    Udp,
    Sctp,
    #[default]
    #[serde(other)]
    Unknown,
}

impl PortProtocol {
    fn label(&self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Sctp => "SCTP",
            Self::Unknown => "未知",
        }
    }
}

struct ContainerPorts {
    entries: Box<[ContainerPort]>,
    omitted: usize,
}

fn read_container_ports<'de, D: Deserializer<'de>>(
    value: D,
) -> Result<Option<ContainerPorts>, D::Error> {
    Ok(
        Option::<Vec<ContainerPort>>::deserialize(value)?.map(|mut entries| {
            entries.retain_mut(|port| {
                port.public_port = port.public_port.filter(|port| *port != 0);
                port.private_port != 0 && port.kind != PortProtocol::Unknown
            });
            // Multiple host addresses can describe the same published port pair.
            entries.sort_unstable();
            entries.dedup();
            let omitted = entries.len().saturating_sub(MAX_VISIBLE_CONTAINER_PORTS);
            entries.truncate(MAX_VISIBLE_CONTAINER_PORTS);
            ContainerPorts {
                entries: entries.into_boxed_slice(),
                omitted,
            }
        }),
    )
}

#[derive(Default, PartialEq, Eq)]
enum ContainerStatus {
    #[default]
    Normal,
    Unhealthy,
    FailedExit,
}

fn classify_container_status<'de, D: Deserializer<'de>>(
    value: D,
) -> Result<ContainerStatus, D::Error> {
    let status = Option::<String>::deserialize(value)?.unwrap_or_default();
    let unhealthy = b"(unhealthy)";
    if status
        .as_bytes()
        .windows(unhealthy.len())
        .any(|part| part.eq_ignore_ascii_case(unhealthy))
    {
        return Ok(ContainerStatus::Unhealthy);
    }
    let failed_exit = status
        .strip_prefix("Exited (")
        .and_then(|rest| rest.split_once(')'))
        .and_then(|(code, _)| code.trim().parse::<i32>().ok())
        .is_some_and(|code| code != 0);
    Ok(if failed_exit {
        ContainerStatus::FailedExit
    } else {
        ContainerStatus::Normal
    })
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum ContainerFilter {
    #[default]
    All,
    Running,
    Stopped,
    Abnormal,
}

impl ContainerFilter {
    const OPTIONS: [(Self, &'static str, &'static str); 4] = [
        (Self::All, "all", "全部状态"),
        (Self::Running, "running", "运行中"),
        (Self::Stopped, "stopped", "已停止"),
        (Self::Abnormal, "abnormal", "异常"),
    ];

    fn matches(self, row: &Container) -> bool {
        match self {
            Self::All => true,
            Self::Running => row.state.eq_ignore_ascii_case("running"),
            Self::Stopped => !row.state.eq_ignore_ascii_case("running"),
            Self::Abnormal => {
                row.state.eq_ignore_ascii_case("restarting")
                    || row.state.eq_ignore_ascii_case("dead")
                    || row.status == ContainerStatus::Unhealthy
                    || (row.state.eq_ignore_ascii_case("exited")
                        && row.status == ContainerStatus::FailedExit)
            }
        }
    }
}

fn container_state_label(state: &str) -> &'static str {
    match state {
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

impl Stats {
    fn checked(self) -> Result<Self, Error> {
        if [self.cpu_percent, self.mem_percent]
            .into_iter()
            .all(|value| value.is_finite() && value >= 0.0)
        {
            Ok(self)
        } else {
            Err(Error::BadResponse)
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ContainerProcess {
    pid: NonZeroU32,
    parent_pid: u32,
    resident_bytes: u64,
}

fn process_snapshot(rows: Vec<ContainerProcess>) -> Result<ContainerSnapshot, Error> {
    if rows.len() > MAX_CONTAINER_PROCESSES {
        return Err(Error::BadResponse);
    }
    Ok(ContainerSnapshot::Processes(rows))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ContainerEventHistory {
    container_id: String,
    events: Vec<ContainerEvent>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContainerEvent {
    at: String,
    action: LifecycleAction,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum LifecycleAction {
    Create,
    Start,
    Stop,
    Restart,
    Die,
    Kill,
    Oom,
    Pause,
    Unpause,
    Destroy,
}

impl LifecycleAction {
    fn label(&self) -> &'static str {
        match self {
            Self::Create => "创建",
            Self::Start => "启动",
            Self::Stop => "停止",
            Self::Restart => "重启",
            Self::Die => "退出",
            Self::Kill => "发送信号",
            Self::Oom => "内存不足",
            Self::Pause => "暂停",
            Self::Unpause => "恢复运行",
            Self::Destroy => "删除",
        }
    }
}

fn event_snapshot(history: ContainerEventHistory, id: &str) -> Result<ContainerSnapshot, Error> {
    if !matching_container_id(&history.container_id, id)
        || history.events.len() > MAX_CONTAINER_EVENTS
        || history
            .events
            .iter()
            .any(|row| api::utc_timestamp(&row.at).is_none())
    {
        return Err(Error::BadResponse);
    }
    Ok(ContainerSnapshot::Events(history.events))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContainerDetails {
    id: String,
    #[serde(default, deserialize_with = "read_image_digest")]
    image_id: Option<String>,
    #[serde(default, deserialize_with = "api::read_utc_timestamp")]
    created_at: Option<String>,
    state: ContainerDetailState,
    restart_count: u64,
    resources: ResourceLimits,
    #[serde(default)]
    stop_available: bool,
    #[serde(default)]
    restart_available: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContainerDetailState {
    status: String,
    #[serde(default, deserialize_with = "api::read_utc_timestamp")]
    started_at: Option<String>,
    oom_killed: bool,
    exit_code: i64,
    health: Option<ContainerHealth>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContainerHealth {
    status: String,
    failing_streak: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResourceLimits {
    memory: Option<i64>,
    nano_cpus: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Image {
    id: String,
    #[serde(default, deserialize_with = "image_repo_tags")]
    repo_tags: Vec<String>,
    size: i64,
    containers: i64,
    dangling: bool,
}

fn image_repo_tags<'de, D: Deserializer<'de>>(value: D) -> Result<Vec<String>, D::Error> {
    let mut tags = Option::<Vec<String>>::deserialize(value)?.unwrap_or_default();
    tags.retain(|tag| {
        let tag = tag.trim();
        !tag.is_empty() && tag != "<none>:<none>"
    });
    Ok(tags)
}

impl Image {
    fn tags(&self) -> impl Iterator<Item = &str> {
        self.repo_tags.iter().map(|tag| tag.trim())
    }

    fn visible_tags(&self) -> [&str; VISIBLE_IMAGE_TAGS] {
        let mut tags = self.tags();
        std::array::from_fn(|_| tags.next().unwrap_or_default())
    }

    fn extra_tags(&self) -> &[String] {
        &self.repo_tags[self.repo_tags.len().min(VISIBLE_IMAGE_TAGS)..]
    }

    fn state_label(&self) -> &'static str {
        if self.dangling { "悬空" } else { "带标签" }
    }
}

#[derive(Clone, Copy)]
enum ImageSort {
    Default,
    Size,
    Containers,
}

impl ImageSort {
    fn compare(self, left: &Image, right: &Image) -> Ordering {
        let order = match self {
            Self::Default => Ordering::Equal,
            Self::Size => u64::try_from(right.size)
                .ok()
                .cmp(&u64::try_from(left.size).ok()),
            Self::Containers => u64::try_from(right.containers)
                .ok()
                .cmp(&u64::try_from(left.containers).ok()),
        };
        order
            .then_with(|| left.dangling.cmp(&right.dangling))
            .then_with(|| left.tags().next().cmp(&right.tags().next()))
            .then_with(|| left.id.cmp(&right.id))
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

#[derive(Clone, PartialEq, Eq)]
struct ContainerTarget {
    id: String,
    name: String,
    kind: ContainerRead,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ContainerRead {
    Details,
    Stats,
    Processes,
    Events,
}

impl ContainerRead {
    const OPTIONS: [Self; 4] = [Self::Details, Self::Stats, Self::Processes, Self::Events];

    fn label(self) -> &'static str {
        match self {
            Self::Details => "详情",
            Self::Stats => "统计",
            Self::Processes => "进程",
            Self::Events => "事件",
        }
    }

    fn accepts_id(self, id: &str) -> bool {
        valid_container_id(id)
            && (!matches!(self, Self::Processes | Self::Events) || id.len() == 64)
    }

    fn path(self, id: &str) -> Option<String> {
        self.accepts_id(id).then(|| {
            let suffix = match self {
                Self::Details => "",
                Self::Stats => "/stats",
                Self::Processes => "/processes",
                Self::Events => "/events",
            };
            format!("{CONTAINERS_PATH}/{id}{suffix}")
        })
    }
}

enum ContainerSnapshot {
    Details(ContainerDetails),
    Stats(Stats),
    Processes(Vec<ContainerProcess>),
    Events(Vec<ContainerEvent>),
}

struct Selection {
    target: ContainerTarget,
    snapshot: Load<ContainerSnapshot>,
}

#[derive(Deserialize)]
struct ImageHistoryEntry {
    created: i64,
    size: i64,
}

#[derive(Deserialize)]
struct ImageDetails {
    id: String,
    os: Option<String>,
    architecture: Option<String>,
    variant: Option<String>,
    created: Option<String>,
    size: Option<u64>,
}

impl ImageDetails {
    fn validate_identity(self, id: &str) -> Result<Self, Error> {
        if self.id == id {
            Ok(self)
        } else {
            Err(Error::BadResponse)
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ImageRead {
    Platform,
    History,
}

impl ImageRead {
    fn action(self, expanded: bool) -> &'static str {
        match (self, expanded) {
            (Self::Platform, false) => "读取镜像平台",
            (Self::Platform, true) => "关闭镜像平台",
            (Self::History, false) => "读取层历史",
            (Self::History, true) => "关闭层历史",
        }
    }

    fn path(self, id: &str) -> String {
        match self {
            Self::Platform => format!("{IMAGES_PATH}/{id}"),
            Self::History => format!("{IMAGES_PATH}/{id}/history"),
        }
    }
}

enum ImageSnapshot {
    Platform(ImageDetails),
    History(Vec<ImageHistoryEntry>),
}

struct ImageSelection {
    image_index: usize,
    kind: ImageRead,
    snapshot: Load<ImageSnapshot>,
}

#[derive(Clone, Copy)]
struct ImagePanels {
    images: RwSignal<Option<Vec<Image>>>,
    read: RwSignal<InventoryRead>,
    tags: RwSignal<Option<usize>>,
    tags_page: RwSignal<usize>,
    selection: RwSignal<Option<ImageSelection>>,
    history_page: RwSignal<usize>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImageDiskUsage {
    total_bytes: u64,
    image_count: u64,
}

#[derive(Deserialize)]
struct EngineSnapshot {
    info: EngineCounts,
    version: EngineVersion,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EngineCounts {
    containers: u64,
    containers_running: u64,
    containers_paused: u64,
    containers_stopped: u64,
    images: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EngineVersion {
    version: String,
    api_version: String,
}

fn valid_container_id(id: &str) -> bool {
    (12..=64).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn matching_container_id(actual: &str, requested: &str) -> bool {
    actual.len() == 64
        && valid_container_id(actual)
        && actual
            .get(..requested.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(requested))
}

fn image_digest(id: &str) -> Option<String> {
    let id = id.strip_prefix("sha256:").unwrap_or(id);
    (id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| format!("sha256:{}", id.to_ascii_lowercase()))
}

fn read_image_digest<'de, D: Deserializer<'de>>(value: D) -> Result<Option<String>, D::Error> {
    Ok(Option::<String>::deserialize(value)?
        .as_deref()
        .and_then(image_digest))
}

fn image_read_matches_row(read: InventoryRead, rows: &[Image], index: usize, id: &str) -> bool {
    read == InventoryRead::Ready
        && rows
            .get(index)
            .and_then(|row| image_digest(&row.id))
            .as_deref()
            == Some(id)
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

fn load_container_selection(
    target: ContainerTarget,
    selected: RwSignal<Option<Selection>>,
    busy: RwSignal<bool>,
    containers: RwSignal<Option<Vec<Container>>>,
    read: RwSignal<InventoryRead>,
) {
    if read.get_untracked() != InventoryRead::Ready || busy.get_untracked() {
        return;
    }
    let Some(path) = target.kind.path(&target.id) else {
        return;
    };
    busy.set(true);
    selected.set(Some(Selection {
        target: target.clone(),
        snapshot: Load::Pending,
    }));
    spawn_local(async move {
        let result = match target.kind {
            ContainerRead::Details => {
                api::get::<ContainerDetails>(&path)
                    .await
                    .and_then(|details| {
                        if matching_container_id(&details.id, &target.id) {
                            Ok(ContainerSnapshot::Details(details))
                        } else {
                            Err(Error::BadResponse)
                        }
                    })
            }
            ContainerRead::Stats => api::get::<Stats>(&path)
                .await
                .and_then(Stats::checked)
                .map(ContainerSnapshot::Stats),
            ContainerRead::Processes => api::get(&path).await.and_then(process_snapshot),
            ContainerRead::Events => api::get(&path)
                .await
                .and_then(|history| event_snapshot(history, &target.id)),
        };
        batch(|| {
            match result {
                Err(error @ Error::Http(401 | 403)) => {
                    let _ = selected.try_set(None);
                    finish_inventory_read(containers, read, Err(error), CONTAINER_LIST_NOT_FOUND);
                }
                result => {
                    let _ = selected.try_update(|selection| {
                        if let Some(selection) = selection
                            && selection.target == target
                        {
                            let not_found = match target.kind {
                                ContainerRead::Details => "容器或详情接口不存在。",
                                ContainerRead::Stats => "容器或统计接口不存在。",
                                ContainerRead::Processes => "容器或进程接口不存在。",
                                ContainerRead::Events => "容器或事件接口不存在。",
                            };
                            selection.snapshot = match result {
                                Ok(snapshot) => Load::Ready(snapshot),
                                Err(error) => Load::Failed(notice(error, not_found)),
                            };
                        }
                    });
                }
            }
            let _ = busy.try_set(false);
        });
    });
}

fn load_image_selection(
    selection: RwSignal<Option<ImageSelection>>,
    busy: RwSignal<bool>,
    images: RwSignal<Option<Vec<Image>>>,
    read: RwSignal<InventoryRead>,
    image_index: usize,
    kind: ImageRead,
    id: String,
) {
    busy.set(true);
    selection.set(Some(ImageSelection {
        image_index,
        kind,
        snapshot: Load::Pending,
    }));
    spawn_local(async move {
        let path = kind.path(&id);
        let result = match kind {
            ImageRead::Platform => api::get::<ImageDetails>(&path)
                .await
                .and_then(|platform| platform.validate_identity(&id))
                .map(ImageSnapshot::Platform),
            ImageRead::History => api::get(&path).await.map(ImageSnapshot::History),
        };
        batch(|| {
            // Closing, filtering or refreshing can invalidate this response.
            let denied = selection
                .try_update(|selection| {
                    let item = selection
                        .as_mut()
                        .filter(|item| item.image_index == image_index && item.kind == kind)?;
                    match result {
                        Err(error @ Error::Http(401 | 403)) => {
                            *selection = None;
                            Some(error)
                        }
                        result => {
                            item.snapshot = match result {
                                Ok(snapshot) => Load::Ready(snapshot),
                                Err(error) => Load::Failed(notice(
                                    error,
                                    match kind {
                                        ImageRead::Platform => {
                                            "镜像不存在或此实例未提供镜像详情接口。"
                                        }
                                        ImageRead::History => "镜像不存在或此实例未提供层历史。",
                                    },
                                )),
                            };
                            None
                        }
                    }
                })
                .flatten();
            if let Some(error) = denied {
                finish_inventory_read(images, read, Err(error), IMAGE_LIST_NOT_FOUND);
            }
            let _ = busy.try_set(false);
        });
    });
}

#[component]
pub fn DockerView(administrator: bool) -> impl IntoView {
    let containers = RwSignal::new(None::<Vec<Container>>);
    let read = RwSignal::new(InventoryRead::Idle);
    let selected = RwSignal::new(None::<Selection>);
    let selection_busy = RwSignal::new(false);
    let action_notice = RwSignal::new(None);
    let lifecycle = stop::Editor {
        containers,
        read,
        selected,
        busy: selection_busy,
        notice: action_notice,
    };
    let can_read_selection =
        Memo::new(move |_| read.get() == InventoryRead::Ready && !selection_busy.get());
    let select = Callback::new(move |target| {
        load_container_selection(target, selected, selection_busy, containers, read)
    });
    let query = RwSignal::new(String::new());
    let status_filter = RwSignal::new(ContainerFilter::All);
    let requested_page = RwSignal::new(1_usize);
    let matching = Memo::new(move |_| {
        containers.with(|rows| {
            rows.as_ref().map(|rows| {
                query.with(|query| matching_containers(rows, query, status_filter.get()))
            })
        })
    });
    Effect::new(move |_| {
        matching.with(|filtered| remember_inventory_page(filtered.as_deref(), requested_page));
    });
    let refresh =
        move || load_inventory(containers, read, CONTAINERS_PATH, CONTAINER_LIST_NOT_FOUND);
    refresh();

    view! {
        <section class="overview configuration-view">
            <div class="overview-heading">
                <h1>"Docker"</h1>
                <button type="button" class="quiet" disabled=move || read.get() == InventoryRead::Pending || selection_busy.get()
                    on:click=move |_| {
                        if read.get_untracked() != InventoryRead::Pending && !selection_busy.get_untracked() {
                            selected.set(None);
                            refresh();
                        }
                    }>"刷新容器"</button>
            </div>
            <EngineOverview/>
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
                    <label for="docker-container-status">"容器状态"</label>
                    <select id="docker-container-status"
                        prop:value=move || {
                            let current = status_filter.get();
                            ContainerFilter::OPTIONS.into_iter()
                                .find_map(|(filter, tag, _)| (filter == current).then_some(tag))
                                .unwrap_or("all")
                        }
                        on:change=move |event| {
                            let tag = event_target_value(&event);
                            let next = ContainerFilter::OPTIONS.into_iter()
                                .find_map(|(filter, value, _)| (value == tag).then_some(filter))
                                .unwrap_or_default();
                            batch(|| {
                                status_filter.set(next);
                                selected.set(None);
                                requested_page.set(1);
                            });
                        }>
                        {ContainerFilter::OPTIONS.into_iter().map(|(_, tag, label)|
                            view! { <option value=tag>{label}</option> }
                        ).collect_view()}
                    </select>
                </div>
                <div role="status">
                    {move || inventory_status(read.get(), containers.with(Option::is_some), "正在读取容器…")}
                    {move || action_notice.get().map(|message| view! { <p class="configuration-message">{message}</p> })}
                </div>
                {move || matching.with(|filtered| containers.with(|rows| rows.as_ref().map(|rows|
                    container_table(rows, filtered.as_deref().unwrap_or_default(), requested_page, select, can_read_selection),
                )))}
            </section>
            {move || selected.with(|selection| {
                selection.as_ref().map(|selection| {
                    let target = selection.target.clone();
                    let resource = target.kind.label();
                    let heading = format!("容器{resource} · {}", target.name);
                    let refresh_label = format!("刷新{resource}");
                    let actions = match &selection.snapshot {
                        Load::Ready(ContainerSnapshot::Details(details))
                            if administrator =>
                        {
                            Some(lifecycle.view(target.clone(), details, can_read_selection))
                        }
                        _ => None,
                    };
                    let snapshot = match &selection.snapshot {
                        Load::Pending => view! { <p role="status">{format!("正在读取{resource}…")}</p> }.into_any(),
                        Load::Failed(reason) => view! { <p role="status">{*reason}</p> }.into_any(),
                        Load::Ready(ContainerSnapshot::Details(details)) => containers.with(|rows| {
                            let summary = rows.as_deref()
                                .and_then(|rows| rows.iter().find(|row| row.id == target.id));
                            details_view(details, summary).into_any()
                        }),
                        Load::Ready(ContainerSnapshot::Stats(stats)) => stats_view(stats).into_any(),
                        Load::Ready(ContainerSnapshot::Processes(rows)) => processes_view(rows),
                        Load::Ready(ContainerSnapshot::Events(rows)) => events_view(rows),
                    };
                    view! {
                        <section class="module-panel configuration-panel">
                            <h2>{heading}</h2>
                            <div class="list-toolbar">
                                <button type="button" class="quiet" disabled=move || !can_read_selection.get()
                                    on:click=move |_| select.run(target.clone())>{refresh_label}</button>
                                <button type="button" class="quiet" on:click=move |_| selected.set(None)>"关闭"</button>
                            </div>
                            <div class="perf-card-body">{snapshot}</div>
                            {actions}
                        </section>
                    }
                })
            })}
            <compose::ComposeInventory/>
            <ImageInventory/>
            <VolumeInventory/>
            <NetworkInventory/>
        </section>
    }
}

#[component]
fn EngineOverview() -> impl IntoView {
    let snapshot = RwSignal::new(None::<EngineSnapshot>);
    let read = RwSignal::new(InventoryRead::Idle);

    view! {
        <section class="module-panel configuration-panel" aria-labelledby="docker-engine-heading">
            <h2 id="docker-engine-heading">"Docker Engine"</h2>
            <div class="list-toolbar">
                <button type="button" class="quiet"
                    disabled=move || read.get() == InventoryRead::Pending
                    on:click=move |_| load_inventory(
                        snapshot, read, ENGINE_PATH, "此实例未配置本地 Docker Engine，或未提供概要接口。",
                    )>
                    {move || if read.get() == InventoryRead::Idle { "读取 Engine 概要" } else { "刷新 Engine 概要" }}
                </button>
            </div>
            <div role="status">
                {move || inventory_status(read.get(), snapshot.with(Option::is_some), "正在读取 Engine 概要…")}
                {move || snapshot.with(|value| value.as_ref().map(engine_summary))}
            </div>
        </section>
    }
}

fn docker_metadata_label(value: &str) -> &str {
    let value = value.trim();
    if !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+' | b'_'))
    {
        value
    } else {
        "未知"
    }
}

fn engine_summary(snapshot: &EngineSnapshot) -> impl IntoView + use<> {
    let version = docker_metadata_label(&snapshot.version.version).to_owned();
    let api_version = docker_metadata_label(&snapshot.version.api_version).to_owned();
    let containers = snapshot.info.containers;
    let images = snapshot.info.images;
    let status = format!(
        "运行 {} · 暂停 {} · 停止 {}",
        snapshot.info.containers_running,
        snapshot.info.containers_paused,
        snapshot.info.containers_stopped,
    );
    view! {
        <div class="perf-card-body">
            <dl class="perf-readings">
                <div><dt>"Engine 版本"</dt><dd>{version}</dd></div>
                <div><dt>"Engine API 版本"</dt><dd>{api_version}</dd></div>
                <div><dt>"容器"</dt><dd>{containers}<br/>{status}</dd></div>
                <div><dt>"镜像"</dt><dd>{images}</dd></div>
            </dl>
        </div>
    }
}

#[component]
fn ImageInventory() -> impl IntoView {
    let images = RwSignal::new(None::<Vec<Image>>);
    let read = RwSignal::new(InventoryRead::Idle);
    let disk_usage = RwSignal::new(None::<ImageDiskUsage>);
    let disk_read = RwSignal::new(InventoryRead::Idle);
    let selection = RwSignal::new(None::<ImageSelection>);
    let selection_busy = RwSignal::new(false);
    let history_page = RwSignal::new(1_usize);
    let panels = ImagePanels {
        images,
        read,
        tags: RwSignal::new(None),
        tags_page: RwSignal::new(1),
        selection,
        history_page,
    };
    let can_read_image =
        Memo::new(move |_| read.get() == InventoryRead::Ready && !selection_busy.get());
    let request_image = Callback::new(move |(index, kind, id): (usize, ImageRead, String)| {
        if selection_busy.get_untracked() {
            return;
        }
        let read_state = read.get_untracked();
        let current = images.with_untracked(|rows| {
            rows.as_ref()
                .is_some_and(|rows| image_read_matches_row(read_state, rows, index, &id))
        });
        if current {
            history_page.set(1);
            load_image_selection(selection, selection_busy, images, read, index, kind, id);
        }
    });
    let query = RwSignal::new(String::new());
    let dangling_filter = RwSignal::new(None::<bool>);
    let sort = RwSignal::new(ImageSort::Default);
    let requested_page = RwSignal::new(1_usize);
    let matching = Memo::new(move |_| {
        images.with(|rows| {
            rows.as_ref().map(|rows| {
                query.with(|query| matching_images(rows, query, dangling_filter.get(), sort.get()))
            })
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
                        selection.set(None);
                        panels.tags.set(None);
                        load_inventory(images, read, IMAGES_PATH, IMAGE_LIST_NOT_FOUND);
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
                            selection.set(None);
                            panels.tags.set(None);
                            query.set(event_target_value(&event));
                            requested_page.set(1);
                        })/>
                    <label for="docker-image-tag-state">"镜像标签状态"</label>
                    <select id="docker-image-tag-state" prop:value=move || match dangling_filter.get() {
                        None => "all",
                        Some(false) => "tagged",
                        Some(true) => "untagged",
                    } on:change=move |event| {
                        let filter = match event_target_value(&event).as_str() {
                            "tagged" => Some(false),
                            "untagged" => Some(true),
                            _ => None,
                        };
                        batch(|| {
                            dangling_filter.set(filter);
                            selection.set(None);
                            panels.tags.set(None);
                            requested_page.set(1);
                        });
                    }>
                        <option value="all">"全部"</option>
                        <option value="tagged">"带标签"</option>
                        <option value="untagged">"悬空（无标签）"</option>
                    </select>
                    <label for="docker-image-sort">"镜像排序"</label>
                    <select id="docker-image-sort" prop:value=move || match sort.get() {
                        ImageSort::Default => "default",
                        ImageSort::Size => "size",
                        ImageSort::Containers => "containers",
                    } on:change=move |event| {
                        let next = match event_target_value(&event).as_str() {
                            "size" => ImageSort::Size,
                            "containers" => ImageSort::Containers,
                            _ => ImageSort::Default,
                        };
                        batch(|| {
                            sort.set(next);
                            selection.set(None);
                            panels.tags.set(None);
                            requested_page.set(1);
                        });
                    }>
                        <option value="default">"默认顺序"</option>
                        <option value="size">"大小从大到小"</option>
                        <option value="containers">"关联容器数从多到少"</option>
                    </select>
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
                    can_read_image, request_image, panels,
                ),
            )))}
        </section>
    }
}

fn matching_images(
    images: &[Image],
    query: &str,
    dangling: Option<bool>,
    sort: ImageSort,
) -> Vec<usize> {
    let indexed = images
        .iter()
        .enumerate()
        .filter(|(_, row)| dangling.is_none_or(|dangling| dangling == row.dangling))
        .collect::<Vec<_>>();
    filter_sorted(
        &indexed,
        query,
        |(_, row)| {
            let [first, second, third] = row.visible_tags();
            [first, second, third, &row.id, row.state_label()]
        },
        |(_, left), (_, right)| sort.compare(left, right),
    )
    .into_iter()
    .map(|(index, _)| *index)
    .collect()
}

fn image_table(
    rows: &[Image],
    filtered: &[usize],
    requested: RwSignal<usize>,
    can_read_image: Memo<bool>,
    request_image: Callback<(usize, ImageRead, String)>,
    panels: ImagePanels,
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
            let tag_identity = id.clone();
            let digest = image_digest(&row.id);
            let valid_id = digest.is_some();
            let actions = [ImageRead::Platform, ImageRead::History].into_iter().map(|kind| {
                let digest = digest.clone();
                let label_id = id.clone();
                let expanded = move || panels.selection.with(|selection| {
                    selection.as_ref().is_some_and(|item| item.image_index == index && item.kind == kind)
                });
                    let action = move || kind.action(expanded());
                view! {
                    <button type="button" class="quiet"
                        aria-label=move || format!("{} · {label_id}", action())
                        aria-expanded=move || expanded().to_string()
                        disabled=move || !valid_id || (!expanded() && !can_read_image.get())
                        on:click=move |_| batch(|| {
                            if expanded() {
                                panels.selection.set(None);
                            } else if let Some(digest) = &digest {
                                panels.tags.set(None);
                                request_image.run((index, kind, digest.clone()));
                            }
                        })>{action}</button>
                }
            }).collect_view();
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
            let extra_count = row.extra_tags().len();
            let tags_open = move || panels.tags.get() == Some(index);
            let size = u64::try_from(row.size)
                .map(bytes_label)
                .unwrap_or_else(|_| "未知".to_owned());
            let containers = u64::try_from(row.containers)
                .map(|count| count.to_string())
                .unwrap_or_else(|_| "未知".to_owned());
            view! {
                <tr>
                    <th scope="row">{id}</th>
                    <td>{tags}{(extra_count > 0).then(|| view! {
                        <br/>
                        <button type="button" class="quiet"
                            aria-expanded=move || tags_open().to_string()
                            disabled=move || !tags_open() && panels.read.get() != InventoryRead::Ready
                            on:click=move |_| batch(|| {
                                if panels.tags.get_untracked() == Some(index) {
                                    panels.tags.set(None);
                                } else if panels.read.get_untracked() == InventoryRead::Ready
                                    && panels.images.with_untracked(|images| images.as_ref()
                                        .and_then(|rows| rows.get(index))
                                        .is_some_and(|row| row.id == tag_identity && !row.extra_tags().is_empty()))
                                {
                                    panels.selection.set(None);
                                    panels.tags_page.set(1);
                                    panels.tags.set(Some(index));
                                }
                            })>
                            {move || if tags_open() { "收起其余标签".to_owned() } else { format!("另有 {extra_count} 个标签") }}
                        </button>
                    })}</td>
                    <td>{size}</td><td>{containers}</td><td>{row.state_label()}</td>
                    <td>{actions}</td>
                </tr>
                {move || {
                    if !tags_open() { return None; }
                    panels.images.with_untracked(|images| {
                        let row = images.as_ref()?.get(index)?;
                        Some(view! { <tr><td colspan="6">{extra_image_tags(row.extra_tags(), panels.tags_page)}</td></tr> })
                    })
                }}
                {move || panels.selection.with(|selection| selection.as_ref()
                    .filter(|item| item.image_index == index)
                    .map(|item| {
                        let content = match &item.snapshot {
                            Load::Pending => {
                                let label = match item.kind {
                                    ImageRead::Platform => "正在读取镜像平台…",
                                    ImageRead::History => "正在读取镜像层历史…",
                                };
                                view! { <p role="status">{label}</p> }.into_any()
                            }
                            Load::Failed(reason) => view! { <p role="status">{*reason}</p> }.into_any(),
                            Load::Ready(ImageSnapshot::Platform(details)) => image_details_view(details).into_any(),
                            Load::Ready(ImageSnapshot::History(entries)) => image_history_view(entries, panels.history_page),
                        };
                        view! { <tr><td colspan="6">{content}</td></tr> }
                    }))}
            }
        })
        .collect_view();
    view! {
        <div class="table-scroll configuration-panel">
            <table>
                <thead><tr><th scope="col">"镜像 ID"</th><th scope="col">"标签"</th>
                    <th scope="col">"大小"</th><th scope="col">"容器数"</th><th scope="col">"状态"</th>
                    <th scope="col">"镜像信息"</th></tr></thead>
                <tbody>{rendered}</tbody>
            </table>
        </div>
        {list_pagination(requested, page.number, page.count, filtered.len(), "镜像分页")}
    }
    .into_any()
}

fn extra_image_tags(tags: &[String], requested: RwSignal<usize>) -> impl IntoView + use<> {
    let page = paginate(tags, requested.get(), DEFAULT_PAGE_SIZE);
    let rendered = page
        .rows
        .iter()
        .map(|tag| {
            let tag = tag.trim().chars().take(128).collect::<String>();
            view! { <li><code>{tag}</code></li> }
        })
        .collect_view();
    view! {
        <ul aria-label="镜像其余标签">{rendered}</ul>
        {(page.count > 1).then(|| list_pagination(requested, page.number, page.count, tags.len(), "镜像其余标签分页"))}
    }
}

fn image_created_at(value: &str) -> Option<&str> {
    if !(20..=35).contains(&value.len()) {
        return None;
    }
    let (whole, rest) = value.split_at_checked(19)?;
    if !whole.bytes().enumerate().all(|(index, byte)| match index {
        4 | 7 => byte == b'-',
        10 => byte == b'T',
        13 | 16 => byte == b':',
        _ => byte.is_ascii_digit(),
    }) {
        return None;
    }
    let fraction = if let Some(fraction) = rest.strip_suffix('Z') {
        fraction
    } else {
        let (fraction, zone) = rest.split_at_checked(rest.len().checked_sub(6)?)?;
        let [b'+' | b'-', a, b, b':', c, d] = zone.as_bytes() else {
            return None;
        };
        if ![a, b, c, d].into_iter().all(u8::is_ascii_digit)
            || zone[1..3].parse::<u8>().ok()? > 23
            || zone[4..6].parse::<u8>().ok()? > 59
        {
            return None;
        }
        fraction
    };
    if !fraction.is_empty()
        && !fraction.strip_prefix('.').is_some_and(|nanos| {
            (1..=9).contains(&nanos.len()) && nanos.bytes().all(|byte| byte.is_ascii_digit())
        })
    {
        return None;
    }
    let year = whole[..4].parse::<u16>().ok()?;
    let month = whole[5..7].parse::<u8>().ok()?;
    let day = whole[8..10].parse::<u8>().ok()?;
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 28 + u8::from(leap),
        _ => return None,
    };
    ((1..=days).contains(&day)
        && whole[11..13].parse::<u8>().ok()? < 24
        && whole[14..16].parse::<u8>().ok()? < 60
        && whole[17..19].parse::<u8>().ok()? < 60)
        .then_some(value)
}

fn image_details_view(details: &ImageDetails) -> impl IntoView + use<> {
    let fields = [
        ("操作系统", details.os.as_deref()),
        ("架构", details.architecture.as_deref()),
        ("架构变体", details.variant.as_deref()),
    ];
    let readings = fields
        .into_iter()
        .map(|(label, value)| {
            let value = value.map_or("未提供", docker_metadata_label).to_owned();
            view! { <div><dt>{label}</dt><dd>{value}</dd></div> }
        })
        .collect_view();
    let created = match details.created.as_deref() {
        Some(timestamp) => image_created_at(timestamp).map_or_else(
            || "未知".into_any(),
            |timestamp| {
                let datetime = timestamp.to_owned();
                let label = datetime.clone();
                view! { <time datetime=datetime>{label}</time> }.into_any()
            },
        ),
        None => "未提供".into_any(),
    };
    let size = details
        .size
        .map_or_else(|| "未提供".to_owned(), bytes_label);
    view! {
        <dl class="perf-readings" aria-label="镜像详情">
            {readings}
            <div><dt>"创建时间"</dt><dd>{created}</dd></div>
            <div><dt>"镜像大小"</dt><dd>{size}</dd></div>
        </dl>
    }
}

fn image_history_view(entries: &[ImageHistoryEntry], requested: RwSignal<usize>) -> AnyView {
    if entries.is_empty() {
        return view! { <p role="status">"暂无镜像层历史。"</p> }.into_any();
    }
    let page = paginate(entries, requested.get(), DEFAULT_PAGE_SIZE);
    let rendered = page
        .rows
        .iter()
        .map(|entry| {
            let created = docker_unix_date(entry.created);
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

fn docker_unix_date(seconds: i64) -> Option<String> {
    (seconds != 0 && seconds.unsigned_abs() <= 8_640_000_000_000)
        .then(|| Date::new(&JsValue::from_f64(seconds as f64 * 1000.0)))
        .and_then(|date| date.to_iso_string().as_string())
}

#[component]
fn VolumeInventory() -> impl IntoView {
    let volumes = RwSignal::new(None::<Vec<Volume>>);
    let read = RwSignal::new(InventoryRead::Idle);
    let query = RwSignal::new(String::new());
    let driver = RwSignal::new(String::new());
    let requested_page = RwSignal::new(1_usize);
    let matching = Memo::new(move |_| {
        volumes.with(|rows| {
            rows.as_ref().map(|rows| {
                query.with(|query| driver.with(|driver| matching_volumes(rows, query, driver)))
            })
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
                    {driver_filter_input("docker-volume-driver", "卷驱动（完全匹配）", driver, requested_page)}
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

fn driver_filter_input(
    id: &'static str,
    label: &'static str,
    driver: RwSignal<String>,
    requested_page: RwSignal<usize>,
) -> impl IntoView {
    view! {
        <label for=id>{label}</label>
        <input id=id type="search" maxlength="255"
            prop:value=move || driver.get()
            on:input=move |event| batch(|| {
                driver.set(event_target_value(&event));
                requested_page.set(1);
            })/>
    }
}

fn matching_volumes(volumes: &[Volume], query: &str, driver: &str) -> Vec<usize> {
    let driver = driver.trim();
    let indexed = volumes
        .iter()
        .enumerate()
        .filter(|(_, row)| driver.is_empty() || row.driver.eq_ignore_ascii_case(driver))
        .collect::<Vec<_>>();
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
    let driver = RwSignal::new(String::new());
    let internal = RwSignal::new(None::<bool>);
    let requested_page = RwSignal::new(1_usize);
    let matching = Memo::new(move |_| {
        networks.with(|rows| {
            rows.as_ref().map(|rows| {
                query.with(|query| {
                    driver.with(|driver| matching_networks(rows, query, driver, internal.get()))
                })
            })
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
                    {driver_filter_input("docker-network-driver", "网络驱动（完全匹配）", driver, requested_page)}
                    <label for="docker-network-internal">"内部网络"</label>
                    <select id="docker-network-internal" prop:value=move || match internal.get() {
                        None => "all",
                        Some(true) => "internal",
                        Some(false) => "external",
                    } on:change=move |event| {
                        let selected = match event_target_value(&event).as_str() {
                            "internal" => Some(true),
                            "external" => Some(false),
                            _ => None,
                        };
                        batch(|| {
                            internal.set(selected);
                            requested_page.set(1);
                        });
                    }>
                        <option value="all">"全部"</option>
                        <option value="internal">"是"</option>
                        <option value="external">"否"</option>
                    </select>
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

fn matching_networks(
    networks: &[Network],
    query: &str,
    driver: &str,
    internal: Option<bool>,
) -> Vec<usize> {
    let driver = driver.trim();
    let indexed = networks
        .iter()
        .enumerate()
        .filter(|(_, row)| {
            (driver.is_empty() || row.driver.eq_ignore_ascii_case(driver))
                && internal.is_none_or(|internal| internal == row.internal)
        })
        .collect::<Vec<_>>();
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

fn matching_containers(rows: &[Container], query: &str, filter: ContainerFilter) -> Vec<usize> {
    let indexed = rows
        .iter()
        .enumerate()
        .filter(|(_, row)| filter.matches(row))
        .collect::<Vec<_>>();
    filter_sorted(
        &indexed,
        query,
        |(_, row)| {
            [
                row.label(),
                &row.id,
                &row.image,
                &row.state,
                container_state_label(&row.state),
            ]
        },
        |(_, left), (_, right)| left.label().cmp(right.label()).then(left.id.cmp(&right.id)),
    )
    .into_iter()
    .map(|(index, _)| *index)
    .collect()
}

fn container_table(
    rows: &[Container],
    filtered: &[usize],
    requested: RwSignal<usize>,
    select: Callback<ContainerTarget>,
    can_read_selection: Memo<bool>,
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
            let image = item.image.chars().take(255).collect::<String>();
            let state = container_state_label(&item.state);
            let actions = ContainerRead::OPTIONS
                .into_iter()
                .map(|kind| {
                    let target = kind.accepts_id(&item.id).then(|| ContainerTarget {
                        id: item.id.clone(),
                        name: name.clone(),
                        kind,
                    });
                    let valid = target.is_some();
                    let action = format!("读取{}", kind.label());
                    let action_label = format!("{action} · {name}");
                    view! {
                        <td>
                            <button type="button" class="quiet" aria-label=action_label
                                disabled=move || !valid || !can_read_selection.get()
                                on:click=move |_| {
                                    if let Some(target) = &target {
                                        select.run(target.clone());
                                    }
                                }>{action}</button>
                        </td>
                    }
                })
                .collect_view();
            view! {
                <tr>
                    <th scope="row">{name}</th><td>{image}</td><td>{state}</td>
                    {actions}
                </tr>
            }
        })
        .collect_view();
    view! {
        <div class="table-scroll configuration-panel">
            <table>
                <thead><tr><th scope="col">"容器名称"</th><th scope="col">"镜像"</th>
                    <th scope="col">"状态"</th><th scope="col">"详情"</th><th scope="col">"统计"</th>
                    <th scope="col">"进程"</th></tr></thead>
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

fn details_view(details: &ContainerDetails, summary: Option<&Container>) -> impl IntoView + use<> {
    let id = details.id.clone();
    let same_container = summary.filter(|row| row.id.eq_ignore_ascii_case(&id));
    let (image_label, image) = details
        .image_id
        .clone()
        .map(|digest| ("镜像 ID", digest))
        .or_else(|| {
            same_container
                .and_then(|row| row.image_id.clone())
                .map(|digest| ("镜像 ID（来自容器清单）", digest))
        })
        .map_or_else(
            || ("镜像 ID", "未提供".into_any()),
            |(label, digest)| (label, view! { <code>{digest}</code> }.into_any()),
        );
    let (created_label, created) = details
        .created_at
        .clone()
        .map(|datetime| ("创建时间（UTC）", datetime))
        .or_else(|| {
            same_container
                .and_then(|row| row.created)
                .and_then(docker_unix_date)
                .map(|datetime| ("创建时间（UTC，来自容器清单）", datetime))
        })
        .map_or_else(
            || ("创建时间（UTC）", "未提供".into_any()),
            |(label, datetime)| {
                let text = datetime.clone();
                (
                    label,
                    view! { <time datetime=datetime>{text}</time> }.into_any(),
                )
            },
        );
    let ports = same_container.and_then(|row| row.ports.as_ref());
    let state = container_state_label(&details.state.status);
    let restarts = details.restart_count;
    let started = details.state.started_at.clone();
    let exit_code = matches!(details.state.status.as_str(), "exited" | "dead")
        .then_some(details.state.exit_code);
    let oom = if details.state.oom_killed {
        "是"
    } else {
        "否"
    };
    let health = match details
        .state
        .health
        .as_ref()
        .map(|health| health.status.as_str())
    {
        None | Some("none") => "未配置",
        Some("starting") => "启动中",
        Some("healthy") => "健康",
        Some("unhealthy") => "不健康",
        Some(_) => "未知",
    };
    let failures = details
        .state
        .health
        .as_ref()
        .map(|health| health.failing_streak);
    let memory = match details
        .resources
        .memory
        .and_then(|bytes| u64::try_from(bytes).ok())
    {
        Some(0) => "未设置".to_owned(),
        Some(bytes) => bytes_label(bytes),
        None => "未知".to_owned(),
    };
    let cpu = match details.resources.nano_cpus {
        Some(0) => "未设置".to_owned(),
        Some(nano_cpus @ 1..) => format!("{:.3} 核", nano_cpus as f64 / 1_000_000_000.0),
        _ => "未知".to_owned(),
    };
    view! {
        <dl class="perf-readings">
            <div><dt>"容器 ID"</dt><dd style="overflow-wrap:anywhere"><code>{id}</code></dd></div>
            <div><dt>{image_label}</dt><dd style="overflow-wrap:anywhere">{image}</dd></div>
            <div><dt>{created_label}</dt><dd style="overflow-wrap:anywhere">{created}</dd></div>
            <div><dt>"状态"</dt><dd>{state}</dd></div>
            {started.map(|datetime| {
                let text = datetime.clone();
                view! { <div><dt>"最近启动（UTC）"</dt><dd><time datetime=datetime>{text}</time></dd></div> }
            })}
            <div><dt>"健康检查"</dt><dd>{health}</dd></div>
            {failures.map(|count| view! { <div><dt>"健康检查连续失败次数"</dt><dd>{count}</dd></div> })}
            <div><dt>"重启次数"</dt><dd>{restarts}</dd></div>
            {exit_code.map(|code| view! { <div><dt>"退出码"</dt><dd>{code}</dd></div> })}
            <div><dt>"因内存不足终止"</dt><dd>{oom}</dd></div>
            <div><dt>"内存限额"</dt><dd>{memory}</dd></div>
            <div><dt>"CPU 核数限额"</dt><dd>{cpu}</dd></div>
        </dl>
        <section aria-label="容器端口">
            <h3>"端口（来自容器清单）"</h3>
            {container_ports_view(ports)}
        </section>
    }
}

fn container_ports_view(ports: Option<&ContainerPorts>) -> AnyView {
    let Some(ports) = ports else {
        return view! { <p role="status">"清单未提供端口数据。"</p> }.into_any();
    };
    if ports.entries.is_empty() {
        return view! { <p role="status">"清单中没有可显示的端口。"</p> }.into_any();
    }
    let rows = ports.entries.iter().map(|port| {
        let private_port = port.private_port;
        let public_port = port.public_port.map_or_else(|| "未发布".to_owned(), |port| port.to_string());
        let protocol = port.kind.label();
        view! { <tr><th scope="row">{private_port}</th><td>{public_port}</td><td>{protocol}</td></tr> }
    }).collect_view();
    let omission = (ports.omitted != 0).then(|| format!("另有 {} 项端口记录。", ports.omitted));
    view! {
        <div class="table-scroll">
            <table aria-label="容器清单端口">
                <thead><tr><th scope="col">"容器端口"</th><th scope="col">"宿主机端口"</th><th scope="col">"协议"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        {omission.map(|message| view! { <p role="status">{message}</p> })}
    }.into_any()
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

fn processes_view(rows: &[ContainerProcess]) -> AnyView {
    if rows.is_empty() {
        return view! { <p class="list-empty" role="status">"容器暂无进程记录。"</p> }.into_any();
    }
    let rows = rows
        .iter()
        .map(|row| {
            let pid = row.pid.get();
            let parent = row.parent_pid;
            let memory = bytes_label(row.resident_bytes);
            view! { <tr><th scope="row">{pid}</th><td>{parent}</td><td>{memory}</td></tr> }
        })
        .collect_view();
    view! {
        <div class="table-scroll">
            <table aria-label="容器进程">
                <thead><tr>
                    <th scope="col">"PID"</th>
                    <th scope="col">"父进程 PID"</th>
                    <th scope="col">"常驻内存"</th>
                </tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
    }
    .into_any()
}

fn events_view(rows: &[ContainerEvent]) -> AnyView {
    if rows.is_empty() {
        return view! { <p class="list-empty" role="status">"Engine 暂无最近一小时的容器生命周期事件。"</p> }.into_any();
    }
    let rows = rows
        .iter()
        .map(|row| {
            let at = row.at.clone();
            let display = at.clone();
            let label = row.action.label();
            view! { <tr><td><time datetime=at>{display}</time></td><td>{label}</td></tr> }
        })
        .collect_view();
    view! {
        <div class="table-scroll">
            <table aria-label="最近一小时的容器生命周期事件">
                <thead><tr><th scope="col">"时间（UTC）"</th><th scope="col">"事件"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
    }.into_any()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_detail_identity_accepts_validated_inspect_metadata_and_legacy_replies() {
        let mut reply = serde_json::json!({
            "id": "a".repeat(64),
            "state": {"status": "running", "oomKilled": false, "exitCode": 0},
            "restartCount": 0,
            "resources": {}
        });
        let legacy: ContainerDetails = serde_json::from_value(reply.clone()).unwrap();
        assert!(legacy.image_id.is_none() && legacy.created_at.is_none());

        reply["imageId"] = serde_json::json!(format!("sha256:{}", "A".repeat(64)));
        reply["createdAt"] = serde_json::json!("2026-11-28T00:00:00.123456789Z");
        let detail: ContainerDetails = serde_json::from_value(reply.clone()).unwrap();
        assert_eq!(detail.image_id, Some(format!("sha256:{}", "a".repeat(64))));
        assert_eq!(
            detail.created_at.as_deref(),
            Some("2026-11-28T00:00:00.123456789Z")
        );

        reply["imageId"] = serde_json::json!("private.example/directory:tag");
        reply["createdAt"] = serde_json::json!("2026-02-30T00:00:00Z");
        let invalid: ContainerDetails = serde_json::from_value(reply).unwrap();
        assert!(invalid.image_id.is_none() && invalid.created_at.is_none());
    }

    #[test]
    fn container_identity_projection_keeps_only_canonical_image_ids_and_optional_time() {
        let id = "a".repeat(64);
        let digest = format!("sha256:{}", "B".repeat(64));
        let row: Container = serde_json::from_value(serde_json::json!({
            "id": &id, "names": ["/fixture"], "image": "fixture:latest", "state": "running",
            "imageId": digest, "created": 1700000000, "command": "private-fixture",
        }))
        .unwrap();
        assert_eq!(row.image_id, Some(format!("sha256:{}", "b".repeat(64))));
        assert_eq!(row.created, Some(1_700_000_000));

        let invalid: Container = serde_json::from_value(serde_json::json!({
            "id": &id, "names": [], "image": "", "state": "exited",
            "imageId": "registry/fixture@sha256:not-an-image-id",
        }))
        .unwrap();
        assert!(invalid.image_id.is_none() && invalid.created.is_none());
        for seconds in [0, i64::MIN, i64::MAX] {
            assert!(docker_unix_date(seconds).is_none());
        }
    }

    #[test]
    fn container_port_projection_keeps_unique_scalar_rows_and_bounds_output() {
        let ports = read_container_ports(serde_json::json!([
            {"privatePort":80,"publicPort":8080,"kind":"tcp","ip":"192.0.2.1"},
            {"privatePort":80,"publicPort":8080,"kind":"tcp","ip":"::1"},
            {"privatePort":53,"kind":"udp"},
            {"privatePort":111,"publicPort":0,"kind":"sctp"},
            {"privatePort":123,"publicPort":9123,"kind":"engine-private-protocol"},
            {"privatePort":0,"publicPort":9999,"kind":"tcp"}
        ]))
        .unwrap()
        .unwrap();
        let rows = ports
            .entries
            .iter()
            .map(|port| (port.private_port, port.public_port, port.kind.label()))
            .collect::<Vec<_>>();
        assert_eq!(
            rows,
            [
                (53, None, "UDP"),
                (80, Some(8080), "TCP"),
                (111, None, "SCTP")
            ]
        );
        assert_eq!(ports.omitted, 0);
        assert!(
            read_container_ports(serde_json::Value::Null)
                .unwrap()
                .is_none()
        );

        let many = (1..=(MAX_VISIBLE_CONTAINER_PORTS + 2))
            .map(|port| serde_json::json!({"privatePort":port,"kind":"tcp"}))
            .collect::<Vec<_>>();
        let capped = read_container_ports(serde_json::Value::Array(many))
            .unwrap()
            .unwrap();
        assert_eq!(capped.entries.len(), MAX_VISIBLE_CONTAINER_PORTS);
        assert_eq!(capped.omitted, 2);
    }

    #[test]
    fn container_status_filter_combines_backend_categories_with_keyword_search() {
        let rows: Vec<Container> = serde_json::from_str(
            r#"[
                {"id":"a","names":["/a"],"image":"web:latest","state":"running"},
                {"id":"b","names":["/b"],"image":"web:latest","state":"running","status":"Up 1 minute (UNHEALTHY) private-status"},
                {"id":"c","names":["/c"],"image":"web:old","state":"exited","status":"Exited (137) 1 minute ago"},
                {"id":"d","names":["/d"],"image":"web:latest","state":"exited","status":"Exited (0) 1 minute ago"},
                {"id":"e","names":["/e"],"image":"cache","state":"dead","status":null},
                {"id":"f","names":["/f"],"image":"cache","state":"restarting"},
                {"id":"g","names":["/g"],"image":"cache","state":"paused"}
            ]"#,
        )
        .unwrap();
        assert_eq!(
            matching_containers(&rows, "", ContainerFilter::All),
            [0, 1, 2, 3, 4, 5, 6]
        );
        assert_eq!(
            matching_containers(&rows, "", ContainerFilter::Running),
            [0, 1]
        );
        assert_eq!(
            matching_containers(&rows, "", ContainerFilter::Stopped),
            [2, 3, 4, 5, 6]
        );
        assert_eq!(
            matching_containers(&rows, "", ContainerFilter::Abnormal),
            [1, 2, 4, 5]
        );
        assert_eq!(
            matching_containers(&rows, "LATEST", ContainerFilter::Abnormal),
            [1]
        );
        assert!(matching_containers(&rows, "private-status", ContainerFilter::All).is_empty());
    }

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
    fn details_and_stats_requests_only_use_hexadecimal_container_ids() {
        assert_eq!(
            ContainerRead::Details.path("0123456789ab").as_deref(),
            Some("api/docker/containers/0123456789ab")
        );
        assert_eq!(
            ContainerRead::Stats.path("0123456789ab").as_deref(),
            Some("api/docker/containers/0123456789ab/stats")
        );
        for kind in [ContainerRead::Details, ContainerRead::Stats] {
            assert!(kind.path(&"F".repeat(64)).is_some());
            for bad in [
                "",
                "0123456789a",
                "0123456789a/extra",
                "0123456789a%2f",
                "0123456789ag",
                &"0".repeat(65),
            ] {
                assert!(kind.path(bad).is_none());
            }
        }
    }

    #[test]
    fn process_requests_require_the_full_container_id() {
        let full_id = "0123456789abcdef".repeat(4);
        assert_eq!(
            ContainerRead::Processes.path(&full_id),
            Some(format!("api/docker/containers/{full_id}/processes"))
        );
        assert!(ContainerRead::Processes.path(&full_id[..12]).is_none());
        assert!(
            ContainerRead::Processes
                .path(&format!("{}g", &full_id[..63]))
                .is_none()
        );
    }

    #[test]
    fn event_reads_require_exact_container_id_and_bounded_typed_events() {
        let full_id = "0123456789abcdef".repeat(4);
        assert_eq!(
            ContainerRead::Events.path(&full_id),
            Some(format!("api/docker/containers/{full_id}/events")),
        );
        assert!(ContainerRead::Events.path(&full_id[..12]).is_none());
        let history = |id: &str, events| {
            serde_json::from_value::<ContainerEventHistory>(
                serde_json::json!({"containerId":id, "events":events}),
            )
        };
        let row = serde_json::json!({"at":"2026-12-05T01:02:03Z", "action":"start"});
        assert!(matches!(
            event_snapshot(history(&full_id, vec![row.clone()]).unwrap(), &full_id),
            Ok(ContainerSnapshot::Events(rows)) if rows.len() == 1
        ));
        assert!(event_snapshot(history(&"a".repeat(64), Vec::new()).unwrap(), &full_id).is_err());
        assert!(
            event_snapshot(
                history(&full_id, vec![row; MAX_CONTAINER_EVENTS + 1]).unwrap(),
                &full_id
            )
            .is_err()
        );
        let malformed_time = serde_json::json!({"at":"engine-private-timestamp", "action":"start"});
        assert!(
            event_snapshot(history(&full_id, vec![malformed_time]).unwrap(), &full_id).is_err()
        );
        let unsupported_action = serde_json::json!({"at":"2026-12-05T01:02:03Z", "action":"exec_start: private command"});
        assert!(history(&full_id, vec![unsupported_action]).is_err());
    }

    #[test]
    fn process_snapshot_accepts_only_bounded_numeric_rows() {
        let row = serde_json::json!({"pid": 42, "parentPid": 0, "residentBytes": 4096});
        let rows =
            serde_json::from_value::<Vec<ContainerProcess>>(serde_json::json!([row])).unwrap();
        assert_eq!(rows[0].pid.get(), 42);
        assert_eq!(rows[0].parent_pid, 0);
        assert_eq!(rows[0].resident_bytes, 4096);
        let mut invalid = row.clone();
        for payload in [
            serde_json::json!({"pid": 0, "parentPid": 42, "residentBytes": 4096}),
            serde_json::json!({"pid": "42", "parentPid": 0, "residentBytes": 4096}),
            serde_json::json!({"pid": 42, "parentPid": -1, "residentBytes": 4096}),
            serde_json::json!({"pid": 42, "parentPid": 0}),
            serde_json::json!({"pid": 42, "parentPid": 0, "residentBytes": 1.5}),
        ] {
            assert!(serde_json::from_value::<ContainerProcess>(payload).is_err());
        }
        invalid["command"] = serde_json::json!("private fixture");
        assert!(serde_json::from_value::<ContainerProcess>(invalid).is_err());
        assert!(process_snapshot(Vec::new()).is_ok());
        assert!(process_snapshot(rows).is_ok());
        let too_many = (0..=MAX_CONTAINER_PROCESSES)
            .map(|_| serde_json::from_value::<ContainerProcess>(row.clone()).unwrap())
            .collect();
        assert!(matches!(
            process_snapshot(too_many),
            Err(Error::BadResponse)
        ));
    }

    #[test]
    fn detail_identity_requires_a_complete_matching_reply_id() {
        let id = "0123456789abcdef".repeat(4);
        assert!(matching_container_id(&id, &id));
        assert!(matching_container_id(&id, "0123456789AB"));
        assert!(!matching_container_id(&id[..12], &id[..12]));
        assert!(!matching_container_id(&id, "123456789abc"));
        assert!(!matching_container_id(
            &format!("{}?", &id[..63]),
            &id[..12]
        ));
    }

    #[test]
    fn image_requests_only_use_canonical_full_sha256_ids() {
        let hex = "aF".repeat(32);
        let id = format!("sha256:{}", hex.to_ascii_lowercase());
        assert_eq!(image_digest(&hex).as_deref(), Some(id.as_str()));
        assert_eq!(
            image_digest(&format!("sha256:{hex}")).as_deref(),
            Some(id.as_str())
        );
        assert_eq!(
            ImageRead::Platform.path(&id),
            format!("api/docker/images/{id}")
        );
        assert_eq!(
            ImageRead::History.path(&id),
            format!("api/docker/images/{id}/history")
        );
        for invalid in [
            "local/image:latest".to_owned(),
            format!("sha512:{hex}"),
            hex[..63].to_owned(),
            format!("{hex}/history"),
            format!("{}%2f", &hex[..61]),
            format!("{}?", &hex[..63]),
        ] {
            assert!(image_digest(&invalid).is_none());
        }
    }

    #[test]
    fn image_read_requires_the_matching_row_of_a_current_snapshot() {
        let mut rows = ["A", "b"].map(|hex| Image {
            id: format!("sha256:{}", hex.repeat(64)),
            repo_tags: Vec::new(),
            size: 0,
            containers: 0,
            dangling: false,
        });
        let id = image_digest(&rows[0].id).unwrap();
        assert!(image_read_matches_row(InventoryRead::Ready, &rows, 0, &id));
        for read in [
            InventoryRead::Idle,
            InventoryRead::Pending,
            InventoryRead::Failed("fixture"),
        ] {
            assert!(!image_read_matches_row(read, &rows, 0, &id));
        }
        rows.swap(0, 1);
        assert!(!image_read_matches_row(InventoryRead::Ready, &rows, 0, &id));
        assert!(image_read_matches_row(InventoryRead::Ready, &rows, 1, &id));
        assert!(!image_read_matches_row(InventoryRead::Ready, &rows, 2, &id));
    }

    #[test]
    fn image_details_accept_missing_metadata_and_reject_a_mismatched_image() {
        let id = format!("sha256:{}", "a".repeat(64));
        let legacy: ImageDetails = serde_json::from_value(serde_json::json!({"id": &id})).unwrap();
        let legacy = legacy.validate_identity(&id).unwrap();
        assert!(legacy.os.is_none() && legacy.architecture.is_none() && legacy.variant.is_none());
        assert!(legacy.created.is_none() && legacy.size.is_none());
        let empty: ImageDetails =
            serde_json::from_value(serde_json::json!({"id": &id, "size": 0, "created": null}))
                .unwrap();
        assert_eq!(empty.size.map(bytes_label).as_deref(), Some("0 B"));
        assert!(empty.created.is_none());

        let payload = serde_json::json!({
            "id": &id, "os": "linux", "architecture": "arm64", "variant": "v8",
            "created": "2026-10-01T10:00:00Z", "size": 32768, "config": {"env": ["private"]},
        });
        let metadata: ImageDetails = serde_json::from_value(payload).unwrap();
        assert_eq!(metadata.os.as_deref(), Some("linux"));
        assert_eq!(metadata.architecture.as_deref(), Some("arm64"));
        assert_eq!(metadata.variant.as_deref(), Some("v8"));
        assert_eq!(
            metadata.created.as_deref().and_then(image_created_at),
            Some("2026-10-01T10:00:00Z")
        );
        assert_eq!(metadata.size.map(bytes_label).as_deref(), Some("32.0 KiB"));
        let other = format!("sha256:{}", "b".repeat(64));
        assert!(matches!(
            metadata.validate_identity(&other),
            Err(Error::BadResponse)
        ));
    }

    #[test]
    fn image_created_at_accepts_bounded_calendar_timestamps_with_an_explicit_offset() {
        for value in [
            "2026-10-01T10:00:00Z",
            "2024-02-29T23:59:59.123456789+08:00",
            "2026-10-01T10:00:00.1-05:30",
        ] {
            assert_eq!(image_created_at(value), Some(value));
        }
        for invalid in [
            "2026-10-01T10:00:00",
            "2026-02-29T23:00:00Z",
            "2024-02-29T24:00:00Z",
            "2024-02-29T23:00:00+24:00",
            "2024-02-29T23:00:00.1234567890Z",
            "unix:///private/docker.sock",
        ] {
            assert!(image_created_at(invalid).is_none());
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
    fn engine_summary_uses_the_existing_version_and_counts() {
        let snapshot: EngineSnapshot = serde_json::from_str(
            r#"{
                "info":{"containers":5,"containersRunning":2,"containersPaused":1,
                    "containersStopped":2,"images":3,"id":"private-daemon","name":"private-host"},
                "version":{"version":"29.0.0-rc.1","apiVersion":"1.52","os":"linux"}
            }"#,
        )
        .unwrap();
        assert_eq!(
            docker_metadata_label(&snapshot.version.version),
            "29.0.0-rc.1"
        );
        assert_eq!(docker_metadata_label(&snapshot.version.api_version), "1.52");
        assert_eq!(snapshot.info.containers, 5);
        assert_eq!(snapshot.info.images, 3);
        for invalid in [
            "",
            "unix:///private/socket",
            "1.52\nprivate",
            &"1".repeat(65),
        ] {
            assert_eq!(docker_metadata_label(invalid), "未知");
        }
    }

    #[test]
    fn image_inventory_filters_only_visible_tags_and_safe_metadata() {
        let rows: Vec<Image> = serde_json::from_str(
            r#"[
                {"id":"sha256:b","repoTags":["beta:latest"],"size":5,"containers":2,"dangling":false},
                {"id":"sha256:a","repoTags":["<none>:<none>","alpha:stable","alpha:latest","alpha:backup","alpha:hidden"],"size":4,"containers":1,"dangling":false},
                {"id":"sha256:c","repoTags":null,"size":3,"containers":-1,"dangling":true},
                {"id":"sha256:d","repoTags":["<none>:<none>","  "],"size":2,"containers":0,"dangling":true}
            ]"#,
        )
        .unwrap();
        assert_eq!(
            rows[1].visible_tags(),
            ["alpha:stable", "alpha:latest", "alpha:backup"]
        );
        assert!(rows[1].tags().nth(VISIBLE_IMAGE_TAGS).is_some());
        let default = ImageSort::Default;
        assert_eq!(matching_images(&rows, "", None, default), [1, 0, 2, 3]);
        assert_eq!(
            matching_images(&rows, "LATEST", Some(false), ImageSort::Size),
            [0, 1]
        );
        assert_eq!(matching_images(&rows, "sha256:c", Some(true), default), [2]);
        assert_eq!(matching_images(&rows, "悬空", None, default), [2, 3]);
        assert_eq!(
            matching_images(&rows, "", Some(true), ImageSort::Containers),
            [3, 2]
        );
        assert!(matching_images(&rows, "LATEST", Some(true), default).is_empty());
        assert!(matching_images(&rows, "sha256:c", Some(false), default).is_empty());
        assert!(matching_images(&rows, "hidden", None, default).is_empty());
    }

    #[test]
    fn image_numeric_order_keeps_known_values_first_and_uses_stable_ties() {
        let rows = [
            ("z", -1, -1),
            ("b", 10, 1),
            ("a", 10, 2),
            ("c", 0, 0),
            ("d", 4, -7),
        ]
        .map(|(name, size, containers)| Image {
            id: name.to_owned(),
            repo_tags: vec![format!("{name}:latest")],
            size,
            containers,
            dangling: false,
        });
        assert_eq!(
            matching_images(&rows, "", None, ImageSort::Size),
            [2, 1, 4, 3, 0]
        );
        assert_eq!(
            matching_images(&rows, "", None, ImageSort::Containers),
            [2, 1, 3, 4, 0]
        );
    }

    #[test]
    fn image_extra_tags_omit_placeholders_and_fit_local_pages() {
        let tags = ["<none>:<none>".to_owned(), "  ".to_owned()]
            .into_iter()
            .chain((0..56).map(|index| format!("app:tag{index}")))
            .collect::<Vec<_>>();
        let row: Image = serde_json::from_value(serde_json::json!({
            "id":"sha256:test", "repoTags":tags, "size":0, "containers":0, "dangling":false,
        }))
        .unwrap();
        assert_eq!(row.visible_tags(), ["app:tag0", "app:tag1", "app:tag2"]);
        let first = paginate(row.extra_tags(), 1, DEFAULT_PAGE_SIZE);
        let second = paginate(row.extra_tags(), 2, DEFAULT_PAGE_SIZE);
        assert_eq!(
            (first.count, first.rows.len(), second.rows.len()),
            (2, 50, 3)
        );
        assert_eq!(first.rows.first().map(String::as_str), Some("app:tag3"));
        assert_eq!(second.rows.last().map(String::as_str), Some("app:tag55"));
    }

    #[test]
    fn volume_inventory_filters_and_orders_only_visible_metadata() {
        let rows: Vec<Volume> = serde_json::from_str(
            r#"[
                {"name":"z-cache","driver":"local","mountpoint":"/private/fixture"},
                {"name":"archive","driver":"vendor/plugin:1"},
                {"name":"a-cache","driver":"local"},
                {"name":"b-cache","driver":"local-fast"}
            ]"#,
        )
        .unwrap();
        assert_eq!(matching_volumes(&rows, "", ""), [2, 1, 3, 0]);
        assert_eq!(matching_volumes(&rows, " CACHE ", ""), [2, 3, 0]);
        assert_eq!(matching_volumes(&rows, " CACHE ", " LOCAL "), [2, 0]);
        assert_eq!(matching_volumes(&rows, "", "vendor/plugin:1"), [1]);
        assert!(matching_volumes(&rows, "archive", "local").is_empty());
        assert!(matching_volumes(&rows, "fixture", "").is_empty());
    }

    #[test]
    fn network_inventory_filters_and_orders_only_visible_metadata() {
        let rows: Vec<Network> = serde_json::from_str(
            r#"[
                {"name":"z-public","driver":"bridge","scope":"local","internal":false},
                {"name":"a-overlay","driver":"overlay","scope":"swarm","internal":true,
                    "ipam":{"subnet":"192.0.2.0/24"},"containers":["private-fixture"]},
                {"name":"a-local","driver":"bridge","scope":"local","internal":true},
                {"name":"b-alternate","driver":"bridge-fast","scope":"swarm","internal":true}
            ]"#,
        )
        .unwrap();
        assert_eq!(matching_networks(&rows, "", "", None), [2, 1, 3, 0]);
        assert_eq!(matching_networks(&rows, " BRIDGE ", "", None), [2, 3, 0]);
        assert_eq!(matching_networks(&rows, "SWARM", "", None), [1, 3]);
        assert_eq!(matching_networks(&rows, "是", "", None), [2, 1, 3]);
        assert_eq!(
            matching_networks(&rows, "local", " BRIDGE ", Some(true)),
            [2]
        );
        assert_eq!(matching_networks(&rows, "", "bridge", Some(false)), [0]);
        assert!(matching_networks(&rows, "swarm", "bridge", Some(true)).is_empty());
        assert!(matching_networks(&rows, "192.0.2", "", None).is_empty());
        assert!(matching_networks(&rows, "fixture", "", None).is_empty());
    }
}
