use std::collections::{BTreeMap, BTreeSet};

use leptos::prelude::*;
use serde::{Deserialize, Deserializer};
use wasm_bindgen_futures::spawn_local;
use web_sys::AbortController;

use super::{
    ContainerRead, InventoryRead, Load, Stats, bytes_label, container_state_label,
    finish_inventory_read, inventory_status, notice, read_image_digest, stats_view,
    valid_container_id,
};
use crate::{
    api::{self, Error},
    list::Pager,
};

const PROJECTS_PATH: &str = "api/docker/compose/projects";
const PROJECTS_NOT_FOUND: &str = "此实例未提供 Compose 项目清单接口。";
const SERVICES_NOT_FOUND: &str = "Compose 项目不存在，或服务快照接口不可用。";
const VOLUMES_NOT_FOUND: &str = "Compose 项目卷接口不可用。";
const NETWORKS_NOT_FOUND: &str = "Compose 项目网络接口不可用。";
const TOPOLOGY_NOT_FOUND: &str = "Compose 服务网络关联接口不可用。";
const STATS_NOT_FOUND: &str = "容器或统计接口不存在。";
const SERIES_NOT_FOUND: &str = "副本已离开当前 Compose 服务，或短时采样接口不可用。";
// The Engine inventory endpoints accept at most this many input containers.
const MAX_CONTAINERS: usize = 1_000;
const MAX_VOLUMES: usize = 128;
const MAX_NETWORKS: usize = 128;
const MAX_TOPOLOGY_LINKS: usize = 256;

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Status {
    Stopped,
    Partial,
    Running,
}

impl Status {
    fn label(self) -> &'static str {
        match self {
            Self::Stopped => "已停止",
            Self::Partial => "部分运行",
            Self::Running => "运行中",
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Counts {
    container_count: usize,
    running_containers: usize,
}

impl Counts {
    fn valid(&self) -> bool {
        (1..=MAX_CONTAINERS).contains(&self.container_count)
            && self.running_containers <= self.container_count
    }

    fn status(&self) -> Status {
        match self.running_containers {
            0 => Status::Stopped,
            running if running == self.container_count => Status::Running,
            _ => Status::Partial,
        }
    }
}

#[derive(Deserialize)]
struct Project {
    name: String,
    status: Status,
    #[serde(flatten)]
    counts: Counts,
    services: BTreeMap<String, Counts>,
}

#[derive(Deserialize)]
struct Service {
    name: String,
    status: Status,
    #[serde(flatten)]
    counts: Counts,
    containers: Vec<Container>,
}

#[derive(Deserialize)]
struct Container {
    id: String,
    state: String,
    #[serde(default, rename = "imageId", deserialize_with = "read_image_digest")]
    image_id: Option<String>,
    #[serde(default, deserialize_with = "read_replica_health")]
    health: ReplicaHealth,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum ReplicaHealth {
    Starting,
    Healthy,
    Unhealthy,
    #[default]
    Unreported,
}

impl ReplicaHealth {
    const ALL: [Self; 4] = [
        Self::Healthy,
        Self::Unhealthy,
        Self::Starting,
        Self::Unreported,
    ];

    fn value(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Healthy => "healthy",
            Self::Unhealthy => "unhealthy",
            Self::Unreported => "unreported",
        }
    }

    fn from_value(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|health| health.value() == value)
    }

    fn label(self) -> &'static str {
        match self {
            Self::Starting => "健康检查初始化中",
            Self::Healthy => "健康",
            Self::Unhealthy => "不健康",
            Self::Unreported => "健康未报告",
        }
    }
}

fn read_replica_health<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<ReplicaHealth, D::Error> {
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(value
        .as_str()
        .and_then(ReplicaHealth::from_value)
        .unwrap_or_default())
}

fn replica_health_counts(containers: &[Container]) -> [(ReplicaHealth, usize); 4] {
    ReplicaHealth::ALL.map(|health| {
        let count = containers.iter().filter(|row| row.health == health).count();
        (health, count)
    })
}

struct Selection {
    name: String,
    snapshot: Load<Vec<Service>>,
    volumes: Option<Load<VolumeSnapshot>>,
    networks: Option<Load<NetworkSnapshot>>,
    topology: Option<Load<TopologySnapshot>>,
}

#[derive(Deserialize)]
struct VolumeSnapshot {
    project: String,
    volumes: Vec<ComposeVolume>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ComposeVolume {
    name: String,
    volume_key: String,
    driver: Option<String>,
}

impl VolumeSnapshot {
    fn checked(self, name: &str) -> Result<Self, Error> {
        let mut names = BTreeSet::new();
        if self.project != name
            || self.volumes.len() > MAX_VOLUMES
            || self.volumes.iter().any(|volume| {
                !valid_resource_name(&volume.name)
                    || !valid_resource_key(&volume.volume_key)
                    || !volume.driver.as_deref().is_none_or(valid_resource_name)
                    || !names.insert(&volume.name)
            })
        {
            return Err(Error::BadResponse);
        }
        Ok(self)
    }
}

#[derive(Deserialize)]
struct NetworkSnapshot {
    project: String,
    networks: Vec<ComposeNetwork>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ComposeNetwork {
    name: String,
    network_key: String,
    driver: Option<String>,
    scope: Option<NetworkScope>,
    internal: bool,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum NetworkScope {
    Local,
    Swarm,
    Global,
}

impl NetworkScope {
    fn label(self) -> &'static str {
        match self {
            Self::Local => "本地",
            Self::Swarm => "Swarm",
            Self::Global => "全局",
        }
    }
}

impl NetworkSnapshot {
    fn checked(self, name: &str) -> Result<Self, Error> {
        let mut names = BTreeSet::new();
        if self.project != name
            || self.networks.len() > MAX_NETWORKS
            || self.networks.iter().any(|network| {
                !valid_resource_name(&network.name)
                    || !valid_resource_key(&network.network_key)
                    || !network.driver.as_deref().is_none_or(valid_resource_name)
                    || !names.insert(&network.name)
            })
        {
            return Err(Error::BadResponse);
        }
        Ok(self)
    }
}

#[derive(Deserialize)]
struct TopologySnapshot {
    project: String,
    networks: Vec<TopologyNetwork>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TopologyNetwork {
    name: String,
    network_key: String,
    services: Vec<TopologyService>,
}

#[derive(Deserialize)]
struct TopologyService {
    name: String,
    #[serde(flatten)]
    counts: Counts,
}

impl TopologySnapshot {
    fn checked(self, project: &str) -> Result<Self, Error> {
        if self.project != project
            || self.networks.len() > MAX_NETWORKS
            || self
                .networks
                .iter()
                .map(|network| network.services.len())
                .sum::<usize>()
                > MAX_TOPOLOGY_LINKS
        {
            return Err(Error::BadResponse);
        }
        let mut names = BTreeSet::new();
        for network in &self.networks {
            let mut services = BTreeSet::new();
            if !valid_resource_name(&network.name)
                || !valid_resource_key(&network.network_key)
                || !names.insert(&network.name)
                || network.services.iter().any(|service| {
                    !valid_resource_name(&service.name)
                        || !service.counts.valid()
                        || !services.insert(&service.name)
                })
            {
                return Err(Error::BadResponse);
            }
        }
        Ok(self)
    }
}

fn valid_resource_key(key: &str) -> bool {
    (1..=255).contains(&key.len())
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

#[derive(Clone, PartialEq, Eq)]
struct ReplicaTarget {
    project: String,
    service: String,
    id: String,
}

struct ReplicaStats {
    target: ReplicaTarget,
    snapshot: Load<Stats>,
    series: Option<Load<StatsSeries>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StatsSeries {
    container_id: String,
    samples: [StatsSample; 3],
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StatsSample {
    elapsed_ms: u64,
    usage: Stats,
}

impl StatsSeries {
    fn checked(self, id: &str) -> Result<Self, Error> {
        let [first, second, third] = self.samples;
        let spaced = second.elapsed_ms.saturating_sub(first.elapsed_ms) >= 1_000
            && third.elapsed_ms.saturating_sub(second.elapsed_ms) >= 1_000;
        if self.container_id != id || !spaced || third.elapsed_ms > 12_000 {
            return Err(Error::BadResponse);
        }
        let checked = |sample: StatsSample| -> Result<StatsSample, Error> {
            Ok(StatsSample {
                usage: sample.usage.checked()?,
                ..sample
            })
        };
        Ok(Self {
            samples: [checked(first)?, checked(second)?, checked(third)?],
            ..self
        })
    }
}

impl Selection {
    fn replica(&self, target: &ReplicaTarget) -> Option<&Container> {
        let Load::Ready(services) = &self.snapshot else {
            return None;
        };
        if self.name != target.project || target.id.len() != 64 || !valid_container_id(&target.id) {
            return None;
        }
        services
            .iter()
            .find(|service| service.name == target.service)?
            .containers
            .iter()
            .find(|row| row.id == target.id)
    }

    fn stats_path(&self, target: &ReplicaTarget) -> Option<String> {
        self.replica(target)?;
        ContainerRead::Stats.path(&target.id)
    }

    fn series_path(&self, target: &ReplicaTarget) -> Option<String> {
        (self.replica(target)?.state == "running" && valid_resource_name(&target.service))
            .then_some(())?;
        let path = services_path(&target.project)?;
        Some(format!(
            "{path}/{}/containers/{}/stats",
            target.service, target.id
        ))
    }
}

fn valid_project_name(name: &str) -> bool {
    let alphanumeric = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    name.len() <= 63
        && name.as_bytes().first().copied().is_some_and(alphanumeric)
        && name
            .bytes()
            .all(|byte| alphanumeric(byte) || matches!(byte, b'_' | b'-'))
}

fn valid_resource_name(name: &str) -> bool {
    name.len() <= 255
        && name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn services_path(name: &str) -> Option<String> {
    valid_project_name(name).then(|| format!("{PROJECTS_PATH}/{name}/services"))
}

fn project_snapshot(rows: Vec<Project>) -> Result<Vec<Project>, Error> {
    if rows.len() > MAX_CONTAINERS {
        return Err(Error::BadResponse);
    }
    let mut names = BTreeSet::new();
    let mut total = 0;
    for row in &rows {
        if !valid_project_name(&row.name)
            || !names.insert(&row.name)
            || !row.counts.valid()
            || row.counts.status() != row.status
            || row.services.len() > row.counts.container_count
        {
            return Err(Error::BadResponse);
        }
        total += row.counts.container_count;
        if total > MAX_CONTAINERS {
            return Err(Error::BadResponse);
        }
        let mut running = 0;
        let mut stopped = 0;
        for (name, counts) in &row.services {
            if !valid_resource_name(name) || !counts.valid() {
                return Err(Error::BadResponse);
            }
            running += counts.running_containers;
            stopped += counts.container_count - counts.running_containers;
        }
        // Containers without a usable service label still count toward their project.
        if running > row.counts.running_containers
            || stopped > row.counts.container_count - row.counts.running_containers
        {
            return Err(Error::BadResponse);
        }
    }
    Ok(rows)
}

fn service_snapshot(rows: Vec<Service>) -> Result<Vec<Service>, Error> {
    if rows.len() > MAX_CONTAINERS {
        return Err(Error::BadResponse);
    }
    let mut names = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for row in &rows {
        if !valid_resource_name(&row.name)
            || !names.insert(&row.name)
            || !row.counts.valid()
            || row.counts.status() != row.status
            || row.counts.container_count != row.containers.len()
            || row.counts.running_containers
                != row
                    .containers
                    .iter()
                    .filter(|container| container.state == "running")
                    .count()
            || ids.len() + row.containers.len() > MAX_CONTAINERS
        {
            return Err(Error::BadResponse);
        }
        if row.containers.iter().any(|container| {
            container.id.len() != 64
                || !valid_container_id(&container.id)
                || !ids.insert(container.id.to_ascii_lowercase())
        }) {
            return Err(Error::BadResponse);
        }
    }
    Ok(rows)
}

#[component]
pub(super) fn ComposeInventory() -> impl IntoView {
    let projects = RwSignal::new(None::<Vec<Project>>);
    let read = RwSignal::new(InventoryRead::Idle);
    let selected = RwSignal::new(None::<Selection>);
    let replica = RwSignal::new(None::<ReplicaStats>);
    let busy = RwSignal::new(false);
    let active = StoredValue::new_local(None::<AbortController>);
    let cancel_series = move || {
        if let Some(controller) = active.try_update_value(Option::take).flatten() {
            controller.abort();
            let _ = busy.try_set(false);
        }
    };
    on_cleanup(cancel_series);
    let project_page = Pager::new("gately.pageSize.composeProjects");
    let service_page = Pager::new("gately.pageSize.composeServices");
    let can_select = Memo::new(move |_| read.get() == InventoryRead::Ready && !busy.get());
    let select = Callback::new(move |name: String| {
        if !can_select.get_untracked()
            || !projects.with_untracked(|rows| {
                rows.as_ref()
                    .is_some_and(|rows| rows.iter().any(|row| row.name == name))
            })
        {
            return;
        }
        let Some(path) = services_path(&name) else {
            return;
        };
        batch(|| {
            busy.set(true);
            service_page.reset();
            replica.set(None);
            selected.set(Some(Selection {
                name: name.clone(),
                snapshot: Load::Pending,
                volumes: None,
                networks: None,
                topology: None,
            }));
        });
        spawn_local(async move {
            let result = api::get(&path).await.and_then(service_snapshot);
            batch(|| {
                match result {
                    Err(error @ Error::Http(401 | 403)) => {
                        let _ = selected.try_set(None);
                        finish_inventory_read(projects, read, Err(error), PROJECTS_NOT_FOUND);
                    }
                    result => {
                        let _ = selected.try_update(|selection| {
                            if let Some(item) = selection
                                && item.name == name
                            {
                                item.snapshot = match result {
                                    Ok(rows) => Load::Ready(rows),
                                    Err(error) => Load::Failed(notice(error, SERVICES_NOT_FOUND)),
                                };
                            }
                        });
                    }
                }
                let _ = busy.try_set(false);
            });
        });
    });
    let load_volumes = Callback::new(move |name: String| {
        if !can_select.get_untracked()
            || !valid_project_name(&name)
            || !selected.with_untracked(|item| item.as_ref().is_some_and(|item| item.name == name))
        {
            return;
        }
        let path = format!("{PROJECTS_PATH}/{name}/volumes");
        batch(|| {
            busy.set(true);
            selected.update(|item| {
                if let Some(item) = item {
                    item.volumes = Some(Load::Pending);
                }
            });
        });
        spawn_local(async move {
            let result = api::get::<VolumeSnapshot>(&path)
                .await
                .and_then(|snapshot| snapshot.checked(&name));
            batch(|| {
                match result {
                    Err(error @ Error::Http(401 | 403)) => {
                        let _ = selected.try_set(None);
                        let _ = replica.try_set(None);
                        finish_inventory_read(projects, read, Err(error), PROJECTS_NOT_FOUND);
                    }
                    result => {
                        let _ = selected.try_update(|selection| {
                            if let Some(item) = selection
                                && item.name == name
                            {
                                item.volumes = Some(match result {
                                    Ok(snapshot) => Load::Ready(snapshot),
                                    Err(error) => Load::Failed(notice(error, VOLUMES_NOT_FOUND)),
                                });
                            }
                        });
                    }
                }
                let _ = busy.try_set(false);
            });
        });
    });
    let load_networks = Callback::new(move |name: String| {
        if !can_select.get_untracked()
            || !valid_project_name(&name)
            || !selected.with_untracked(|item| item.as_ref().is_some_and(|item| item.name == name))
        {
            return;
        }
        let path = format!("{PROJECTS_PATH}/{name}/networks");
        batch(|| {
            busy.set(true);
            selected.update(|item| {
                if let Some(item) = item {
                    item.networks = Some(Load::Pending);
                }
            });
        });
        spawn_local(async move {
            let result = api::get::<NetworkSnapshot>(&path)
                .await
                .and_then(|snapshot| snapshot.checked(&name));
            batch(|| {
                match result {
                    Err(error @ Error::Http(401 | 403)) => {
                        let _ = selected.try_set(None);
                        let _ = replica.try_set(None);
                        finish_inventory_read(projects, read, Err(error), PROJECTS_NOT_FOUND);
                    }
                    result => {
                        let _ = selected.try_update(|selection| {
                            if let Some(item) = selection
                                && item.name == name
                            {
                                item.networks = Some(match result {
                                    Ok(snapshot) => Load::Ready(snapshot),
                                    Err(error) => Load::Failed(notice(error, NETWORKS_NOT_FOUND)),
                                });
                            }
                        });
                    }
                }
                let _ = busy.try_set(false);
            });
        });
    });
    let load_topology = Callback::new(move |name: String| {
        if !can_select.get_untracked()
            || !valid_project_name(&name)
            || !selected.with_untracked(|item| item.as_ref().is_some_and(|item| item.name == name))
        {
            return;
        }
        let path = format!("{PROJECTS_PATH}/{name}/topology");
        batch(|| {
            busy.set(true);
            selected.update(|item| {
                if let Some(item) = item {
                    item.topology = Some(Load::Pending);
                }
            });
        });
        spawn_local(async move {
            let result = api::get::<TopologySnapshot>(&path)
                .await
                .and_then(|snapshot| snapshot.checked(&name));
            batch(|| {
                match result {
                    Err(error @ Error::Http(401 | 403)) => {
                        let _ = selected.try_set(None);
                        let _ = replica.try_set(None);
                        finish_inventory_read(projects, read, Err(error), PROJECTS_NOT_FOUND);
                    }
                    result => {
                        let _ = selected.try_update(|selection| {
                            if let Some(item) = selection
                                && item.name == name
                            {
                                item.topology = Some(match result {
                                    Ok(snapshot) => Load::Ready(snapshot),
                                    Err(error) => Load::Failed(notice(error, TOPOLOGY_NOT_FOUND)),
                                });
                            }
                        });
                    }
                }
                let _ = busy.try_set(false);
            });
        });
    });
    let load_replica = Callback::new(move |target: ReplicaTarget| {
        if !can_select.get_untracked() {
            return;
        }
        let Some(path) =
            selected.with_untracked(|selection| selection.as_ref()?.stats_path(&target))
        else {
            return;
        };
        batch(|| {
            busy.set(true);
            replica.set(Some(ReplicaStats {
                target: target.clone(),
                snapshot: Load::Pending,
                series: None,
            }));
        });
        spawn_local(async move {
            let result = api::get::<Stats>(&path).await.and_then(Stats::checked);
            batch(|| {
                match result {
                    Err(error @ Error::Http(401 | 403)) => {
                        let _ = selected.try_set(None);
                        let _ = replica.try_set(None);
                        finish_inventory_read(projects, read, Err(error), PROJECTS_NOT_FOUND);
                    }
                    result => {
                        let _ = replica.try_update(|reading| {
                            if let Some(reading) = reading
                                && reading.target == target
                            {
                                reading.snapshot = match result {
                                    Ok(stats) => Load::Ready(stats),
                                    Err(error) => Load::Failed(notice(error, STATS_NOT_FOUND)),
                                };
                            }
                        });
                    }
                }
                let _ = busy.try_set(false);
            });
        });
    });
    let load_series = Callback::new(move |target: ReplicaTarget| {
        if !can_select.get_untracked() {
            return;
        }
        let Some(path) =
            selected.with_untracked(|selection| selection.as_ref()?.series_path(&target))
        else {
            return;
        };
        let Ok(controller) = AbortController::new() else {
            replica.update(|reading| {
                if let Some(reading) = reading {
                    reading.series = Some(Load::Failed("此浏览器无法启动可取消的采样。"));
                }
            });
            return;
        };
        let signal = controller.signal();
        active.set_value(Some(controller));
        batch(|| {
            busy.set(true);
            replica.update(|reading| {
                if let Some(reading) = reading {
                    reading.series = Some(Load::Pending);
                }
            });
        });
        spawn_local(async move {
            let result = api::get_with_signal::<StatsSeries>(&path, signal.clone())
                .await
                .and_then(|series| series.checked(&target.id));
            if signal.aborted() || active.try_update_value(Option::take).flatten().is_none() {
                return;
            }
            batch(|| {
                match result {
                    Err(error @ Error::Http(401 | 403)) => {
                        let _ = selected.try_set(None);
                        let _ = replica.try_set(None);
                        finish_inventory_read(projects, read, Err(error), PROJECTS_NOT_FOUND);
                    }
                    result => {
                        let _ = replica.try_update(|reading| {
                            if let Some(reading) = reading
                                && reading.target == target
                            {
                                reading.series = Some(match result {
                                    Ok(series) => Load::Ready(series),
                                    Err(Error::Http(409)) => {
                                        Load::Failed("副本已停止或重启，请刷新服务清单。")
                                    }
                                    Err(error) => Load::Failed(notice(error, SERIES_NOT_FOUND)),
                                });
                            }
                        });
                    }
                }
                let _ = busy.try_set(false);
            });
        });
    });

    view! {
        <section class="module-panel configuration-panel" aria-labelledby="docker-compose-heading">
            <h2 id="docker-compose-heading">"Compose 项目"</h2>
            <div class="list-toolbar">
                <button type="button" class="quiet"
                    disabled=move || read.get() == InventoryRead::Pending || busy.get()
                    on:click=move |_| {
                        if read.get_untracked() == InventoryRead::Pending || busy.get_untracked() {
                            return;
                        }
                        batch(|| {
                            read.set(InventoryRead::Pending);
                            selected.set(None);
                            replica.set(None);
                            project_page.reset();
                        });
                        spawn_local(async move {
                            let result = api::get(PROJECTS_PATH).await.and_then(project_snapshot);
                            finish_inventory_read(projects, read, result, PROJECTS_NOT_FOUND);
                        });
                    }>
                    {move || if read.get() == InventoryRead::Idle { "读取 Compose 项目" } else { "刷新 Compose 项目" }}
                </button>
            </div>
            <div role="status">
                {move || inventory_status(read.get(), projects.with(Option::is_some), "正在读取 Compose 项目…")}
            </div>
            {move || projects.with(|rows| rows.as_ref().map(|rows| {
                project_table(rows, project_page, select, can_select)
            }))}
            {move || selected.with(|selection| selection.as_ref().map(|item| {
                let name = item.name.clone();
                let volume_project = name.clone();
                let network_project = name.clone();
                let topology_project = name.clone();
                let title = format!("Compose 服务 · {name}");
                let content = match &item.snapshot {
                    Load::Pending => view! { <p role="status">"正在读取 Compose 服务…"</p> }.into_any(),
                    Load::Failed(reason) => view! { <p role="status">{*reason}</p> }.into_any(),
                    Load::Ready(rows) => service_table(rows, service_page, &name, load_replica, can_select),
                };
                let volume_action = if item.volumes.is_none() { "读取项目卷" } else { "刷新项目卷" };
                let volumes = item.volumes.as_ref().map(|state| match state {
                    Load::Pending => view! { <p role="status">"正在读取项目卷…"</p> }.into_any(),
                    Load::Failed(reason) => view! { <p role="status">{*reason}</p> }.into_any(),
                    Load::Ready(snapshot) => volume_table(&snapshot.volumes),
                });
                let network_action = if item.networks.is_none() { "读取项目网络" } else { "刷新项目网络" };
                let networks = item.networks.as_ref().map(|state| match state {
                    Load::Pending => view! { <p role="status">"正在读取项目网络…"</p> }.into_any(),
                    Load::Failed(reason) => view! { <p role="status">{*reason}</p> }.into_any(),
                    Load::Ready(snapshot) => network_table(&snapshot.networks),
                });
                let topology_action = if item.topology.is_none() { "读取服务网络关联" } else { "刷新服务网络关联" };
                let topology = item.topology.as_ref().map(|state| match state {
                    Load::Pending => view! { <p role="status">"正在读取服务网络关联…"</p> }.into_any(),
                    Load::Failed(reason) => view! { <p role="status">{*reason}</p> }.into_any(),
                    Load::Ready(snapshot) => topology_table(&snapshot.networks),
                });
                view! {
                    <section class="perf-card-body" aria-labelledby="docker-compose-services-heading">
                        <h3 id="docker-compose-services-heading">{title}</h3>
                        <div class="list-toolbar">
                            <button type="button" class="quiet" disabled=move || !can_select.get()
                                on:click=move |_| select.run(name.clone())>"刷新服务"</button>
                            <button type="button" class="quiet" disabled=move || !can_select.get()
                                on:click=move |_| load_volumes.run(volume_project.clone())>{volume_action}</button>
                            <button type="button" class="quiet" disabled=move || !can_select.get()
                                on:click=move |_| load_networks.run(network_project.clone())>{network_action}</button>
                            <button type="button" class="quiet" disabled=move || !can_select.get()
                                on:click=move |_| load_topology.run(topology_project.clone())>{topology_action}</button>
                            <button type="button" class="quiet"
                                on:click=move |_| batch(|| {
                                    cancel_series();
                                    selected.set(None);
                                    replica.set(None);
                                })>"关闭项目详情"</button>
                        </div>
                        {content}
                        {volumes}
                        {networks}
                        {topology}
                    </section>
                }
            }))}
            {move || replica.with(|reading| reading.as_ref().map(|reading| {
                let target = reading.target.clone();
                let series_target = target.clone();
                let can_sample = selected.with(|selection| {
                    selection.as_ref().is_some_and(|item| item.series_path(&target).is_some())
                });
                let heading = format!("Compose 副本统计 · {} / {}", target.project, target.service);
                let id = target.id.clone();
                let content = match &reading.snapshot {
                    Load::Pending => view! { <p role="status">"正在读取副本统计…"</p> }.into_any(),
                    Load::Failed(reason) => view! { <p role="status">{*reason}</p> }.into_any(),
                    Load::Ready(stats) => stats_view(stats).into_any(),
                };
                let series = reading.series.as_ref().map(|load| match load {
                    Load::Pending => view! { <p role="status">"正在采样…"</p> }.into_any(),
                    Load::Failed(reason) => view! { <p role="status">{*reason}</p> }.into_any(),
                    Load::Ready(series) => series_view(series).into_any(),
                });
                view! {
                    <section class="perf-card-body" aria-labelledby="docker-compose-replica-heading">
                        <h3 id="docker-compose-replica-heading">{heading}</h3>
                        <p><code style="overflow-wrap:anywhere">{id}</code></p>
                        <div class="list-toolbar">
                            <button type="button" class="quiet" disabled=move || !can_select.get()
                                on:click=move |_| load_replica.run(target.clone())>"刷新副本统计"</button>
                            {can_sample.then(|| view! {
                                <button type="button" class="quiet" disabled=move || !can_select.get()
                                    on:click=move |_| load_series.run(series_target.clone())>"采样 3 次"</button>
                            })}
                            <button type="button" class="quiet"
                                on:click=move |_| batch(|| {
                                    cancel_series();
                                    replica.set(None);
                                })>"关闭副本统计"</button>
                        </div>
                        {content}
                        {series}
                    </section>
                }
            }))}
        </section>
    }
}

fn volume_table(volumes: &[ComposeVolume]) -> AnyView {
    if volumes.is_empty() {
        return view! { <p class="list-empty" role="status">"该项目暂无带 Compose 标记的卷。"</p> }
            .into_any();
    }
    let rows = volumes
        .iter()
        .map(|volume| {
            view! {
                <tr><th scope="row">{volume.volume_key.clone()}</th>
                    <td>{volume.name.clone()}</td>
                    <td>{volume.driver.clone().unwrap_or_else(|| "未报告".into())}</td>
                </tr>
            }
        })
        .collect_view();
    view! {
        <div class="table-scroll">
            <table>
                <caption>"Compose 项目卷"</caption>
                <thead><tr><th scope="col">"卷键"</th><th scope="col">"名称"</th>
                    <th scope="col">"驱动"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
    }
    .into_any()
}

fn network_table(networks: &[ComposeNetwork]) -> AnyView {
    if networks.is_empty() {
        return view! { <p class="list-empty" role="status">"该项目暂无带 Compose 标记的网络。"</p> }
            .into_any();
    }
    let rows = networks
        .iter()
        .map(|network| {
            view! {
                <tr><th scope="row">{network.network_key.clone()}</th>
                    <td>{network.name.clone()}</td>
                    <td>{network.driver.clone().unwrap_or_else(|| "未报告".into())}</td>
                    <td>{network.scope.map_or("未报告", NetworkScope::label)}</td>
                    <td>{if network.internal { "是" } else { "否" }}</td>
                </tr>
            }
        })
        .collect_view();
    view! {
        <div class="table-scroll">
            <table>
                <caption>"Compose 项目网络"</caption>
                <thead><tr><th scope="col">"网络键"</th><th scope="col">"名称"</th>
                    <th scope="col">"驱动"</th><th scope="col">"范围"</th>
                    <th scope="col">"内部网络"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
    }
    .into_any()
}

fn topology_table(networks: &[TopologyNetwork]) -> AnyView {
    if networks.is_empty() {
        return view! { <p class="list-empty" role="status">"该项目暂无可核对的自有网络。"</p> }
            .into_any();
    }
    let rows = networks.iter().map(|network| {
        let services = if network.services.is_empty() {
            view! { <span>"无已观测服务"</span> }.into_any()
        } else {
            let items = network.services.iter().map(|service| {
                let label = format!("{}（运行 {}/{}）", service.name, service.counts.running_containers, service.counts.container_count);
                view! { <li>{label}</li> }
            }).collect_view();
            view! { <ul>{items}</ul> }.into_any()
        };
        view! { <tr><th scope="row">{network.network_key.clone()}</th><td>{network.name.clone()}</td><td>{services}</td></tr> }
    }).collect_view();
    view! {
        <div class="table-scroll">
            <table>
                <caption>"Compose 自有网络的服务关联"</caption>
                <thead><tr><th scope="col">"网络键"</th><th scope="col">"名称"</th>
                    <th scope="col">"已观测服务"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
    }
    .into_any()
}

fn series_view(series: &StatsSeries) -> impl IntoView + use<> {
    let rows = series
        .samples
        .iter()
        .map(|sample| {
            let elapsed = format!("{} ms", sample.elapsed_ms);
            let cpu = format!("{:.1}%", sample.usage.cpu_percent);
            let memory = bytes_label(sample.usage.mem_usage);
            let pids = sample.usage.pids;
            view! { <tr><td>{elapsed}</td><td>{cpu}</td><td>{memory}</td><td>{pids}</td></tr> }
        })
        .collect_view();
    view! {
        <table>
            <caption>"短时资源采样"</caption>
            <thead><tr><th scope="col">"采样用时"</th><th scope="col">"CPU"</th><th scope="col">"内存"</th><th scope="col">"进程数"</th></tr></thead>
            <tbody>{rows}</tbody>
        </table>
    }
}

fn project_table(
    rows: &[Project],
    pager: Pager,
    select: Callback<String>,
    can_select: Memo<bool>,
) -> AnyView {
    if rows.is_empty() {
        return view! { <p class="list-empty" role="status">"暂无 Compose 项目。"</p> }.into_any();
    }
    let page = pager.page(rows);
    let rendered = page
        .rows
        .iter()
        .map(|row| {
            let name = row.name.clone();
            let label = format!("读取服务 · {name}");
            let status = row.status.label();
            let containers = row.counts.container_count;
            let running = row.counts.running_containers;
            let services = row.services.len();
            view! {
                <tr>
                    <th scope="row">{row.name.clone()}</th><td>{status}</td>
                    <td>{services}</td><td>{running}</td><td>{containers}</td>
                    <td><button type="button" class="quiet" aria-label=label
                        disabled=move || !can_select.get()
                        on:click=move |_| select.run(name.clone())>"读取服务"</button></td>
                </tr>
            }
        })
        .collect_view();
    view! {
        <div class="table-scroll">
            <table aria-label="Compose 项目">
                <thead><tr><th scope="col">"项目"</th><th scope="col">"状态"</th>
                    <th scope="col">"服务数"</th><th scope="col">"运行容器数"</th>
                    <th scope="col">"容器总数"</th><th scope="col">"服务清单"</th>
                </tr></thead>
                <tbody>{rendered}</tbody>
            </table>
        </div>
        {pager.controls("Compose 项目分页", rows.len(), page.number, page.count)}
    }
    .into_any()
}

fn service_table(
    rows: &[Service],
    pager: Pager,
    project: &str,
    load_replica: Callback<ReplicaTarget>,
    can_select: Memo<bool>,
) -> AnyView {
    if rows.is_empty() {
        return view! { <p class="list-empty" role="status">"该项目暂无可显示的服务。"</p> }
            .into_any();
    }
    let page = pager.page(rows);
    let rendered = page
        .rows
        .iter()
        .map(|service| {
            let status = service.status.label();
            let count = service.counts.container_count;
            let running = service.counts.running_containers;
            let health_filter = RwSignal::new(None::<ReplicaHealth>);
            let health_counts = replica_health_counts(&service.containers);
            let health_summary = health_counts
                .iter()
                .map(|(health, count)| format!("{} {count}", health.label()))
                .collect::<Vec<_>>()
                .join(" · ");
            let distinct = service
                .containers
                .iter()
                .filter_map(|container| container.image_id.as_deref())
                .collect::<BTreeSet<_>>()
                .len();
            let missing = service
                .containers
                .iter()
                .filter(|container| container.image_id.is_none())
                .count();
            let containers = service
                .containers
                .iter()
                .map(|container| {
                    let id = container.id.clone();
                    let label = format!("读取副本统计 · {id}");
                    let target = ReplicaTarget {
                        project: project.to_owned(),
                        service: service.name.clone(),
                        id: id.clone(),
                    };
                    let state = container_state_label(&container.state);
                    let health = container.health;
                    let image = container.image_id.clone();
                    view! {
                        <li hidden=move || health_filter.get().is_some_and(|filter| filter != health)>
                            <code style="overflow-wrap:anywhere">{id}</code>" · "{state}" · "{health.label()}
                            <div>{match image {
                                Some(image) => view! {
                                    "镜像 ID "<code style="overflow-wrap:anywhere">{image}</code>
                                }.into_any(),
                                None => "镜像 ID 未报告".into_any(),
                            }}</div>
                            <button type="button" class="quiet" aria-label=label
                                disabled=move || !can_select.get()
                                on:click=move |_| load_replica.run(target.clone())>"读取统计"</button>
                        </li>
                    }
                })
                .collect_view();
            view! {
                <tr><th scope="row">{service.name.clone()}</th><td>{status}</td>
                    <td>{running}</td><td>{count}</td><td>{health_summary}</td>
                    <td><details>
                        <summary>{format!("{distinct} 种镜像，{missing} 个容器未报告镜像")}</summary>
                        <div class="list-toolbar">
                            <label>
                                "筛选副本健康状态"
                                <select on:change=move |event| {
                                    health_filter.set(ReplicaHealth::from_value(&event_target_value(&event)));
                                }>
                                    <option value="all">"全部"</option>
                                    {ReplicaHealth::ALL.into_iter().map(|health| view! {
                                        <option value=health.value()>{health.label()}</option>
                                    }).collect_view()}
                                </select>
                            </label>
                        </div>
                        {move || health_filter.get().is_some_and(|filter| health_counts.contains(&(filter, 0)))
                            .then(|| view! { <p class="list-empty" role="status">"暂无符合筛选的副本。"</p> })}
                        <ul>{containers}</ul>
                    </details></td>
                </tr>
            }
        })
        .collect_view();
    view! {
        <div class="table-scroll">
            <table aria-label="Compose 服务">
                <thead><tr><th scope="col">"服务"</th><th scope="col">"状态"</th>
                    <th scope="col">"运行容器数"</th><th scope="col">"容器总数"</th>
                    <th scope="col">"副本健康"</th><th scope="col">"容器和镜像"</th>
                </tr></thead>
                <tbody>{rendered}</tbody>
            </table>
        </div>
        {pager.controls("Compose 服务分页", rows.len(), page.number, page.count)}
    }
    .into_any()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[test]
    fn topology_requires_the_selected_project_and_consistent_unique_services() {
        let response = |project: &str, services: Vec<Value>| {
            serde_json::from_value::<TopologySnapshot>(json!({
                "project": project,
                "networks":[{"name":"alpha_private","networkKey":"private","services":services}]
            }))
            .unwrap()
            .checked("alpha")
        };
        let service = json!({"name":"web","containerCount":2,"runningContainers":1});
        assert!(response("alpha", vec![service.clone()]).is_ok());
        assert!(response("alpha-shadow", vec![service.clone()]).is_err());
        assert!(response("alpha", vec![service.clone(), service]).is_err());
        assert!(
            response(
                "alpha",
                vec![json!({"name":"web","containerCount":1,"runningContainers":2})]
            )
            .is_err()
        );
    }

    #[test]
    fn volume_snapshot_requires_the_selected_project_and_unique_safe_rows() {
        let volume = json!({"name":"alpha_data","volumeKey":"_data","driver":null});
        let check = |project: &str, rows: Vec<Value>| {
            serde_json::from_value::<VolumeSnapshot>(json!({"project":project,"volumes":rows}))
                .unwrap()
                .checked("alpha")
        };
        assert!(check("alpha", vec![volume.clone()]).is_ok());
        assert!(check("alpha-shadow", vec![volume.clone()]).is_err());
        assert!(check("alpha", vec![volume.clone(), volume.clone()]).is_err());
        assert!(check("alpha", vec![volume; MAX_VOLUMES + 1]).is_err());
        assert!(check("alpha", vec![json!({"name":"../data","volumeKey":"data"})]).is_err());
    }

    #[test]
    fn network_snapshot_requires_the_selected_project_and_unique_safe_rows() {
        let network = json!({
            "name":"alpha_private", "networkKey":"_private", "driver":"bridge",
            "scope":"local", "internal":true
        });
        let check = |project: &str, rows: Vec<Value>| {
            serde_json::from_value::<NetworkSnapshot>(json!({"project":project,"networks":rows}))
                .map_err(|_| Error::BadResponse)?
                .checked("alpha")
        };
        assert!(check("alpha", vec![network.clone()]).is_ok());
        assert!(check("alpha-shadow", vec![network.clone()]).is_err());
        assert!(check("alpha", vec![network.clone(), network.clone()]).is_err());
        let mut invalid = network.clone();
        invalid["scope"] = json!("unexpected/private");
        assert!(check("alpha", vec![invalid]).is_err());
        let mut invalid = network.clone();
        invalid["networkKey"] = json!("../private");
        assert!(check("alpha", vec![invalid]).is_err());
        assert!(check("alpha", vec![network; MAX_NETWORKS + 1]).is_err());
    }

    #[test]
    fn service_requests_accept_only_the_production_project_name_grammar() {
        assert_eq!(
            services_path("a_2-z"),
            Some("api/docker/compose/projects/a_2-z/services".into())
        );
        assert!(services_path(&"a".repeat(63)).is_some());
        for invalid in [
            "", "UPPER", "-x", ".x", "a/b", "a%2Fb", "a?b", "a#b", "项目",
        ] {
            assert!(services_path(invalid).is_none(), "{invalid}");
        }
        assert!(services_path(&"a".repeat(64)).is_none());
    }

    #[test]
    fn projects_accept_unlabelled_containers_and_reject_inconsistent_totals() {
        let project = json!({
            "name":"alpha","status":"partial","containerCount":3,"runningContainers":1,
            "services":{"web":{"containerCount":2,"runningContainers":1}}
        });
        let read = |value: Value| project_snapshot(serde_json::from_value(value).unwrap());
        assert!(read(json!([])).is_ok());
        let rows = read(json!([project.clone()])).unwrap();
        assert_eq!(rows[0].services.len(), 1);
        assert!(read(json!([project.clone(), project.clone()])).is_err());
        let mut bad = project.clone();
        bad["services"]["web"]["runningContainers"] = json!(2);
        assert!(read(json!([bad])).is_err());
        let mut bad = project.clone();
        bad["status"] = json!("running");
        assert!(read(json!([bad])).is_err());
        let mut too_many = project.clone();
        too_many["containerCount"] = json!(1_000);
        let mut other = project;
        other["name"] = json!("beta");
        assert!(read(json!([too_many, other])).is_err());
    }

    #[test]
    fn services_require_bounded_exact_counts_and_unique_complete_container_ids() {
        let id = "abcdef0123456789".repeat(4);
        let service = json!({
            "name":"web","status":"running","containerCount":1,"runningContainers":1,
            "containers":[{"id":id,"state":"running","private":"ignored"}]
        });
        let read = |value: Value| service_snapshot(serde_json::from_value(value).unwrap());
        assert!(read(json!([])).is_ok());
        let rows = read(json!([service.clone()])).unwrap();
        assert_eq!(rows[0].containers[0].id, id);
        for (field, value) in [("id", json!(&id[..12])), ("state", json!("paused"))] {
            let mut bad = service.clone();
            bad["containers"][0][field] = value;
            assert!(read(json!([bad])).is_err());
        }
        let mut repeated = service.clone();
        repeated["name"] = json!("db");
        repeated["containers"][0]["id"] = json!(id.to_ascii_uppercase());
        assert!(read(json!([service, repeated])).is_err());
    }

    #[test]
    fn replica_stats_require_a_full_id_from_the_current_project_and_service() {
        let id = "abcdef0123456789".repeat(4);
        let rows = serde_json::from_value(json!([{
            "name":"web","status":"running","containerCount":1,"runningContainers":1,
            "containers":[{"id":id,"state":"running"}]
        }]))
        .unwrap();
        let mut selection = Selection {
            name: "alpha".into(),
            snapshot: Load::Ready(service_snapshot(rows).unwrap()),
            volumes: None,
            networks: None,
            topology: None,
        };
        let target = ReplicaTarget {
            project: "alpha".into(),
            service: "web".into(),
            id: id.clone(),
        };
        assert_eq!(
            selection.stats_path(&target),
            Some(format!("api/docker/containers/{id}/stats"))
        );
        assert_eq!(
            selection.series_path(&target),
            Some(format!(
                "{PROJECTS_PATH}/alpha/services/web/containers/{id}/stats"
            ))
        );
        for target in [
            ReplicaTarget {
                project: "other".into(),
                ..target.clone()
            },
            ReplicaTarget {
                service: "db".into(),
                ..target.clone()
            },
            ReplicaTarget {
                id: id[..12].into(),
                ..target.clone()
            },
            ReplicaTarget {
                id: "1".repeat(64),
                ..target.clone()
            },
        ] {
            assert!(selection.stats_path(&target).is_none());
            assert!(selection.series_path(&target).is_none());
        }
        if let Load::Ready(rows) = &mut selection.snapshot {
            rows[0].containers[0].state = "exited".into();
        }
        assert!(selection.stats_path(&target).is_some());
        assert!(selection.series_path(&target).is_none());
        selection.snapshot = Load::Pending;
        assert!(selection.stats_path(&target).is_none());
    }

    #[test]
    fn replica_series_requires_three_spaced_samples_for_the_observed_id() {
        let id = "a".repeat(64);
        let stats = json!({
            "cpuPercent":12.0,"memUsage":100,"memLimit":200,"memPercent":50.0,
            "netRxBytes":1,"netTxBytes":2,"blkReadBytes":3,"blkWriteBytes":4,"pids":1
        });
        let mut response = json!({"containerId": id, "samples": [
            {"elapsedMs":10,"usage":stats}, {"elapsedMs":1015,"usage":stats}, {"elapsedMs":2020,"usage":stats}
        ]});
        let validate = |value| {
            serde_json::from_value::<StatsSeries>(value)
                .map_err(|_| Error::BadResponse)
                .and_then(|series| series.checked(&id))
        };
        assert!(validate(response.clone()).is_ok());
        let mut stale = response.clone();
        stale["containerId"] = json!("b".repeat(64));
        assert!(validate(stale).is_err());
        let time = &mut response["samples"][2]["elapsedMs"];
        *time = json!(1020);
        assert!(validate(response.clone()).is_err());
        response["samples"].as_array_mut().unwrap().pop();
        assert!(validate(response).is_err());
    }

    #[test]
    fn replica_stats_accept_normalized_counters_but_not_negative_percentages() {
        let mut response = json!({
            "cpuPercent":300.0,"memUsage":100,"memLimit":50,"memPercent":200.0,
            "netRxBytes":1,"netTxBytes":2,"blkReadBytes":3,"blkWriteBytes":4,"pids":0
        });
        let read = |value| {
            serde_json::from_value::<Stats>(value)
                .map_err(|_| Error::BadResponse)
                .and_then(Stats::checked)
        };
        assert!(read(response.clone()).is_ok());
        response["memPercent"] = json!(-1.0);
        assert!(read(response).is_err());
    }

    #[test]
    fn image_ids_stay_bound_to_their_replicas_and_omit_unsafe_references() {
        let services = serde_json::from_value(json!([{
            "name":"web","status":"running","containerCount":4,"runningContainers":4,
            "containers":[
                {"id":"a".repeat(64),"state":"running","imageId":format!("sha256:{}", "A".repeat(64))},
                {"id":"b".repeat(64),"state":"running","imageId":format!("sha256:{}", "b".repeat(64))},
                {"id":"c".repeat(64),"state":"running","imageId":"private.example/web:tag"},
                {"id":"d".repeat(64),"state":"running"},
            ],
        }]))
        .unwrap();
        let services = service_snapshot(services).unwrap();
        let containers = &services[0].containers;
        assert_eq!(
            containers[0].image_id,
            Some(format!("sha256:{}", "a".repeat(64)))
        );
        assert_eq!(
            containers[1].image_id,
            Some(format!("sha256:{}", "b".repeat(64)))
        );
        assert!(
            containers[2..]
                .iter()
                .all(|container| container.image_id.is_none())
        );
    }

    #[test]
    fn health_labels_only_use_declared_engine_states() {
        let id = "a".repeat(64);
        let row = |health: Value| {
            serde_json::from_value::<Container>(json!({
                "id": id, "state": "running", "health": health
            }))
            .unwrap()
            .health
            .label()
        };
        assert_eq!(row(json!("starting")), "健康检查初始化中");
        assert_eq!(row(json!("healthy")), "健康");
        assert_eq!(row(json!("unhealthy")), "不健康");
        for value in [
            json!(null),
            json!("none"),
            json!("private-health-probe-output"),
            json!({"Status": "healthy", "Log": "private"}),
        ] {
            assert_eq!(row(value), "健康未报告");
        }
    }

    #[test]
    fn replica_health_counts_keep_unreported_and_zero_separate_from_lifecycle() {
        let rows = serde_json::from_value(json!([{
            "name":"web","status":"partial","containerCount":4,"runningContainers":3,
            "containers":[
                {"id":"a".repeat(64),"state":"running","health":"healthy"},
                {"id":"b".repeat(64),"state":"running","health":"starting"},
                {"id":"c".repeat(64),"state":"running"},
                {"id":"d".repeat(64),"state":"exited","health":"invalid"},
            ],
        }]))
        .unwrap();
        let services = service_snapshot(rows).unwrap();
        assert_eq!(
            replica_health_counts(&services[0].containers),
            [
                (ReplicaHealth::Healthy, 1),
                (ReplicaHealth::Unhealthy, 0),
                (ReplicaHealth::Starting, 1),
                (ReplicaHealth::Unreported, 2),
            ]
        );
        assert_eq!(
            ReplicaHealth::from_value("healthy"),
            Some(ReplicaHealth::Healthy)
        );
        assert_eq!(
            ReplicaHealth::from_value("unreported"),
            Some(ReplicaHealth::Unreported)
        );
        assert_eq!(ReplicaHealth::from_value("HEALTHY"), None);
    }
}
