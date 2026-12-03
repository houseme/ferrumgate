use std::collections::{BTreeMap, BTreeSet};

use leptos::prelude::*;
use serde::Deserialize;
use wasm_bindgen_futures::spawn_local;

use super::{
    InventoryRead, Load, container_state_label, finish_inventory_read, inventory_status, notice,
    read_image_digest, valid_container_id,
};
use crate::{
    api::{self, Error},
    list::Pager,
};

const PROJECTS_PATH: &str = "api/docker/compose/projects";
const PROJECTS_NOT_FOUND: &str = "此实例未提供 Compose 项目清单接口。";
const SERVICES_NOT_FOUND: &str = "Compose 项目不存在，或服务快照接口不可用。";
// The Engine inventory endpoints accept at most this many input containers.
const MAX_CONTAINERS: usize = 1_000;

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
}

struct Selection {
    name: String,
    snapshot: Load<Vec<Service>>,
}

fn valid_project_name(name: &str) -> bool {
    let alphanumeric = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    name.len() <= 63
        && name.as_bytes().first().copied().is_some_and(alphanumeric)
        && name
            .bytes()
            .all(|byte| alphanumeric(byte) || matches!(byte, b'_' | b'-'))
}

fn valid_service_name(name: &str) -> bool {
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
            if !valid_service_name(name) || !counts.valid() {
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
        if !valid_service_name(&row.name)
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
    let busy = RwSignal::new(false);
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
            selected.set(Some(Selection {
                name: name.clone(),
                snapshot: Load::Pending,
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
                let title = format!("Compose 服务 · {name}");
                let content = match &item.snapshot {
                    Load::Pending => view! { <p role="status">"正在读取 Compose 服务…"</p> }.into_any(),
                    Load::Failed(reason) => view! { <p role="status">{*reason}</p> }.into_any(),
                    Load::Ready(rows) => service_table(rows, service_page),
                };
                view! {
                    <section class="perf-card-body" aria-labelledby="docker-compose-services-heading">
                        <h3 id="docker-compose-services-heading">{title}</h3>
                        <div class="list-toolbar">
                            <button type="button" class="quiet" disabled=move || !can_select.get()
                                on:click=move |_| select.run(name.clone())>"刷新服务"</button>
                            <button type="button" class="quiet"
                                on:click=move |_| selected.set(None)>"关闭服务清单"</button>
                        </div>
                        {content}
                    </section>
                }
            }))}
        </section>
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

fn service_table(rows: &[Service], pager: Pager) -> AnyView {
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
                    let state = container_state_label(&container.state);
                    let image = container.image_id.clone();
                    view! {
                        <li>
                            <code style="overflow-wrap:anywhere">{id}</code>" · "{state}
                            <div>{match image {
                                Some(image) => view! {
                                    "镜像 ID "<code style="overflow-wrap:anywhere">{image}</code>
                                }.into_any(),
                                None => "镜像 ID 未报告".into_any(),
                            }}</div>
                        </li>
                    }
                })
                .collect_view();
            view! {
                <tr><th scope="row">{service.name.clone()}</th><td>{status}</td>
                    <td>{running}</td><td>{count}</td>
                    <td><details>
                        <summary>{format!("{distinct} 种镜像，{missing} 个容器未报告镜像")}</summary>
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
                    <th scope="col">"运行容器数"</th><th scope="col">"容器总数"</th><th scope="col">"容器和镜像"</th>
                </tr></thead>
                <tbody>{rendered}</tbody>
            </table>
        </div>
        {pager.controls("Compose 服务分页", rows.len(), page.number, page.count)}
    }.into_any()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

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
}
