use leptos::prelude::*;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use wasm_bindgen_futures::spawn_local;

use crate::{
    api::{self, Error},
    list::{DEFAULT_PAGE_SIZE, filter_sorted, paginate},
};

mod secondary_port;
mod site_stats;
mod topology;
mod upstream_balancing;
mod upstream_ca;
mod upstream_read_idle;
mod waf_policy;

const LISTENERS_PATH: &str = "api/webservice/listeners";
const DISPLAY_DOMAINS: usize = 6;
const PANELS_PATH: &str = "api/webservice/panels";
const PANEL_APPEARANCE_REVISION: &str = "x-ferrumgate-panel-appearance-revision";
const MAX_PANELS: usize = 50;
const MAX_PANEL_LINKS: usize = 500;
const PANEL_LINK_REVISION: &str = "x-ferrumgate-panel-links-revision";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Listener {
    key: String,
    name: String,
    enable: bool,
    network: Option<String>,
    listen_ip: String,
    port: u16,
    tls: bool,
    auto_firewall: Option<bool>,
}

impl Listener {
    fn label(&self) -> &str {
        label(&self.name, &self.key)
    }

    fn address(&self) -> String {
        match self.listen_ip.as_str() {
            "" => format!("*:{}", self.port),
            ip if ip.contains(':') && !ip.starts_with('[') => format!("[{ip}]:{}", self.port),
            ip => format!("{ip}:{}", self.port),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Site {
    key: String,
    name: String,
    enable: bool,
    domains: Vec<String>,
    site_type: String,
    /// WP-25 认证范围与信任开关（旧配置文件缺省为 false）。
    #[serde(default)]
    web_auth: bool,
    #[serde(default)]
    auth_optional: bool,
    #[serde(default)]
    trust_auth_users: bool,
    #[serde(default)]
    trust_backend_auth: bool,
    #[serde(default)]
    pass_auth_cookies: bool,
    #[serde(default)]
    admin_pass: bool,
}


#[derive(Deserialize)]
struct PanelSummary {
    key: String,
    name: String,
    group: String,
    enable: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PanelAppearance {
    title: String,
    subtitle: String,
    description: String,
    columns: u8,
    mobile_columns: u8,
    #[serde(default)]
    plain_links_editable: bool,
    #[serde(skip)]
    revision: Option<String>,
}

#[derive(Deserialize)]
struct PanelLinkList {
    links: Vec<PanelLink>,
    #[serde(skip)]
    revision: Option<String>,
}

#[derive(Clone, Deserialize, PartialEq, Serialize)]
struct PanelLink {
    name: String,
    url: String,
}

#[derive(Serialize)]
struct PanelLinksUpdate {
    links: Vec<PanelLink>,
    revision: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PanelLinkEdit {
    Existing(usize),
    Append,
    Remove(usize),
    Swap { position: usize, neighbor: usize },
}

impl PanelLinkList {
    fn validate(self) -> Result<Self, Error> {
        if self.links.len() > MAX_PANEL_LINKS
            || self.links.iter().any(|link| {
                link.name.trim().is_empty()
                    || link.name.chars().count() > 64
                    || link.url.is_empty()
                    || link.url.len() > 2048
            })
        {
            return Err(Error::BadResponse);
        }
        Ok(self)
    }

    fn update(
        &self,
        edit: PanelLinkEdit,
        revision: &str,
        replacement: Option<PanelLink>,
    ) -> Option<PanelLinksUpdate> {
        if !valid_panel_link_revision(revision) || self.revision.as_deref() != Some(revision) {
            return None;
        }
        if let (PanelLinkEdit::Swap { position, neighbor }, None) = (edit, replacement.as_ref()) {
            self.adjacent_links(position, neighbor)?;
            let mut links = self.links.clone();
            links.swap(position - 1, neighbor - 1);
            return Some(PanelLinksUpdate {
                links,
                revision: revision.to_owned(),
            });
        }
        let index = match (edit, replacement.as_ref()) {
            (PanelLinkEdit::Existing(position), Some(replacement)) => {
                let index = position.checked_sub(1)?;
                if self.links.get(index)? == replacement {
                    return None;
                }
                index
            }
            (PanelLinkEdit::Append, Some(_)) => {
                (self.links.len() < MAX_PANEL_LINKS).then_some(self.links.len())?
            }
            (PanelLinkEdit::Remove(position), None) => {
                let index = position.checked_sub(1)?;
                self.links.get(index)?;
                index
            }
            _ => return None,
        };
        let (before, selected_and_after) = self.links.split_at(index);
        let after = selected_and_after.get(1..).unwrap_or_default();
        let mut links =
            Vec::with_capacity(before.len() + usize::from(replacement.is_some()) + after.len());
        links.extend_from_slice(before);
        links.extend(replacement);
        links.extend_from_slice(after);
        Some(PanelLinksUpdate {
            links,
            revision: revision.to_owned(),
        })
    }

    fn adjacent_links(&self, position: usize, neighbor: usize) -> Option<[&PanelLink; 2]> {
        if position.abs_diff(neighbor) != 1 {
            return None;
        }
        let first = self.links.get(position.checked_sub(1)?)?;
        let second = self.links.get(neighbor.checked_sub(1)?)?;
        (first != second).then_some([first, second])
    }
}

#[derive(Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct PanelAppearanceUpdate {
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subtitle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    columns: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mobile_columns: Option<u8>,
}

#[derive(Serialize)]
struct GuardedPanelAppearanceUpdate {
    #[serde(flatten)]
    changes: PanelAppearanceUpdate,
    revision: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PanelAction {
    Copy,
    Delete,
}

#[derive(Deserialize)]
struct PanelDeletion {
    removed: usize,
}

enum Load<T> {
    Pending,
    Ready(T),
    Failed(&'static str),
}

fn label<'a>(name: &'a str, key: &'a str) -> &'a str {
    if name.is_empty() { key } else { name }
}

fn sites_path(key: &str) -> Option<String> {
    (!key.is_empty()
        && key.len() <= 64
        && key != "batch-delete"
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')))
    .then(|| format!("{LISTENERS_PATH}/{key}/sites"))
}

fn panel_path(key: &str, suffix: &'static str) -> Option<String> {
    (!key.is_empty()
        && key.len() <= 64
        && !matches!(
            key,
            "icons"
                | "favicon"
                | "preview"
                | "sunpanel"
                | "import"
                | "batch-delete"
                | "panels-order"
                | "panels-enable"
                | "panels-group"
                | "panels-delete"
        )
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')))
    .then(|| format!("{PANELS_PATH}/{key}{suffix}"))
}

async fn fetch_load<T: DeserializeOwned>(path: &str) -> Load<T> {
    match api::get(path).await {
        Ok(value) => Load::Ready(value),
        Err(Error::Http(401)) => Load::Failed("会话已失效。请刷新页面后重新登录。"),
        Err(error) => Load::Failed(error.notice()),
    }
}

fn load<T: DeserializeOwned + Send + Sync + 'static>(
    state: RwSignal<Load<T>>,
    busy: RwSignal<bool>,
    path: String,
) {
    busy.set(true);
    state.set(Load::Pending);
    spawn_local(async move {
        let _ = state.try_set(fetch_load(&path).await);
        let _ = busy.try_set(false);
    });
}

#[component]
pub fn WebView(administrator: bool) -> impl IntoView {
    let busy = RwSignal::new(false);
    let listeners = RwSignal::new(Load::<Vec<Listener>>::Pending);
    let sites = RwSignal::new(Load::<Vec<Site>>::Pending);
    let selected = RwSignal::new(None::<(String, String, bool)>);
    let statistics_site = RwSignal::new(None::<(String, String)>);
    let ca_site = RwSignal::new(None::<(String, String)>);
    let timeout_site = RwSignal::new(None::<(String, String, upstream_read_idle::Timeout)>);
    let balancing_site = RwSignal::new(None::<(String, String)>);
    let port_selection = RwSignal::new(None::<secondary_port::Selection>);
    let listener_query = RwSignal::new(String::new());
    let site_query = RwSignal::new(String::new());
    let listener_page = RwSignal::new(1_usize);
    let site_page = RwSignal::new(1_usize);
    // WP-25 认证选项：toggle 动作存下该监听器的站点路径，由顶层效果
    // 触发一次重读。
    let auth_reload = RwSignal::new(None::<String>);
    let auth_feedback = RwSignal::new(None::<String>);
    Effect::new(move |_| {
        if let Some(path) = auth_reload.get()
            && !busy.get_untracked()
        {
            load(sites, busy, path);
        }
    });

    Effect::new(move |_| {
        let previous = selected.get_untracked();
        let requested = listener_page.get_untracked();
        let updated = listeners.with(|result| {
            let Load::Ready(rows) = result else {
                return None;
            };
            let next = previous.as_ref().and_then(|(key, _, _)| {
                rows.iter()
                    .find(|listener| listener.key == *key)
                    .map(|listener| {
                        (
                            listener.key.clone(),
                            listener.label().to_owned(),
                            listener.enable,
                        )
                    })
            });
            let page = if requested > 1 {
                listener_query.with_untracked(|query| {
                    paginate(&filter_listeners(rows, query), requested, DEFAULT_PAGE_SIZE).number
                })
            } else {
                1
            };
            Some((next, page))
        });
        let Some((next, page)) = updated else { return };
        batch(move || {
            if page != requested {
                listener_page.set(page);
            }
            if next != previous {
                statistics_site.set(None);
                ca_site.set(None);
                timeout_site.set(None);
                balancing_site.set(None);
                if next.is_none() {
                    sites.set(Load::Pending);
                    site_query.set(String::new());
                    site_page.set(1);
                }
                selected.set(next);
            }
        });
    });
    Effect::new(move |_| {
        let requested = site_page.get_untracked();
        let page = sites.with(|result| match result {
            Load::Ready(rows) if requested > 1 => site_query.with_untracked(|query| {
                paginate(&filter_sites(rows, query), requested, DEFAULT_PAGE_SIZE).number
            }),
            _ => requested,
        });
        if page != requested {
            site_page.set(page);
        }
    });
    load(listeners, busy, LISTENERS_PATH.to_owned());

    view! {
        <section class="overview configuration-view">
            <div class="overview-heading">
                <h1>"Web 服务"</h1>
                <button class="quiet" type="button" disabled=move || busy.get()
                    on:click=move |_| {
                        if !busy.get_untracked() {
                            statistics_site.set(None);
                            ca_site.set(None);
                            timeout_site.set(None);
                            balancing_site.set(None);
                            port_selection.set(None);
                            load(listeners, busy, LISTENERS_PATH.to_owned());
                        }
                    }>"刷新监听器"</button>
            </div>
            <section class="module-panel configuration-panel">
                <h2>"监听器"</h2>
                <div class="configuration-toolbar">
                    <label for="listener-filter">"筛选监听器"</label>
                    <input id="listener-filter" type="search" maxlength="128"
                        prop:value=move || listener_query.get()
                        on:input=move |event| {
                            batch(move || {
                                listener_query.set(event_target_value(&event));
                                listener_page.set(1);
                            });
                        }/>
                </div>
                {move || listeners.with(|result| match result {
                    Load::Pending => status("正在读取监听器…").into_any(),
                    Load::Failed(reason) => status(reason).into_any(),
                    Load::Ready(rows) if rows.is_empty() => status("暂无监听器。").into_any(),
                    Load::Ready(rows) => {
                        let filtered = filter_listeners(rows, &listener_query.get());
                        let page = paginate(&filtered, listener_page.get(), DEFAULT_PAGE_SIZE);
                        if page.rows.is_empty() {
                            return status("没有匹配的监听器。").into_any();
                        }
                        let rendered = page.rows.iter().map(|listener| {
                            let key = listener.key.clone();
                            let name = listener.label().to_owned();
                            let path = sites_path(&key);
                            let pressed_key = key.clone();
                            let valid = path.is_some();
                            let text = name.clone();
                            let protocol = if listener.tls { "HTTPS" } else { "HTTP" };
                            let address = listener.address();
                            let enabled = listener.enable;
                            let port_action = administrator
                                .then(|| secondary_port::Selection::new(listener, rows))
                                .flatten()
                                .map(|target| {
                                    let label = format!("更改 {name} 的次级回环端口");
                                    view! {
                                        <button type="button" class="quiet" aria-label=label
                                            disabled=move || busy.get()
                                            on:click=move |_| {
                                                if !busy.get_untracked() {
                                                    port_selection.set(Some(target.clone()));
                                                }
                                            }>"更改次级回环端口"</button>
                                    }
                                });
                            view! {
                                <tr>
                                    <th scope="row">
                                        <button type="button" class="quiet"
                                            disabled=move || !valid || busy.get()
                                            aria-pressed=move || selected.with(|item| {
                                                item.as_ref().is_some_and(|(key, _, _)| key == &pressed_key)
                                            }).to_string()
                                            on:click=move |_| {
                                                if !busy.get_untracked() && let Some(path) = &path {
                                                    batch(|| {
                                                        statistics_site.set(None);
                                                        ca_site.set(None);
                                                        timeout_site.set(None);
                                                        balancing_site.set(None);
                                                        if !selected.with_untracked(|current| {
                                                            current.as_ref().is_some_and(|(current_key, _, _)| current_key == &key)
                                                        }) {
                                                            selected.set(Some((key.clone(), name.clone(), enabled)));
                                                            site_query.set(String::new());
                                                            site_page.set(1);
                                                        }
                                                        load(sites, busy, path.clone());
                                                    });
                                                }
                                            }>{text}</button>
                                        {(!valid).then(|| view! { <div class="help">"站点无法读取"</div> })}
                                    </th>
                                    <td>{address}</td>
                                    <td>{protocol}</td>
                                    <td>{enabled_badge(listener.enable)}</td>
                                    {administrator.then(|| view! { <td>{port_action}</td> })}
                                </tr>
                            }
                        }).collect_view();
                        view! {
                            <div class="configuration-table">
                                <table>
                                    <thead><tr><th scope="col">"名称"</th><th scope="col">"地址"</th>
                                        <th scope="col">"协议"</th><th scope="col">"状态"</th>
                                        {administrator.then(|| view! { <th scope="col">"操作"</th> })}
                                    </tr></thead>
                                    <tbody>{rendered}</tbody>
                                </table>
                            </div>
                            {page_controls("监听器分页", page.number, page.count, move |next| listener_page.set(next))}
                        }.into_any()
                    }
                })}
                {move || port_selection.get().map(|target| view! {
                    <secondary_port::SecondaryPort target listeners busy selection=port_selection/>
                })}
            </section>
            <section class="module-panel configuration-panel">
                <h2>"站点"</h2>
                {move || selected.with(|selection| {
                    let Some((key, name, enabled)) = selection else {
                        return status("请选择监听器查看站点。").into_any();
                    };
                    let path = sites_path(key);
                    let name = name.clone();
                    let listener = key.clone();
                    let ca_listener = listener.clone();
                    let sites_listener = listener.clone();
                    let timeout_listener = listener.clone();
                    let balancing_listener = listener.clone();
                    let enabled = *enabled;
                    view! {
                        <div class="configuration-toolbar">
                            <p>{name}</p>
                            <button type="button" class="quiet" disabled=move || busy.get()
                                on:click=move |_| {
                                    if !busy.get_untracked() && let Some(path) = &path {
                                        statistics_site.set(None);
                                        ca_site.set(None);
                                        timeout_site.set(None);
                                        balancing_site.set(None);
                                        load(sites, busy, path.clone());
                                    }
                                }>"刷新站点"</button>
                            <label for="site-filter">"筛选站点"</label>
                            <input id="site-filter" type="search" maxlength="128"
                                prop:value=move || site_query.get()
                                on:input=move |event| {
                                    batch(move || {
                                        site_query.set(event_target_value(&event));
                                        site_page.set(1);
                                    });
                                }/>
                        </div>
                        {move || sites.with(|result| {
                            sites_table(result, &site_query.get(), site_page, enabled, SitePanels {
                                statistics_site, ca_site, timeout_site, balancing_site,
                            }, sites_listener.clone(), administrator, auth_reload, auth_feedback)
                        })}
                        {move || statistics_site.get().map(|(site, name)| {
                            view! { <site_stats::SiteStats listener=listener.clone() site name/> }
                        })}
                        {move || ca_site.get().map(|(site, name)| {
                            view! { <upstream_ca::UpstreamCa listener=ca_listener.clone() site name administrator/> }
                        })}
                        {move || timeout_site.get().map(|(site, name, policy)| {
                            view! { <upstream_read_idle::UpstreamTimeout listener=timeout_listener.clone() site name administrator policy/> }
                        })}
                        {move || balancing_site.get().map(|(site, name)| {
                            view! { <upstream_balancing::UpstreamBalancing listener=balancing_listener.clone() site name administrator/> }
                        })}
                    }.into_any()
                })}
            </section>
            <topology::Topology/>
            <waf_policy::WafPolicy administrator/>
            <PanelLibrary administrator/>
        </section>
    }
}

#[component]
fn PanelLibrary(administrator: bool) -> impl IntoView {
    let requested = RwSignal::new(false);
    let busy = RwSignal::new(false);
    let panels = RwSignal::new(Load::<Vec<PanelSummary>>::Pending);
    let appearance = RwSignal::new(Load::<PanelAppearance>::Pending);
    let selected = RwSignal::new(None::<(String, String)>);
    let query = RwSignal::new(String::new());
    let enabled_filter = RwSignal::new(None::<bool>);
    let sort_by_name = RwSignal::new(false);
    let page_number = RwSignal::new(1_usize);
    let confirmation = RwSignal::new(None::<PanelAction>);
    let editing = RwSignal::new(false);
    let notice = RwSignal::new(None::<String>);
    let reset_list_selection = move || {
        page_number.set(1);
        selected.set(None);
        confirmation.set(None);
        editing.set(false);
    };
    let run_action = move |action: PanelAction, path: String| {
        batch(|| {
            confirmation.set(None);
            busy.set(true);
            selected.set(None);
            appearance.set(Load::Pending);
            notice.set(Some(
                match action {
                    PanelAction::Copy => "正在复制面板…",
                    PanelAction::Delete => "正在删除面板…",
                }
                .into(),
            ));
        });
        spawn_local(async move {
            let message = match apply_panel_action(&path, action).await {
                Ok(message) => {
                    if panels.try_set(Load::Pending).is_none() {
                        let _ = panels.try_set(fetch_load(PANELS_PATH).await);
                    }
                    Some(message)
                }
                Err(error) => {
                    let reason = panel_action_error(action, &error);
                    if panel_action_requires_refresh(&error) {
                        let _ = panels.try_set(Load::Failed(reason));
                        None
                    } else {
                        Some(reason.into())
                    }
                }
            };
            batch(|| {
                let _ = notice.try_set(message);
                let _ = busy.try_set(false);
            });
        });
    };

    view! {
        <section class="module-panel configuration-panel">
            <h2>"导航面板"</h2>
            <div class="configuration-toolbar">
                <button class="quiet" type="button" disabled=move || busy.get()
                    on:click=move |_| {
                        if !busy.get_untracked() {
                            batch(|| {
                                if !requested.get_untracked() {
                                    requested.set(true);
                                }
                                selected.set(None);
                                confirmation.set(None);
                                editing.set(false);
                                notice.set(None);
                                load(panels, busy, PANELS_PATH.to_owned());
                            });
                        }
                    }>{move || if requested.get() { "刷新面板" } else { "读取面板" }}</button>
                {move || requested.get().then(|| view! {
                    <label for="panel-filter">"按名称或分组筛选面板"</label>
                    <input id="panel-filter" type="search" maxlength="128"
                        prop:value=move || query.get()
                        on:input=move |event| {
                            batch(|| {
                                query.set(event_target_value(&event));
                                reset_list_selection();
                            });
                        }/>
                    <label for="panel-status-filter">"面板状态"</label>
                    <select id="panel-status-filter" prop:value=move || match enabled_filter.get() {
                        None => "all",
                        Some(true) => "enabled",
                        Some(false) => "disabled",
                    } on:change=move |event| {
                        let enabled = match event_target_value(&event).as_str() {
                            "enabled" => Some(true),
                            "disabled" => Some(false),
                            _ => None,
                        };
                        batch(|| {
                            enabled_filter.set(enabled);
                            reset_list_selection();
                        });
                    }>
                        <option value="all">"全部状态"</option>
                        <option value="enabled">"已启用"</option>
                        <option value="disabled">"已停用"</option>
                    </select>
                    <label for="panel-display-order">"显示顺序"</label>
                    <select id="panel-display-order"
                        prop:value=move || if sort_by_name.get() { "name" } else { "saved" }
                        on:change=move |event| {
                            batch(|| {
                                sort_by_name.set(event_target_value(&event) == "name");
                                reset_list_selection();
                            });
                        }>
                        <option value="saved">"保存顺序"</option>
                        <option value="name">"名称升序"</option>
                    </select>
                })}
            </div>
            {move || requested.get().then(|| panels.with(|result| {
                let rows = match result {
                    Load::Pending => return status("正在读取面板…").into_any(),
                    Load::Failed(reason) => return status(reason).into_any(),
                    Load::Ready(rows) if rows.is_empty() => return status("暂无导航面板。").into_any(),
                    Load::Ready(rows) => rows,
                };
                let mut filtered = filter_panels(rows, &query.get(), enabled_filter.get());
                if sort_by_name.get() {
                    sort_panels_by_name(&mut filtered);
                }
                let page = paginate(&filtered, page_number.get(), DEFAULT_PAGE_SIZE);
                if page.rows.is_empty() {
                    return status("没有匹配的导航面板。").into_any();
                }
                let rendered = page.rows.iter().map(|panel| {
                    let key = panel.key.clone();
                    let pressed_key = key.clone();
                    let name = label(&panel.name, &key).to_owned();
                    let text = name.clone();
                    let group = if panel.group.is_empty() { "—".to_owned() } else { panel.group.clone() };
                    let path = panel_path(&key, "/appearance");
                    let valid = path.is_some();
                    view! {
                        <tr>
                            <th scope="row">
                                <button type="button" class="quiet"
                                    disabled=move || !valid || busy.get()
                                    aria-pressed=move || selected.with(|item| {
                                        item.as_ref().is_some_and(|(key, _)| key == &pressed_key)
                                    }).to_string()
                                    on:click=move |_| {
                                        if !busy.get_untracked() && let Some(path) = &path {
                                            batch(|| {
                                                selected.set(Some((key.clone(), name.clone())));
                                                confirmation.set(None);
                                                editing.set(false);
                                                notice.set(None);
                                                load_panel_appearance(appearance, busy, path.clone());
                                            });
                                        }
                                    }>{text}</button>
                            </th>
                            <td>{group}</td>
                            <td>{enabled_badge(panel.enable)}</td>
                        </tr>
                    }
                }).collect_view();
                view! {
                    <div class="configuration-table">
                        <table>
                            <thead><tr><th scope="col">"名称"</th><th scope="col">"分组"</th>
                                <th scope="col">"状态"</th></tr></thead>
                            <tbody>{rendered}</tbody>
                        </table>
                    </div>
                    {page_controls("导航面板分页", page.number, page.count, move |next| page_number.set(next))}
                }.into_any()
            }))}
            {move || selected.with(|selection| selection.as_ref().map(|(key, name)| {
                let heading = format!("{name} 的外观");
                let action_path = administrator.then(|| panel_path(key, "")).flatten();
                let editor_path = action_path.as_ref().map(|path| format!("{path}/appearance"));
                let key = key.clone();
                let source = name.clone();
                view! {
                    <div class="configuration-toolbar"><h3>{heading}</h3></div>
                    {move || appearance.with(|result| {
                        if let (true, Some(path), Load::Ready(current)) = (editing.get(), &editor_path, result)
                            && let Some(revision) = current.revision.clone()
                        {
                            return panel_appearance_editor(current, path.clone(), revision, appearance, busy, editing, notice);
                        }
                        panel_appearance(result)
                    })}
                    {action_path.map(|path| view! {
                        {move || if editing.get() {
                            ().into_any()
                        } else if let Some(action) = confirmation.get() {
                            let path = path.clone();
                            let (prompt, button_text) = match action {
                                PanelAction::Copy => (format!("将「{source}」复制为停用草稿？"), "确认复制"),
                                PanelAction::Delete => (format!("删除停用面板「{source}」？"), "确认删除"),
                            };
                            view! {
                                <div class="configuration-toolbar">
                                    <p>{prompt}</p>
                                    <button class="quiet" type="button"
                                        on:click=move |_| confirmation.set(None)>"取消"</button>
                                    <button type="button" disabled=move || busy.get()
                                        on:click=move |_| {
                                            if !busy.get_untracked() && confirmation.get_untracked() == Some(action) {
                                                run_action(action, path.clone());
                                            }
                                        }>{button_text}</button>
                                </div>
                            }.into_any()
                        } else {
                            let disabled_panel = panels.with(|result| {
                                matches!(result, Load::Ready(rows)
                                    if rows.iter().any(|panel| panel.key == key && !panel.enable))
                            });
                            let buttons = [
                                (PanelAction::Copy, "复制为停用草稿"),
                                (PanelAction::Delete, "删除停用面板"),
                            ].into_iter()
                                .filter(|(action, _)| *action == PanelAction::Copy || disabled_panel)
                                .map(|(action, text)| view! {
                                    <button class="quiet" type="button" disabled=move || busy.get()
                                        on:click=move |_| {
                                            if !busy.get_untracked() {
                                                confirmation.set(Some(action));
                                                notice.set(None);
                                            }
                                        }>{text}</button>
                                }).collect_view();
                            let (can_edit, can_read_links) = appearance.with(|result| match result {
                                Load::Ready(appearance) if disabled_panel =>
                                    (appearance.revision.is_some(), appearance.plain_links_editable),
                                _ => (false, false),
                            });
                            view! {
                                <div class="configuration-toolbar">
                                    {can_edit.then(|| view! {
                                        <button class="quiet" type="button" disabled=move || busy.get()
                                            on:click=move |_| {
                                                if !busy.get_untracked() {
                                                    editing.set(true);
                                                    notice.set(None);
                                                }
                                            }>"编辑外观"</button>
                                    })}
                                    {buttons}
                                </div>
                                {can_read_links.then(|| view! { <PanelLinksView path=format!("{path}/links") busy/> })}
                            }.into_any()
                        }}
                    })}
                }
            }))}
            {move || notice.get().map(|notice| {
                view! { <p class="configuration-message" role="status">{notice}</p> }
            })}
        </section>
    }
}

async fn apply_panel_action(path: &str, action: PanelAction) -> Result<String, Error> {
    match action {
        PanelAction::Copy => {
            let draft: PanelSummary =
                api::post(&format!("{path}/copy"), &serde_json::json!({})).await?;
            if draft.enable || panel_path(&draft.key, "").is_none_or(|copy_path| copy_path == path)
            {
                return Err(Error::BadResponse);
            }
            Ok(format!(
                "停用草稿「{}」已保存。",
                label(&draft.name, &draft.key)
            ))
        }
        PanelAction::Delete => {
            let result: PanelDeletion = api::delete(path).await?;
            if result.removed != 1 {
                return Err(Error::BadResponse);
            }
            Ok("停用面板已删除。".into())
        }
    }
}

#[component]
fn PanelLinksView(path: String, busy: RwSignal<bool>) -> impl IntoView {
    let result = RwSignal::new(None::<Load<PanelLinkList>>);
    let page = RwSignal::new(1_usize);
    let query = RwSignal::new(String::new());
    let editing = RwSignal::new(None::<PanelLinkEdit>);
    let notice = RwSignal::new(None::<&'static str>);
    let request = move |update: Option<PanelLinksUpdate>| {
        if busy.get_untracked() {
            return;
        }
        let path = path.clone();
        let requested = page.get_untracked();
        let requested_query = query.get_untracked();
        batch(|| {
            busy.set(true);
            editing.set(None);
            result.set(Some(Load::Pending));
            notice.set(update.is_some().then_some("正在保存普通链接…"));
        });
        spawn_local(async move {
            let (response, message) = if let Some(update) = update {
                match api::put::<PanelSummary>(&path, &update).await {
                    Ok(panel)
                        if !panel.enable
                            && panel_path(&panel.key, "/links").as_deref()
                                == Some(path.as_str()) =>
                    {
                        (read_panel_links(&path).await, Some("普通链接已保存。"))
                    }
                    Err(Error::Http(412)) => {
                        (Load::Failed("链接已变更。请刷新普通链接后重新核对。"), None)
                    }
                    Err(Error::Http(409)) => (
                        Load::Failed("面板当前无法编辑，或配置有并发变更。请重新读取面板。"),
                        None,
                    ),
                    Err(Error::Http(400)) => (
                        Load::Failed("配置未通过校验。请刷新普通链接并核对输入。"),
                        None,
                    ),
                    Err(Error::Http(401)) => {
                        (Load::Failed("会话已失效。请刷新页面后重新登录。"), None)
                    }
                    Err(Error::Http(403)) => (Load::Failed("当前会话无权保存普通链接。"), None),
                    _ => (Load::Failed("无法确认保存结果。请刷新普通链接。"), None),
                }
            } else {
                (read_panel_links(&path).await, None)
            };
            batch(|| {
                if requested > 1
                    && let Load::Ready(list) = &response
                {
                    let matches = matching_panel_links(&list.links, &requested_query);
                    let current = paginate(&matches, requested, DEFAULT_PAGE_SIZE).number;
                    if current != requested {
                        let _ = page.try_set(current);
                    }
                }
                let _ = result.try_set(Some(response));
                let _ = notice.try_set(message);
                let _ = busy.try_set(false);
            });
        });
    };
    let refresh = request.clone();
    let select = move |edit| {
        if !busy.get_untracked() {
            notice.set(None);
            editing.set(Some(edit));
        }
    };

    view! {
        <section aria-labelledby="panel-plain-links-heading">
            <h4 id="panel-plain-links-heading">"普通导航链接"</h4>
            <div class="configuration-toolbar">
                <button type="button" class="quiet" disabled=move || busy.get()
                    on:click=move |_| refresh(None)>
                    {move || if result.with(Option::is_none) { "读取普通链接" } else { "刷新普通链接" }}
                </button>
                {move || result.with(|state| matches!(state, Some(Load::Ready(list))
                    if list.revision.is_some() && list.links.len() < MAX_PANEL_LINKS)).then(|| view! {
                    <button type="button" class="quiet" disabled=move || busy.get()
                        on:click=move |_| select(PanelLinkEdit::Append)>"新增普通链接"</button>
                })}
            </div>
            {move || notice.get().map(status)}
            {move || result.with(|result| matches!(result, Some(Load::Ready(list)) if !list.links.is_empty()))
                .then(|| view! {
                    <div class="configuration-toolbar">
                        <label for="panel-link-filter">"按名称或地址筛选普通链接"</label>
                        <input id="panel-link-filter" type="search" maxlength="2048"
                            prop:value=move || query.get()
                            on:input=move |event| {
                                batch(|| {
                                    query.set(event_target_value(&event));
                                    page.set(1);
                                    editing.set(None);
                                });
                            }/>
                    </div>
                })}
            {move || editing.get().and_then(|edit| result.with(|state| {
                let Some(Load::Ready(list)) = state else { return None; };
                let revision = list.revision.clone()?;
                let request = request.clone();
                let save = Callback::new(move |replacement| {
                    if busy.get_untracked() || editing.get_untracked() != Some(edit) {
                        return;
                    }
                    let update = result.with_untracked(|state| match state {
                        Some(Load::Ready(list)) => list.update(edit, &revision, replacement),
                        _ => None,
                    });
                    if let Some(update) = update {
                        request(Some(update));
                    }
                });
                let (position, current) = match edit {
                    PanelLinkEdit::Existing(position) | PanelLinkEdit::Remove(position) =>
                        (position, Some(list.links.get(position.checked_sub(1)?)?.clone())),
                    PanelLinkEdit::Append if list.links.len() < MAX_PANEL_LINKS =>
                        (list.links.len() + 1, None),
                    PanelLinkEdit::Append => return None,
                    PanelLinkEdit::Swap { position, neighbor } => {
                        let [first, second] = list.adjacent_links(position, neighbor)?;
                        return Some(confirm_panel_link_swap(
                            (position, first), (neighbor, second), busy, editing, save,
                        ));
                    }
                };
                Some(panel_link_editor(edit, position, current, busy, editing, save))
            }))}
            {move || result.with(|result| match result {
                None => ().into_any(),
                Some(Load::Pending) => status("正在读取普通导航链接…").into_any(),
                Some(Load::Failed(reason)) => status(reason).into_any(),
                Some(Load::Ready(list)) if list.links.is_empty() => status("此草稿暂无普通导航链接。").into_any(),
                Some(Load::Ready(list)) => {
                    let query = query.get();
                    let matching = matching_panel_links(&list.links, &query);
                    let window = paginate(&matching, page.get(), DEFAULT_PAGE_SIZE);
                    if window.rows.is_empty() {
                        return status("没有匹配的普通导航链接。").into_any();
                    }
                    let first = (window.number - 1) * DEFAULT_PAGE_SIZE + 1;
                    let last = first + window.rows.len() - 1;
                    let total = list.links.len();
                    let editable = list.revision.is_some();
                    let summary = if query.trim().is_empty() {
                        format!("第 {first} 至 {last} 条，共 {total} 条。")
                    } else {
                        format!("显示匹配结果 {first} 至 {last}，共 {} 条匹配，已保存 {total} 条。", matching.len())
                    };
                    let rows = window.rows.iter().map(|&(position, link)| view! {
                        <tr>
                            <td>{position}</td>
                            <th scope="row">{link.name.clone()}</th>
                            <td><bdi dir="ltr"><code>{link.url.clone()}</code></bdi></td>
                            {editable.then(|| view! {
                                <td>
                                    <button type="button" class="quiet"
                                        aria-label=format!("编辑第 {position} 条普通链接")
                                        disabled=move || busy.get()
                                        on:click=move |_| select(PanelLinkEdit::Existing(position))>
                                        "编辑"
                                    </button>
                                    {[(position - 1, "前移"), (position + 1, "后移")]
                                        .into_iter().map(|(neighbor, action)| {
                                            let available = list.adjacent_links(position, neighbor).is_some();
                                            view! {
                                                <button type="button" class="quiet"
                                                    aria-label=format!("{action}第 {position} 条普通链接")
                                                    disabled=move || !available || busy.get()
                                                    on:click=move |_| {
                                                        if available {
                                                            select(PanelLinkEdit::Swap { position, neighbor });
                                                        }
                                                    }>{action}</button>
                                            }
                                        }).collect_view()}
                                    <button type="button" class="quiet"
                                        aria-label=format!("移除第 {position} 条普通链接")
                                        disabled=move || busy.get()
                                        on:click=move |_| select(PanelLinkEdit::Remove(position))>
                                        "移除"
                                    </button>
                                </td>
                            })}
                        </tr>
                    }).collect_view();
                    view! {
                        <p class="configuration-message" role="status">{summary}</p>
                        <div class="configuration-table">
                            <table aria-label="普通导航链接">
                                <thead><tr><th scope="col">"保存序号"</th>
                                    <th scope="col">"名称"</th><th scope="col">"地址"</th>
                                    {editable.then(|| view! { <th scope="col">"操作"</th> })}
                                </tr></thead>
                                <tbody>{rows}</tbody>
                            </table>
                        </div>
                        {page_controls("普通导航链接分页", window.number, window.count, move |next| {
                            batch(|| {
                                editing.set(None);
                                page.set(next);
                            });
                        })}
                    }.into_any()
                }
            })}
        </section>
    }
}

async fn read_panel_links(path: &str) -> Load<PanelLinkList> {
    let outcome = api::get_with_header::<PanelLinkList>(path, PANEL_LINK_REVISION)
        .await
        .and_then(|(mut list, revision)| {
            list.revision = revision.filter(|value| valid_panel_link_revision(value));
            list.validate()
        });
    match outcome {
        Ok(list) => Load::Ready(list),
        Err(Error::Http(401)) => Load::Failed("会话已失效。请刷新页面后重新登录。"),
        Err(Error::Http(404)) => Load::Failed("面板不存在，或此实例未提供链接查看。"),
        Err(Error::Http(409)) => Load::Failed("面板当前不支持查看普通链接。请刷新面板列表。"),
        Err(error) => Load::Failed(error.notice()),
    }
}

fn valid_panel_link_revision(revision: &str) -> bool {
    revision.len() == 64
        && revision
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn proposed_panel_link(
    current: Option<&PanelLink>,
    name: &str,
    url: &str,
) -> Result<PanelLink, &'static str> {
    let name = name.trim();
    let url = url.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err("名称应为 1 至 64 个字符。");
    }
    if !current.is_some_and(|current| url == current.url) {
        let authority = url
            .split_once("://")
            .filter(|(scheme, _)| {
                scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
            })
            .and_then(|(_, tail)| tail.split('/').next());
        if url.len() > 2048
            || authority
                .is_none_or(|authority| authority.is_empty() || authority.contains(['@', '%']))
            || url.contains(['?', '#', '{', '}', '\\'])
            || url.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err("地址应为最多 2048 字节的 HTTP 或 HTTPS 绝对地址，无凭据、查询或片段。");
        }
        // The browser normalizes IDNs during URL parsing, but saving uses the original authority.
        if authority.is_some_and(|authority| !authority.is_ascii()) {
            return Err("国际化域名请使用 Punycode 编码。");
        }
    }
    if current.is_some_and(|current| name == current.name && url == current.url) {
        return Err("此链接没有变更。");
    }
    Ok(PanelLink {
        name: name.into(),
        url: url.into(),
    })
}

fn confirm_panel_link_swap(
    first: (usize, &PanelLink),
    second: (usize, &PanelLink),
    busy: RwSignal<bool>,
    editing: RwSignal<Option<PanelLinkEdit>>,
    save: Callback<Option<PanelLink>>,
) -> AnyView {
    let cancel = NodeRef::<leptos::html::Button>::new();
    cancel.on_load(|button| {
        let _ = button.focus();
    });
    let heading = format!("交换第 {} 条与第 {} 条普通链接", first.0, second.0);
    let entries = [(first, second), (second, first)]
        .into_iter()
        .map(|((from, link), (to, _))| {
            let name = link.name.clone();
            let url = link.url.clone();
            view! {
                <div>
                    <dt>{format!("第 {from} 条 → 第 {to} 条")}</dt>
                    <dd>{name}</dd>
                    <dd><bdi dir="ltr"><code>{url}</code></bdi></dd>
                </div>
            }
        })
        .collect_view();
    view! {
        <section aria-labelledby="panel-link-edit-heading">
            <h4 id="panel-link-edit-heading">{heading}</h4>
            <dl class="metrics system-details">{entries}</dl>
            <div class="configuration-toolbar">
                <button type="button" class="quiet" node_ref=cancel disabled=move || busy.get()
                    on:click=move |_| editing.set(None)>"取消移动链接"</button>
                <button type="button" disabled=move || busy.get()
                    on:click=move |_| save.run(None)>"确认移动链接"</button>
            </div>
        </section>
    }
    .into_any()
}

fn panel_link_editor(
    edit: PanelLinkEdit,
    position: usize,
    current: Option<PanelLink>,
    busy: RwSignal<bool>,
    editing: RwSignal<Option<PanelLinkEdit>>,
    save: Callback<Option<PanelLink>>,
) -> AnyView {
    let (heading, prompt, cancel_label) = match edit {
        PanelLinkEdit::Existing(_) => (
            format!("编辑第 {position} 条普通链接"),
            "确认将这条链接保存到停用面板？",
            "取消编辑链接",
        ),
        PanelLinkEdit::Append => (
            format!("新增第 {position} 条普通链接"),
            "确认将这条链接追加到停用面板末尾？",
            "取消新增链接",
        ),
        PanelLinkEdit::Remove(_) => {
            let Some(current) = current else {
                return ().into_any();
            };
            let cancel = NodeRef::<leptos::html::Button>::new();
            cancel.on_load(|button| {
                let _ = button.focus();
            });
            return view! {
                <section aria-labelledby="panel-link-edit-heading">
                    <h4 id="panel-link-edit-heading">{format!("移除第 {position} 条普通链接")}</h4>
                    <dl class="metrics system-details">
                        <div><dt>"原名称"</dt><dd>{current.name}</dd></div>
                        <div><dt>"原地址"</dt><dd><bdi dir="ltr"><code>{current.url}</code></bdi></dd></div>
                    </dl>
                    <div class="configuration-toolbar">
                        <button type="button" class="quiet" node_ref=cancel disabled=move || busy.get()
                            on:click=move |_| editing.set(None)>"取消移除链接"</button>
                        <button type="button" disabled=move || busy.get()
                            on:click=move |_| save.run(None)>"确认移除链接"</button>
                    </div>
                </section>
            }.into_any();
        }
        PanelLinkEdit::Swap { .. } => return ().into_any(),
    };
    let name = RwSignal::new(
        current
            .as_ref()
            .map_or_else(String::new, |link| link.name.clone()),
    );
    let url = RwSignal::new(
        current
            .as_ref()
            .map_or_else(String::new, |link| link.url.clone()),
    );
    let input = NodeRef::<leptos::html::Textarea>::new();
    input.on_load(|input| {
        let _ = input.focus();
    });
    let pending = RwSignal::new(None::<PanelLink>);
    let error = RwSignal::new(None::<&'static str>);
    let locked = move || busy.get() || pending.with(Option::is_some);
    let original = current.clone();
    let prepare = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if busy.get_untracked()
            || editing.get_untracked() != Some(edit)
            || pending.with_untracked(Option::is_some)
        {
            return;
        }
        match proposed_panel_link(
            original.as_ref(),
            &name.get_untracked(),
            &url.get_untracked(),
        ) {
            Ok(next)
                if original.as_ref().is_some_and(|link| link.url == next.url)
                    || web_sys::Url::new(&next.url).is_ok() =>
            {
                pending.set(Some(next));
                error.set(None);
            }
            Ok(_) => error.set(Some("地址格式不正确。")),
            Err(reason) => error.set(Some(reason)),
        }
    };
    view! {
        <section aria-labelledby="panel-link-edit-heading">
            <h4 id="panel-link-edit-heading">{heading}</h4>
            <form class="perf-card-body" on:submit=prepare>
                <label for="panel-link-name">"名称"</label>
                <textarea id="panel-link-name" rows="2" maxlength="128" node_ref=input
                    prop:value=move || name.get() readonly=locked required
                    on:input=move |event| name.set(event_target_value(&event))></textarea>
                <label for="panel-link-url">"地址"</label>
                <input id="panel-link-url" type="text" maxlength="2048" dir="ltr"
                    prop:value=move || url.get() readonly=locked required
                    on:input=move |event| url.set(event_target_value(&event))/>
                {move || pending.with(|draft| match draft {
                    Some(next) => {
                        let after_name = next.name.clone();
                        let after_url = next.url.clone();
                        view! {
                            <p class="help">{prompt}</p>
                            <dl class="metrics system-details">
                                {current.as_ref().map(|link| view! {
                                    <div><dt>"原名称"</dt><dd>{link.name.clone()}</dd></div>
                                })}
                                <div><dt>"新名称"</dt><dd>{after_name}</dd></div>
                                {current.as_ref().map(|link| view! {
                                    <div><dt>"原地址"</dt><dd><bdi dir="ltr"><code>{link.url.clone()}</code></bdi></dd></div>
                                })}
                                <div><dt>"新地址"</dt><dd><bdi dir="ltr"><code>{after_url}</code></bdi></dd></div>
                            </dl>
                            <button type="button" class="quiet" disabled=move || busy.get()
                                on:click=move |_| pending.set(None)>"返回修改"</button>
                            <button type="button" disabled=move || busy.get()
                                on:click=move |_| {
                                    if !busy.get_untracked()
                                        && let Some(replacement) = pending.try_update(Option::take).flatten()
                                    {
                                        save.run(Some(replacement));
                                    }
                                }>"确认保存链接"</button>
                        }.into_any()
                    }
                    None => view! {
                        <button type="submit" disabled=move || busy.get()>"预览变更"</button>
                    }.into_any(),
                })}
                <button type="button" class="quiet" disabled=move || busy.get()
                    on:click=move |_| editing.set(None)>{cancel_label}</button>
            </form>
            {move || error.get().map(status)}
        </section>
    }
    .into_any()
}

fn matching_panel_links<'a>(links: &'a [PanelLink], query: &str) -> Vec<(usize, &'a PanelLink)> {
    let query = query.trim();
    let name_query = query.to_lowercase();
    links
        .iter()
        .enumerate()
        .filter(|(_, link)| {
            query.is_empty()
                || link.url.contains(query)
                || link.name.to_lowercase().contains(&name_query)
        })
        .map(|(index, link)| (index + 1, link))
        .collect()
}

fn panel_action_requires_refresh(error: &Error) -> bool {
    matches!(
        error,
        Error::Connection
            | Error::BadResponse
            | Error::Http(401 | 403 | 404 | 408 | 409 | 500..=599)
    )
}

fn panel_action_error(action: PanelAction, error: &Error) -> &'static str {
    match (action, error) {
        (_, Error::Http(401)) => "会话已失效。请刷新页面后重新登录。",
        (_, Error::Http(403)) => "当前会话无权操作面板。请重新读取清单。",
        (_, Error::Http(404)) => "面板已不存在。请刷新清单。",
        (PanelAction::Copy, Error::Http(409)) => "配置已变更或已达面板数量上限。请刷新清单。",
        (PanelAction::Delete, Error::Http(409)) => "面板仍被引用、已启用或配置已变更。请刷新清单。",
        (_, Error::Connection | Error::BadResponse | Error::Http(408 | 500..=599)) => {
            "无法确认面板操作结果。请先刷新清单。"
        }
        (_, error) => error.notice(),
    }
}

fn load_panel_appearance(
    appearance: RwSignal<Load<PanelAppearance>>,
    busy: RwSignal<bool>,
    path: String,
) {
    busy.set(true);
    appearance.set(Load::Pending);
    spawn_local(async move {
        let _ = appearance.try_set(read_panel_appearance(&path).await);
        let _ = busy.try_set(false);
    });
}

async fn read_panel_appearance(path: &str) -> Load<PanelAppearance> {
    match api::get_with_header::<PanelAppearance>(path, PANEL_APPEARANCE_REVISION).await {
        Ok((mut appearance, revision)) => {
            appearance.revision = revision.filter(|value| valid_appearance_revision(value));
            Load::Ready(appearance)
        }
        Err(Error::Http(401)) => Load::Failed("会话已失效。请刷新页面后重新登录。"),
        Err(error) => Load::Failed(error.notice()),
    }
}

fn valid_appearance_revision(revision: &str) -> bool {
    revision.len() == 324 && revision.split('.').all(valid_panel_link_revision)
}

fn panel_appearance(result: &Load<PanelAppearance>) -> AnyView {
    let appearance = match result {
        Load::Pending => return status("正在读取面板外观…").into_any(),
        Load::Failed(reason) => return status(reason).into_any(),
        Load::Ready(appearance) => appearance,
    };
    let description = label(&appearance.description, "—")
        .lines()
        .enumerate()
        .map(|(index, line)| {
            view! {
                {(index > 0).then(|| view! { <br/> })}
                {line.to_owned()}
            }
        })
        .collect_view();
    view! {
        <dl class="metrics system-details">
            <div><dt>"标题"</dt><dd>{label(&appearance.title, "—").to_owned()}</dd></div>
            <div><dt>"副标题"</dt><dd>{label(&appearance.subtitle, "—").to_owned()}</dd></div>
            <div><dt>"描述"</dt><dd>{description}</dd></div>
            <div><dt>"桌面列数"</dt><dd>{appearance.columns}</dd></div>
            <div><dt>"移动端列数"</dt><dd>{appearance.mobile_columns}</dd></div>
        </dl>
    }
    .into_any()
}

fn panel_appearance_update(
    current: &PanelAppearance,
    title: &str,
    subtitle: &str,
    description: &str,
    columns: &str,
    mobile_columns: &str,
) -> Result<PanelAppearanceUpdate, &'static str> {
    let title = title.trim();
    let subtitle = subtitle.trim();
    let description = description.trim();
    if title.chars().count() > 100 || subtitle.chars().count() > 200 {
        return Err("标题最多 100 个字符，副标题最多 200 个字符。");
    }
    if description.chars().count() > 200 {
        return Err("描述最多 200 个字符。");
    }
    let (Ok(columns @ 1..=12), Ok(mobile_columns @ 1..=8)) =
        (columns.parse::<u8>(), mobile_columns.parse::<u8>())
    else {
        return Err("桌面列数须为 1 到 12，移动端列数须为 1 到 8。");
    };
    let update = PanelAppearanceUpdate {
        title: (title != current.title.trim()).then(|| title.to_owned()),
        subtitle: (subtitle != current.subtitle.trim()).then(|| subtitle.to_owned()),
        description: (description != current.description.trim()).then(|| description.to_owned()),
        columns: (columns != current.columns).then_some(columns),
        mobile_columns: (mobile_columns != current.mobile_columns).then_some(mobile_columns),
    };
    if update == PanelAppearanceUpdate::default() {
        return Err("外观没有变更。");
    }
    Ok(update)
}

fn appearance_review_rows(
    current: &PanelAppearance,
    changes: &PanelAppearanceUpdate,
) -> Vec<(&'static str, String, String)> {
    let text = [
        ("标题", &current.title, changes.title.as_ref()),
        ("副标题", &current.subtitle, changes.subtitle.as_ref()),
        ("描述", &current.description, changes.description.as_ref()),
    ]
    .into_iter()
    .filter_map(|(field, saved, proposed)| {
        proposed.map(|proposed| (field, saved.clone(), proposed.clone()))
    });
    let numbers = [
        ("桌面列数", current.columns, changes.columns),
        ("移动端列数", current.mobile_columns, changes.mobile_columns),
    ]
    .into_iter()
    .filter_map(|(field, saved, proposed)| {
        proposed.map(|proposed| (field, saved.to_string(), proposed.to_string()))
    });
    text.chain(numbers).collect()
}

enum AppearanceSaveFailure {
    Correct(&'static str),
    Reread(&'static str),
}

fn appearance_save_failure(error: Error) -> AppearanceSaveFailure {
    let reason = match error {
        Error::Http(400) => {
            return AppearanceSaveFailure::Correct("外观未通过配置校验。请核对输入后重新确认。");
        }
        Error::Http(401) => "会话已失效。请刷新页面后重新登录。",
        Error::Http(403) => "当前会话无权保存面板外观。请重新读取面板。",
        Error::Http(404) => "面板已不存在。请刷新清单。",
        Error::Http(409) => "面板已启用或配置已变更。请重新读取面板后再试。",
        Error::Http(412) => "已提交的面板外观字段发生变更。请重新读取面板后再试。",
        _ => "无法确认保存结果。请重新读取面板外观。",
    };
    AppearanceSaveFailure::Reread(reason)
}

fn panel_appearance_editor(
    current: &PanelAppearance,
    path: String,
    revision: String,
    appearance: RwSignal<Load<PanelAppearance>>,
    busy: RwSignal<bool>,
    editing: RwSignal<bool>,
    notice: RwSignal<Option<String>>,
) -> AnyView {
    let title = RwSignal::new(current.title.clone());
    let subtitle = RwSignal::new(current.subtitle.clone());
    let description = RwSignal::new(current.description.clone());
    let columns = RwSignal::new(current.columns.to_string());
    let mobile_columns = RwSignal::new(current.mobile_columns.to_string());
    let pending = RwSignal::new(None::<PanelAppearanceUpdate>);
    let reviewing = move || pending.with(Option::is_some);
    let locked = move || busy.get() || reviewing();
    let review_revision = revision.clone();
    let preview_revision = revision.clone();
    let prepare = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if busy.get_untracked() || pending.with_untracked(Option::is_some) {
            return;
        }
        let update = appearance.with_untracked(|result| match result {
            Load::Ready(current)
                if current.revision.as_deref() == Some(review_revision.as_str()) =>
            {
                panel_appearance_update(
                    current,
                    &title.get_untracked(),
                    &subtitle.get_untracked(),
                    &description.get_untracked(),
                    &columns.get_untracked(),
                    &mobile_columns.get_untracked(),
                )
            }
            _ => Err("请重新读取面板外观。"),
        });
        match update {
            Ok(update) => {
                pending.set(Some(update));
                notice.set(None);
            }
            Err(reason) => notice.set(Some(reason.into())),
        }
    };
    let save = move |_| {
        if busy.get_untracked() || !editing.get_untracked() {
            return;
        }
        if !appearance.with_untracked(|result| {
            matches!(result, Load::Ready(current) if current.revision.as_deref() == Some(revision.as_str()))
        }) {
            return;
        }
        let Some(changes) = pending.try_update(Option::take).flatten() else {
            return;
        };
        let update = GuardedPanelAppearanceUpdate {
            changes,
            revision: revision.clone(),
        };
        busy.set(true);
        notice.set(Some("正在保存面板外观…".into()));
        let path = path.clone();
        spawn_local(async move {
            let outcome = match api::put::<PanelSummary>(&path, &update).await {
                Ok(panel)
                    if !panel.enable
                        && panel_path(&panel.key, "/appearance").as_deref()
                            == Some(path.as_str()) =>
                {
                    let _ = editing.try_set(false);
                    if appearance.try_set(Load::Pending).is_none() {
                        let _ = appearance.try_set(read_panel_appearance(&path).await);
                    }
                    Ok("停用面板外观已保存。")
                }
                other => Err(appearance_save_failure(
                    other.err().unwrap_or(Error::BadResponse),
                )),
            };
            batch(|| {
                match outcome {
                    Ok(message) | Err(AppearanceSaveFailure::Correct(message)) => {
                        let _ = notice.try_set(Some(message.into()));
                    }
                    Err(AppearanceSaveFailure::Reread(reason)) => {
                        let _ = editing.try_set(false);
                        let _ = appearance.try_set(Load::Failed(reason));
                        let _ = notice.try_set(None);
                    }
                }
                let _ = busy.try_set(false);
            });
        });
    };
    view! {
        <form class="perf-card-body" on:submit=prepare>
            <label for="panel-title">"标题"</label>
            <input id="panel-title" type="text" readonly=locked prop:value=move || title.get()
                on:input=move |event| title.set(event_target_value(&event))/>
            <label for="panel-subtitle">"副标题"</label>
            <input id="panel-subtitle" type="text" readonly=locked prop:value=move || subtitle.get()
                on:input=move |event| subtitle.set(event_target_value(&event))/>
            <label for="panel-description">"描述（最多 200 个字符）"</label>
            <textarea id="panel-description" rows="3" readonly=locked prop:value=move || description.get()
                on:input=move |event| description.set(event_target_value(&event))></textarea>
            <label for="panel-columns">"桌面列数"</label>
            <input id="panel-columns" type="number" min="1" max="12" step="1" required
                readonly=locked prop:value=move || columns.get()
                on:input=move |event| columns.set(event_target_value(&event))/>
            <label for="panel-mobile-columns">"移动端列数"</label>
            <input id="panel-mobile-columns" type="number" min="1" max="8" step="1" required
                readonly=locked prop:value=move || mobile_columns.get()
                on:input=move |event| mobile_columns.set(event_target_value(&event))/>
            {move || pending.with(|update| if let Some(update) = update {
                let rows = appearance.with(|result| match result {
                    Load::Ready(current)
                        if current.revision.as_deref() == Some(preview_revision.as_str()) =>
                    {
                        Some(appearance_review_rows(current, update))
                    }
                    _ => None,
                });
                let Some(rows) = rows else {
                    return status("预览已失效。请重新读取面板外观。").into_any();
                };
                let rows = rows.into_iter().map(|(field, saved, proposed)| {
                    view! {
                        <tr>
                            <th scope="row">{field}</th>
                            <td>{if saved.is_empty() {
                                view! { <em>"空值"</em> }.into_any()
                            } else {
                                view! { <pre>{saved}</pre> }.into_any()
                            }}</td>
                            <td>{if proposed.is_empty() {
                                view! { <em>"清空"</em> }.into_any()
                            } else {
                                view! { <pre>{proposed}</pre> }.into_any()
                            }}</td>
                        </tr>
                    }
                }).collect_view();
                let save = save.clone();
                view! {
                    <p class="help">"保存这组外观设置到停用面板？"</p>
                    <div class="configuration-table">
                        <table aria-label="面板外观变更预览">
                            <thead><tr><th scope="col">"字段"</th>
                                <th scope="col">"原值"</th><th scope="col">"待保存值"</th></tr></thead>
                            <tbody>{rows}</tbody>
                        </table>
                    </div>
                    <button type="button" class="quiet"
                        on:click=move |_| pending.set(None)>"返回修改"</button>
                    <button type="button" disabled=move || busy.get()
                        on:click=save>"确认保存"</button>
                }.into_any()
            } else {
                view! {
                    <button type="button" class="quiet" disabled=move || busy.get()
                        on:click=move |_| {
                            editing.set(false);
                            notice.set(None);
                        }>"取消"</button>
                    <button type="submit" disabled=move || busy.get()>"检查变更"</button>
                }.into_any()
            })}
        </form>
    }
    .into_any()
}

fn filter_panels<'a>(
    rows: &'a [PanelSummary],
    query: &str,
    enabled: Option<bool>,
) -> Vec<&'a PanelSummary> {
    let mut matched = filter_sorted(
        &rows[..rows.len().min(MAX_PANELS)],
        query,
        |panel| [label(&panel.name, &panel.key), &panel.group],
        |_, _| std::cmp::Ordering::Equal,
    );
    if let Some(enabled) = enabled {
        matched.retain(|panel| panel.enable == enabled);
    }
    matched
}

fn sort_panels_by_name(rows: &mut [&PanelSummary]) {
    rows.sort_by_cached_key(|panel| label(&panel.name, &panel.key).to_lowercase());
}

fn filter_listeners<'a>(rows: &'a [Listener], query: &str) -> Vec<&'a Listener> {
    filter_sorted(
        rows,
        query,
        |listener| [listener.label(), &listener.key, &listener.listen_ip],
        |left, right| {
            left.label()
                .cmp(right.label())
                .then(left.key.cmp(&right.key))
        },
    )
}

fn filter_sites<'a>(rows: &'a [Site], query: &str) -> Vec<&'a Site> {
    filter_sorted(
        rows,
        query,
        |site| {
            [
                label(&site.name, &site.key),
                &site.key,
                &site.site_type,
                site.domains.first().map_or("", String::as_str),
            ]
        },
        |left, right| {
            label(&left.name, &left.key)
                .cmp(label(&right.name, &right.key))
                .then(left.key.cmp(&right.key))
        },
    )
}

struct SitePanels {
    statistics_site: RwSignal<Option<(String, String)>>,
    ca_site: RwSignal<Option<(String, String)>>,
    timeout_site: RwSignal<Option<(String, String, upstream_read_idle::Timeout)>>,
    balancing_site: RwSignal<Option<(String, String)>>,
}

#[allow(clippy::too_many_arguments)] // the site table carries its toggles and panels
fn sites_table(
    result: &Load<Vec<Site>>,
    query: &str,
    requested: RwSignal<usize>,
    listener_enabled: bool,
    SitePanels {
        statistics_site,
        ca_site,
        timeout_site,
        balancing_site,
    }: SitePanels,
    listener: String,
    administrator: bool,
    auth_reload: RwSignal<Option<String>>,
    auth_feedback: RwSignal<Option<String>>,
) -> AnyView {
    let rows = match result {
        Load::Pending => return status("正在读取站点…").into_any(),
        Load::Failed(reason) => return status(reason).into_any(),
        Load::Ready(rows) if rows.is_empty() => return status("当前监听器暂无站点。").into_any(),
        Load::Ready(rows) => rows,
    };
    let filtered = filter_sites(rows, query);
    let page = paginate(&filtered, requested.get(), DEFAULT_PAGE_SIZE);
    if page.rows.is_empty() {
        return status("没有匹配的站点。").into_any();
    }
    let listener_key = listener.clone();
    let rendered = page
        .rows
        .iter()
        .map(|site| {
            let name = label(&site.name, &site.key).to_owned();
            let kind = site.site_type.clone();
            let domains = domain_preview(&site.domains);
            let statistics = (listener_enabled && site.enable && site_stats::valid_key(&site.key))
                .then(|| {
                    let key = site.key.clone();
                    let pressed_key = key.clone();
                    let site_name = name.clone();
                    view! {
                        <button class="quiet" type="button"
                            aria-pressed=move || statistics_site.with(|selected| {
                                selected.as_ref().is_some_and(|(key, _)| key == &pressed_key)
                            }).to_string()
                            on:click=move |_| {
                                if !statistics_site.with_untracked(|selected| {
                                    selected.as_ref().is_some_and(|(selected_key, _)| selected_key == &key)
                                }) {
                                    statistics_site.set(Some((key.clone(), site_name.clone())));
                                }
                            }>"查看统计"</button>
                    }
                });
            let proxy_settings = listener_enabled
                && site.enable
                && kind.trim() == "proxy"
                && site_stats::valid_key(&site.key);
            let trust = proxy_settings.then(|| {
                let key = site.key.clone();
                let site_name = name.clone();
                let pressed_key = key.clone();
                view! {
                    <button class="quiet" type="button"
                        aria-pressed=move || ca_site.with(|current| current.as_ref()
                            .is_some_and(|(key, _)| key == &pressed_key)).to_string()
                        on:click=move |_| {
                            if !ca_site.with_untracked(|current| current.as_ref()
                                .is_some_and(|(selected_key, _)| selected_key == &key)) {
                                ca_site.set(Some((key.clone(), site_name.clone())));
                            }
                        }>"上游 CA"</button>
                }
            });
            let timeout_actions = proxy_settings.then(|| {
                use upstream_read_idle::Timeout;
                [Timeout::ReadIdle, Timeout::ResponseHeaders].into_iter().map(|policy| {
                    let key = site.key.clone();
                    let site_name = name.clone();
                    let pressed_key = key.clone();
                    view! {
                        <button class="quiet" type="button"
                            aria-pressed=move || timeout_site.with(|current| current.as_ref()
                                .is_some_and(|(key, _, kind)| key == &pressed_key && *kind == policy)).to_string()
                            on:click=move |_| {
                                if !timeout_site.with_untracked(|current| current.as_ref()
                                    .is_some_and(|(selected_key, _, kind)| selected_key == &key && *kind == policy)) {
                                    timeout_site.set(Some((key.clone(), site_name.clone(), policy)));
                                }
                            }>{policy.label()}</button>
                    }
                }).collect_view()
            });
            let balancing = proxy_settings.then(|| {
                let key = site.key.clone();
                let site_name = name.clone();
                let pressed_key = key.clone();
                view! {
                    <button class="quiet" type="button"
                        aria-pressed=move || balancing_site.with(|current| current.as_ref()
                            .is_some_and(|(key, _)| key == &pressed_key)).to_string()
                        on:click=move |_| {
                            if !balancing_site.with_untracked(|current| current.as_ref()
                                .is_some_and(|(selected_key, _)| selected_key == &key)) {
                                balancing_site.set(Some((key.clone(), site_name.clone())));
                            }
                        }>"上游负载均衡"</button>
                }
            });
            view! {
                <tr>
                    <th scope="row">{name}</th>
                    <td class="site-domains">{domains}</td>
                    <td>{kind}</td>
                    <td>{enabled_badge(site.enable)}</td>
                    <td>{statistics}{trust}{timeout_actions}{balancing}</td>
                    {administrator.then(|| {
                        let key = site.key.clone();
                        let reload = auth_reload;
                        let feedback = auth_feedback;
                        let toggles: [(&str, bool, &str); 3] = if site.web_auth {
                            [
                                ("认证范围", site.auth_optional, "authOptional"),
                                ("信任已登录", site.trust_auth_users, "trustAuthUsers"),
                                ("后台免认证", site.admin_pass, "adminPass"),
                            ]
                        } else {
                            [
                                ("Cookie 转发", site.pass_auth_cookies, "passAuthCookies"),
                                ("信任标记", site.trust_backend_auth, "trustBackendAuth"),
                                ("", false, ""),
                            ]
                        };
                        let base = format!(
                            "api/webservice/listeners/{}/sites",
                            web_view_safe_segment(&listener_key).unwrap_or_default(),
                        );
                        toggles.iter().filter(|(label, _, _)| !label.is_empty()).map(|(label, on, field)| {
                            let key = web_view_safe_segment(&key)
                                .map(str::to_owned)
                                .unwrap_or_default();
                            let base = base.clone();
                            let reload = reload;
                            let feedback = feedback;
                            let label = *label;
                            let field = *field;
                            let current = *on;
                            view! {
                                <button type="button" class="quiet" aria-pressed=current.to_string()
                                    on:click=move |_| {
                                        let path = format!("{base}/{key}/auth-options");
                                        let payload = serde_json::json!({ field: !current });
                                        let base = base.clone();
                                        spawn_local(async move {
                                            match api::put::<serde_json::Value>(&path, &payload).await {
                                                Ok(_) => {
                                                    feedback.set(Some("已更新站点认证选项".to_owned()));
                                                    reload.set(Some(base.to_string()));
                                                }
                                                Err(error) => {
                                                    feedback.set(Some(error.notice().to_owned()));
                                                }
                                            }
                                        });
                                    }>
                                    {format!("{label} {}", if current { "开" } else { "关" })}
                                </button>
                            }
                        }).collect_view()
                    })}
                </tr>
            }
        })
        .collect_view();
    view! {
        <div class="configuration-table">
            <table>
                <thead><tr><th scope="col">"名称"</th><th scope="col">"域名"</th>
                        <th scope="col">"类型"</th><th scope="col">"状态"</th><th scope="col">"操作"</th></tr></thead>
                <tbody>{rendered}</tbody>
            </table>
        </div>
        {move || auth_feedback.get().map(|text| view! { <p class="help">{text}</p> })}
        {page_controls("站点分页", page.number, page.count, move |next| requested.set(next))}
    }
    .into_any()
}

fn domain_preview(domains: &[String]) -> String {
    if domains.is_empty() {
        return "—".to_owned();
    }
    let shown = domains.len().min(DISPLAY_DOMAINS);
    let mut text = domains[..shown].join("、");
    if domains.len() > shown {
        text.push_str(&format!(" 等 {} 个域名", domains.len()));
    }
    text
}

fn enabled_badge(enabled: bool) -> impl IntoView {
    view! {
        <span class:enabled=enabled class="module-status">
            {if enabled { "已启用" } else { "已停用" }}
        </span>
    }
}

fn status(message: &'static str) -> impl IntoView {
    view! { <p class="configuration-message" role="status">{message}</p> }
}

fn page_controls(
    label: &'static str,
    current: usize,
    count: usize,
    set_page: impl Fn(usize) + Copy + Send + Sync + 'static,
) -> AnyView {
    if count <= 1 {
        return ().into_any();
    }
    view! {
        <nav aria-label=label class="list-pagination">
            <button type="button" class="quiet" disabled={current <= 1}
                on:click=move |_| set_page(current.saturating_sub(1))>"上一页"</button>
            <span role="status">{format!("第 {current}/{count} 页")}</span>
            <button type="button" class="quiet" disabled={current >= count}
                on:click=move |_| set_page(current.saturating_add(1))>"下一页"</button>
        </nav>
    }
    .into_any()
}

/// 单段安全键（web_view 的站点路径共用约定）。
fn web_view_safe_segment(key: &str) -> Option<&str> {
    (!key.is_empty()
        && key.len() <= 64
        && key != "."
        && key != ".."
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')))
    .then_some(key)
}

/// 仅测试使用：行内开关直接拼接同形路径（base/{key}/auth-options）。
#[cfg(test)]
fn auth_options_path(listener: &str, site: &str) -> Option<String> {
    Some(format!(
        "api/webservice/listeners/{}/sites/{}/auth-options",
        web_view_safe_segment(listener)?,
        web_view_safe_segment(site)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_option_routes_accept_only_safe_segments() {
        assert_eq!(
            auth_options_path("edge-1", "app"),
            Some("api/webservice/listeners/edge-1/sites/app/auth-options".into())
        );
        for invalid in ["", "x/y", "..", ".", "x?y", "键"] {
            assert_eq!(auth_options_path(invalid, "app"), None, "{invalid}");
            assert_eq!(auth_options_path("edge-1", invalid), None, "{invalid}");
        }
    }

    #[test]
    fn listener_key_is_a_single_safe_path_segment() {
        assert_eq!(
            sites_path("edge-1"),
            Some("api/webservice/listeners/edge-1/sites".into())
        );
        for invalid in ["", "batch-delete", "..", "x/y", "x%2Fy", "x?z", "x#z"] {
            assert_eq!(sites_path(invalid), None);
        }
        assert_eq!(sites_path(&"x".repeat(65)), None);
    }

    #[test]
    fn panel_routes_accept_only_supported_keys() {
        assert_eq!(
            panel_path("panel-1", "/appearance"),
            Some("api/webservice/panels/panel-1/appearance".into())
        );
        assert_eq!(
            panel_path("panel-1", "/copy"),
            Some("api/webservice/panels/panel-1/copy".into())
        );
        assert_eq!(
            panel_path("panel-1", "/links"),
            Some("api/webservice/panels/panel-1/links".into())
        );
        assert_eq!(
            panel_path("panel-1", ""),
            Some("api/webservice/panels/panel-1".into())
        );
        for invalid in [
            "",
            "preview",
            "icons",
            "panels-order",
            "..",
            "x/y",
            "x%2Fy",
            "x?z",
            "x#z",
        ] {
            assert_eq!(panel_path(invalid, "/appearance"), None);
            assert_eq!(panel_path(invalid, "/copy"), None);
            assert_eq!(panel_path(invalid, "/links"), None);
            assert_eq!(panel_path(invalid, ""), None);
        }
        assert_eq!(panel_path(&"x".repeat(65), ""), None);
    }

    #[test]
    fn panel_action_requires_a_fresh_inventory_after_conflict_or_uncertain_result() {
        for error in [
            Error::Connection,
            Error::BadResponse,
            Error::Http(401),
            Error::Http(403),
            Error::Http(404),
            Error::Http(408),
            Error::Http(409),
            Error::Http(500),
            Error::Http(503),
        ] {
            assert!(panel_action_requires_refresh(&error));
            let message = panel_action_error(PanelAction::Copy, &error);
            assert!(message.contains("刷新") || message.contains("重新读取"));
        }
        for error in [Error::Http(400), Error::Http(429)] {
            assert!(!panel_action_requires_refresh(&error));
        }
    }

    #[test]
    fn panel_link_capability_defaults_to_denied_and_rows_keep_saved_order() {
        let mut appearance = serde_json::json!({
            "title":"", "subtitle":"", "description":"", "columns":5, "mobileColumns":2,
        });
        let decode = |appearance: &serde_json::Value| {
            serde_json::from_value::<PanelAppearance>(appearance.clone()).unwrap()
        };
        assert!(!decode(&appearance).plain_links_editable);
        appearance["plainLinksEditable"] = serde_json::json!(true);
        assert!(decode(&appearance).plain_links_editable);

        let mut list: PanelLinkList = serde_json::from_str(
            r#"{"links":[{"name":"Zeta","url":"https://example.test/z"},
                {"name":"Alpha","url":"http://example.test/a"}]}"#,
        )
        .unwrap();
        list = list.validate().unwrap();
        assert_eq!(list.links[0].name, "Zeta");
        assert_eq!(list.links[1].url, "http://example.test/a");

        list.links[0].name = "工".repeat(65);
        assert!(list.validate().is_err());
        let oversized = PanelLinkList {
            revision: None,
            links: (0..=MAX_PANEL_LINKS)
                .map(|_| PanelLink {
                    name: "Draft link".into(),
                    url: "https://example.test/".into(),
                })
                .collect(),
        };
        assert!(oversized.validate().is_err());
    }

    #[test]
    fn plain_link_edit_requires_exact_revision_and_replaces_only_selected_position() {
        let revision = "a1".repeat(32);
        let supplied = serde_json::json!({
            "revision": revision,
            "links": [
                {"name":"First", "url":"https://fixture.invalid/First"},
                {"name":"Name\nwith break", "url":"https://fixture.invalid/Second"},
                {"name":"Third", "url":"https://fixture.invalid/Third"}
            ]
        });
        let mut list: PanelLinkList = serde_json::from_value(supplied.clone()).unwrap();
        let current = &list.links[1];
        let proposed = proposed_panel_link(
            Some(current),
            &current.name,
            " https://fixture.invalid/new ",
        )
        .unwrap();
        let edit = PanelLinkEdit::Existing(2);
        assert!(
            list.update(edit, &revision, Some(proposed.clone()))
                .is_none()
        );
        list.revision = Some(revision.clone());
        assert!(
            list.update(edit, &"b1".repeat(32), Some(proposed.clone()))
                .is_none()
        );
        assert!(
            list.update(
                PanelLinkEdit::Existing(0),
                &revision,
                Some(proposed.clone())
            )
            .is_none()
        );
        assert!(
            list.update(
                PanelLinkEdit::Existing(4),
                &revision,
                Some(proposed.clone())
            )
            .is_none()
        );
        assert!(
            list.update(edit, &revision, Some(list.links[1].clone()))
                .is_none()
        );
        let update = list
            .update(edit, &revision, Some(proposed))
            .expect("one link replaced");
        let mut expected = supplied;
        expected["links"][1]["url"] = serde_json::json!("https://fixture.invalid/new");
        assert_eq!(serde_json::to_value(update).unwrap(), expected);
        assert_eq!(list.links[1].url, "https://fixture.invalid/Second");

        list.revision = Some("A".repeat(64));
        assert!(!valid_panel_link_revision(&"a".repeat(63)));
        assert!(!valid_panel_link_revision(&"g".repeat(64)));
        assert!(
            list.update(edit, &"A".repeat(64), Some(list.links[0].clone()))
                .is_none()
        );
    }

    #[test]
    fn plain_link_append_preserves_saved_prefix_and_checks_revision_and_capacity() {
        let revision = "a1".repeat(32);
        let link = proposed_panel_link(None, " 新链接 ", " https://fixture.invalid/new ").unwrap();
        let mut list = PanelLinkList {
            links: Vec::new(),
            revision: None,
        };
        assert!(
            list.update(PanelLinkEdit::Append, &revision, Some(link.clone()))
                .is_none()
        );
        list.revision = Some(revision.clone());
        assert!(
            list.update(PanelLinkEdit::Append, &"b1".repeat(32), Some(link.clone()))
                .is_none()
        );
        let first = list
            .update(PanelLinkEdit::Append, &revision, Some(link.clone()))
            .unwrap();
        assert_eq!(
            serde_json::to_value(first).unwrap(),
            serde_json::json!({
                "revision": revision, "links": [{"name":"新链接","url":"https://fixture.invalid/new"}]
            })
        );
        list.links = (1..MAX_PANEL_LINKS)
            .map(|position| PanelLink {
                name: format!("旧链接 {position}"),
                url: format!("https://fixture.invalid/links/{position}"),
            })
            .collect();
        let full = list
            .update(PanelLinkEdit::Append, &revision, Some(link.clone()))
            .unwrap();
        assert_eq!(full.links.len(), MAX_PANEL_LINKS);
        assert!(full.links[..MAX_PANEL_LINKS - 1] == list.links);
        assert!(full.links[MAX_PANEL_LINKS - 1] == link);
        list.links = full.links;
        assert!(
            list.update(PanelLinkEdit::Append, &revision, Some(link))
                .is_none()
        );
        assert!(proposed_panel_link(None, "", "https://fixture.invalid/").is_err());
        assert!(proposed_panel_link(None, "Missing URL", "").is_err());
    }

    #[test]
    fn plain_link_removal_preserves_the_other_links_and_can_empty_a_draft() {
        let revision = "a1".repeat(32);
        let links = serde_json::json!([
            {"name":"Same", "url":"https://fixture.invalid/First"},
            {"name":"Same", "url":"https://fixture.invalid/Second"},
            {"name":"工\n具", "url":"https://fixture.invalid/Third%20Path"}
        ]);
        let mut list: PanelLinkList =
            serde_json::from_value(serde_json::json!({"links":links})).unwrap();
        let remove = PanelLinkEdit::Remove(2);
        assert!(list.update(remove, &revision, None).is_none());
        list.revision = Some(revision.clone());
        assert!(list.update(remove, &"b1".repeat(32), None).is_none());
        assert!(
            list.update(PanelLinkEdit::Remove(0), &revision, None)
                .is_none()
        );
        assert!(
            list.update(PanelLinkEdit::Remove(4), &revision, None)
                .is_none()
        );
        assert!(
            list.update(remove, &revision, Some(list.links[0].clone()))
                .is_none()
        );
        let update = list
            .update(remove, &revision, None)
            .expect("selected link removed");
        assert_eq!(
            serde_json::to_value(update).unwrap(),
            serde_json::json!({
                "revision":revision, "links":[links[0], links[2]]
            })
        );
        assert_eq!(list.links[1].url, "https://fixture.invalid/Second");

        list.links.truncate(1);
        let update = list
            .update(PanelLinkEdit::Remove(1), &revision, None)
            .expect("last link removed");
        assert_eq!(
            serde_json::to_value(update).unwrap(),
            serde_json::json!({
                "revision":revision, "links":[]
            })
        );
    }

    #[test]
    fn plain_link_swap_uses_original_neighbors_and_preserves_other_positions() {
        let revision = "a1".repeat(32);
        let mut list = PanelLinkList {
            revision: None,
            links: (1..=52)
                .map(|position| PanelLink {
                    name: if matches!(position, 50 | 52) {
                        "Match".into()
                    } else {
                        format!("保存\n条目 {position}")
                    },
                    url: format!("https://fixture.invalid/Path/{position}"),
                })
                .collect(),
        };
        let matched = matching_panel_links(&list.links, "match");
        assert_eq!(
            matched
                .iter()
                .map(|(position, _)| *position)
                .collect::<Vec<_>>(),
            [50, 52]
        );
        let edit = PanelLinkEdit::Swap {
            position: matched[0].0,
            neighbor: 51,
        };
        assert!(list.update(edit, &revision, None).is_none());
        list.revision = Some(revision.clone());
        assert!(list.update(edit, &"b1".repeat(32), None).is_none());
        assert!(
            list.update(edit, &revision, Some(list.links[0].clone()))
                .is_none()
        );
        for (position, neighbor) in [(0, 1), (1, 0), (52, 53), (50, 52), (51, 51)] {
            assert!(
                list.update(PanelLinkEdit::Swap { position, neighbor }, &revision, None)
                    .is_none()
            );
        }
        let [first, second] = list.adjacent_links(50, 51).expect("saved neighboring rows");
        assert_eq!(first.url, "https://fixture.invalid/Path/50");
        assert_eq!(second.url, "https://fixture.invalid/Path/51");
        let update = list.update(edit, &revision, None).expect("adjacent swap");
        assert_eq!(update.revision, revision);
        assert!(update.links[..49] == list.links[..49]);
        assert!(update.links[49] == list.links[50]);
        assert!(update.links[50] == list.links[49]);
        assert!(update.links[51..] == list.links[51..]);
        let reverse = PanelLinkEdit::Swap {
            position: 51,
            neighbor: 50,
        };
        assert!(list.update(reverse, &revision, None).unwrap().links == update.links);
        list.links[50] = list.links[49].clone();
        assert!(list.update(edit, &revision, None).is_none());
    }

    #[test]
    fn plain_link_preview_bounds_text_and_rejects_credential_like_addresses() {
        let current = PanelLink {
            name: "Original".into(),
            url: "https://fixture.invalid/saved".into(),
        };
        let preview = |name: &str, url: &str| proposed_panel_link(Some(&current), name, url);
        assert!(preview("Original", &current.url).is_err());
        assert!(preview(" ", &current.url).is_err());
        assert!(preview(&"🌍".repeat(64), &current.url).is_ok());
        assert!(preview(&"🌍".repeat(65), &current.url).is_err());
        let prefix = "https://fixture.invalid/";
        assert!(
            preview(
                "New",
                &format!("{prefix}{}", "x".repeat(2048 - prefix.len()))
            )
            .is_ok()
        );
        assert!(
            preview(
                "New",
                &format!("{prefix}{}", "x".repeat(2049 - prefix.len()))
            )
            .is_err()
        );
        for unsafe_url in [
            "../path",
            "//fixture.invalid/absolute",
            "https://user:password@fixture.invalid/",
            "https://%65xample.invalid/",
            "https://fixture.invalid/?",
            "https://fixture.invalid/path?token=fixture",
            "https://fixture.invalid/#section",
            "https://fixture.invalid/{placeholder}",
            "https://fixture.invalid/path\\folder",
            "https://fixture.invalid/path with spaces",
            "javascript:alert(1)",
        ] {
            assert!(preview("New", unsafe_url).is_err(), "{unsafe_url}");
        }
    }

    #[test]
    fn plain_link_preview_requires_an_ascii_authority_and_preserves_unicode_path() {
        assert_eq!(
            proposed_panel_link(None, "Example", "https://例子.invalid/路径").err(),
            Some("国际化域名请使用 Punycode 编码。")
        );
        for url in [
            "HTTPS://xn--fsqu00a.invalid/路径",
            "https://example.invalid/路径",
            "https://[::1]:8443/路径",
        ] {
            let link = proposed_panel_link(None, "Example", url).expect("valid authority");
            assert_eq!(link.url, url);
        }
    }

    #[test]
    fn plain_link_search_keeps_saved_positions_and_matches_complete_urls() {
        let prefix = "https://example.test/Case";
        let long_url = format!("{prefix}{}", "x".repeat(2048 - prefix.len()));
        let links = [
            PanelLink {
                name: "Étage".into(),
                url: long_url.clone(),
            },
            PanelLink {
                name: "Operations".into(),
                url: "https://example.test/case".into(),
            },
            PanelLink {
                name: "ÉTAGE".into(),
                url: "https://example.test/other".into(),
            },
        ];
        let positions = |query: &str| {
            matching_panel_links(&links, query)
                .into_iter()
                .map(|(position, _)| position)
                .collect::<Vec<_>>()
        };
        assert_eq!(positions("   "), [1, 2, 3]);
        assert_eq!(positions(" étage "), [1, 3]);
        assert_eq!(positions("/case"), [2]);
        assert_eq!(positions("/Case"), [1]);
        assert!(positions("/CASE").is_empty());
        let matches = matching_panel_links(&links, &long_url);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].1.url, long_url);
    }

    #[test]
    fn appearance_patch_checks_bounds_and_sends_only_changed_fields() {
        let current = PanelAppearance {
            title: " Draft ".into(),
            subtitle: "First\nSecond".into(),
            description: "Keep this".into(),
            columns: 6,
            mobile_columns: 2,
            plain_links_editable: false,
            revision: None,
        };
        let update = |title: &str, subtitle: &str, columns: &str, mobile: &str| {
            panel_appearance_update(
                &current,
                title,
                subtitle,
                &current.description,
                columns,
                mobile,
            )
        };
        let patch =
            update(&current.title, &current.subtitle, "6", "8").expect("mobile column change");
        assert_eq!(
            serde_json::to_value(patch).unwrap(),
            serde_json::json!({"mobileColumns": 8}),
        );
        let patch = update("Draft", " ", "6", "2").expect("subtitle can be cleared");
        assert_eq!(
            serde_json::to_value(patch).unwrap(),
            serde_json::json!({"subtitle": ""})
        );
        assert!(update("Draft", &current.subtitle, "6", "2").is_err());
        assert!(update(&"🌍".repeat(100), "", "12", "1").is_ok());
        assert!(update(&"🌍".repeat(101), "", "12", "1").is_err());
        assert!(update("", &"工".repeat(201), "12", "1").is_err());
        assert!(update("", "", "13", "1").is_err());
        assert!(update("", "", "1", "0").is_err());
    }

    #[test]
    fn appearance_review_shows_only_the_normalized_values_being_saved() {
        let current = PanelAppearance {
            title: "Unchanged".into(),
            subtitle: "Original subtitle".into(),
            description: " Previous\n  line ".into(),
            columns: 6,
            mobile_columns: 2,
            plain_links_editable: false,
            revision: None,
        };
        let update =
            panel_appearance_update(&current, "Unchanged", " ", " Proposed\n  line ", "8", "2")
                .unwrap();
        let review = appearance_review_rows(&current, &update);
        let values: Vec<_> = review
            .iter()
            .map(|(field, saved, proposed)| (*field, saved.as_str(), proposed.as_str()))
            .collect();
        assert_eq!(
            values,
            [
                ("副标题", "Original subtitle", ""),
                ("描述", " Previous\n  line ", "Proposed\n  line"),
                ("桌面列数", "6", "8"),
            ]
        );
    }

    #[test]
    fn appearance_save_failure_only_keeps_the_editor_after_validation_rejection() {
        assert!(matches!(
            appearance_save_failure(Error::Http(400)),
            AppearanceSaveFailure::Correct(_)
        ));
        for failure in [
            Error::Http(409),
            Error::Http(412),
            Error::Http(404),
            Error::Http(401),
            Error::Http(403),
            Error::Connection,
            Error::BadResponse,
            Error::Http(503),
        ] {
            assert!(matches!(
                appearance_save_failure(failure),
                AppearanceSaveFailure::Reread(_)
            ));
        }
    }

    #[test]
    fn appearance_revision_requires_a_valid_header_and_is_sent_with_sparse_fields() {
        let segment = "a5".repeat(32);
        let revision = [segment.as_str(); 5].join(".");
        assert!(valid_appearance_revision(&revision));
        assert!(!valid_appearance_revision(&[segment.as_str(); 4].join(".")));
        assert!(!valid_appearance_revision(&revision.to_uppercase()));
        assert!(!valid_appearance_revision(&revision.replace('.', ",")));
        let appearance: PanelAppearance = serde_json::from_value(serde_json::json!({
            "title":"Original","subtitle":"","description":"","columns":5,"mobileColumns":2,
            "revision":revision
        }))
        .unwrap();
        assert!(appearance.revision.is_none());

        let update = GuardedPanelAppearanceUpdate {
            changes: panel_appearance_update(&appearance, "Changed", "", "", "5", "2").unwrap(),
            revision: revision.clone(),
        };
        assert_eq!(
            serde_json::to_value(update).unwrap(),
            serde_json::json!({
                "title":"Changed","revision":revision
            })
        );
    }

    #[test]
    fn appearance_description_patch_preserves_lines_and_may_clear_text() {
        let current = PanelAppearance {
            title: "Draft".into(),
            subtitle: String::new(),
            description: " First\r\nSecond ".into(),
            columns: 6,
            mobile_columns: 2,
            plain_links_editable: false,
            revision: None,
        };
        let update = |description: &str| {
            panel_appearance_update(&current, "Draft", "", description, "6", "2")
        };
        assert!(update("First\r\nSecond").is_err());
        let patch = update("  第一行\n第二行  ").expect("preserve interior line breaks");
        assert_eq!(
            serde_json::to_value(patch).unwrap(),
            serde_json::json!({"description": "第一行\n第二行"})
        );
        let patch = update(" \n ").expect("may clear the description");
        assert_eq!(
            serde_json::to_value(patch).unwrap(),
            serde_json::json!({"description": ""})
        );
        assert!(update(&"🌍".repeat(200)).is_ok());
        assert_eq!(
            update(&"🌍".repeat(201)).err(),
            Some("描述最多 200 个字符。")
        );
    }

    #[test]
    fn panel_filter_matches_visible_fields_in_saved_order_within_the_limit() {
        let mut rows: Vec<_> = [
            ("private-key", "Zulu", "ÉTAGE", false),
            ("alpha-id", "Alpha", "Étage", true),
            ("unnamed-id", "", "", false),
        ]
        .into_iter()
        .map(|(key, name, group, enable)| PanelSummary {
            key: key.into(),
            name: name.into(),
            group: group.into(),
            enable,
        })
        .collect();
        assert_eq!(
            filter_panels(&rows, "  étage ", None)
                .iter()
                .map(|panel| panel.name.as_str())
                .collect::<Vec<_>>(),
            ["Zulu", "Alpha"],
        );
        assert_eq!(filter_panels(&rows, "lPh", None)[0].key, "alpha-id");
        assert_eq!(filter_panels(&rows, "UNNAMED", None)[0].key, "unnamed-id");
        assert!(filter_panels(&rows, "private-key", None).is_empty());
        assert_eq!(
            filter_panels(&rows, "  étage ", Some(true))
                .iter()
                .map(|panel| panel.name.as_str())
                .collect::<Vec<_>>(),
            ["Alpha"],
        );
        assert_eq!(
            filter_panels(&rows, "", Some(false))
                .iter()
                .map(|panel| panel.key.as_str())
                .collect::<Vec<_>>(),
            ["private-key", "unnamed-id"],
        );
        assert!(filter_panels(&rows, "Alpha", Some(false)).is_empty());

        rows.resize_with(MAX_PANELS, || PanelSummary {
            key: String::new(),
            name: String::new(),
            group: String::new(),
            enable: false,
        });
        rows.push(PanelSummary {
            key: "outside-limit".into(),
            name: String::new(),
            group: String::new(),
            enable: false,
        });
        assert_eq!(filter_panels(&rows, "", None).len(), MAX_PANELS);
        assert!(filter_panels(&rows, "outside-limit", Some(false)).is_empty());
    }

    #[test]
    fn panel_name_order_uses_visible_names_and_keeps_saved_tie_order() {
        let rows: Vec<_> = [
            ("zulu", "Zulu", false),
            ("saved-first", "aLPhA", false),
            ("Bravo", "", false),
            ("saved-second", "ALpha", false),
            ("excluded", "Aardvark", true),
        ]
        .into_iter()
        .map(|(key, name, enable)| PanelSummary {
            key: key.into(),
            name: name.into(),
            group: "Operations".into(),
            enable,
        })
        .collect();
        let keys = |rows: &[&PanelSummary]| {
            rows.iter()
                .map(|panel| panel.key.clone())
                .collect::<Vec<_>>()
        };
        let mut matches = filter_panels(&rows, "OPERATIONS", Some(false));
        let saved_order = ["zulu", "saved-first", "Bravo", "saved-second"];
        assert_eq!(keys(&matches), saved_order);
        sort_panels_by_name(&mut matches);
        assert_eq!(
            keys(&matches),
            ["saved-first", "saved-second", "Bravo", "zulu"]
        );
        assert_eq!(
            keys(&filter_panels(&rows, "OPERATIONS", Some(false))),
            saved_order
        );
    }

    #[test]
    fn domain_preview_bounds_text_entries_and_keeps_the_total() {
        assert_eq!(domain_preview(&[]), "—");
        let domains: Vec<_> = (1..=7)
            .map(|index| format!("fixture-{index}.test"))
            .collect();
        let preview = domain_preview(&domains);
        assert!(preview.contains("fixture-6.test"));
        assert!(!preview.contains("fixture-7.test"));
        assert!(preview.ends_with("等 7 个域名"));
    }
}
