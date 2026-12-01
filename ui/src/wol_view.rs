use std::cmp::Ordering;

use leptos::prelude::*;
use serde::Deserialize;
use wasm_bindgen_futures::spawn_local;

use crate::{
    api::{self, Error},
    list::{DEFAULT_PAGE_SIZE, filter_sorted, paginate},
};

const DEVICES_PATH: &str = "api/wol/devices";
const SETTINGS_PATH: &str = "api/wol/settings";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Device {
    key: String,
    name: String,
    enable: bool,
    wake_available: bool,
}

impl Device {
    fn label(&self) -> &str {
        match self.name.trim() {
            "" => "未命名设备",
            name => name,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Readiness {
    enable: bool,
    wake_available: bool,
    outbound_restricted: bool,
    ready: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WolSettings {
    enable: bool,
    manual_wake_only: bool,
    outbound_restricted: bool,
}

enum Inventory {
    Closed,
    Loading,
    Ready(Vec<Device>),
    Failed(Error),
}

struct Selection {
    name: String,
    outcome: Option<Result<Readiness, Error>>,
}

fn readiness_path(key: &str) -> Option<String> {
    (!key.is_empty()
        && key.len() <= 128
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')))
    .then(|| format!("{DEVICES_PATH}/{key}/readiness"))
}

fn readiness_pending(selection: &Option<Selection>) -> bool {
    selection
        .as_ref()
        .is_some_and(|item| item.outcome.is_none())
}

fn read_notice(error: &Error, not_found: &'static str) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无权读取网络唤醒设备。",
        Error::Http(404) => not_found,
        _ => error.notice(),
    }
}

fn settings_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(403) => "网络唤醒模块未配置、已停用，或当前会话无读取权限。",
        _ => read_notice(error, "此实例未提供网络唤醒全局状态接口。"),
    }
}

#[component]
pub fn WolView() -> impl IntoView {
    let inventory = RwSignal::new(Inventory::Closed);
    let selected = RwSignal::new(None::<Selection>);
    let query = RwSignal::new(String::new());
    let requested = RwSignal::new(1_usize);

    view! {
        <section class="overview configuration-view" aria-labelledby="wol-heading">
            <div class="overview-heading">
                <h1 id="wol-heading">"网络唤醒"</h1>
                <button type="button" class="quiet"
                    disabled=move || inventory.with(|state| matches!(state, Inventory::Loading))
                        || selected.with(readiness_pending)
                    on:click=move |_| {
                        if inventory.with_untracked(|state| matches!(state, Inventory::Loading))
                            || selected.with_untracked(readiness_pending)
                        {
                            return;
                        }
                        inventory.set(Inventory::Loading);
                        selected.set(None);
                        requested.set(1);
                        spawn_local(async move {
                            let state = match api::get(DEVICES_PATH).await {
                                Ok(devices) => Inventory::Ready(devices),
                                Err(error) => Inventory::Failed(error),
                            };
                            let _ = inventory.try_set(state);
                        });
                    }>{move || inventory.with(|state| if matches!(state, Inventory::Closed) {
                        "读取设备"
                    } else {
                        "刷新设备"
                    })}</button>
            </div>
            <WolSettingsView/>
            <section class="module-panel configuration-panel" aria-label="唤醒设备"
                hidden=move || inventory.with(|state| matches!(state, Inventory::Closed))>
                {move || inventory.with(|state| matches!(state,
                    Inventory::Ready(devices) if !devices.is_empty()
                )).then(|| view! {
                    <div class="list-toolbar">
                        <label for="wol-device-filter">"筛选设备"</label>
                        <input id="wol-device-filter" type="search" maxlength="128"
                            prop:value=move || query.get()
                            on:input=move |event| {
                                query.set(event_target_value(&event));
                                requested.set(1);
                            }/>
                    </div>
                })}
                {move || inventory.with(|state| match state {
                    Inventory::Closed => ().into_any(),
                    Inventory::Loading => status("正在读取网络唤醒设备…").into_any(),
                    Inventory::Failed(error) => status(
                        read_notice(error, "此实例未提供网络唤醒设备接口。")
                    ).into_any(),
                    Inventory::Ready(devices) if devices.is_empty() => status("暂无网络唤醒设备。").into_any(),
                    Inventory::Ready(devices) => device_table(devices, &query.get(), requested, selected),
                })}
            </section>
            {move || selected.with(|selection| selection.as_ref().map(readiness_view))}
        </section>
    }
}

#[component]
fn WolSettingsView() -> impl IntoView {
    let settings =
        Action::new_local(|_: &()| async { api::get::<WolSettings>(SETTINGS_PATH).await });
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="wol-settings-heading"
            aria-busy=move || if settings.pending().get() { "true" } else { "false" }>
            <div class="overview-heading">
                <h2 id="wol-settings-heading">"网络唤醒全局状态"</h2>
                <button type="button" class="quiet" disabled=move || settings.pending().get()
                    on:click=move |_| {
                        if !settings.pending().get_untracked() {
                            settings.dispatch(());
                        }
                    }>"读取全局状态"</button>
            </div>
            <div aria-live="polite">
                {move || {
                    if settings.pending().get() {
                        return Some(status("正在读取网络唤醒全局状态…").into_any());
                    }
                    settings.value().with(|value| value.as_ref().map(|result| match result {
                        Ok(settings) => settings_details(settings).into_any(),
                        Err(error) => status(settings_notice(error)).into_any(),
                    }))
                }}
            </div>
        </section>
    }
}

fn settings_details(settings: &WolSettings) -> impl IntoView + use<> {
    let module = enabled_label(settings.enable);
    let wake_mode = if settings.manual_wake_only {
        "仅手动唤醒"
    } else {
        "不限于手动唤醒"
    };
    let outbound = outbound_label(settings.outbound_restricted);
    view! {
        <dl class="perf-card-body perf-readings">
            <div><dt>"模块状态"</dt><dd>{module}</dd></div>
            <div><dt>"唤醒方式"</dt><dd>{wake_mode}</dd></div>
            <div><dt>"出站策略"</dt><dd>{outbound}</dd></div>
        </dl>
    }
}

fn device_table(
    devices: &[Device],
    query: &str,
    requested: RwSignal<usize>,
    selected: RwSignal<Option<Selection>>,
) -> AnyView {
    let matching = filter_sorted(
        devices,
        query,
        |device| [device.label(), enabled_label(device.enable)],
        |_, _| Ordering::Equal,
    );
    if matching.is_empty() {
        return status("没有匹配的网络唤醒设备。").into_any();
    }
    let page = paginate(&matching, requested.get(), DEFAULT_PAGE_SIZE);
    let number = page.number;
    let count = page.count;
    let summary = format!("第 {number} / {count} 页，共 {} 项", matching.len());
    let rows = page.rows.iter().map(|device| {
        let name = device.label().to_owned();
        let selected_name = name.clone();
        let action_label = format!("读取就绪状态 · {name}");
        let path = readiness_path(&device.key);
        let valid = path.is_some();
        let enable = device.enable;
        let config_label = if device.wake_available { "有效" } else { "不可用" };
        view! {
            <tr>
                <th scope="row">{name}</th>
                <td><span class="module-status" class:enabled=enable>{enabled_label(enable)}</span></td>
                <td>{config_label}</td>
                <td>
                    <button type="button" class="quiet" aria-label=action_label
                        disabled=move || !valid || selected.with(readiness_pending)
                        on:click=move |_| {
                            if let Some(path) = &path && !selected.with_untracked(readiness_pending) {
                                selected.set(Some(Selection { name: selected_name.clone(), outcome: None }));
                                let path = path.clone();
                                spawn_local(async move {
                                    let outcome = api::get(&path).await;
                                    let _ = selected.try_update(|selection| {
                                        if let Some(selection) = selection {
                                            selection.outcome = Some(outcome);
                                        }
                                    });
                                });
                            }
                        }>"读取就绪状态"</button>
                </td>
            </tr>
        }
    }).collect_view();
    view! {
        <div class="table-scroll">
            <table aria-label="网络唤醒设备">
                <thead><tr>
                    <th scope="col">"设备名称"</th><th scope="col">"配置状态"</th>
                    <th scope="col">"唤醒配置"</th><th scope="col">"就绪状态"</th>
                </tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        <nav aria-label="网络唤醒设备分页" class="list-pagination">
            <span role="status">{summary}</span>
            <button type="button" class="quiet" disabled={number <= 1}
                on:click=move |_| requested.set(number.saturating_sub(1))>"上一页"</button>
            <button type="button" class="quiet" disabled={number >= count}
                on:click=move |_| requested.set(number.saturating_add(1))>"下一页"</button>
        </nav>
    }
    .into_any()
}

fn enabled_label(enabled: bool) -> &'static str {
    if enabled { "已启用" } else { "已停用" }
}

fn outbound_label(restricted: bool) -> &'static str {
    if restricted {
        "限制出站"
    } else {
        "允许出站"
    }
}

fn status(message: &'static str) -> impl IntoView {
    view! { <p class="configuration-message" role="status">{message}</p> }
}

fn readiness_view(selection: &Selection) -> impl IntoView + use<> {
    let title = format!("唤醒就绪状态 · {}", selection.name);
    let details = match selection.outcome.as_ref() {
        None => status("正在读取设备就绪状态…").into_any(),
        Some(Err(error)) => status(read_notice(error, "此设备的就绪状态接口不可用。")).into_any(),
        Some(Ok(state)) => {
            let config = if !state.enable {
                "设备已停用"
            } else if state.wake_available {
                "有效"
            } else {
                "不可用"
            };
            let policy = outbound_label(state.outbound_restricted);
            let ready = if state.ready {
                "已就绪"
            } else {
                "未就绪"
            };
            view! {
                <dl class="perf-card-body perf-readings">
                    <div><dt>"就绪状态"</dt><dd>{ready}</dd></div>
                    <div><dt>"唤醒配置"</dt><dd>{config}</dd></div>
                    <div><dt>"出站策略"</dt><dd>{policy}</dd></div>
                </dl>
            }
            .into_any()
        }
    };
    view! {
        <section id="wol-readiness" class="module-panel configuration-panel"
            aria-labelledby="wol-readiness-heading" aria-live="polite">
            <h2 id="wol-readiness-heading">{title}</h2>
            {details}
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_wol_settings_project_the_service_flags() {
        let settings: WolSettings = serde_json::from_str(
            r#"{"enable":true,"manualWakeOnly":true,"outboundRestricted":true,
                "devices":[{"name":"private fixture","agentToken":"discarded"}]}"#,
        )
        .unwrap();
        assert!(settings.enable && settings.manual_wake_only);
        assert_eq!(outbound_label(settings.outbound_restricted), "限制出站");

        let settings: WolSettings = serde_json::from_str(
            r#"{"enable":false,"manualWakeOnly":false,"outboundRestricted":false}"#,
        )
        .unwrap();
        assert!(!settings.enable && !settings.manual_wake_only);
        assert_eq!(outbound_label(settings.outbound_restricted), "允许出站");
        assert!(serde_json::from_str::<WolSettings>(r#"{"enable":true}"#).is_err());
    }

    #[test]
    fn readiness_requests_use_the_managed_device_key_grammar() {
        assert_eq!(
            readiness_path("Machine-12_B").as_deref(),
            Some("api/wol/devices/Machine-12_B/readiness"),
        );
        assert!(readiness_path(&"a".repeat(128)).is_some());
        assert!(readiness_path(&"a".repeat(129)).is_none());
        for key in ["", ".", "..", "a/b", "a%2Fb", "a?b", "a#b", "设备"] {
            assert!(readiness_path(key).is_none());
        }
    }
}
