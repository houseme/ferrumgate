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

impl Readiness {
    fn validate(self) -> Result<Self, Error> {
        if (self.wake_available && !self.enable)
            || self.ready != (self.wake_available && !self.outbound_restricted)
        {
            return Err(Error::BadResponse);
        }
        Ok(self)
    }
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
    outcome: ReadinessRead,
}

enum ReadinessRead {
    Pending,
    Ready(Readiness),
    Failed(Error),
    PolicyChanged,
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
        .is_some_and(|item| matches!(item.outcome, ReadinessRead::Pending))
}

fn observe_global_state(selection: &mut Option<Selection>, outcome: &Result<WolSettings, Error>) {
    if matches!(outcome, Err(Error::Http(401 | 403 | 404))) {
        *selection = None;
        return;
    }
    if let (Some(selected), Ok(settings)) = (selection.as_mut(), outcome)
        && matches!(&selected.outcome, ReadinessRead::Ready(readiness)
            if readiness.outbound_restricted != settings.outbound_restricted)
    {
        selected.outcome = ReadinessRead::PolicyChanged;
    }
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
    let settings = Action::new_local(move |_: &()| async move {
        let outcome = api::get::<WolSettings>(SETTINGS_PATH).await;
        let _ = selected.try_update(|selection| observe_global_state(selection, &outcome));
        outcome
    });
    let readiness_busy = Memo::new(move |_| selected.with(readiness_pending));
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
            <WolSettingsView settings readiness_busy/>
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
                    Inventory::Ready(devices) => device_table(
                        devices, &query.get(), requested, selected, settings.pending(),
                    ),
                })}
            </section>
            {move || selected.with(|selection| selection.as_ref().map(readiness_view))}
        </section>
    }
}

#[component]
fn WolSettingsView(
    settings: Action<(), Result<WolSettings, Error>>,
    readiness_busy: Memo<bool>,
) -> impl IntoView {
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="wol-settings-heading"
            aria-busy=move || if settings.pending().get() { "true" } else { "false" }>
            <div class="overview-heading">
                <h2 id="wol-settings-heading">"网络唤醒全局状态"</h2>
                <button type="button" class="quiet" disabled=move || settings.pending().get() || readiness_busy.get()
                    on:click=move |_| {
                        if !settings.pending().get_untracked() && !readiness_busy.get_untracked() {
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
            <div><dt>"读取时出站策略"</dt><dd>{outbound}</dd></div>
        </dl>
    }
}

fn device_table(
    devices: &[Device],
    query: &str,
    requested: RwSignal<usize>,
    selected: RwSignal<Option<Selection>>,
    settings_pending: Memo<bool>,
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
                        disabled=move || !valid || settings_pending.get() || selected.with(readiness_pending)
                        on:click=move |_| {
                            if let Some(path) = &path && !settings_pending.get_untracked()
                                && !selected.with_untracked(readiness_pending)
                            {
                                selected.set(Some(Selection { name: selected_name.clone(), outcome: ReadinessRead::Pending }));
                                let path = path.clone();
                                spawn_local(async move {
                                    let outcome = match api::get::<Readiness>(&path).await.and_then(Readiness::validate) {
                                        Ok(readiness) => ReadinessRead::Ready(readiness),
                                        Err(error) => ReadinessRead::Failed(error),
                                    };
                                    let _ = selected.try_update(|selection| {
                                        if let Some(selection) = selection {
                                            selection.outcome = outcome;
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
    let title = format!("唤醒配置就绪状态 · {}", selection.name);
    let details = match &selection.outcome {
        ReadinessRead::Pending => status("正在读取设备就绪状态…").into_any(),
        ReadinessRead::Failed(error) => {
            status(read_notice(error, "此设备的就绪状态接口不可用。")).into_any()
        }
        ReadinessRead::PolicyChanged => {
            status("出站策略已变化，请重新读取设备的就绪状态。").into_any()
        }
        ReadinessRead::Ready(state) => {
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
                    <div><dt>"配置就绪状态"</dt><dd>{ready}</dd></div>
                    <div><dt>"唤醒配置"</dt><dd>{config}</dd></div>
                    <div><dt>"读取时出站策略"</dt><dd>{policy}</dd></div>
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
    fn a_changed_global_policy_retires_previous_device_readiness() {
        let mut selected = Some(Selection {
            name: "fixture".into(),
            outcome: ReadinessRead::Ready(Readiness {
                enable: true,
                wake_available: true,
                outbound_restricted: false,
                ready: true,
            }),
        });
        let settings = |outbound_restricted| {
            Ok(WolSettings {
                enable: true,
                manual_wake_only: true,
                outbound_restricted,
            })
        };
        observe_global_state(&mut selected, &Err(Error::Http(503)));
        observe_global_state(&mut selected, &settings(false));
        assert!(matches!(
            selected.as_ref().unwrap().outcome,
            ReadinessRead::Ready(_)
        ));
        observe_global_state(&mut selected, &settings(true));
        assert!(matches!(
            selected.as_ref().unwrap().outcome,
            ReadinessRead::PolicyChanged
        ));
        observe_global_state(&mut selected, &settings(false));
        assert!(matches!(
            selected.as_ref().unwrap().outcome,
            ReadinessRead::PolicyChanged
        ));
        observe_global_state(&mut selected, &Err(Error::Http(403)));
        assert!(selected.is_none());
    }

    #[test]
    fn readiness_flags_must_agree_with_the_startup_plan_and_outbound_policy() {
        let check = |enable, wake_available, outbound_restricted, ready| {
            Readiness {
                enable,
                wake_available,
                outbound_restricted,
                ready,
            }
            .validate()
        };
        assert!(check(true, true, false, true).is_ok());
        assert!(check(true, true, true, false).is_ok());
        assert!(check(false, false, false, false).is_ok());
        assert!(check(true, true, true, true).is_err());
        assert!(check(false, true, false, true).is_err());
        assert!(check(true, false, false, true).is_err());
    }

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
