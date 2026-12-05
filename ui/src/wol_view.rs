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
    last_reachability: Option<RecentReachability>,
}

impl Readiness {
    fn validate(self) -> Result<Self, Error> {
        if (self.wake_available && !self.enable)
            || self.ready != (self.wake_available && !self.outbound_restricted)
            || self.last_reachability.as_ref().is_some_and(|observation| {
                !self.enable || self.outbound_restricted || observation.age_seconds >= 30
            })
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
    key: String,
    name: String,
    outcome: ReadinessRead,
    reachability: ReachabilityRead,
}

impl Selection {
    fn can_check_reachability(&self, administrator: bool) -> bool {
        administrator
            && matches!(&self.outcome, ReadinessRead::Ready(readiness)
                if readiness.enable && !readiness.outbound_restricted)
            && !matches!(
                self.reachability,
                ReachabilityRead::Pending
                    | ReachabilityRead::Failed(Error::Http(401 | 403 | 404 | 405))
                    | ReachabilityRead::Checked(Reachability::Unknown {
                        reason: UnknownReason::Disabled | UnknownReason::OutboundRestricted,
                    })
            )
    }

    fn begin_reachability(&mut self, key: &str, administrator: bool) -> Option<String> {
        if self.key != key || !self.can_check_reachability(administrator) {
            return None;
        }
        let path = device_path(&self.key, "status")?;
        if let ReadinessRead::Ready(readiness) = &mut self.outcome {
            readiness.last_reachability = None;
        }
        self.reachability = ReachabilityRead::Pending;
        Some(path)
    }

    fn finish_reachability(&mut self, key: &str, result: Result<Reachability, Error>) {
        if self.key == key && matches!(self.reachability, ReachabilityRead::Pending) {
            self.reachability = match result {
                Ok(status) => ReachabilityRead::Checked(status),
                Err(error) => ReachabilityRead::Failed(error),
            };
        }
    }
}

enum ReadinessRead {
    Pending,
    Ready(Readiness),
    Failed(Error),
    PolicyChanged,
}

enum ReachabilityRead {
    NotChecked,
    Pending,
    Checked(Reachability),
    Failed(Error),
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "camelCase")]
enum Reachability {
    Reachable,
    Unreachable,
    Unknown { reason: UnknownReason },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecentReachability {
    #[serde(flatten)]
    status: ObservedStatus,
    age_seconds: u64,
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "camelCase")]
enum ObservedStatus {
    Reachable,
    Unreachable,
}

impl RecentReachability {
    fn notice(&self) -> String {
        let outcome = match self.status {
            ObservedStatus::Reachable => "TCP 端点可达",
            ObservedStatus::Unreachable => "TCP 端点不可达",
        };
        format!("读取时为 {} 秒前 · {outcome}", self.age_seconds)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum UnknownReason {
    Disabled,
    NoEligibleEndpoint,
    OutboundRestricted,
    TimedOut,
}

impl Reachability {
    fn notice(&self) -> &'static str {
        match self {
            Self::Reachable => "检查时 TCP 端点可达。",
            Self::Unreachable => "检查时 TCP 端点不可达。",
            Self::Unknown { reason } => match reason {
                UnknownReason::Disabled => "可达性未知，设备已停用。请重新读取设备就绪状态。",
                UnknownReason::NoEligibleEndpoint => "可达性未知，设备未配置可用的检测端点。",
                UnknownReason::OutboundRestricted => {
                    "可达性未知，当前策略限制出站连接。请重新读取设备就绪状态。"
                }
                UnknownReason::TimedOut => "可达性未知，连接检查超时。",
            },
        }
    }
}

fn device_path(key: &str, endpoint: &str) -> Option<String> {
    (!key.is_empty()
        && key.len() <= 128
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')))
    .then(|| format!("{DEVICES_PATH}/{key}/{endpoint}"))
}

fn selection_pending(selection: &Option<Selection>) -> bool {
    selection.as_ref().is_some_and(|item| {
        matches!(item.outcome, ReadinessRead::Pending)
            || matches!(item.reachability, ReachabilityRead::Pending)
    })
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
        selected.reachability = ReachabilityRead::NotChecked;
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
pub fn WolView(administrator: bool) -> impl IntoView {
    let inventory = RwSignal::new(Inventory::Closed);
    let selected = RwSignal::new(None::<Selection>);
    let settings = Action::new_local(move |_: &()| async move {
        let outcome = api::get::<WolSettings>(SETTINGS_PATH).await;
        let _ = selected.try_update(|selection| observe_global_state(selection, &outcome));
        outcome
    });
    let selection_busy = Memo::new(move |_| selected.with(selection_pending));
    let query = RwSignal::new(String::new());
    let requested = RwSignal::new(1_usize);

    view! {
        <section class="overview configuration-view" aria-labelledby="wol-heading">
            <div class="overview-heading">
                <h1 id="wol-heading">"网络唤醒"</h1>
                <button type="button" class="quiet"
                    disabled=move || inventory.with(|state| matches!(state, Inventory::Loading))
                        || selection_busy.get()
                    on:click=move |_| {
                        if inventory.with_untracked(|state| matches!(state, Inventory::Loading))
                            || selection_busy.get_untracked()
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
            <WolSettingsView settings selection_busy/>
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
            {move || selected.with(|selection| selection.as_ref().map(|selection| {
                readiness_view(selection, selected, administrator, settings.pending())
            }))}
        </section>
    }
}

#[component]
fn WolSettingsView(
    settings: Action<(), Result<WolSettings, Error>>,
    selection_busy: Memo<bool>,
) -> impl IntoView {
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="wol-settings-heading"
            aria-busy=move || if settings.pending().get() { "true" } else { "false" }>
            <div class="overview-heading">
                <h2 id="wol-settings-heading">"网络唤醒全局状态"</h2>
                <button type="button" class="quiet" disabled=move || settings.pending().get() || selection_busy.get()
                    on:click=move |_| {
                        if !settings.pending().get_untracked() && !selection_busy.get_untracked() {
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
        let path = device_path(&device.key, "readiness");
        let key = device.key.clone();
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
                        disabled=move || !valid || settings_pending.get() || selected.with(selection_pending)
                        on:click=move |_| {
                            if let Some(path) = &path && !settings_pending.get_untracked()
                                && !selected.with_untracked(selection_pending)
                            {
                                selected.set(Some(Selection {
                                    key: key.clone(),
                                    name: selected_name.clone(),
                                    outcome: ReadinessRead::Pending,
                                    reachability: ReachabilityRead::NotChecked,
                                }));
                                let path = path.clone();
                                let key = key.clone();
                                spawn_local(async move {
                                    let outcome = match api::get::<Readiness>(&path).await.and_then(Readiness::validate) {
                                        Ok(readiness) => ReadinessRead::Ready(readiness),
                                        Err(error) => ReadinessRead::Failed(error),
                                    };
                                    let _ = selected.try_update(|selection| {
                                        if let Some(selection) = selection && selection.key == key {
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

fn readiness_view(
    selection: &Selection,
    selected: RwSignal<Option<Selection>>,
    administrator: bool,
    settings_pending: Memo<bool>,
) -> impl IntoView + use<> {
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
            let recent = state.last_reachability.as_ref().map(|observation| {
                let notice = observation.notice();
                view! { <div><dt>"最近可达性观测"</dt><dd>{notice}</dd></div> }
            });
            view! {
                <dl class="perf-card-body perf-readings">
                    <div><dt>"配置就绪状态"</dt><dd>{ready}</dd></div>
                    <div><dt>"唤醒配置"</dt><dd>{config}</dd></div>
                    <div><dt>"读取时出站策略"</dt><dd>{policy}</dd></div>
                    {recent}
                </dl>
            }
            .into_any()
        }
    };
    let reachability = (administrator && matches!(selection.outcome, ReadinessRead::Ready(_)))
        .then(|| {
            let can_check = selection.can_check_reachability(administrator);
            let key = selection.key.clone();
            let message = match &selection.reachability {
                ReachabilityRead::NotChecked
                    if matches!(&selection.outcome, ReadinessRead::Ready(readiness)
                        if readiness.enable && readiness.outbound_restricted) =>
                {
                    Some("读取时策略限制出站连接。请在策略变化后重新读取设备的就绪状态。")
                }
                ReachabilityRead::NotChecked => None,
                ReachabilityRead::Pending => Some("正在检查 TCP 可达性…"),
                ReachabilityRead::Checked(result) => Some(result.notice()),
                ReachabilityRead::Failed(error) => Some(match error {
                    Error::Http(401) => "会话已失效，请重新登录。",
                    Error::Http(403) => "当前请求无权检查设备可达性。",
                    Error::Http(404 | 405) => "此实例或所选设备未提供可达性检查。",
                    Error::Http(429) => "已有网络唤醒请求正在执行，请稍后重试。",
                    Error::Http(504) => "检查超时，请重试。",
                    _ => error.notice(),
                }),
            };
            view! {
                <div class="perf-card-body">
                    <p class="help">"检查服务端为所选设备配置的 TCP 端点。电源状态需另行确认。"</p>
                    <button type="button" class="quiet"
                        disabled=move || !can_check || settings_pending.get()
                        on:click=move |_| {
                            if settings_pending.get_untracked() {
                                return;
                            }
                            let Some(path) = selected
                                .try_update(|selection| selection.as_mut()?.begin_reachability(&key, administrator))
                                .flatten() else { return; };
                            let key = key.clone();
                            spawn_local(async move {
                                let outcome = api::post_without_body::<Reachability>(&path).await;
                                let _ = selected.try_update(|selection| {
                                    if let Some(selection) = selection {
                                        selection.finish_reachability(&key, outcome);
                                    }
                                });
                            });
                        }>"检查 TCP 可达性"</button>
                    {message.map(status)}
                </div>
            }
        });
    view! {
        <section id="wol-readiness" class="module-panel configuration-panel"
            aria-labelledby="wol-readiness-heading" aria-live="polite">
            <h2 id="wol-readiness-heading">{title}</h2>
            {details}
            {reachability}
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device_selection() -> Selection {
        Selection {
            key: "Machine-12_B".into(),
            name: "fixture".into(),
            outcome: ReadinessRead::Ready(Readiness {
                enable: true,
                wake_available: true,
                outbound_restricted: false,
                ready: true,
                last_reachability: None,
            }),
            reachability: ReachabilityRead::NotChecked,
        }
    }

    #[test]
    fn a_changed_global_policy_retires_previous_device_readiness_and_probe() {
        let mut device = device_selection();
        assert!(device.begin_reachability("Machine-12_B", true).is_some());
        let mut selected = Some(device);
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
        let device = selected.as_mut().unwrap();
        device.finish_reachability("Machine-12_B", Ok(Reachability::Reachable));
        assert!(matches!(device.reachability, ReachabilityRead::NotChecked));
        assert!(device.begin_reachability("Machine-12_B", true).is_none());
        observe_global_state(&mut selected, &settings(false));
        assert!(matches!(
            selected.as_ref().unwrap().outcome,
            ReadinessRead::PolicyChanged
        ));
        observe_global_state(&mut selected, &Err(Error::Http(403)));
        assert!(selected.is_none());
    }

    #[test]
    fn readiness_accepts_an_optional_recent_observation_and_retires_it_on_a_new_check() {
        let payload = serde_json::json!({
            "enable": true,
            "wakeAvailable": true,
            "outboundRestricted": false,
            "ready": true,
            "lastReachability": {"status": "reachable", "ageSeconds": 4}
        });
        let snapshot = serde_json::from_value::<Readiness>(payload.clone())
            .expect("decode readiness")
            .validate()
            .expect("accept fresh observation");
        assert_eq!(
            snapshot.last_reachability.as_ref().unwrap().notice(),
            "读取时为 4 秒前 · TCP 端点可达"
        );
        let mut selected = device_selection();
        selected.outcome = ReadinessRead::Ready(snapshot);
        assert!(selected.begin_reachability("Machine-12_B", true).is_some());
        assert!(matches!(selected.outcome, ReadinessRead::Ready(readiness)
            if readiness.last_reachability.is_none()));

        let mut expired = payload;
        expired["lastReachability"]["ageSeconds"] = serde_json::json!(30);
        assert!(
            serde_json::from_value::<Readiness>(expired)
                .unwrap()
                .validate()
                .is_err()
        );
    }

    #[test]
    fn readiness_flags_must_agree_with_the_startup_plan_and_outbound_policy() {
        let check = |enable, wake_available, outbound_restricted, ready| {
            Readiness {
                enable,
                wake_available,
                outbound_restricted,
                ready,
                last_reachability: None,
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
            device_path("Machine-12_B", "readiness").as_deref(),
            Some("api/wol/devices/Machine-12_B/readiness"),
        );
        assert!(device_path(&"a".repeat(128), "status").is_some());
        assert!(device_path(&"a".repeat(129), "status").is_none());
        for key in ["", ".", "..", "a/b", "a%2Fb", "a?b", "a#b", "设备"] {
            assert!(device_path(key, "readiness").is_none());
            assert!(device_path(key, "status").is_none());
        }
    }

    #[test]
    fn diagnostic_is_admin_only_and_follows_the_current_ready_selection() {
        let mut selected = device_selection();
        assert!(selected.begin_reachability("Machine-12_B", false).is_none());
        assert!(selected.begin_reachability("other", true).is_none());

        // The diagnostic's fixed endpoint is independent of the wake configuration.
        selected.outcome = ReadinessRead::Ready(Readiness {
            enable: true,
            wake_available: false,
            outbound_restricted: false,
            ready: false,
            last_reachability: None,
        });
        assert_eq!(
            selected.begin_reachability("Machine-12_B", true).as_deref(),
            Some("api/wol/devices/Machine-12_B/status"),
        );
        assert!(selected.begin_reachability("Machine-12_B", true).is_none());
        selected.finish_reachability("other", Ok(Reachability::Reachable));
        assert!(matches!(selected.reachability, ReachabilityRead::Pending));
        selected.finish_reachability("Machine-12_B", Err(Error::Http(429)));
        assert!(selected.begin_reachability("Machine-12_B", true).is_some());
        selected.finish_reachability("Machine-12_B", Err(Error::Http(405)));
        assert!(selected.begin_reachability("Machine-12_B", true).is_none());
    }

    #[test]
    fn a_restricted_diagnostic_requires_a_fresh_readiness_snapshot() {
        let mut selected = device_selection();
        assert!(selected.begin_reachability("Machine-12_B", true).is_some());
        selected.finish_reachability(
            "Machine-12_B",
            Ok(Reachability::Unknown {
                reason: UnknownReason::TimedOut,
            }),
        );
        assert!(selected.begin_reachability("Machine-12_B", true).is_some());
        selected.finish_reachability(
            "Machine-12_B",
            Ok(Reachability::Unknown {
                reason: UnknownReason::OutboundRestricted,
            }),
        );
        assert!(selected.begin_reachability("Machine-12_B", true).is_none());
    }

    #[test]
    fn disabled_or_restricted_readiness_cannot_start_a_probe() {
        let mut selected = device_selection();
        for (enable, restricted) in [(false, false), (true, true)] {
            selected.outcome = ReadinessRead::Ready(Readiness {
                enable,
                wake_available: false,
                outbound_restricted: restricted,
                ready: false,
                last_reachability: None,
            });
            assert!(selected.begin_reachability("Machine-12_B", true).is_none());
        }
    }

    #[test]
    fn reachability_requires_the_managed_status_and_unknown_reason() {
        for (json, expected) in [
            (r#"{"status":"reachable","address":"fixture"}"#, "可达"),
            (r#"{"status":"unreachable"}"#, "不可达"),
            (r#"{"status":"unknown","reason":"disabled"}"#, "设备已停用"),
            (
                r#"{"status":"unknown","reason":"noEligibleEndpoint"}"#,
                "未配置",
            ),
            (
                r#"{"status":"unknown","reason":"outboundRestricted"}"#,
                "限制出站",
            ),
            (r#"{"status":"unknown","reason":"timedOut"}"#, "超时"),
        ] {
            assert!(
                serde_json::from_str::<Reachability>(json)
                    .unwrap()
                    .notice()
                    .contains(expected)
            );
        }
        for json in [
            r#"{"online":true}"#,
            r#"{"status":"unknown"}"#,
            r#"{"status":"unknown","reason":"invalid"}"#,
        ] {
            assert!(serde_json::from_str::<Reachability>(json).is_err());
        }
    }
}
