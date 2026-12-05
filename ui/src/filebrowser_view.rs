use leptos::prelude::*;
use serde::{Deserialize, Deserializer, Serialize, de::IgnoredAny};
use std::num::NonZeroU32;

use crate::{
    api::{self, Error},
    list::{DEFAULT_PAGE_SIZE, paginate},
};

mod runtime_policy;
use runtime_policy::PolicyEditor;

const INSTANCES_PATH: &str = "api/filebrowser/instances";
const MAX_NAME_CHARS: usize = 128;

#[derive(Deserialize)]
struct InstanceList {
    instances: Vec<Instance>,
}

#[derive(Deserialize)]
struct Instance {
    #[serde(default)]
    key: String,
    name: String,
    enable: bool,
    running: bool,
    pid: Option<u32>,
    since: Option<String>,
    #[serde(rename = "programPinConfigured")]
    program_pin_configured: Option<bool>,
    #[serde(rename = "runningProgramVerified")]
    running_program_verified: Option<bool>,
    #[serde(default, deserialize_with = "failure_present")]
    failed: bool,
    restarts: Option<u32>,
    #[serde(rename = "lastExit", default, deserialize_with = "read_last_exit")]
    last_exit: Option<ObservedExit>,
    #[serde(rename = "authMethod")]
    auth_method: Option<AuthMethod>,
    #[serde(rename = "disableWebDav")]
    disable_web_dav: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservedExit {
    at: String,
    code: Option<i32>,
    signal: Option<i32>,
}

fn read_last_exit<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<ObservedExit>, D::Error> {
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(serde_json::from_value(value).ok())
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum AuthMethod {
    Password,
    Proxy,
    NoAuth,
    #[serde(other)]
    Unknown,
}

impl AuthMethod {
    fn label(self) -> &'static str {
        match self {
            Self::Password => "账号密码",
            Self::Proxy => "反向代理认证",
            Self::NoAuth => "免登录",
            Self::Unknown => "未知",
        }
    }
}

struct SelectedInstance {
    index: usize,
    key: String,
}

#[derive(Clone, PartialEq, Eq)]
struct RestartRequest {
    key: String,
    observation: RestartObservation,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct RestartObservation {
    expected_pid: NonZeroU32,
    expected_since: String,
}

#[derive(Deserialize)]
struct RestartReceipt {
    ok: bool,
}

struct InstancesRead {
    snapshot: Result<InstanceList, Error>,
    restart_notice: Option<&'static str>,
}

async fn read_instances(restart: Option<RestartRequest>) -> InstancesRead {
    let outcome = if let Some(request) = &restart {
        let path = format!("{INSTANCES_PATH}/{}/restart", request.key);
        Some(api::post::<RestartReceipt>(&path, &request.observation).await)
    } else {
        None
    };
    let snapshot = api::get::<InstanceList>(INSTANCES_PATH).await;
    let restart_notice = restart
        .zip(outcome)
        .map(|(request, outcome)| restart_notice(&request, outcome, snapshot.as_ref().ok()));
    InstancesRead {
        snapshot,
        restart_notice,
    }
}

fn restart_notice(
    request: &RestartRequest,
    outcome: Result<RestartReceipt, Error>,
    readback: Option<&InstanceList>,
) -> &'static str {
    match outcome {
        Ok(receipt) if receipt.ok => {
            let replacement = readback
                .and_then(|list| list.instances.iter().find(|row| row.key == request.key))
                .and_then(Instance::restart_request);
            if replacement.is_some_and(|current| current.observation != request.observation) {
                "重启已完成，已读取到新的已校验进程。"
            } else {
                "重启已完成，请刷新核对当前进程。"
            }
        }
        Err(Error::Http(401 | 403)) => "当前会话无权重启实例。",
        Err(Error::Http(404 | 405)) => "实例当前未提供重启操作。",
        Err(Error::Http(409)) => "实例观测已过期或运行程序未校验，请核对当前状态。",
        Err(Error::Http(503)) => "实例操作繁忙，请核对当前状态。",
        _ => "无法确认重启结果，请核对当前状态。",
    }
}

fn valid_instance_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn selected_instance<'a>(
    instances: &'a [Instance],
    page: usize,
    selection: &SelectedInstance,
) -> Option<&'a Instance> {
    let window = paginate(instances, page, DEFAULT_PAGE_SIZE);
    let offset = (window.number - 1) * DEFAULT_PAGE_SIZE;
    if !valid_instance_key(&selection.key) {
        return None;
    }
    window
        .rows
        .get(selection.index.checked_sub(offset)?)
        .filter(|instance| instance.key == selection.key)
}

fn failure_present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    // The status reason may include local execution paths.
    Ok(Option::<IgnoredAny>::deserialize(deserializer)?.is_some())
}

impl Instance {
    fn restart_request(&self) -> Option<RestartRequest> {
        if !valid_instance_key(&self.key)
            || !self.running
            || self.failed
            || self.program_pin_configured != Some(true)
            || self.running_program_verified != Some(true)
        {
            return None;
        }
        let expected_pid = NonZeroU32::new(self.pid?)?;
        let expected_since = api::utc_timestamp(self.since.as_deref()?)?;
        if expected_since < "1970" {
            return None;
        }
        Some(RestartRequest {
            key: self.key.clone(),
            observation: RestartObservation {
                expected_pid,
                expected_since: expected_since.to_owned(),
            },
        })
    }

    fn display_name(&self) -> String {
        let name: String = self
            .name
            .trim()
            .chars()
            .filter(|character| !character.is_control())
            .take(MAX_NAME_CHARS)
            .collect();
        if name.is_empty() {
            "未命名实例".into()
        } else {
            name
        }
    }

    fn configuration_label(&self) -> &'static str {
        if self.enable {
            "已启用"
        } else {
            "已停用"
        }
    }

    fn runtime_label(&self) -> &'static str {
        match (self.running, self.failed) {
            (true, _) => "运行中",
            (false, true) => "运行异常",
            (false, false) => "未运行",
        }
    }

    fn runtime_note(&self) -> Option<&'static str> {
        match (self.enable, self.running) {
            (true, false) => Some("当前配置已启用，但进程未运行。"),
            (false, true) => Some("当前配置已停用，但进程仍在运行。"),
            _ => None,
        }
    }

    fn exit_details(&self) -> Option<(String, String)> {
        let exit = self.last_exit.as_ref()?;
        let timestamp = api::utc_timestamp(&exit.at)?;
        let reason = match (exit.code, exit.signal) {
            (Some(code), None) => format!("退出码 {code}"),
            (None, Some(signal @ 1..)) => format!("终止信号 {signal}"),
            _ => return None,
        };
        Some((timestamp.to_owned(), reason))
    }

    fn program_labels(&self) -> (&'static str, &'static str) {
        let pin = match self.program_pin_configured {
            Some(true) => "启动时已配置摘要校验",
            Some(false) => "启动时未配置摘要校验",
            None => "启动时的摘要配置未知",
        };
        let evidence = match (
            self.running,
            self.pid,
            self.failed,
            self.program_pin_configured,
            self.running_program_verified,
        ) {
            (true, Some(1..), false, Some(true), Some(true)) => "进程由已校验副本启动",
            (true, Some(1..), false, Some(false), Some(false)) => "进程启动时未校验",
            (false, None, _, Some(_), Some(false)) => "无运行进程",
            _ => "运行程序校验状态未知",
        };
        (pin, evidence)
    }
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "File Browser 已停用，或当前会话无读取权限。",
        Error::Http(404) => "此实例未提供 File Browser 接口。",
        _ => error.notice(),
    }
}

#[component]
pub fn FileBrowserView(administrator: bool) -> impl IntoView {
    let instances =
        Action::new_local(|restart: &Option<RestartRequest>| read_instances(restart.clone()));
    let page = RwSignal::new(1_usize);
    let selected = RwSignal::new(None::<SelectedInstance>);
    let review = RwSignal::new(None::<RestartRequest>);
    let editor = PolicyEditor::new();
    let busy = Memo::new(move |_| instances.pending().get() || editor.busy());
    instances.dispatch(None);

    view! {
        <section class="overview configuration-view" aria-labelledby="filebrowser-heading">
            <div class="overview-heading">
                <h1 id="filebrowser-heading">"File Browser"</h1>
                <button type="button" class="quiet" disabled=move || busy.get()
                    on:click=move |_| {
                        if !busy.get_untracked() {
                            editor.reset();
                            selected.set(None);
                            review.set(None);
                            instances.dispatch(None);
                        }
                    }>"刷新实例"</button>
            </div>
            {move || {
                if instances.pending().get() {
                    return None;
                }
                instances.value().with(|value| value.as_ref().and_then(|read| read.restart_notice))
                    .map(|text| view! { <p class="configuration-message" role="status">{text}</p> })
            }}
            <section class="module-panel configuration-panel" aria-label="实例列表"
                aria-busy=move || if instances.pending().get() { "true" } else { "false" }>
                {move || {
                    if instances.pending().get() {
                        return view! { <p class="list-empty" role="status">"正在读取实例…"</p> }.into_any();
                    }
                    instances.value().with(|value| match value.as_ref().map(|read| &read.snapshot) {
                        None => view! { <p class="list-empty" role="status">"正在读取实例…"</p> }.into_any(),
                        Some(Err(error)) => view! {
                            <p class="list-empty" role="status">{notice(error)}</p>
                        }.into_any(),
                        Some(Ok(list)) if list.instances.is_empty() => view! {
                            <p class="list-empty" role="status">"暂无 File Browser 实例。"</p>
                        }.into_any(),
                        Some(Ok(list)) => instance_table(&list.instances, page, selected, busy, editor, review).into_any(),
                    })
                }}
            </section>
            {move || {
                if instances.pending().get() {
                    return None;
                }
                instances.value().with(|value| {
                    let list = value.as_ref()?.snapshot.as_ref().ok()?;
                    selected.with(|selection| {
                        let instance = selected_instance(&list.instances, page.get(), selection.as_ref()?)?;
                        let restart = administrator.then(|| instance.restart_request()).flatten()
                            .map(|request| restart_controls(request, review, busy, move |request| {
                                editor.reset();
                                instances.dispatch(Some(request));
                            }).into_any());
                        Some(instance_details(instance, editor, administrator, restart))
                    })
                })
            }}
        </section>
    }
}

fn instance_table(
    instances: &[Instance],
    page: RwSignal<usize>,
    selected: RwSignal<Option<SelectedInstance>>,
    busy: Memo<bool>,
    editor: PolicyEditor,
    review: RwSignal<Option<RestartRequest>>,
) -> impl IntoView + use<> {
    let window = paginate(instances, page.get(), DEFAULT_PAGE_SIZE);
    let current = window.number;
    let count = window.count;
    let offset = (current - 1) * DEFAULT_PAGE_SIZE;
    let summary = format!("第 {current} / {count} 页，共 {} 项", instances.len());
    let rows = window
        .rows
        .iter()
        .enumerate()
        .map(|(index, instance)| {
            let name = instance.display_name();
            let configured = instance.configuration_label();
            let status = instance.runtime_label();
            let detail = valid_instance_key(&instance.key).then(|| {
                let index = offset + index;
                let key = instance.key.clone();
                let label = format!("查看运行与访问策略 · {name}");
                view! {
                    <button type="button" class="quiet" aria-label=label
                        disabled=move || busy.get()
                        on:click=move |_| {
                            if !busy.get_untracked() {
                                editor.reset();
                                review.set(None);
                                selected.set(Some(SelectedInstance { index, key: key.clone() }));
                            }
                        }>"查看详情"</button>
                }
            });
            view! {
                <tr>
                    <th scope="row">{name}</th>
                    <td>{configured}</td><td>{status}</td>
                    <td>{detail}</td>
                </tr>
            }
        })
        .collect_view();

    view! {
        <div class="table-scroll">
            <table aria-label="File Browser 实例">
                <thead><tr>
                    <th scope="col">"名称"</th>
                    <th scope="col">"配置状态"</th><th scope="col">"运行状态"</th>
                    <th scope="col">"详情"</th>
                </tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        <div class="list-pagination" aria-label="File Browser 实例分页">
            <span role="status">{summary}</span>
            <button type="button" class="quiet" disabled=move || current <= 1 || busy.get()
                on:click=move |_| {
                    if !busy.get_untracked() {
                        editor.reset();
                        selected.set(None);
                        review.set(None);
                        page.set(current.saturating_sub(1));
                    }
                }>"上一页"</button>
            <button type="button" class="quiet" disabled=move || current >= count || busy.get()
                on:click=move |_| {
                    if !busy.get_untracked() {
                        editor.reset();
                        selected.set(None);
                        review.set(None);
                        page.set(current.saturating_add(1));
                    }
                }>"下一页"</button>
        </div>
    }
}

fn restart_controls(
    request: RestartRequest,
    review: RwSignal<Option<RestartRequest>>,
    busy: Memo<bool>,
    restart: impl Fn(RestartRequest) + 'static,
) -> impl IntoView {
    let observation = format!(
        "PID {}，启动时间 {}",
        request.observation.expected_pid, request.observation.expected_since
    );
    let request = StoredValue::new(request);
    let reviewing = move || {
        review.with(|selected| request.with_value(|request| selected.as_ref() == Some(request)))
    };
    view! {
        <section aria-labelledby="filebrowser-restart-heading">
            <h3 id="filebrowser-restart-heading">"重启已校验进程"</h3>
            <button type="button" class="quiet" hidden=reviewing disabled=move || busy.get()
                on:click=move |_| {
                    if !busy.get_untracked() {
                        review.set(Some(request.get_value()));
                    }
                }>"核对重启"</button>
            <div hidden=move || !reviewing()>
                <p>{observation} "。重启使用已加载的配置和已校验的程序副本。"</p>
                <button type="button" disabled=move || busy.get()
                    on:click=move |_| {
                        if !busy.get_untracked() && reviewing() {
                            review.set(None);
                            restart(request.get_value());
                        }
                    }>"确认重启"</button>
                <button type="button" class="quiet"
                    on:click=move |_| review.set(None)>"取消"</button>
            </div>
        </section>
    }
}

fn instance_details(
    instance: &Instance,
    editor: PolicyEditor,
    administrator: bool,
    restart: Option<AnyView>,
) -> impl IntoView + use<> {
    let title = format!("运行与访问策略 · {}", instance.display_name());
    let configured = instance.configuration_label();
    let runtime = instance.runtime_label();
    let (pin, verification) = instance.program_labels();
    let note = instance.runtime_note();
    let restarts = instance.restarts;
    let last_exit = instance.exit_details();
    let auth = instance.auth_method.map(AuthMethod::label);
    let web_dav = instance
        .disable_web_dav
        .map(|disabled| if disabled { "已停用" } else { "已启用" });
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="filebrowser-instance-detail"
            aria-live="polite">
            <h2 id="filebrowser-instance-detail">{title}</h2>
            {note.map(|note| view! { <p class="configuration-message">{note}</p> })}
            <dl class="metrics">
                <div><dt>"当前配置"</dt><dd>{configured}</dd></div>
                <div><dt>"运行状态"</dt><dd>{runtime}</dd></div>
                <div><dt>"程序固定"</dt><dd>{pin}</dd></div>
                <div><dt>"运行程序校验"</dt><dd>{verification}</dd></div>
                {restarts.map(|count| view! { <div><dt>"进程重启次数"</dt><dd>{count}</dd></div> })}
                {last_exit.map(|(at, reason)| {
                    let datetime = at.clone();
                    view! {
                        <div><dt>"最近观察到的进程退出（UTC）"</dt>
                            <dd><time datetime=datetime>{at}</time>" · "{reason}</dd>
                        </div>
                    }
                })}
                {auth.map(|mode| view! { <div><dt>"配置的认证方式"</dt><dd>{mode}</dd></div> })}
                {web_dav.map(|status| view! { <div><dt>"加载的 WebDAV"</dt><dd>{status}</dd></div> })}
            </dl>
            {restart}
            {editor.view(&instance.key, administrator)}
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn restart_row() -> Value {
        json!({
            "key": "files_1", "name": "Files", "enable": false, "running": true,
            "pid": 217, "since": "2026-12-04T08:09:10.123456789Z",
            "programPinConfigured": true, "runningProgramVerified": true,
        })
    }

    #[test]
    fn restart_observation_requires_verified_running_process_and_exact_utc_start() {
        let row: Instance = serde_json::from_value(restart_row()).unwrap();
        let request = row.restart_request().expect("running verified process");
        assert_eq!(request.key, "files_1");
        assert_eq!(
            serde_json::to_value(request.observation).unwrap(),
            json!({"expectedPid": 217, "expectedSince": "2026-12-04T08:09:10.123456789Z"})
        );

        for (field, value) in [
            ("key", json!("../files")),
            ("running", json!(false)),
            ("pid", json!(0)),
            ("since", Value::Null),
            ("since", json!("1969-12-31T23:59:59Z")),
            ("since", json!("2026-12-04T08:09:10+08:00")),
            ("since", json!("2026-02-30T08:09:10Z")),
            ("programPinConfigured", Value::Null),
            ("runningProgramVerified", json!(false)),
            ("failed", json!("private diagnostic")),
        ] {
            let mut invalid = restart_row();
            invalid[field] = value;
            let row: Instance = serde_json::from_value(invalid).unwrap();
            assert!(row.restart_request().is_none(), "invalid {field}");
        }
    }

    #[test]
    fn restart_readback_requires_new_verified_observation_for_the_same_instance() {
        let row: Instance = serde_json::from_value(restart_row()).unwrap();
        let request = row.restart_request().expect("restart observation");
        let observed = |row| {
            let response: InstanceList =
                serde_json::from_value(json!({"instances": [row]})).unwrap();
            restart_notice(&request, Ok(RestartReceipt { ok: true }), Some(&response))
        };
        assert_eq!(observed(restart_row()), "重启已完成，请刷新核对当前进程。");
        let mut replacement = restart_row();
        replacement["since"] = json!("2026-12-04T08:10:10Z");
        assert_eq!(
            observed(replacement.clone()),
            "重启已完成，已读取到新的已校验进程。"
        );
        replacement["key"] = json!("files_2");
        assert_eq!(observed(replacement), "重启已完成，请刷新核对当前进程。");
        assert_eq!(
            restart_notice(&request, Err(Error::Http(409)), None),
            "实例观测已过期或运行程序未校验，请核对当前状态。"
        );
    }

    #[test]
    fn instance_list_keeps_configuration_state_and_projects_runtime_failure() {
        let list: InstanceList = serde_json::from_str(
            r#"{"instances":[
                {"name":"Active","enable":true,"running":true,"failed":null,"pid":1234,
                    "accessUrls":["https://example.invalid"],"adminPassword":"********"},
                {"name":"Stopped","enable":false,"running":false,"failed":null},
                {"name":"Failed","enable":true,"running":false,"failed":"cannot open /private/program",
                    "sources":[{"path":"/private/share"}]}
            ]}"#,
        )
        .unwrap();
        let [active, stopped, failed] = list.instances.as_slice() else {
            panic!("expected three instances");
        };
        assert_eq!(active.name, "Active");
        assert!(!stopped.enable && failed.enable);
        assert_eq!(active.runtime_label(), "运行中");
        assert_eq!(stopped.runtime_label(), "未运行");
        assert_eq!(failed.runtime_label(), "运行异常");
    }

    #[test]
    fn instance_details_distinguish_runtime_health_and_configured_access() {
        let list: InstanceList = serde_json::from_str(
            r#"{"instances":[
            {"key":"files_1","name":"Archive","enable":true,"running":false,"failed":"/private/bin",
                "restarts":3,"authMethod":"proxy","disableWebDav":true,"adminUser":"private",
                "tokenHours":123,"sources":[{"path":"/private/share"}]},
            {"key":"files_2","name":"Stopped","enable":false,"running":true,
                "authMethod":"noauth","disableWebDav":false},
            {"key":"files_3","name":"Legacy","enable":true,"running":true},
            {"key":"files_4","name":"Future","enable":false,"running":false,"authMethod":"future"}
        ]}"#,
        )
        .unwrap();
        let [failed, still_running, legacy, future] = list.instances.as_slice() else {
            panic!("expected four instances");
        };
        assert_eq!(failed.runtime_label(), "运行异常");
        assert_eq!(
            failed.runtime_note(),
            Some("当前配置已启用，但进程未运行。")
        );
        assert_eq!(failed.restarts, Some(3));
        assert_eq!(
            failed.auth_method.map(AuthMethod::label),
            Some("反向代理认证")
        );
        assert_eq!(failed.disable_web_dav, Some(true));
        assert_eq!(
            still_running.runtime_note(),
            Some("当前配置已停用，但进程仍在运行。")
        );
        assert_eq!(
            still_running.auth_method.map(AuthMethod::label),
            Some("免登录")
        );
        assert_eq!(legacy.runtime_note(), None);
        assert!(
            legacy.auth_method.is_none()
                && legacy.restarts.is_none()
                && legacy.disable_web_dav.is_none()
        );
        assert_eq!(future.auth_method.map(AuthMethod::label), Some("未知"));
    }

    #[test]
    fn program_labels_require_consistent_running_verification_evidence() {
        let labels = |running, pid, failed, pin, verified| {
            serde_json::from_value::<Instance>(serde_json::json!({
                "name": "filebrowser", "enable": true, "running": running, "pid": pid,
                "failed": failed, "programPinConfigured": pin, "runningProgramVerified": verified
            }))
            .unwrap()
            .program_labels()
        };
        let actual =
            |running, pid, failed, pin, verified| labels(running, pid, failed, pin, verified).1;
        assert_eq!(
            labels(true, Some(12), None, Some(true), Some(true)),
            ("启动时已配置摘要校验", "进程由已校验副本启动")
        );
        assert_eq!(
            actual(true, Some(12), None, Some(false), Some(false)),
            "进程启动时未校验"
        );
        assert_eq!(
            actual(false, None, Some("failed"), Some(true), Some(false)),
            "无运行进程"
        );
        for state in [
            actual(true, None, None, None, None),
            actual(true, Some(12), None, Some(true), None),
            actual(true, Some(0), None, Some(true), Some(true)),
            actual(true, Some(12), Some("failed"), Some(true), Some(true)),
            actual(true, Some(12), None, Some(false), Some(true)),
            actual(false, None, None, Some(true), Some(true)),
        ] {
            assert_eq!(state, "运行程序校验状态未知");
        }
    }

    #[test]
    fn exit_details_accept_one_typed_termination_with_valid_utc() {
        let timestamp = "2026-12-04T01:02:03.456Z";
        let details = |last_exit| {
            serde_json::from_value::<Instance>(serde_json::json!({
                "name": "filebrowser", "enable": true, "running": true, "lastExit": last_exit,
            }))
            .unwrap()
            .exit_details()
        };
        assert_eq!(
            details(serde_json::json!({"at": timestamp, "code": 0})),
            Some((timestamp.into(), "退出码 0".into()))
        );
        assert_eq!(
            details(serde_json::json!({"at": timestamp, "signal": 15})),
            Some((timestamp.into(), "终止信号 15".into()))
        );
        for invalid in [
            serde_json::Value::Null,
            serde_json::json!({"at": "2026-02-30T01:02:03Z", "code": 0}),
            serde_json::json!({"at": timestamp, "code": "0"}),
            serde_json::json!({"at": timestamp, "code": 0, "signal": 15}),
            serde_json::json!({"at": timestamp, "signal": 0}),
            serde_json::json!({"at": timestamp, "code": 0, "outputTail": "diagnostics"}),
        ] {
            assert_eq!(details(invalid), None);
        }
    }

    #[test]
    fn instance_detail_selection_requires_current_page_and_exact_key() {
        let instances = (0..=DEFAULT_PAGE_SIZE)
            .map(|index| Instance {
                key: format!("File-{index}"),
                name: format!("Instance {index}"),
                enable: true,
                running: true,
                pid: None,
                since: None,
                program_pin_configured: None,
                running_program_verified: None,
                failed: false,
                restarts: None,
                last_exit: None,
                auth_method: None,
                disable_web_dav: None,
            })
            .collect::<Vec<_>>();
        let mut selection = SelectedInstance {
            index: DEFAULT_PAGE_SIZE,
            key: format!("File-{DEFAULT_PAGE_SIZE}"),
        };
        assert!(selected_instance(&instances, 2, &selection).is_some());
        assert!(selected_instance(&instances, 1, &selection).is_none());
        selection.key = selection.key.to_lowercase();
        assert!(selected_instance(&instances, 2, &selection).is_none());
        selection.key = "../instance".into();
        assert!(selected_instance(&instances, 2, &selection).is_none());
    }
}
