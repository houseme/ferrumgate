use leptos::prelude::*;
use serde::{Deserialize, Serialize};

use crate::api::{self, Error};

const MODULES: [(&str, &str, &str); 3] = [
    (
        "Tailscale",
        "api/tailscale/status",
        "api/tailscale/instance/pause",
    ),
    (
        "NetBird",
        "api/netbird/status",
        "api/netbird/instance/pause",
    ),
    (
        "EasyTier",
        "api/easytier/status",
        "api/easytier/instance/pause",
    ),
];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InventoryStatus {
    configured: bool,
    read_only: bool,
    #[serde(default)]
    runtime_available: bool,
    instance: Option<InstanceStatus>,
}

impl InventoryStatus {
    fn pause_intent(&self) -> Option<bool> {
        if self.configured && self.runtime_available {
            self.instance.as_ref()?.paused
        } else {
            None
        }
    }
}

#[derive(Deserialize)]
struct InstanceStatus {
    paused: Option<bool>,
    running: Option<bool>,
    pid: Option<u32>,
    failed: Option<bool>,
}

impl InstanceStatus {
    fn process_label(&self) -> String {
        match (self.running, self.pid, self.failed) {
            (Some(true), Some(pid), _) => format!("运行中（PID {pid}）"),
            (Some(true), None, _) => "运行中".into(),
            (Some(false), _, Some(true)) => "启动失败".into(),
            (Some(false), _, _) => "未运行".into(),
            _ => "—".into(),
        }
    }
}

#[derive(Deserialize, Serialize)]
struct PauseState {
    paused: bool,
}

struct StatusRead {
    snapshot: Result<InventoryStatus, Error>,
    notice: Option<&'static str>,
}

fn observed_intent(snapshot: &Result<InventoryStatus, Error>) -> Option<bool> {
    snapshot
        .as_ref()
        .ok()
        .and_then(InventoryStatus::pause_intent)
}

async fn read_or_change(
    status_path: &str,
    pause_path: &str,
    expected: Option<bool>,
    confirmation: RwSignal<Option<(&'static str, bool)>>,
) -> StatusRead {
    let snapshot = api::get::<InventoryStatus>(status_path).await;
    let Some(expected) = expected else {
        return StatusRead {
            snapshot,
            notice: None,
        };
    };
    // A detached view must not start a new write after the status request returns.
    if confirmation.try_get_untracked().is_none() || observed_intent(&snapshot) != Some(expected) {
        return StatusRead {
            snapshot,
            notice: Some("暂停设置已变化或无法核对。请读取当前状态后重新确认。"),
        };
    }
    let paused = !expected;
    let outcome = api::put::<PauseState>(pause_path, &PauseState { paused }).await;
    let snapshot = api::get::<InventoryStatus>(status_path).await;
    StatusRead {
        notice: Some(pause_notice(outcome, &snapshot, paused)),
        snapshot,
    }
}

fn pause_notice(
    outcome: Result<PauseState, Error>,
    snapshot: &Result<InventoryStatus, Error>,
    paused: bool,
) -> &'static str {
    match outcome {
        Ok(response) if response.paused == paused && observed_intent(snapshot) == Some(paused) => {
            "已核对临时暂停设置。请查看进程状态。"
        }
        Err(Error::Http(401 | 403)) => "当前会话无权更改暂停设置。",
        Err(Error::Http(404 | 405)) => "此实例当前不支持更改暂停设置。",
        _ => "无法确认提交结果。请核对最新状态后再操作。",
    }
}

fn labels(status: Option<&Result<InventoryStatus, Error>>) -> [&'static str; 3] {
    match status {
        Some(Ok(status)) => [
            if status.configured {
                "已配置"
            } else {
                "未配置"
            },
            if status.read_only {
                "只读"
            } else {
                "未标记"
            },
            if status.runtime_available {
                "可用"
            } else {
                "未接入"
            },
        ],
        Some(Err(Error::Http(401))) => ["会话已失效", "—", "—"],
        Some(Err(Error::Http(403))) => ["无读取权限", "—", "—"],
        Some(Err(Error::Http(404))) => ["接口未提供", "—", "—"],
        Some(Err(error)) => [error.notice(), "—", "—"],
        None => ["尚未读取", "—", "—"],
    }
}

#[component]
pub fn MeshView(administrator: bool) -> impl IntoView {
    let confirmation = RwSignal::new(None::<(&'static str, bool)>);
    let modules = MODULES.map(|(name, status_path, pause_path)| {
        let status = Action::new_local(move |expected: &Option<bool>| {
            read_or_change(status_path, pause_path, *expected, confirmation)
        });
        (name, status)
    });
    let requested = RwSignal::new(false);
    let pending = move || modules.iter().any(|(_, status)| status.pending().get());
    let busy = move || {
        modules
            .iter()
            .any(|(_, status)| status.pending().get_untracked())
    };

    view! {
        <section class="overview configuration-view mesh-view" aria-labelledby="mesh-heading"
            aria-busy=move || pending().to_string()>
            <div class="overview-heading">
                <h1 id="mesh-heading">"组网状态"</h1>
                <button type="button" class="quiet" disabled=pending
                    on:click=move |_| {
                        if !busy() {
                            confirmation.set(None);
                            requested.set(true);
                            for (_, status) in modules {
                                status.dispatch(None);
                            }
                        }
                    }>
                    {move || if requested.get() { "刷新组网状态" } else { "读取组网状态" }}
                </button>
            </div>
            <section class="module-panel configuration-panel">
                <h2>"启动清单"</h2>
                {move || {
                    if !requested.get() {
                        return ().into_any();
                    }
                    let rows = modules.iter().map(|&(name, status)| {
                        let ([configured, mode, runtime], intent, process, notice) = if status.pending().get() {
                            (["正在读取…", "—", "—"], None, "—".into(), None)
                        } else {
                            status.value().with(|result| {
                                let snapshot = result.as_ref().map(|read| &read.snapshot);
                                let current = snapshot.and_then(|snapshot| snapshot.as_ref().ok());
                                (
                                    labels(snapshot),
                                    current.and_then(InventoryStatus::pause_intent),
                                    current
                                        .filter(|current| current.runtime_available)
                                        .and_then(|current| current.instance.as_ref())
                                        .map_or_else(|| "—".into(), InstanceStatus::process_label),
                                    result.as_ref().and_then(|read| read.notice),
                                )
                            })
                        };
                        let intent_label = match intent {
                            Some(true) => "已请求暂停",
                            Some(false) => "允许托管",
                            None => "—",
                        };
                        let control = intent.filter(|_| administrator).map(|expected| {
                            let selected = (name, expected);
                            let reviewing = move || confirmation.get() == Some(selected);
                            let action = if expected { "恢复实例" } else { "暂停实例" };
                            let label = format!("{action} · {name}");
                            let prompt = format!("确认{action} · {name}？");
                            view! {
                                <button type="button" class="quiet"
                                    aria-label=label hidden=reviewing disabled=pending
                                    on:click=move |_| {
                                        if !busy() {
                                            confirmation.set(Some(selected));
                                        }
                                    }>{action}</button>
                                <div hidden=move || !reviewing()>
                                    <p>{prompt}</p>
                                    <button type="button" class="quiet"
                                        on:click=move |_| confirmation.set(None)>"取消"</button>
                                    <button type="button" disabled=pending on:click=move |_| {
                                        if !busy() && confirmation.get_untracked() == Some(selected) {
                                            confirmation.set(None);
                                            status.dispatch(Some(expected));
                                        }
                                    }>"确认"</button>
                                </div>
                            }
                        });
                        view! {
                            <tr>
                                <th scope="row">{name}</th>
                                <td>{configured}</td>
                                <td>{mode}</td>
                                <td>{runtime}</td>
                                <td>{intent_label}</td>
                                <td>{process}</td>
                                {administrator.then(|| view! {
                                    <td>
                                        {control}
                                        {notice.map(|message| view! { <p role="status">{message}</p> })}
                                    </td>
                                })}
                            </tr>
                        }
                    }).collect_view();
                    view! {
                        <div class="configuration-table">
                            <table aria-label="组网模块状态">
                                <thead><tr><th scope="col">"模块"</th><th scope="col">"启动配置"</th>
                                    <th scope="col">"清单模式"</th><th scope="col">"运行能力"</th>
                                    <th scope="col">"暂停设置"</th><th scope="col">"实际进程"</th>
                                    {administrator.then(|| view! { <th scope="col">"操作"</th> })}
                                </tr></thead>
                                <tbody>{rows}</tbody>
                            </table>
                        </div>
                        {administrator.then(|| view! {
                            <p class="help">"暂停设置仅在服务本次运行期间有效。恢复后，进程启动仍受实时出站策略约束。"</p>
                        })}
                    }.into_any()
                }}
            </section>
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_inventory_capabilities_from_the_common_status_contract() {
        let status = serde_json::from_str::<InventoryStatus>(
            r#"{"configured":true,"readOnly":true,"runtimeAvailable":false,
                "instanceCount":1,"enabledCount":1}"#,
        )
        .unwrap();
        assert_eq!(status.pause_intent(), None);
        assert_eq!(labels(Some(&Ok(status))), ["已配置", "只读", "未接入"]);
        assert_eq!(
            labels(Some(&Err(Error::Http(404)))),
            ["接口未提供", "—", "—"]
        );
    }

    #[test]
    fn pause_requires_an_affirmative_runtime_with_explicit_intent() {
        let payload = json!({
            "configured": true, "readOnly": true, "runtimeAvailable": true,
            "instance": {"paused": false, "running": false}
        });
        let mut unmanaged = payload.clone();
        unmanaged["runtimeAvailable"] = json!(false);
        let mut old = payload.clone();
        old["instance"].as_object_mut().unwrap().remove("paused");
        let mut legacy = payload.clone();
        legacy.as_object_mut().unwrap().remove("runtimeAvailable");
        let mut unconfigured = payload.clone();
        unconfigured["configured"] = json!(false);

        for (payload, expected) in [
            (payload, Some(false)),
            (unmanaged, None),
            (old, None),
            (legacy, None),
            (unconfigured, None),
        ] {
            let status: InventoryStatus = serde_json::from_value(payload).unwrap();
            assert_eq!(status.pause_intent(), expected);
        }
    }

    #[test]
    fn confirmation_does_not_claim_that_the_process_has_stopped() {
        let snapshot = Ok(serde_json::from_value::<InventoryStatus>(json!({
            "configured": true, "readOnly": true, "runtimeAvailable": true,
            "instance": {"paused": true, "running": true, "pid": 41}
        }))
        .unwrap());
        let status = snapshot.as_ref().unwrap();
        assert_eq!(status.pause_intent(), Some(true));
        assert_eq!(
            status.instance.as_ref().unwrap().process_label(),
            "运行中（PID 41）"
        );
        assert_eq!(
            pause_notice(Ok(PauseState { paused: true }), &snapshot, true),
            "已核对临时暂停设置。请查看进程状态。"
        );
        assert_eq!(
            pause_notice(Ok(PauseState { paused: false }), &snapshot, true),
            "无法确认提交结果。请核对最新状态后再操作。"
        );
        assert_eq!(
            pause_notice(
                Ok(PauseState { paused: true }),
                &Err(Error::Connection),
                true
            ),
            "无法确认提交结果。请核对最新状态后再操作。"
        );
    }
}
