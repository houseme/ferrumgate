use leptos::prelude::*;
use serde::Deserialize;
use wasm_bindgen_futures::spawn_local;

use super::{
    CONTAINER_LIST_NOT_FOUND, CONTAINERS_PATH, Container, ContainerDetails, ContainerRead,
    ContainerSnapshot, ContainerTarget, InventoryRead, Load, Selection, api, finish_inventory_read,
    matching_container_id,
};
use crate::api::Error;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Stop,
    Restart,
}

impl Action {
    fn label(self) -> &'static str {
        match self {
            Self::Stop => "停止",
            Self::Restart => "重启",
        }
    }

    fn available(self, details: &ContainerDetails, id: &str) -> bool {
        id.len() == 64
            && matching_container_id(&details.id, id)
            && details.state.status == "running"
            && match self {
                Self::Stop => details.stop_available,
                Self::Restart => details.restart_available && details.state.started_at.is_some(),
            }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RestartReceipt {
    #[serde(default, deserialize_with = "api::read_utc_timestamp")]
    started_at: Option<String>,
}

#[derive(Clone, Copy)]
pub(super) struct Editor {
    pub(super) containers: RwSignal<Option<Vec<Container>>>,
    pub(super) read: RwSignal<InventoryRead>,
    pub(super) selected: RwSignal<Option<Selection>>,
    pub(super) busy: RwSignal<bool>,
    pub(super) notice: RwSignal<Option<String>>,
}

impl Editor {
    pub(super) fn view(
        self,
        target: ContainerTarget,
        details: &ContainerDetails,
        can_read: Memo<bool>,
    ) -> impl IntoView + use<> {
        let confirming = RwSignal::new(None);
        let actions = [Action::Stop, Action::Restart]
            .into_iter()
            .filter(|&action| action.available(details, &target.id))
            .map(|action| {
                let target = target.clone();
                let id = target.id.clone();
                let label = action.label();
                let prompt = format!("{label}容器「{}」？", target.name);
                view! {
                    <div>
                        <button type="button" class="quiet"
                            hidden=move || confirming.get().is_some()
                            disabled=move || !can_read.get()
                            on:click=move |_| confirming.set(Some(action))>{format!("{label}此容器")}</button>
                        <div hidden=move || confirming.get() != Some(action)>
                            <p>{prompt} " ID " <code>{id}</code></p>
                            <button type="button" class="quiet"
                                on:click=move |_| confirming.set(None)>"取消"</button>
                            <button type="button" disabled=move || !can_read.get() || confirming.get() != Some(action)
                                on:click=move |_| {
                                    if confirming.get_untracked() == Some(action) {
                                        self.apply(&target, action);
                                    }
                                }>{format!("确认{label}容器")}</button>
                        </div>
                    </div>
                }
            })
            .collect_view();
        (!actions.is_empty()).then(|| {
            view! {
                <div class="list-toolbar">{actions}</div>
            }
        })
    }

    fn apply(self, target: &ContainerTarget, action: Action) {
        if self.busy.get_untracked() || self.read.get_untracked() != InventoryRead::Ready {
            return;
        }
        let Some(previous_started_at) = self.selected.with_untracked(|selected| {
            let selection = selected
                .as_ref()
                .filter(|selection| selection.target == *target)?;
            match &selection.snapshot {
                Load::Ready(ContainerSnapshot::Details(details))
                    if action.available(details, &target.id) =>
                {
                    Some(details.state.started_at.clone())
                }
                _ => None,
            }
        }) else {
            return;
        };
        let Some(detail_path) = ContainerRead::Details.path(&target.id) else {
            return;
        };
        let id = target.id.clone();
        let label = action.label();
        batch(|| {
            self.busy.set(true);
            self.read.set(InventoryRead::Pending);
            self.notice.set(Some("正在核对容器状态…".into()));
            self.selected.set(None);
        });
        spawn_local(async move {
            let current = api::get::<ContainerDetails>(&detail_path).await;
            if self.busy.try_get_untracked() != Some(true) {
                return;
            }
            let outcome = match (current, action) {
                (Ok(details), Action::Stop) if action.available(&details, &id) => {
                    let _ = self
                        .notice
                        .try_set(Some(format!("正在{label}容器并重新读取清单…")));
                    Some(
                        api::post_no_content(&format!("api/docker/security/container-stop/{id}"))
                            .await
                            .map(|()| None),
                    )
                }
                (Ok(details), Action::Restart)
                    if action.available(&details, &id)
                        && previous_started_at == details.state.started_at =>
                {
                    let _ = self
                        .notice
                        .try_set(Some(format!("正在{label}容器并重新读取清单…")));
                    let path = format!("api/docker/security/container-restart/{id}");
                    let payload = serde_json::json!({"startedAt": previous_started_at});
                    Some(
                        api::post::<RestartReceipt>(&path, &payload)
                            .await
                            .map(|receipt| receipt.started_at),
                    )
                }
                _ => None,
            };
            let latest = api::get::<Vec<Container>>(CONTAINERS_PATH).await;
            let message = match outcome {
                Some(Ok(Some(started_at))) => format!("已核对容器重启。新启动时间 {started_at}"),
                Some(Ok(None))
                    if action == Action::Stop
                        && latest
                            .as_ref()
                            .is_ok_and(|rows| observed_stopped(rows, &id)) =>
                {
                    "已核对容器停止。".into()
                }
                Some(Ok(None)) => format!("服务已确认{label}请求，请核对最新容器状态。"),
                Some(Err(Error::Http(401 | 403))) => format!("当前会话无权{label}此容器。"),
                Some(Err(Error::Http(409))) => {
                    "容器状态已变化或已有操作正在进行。请重新读取详情。".into()
                }
                Some(Err(_)) => format!("无法确认{label}结果，请核对最新容器状态。"),
                None => format!("当前运行状态或{label}权限已变化，请重新读取详情。"),
            };
            batch(|| {
                finish_inventory_read(self.containers, self.read, latest, CONTAINER_LIST_NOT_FOUND);
                let _ = self.notice.try_set(Some(message));
                let _ = self.busy.try_set(false);
            });
        });
    }
}

fn observed_stopped(rows: &[Container], id: &str) -> bool {
    let mut matching = rows.iter().filter(|row| matching_container_id(&row.id, id));
    matching
        .next()
        .is_some_and(|row| matches!(row.state.as_str(), "exited" | "dead"))
        && matching.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn stop_requires_explicit_capability_fresh_running_state_and_exact_id() {
        let id = "a".repeat(64);
        let mut payload = json!({
            "id": id, "state": {"status":"running", "oomKilled":false, "exitCode":0},
            "restartCount":0, "resources":{}
        });
        let legacy = serde_json::from_value(payload.clone()).unwrap();
        assert!(!Action::Stop.available(&legacy, &id));
        payload["stopAvailable"] = json!(true);
        let running = serde_json::from_value(payload.clone()).unwrap();
        assert!(Action::Stop.available(&running, &id));
        assert!(!Action::Stop.available(&running, &id[..12]));
        assert!(!Action::Stop.available(&running, &"b".repeat(64)));
        payload["state"]["status"] = json!("paused");
        let paused = serde_json::from_value(payload).unwrap();
        assert!(!Action::Stop.available(&paused, &id));
    }

    #[test]
    fn restart_requires_own_capability_and_a_verified_start_time() {
        let id = "a".repeat(64);
        let mut payload = json!({
            "id": id, "state": {"status":"running", "oomKilled":false, "exitCode":0},
            "restartCount":0, "resources":{}, "stopAvailable":true, "restartAvailable":true
        });
        for timestamp in [json!(null), json!("arbitrary-engine-diagnostic")] {
            payload["state"]["startedAt"] = timestamp;
            let detail = serde_json::from_value(payload.clone()).unwrap();
            assert!(!Action::Restart.available(&detail, &id));
            assert!(Action::Stop.available(&detail, &id));
        }
        payload["state"]["startedAt"] = json!("2026-12-05T08:00:00.123Z");
        let detail = serde_json::from_value(payload.clone()).unwrap();
        assert!(Action::Restart.available(&detail, &id));
        assert!(!Action::Restart.available(&detail, &id[..12]));
        payload["restartAvailable"] = json!(false);
        let detail = serde_json::from_value(payload).unwrap();
        assert!(!Action::Restart.available(&detail, &id));
    }

    #[test]
    fn list_readback_requires_one_stopped_match() {
        let id = "b".repeat(64);
        let row = |state| {
            serde_json::from_value(json!({
                "id":id,"names":[],"image":"fixture","state":state
            }))
            .unwrap()
        };
        assert!(observed_stopped(&[row("exited")], &id));
        assert!(!observed_stopped(&[row("running")], &id));
        assert!(!observed_stopped(&[row("exited"), row("exited")], &id));
        assert!(!observed_stopped(&[], &id));
    }
}
