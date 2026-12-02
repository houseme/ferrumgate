use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;

use super::{
    CONTAINER_LIST_NOT_FOUND, CONTAINERS_PATH, Container, ContainerDetails, ContainerRead,
    ContainerSnapshot, ContainerTarget, InventoryRead, Load, Selection, api, finish_inventory_read,
    matching_container_id,
};
use crate::api::Error;

pub(super) fn available(details: &ContainerDetails, id: &str) -> bool {
    id.len() == 64
        && matching_container_id(&details.id, id)
        && details.stop_available
        && details.state.status == "running"
}

#[derive(Clone, Copy)]
pub(super) struct Editor {
    pub(super) containers: RwSignal<Option<Vec<Container>>>,
    pub(super) read: RwSignal<InventoryRead>,
    pub(super) selected: RwSignal<Option<Selection>>,
    pub(super) busy: RwSignal<bool>,
    pub(super) notice: RwSignal<Option<&'static str>>,
}

impl Editor {
    pub(super) fn view(self, target: ContainerTarget, can_read: Memo<bool>) -> impl IntoView {
        let confirming = RwSignal::new(false);
        let prompt = format!("停止容器「{}」？", target.name);
        let id = target.id.clone();
        view! {
            <div class="perf-card-body">
                <button type="button" class="quiet"
                    hidden=move || confirming.get()
                    disabled=move || !can_read.get()
                    on:click=move |_| confirming.set(true)>"停止此容器"</button>
                <div hidden=move || !confirming.get()>
                    <p>{prompt} " ID " <code>{id}</code></p>
                    <button type="button" class="quiet"
                        on:click=move |_| confirming.set(false)>"取消"</button>
                    <button type="button" disabled=move || !can_read.get() || !confirming.get()
                        on:click=move |_| {
                            if confirming.get_untracked() {
                                self.stop(&target);
                            }
                        }>"确认停止容器"</button>
                </div>
            </div>
        }
    }

    fn stop(self, target: &ContainerTarget) {
        if self.busy.get_untracked()
            || self.read.get_untracked() != InventoryRead::Ready
            || !self.selected.with_untracked(|selected| {
                selected.as_ref().is_some_and(|selection| {
                    selection.target == *target
                        && matches!(&selection.snapshot,
                            Load::Ready(ContainerSnapshot::Details(details))
                                if available(details, &target.id))
                })
            })
        {
            return;
        }
        let Some(detail_path) = ContainerRead::Details.path(&target.id) else {
            return;
        };
        let id = target.id.clone();
        batch(|| {
            self.busy.set(true);
            self.read.set(InventoryRead::Pending);
            self.notice.set(Some("正在核对容器状态…"));
            self.selected.set(None);
        });
        spawn_local(async move {
            let current = api::get::<ContainerDetails>(&detail_path).await;
            if self.busy.try_get_untracked() != Some(true) {
                return;
            }
            let outcome = match current {
                Ok(details) if available(&details, &id) => {
                    let path = format!("api/docker/security/container-stop/{id}");
                    let _ = self.notice.try_set(Some("正在停止容器并重新读取清单…"));
                    Some(api::post_no_content(&path).await)
                }
                _ => None,
            };
            let latest = api::get::<Vec<Container>>(CONTAINERS_PATH).await;
            let message = match outcome {
                Some(Ok(()))
                    if latest
                        .as_ref()
                        .is_ok_and(|rows| observed_stopped(rows, &id)) =>
                {
                    "已核对容器停止。"
                }
                Some(Ok(())) => "服务已确认停止请求，请核对最新容器状态。",
                Some(Err(Error::Http(401 | 403))) => "当前会话无权停止此容器。",
                Some(Err(_)) => "无法确认停止结果，请核对最新容器状态。",
                None => "当前运行状态或停止权限已变化，请重新读取详情。",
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
        assert!(!available(&legacy, &id));
        payload["stopAvailable"] = json!(true);
        let running = serde_json::from_value(payload.clone()).unwrap();
        assert!(available(&running, &id));
        assert!(!available(&running, &id[..12]));
        assert!(!available(&running, &"b".repeat(64)));
        payload["state"]["status"] = json!("paused");
        let paused = serde_json::from_value(payload).unwrap();
        assert!(!available(&paused, &id));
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
