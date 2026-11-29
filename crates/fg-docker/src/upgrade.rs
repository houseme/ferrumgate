//! Image update checking (digest comparison + `Kind::DockerUpdate` dedup)
//! and one-click / batch container upgrades with automatic failure rollback (WP-60).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use fg_core::events::{Event, EventBus, Kind};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::client::{DockerClient, DockerError};
use crate::model::{ContainerSummary, ImageUpdateStatus, Settings};
use crate::self_protect::{
    SelfGuard, SelfUpgradeResult, run_self_upgrade_helper_steps, self_upgrade_container,
};
use crate::tasks::{CancelSemantics, TaskError, TaskId, TaskKind, TaskManager};
use crate::validate::find_registry_auth;

/// Tracks already-notified `(image_ref -> remote_digest)` pairs so `Kind::DockerUpdate`
/// is published at most once per newly discovered remote digest (WP-60 §3.4).
#[derive(Default)]
pub struct UpdateTracker {
    notified: Mutex<HashMap<String, String>>,
    latest: Mutex<HashMap<String, ImageUpdateStatus>>,
}

impl UpdateTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `digest` is new for `image` and records it as notified.
    pub fn record_notified(&self, image: &str, digest: &str) -> bool {
        let mut guard = self.notified.lock().expect("update tracker lock");
        if guard.get(image).map(String::as_str) == Some(digest) {
            return false;
        }
        guard.insert(image.to_owned(), digest.to_owned());
        true
    }

    /// Stores the latest check status (keeps previous status on transient error if `status.error.is_some()`).
    pub fn record_status(&self, status: ImageUpdateStatus) {
        let mut guard = self.latest.lock().expect("update tracker lock");
        if status.error.is_some() && guard.contains_key(&status.image) {
            // Keep existing successful status record on transient check failure.
            return;
        }
        guard.insert(status.image.clone(), status);
    }

    pub fn snapshot(&self) -> Vec<ImageUpdateStatus> {
        let guard = self.latest.lock().expect("update tracker lock");
        guard.values().cloned().collect()
    }
}

/// Checks whether a single image reference has a newer remote manifest digest than its local copy.
pub async fn check_image_update(
    client: &DockerClient,
    image_ref: &str,
    settings: &Settings,
) -> ImageUpdateStatus {
    let image_ref = image_ref.trim();
    let local_inspect = match client.inspect_image(image_ref).await {
        Ok(img) => img,
        Err(err) => {
            return ImageUpdateStatus {
                image: image_ref.to_owned(),
                local_digest: None,
                remote_digest: None,
                has_update: false,
                error: Some(err.to_string()),
            };
        }
    };

    let local_digests: Vec<String> = local_inspect
        .repo_digests
        .iter()
        .filter_map(|rd| rd.split_once('@').map(|(_, d)| d.to_owned()))
        .collect();
    let local_digest = local_digests.first().cloned();

    let auth = find_registry_auth(image_ref, &settings.registries);
    let remote_digest = match client.distribution_digest(image_ref, auth).await {
        Ok(d) => d,
        Err(err) => {
            return ImageUpdateStatus {
                image: image_ref.to_owned(),
                local_digest,
                remote_digest: None,
                has_update: false,
                error: Some(err.to_string()),
            };
        }
    };

    let has_update = !local_digests.iter().any(|d| d == &remote_digest);
    ImageUpdateStatus {
        image: image_ref.to_owned(),
        local_digest,
        remote_digest: Some(remote_digest),
        has_update,
        error: None,
    }
}

/// Checks all unique images used by containers and publishes `Kind::DockerUpdate`
/// on `event_bus` at most once per new remote digest.
pub async fn check_all_container_updates(
    client: &DockerClient,
    settings: &Settings,
    tracker: &UpdateTracker,
    event_bus: Option<&EventBus>,
) -> Result<Vec<ImageUpdateStatus>, DockerError> {
    let containers = client.list_containers(true).await?;
    let mut seen = std::collections::HashSet::new();
    let mut results = Vec::new();
    for c in containers {
        let image = c.image.trim().to_owned();
        if image.is_empty() || !seen.insert(image.clone()) {
            continue;
        }
        let status = check_image_update(client, &image, settings).await;
        if status.has_update
            && let Some(ref remote) = status.remote_digest
            && tracker.record_notified(&image, remote)
            && let Some(bus) = event_bus
        {
            let mut ev = Event::new(Kind::DockerUpdate, "docker");
            ev.args.push(("image", image.clone()));
            ev.args.push(("digest", remote.clone()));
            ev.fields.push(("image", image.clone()));
            ev.fields.push(("digest", remote.clone()));
            ev.dedup = Some(format!("docker.update:{image}:{remote}"));
            bus.publish(ev);
        }
        tracker.record_status(status.clone());
        results.push(status);
    }
    Ok(results)
}

/// Outcome of upgrading a single container.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpgradeResult {
    pub container_id: String,
    pub new_container_id: Option<String>,
    pub image: String,
    pub upgraded: bool,
    pub self_upgrade: Option<SelfUpgradeResult>,
    pub message: String,
}

/// Performs a one-click container upgrade:
/// - If targeting FerrumGate itself, launches the temporary self-upgrade helper container.
/// - Otherwise pulls the new image (with mirror fallback), renames old container, recreates
///   with preserved config, starts new container, and removes old. On create/start failure,
///   **automatically rolls back** by restoring & restarting the old container!
#[allow(clippy::too_many_arguments)]
pub async fn upgrade_container<F>(
    client: &DockerClient,
    self_guard: &SelfGuard,
    settings: &Settings,
    container_id: &str,
    target_image: Option<&str>,
    force: bool,
    cancel: CancellationToken,
    mut on_progress: F,
) -> Result<UpgradeResult, DockerError>
where
    F: FnMut(String),
{
    let containers = client.list_containers(true).await.unwrap_or_default();
    if self_guard.is_self_container(container_id, &containers) {
        let su = self_upgrade_container(
            client,
            self_guard,
            settings,
            target_image,
            force,
            cancel,
            on_progress,
        )
        .await?;
        let upgraded = su.status == "started";
        let msg = su.message.clone();
        let img = su.target_image.clone();
        return Ok(UpgradeResult {
            container_id: container_id.to_owned(),
            new_container_id: su.helper_container_id.clone(),
            image: img,
            upgraded,
            self_upgrade: Some(su),
            message: msg,
        });
    }

    let inspect = client.inspect_container(container_id).await?;
    let old_image_id = inspect.image.clone();
    let image_ref = target_image
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&inspect.config.image)
        .to_owned();

    on_progress(format!("拉取镜像 {image_ref}..."));
    client
        .pull_image_with_mirrors(
            &image_ref,
            &settings.registries,
            &settings.mirrors,
            cancel,
            &mut on_progress,
        )
        .await?;

    let new_img = client.inspect_image(&image_ref).await?;
    if !force && new_img.id == old_image_id {
        return Ok(UpgradeResult {
            container_id: inspect.id,
            new_container_id: None,
            image: image_ref,
            upgraded: false,
            self_upgrade: None,
            message: "容器镜像已是最新版本".into(),
        });
    }

    on_progress(format!(
        "重建容器 {}...",
        inspect.name.trim_start_matches('/')
    ));
    let new_id = run_self_upgrade_helper_steps(client, &inspect.id, &image_ref).await?;
    on_progress(format!("容器升级完成: {new_id}"));

    Ok(UpgradeResult {
        container_id: inspect.id,
        new_container_id: Some(new_id),
        image: image_ref,
        upgraded: true,
        self_upgrade: None,
        message: "容器升级成功".into(),
    })
}

/// Orders batch upgrade targets so that FerrumGate's own container is always upgraded **last** (WP-60 §3.3).
pub fn sort_batch_self_last(
    targets: &[String],
    self_guard: &SelfGuard,
    containers: &[ContainerSummary],
) -> Vec<String> {
    let mut others = Vec::with_capacity(targets.len());
    let mut self_targets = Vec::new();
    for t in targets {
        if self_guard.is_self_container(t, containers) {
            self_targets.push(t.clone());
        } else {
            others.push(t.clone());
        }
    }
    others.extend(self_targets);
    others
}

/// Spawns a batch container upgrade task using `CancelSemantics::AfterCurrent`:
/// finishes upgrading the current container cleanly before honoring cancellation.
pub fn spawn_batch_upgrade(
    tasks: &TaskManager,
    client: DockerClient,
    self_guard: Arc<SelfGuard>,
    settings: Settings,
    targets: Vec<String>,
    force: bool,
) -> TaskId {
    tasks.spawn(
        TaskKind::BatchUpgrade,
        format!("批量升级 {} 个容器", targets.len()),
        CancelSemantics::AfterCurrent,
        move |handle| {
            Box::pin(async move {
                let containers = client.list_containers(true).await.unwrap_or_default();
                let ordered = sort_batch_self_last(&targets, &self_guard, &containers);
                for target in ordered {
                    if handle.is_cancelled() {
                        handle.append_line("收到取消请求，已完成当前容器并停止批量升级");
                        return Err(TaskError::Cancelled);
                    }
                    handle.append_line(format!("开始升级容器: {target}"));
                    // Non-cancelled token per container so the in-flight container finishes cleanly!
                    let per_container_cancel = CancellationToken::new();
                    let h = handle.clone();
                    match upgrade_container(
                        &client,
                        &self_guard,
                        &settings,
                        &target,
                        None,
                        force,
                        per_container_cancel,
                        move |line| h.append_line(line),
                    )
                    .await
                    {
                        Ok(res) => handle.append_line(format!("{target}: {}", res.message)),
                        Err(err) => {
                            let msg = format!("容器 {target} 升级失败: {err}");
                            handle.append_line(&msg);
                            return Err(TaskError::Failed(msg));
                        }
                    }
                }
                Ok(())
            })
        },
    )
}
