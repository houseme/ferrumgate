//! Self-container & self-compose-project detection, destructive operation protection,
//! and self-upgrade helper orchestration (WP-60 §3.3).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::client::{DockerClient, DockerError};
use crate::model::{ContainerInspect, ContainerSummary, Settings, limits};

/// Identity of the container / Compose project running FerrumGate itself.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelfInfo {
    pub container_id: Option<String>,
    pub container_name: Option<String>,
    pub compose_project: Option<String>,
}

/// Destructive container operations blocked when targeting FerrumGate itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestructiveContainerOp {
    Stop,
    Kill,
    Pause,
    Remove,
    EditRebuild,
}

impl DestructiveContainerOp {
    pub fn label(self) -> &'static str {
        match self {
            Self::Stop => "停止",
            Self::Kill => "强制终止",
            Self::Pause => "暂停",
            Self::Remove => "删除",
            Self::EditRebuild => "编辑重建",
        }
    }
}

/// Destructive Compose operations blocked when targeting FerrumGate's own Compose project.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestructiveComposeOp {
    Down,
    Up,
    Delete,
    Stop,
    Pause,
}

impl DestructiveComposeOp {
    pub fn label(self) -> &'static str {
        match self {
            Self::Down => "down",
            Self::Up => "up",
            Self::Delete => "删除项目",
            Self::Stop => "停止",
            Self::Pause => "暂停",
        }
    }
}

/// Injectable detector so unit/integration tests can supply deterministic self-container IDs.
pub trait SelfDetector: Send + Sync {
    fn detect_container_id(&self) -> Option<String>;
}

/// Production detector reading `/proc/self/cgroup`, `/.dockerenv`, and `HOSTNAME`.
#[derive(Default)]
pub struct DefaultSelfDetector;

impl SelfDetector for DefaultSelfDetector {
    fn detect_container_id(&self) -> Option<String> {
        if let Ok(cgroup) = std::fs::read_to_string("/proc/self/cgroup")
            && let Some(id) = parse_container_id_from_cgroup(&cgroup)
        {
            return Some(id);
        }
        if let Ok(mountinfo) = std::fs::read_to_string("/proc/self/mountinfo")
            && let Some(id) = parse_container_id_from_cgroup(&mountinfo)
        {
            return Some(id);
        }
        if std::path::Path::new("/.dockerenv").exists()
            && let Ok(hostname) = std::env::var("HOSTNAME")
            && is_hex_container_id(hostname.trim())
        {
            return Some(hostname.trim().to_ascii_lowercase());
        }
        None
    }
}

/// Fixed detector for tests.
pub struct StaticSelfDetector {
    info: SelfInfo,
}

impl StaticSelfDetector {
    pub fn new(info: SelfInfo) -> Self {
        Self { info }
    }

    pub fn container_id(id: impl Into<String>) -> Self {
        Self {
            info: SelfInfo {
                container_id: Some(id.into()),
                container_name: None,
                compose_project: None,
            },
        }
    }

    pub fn info(&self) -> SelfInfo {
        self.info.clone()
    }
}

impl SelfDetector for StaticSelfDetector {
    fn detect_container_id(&self) -> Option<String> {
        self.info.container_id.clone()
    }
}

/// Parses a 64-character hex Docker container ID from `/proc/self/cgroup` or `/proc/self/mountinfo`.
pub fn parse_container_id_from_cgroup(content: &str) -> Option<String> {
    for line in content.lines() {
        for token in line.split(|c: char| matches!(c, '/' | ':' | ' ' | '\t' | ',' | ';')) {
            // Handle systemd scopes like `docker-<64hex>.scope` or `cri-containerd-<64hex>.scope`.
            let trimmed = token.strip_suffix(".scope").unwrap_or(token);
            let candidate = trimmed
                .strip_prefix("docker-")
                .or_else(|| trimmed.strip_prefix("cri-containerd-"))
                .or_else(|| trimmed.strip_prefix("libpod-"))
                .unwrap_or(trimmed);
            if candidate.len() == 64 && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(candidate.to_ascii_lowercase());
            }
        }
    }
    None
}

fn is_hex_container_id(s: &str) -> bool {
    (s.len() == 12 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Guards destructive operations against FerrumGate's own container and Compose project.
pub struct SelfGuard {
    info: RwLock<SelfInfo>,
    detector: Arc<dyn SelfDetector>,
    self_upgrade_in_progress: AtomicBool,
}

impl SelfGuard {
    pub fn new(detector: Arc<dyn SelfDetector>) -> Self {
        let initial_id = detector.detect_container_id();
        Self {
            info: RwLock::new(SelfInfo {
                container_id: initial_id,
                container_name: None,
                compose_project: None,
            }),
            detector,
            self_upgrade_in_progress: AtomicBool::new(false),
        }
    }

    pub fn with_info(info: SelfInfo) -> Self {
        let detector = Arc::new(StaticSelfDetector::new(info.clone()));
        Self {
            info: RwLock::new(info),
            detector,
            self_upgrade_in_progress: AtomicBool::new(false),
        }
    }

    pub fn info(&self) -> SelfInfo {
        self.info.read().expect("self info read lock").clone()
    }

    /// Queries the Docker daemon to enrich `SelfInfo` with full container ID, container name,
    /// and `com.docker.compose.project` label.
    pub async fn refresh_from_docker(&self, client: &DockerClient) {
        let current_id = {
            let guard = self.info.read().expect("self info read lock");
            guard
                .container_id
                .clone()
                .or_else(|| self.detector.detect_container_id())
        };
        let Some(id) = current_id else {
            return;
        };
        if let Ok(inspect) = client.inspect_container(&id).await {
            let mut guard = self.info.write().expect("self info write lock");
            guard.container_id = Some(inspect.id.clone());
            let clean_name = inspect.name.trim_start_matches('/').to_owned();
            if !clean_name.is_empty() {
                guard.container_name = Some(clean_name);
            }
            if let Some(proj) = inspect.config.labels.get("com.docker.compose.project")
                && !proj.trim().is_empty()
            {
                guard.compose_project = Some(proj.trim().to_owned());
            }
        }
    }

    /// Returns `true` if `target` (full ID, ID prefix, or container name) refers to self.
    pub fn is_self_container(&self, target: &str, containers: &[ContainerSummary]) -> bool {
        let target = target.trim().trim_start_matches('/');
        if target.is_empty() {
            return false;
        }
        let info = self.info();
        let Some(ref self_id) = info.container_id else {
            return false;
        };

        // Direct match against full ID or prefix (minimum 4 hex chars).
        if matches_id_or_prefix(self_id, target) {
            return true;
        }
        // Direct match against known self container name.
        if let Some(ref self_name) = info.container_name
            && self_name.trim_start_matches('/') == target
        {
            return true;
        }
        // Resolve via container list (handles name or short ID lookup).
        for c in containers {
            let c_is_self = matches_id_or_prefix(self_id, &c.id);
            if !c_is_self {
                continue;
            }
            if matches_id_or_prefix(&c.id, target) {
                return true;
            }
            if c.names.iter().any(|n| n.trim_start_matches('/') == target) {
                return true;
            }
        }
        false
    }

    /// Returns `true` if `project` is FerrumGate's own Compose project.
    pub fn is_self_compose_project(&self, project: &str) -> bool {
        let project = project.trim();
        let info = self.info();
        info.compose_project
            .as_deref()
            .is_some_and(|p| p == project)
    }

    /// Checks a destructive container operation, returning [`DockerError::Forbidden`] (403) if targeting self.
    pub fn check_container_op(
        &self,
        op: DestructiveContainerOp,
        target: &str,
        containers: &[ContainerSummary],
    ) -> Result<(), DockerError> {
        if self.is_self_container(target, containers) {
            return Err(DockerError::Forbidden(format!(
                "自身保护：禁止对 FerrumGate 所在容器执行{}操作",
                op.label()
            )));
        }
        Ok(())
    }

    /// Checks a destructive Compose operation, returning [`DockerError::Forbidden`] (403) if targeting self project.
    pub fn check_compose_op(
        &self,
        op: DestructiveComposeOp,
        project: &str,
    ) -> Result<(), DockerError> {
        if self.is_self_compose_project(project) {
            return Err(DockerError::Forbidden(format!(
                "自身保护：禁止对 FerrumGate 所在 Compose 项目 ({project}) 执行 {} 操作",
                op.label()
            )));
        }
        Ok(())
    }

    /// Acquires the self-upgrade single-flight guard; returns `None` if an upgrade is already running.
    pub fn try_acquire_self_upgrade(&self) -> Option<SelfUpgradeLease<'_>> {
        if self
            .self_upgrade_in_progress
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            Some(SelfUpgradeLease {
                flag: &self.self_upgrade_in_progress,
            })
        } else {
            None
        }
    }
}

pub struct SelfUpgradeLease<'a> {
    flag: &'a AtomicBool,
}

impl Drop for SelfUpgradeLease<'_> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

fn matches_id_or_prefix(full_id: &str, candidate: &str) -> bool {
    let a = full_id.trim().to_ascii_lowercase();
    let b = candidate.trim().to_ascii_lowercase();
    if a.is_empty() || b.is_empty() {
        return false;
    }
    if a == b {
        return true;
    }
    (b.len() >= 4 && a.starts_with(&b)) || (a.len() >= 4 && b.starts_with(&a))
}

/// Outcome of initiating a self-upgrade.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelfUpgradeResult {
    pub status: String,
    pub helper_container_id: Option<String>,
    pub helper_container_name: Option<String>,
    pub target_image: String,
    pub message: String,
}

/// Label key marking temporary self-upgrade helper containers.
pub const SELF_UPGRADE_LABEL: &str = "ferrumgate.self_upgrade";
pub const SELF_UPGRADE_TARGET_LABEL: &str = "ferrumgate.self_upgrade.target";

/// Initiates self-upgrade of FerrumGate's own container by pulling the new image and
/// launching a temporary helper container `<name>-upgrade-<ts>` built from the **current** image
/// with `docker.sock` mounted (WP-60 §3.3).
pub async fn self_upgrade_container<F>(
    client: &DockerClient,
    self_guard: &SelfGuard,
    settings: &Settings,
    target_image: Option<&str>,
    force: bool,
    cancel: CancellationToken,
    mut on_progress: F,
) -> Result<SelfUpgradeResult, DockerError>
where
    F: FnMut(String),
{
    let _lease = self_guard
        .try_acquire_self_upgrade()
        .ok_or_else(|| DockerError::Conflict("自升级正在进行中，请勿重复触发".into()))?;

    let info = self_guard.info();
    let self_id = info
        .container_id
        .ok_or_else(|| DockerError::BadRequest("未检测到当前进程运行在 Docker 容器中".into()))?;

    let inspect = client.inspect_container(&self_id).await?;
    let socket_mount = find_docker_socket_mount(&inspect).ok_or_else(|| {
        DockerError::BadRequest(
            "自升级需要当前容器挂载宿主机 Docker 套接字 (/var/run/docker.sock)".into(),
        )
    })?;

    let current_image_ref = inspect.config.image.clone();
    let pull_ref = target_image
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&current_image_ref)
        .to_owned();

    let old_image_id = inspect.image.clone();
    client
        .pull_image_with_mirrors(
            &pull_ref,
            &settings.registries,
            &settings.mirrors,
            cancel,
            &mut on_progress,
        )
        .await?;

    let new_image_info = client.inspect_image(&pull_ref).await?;
    if !force && new_image_info.id == old_image_id {
        return Ok(SelfUpgradeResult {
            status: "upToDate".into(),
            helper_container_id: None,
            helper_container_name: None,
            target_image: pull_ref,
            message: "当前镜像已是最新版本，无需升级".into(),
        });
    }

    let container_name = inspect.name.trim_start_matches('/');
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let helper_name = format!("{container_name}-upgrade-{ts}");

    // Helper uses the CURRENT image (by old_image_id or current_image_ref) so it is guaranteed
    // to support our self-upgrade entrypoint/args regardless of changes in the new image.
    let helper_image = if !old_image_id.is_empty() {
        old_image_id.clone()
    } else {
        current_image_ref.clone()
    };

    let helper_body = json!({
        "Image": helper_image,
        "Cmd": [
            "--self-upgrade-helper",
            "--target-id", &inspect.id,
            "--target-name", container_name,
            "--target-image", &pull_ref,
            "--delay-secs", limits::SELF_UPGRADE_DELAY_SECS.to_string(),
        ],
        "Env": [
            format!("DOCKER_HOST=unix://{}", socket_mount.destination),
            format!("FG_SELF_UPGRADE_TARGET={}", inspect.id),
            format!("FG_SELF_UPGRADE_IMAGE={pull_ref}"),
        ],
        "Labels": {
            SELF_UPGRADE_LABEL: "true",
            SELF_UPGRADE_TARGET_LABEL: container_name,
        },
        "HostConfig": {
            "Binds": [format!("{}:{}", socket_mount.source, socket_mount.destination)],
            "RestartPolicy": { "Name": "no" }
        }
    });

    on_progress(format!("创建自升级辅助容器: {helper_name}"));
    let helper_id = client
        .create_container(Some(&helper_name), &helper_body)
        .await?;
    if let Err(err) = client.start_container(&helper_id).await {
        let _ = client.remove_container(&helper_id, false, true).await;
        return Err(err);
    }

    Ok(SelfUpgradeResult {
        status: "started".into(),
        helper_container_id: Some(helper_id),
        helper_container_name: Some(helper_name),
        target_image: pull_ref,
        message: "已启动自升级辅助容器，服务即将重启".into(),
    })
}

/// Executes the helper container's rebuild & automatic rollback steps against `old_id`:
/// 1. Inspect old container full config
/// 2. Stop old container
/// 3. Rename old container to `<name>-old-<ts>`
/// 4. Create new container with original `<name>`, preserved config, and `new_image`
/// 5. Start new container
/// 6. On success: remove old backup container.
///    On create or start failure: remove failed new container (if created), rename old back
///    to `<name>`, and start old container so service recovers automatically!
pub async fn run_self_upgrade_helper_steps(
    client: &DockerClient,
    old_id: &str,
    new_image: &str,
) -> Result<String, DockerError> {
    let raw = client.inspect_container_raw(old_id).await?;
    let inspect: ContainerInspect = serde_json::from_value(raw.clone())
        .map_err(|e| DockerError::Protocol(format!("解析旧容器配置失败: {e}")))?;

    let orig_name = inspect.name.trim_start_matches('/').to_owned();
    let was_running = inspect.state.running;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let backup_name = format!("{orig_name}-old-{ts}");

    let create_body = build_recreate_body_from_inspect(&raw, new_image);

    if was_running {
        client.stop_container(old_id, Some(30)).await?;
    }
    if let Err(err) = client.rename_container(old_id, &backup_name).await {
        if was_running {
            let _ = client.start_container(old_id).await;
        }
        return Err(err);
    }

    let created = client
        .create_container(Some(&orig_name), &create_body)
        .await;
    let new_id = match created {
        Ok(id) => id,
        Err(create_err) => {
            // Roll back: restore original name and restart old container.
            let _ = client.rename_container(old_id, &orig_name).await;
            if was_running {
                let _ = client.start_container(old_id).await;
            }
            return Err(DockerError::Api {
                status: create_err.status_code().as_u16(),
                message: format!("创建新容器失败（已自动回滚并恢复旧容器）: {create_err}"),
            });
        }
    };

    if let Err(start_err) = client.start_container(&new_id).await {
        // Roll back: remove failed new container, rename old back, and restart old.
        let _ = client.remove_container(&new_id, false, true).await;
        let _ = client.rename_container(old_id, &orig_name).await;
        if was_running {
            let _ = client.start_container(old_id).await;
        }
        return Err(DockerError::Api {
            status: start_err.status_code().as_u16(),
            message: format!("启动新容器失败（已自动回滚并恢复旧容器）: {start_err}"),
        });
    }

    // Success: remove old backup container.
    let _ = client.remove_container(old_id, false, true).await;
    Ok(new_id)
}

/// Builds a `/containers/create` JSON payload preserving full `Config`, `HostConfig`,
/// and `NetworkingConfig` from a raw `/containers/{id}/json` inspect response, with `Image` replaced.
pub fn build_recreate_body_from_inspect(raw_inspect: &Value, new_image: &str) -> Value {
    let mut body = raw_inspect
        .get("Config")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if let Some(obj) = body.as_object_mut() {
        obj.insert("Image".into(), json!(new_image));
        if let Some(hc) = raw_inspect.get("HostConfig") {
            obj.insert("HostConfig".into(), hc.clone());
        }
        if let Some(nets) = raw_inspect.pointer("/NetworkSettings/Networks")
            && nets.is_object()
        {
            obj.insert(
                "NetworkingConfig".into(),
                json!({ "EndpointsConfig": nets }),
            );
        }
    }
    body
}

/// Collects logs from exited temporary self-upgrade helper containers and removes them
/// (called periodically every 5s per WP-60 §3.3).
pub async fn collect_self_upgrade_helpers(
    client: &DockerClient,
) -> Result<Vec<(String, String)>, DockerError> {
    let containers = client.list_containers(true).await?;
    let mut collected = Vec::new();
    for c in containers {
        if c.labels.get(SELF_UPGRADE_LABEL).map(String::as_str) != Some("true") {
            continue;
        }
        // Only collect helpers that have exited (not still running).
        if c.is_running() {
            continue;
        }
        let logs = client
            .container_logs_snapshot(&c.id, true, Some(500))
            .await
            .unwrap_or_default();
        let name = c.primary_name().to_owned();
        if client.remove_container(&c.id, false, true).await.is_ok() {
            collected.push((name, logs));
        }
    }
    Ok(collected)
}

struct SocketMount {
    source: String,
    destination: String,
}

fn find_docker_socket_mount(inspect: &ContainerInspect) -> Option<SocketMount> {
    for m in &inspect.mounts {
        if m.destination.ends_with("docker.sock") || m.source.ends_with("docker.sock") {
            return Some(SocketMount {
                source: m.source.clone(),
                destination: m.destination.clone(),
            });
        }
    }
    if let Some(binds) = &inspect.host_config.binds {
        for b in binds {
            let parts: Vec<&str> = b.split(':').collect();
            if parts.len() >= 2
                && (parts[0].ends_with("docker.sock") || parts[1].ends_with("docker.sock"))
            {
                return Some(SocketMount {
                    source: parts[0].to_owned(),
                    destination: parts[1].to_owned(),
                });
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_container_id_from_cgroup_variants() {
        let id = "a".repeat(64);
        assert_eq!(
            parse_container_id_from_cgroup(&format!("12:cpuset:/docker/{id}\n")),
            Some(id.clone())
        );
        assert_eq!(
            parse_container_id_from_cgroup(&format!("0::/system.slice/docker-{id}.scope\n")),
            Some(id.clone())
        );
        assert_eq!(
            parse_container_id_from_cgroup("0::/user.slice/user-1000.slice\n"),
            None
        );
    }

    #[test]
    fn self_protection_matches_full_id_prefix_name_and_compose() {
        let full_id = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
        let guard = SelfGuard::with_info(SelfInfo {
            container_id: Some(full_id.into()),
            container_name: Some("ferrumgate".into()),
            compose_project: Some("fg-stack".into()),
        });
        let containers = vec![ContainerSummary {
            id: full_id.into(),
            names: vec!["/ferrumgate".into()],
            ..ContainerSummary::default()
        }];

        for target in [full_id, "1234567890ab", "ferrumgate", "/ferrumgate"] {
            for op in [
                DestructiveContainerOp::Stop,
                DestructiveContainerOp::Kill,
                DestructiveContainerOp::Pause,
                DestructiveContainerOp::Remove,
                DestructiveContainerOp::EditRebuild,
            ] {
                let err = guard
                    .check_container_op(op, target, &containers)
                    .expect_err("self op must be rejected");
                assert_eq!(err.status_code(), hyper::StatusCode::FORBIDDEN);
            }
        }

        // Unrelated container is allowed.
        assert!(
            guard
                .check_container_op(DestructiveContainerOp::Stop, "nginx", &containers)
                .is_ok()
        );

        // Self compose project destructive ops rejected.
        for op in [
            DestructiveComposeOp::Down,
            DestructiveComposeOp::Up,
            DestructiveComposeOp::Delete,
            DestructiveComposeOp::Stop,
            DestructiveComposeOp::Pause,
        ] {
            let err = guard
                .check_compose_op(op, "fg-stack")
                .expect_err("self compose op must be rejected");
            assert_eq!(err.status_code(), hyper::StatusCode::FORBIDDEN);
        }
        assert!(
            guard
                .check_compose_op(DestructiveComposeOp::Down, "other-stack")
                .is_ok()
        );
    }
}
