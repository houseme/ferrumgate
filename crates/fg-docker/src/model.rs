//! Data models, configuration schema (`docker.json`), DTOs, and limits for WP-60.

use std::collections::HashMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Bounded operational limits and upstream defaults (WP-60 §3.4).
pub mod limits {
    use super::Duration;

    /// Default Docker Engine socket URI.
    pub const DEFAULT_HOST: &str = "unix:///var/run/docker.sock";
    /// Maximum file size allowed for online read/edit in a container (1 MiB).
    pub const MAX_EDIT_FILE_BYTES: usize = 1024 * 1024;
    /// Maximum compose YAML file size (1 MiB).
    pub const MAX_COMPOSE_FILE_BYTES: usize = 1024 * 1024;
    /// Maximum buffered output lines per background task.
    pub const MAX_TASK_OUTPUT_LINES: usize = 2_000;
    /// Maximum buffered output bytes per background task.
    pub const MAX_TASK_OUTPUT_BYTES: usize = 256 * 1024;
    /// Maximum retained finished tasks in history.
    pub const MAX_FINISHED_TASKS: usize = 64;
    /// Grace window after SIGINT before SIGKILL when cancelling compose tasks.
    pub const COMPOSE_CANCEL_GRACE: Duration = Duration::from_secs(30);
    /// Retry delay when Docker is unavailable for event subscription.
    pub const EVENTS_RETRY_INTERVAL: Duration = Duration::from_secs(30);
    /// Interval for collecting finished self-upgrade helper containers.
    pub const SELF_UPGRADE_COLLECT_INTERVAL: Duration = Duration::from_secs(5);
    /// Delay before self-upgrade helper starts stopping the old container.
    pub const SELF_UPGRADE_DELAY_SECS: u64 = 3;
    /// Maximum configured registry mirrors.
    pub const MAX_MIRRORS: usize = 16;
    /// Maximum configured registry login entries.
    pub const MAX_REGISTRIES: usize = 64;
    /// Maximum `tail` lines requested for container logs.
    pub const MAX_LOG_TAIL: usize = 5_000;
    /// Sentinel value used to mask secrets in read-only or masked responses.
    pub const MASKED_SECRET: &str = "********";
    /// Maximum compose project name length.
    pub const MAX_COMPOSE_PROJECT_NAME: usize = 63;
}

/// Persisted Docker module settings (`docker.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct Settings {
    pub enable: bool,
    pub host: String,
    pub mirrors: Vec<String>,
    pub registries: Vec<RegistryLogin>,
    /// Automatic image update check interval in hours (`0` disables auto-check).
    pub auto_check_hours: u32,
    /// Full local Engine container IDs whose start action is available to administrators.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub start_allowed_container_ids: Vec<String>,
    /// Full local Engine container IDs whose stop action is available to administrators.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub stop_allowed_container_ids: Vec<String>,
    /// Full local Engine container IDs whose restart action is available to administrators.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub restart_allowed_container_ids: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enable: true,
            host: limits::DEFAULT_HOST.to_owned(),
            mirrors: Vec::new(),
            registries: Vec::new(),
            auto_check_hours: 0,
            start_allowed_container_ids: Vec::new(),
            stop_allowed_container_ids: Vec::new(),
            restart_allowed_container_ids: Vec::new(),
        }
    }
}

/// Registry authentication entry for private pulls/pushes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct RegistryLogin {
    pub server: String,
    pub username: String,
    pub password: String,
}

// ---------------------------------------------------------------------------
// System / Summary DTOs
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DockerVersion {
    #[serde(default, alias = "Version")]
    pub version: String,
    #[serde(default, alias = "ApiVersion")]
    pub api_version: String,
    #[serde(default, alias = "Os")]
    pub os: String,
    #[serde(default, alias = "Arch")]
    pub arch: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemInfo {
    #[serde(default, alias = "ID")]
    pub id: String,
    #[serde(default, alias = "Name")]
    pub name: String,
    #[serde(default, alias = "ServerVersion")]
    pub server_version: String,
    #[serde(default, alias = "OperatingSystem")]
    pub operating_system: String,
    #[serde(default, alias = "Architecture")]
    pub architecture: String,
    #[serde(default, alias = "NCPU")]
    pub ncpu: u32,
    #[serde(default, alias = "MemTotal")]
    pub mem_total: u64,
    #[serde(default, alias = "Containers")]
    pub containers: u64,
    #[serde(default, alias = "ContainersRunning")]
    pub containers_running: u64,
    #[serde(default, alias = "ContainersPaused")]
    pub containers_paused: u64,
    #[serde(default, alias = "ContainersStopped")]
    pub containers_stopped: u64,
    #[serde(default, alias = "Images")]
    pub images: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskUsage {
    pub images_count: usize,
    pub images_size: u64,
    pub containers_count: usize,
    pub containers_size: u64,
    pub volumes_count: usize,
    pub volumes_size: u64,
    pub build_cache_size: u64,
    pub total_size: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct PruneRequest {
    pub containers: bool,
    pub images: bool,
    pub networks: bool,
    pub volumes: bool,
    pub build_cache: bool,
    pub all_unused_images: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PruneResult {
    pub containers_deleted: Vec<String>,
    pub images_deleted: Vec<String>,
    pub networks_deleted: Vec<String>,
    pub volumes_deleted: Vec<String>,
    pub space_reclaimed: u64,
}

/// Overview summary counts (unhealthy containers still count as running per WP-60 §3.3).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DockerSummary {
    pub connected: bool,
    pub error: Option<String>,
    pub total: usize,
    pub running: usize,
    pub stopped: usize,
    pub abnormal: usize,
    pub images: usize,
}

// ---------------------------------------------------------------------------
// Container DTOs
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContainerFilter {
    #[default]
    All,
    Running,
    Stopped,
    Abnormal,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortMapping {
    #[serde(default, alias = "IP")]
    pub ip: Option<String>,
    #[serde(default, alias = "PrivatePort")]
    pub private_port: u16,
    #[serde(default, alias = "PublicPort")]
    pub public_port: Option<u16>,
    #[serde(default, alias = "Type")]
    pub kind: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerSummary {
    #[serde(default, alias = "Id")]
    pub id: String,
    #[serde(default, alias = "Names")]
    pub names: Vec<String>,
    #[serde(default, alias = "Image")]
    pub image: String,
    #[serde(default, alias = "ImageID")]
    pub image_id: String,
    #[serde(default, alias = "Command")]
    pub command: String,
    #[serde(default, alias = "Created")]
    pub created: i64,
    #[serde(default, alias = "State")]
    pub state: String,
    #[serde(default, alias = "Status")]
    pub status: String,
    #[serde(default, alias = "Ports")]
    pub ports: Vec<PortMapping>,
    #[serde(default, alias = "Labels")]
    pub labels: HashMap<String, String>,
    #[serde(default)]
    pub is_self: bool,
}

impl ContainerSummary {
    /// Returns the primary container name without a leading `/`.
    pub fn primary_name(&self) -> &str {
        self.names
            .first()
            .map(|n| n.trim_start_matches('/'))
            .unwrap_or(&self.id)
    }

    /// True if container is running (including unhealthy-but-running).
    pub fn is_running(&self) -> bool {
        self.state.eq_ignore_ascii_case("running")
    }

    /// True if container is in an abnormal state: restarting, exited non-zero, or unhealthy.
    pub fn is_abnormal(&self) -> bool {
        if self.state.eq_ignore_ascii_case("restarting")
            || self.state.eq_ignore_ascii_case("dead")
            || self.status.to_ascii_lowercase().contains("(unhealthy)")
        {
            return true;
        }
        if self.state.eq_ignore_ascii_case("exited") {
            // Docker Status looks like "Exited (137) 2 minutes ago" or "Exited (0) ...".
            if let Some(rest) = self.status.strip_prefix("Exited (")
                && let Some((code_str, _)) = rest.split_once(')')
                && let Ok(code) = code_str.trim().parse::<i32>()
            {
                return code != 0;
            }
        }
        false
    }

    /// Matches a container filter.
    pub fn matches_filter(&self, filter: ContainerFilter) -> bool {
        match filter {
            ContainerFilter::All => true,
            ContainerFilter::Running => self.is_running(),
            ContainerFilter::Stopped => !self.is_running(),
            ContainerFilter::Abnormal => self.is_abnormal(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerHealth {
    #[serde(default, alias = "Status")]
    pub status: String,
    #[serde(default, alias = "FailingStreak")]
    pub failing_streak: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerState {
    #[serde(default, alias = "Status")]
    pub status: String,
    #[serde(default, alias = "Running")]
    pub running: bool,
    #[serde(default, alias = "Paused")]
    pub paused: bool,
    #[serde(default, alias = "Restarting")]
    pub restarting: bool,
    #[serde(default, alias = "OOMKilled")]
    pub oom_killed: bool,
    #[serde(default, alias = "Pid")]
    pub pid: i64,
    #[serde(default, alias = "ExitCode")]
    pub exit_code: i64,
    #[serde(default, alias = "StartedAt")]
    pub started_at: String,
    #[serde(default, alias = "FinishedAt")]
    pub finished_at: String,
    #[serde(default, alias = "Health")]
    pub health: Option<ContainerHealth>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerConfig {
    #[serde(default, alias = "Hostname")]
    pub hostname: String,
    #[serde(default, alias = "User")]
    pub user: String,
    #[serde(default, alias = "ExposedPorts")]
    pub exposed_ports: HashMap<String, serde_json::Value>,
    #[serde(default, alias = "Env")]
    pub env: Vec<String>,
    #[serde(default, alias = "Cmd")]
    pub cmd: Option<Vec<String>>,
    #[serde(default, alias = "Entrypoint")]
    pub entrypoint: Option<Vec<String>>,
    #[serde(default, alias = "Image")]
    pub image: String,
    #[serde(default, alias = "WorkingDir")]
    pub working_dir: String,
    #[serde(default, alias = "Labels")]
    pub labels: HashMap<String, String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestartPolicy {
    #[serde(default, alias = "Name")]
    pub name: String,
    #[serde(default, alias = "MaximumRetryCount")]
    pub maximum_retry_count: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortBinding {
    #[serde(default, alias = "HostIp")]
    pub host_ip: String,
    #[serde(default, alias = "HostPort")]
    pub host_port: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceMapping {
    #[serde(default, alias = "PathOnHost")]
    pub path_on_host: String,
    #[serde(default, alias = "PathInContainer")]
    pub path_in_container: String,
    #[serde(default, alias = "CgroupPermissions")]
    pub cgroup_permissions: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostConfig {
    #[serde(default, alias = "Binds")]
    pub binds: Option<Vec<String>>,
    #[serde(default, alias = "NetworkMode")]
    pub network_mode: String,
    #[serde(default, alias = "PortBindings")]
    pub port_bindings: HashMap<String, Vec<PortBinding>>,
    #[serde(default, alias = "RestartPolicy")]
    pub restart_policy: RestartPolicy,
    #[serde(default, alias = "Privileged")]
    pub privileged: bool,
    #[serde(default, alias = "CapAdd")]
    pub cap_add: Option<Vec<String>>,
    #[serde(default, alias = "CapDrop")]
    pub cap_drop: Option<Vec<String>>,
    #[serde(default, alias = "Devices")]
    pub devices: Option<Vec<DeviceMapping>>,
    #[serde(default, alias = "Memory")]
    pub memory: Option<i64>,
    #[serde(default, alias = "NanoCpus")]
    pub nano_cpus: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MountPoint {
    #[serde(default, alias = "Type")]
    pub kind: String,
    #[serde(default, alias = "Name")]
    pub name: Option<String>,
    #[serde(default, alias = "Source")]
    pub source: String,
    #[serde(default, alias = "Destination")]
    pub destination: String,
    #[serde(default, alias = "RW")]
    pub rw: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointSettings {
    #[serde(default, alias = "NetworkID")]
    pub network_id: String,
    #[serde(default, alias = "IPAddress")]
    pub ip_address: String,
    #[serde(default, alias = "Aliases")]
    pub aliases: Option<Vec<String>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkSettings {
    #[serde(default, alias = "Networks")]
    pub networks: HashMap<String, EndpointSettings>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerInspect {
    #[serde(default, alias = "Id")]
    pub id: String,
    #[serde(default, alias = "Name")]
    pub name: String,
    #[serde(default, alias = "Created")]
    pub created: String,
    #[serde(default, alias = "Path")]
    pub path: String,
    #[serde(default, alias = "Args")]
    pub args: Vec<String>,
    #[serde(default, alias = "Image")]
    pub image: String,
    #[serde(default, alias = "State")]
    pub state: ContainerState,
    #[serde(default, alias = "Config")]
    pub config: ContainerConfig,
    #[serde(default, alias = "HostConfig")]
    pub host_config: HostConfig,
    #[serde(default, alias = "Mounts")]
    pub mounts: Vec<MountPoint>,
    #[serde(default, alias = "NetworkSettings")]
    pub network_settings: NetworkSettings,
    #[serde(default)]
    pub is_self: bool,
}

/// High-level container create/edit request specification.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct ContainerSpec {
    pub name: String,
    pub image: String,
    pub hostname: String,
    pub user: String,
    pub working_dir: String,
    pub env: Vec<String>,
    pub cmd: Vec<String>,
    pub entrypoint: Vec<String>,
    pub ports: Vec<SpecPort>,
    pub mounts: Vec<SpecMount>,
    pub network: String,
    pub ipv4_address: String,
    pub aliases: Vec<String>,
    pub restart_policy: String,
    pub privileged: bool,
    pub cap_add: Vec<String>,
    pub cap_drop: Vec<String>,
    pub devices: Vec<DeviceMapping>,
    pub labels: HashMap<String, String>,
    pub start: bool,
    pub pull: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct SpecPort {
    pub host_ip: String,
    pub host_port: u16,
    pub container_port: u16,
    pub protocol: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct SpecMount {
    pub source: String,
    pub target: String,
    pub read_only: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct RenameRequest {
    pub name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct CommitRequest {
    pub repo: String,
    pub tag: String,
    pub comment: String,
    pub author: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerProcessList {
    #[serde(default, alias = "Titles")]
    pub titles: Vec<String>,
    #[serde(default, alias = "Processes")]
    pub processes: Vec<Vec<String>>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ContainerStats {
    pub cpu_percent: f64,
    pub mem_usage: u64,
    pub mem_limit: u64,
    pub mem_percent: f64,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
    pub blk_read_bytes: u64,
    pub blk_write_bytes: u64,
    pub pids: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct ExecSpec {
    pub cmd: Vec<String>,
    pub user: String,
    pub working_dir: String,
    pub tty: bool,
    pub cols: u16,
    pub rows: u16,
}

// ---------------------------------------------------------------------------
// Container File DTOs
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub mode: u32,
    pub mtime: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct FileWriteRequest {
    pub path: String,
    pub content: String,
    /// When true, `content` is base64-encoded binary.
    pub base64: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct FileMkdirRequest {
    pub path: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct FileRenameRequest {
    pub old_path: String,
    pub new_path: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct FileUploadItem {
    pub name: String,
    /// Base64-encoded file bytes.
    pub content_base64: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct FileUploadRequest {
    pub dir: String,
    pub files: Vec<FileUploadItem>,
}

// ---------------------------------------------------------------------------
// Image DTOs
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageSummary {
    #[serde(default, alias = "Id")]
    pub id: String,
    #[serde(default, alias = "RepoTags")]
    pub repo_tags: Option<Vec<String>>,
    #[serde(default, alias = "RepoDigests")]
    pub repo_digests: Option<Vec<String>>,
    #[serde(default, alias = "Created")]
    pub created: i64,
    #[serde(default, alias = "Size")]
    pub size: i64,
    #[serde(default, alias = "Containers")]
    pub containers: i64,
    #[serde(default)]
    pub dangling: bool,
}

impl ImageSummary {
    pub(crate) fn classify_dangling(&mut self) {
        self.dangling = self
            .repo_tags
            .as_deref()
            .unwrap_or_default()
            .iter()
            .all(|tag| tag == "<none>:<none>" || tag.trim().is_empty());
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageHistoryItem {
    #[serde(default, alias = "Id")]
    pub id: String,
    #[serde(default, alias = "Created")]
    pub created: i64,
    #[serde(default, alias = "CreatedBy")]
    pub created_by: String,
    #[serde(default, alias = "Size")]
    pub size: i64,
    #[serde(default, alias = "Comment")]
    pub comment: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageInspect {
    #[serde(default, alias = "Id")]
    pub id: String,
    #[serde(default, alias = "RepoTags")]
    pub repo_tags: Vec<String>,
    #[serde(default, alias = "RepoDigests")]
    pub repo_digests: Vec<String>,
    #[serde(default, alias = "Created")]
    pub created: String,
    #[serde(default, alias = "Size")]
    pub size: i64,
    #[serde(default, alias = "Architecture")]
    pub architecture: String,
    #[serde(default, alias = "Os")]
    pub os: String,
    #[serde(default, alias = "Config")]
    pub config: ContainerConfig,
    #[serde(default)]
    pub history: Vec<ImageHistoryItem>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct PullImageRequest {
    pub reference: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct PushImageRequest {
    pub reference: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct TagImageRequest {
    pub source: String,
    pub repo: String,
    pub tag: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct BuildImageRequest {
    pub tag: String,
    pub dockerfile: String,
    pub remote: String,
    pub build_args: HashMap<String, String>,
    pub no_cache: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageSearchItem {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub star_count: u64,
    #[serde(default)]
    pub is_official: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageUpdateStatus {
    pub image: String,
    pub local_digest: Option<String>,
    pub remote_digest: Option<String>,
    pub has_update: bool,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct BatchUpgradeRequest {
    pub container_ids: Vec<String>,
    pub force: bool,
}

// ---------------------------------------------------------------------------
// Network & Volume DTOs
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkSummary {
    #[serde(default, alias = "Id")]
    pub id: String,
    #[serde(default, alias = "Name")]
    pub name: String,
    #[serde(default, alias = "Driver")]
    pub driver: String,
    #[serde(default, alias = "Scope")]
    pub scope: String,
    #[serde(default, alias = "Internal")]
    pub internal: bool,
    #[serde(default, alias = "Containers")]
    pub containers: HashMap<String, serde_json::Value>,
    #[serde(default)]
    pub builtin: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct NetworkCreateRequest {
    pub name: String,
    pub driver: String,
    pub internal: bool,
    pub subnet: String,
    pub gateway: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct NetworkConnectRequest {
    pub container: String,
    pub ipv4_address: String,
    pub aliases: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct NetworkDisconnectRequest {
    pub container: String,
    pub force: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VolumeSummary {
    #[serde(default, alias = "Name")]
    pub name: String,
    #[serde(default, alias = "Driver")]
    pub driver: String,
    #[serde(default, alias = "Mountpoint")]
    pub mountpoint: String,
    #[serde(default, alias = "CreatedAt")]
    pub created_at: String,
    #[serde(default, alias = "Labels")]
    pub labels: Option<HashMap<String, String>>,
    #[serde(default)]
    pub in_use: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct VolumeCreateRequest {
    pub name: String,
    pub driver: String,
    pub labels: HashMap<String, String>,
}

// ---------------------------------------------------------------------------
// Compose DTOs
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ComposeStatus {
    Running,
    Partial,
    #[default]
    Stopped,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComposeService {
    pub name: String,
    pub container_id: String,
    pub container_name: String,
    pub image: String,
    pub state: String,
    pub status: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComposeProject {
    pub name: String,
    pub status: ComposeStatus,
    pub managed: bool,
    pub working_dir: Option<String>,
    pub config_file: Option<String>,
    pub is_self: bool,
    pub services: Vec<ComposeService>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct ComposeUpRequest {
    pub content: Option<String>,
    pub pull: bool,
    pub build: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct ComposeDownRequest {
    pub remove_volumes: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct ComposeFileRequest {
    pub content: String,
}

// ---------------------------------------------------------------------------
// Docker Engine Event DTOs
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerEvent {
    #[serde(default, rename = "Type")]
    pub kind: String,
    #[serde(default, rename = "Action")]
    pub action: String,
    #[serde(default, rename = "Actor")]
    pub actor: DockerActor,
    #[serde(default)]
    pub time: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerActor {
    #[serde(default, rename = "ID")]
    pub id: String,
    #[serde(default, rename = "Attributes")]
    pub attributes: HashMap<String, String>,
}
