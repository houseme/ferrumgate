//! Directory-mode Docker inventory backed by an explicitly configured local socket.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use anyhow::{Result, anyhow, ensure};
use axum::{
    Json,
    extract::{Path, Query},
    http::{Method, StatusCode},
};
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels};
use fg_config::{ConfigStore, Loaded};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize, de::IgnoredAny};
use serde_json::Value;
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};
use tokio::{
    sync::{Mutex, OwnedMutexGuard, Semaphore},
    time::{Instant, sleep, timeout},
};

use crate::{
    CONFIG_NAME,
    client::{DockerClient, DockerError, compute_container_stats},
    compose::{COMPOSE_PROJECT_LABEL, compose_status_from_counts},
    model::{
        ComposeStatus, ContainerFilter, ContainerStats, ContainerSummary, DockerVersion,
        ImageSummary, Settings, SystemInfo,
    },
    redact::redact_container_summary,
    self_protect::{DefaultSelfDetector, SelfGuard},
    validate::{validate_compose_project_name, validate_host},
};

const MAX_ACTIVE_REQUESTS: usize = 4;
const READ_DEADLINE: Duration = Duration::from_secs(3);
const COMPOSE_STATS_DEADLINE: Duration = Duration::from_secs(12);
const COMPOSE_STATS_INTERVAL: Duration = Duration::from_secs(1);
const COMPOSE_STATS_SAMPLES: usize = 3;
const STOP_GRACE_SECS: u64 = 5;
const STOP_DEADLINE: Duration = Duration::from_secs(7);
const MAX_RESTART_BODY_BYTES: u64 = 256;
const MAX_INFO_BYTES: usize = 256 * 1024;
const MAX_CONTAINER_BYTES: usize = 4 * 1024 * 1024;
const EVENT_WINDOW_SECONDS: i64 = 3_600;
const MAX_EVENT_BYTES: usize = 512 * 1024;
const MAX_ENGINE_EVENTS: usize = 256;
const MAX_VISIBLE_EVENTS: usize = 32;
const MAX_RESOURCE_LIST_BYTES: usize = 4 * 1024 * 1024;
const MAX_RESOURCE_LIST_ITEMS: usize = 1_000;
const MAX_COMPOSE_VOLUMES: usize = 128;
const MAX_COMPOSE_NETWORKS: usize = 128;
const MAX_TOPOLOGY_ATTACHMENTS: usize = 4_096;
const MAX_TOPOLOGY_LINKS: usize = 256;
const COMPOSE_VOLUME_LABEL: &str = "com.docker.compose.volume";
const COMPOSE_NETWORK_LABEL: &str = "com.docker.compose.network";
const MAX_ACTION_ALLOWED_IDS: usize = 64;

/// The request-driven Docker inventory does not run Docker workers.
#[derive(Clone)]
pub struct Inventory {
    client: DockerClient,
    requests: Arc<Semaphore>,
    start_allowed_ids: Arc<[String]>,
    stop_allowed_ids: Arc<[String]>,
    restart_allowed_ids: Arc<[String]>,
    action_locks: Arc<BTreeMap<String, Arc<Mutex<()>>>>,
    self_guard: Arc<SelfGuard>,
}

#[derive(Clone, Copy)]
enum ContainerAction {
    Start,
    Stop,
}

#[derive(Deserialize)]
struct ContainerIdentity {
    #[serde(rename = "Id")]
    id: String,
}

#[derive(Deserialize)]
struct EngineEvent {
    #[serde(rename = "Type")]
    kind: String,
    #[serde(rename = "Action")]
    action: String,
    #[serde(rename = "Actor")]
    actor: EngineEventActor,
    time: i64,
    #[serde(default, rename = "timeNano", alias = "timenano")]
    time_nano: i64,
}

#[derive(Deserialize)]
struct EngineEventActor {
    #[serde(rename = "ID")]
    id: String,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct ContainerEventHistory {
    container_id: String,
    #[schemars(length(max = "MAX_VISIBLE_EVENTS"))]
    events: Vec<ContainerEvent>,
}

#[derive(Serialize, JsonSchema)]
struct ContainerEvent {
    at: String,
    action: LifecycleAction,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum LifecycleAction {
    Create,
    Start,
    Stop,
    Restart,
    Die,
    Kill,
    Oom,
    Pause,
    Unpause,
    Destroy,
}

fn project_container_events(
    bytes: &[u8],
    id: &str,
    since: i64,
    until: i64,
) -> Result<Vec<ContainerEvent>, DockerError> {
    let mut accepted = Vec::new();
    // Engines may frame JSON records with newlines or an RFC 7464 record separator.
    let records = bytes.split(|byte| *byte == 0x1e).flat_map(|segment| {
        serde_json::Deserializer::from_slice(segment).into_iter::<EngineEvent>()
    });
    for (index, record) in records.enumerate() {
        if index >= MAX_ENGINE_EVENTS {
            return Err(DockerError::Protocol("Too many Docker events".into()));
        }
        let event = record.map_err(|_| DockerError::Protocol("Invalid Docker event".into()))?;
        if event.kind != "container"
            || event.actor.id != id
            || !(since..=until).contains(&event.time)
        {
            continue;
        }
        let action = match event.action.as_str() {
            "create" => LifecycleAction::Create,
            "start" => LifecycleAction::Start,
            "stop" => LifecycleAction::Stop,
            "restart" => LifecycleAction::Restart,
            "die" => LifecycleAction::Die,
            "kill" => LifecycleAction::Kill,
            "oom" => LifecycleAction::Oom,
            "pause" => LifecycleAction::Pause,
            "unpause" => LifecycleAction::Unpause,
            "destroy" => LifecycleAction::Destroy,
            _ => continue,
        };
        let timestamp = if event.time_nano == 0 {
            OffsetDateTime::from_unix_timestamp(event.time)
        } else {
            if event.time_nano.div_euclid(1_000_000_000) != event.time {
                continue;
            }
            OffsetDateTime::from_unix_timestamp_nanos(i128::from(event.time_nano))
        };
        if let Ok(timestamp) = timestamp {
            accepted.push((timestamp, action));
        }
    }
    accepted.sort_by_key(|&(timestamp, _)| timestamp);
    accepted
        .into_iter()
        .rev()
        .take(MAX_VISIBLE_EVENTS)
        .map(|(timestamp, action)| {
            let at = timestamp
                .format(&Rfc3339)
                .map_err(|_| DockerError::Protocol("Invalid Docker event timestamp".into()))?;
            Ok(ContainerEvent { at, action })
        })
        .collect()
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RestartRequest {
    /// The startedAt timestamp observed in the container detail.
    started_at: String,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct RestartReceipt {
    /// A later start observed on the same running container after the Engine acknowledged restart.
    started_at: Option<String>,
}

enum RestartResult {
    Missing,
    Stale,
    Applied,
}

#[derive(Serialize)]
struct EngineInfo {
    info: SystemInfo,
    version: DockerVersion,
}

#[derive(Deserialize)]
struct ContainerQuery {
    #[serde(default)]
    status: ContainerFilter,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ProcessTable {
    titles: [String; 3],
    #[serde(deserialize_with = "Option::deserialize")]
    processes: Option<Vec<[String; 3]>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ContainerProcess {
    pid: u32,
    parent_pid: u32,
    resident_bytes: u64,
}

impl ProcessTable {
    fn into_processes(self) -> Result<Vec<ContainerProcess>, DockerError> {
        let invalid = || DockerError::Protocol("Invalid Docker process table".into());
        if self.titles != ["PID", "PPID", "RSS"] {
            return Err(invalid());
        }
        let rows = self.processes.unwrap_or_default();
        if rows.len() > MAX_RESOURCE_LIST_ITEMS {
            return Err(DockerError::Protocol("Too many Docker processes".into()));
        }
        rows.into_iter()
            .map(|[pid, parent, rss]| {
                let pid = pid
                    .parse()
                    .ok()
                    .filter(|&pid| pid > 0)
                    .ok_or_else(invalid)?;
                let parent_pid = parent.parse().map_err(|_| invalid())?;
                let resident_bytes = rss
                    .parse::<u64>()
                    .ok()
                    .and_then(|kib| kib.checked_mul(1024))
                    .ok_or_else(invalid)?;
                Ok(ContainerProcess {
                    pid,
                    parent_pid,
                    resident_bytes,
                })
            })
            .collect()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ComposeContainer {
    state: String,
    labels: Option<ComposeLabels>,
}

#[derive(Deserialize)]
struct ComposeLabels {
    #[serde(rename = "com.docker.compose.project")]
    project: Option<String>,
    #[serde(rename = "com.docker.compose.service")]
    service: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ComposeReplicaInspection {
    id: String,
    state: InspectionState,
    restart_count: u64,
    config: Option<ComposeReplicaConfig>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ComposeReplicaConfig {
    labels: Option<ComposeLabels>,
}

#[derive(PartialEq, Eq)]
enum ComposeReplica {
    Missing,
    Inactive,
    Running {
        started_at: String,
        restart_count: u64,
    },
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct ComposeStatsSeries {
    container_id: String,
    #[schemars(length(min = COMPOSE_STATS_SAMPLES, max = COMPOSE_STATS_SAMPLES))]
    samples: Vec<ComposeStatsSample>,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct ComposeStatsSample {
    /// Time since sampling began, measured on the gateway's monotonic clock.
    elapsed_ms: u64,
    usage: ContainerStats,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ComposeServiceContainer {
    id: String,
    state: InspectionStatus,
    labels: Option<ComposeLabels>,
    #[serde(rename = "ImageID", alias = "ImageId")]
    image_id: Option<Value>,
    health: Option<Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InventoryComposeContainer {
    id: String,
    state: InspectionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    image_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    health: Option<HealthStatus>,
}

#[derive(Default, Serialize)]
struct InventoryComposeService {
    name: String,
    status: ComposeStatus,
    #[serde(flatten)]
    counts: ComposeCounts,
    containers: Vec<InventoryComposeContainer>,
}

#[derive(Default, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct ComposeCounts {
    container_count: usize,
    running_containers: usize,
}

impl ComposeCounts {
    fn add_container(&mut self, running: bool) {
        self.container_count += 1;
        self.running_containers += usize::from(running);
    }
}

#[derive(Default, Serialize)]
struct InventoryComposeProject {
    name: String,
    status: ComposeStatus,
    #[serde(flatten)]
    counts: ComposeCounts,
    services: BTreeMap<String, ComposeCounts>,
}

#[derive(Deserialize)]
struct VolumeList {
    #[serde(rename = "Volumes")]
    volumes: Option<Vec<InventoryVolume>>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all(deserialize = "PascalCase"))]
struct InventoryVolume {
    name: String,
    driver: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct EngineComposeVolumes {
    volumes: Option<Vec<EngineComposeVolume>>,
    warnings: Option<Vec<IgnoredAny>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct EngineComposeVolume {
    name: String,
    driver: String,
    labels: Option<ComposeVolumeLabels>,
}

#[derive(Deserialize)]
struct ComposeVolumeLabels {
    #[serde(rename = "com.docker.compose.project")]
    project: Option<String>,
    #[serde(rename = "com.docker.compose.volume")]
    volume: Option<String>,
}

#[derive(Serialize, JsonSchema)]
struct ComposeVolumeInventory {
    project: String,
    #[schemars(length(max = "MAX_COMPOSE_VOLUMES"))]
    volumes: Vec<ComposeVolume>,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct ComposeVolume {
    name: String,
    volume_key: String,
    driver: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all(deserialize = "PascalCase"))]
struct InventoryNetwork {
    name: String,
    driver: String,
    scope: String,
    internal: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct EngineComposeNetwork {
    id: Option<Value>,
    name: String,
    driver: String,
    scope: String,
    internal: bool,
    labels: Option<ComposeNetworkLabels>,
}

#[derive(Deserialize)]
struct ComposeNetworkLabels {
    #[serde(rename = "com.docker.compose.project")]
    project: Option<String>,
    #[serde(rename = "com.docker.compose.network")]
    network: Option<String>,
}

#[derive(Serialize, JsonSchema)]
struct ComposeNetworkInventory {
    project: String,
    #[schemars(length(max = "MAX_COMPOSE_NETWORKS"))]
    networks: Vec<ComposeNetwork>,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct ComposeNetwork {
    name: String,
    network_key: String,
    driver: Option<String>,
    scope: Option<ComposeNetworkScope>,
    internal: bool,
}

struct OwnedComposeNetwork {
    id: Option<String>,
    network: ComposeNetwork,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TopologyContainer {
    id: String,
    state: InspectionStatus,
    labels: Option<ComposeLabels>,
    network_settings: Option<TopologyNetworkSettings>,
}

#[derive(Deserialize)]
struct TopologyNetworkSettings {
    #[serde(rename = "Networks")]
    networks: Option<BTreeMap<String, Option<TopologyAttachment>>>,
}

#[derive(Deserialize)]
struct TopologyAttachment {
    #[serde(rename = "NetworkID")]
    network_id: Option<String>,
}

#[derive(Serialize, JsonSchema)]
struct ComposeTopology {
    project: String,
    #[schemars(length(max = MAX_COMPOSE_NETWORKS))]
    networks: Vec<TopologyNetwork>,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct TopologyNetwork {
    name: String,
    network_key: String,
    #[schemars(length(max = MAX_TOPOLOGY_LINKS))]
    services: Vec<TopologyService>,
}

#[derive(Serialize, JsonSchema)]
struct TopologyService {
    name: String,
    #[serde(flatten)]
    counts: ComposeCounts,
}

fn compose_containers_path(project: &str) -> String {
    let filters = serde_json::json!({ "label": [format!("{COMPOSE_PROJECT_LABEL}={project}")] });
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("all", "1")
        .append_pair("filters", &filters.to_string())
        .finish();
    format!("/containers/json?{query}")
}

fn project_topology(
    project: &str,
    networks: BTreeMap<String, OwnedComposeNetwork>,
    containers: Vec<TopologyContainer>,
) -> Result<ComposeTopology, DockerError> {
    if containers.len() > MAX_RESOURCE_LIST_ITEMS {
        return Err(DockerError::Protocol("Too many Compose containers".into()));
    }
    let mut network_ids = BTreeSet::new();
    for network in networks.values() {
        if !network.id.as_deref().is_some_and(|id| {
            (1..=255).contains(&id.len())
                && id.bytes().all(|byte| byte.is_ascii_graphic())
                && network_ids.insert(id)
        }) {
            return Err(DockerError::Protocol(
                "Invalid or duplicate Compose network identity".into(),
            ));
        }
    }
    let mut container_ids = BTreeSet::new();
    let mut counts = BTreeMap::<String, BTreeMap<String, ComposeCounts>>::new();
    let mut attachment_count = 0;
    let mut link_count = 0;
    for container in containers {
        let Some(labels) = container.labels else {
            continue;
        };
        if labels.project.as_deref() != Some(project) {
            continue;
        }
        let Some(service) = labels
            .service
            .filter(|name| valid_compose_resource_name(name))
        else {
            continue;
        };
        if container.id.len() != 64
            || !valid_container_id(&container.id)
            || !container_ids.insert(container.id.to_ascii_lowercase())
        {
            return Err(DockerError::Protocol(
                "Invalid or duplicate Compose container identity".into(),
            ));
        }
        let Some(attachments) = container
            .network_settings
            .and_then(|settings| settings.networks)
        else {
            continue;
        };
        attachment_count += attachments.len();
        if attachment_count > MAX_TOPOLOGY_ATTACHMENTS {
            return Err(DockerError::Protocol(
                "Too many Compose network attachments".into(),
            ));
        }
        for (name, attachment) in attachments {
            // A name can be reused between the two bounded Engine reads.
            // Require the matching network ID as well as the project labels.
            if !networks
                .get(&name)
                .and_then(|entry| entry.id.as_deref())
                .is_some_and(|id| {
                    attachment
                        .as_ref()
                        .and_then(|endpoint| endpoint.network_id.as_deref())
                        == Some(id)
                })
            {
                continue;
            }
            let service_counts = counts.entry(name).or_default();
            let count = service_counts.entry(service.clone()).or_insert_with(|| {
                link_count += 1;
                ComposeCounts::default()
            });
            if link_count > MAX_TOPOLOGY_LINKS {
                return Err(DockerError::Protocol(
                    "Too many Compose topology links".into(),
                ));
            }
            count.add_container(matches!(container.state, InspectionStatus::Running));
        }
    }
    Ok(ComposeTopology {
        project: project.to_owned(),
        networks: networks
            .into_iter()
            .map(|(name, entry)| {
                let services = counts
                    .remove(&name)
                    .into_iter()
                    .flatten()
                    .map(|(name, counts)| TopologyService { name, counts })
                    .collect();
                TopologyNetwork {
                    name,
                    network_key: entry.network.network_key,
                    services,
                }
            })
            .collect(),
    })
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
enum ComposeNetworkScope {
    Local,
    Swarm,
    Global,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all(deserialize = "PascalCase"))]
struct ImageHistoryEntry {
    created: i64,
    size: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all(deserialize = "PascalCase"))]
struct ImageDetails {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    os: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    architecture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    variant: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    created: Option<String>,
    size: u64,
}

#[derive(Deserialize)]
struct EngineImageDiskUsage {
    #[serde(default, rename = "LayersSize")]
    total_bytes: u64,
    #[serde(rename = "Images", deserialize_with = "Option::deserialize")]
    images: Option<Vec<IgnoredAny>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ImageDiskUsage {
    total_bytes: u64,
    image_count: usize,
}

// Deserialize only fields allowed in the management response. Engine details
// may include command lines, environment values and host filesystem paths.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ContainerDetails {
    #[serde(alias = "Id")]
    id: String,
    #[serde(default, alias = "Name", skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(
        default,
        alias = "Image",
        deserialize_with = "inspect_image_id",
        skip_serializing_if = "Option::is_none"
    )]
    image_id: Option<String>,
    #[serde(
        default,
        alias = "Created",
        deserialize_with = "inspect_timestamp",
        skip_serializing_if = "Option::is_none"
    )]
    created_at: Option<String>,
    #[serde(alias = "State")]
    state: InspectionState,
    #[serde(default, alias = "RestartCount")]
    restart_count: u64,
    #[serde(default, alias = "HostConfig")]
    resources: ResourceLimits,
    #[serde(skip_deserializing, skip_serializing_if = "std::ops::Not::not")]
    stop_available: bool,
    #[serde(skip_deserializing, skip_serializing_if = "std::ops::Not::not")]
    restart_available: bool,
}

fn inspect_image_id<'de, D: serde::Deserializer<'de>>(
    value: D,
) -> Result<Option<String>, D::Error> {
    Ok(Value::deserialize(value)?
        .as_str()
        .and_then(|id| parse_image_digest(id).ok())
        .map(|digest| format!("sha256:{}", digest.to_ascii_lowercase())))
}

fn inspect_timestamp<'de, D: serde::Deserializer<'de>>(
    value: D,
) -> Result<Option<String>, D::Error> {
    Ok(Value::deserialize(value)?
        .as_str()
        .and_then(parse_inspection_timestamp)
        .and_then(|value| value.format(&Rfc3339).ok()))
}

fn parse_inspection_timestamp(value: &str) -> Option<OffsetDateTime> {
    if value.len() > 35 {
        return None;
    }
    OffsetDateTime::parse(value, &Rfc3339)
        .ok()?
        .checked_to_offset(UtcOffset::UTC)
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct InspectionState {
    #[serde(alias = "Status")]
    status: InspectionStatus,
    #[serde(default, alias = "Running")]
    running: bool,
    #[serde(default, alias = "Paused")]
    paused: bool,
    #[serde(default, alias = "Restarting")]
    restarting: bool,
    #[serde(
        default,
        alias = "StartedAt",
        deserialize_with = "inspect_timestamp",
        skip_serializing_if = "Option::is_none"
    )]
    started_at: Option<String>,
    #[serde(default, alias = "OOMKilled")]
    oom_killed: bool,
    #[serde(default, alias = "ExitCode")]
    exit_code: i64,
    #[serde(default, alias = "Health", skip_serializing_if = "Option::is_none")]
    health: Option<InspectionHealth>,
}

impl InspectionState {
    fn is_running(&self) -> bool {
        matches!(self.status, InspectionStatus::Running)
            && self.running
            && !self.paused
            && !self.restarting
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum InspectionStatus {
    Created,
    Restarting,
    Running,
    Removing,
    Paused,
    Exited,
    Dead,
    #[serde(other)]
    Unknown,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct InspectionHealth {
    #[serde(alias = "Status")]
    status: HealthStatus,
    #[serde(default, alias = "FailingStreak")]
    failing_streak: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum HealthStatus {
    None,
    Starting,
    Healthy,
    Unhealthy,
    #[serde(other)]
    Unknown,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ResourceLimits {
    #[serde(default, alias = "Memory")]
    memory: Option<i64>,
    #[serde(default, alias = "NanoCpus")]
    nano_cpus: Option<i64>,
}

fn valid_container_id(id: &str) -> bool {
    (12..=64).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_container_name(name: &str) -> bool {
    let name = name.strip_prefix('/').unwrap_or(name);
    name.len() <= 255
        && name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn valid_compose_resource_name(name: &str) -> bool {
    !name.starts_with('/') && valid_container_name(name)
}

fn valid_compose_resource_key(key: &str) -> bool {
    (1..=255).contains(&key.len())
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn normalize_container_id(id: &str) -> Result<String, ApiError> {
    if !valid_container_id(id) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Docker container ID must be 12 to 64 hex digits",
        ));
    }
    Ok(id.to_ascii_lowercase())
}

fn parse_image_digest(id: &str) -> Result<&str, ApiError> {
    let digest = id.strip_prefix("sha256:").unwrap_or(id);
    if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Docker image ID must be a full SHA-256 digest",
        ));
    }
    Ok(digest)
}

impl Inventory {
    /// Prepares access when an enabled `docker.json` names a Unix socket.
    /// Startup does not connect to the Docker Engine.
    pub fn configured(store: &ConfigStore) -> Result<Option<Self>> {
        let Loaded::Found(settings) = store.load::<Settings>(CONFIG_NAME)? else {
            return Ok(None);
        };
        if !settings.enable {
            return Ok(None);
        }
        let host = settings.host.trim();
        ensure!(
            host.starts_with("unix://") && validate_host(host).is_ok(),
            "Docker inventory requires a valid absolute Unix socket in docker.json"
        );
        let client = DockerClient::from_host(host)
            .map_err(|_| anyhow!("Docker inventory cannot use Unix sockets on this platform"))?;
        let start_allowed_ids = action_ids(
            settings.start_allowed_container_ids,
            "startAllowedContainerIds",
        )?;
        let stop_allowed_ids = action_ids(
            settings.stop_allowed_container_ids,
            "stopAllowedContainerIds",
        )?;
        let restart_allowed_ids = action_ids(
            settings.restart_allowed_container_ids,
            "restartAllowedContainerIds",
        )?;
        let action_locks = start_allowed_ids
            .iter()
            .chain(stop_allowed_ids.iter())
            .chain(restart_allowed_ids.iter())
            .map(|id| (id.clone(), Arc::new(Mutex::new(()))))
            .collect();
        Ok(Some(Self {
            client,
            requests: Arc::new(Semaphore::new(MAX_ACTIVE_REQUESTS)),
            start_allowed_ids,
            stop_allowed_ids,
            restart_allowed_ids,
            action_locks: Arc::new(action_locks),
            self_guard: Arc::new(SelfGuard::new(Arc::new(DefaultSelfDetector))),
        }))
    }

    /// Registers Engine metadata and the explicitly enabled administrator actions.
    pub fn mount_admin(&self, router: ApiRouter) -> ApiRouter {
        let info = self.clone();
        let containers = self.clone();
        let detail = self.clone();
        let stats = self.clone();
        let processes = self.clone();
        let events = self.clone();
        let compose = self.clone();
        let compose_services = self.clone();
        let compose_stats = self.clone();
        let compose_volumes = self.clone();
        let compose_networks = self.clone();
        let compose_topology = self.clone();
        let images = self.clone();
        let image = self.clone();
        let image_history = self.clone();
        let image_disk_usage = self.clone();
        let volumes = self.clone();
        let networks = self.clone();
        let mut router = router
            .route(
                Method::GET,
                "/api/docker/info",
                "Read local Docker Engine information",
                move || async move { info.info().await.map(Json) },
            )
            .route(
                Method::GET,
                "/api/docker/containers",
                "List local Docker containers with redacted metadata",
                move |Query(query): Query<ContainerQuery>| async move {
                    containers.containers(query.status).await.map(Json)
                },
            )
            .route(
                Method::GET,
                "/api/docker/containers/{id}",
                "Read redacted Docker container status and resource limits",
                move |Path(id): Path<String>| async move { detail.container(&id).await.map(Json) },
            )
            .route(
                Method::GET,
                "/api/docker/containers/{id}/stats",
                "Read one Docker container resource usage snapshot",
                move |Path(id): Path<String>| async move { stats.stats(&id).await.map(Json) },
            )
            .route(
                Method::GET,
                "/api/docker/containers/{id}/processes",
                "Read bounded numeric Docker process metadata",
                move |Path(id): Path<String>| async move {
                    processes.processes(&id).await.map(Json)
                },
            )
            .modeled_route(
                Method::GET,
                "/api/docker/containers/{id}/events",
                "Read up to 32 local container lifecycle events from the last hour",
                RouteModels::default()
                    .response::<ContainerEventHistory>()
                    .error_response(StatusCode::BAD_REQUEST, "A full Docker container ID is required")
                    .error_response(StatusCode::NOT_FOUND, "Docker container not found")
                    .error_response(StatusCode::BAD_GATEWAY, "Docker inventory unavailable")
                    .error_response(StatusCode::SERVICE_UNAVAILABLE, "Docker inventory is busy")
                    .error_response(StatusCode::GATEWAY_TIMEOUT, "Docker inventory timed out"),
                move |Path(id): Path<String>| async move {
                    events.container_events(&id).await.map(Json)
                },
            )
            .route(
                Method::GET,
                "/api/docker/compose/projects",
                "List bounded Compose project and service counts from the local Engine",
                move || async move { compose.compose_projects().await.map(Json) },
            )
            .route(
                Method::GET,
                "/api/docker/compose/projects/{name}/services",
                "Read bounded service and container states for one local Compose project",
                move |Path(name): Path<String>| async move {
                    compose_services.compose_services(&name).await.map(Json)
                },
            )
            .modeled_route(
                Method::GET,
                "/api/docker/compose/projects/{name}/volumes",
                "List bounded volumes labeled for one local Compose project",
                RouteModels::default()
                    .response::<ComposeVolumeInventory>()
                    .error_response(StatusCode::BAD_REQUEST, "Invalid Compose project name")
                    .error_response(StatusCode::BAD_GATEWAY, "Docker inventory unavailable")
                    .error_response(StatusCode::SERVICE_UNAVAILABLE, "Docker inventory is busy")
                    .error_response(StatusCode::GATEWAY_TIMEOUT, "Docker inventory timed out"),
                move |Path(name): Path<String>| async move {
                    compose_volumes.compose_volumes(&name).await.map(Json)
                },
            )
            .modeled_route(
                Method::GET,
                "/api/docker/compose/projects/{name}/networks",
                "List bounded networks labeled for one local Compose project",
                RouteModels::default()
                    .response::<ComposeNetworkInventory>()
                    .error_response(StatusCode::BAD_REQUEST, "Invalid Compose project name")
                    .error_response(StatusCode::BAD_GATEWAY, "Docker inventory unavailable")
                    .error_response(StatusCode::SERVICE_UNAVAILABLE, "Docker inventory is busy")
                    .error_response(StatusCode::GATEWAY_TIMEOUT, "Docker inventory timed out"),
                move |Path(name): Path<String>| async move {
                    compose_networks.compose_networks(&name).await.map(Json)
                },
            )
            .modeled_route(
                Method::GET,
                "/api/docker/compose/projects/{name}/topology",
                "Summarize observed Compose service attachments to project-owned networks",
                RouteModels::default()
                    .response::<ComposeTopology>()
                    .error_response(StatusCode::BAD_REQUEST, "Invalid Compose project name")
                    .error_response(StatusCode::BAD_GATEWAY, "Docker inventory unavailable")
                    .error_response(StatusCode::SERVICE_UNAVAILABLE, "Docker inventory is busy")
                    .error_response(StatusCode::GATEWAY_TIMEOUT, "Docker inventory timed out"),
                move |Path(name): Path<String>| async move {
                    compose_topology.compose_topology(&name).await.map(Json)
                },
            )
            .modeled_route(
                Method::GET,
                "/api/docker/compose/projects/{name}/services/{service}/containers/{id}/stats",
                "Sample a running Compose replica three times within 12 seconds",
                RouteModels::default()
                    .response::<ComposeStatsSeries>()
                    .error_response(StatusCode::BAD_REQUEST, "Invalid Compose name, service or container ID")
                    .error_response(StatusCode::NOT_FOUND, "Compose replica not found")
                    .error_response(StatusCode::CONFLICT, "Compose replica is inactive or changed while sampling")
                    .error_response(StatusCode::BAD_GATEWAY, "Docker inventory unavailable")
                    .error_response(StatusCode::SERVICE_UNAVAILABLE, "Docker inventory is busy")
                    .error_response(StatusCode::GATEWAY_TIMEOUT, "Docker inventory timed out"),
                move |Path((name, service, id)): Path<(String, String, String)>| async move {
                    compose_stats.compose_stats(&name, &service, &id).await.map(Json)
                },
            )
            .route(
                Method::GET,
                "/api/docker/images",
                "List bounded Docker image summaries from the local Engine",
                move || async move { images.images().await.map(Json) },
            )
            .route(
                Method::GET,
                "/api/docker/images/{id}",
                "Read redacted platform, creation time and size metadata for a local Docker image",
                move |Path(id): Path<String>| async move { image.image(&id).await.map(Json) },
            )
            .route(
                Method::GET,
                "/api/docker/images/{id}/history",
                "Read creation times and sizes from local Docker image history",
                move |Path(id): Path<String>| async move {
                    image_history.image_history(&id).await.map(Json)
                },
            )
            .route(
                Method::GET,
                "/api/docker/disk-usage/images",
                "Read aggregate disk usage for local Docker images",
                move || async move { image_disk_usage.image_disk_usage().await.map(Json) },
            )
            .route(
                Method::GET,
                "/api/docker/volumes",
                "List bounded Docker volume names and drivers from the local Engine",
                move || async move { volumes.volumes().await.map(Json) },
            )
            .route(
                Method::GET,
                "/api/docker/networks",
                "List bounded Docker network summaries from the local Engine",
                move || async move { networks.networks().await.map(Json) },
            );
        for (allowed_ids, action, route, description) in [
            (
                &self.start_allowed_ids,
                ContainerAction::Start,
                "/api/docker/security/container-start/{id}",
                "Start one explicitly allowed local Docker container",
            ),
            (
                &self.stop_allowed_ids,
                ContainerAction::Stop,
                "/api/docker/security/container-stop/{id}",
                "Stop one explicitly allowed local Docker container",
            ),
        ] {
            if allowed_ids.is_empty() {
                continue;
            }
            let inventory = self.clone();
            let forbidden = match action {
                ContainerAction::Start => "Container start is not allowed",
                ContainerAction::Stop => "Container stop is not allowed",
            };
            router = router.modeled_route(
                Method::POST,
                route,
                description,
                RouteModels::default()
                    .response_status(StatusCode::NO_CONTENT)
                    .error_response(StatusCode::BAD_REQUEST, "A full container ID is required")
                    .error_response(StatusCode::FORBIDDEN, forbidden)
                    .error_response(StatusCode::NOT_FOUND, "Container not found")
                    .error_response(StatusCode::CONFLICT, "Container action already in progress")
                    .error_response(StatusCode::BAD_GATEWAY, "Docker Engine request failed")
                    .error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Docker Engine request limit reached",
                    )
                    .error_response(
                        StatusCode::GATEWAY_TIMEOUT,
                        "Docker Engine request timed out",
                    ),
                move |Path(id): Path<String>| async move {
                    inventory.container_action(action, &id).await
                },
            );
        }
        if !self.restart_allowed_ids.is_empty() {
            let inventory = self.clone();
            router = router.modeled_upload_route(
                Method::POST,
                "/api/docker/security/container-restart/{id}",
                "Restart an explicitly allowed running Docker container at its observed start time",
                MAX_RESTART_BODY_BYTES,
                RouteModels::default()
                    .request::<RestartRequest>()
                    .response::<RestartReceipt>()
                    .error_response(
                        StatusCode::BAD_REQUEST,
                        "A full ID and valid start time are required",
                    )
                    .error_response(StatusCode::FORBIDDEN, "Container restart is not allowed")
                    .error_response(StatusCode::NOT_FOUND, "Container not found")
                    .error_response(
                        StatusCode::CONFLICT,
                        "Container changed or another action is in progress",
                    )
                    .error_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "Restart JSON exceeds 256 bytes",
                    )
                    .error_response(StatusCode::BAD_GATEWAY, "Docker Engine request failed")
                    .error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Docker Engine request limit reached",
                    )
                    .error_response(
                        StatusCode::GATEWAY_TIMEOUT,
                        "Docker Engine request timed out",
                    ),
                move |Path(id): Path<String>, ApiJson(input): ApiJson<RestartRequest>| async move {
                    inventory.restart_container(&id, input).await.map(Json)
                },
            );
        }
        router
    }

    async fn container_action(
        &self,
        action: ContainerAction,
        id: &str,
    ) -> Result<StatusCode, ApiError> {
        let id = full_action_id(id)?;
        let (allowed, forbidden, deadline) = match action {
            ContainerAction::Start => (
                self.start_allowed_ids.binary_search(&id).is_ok(),
                "Docker container start is not allowed",
                READ_DEADLINE,
            ),
            ContainerAction::Stop => (
                self.stop_allowed(&id),
                "Docker container stop is not allowed",
                STOP_DEADLINE,
            ),
        };
        if !allowed {
            return Err(ApiError::new(StatusCode::FORBIDDEN, forbidden));
        }
        let action_lock = self.lock_action(&id)?;
        let inventory = self.clone();
        let applied = run_action(action_lock, async move {
            inventory
                .engine_request(deadline, async {
                    // The Engine accepts IDs and names on the same path.
                    let path = format!("/containers/{id}/json");
                    let container: ContainerIdentity = match inventory
                        .client
                        .inventory_json(&path, MAX_CONTAINER_BYTES)
                        .await
                    {
                        Ok(container) => container,
                        Err(DockerError::Api { status: 404, .. }) => return Ok(false),
                        Err(error) => return Err(error),
                    };
                    if container.id != id {
                        return Err(DockerError::Protocol(
                            "Invalid Docker container identity".into(),
                        ));
                    }
                    let path = match action {
                        ContainerAction::Start => format!("/containers/{id}/start"),
                        ContainerAction::Stop => {
                            format!("/containers/{id}/stop?t={STOP_GRACE_SECS}")
                        }
                    };
                    match inventory.client.inventory_post_status(&path).await? {
                        StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED => Ok(true),
                        StatusCode::NOT_FOUND => Ok(false),
                        status => Err(DockerError::Api {
                            status: status.as_u16(),
                            message: String::new(),
                        }),
                    }
                })
                .await
        })
        .await?;
        if applied {
            Ok(StatusCode::NO_CONTENT)
        } else {
            Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "Docker container not found",
            ))
        }
    }

    fn stop_allowed(&self, id: &str) -> bool {
        self.disruptive_action_allowed(&self.stop_allowed_ids, id)
    }

    fn disruptive_action_allowed(&self, allowed_ids: &[String], id: &str) -> bool {
        allowed_ids
            .binary_search_by(|entry| entry.as_str().cmp(id))
            .is_ok()
            && !self.self_guard.is_self_container(id, &[])
    }

    fn lock_action(&self, id: &str) -> Result<OwnedMutexGuard<()>, ApiError> {
        let lock = self.action_locks.get(id).ok_or_else(|| {
            ApiError::new(
                StatusCode::FORBIDDEN,
                "Docker container action is not allowed",
            )
        })?;
        lock.clone().try_lock_owned().map_err(|_| {
            ApiError::new(
                StatusCode::CONFLICT,
                "Docker container action already in progress",
            )
        })
    }

    async fn restart_container(
        &self,
        id: &str,
        input: RestartRequest,
    ) -> Result<RestartReceipt, ApiError> {
        let id = full_action_id(id)?;
        if !self.disruptive_action_allowed(&self.restart_allowed_ids, &id) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "Docker container restart is not allowed",
            ));
        }
        let expected = parse_inspection_timestamp(&input.started_at).ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "Invalid Docker container start time",
            )
        })?;
        let action_lock = self.lock_action(&id)?;
        let inventory = self.clone();
        run_action(action_lock, async move {
            let result = inventory
                .engine_request(STOP_DEADLINE, async {
                    let Some(detail) = inventory.inspect_container(&id).await? else {
                        return Ok(RestartResult::Missing);
                    };
                    if !detail.state.is_running()
                        || detail
                            .state
                            .started_at
                            .as_deref()
                            .and_then(parse_inspection_timestamp)
                            != Some(expected)
                    {
                        return Ok(RestartResult::Stale);
                    }
                    let path = format!("/containers/{id}/restart?t={STOP_GRACE_SECS}");
                    match inventory.client.inventory_post_status(&path).await? {
                        StatusCode::NO_CONTENT => Ok(RestartResult::Applied),
                        StatusCode::NOT_FOUND => Ok(RestartResult::Missing),
                        status => Err(DockerError::Api {
                            status: status.as_u16(),
                            message: String::new(),
                        }),
                    }
                })
                .await?;
            match result {
                RestartResult::Missing => Err(ApiError::new(
                    StatusCode::NOT_FOUND,
                    "Docker container not found",
                )),
                RestartResult::Stale => Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "Docker container start or running state changed",
                )),
                RestartResult::Applied => {
                    // The restart has been accepted even if the subsequent inspect fails.
                    let started_at = inventory
                        .read(inventory.inspect_container(&id))
                        .await
                        .ok()
                        .flatten()
                        .filter(|detail| detail.state.is_running())
                        .and_then(|detail| detail.state.started_at)
                        .filter(|value| {
                            parse_inspection_timestamp(value)
                                .is_some_and(|started| started > expected)
                        });
                    Ok(RestartReceipt { started_at })
                }
            }
        })
        .await
    }

    async fn info(&self) -> Result<EngineInfo, ApiError> {
        self.read(async {
            let mut info: SystemInfo = self.client.inventory_json("/info", MAX_INFO_BYTES).await?;
            let version = self
                .client
                .inventory_json("/version", MAX_INFO_BYTES)
                .await?;
            info.id.clear();
            info.name.clear();
            Ok(EngineInfo { info, version })
        })
        .await
    }

    async fn containers(&self, status: ContainerFilter) -> Result<Vec<ContainerSummary>, ApiError> {
        self.read(async {
            let mut entries: Vec<ContainerSummary> = self
                .client
                .inventory_json("/containers/json?all=1", MAX_CONTAINER_BYTES)
                .await?;
            entries.retain(|entry| entry.matches_filter(status));
            for entry in &mut entries {
                redact_container_summary(entry);
                entry.labels.clear();
                entry.is_self = false;
            }
            Ok(entries)
        })
        .await
    }

    async fn container(&self, id: &str) -> Result<ContainerDetails, ApiError> {
        let id = normalize_container_id(id)?;
        let detail = self.read(self.inspect_container(&id)).await?;
        detail.ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "Docker container not found"))
    }

    async fn inspect_container(&self, id: &str) -> Result<Option<ContainerDetails>, DockerError> {
        let path = format!("/containers/{id}/json");
        let mut detail: ContainerDetails =
            match self.client.inventory_json(&path, MAX_CONTAINER_BYTES).await {
                Ok(detail) => detail,
                Err(DockerError::Api { status: 404, .. }) => return Ok(None),
                Err(error) => return Err(error),
            };
        if detail.id.len() != 64 || !valid_container_id(&detail.id) || !detail.id.starts_with(id) {
            return Err(DockerError::Protocol(
                "Invalid Docker container identity".into(),
            ));
        }
        detail.name = detail.name.filter(|name| valid_container_name(name));
        detail.stop_available = detail.state.is_running() && self.stop_allowed(&detail.id);
        detail.restart_available = detail.state.is_running()
            && detail.state.started_at.is_some()
            && self.disruptive_action_allowed(&self.restart_allowed_ids, &detail.id);
        Ok(Some(detail))
    }

    async fn stats(&self, id: &str) -> Result<ContainerStats, ApiError> {
        let id = normalize_container_id(id)?;
        self.read(self.read_stats(&id))
            .await?
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "Docker container not found"))
    }

    async fn container_events(&self, id: &str) -> Result<ContainerEventHistory, ApiError> {
        let id = full_action_id(id)?;
        let events = self
            .read(async {
                let identity: ContainerIdentity = match self
                    .client
                    .inventory_json(&format!("/containers/{id}/json"), MAX_CONTAINER_BYTES)
                    .await
                {
                    Ok(identity) => identity,
                    Err(DockerError::Api { status: 404, .. }) => return Ok(None),
                    Err(error) => return Err(error),
                };
                if identity.id != id {
                    return Err(DockerError::Protocol(
                        "Invalid Docker container identity".into(),
                    ));
                }

                let until = OffsetDateTime::now_utc().unix_timestamp();
                let since = until.saturating_sub(EVENT_WINDOW_SECONDS);
                let filters = serde_json::json!({"type": ["container"], "container": [id]});
                let query = url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("since", &since.to_string())
                    .append_pair("until", &until.to_string())
                    .append_pair("filters", &filters.to_string())
                    .finish();
                let bytes = self
                    .client
                    .inventory_bytes(&format!("/events?{query}"), MAX_EVENT_BYTES)
                    .await?;
                project_container_events(&bytes, &id, since, until).map(Some)
            })
            .await?
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "Docker container not found"))?;
        Ok(ContainerEventHistory {
            container_id: id,
            events,
        })
    }

    async fn read_stats(&self, id: &str) -> Result<Option<ContainerStats>, DockerError> {
        // The non-streaming response retains the previous CPU sample.
        let path = format!("/containers/{id}/stats?stream=false");
        let raw: Value = match self.client.inventory_json(&path, MAX_CONTAINER_BYTES).await {
            Ok(raw) => raw,
            Err(DockerError::Api { status: 404, .. }) => return Ok(None),
            Err(error) => return Err(error),
        };
        // Older daemons may omit the identity. A supplied identity must match.
        let mismatched_id = raw
            .get("id")
            .filter(|value| !value.is_null())
            .is_some_and(|value| {
                !value.as_str().is_some_and(|value| {
                    value.len() == 64 && valid_container_id(value) && value.starts_with(id)
                })
            });
        if !raw.is_object() || mismatched_id {
            return Err(DockerError::Protocol(
                "Invalid Docker statistics response".into(),
            ));
        }
        Ok(Some(compute_container_stats(&raw)))
    }

    async fn compose_replica(
        &self,
        project: &str,
        service: &str,
        id: &str,
    ) -> Result<ComposeReplica, DockerError> {
        let path = format!("/containers/{id}/json");
        let replica: ComposeReplicaInspection =
            match self.client.inventory_json(&path, MAX_CONTAINER_BYTES).await {
                Ok(replica) => replica,
                Err(DockerError::Api { status: 404, .. }) => return Ok(ComposeReplica::Missing),
                Err(error) => return Err(error),
            };
        if replica.id != id {
            return Err(DockerError::Protocol(
                "Invalid Docker container identity".into(),
            ));
        }
        if !replica
            .config
            .and_then(|config| config.labels)
            .is_some_and(|labels| {
                labels.project.as_deref() == Some(project)
                    && labels.service.as_deref() == Some(service)
            })
        {
            return Ok(ComposeReplica::Missing);
        }
        if replica.state.is_running()
            && let Some(started_at) = replica.state.started_at
        {
            Ok(ComposeReplica::Running {
                started_at,
                restart_count: replica.restart_count,
            })
        } else {
            Ok(ComposeReplica::Inactive)
        }
    }

    async fn compose_stats(
        &self,
        project: &str,
        service: &str,
        id: &str,
    ) -> Result<ComposeStatsSeries, ApiError> {
        validate_compose_project_name(project)
            .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "Invalid Compose project name"))?;
        if !valid_compose_resource_name(service) {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "Invalid Compose service name",
            ));
        }
        let id = full_action_id(id)?;
        let changed = || {
            ApiError::new(
                StatusCode::CONFLICT,
                "Compose replica is inactive or changed while sampling",
            )
        };
        // All reads, the interval and the final identity check share one permit
        // and deadline. No task outlives the request if the client leaves.
        self.engine_request(COMPOSE_STATS_DEADLINE, async {
            let before = self.compose_replica(project, service, &id).await?;
            match before {
                ComposeReplica::Missing => {
                    return Ok(Err(ApiError::new(
                        StatusCode::NOT_FOUND,
                        "Compose replica not found",
                    )));
                }
                ComposeReplica::Inactive => return Ok(Err(changed())),
                ComposeReplica::Running { .. } => {}
            }
            let mut samples = Vec::with_capacity(COMPOSE_STATS_SAMPLES);
            let started = Instant::now();
            for index in 0..COMPOSE_STATS_SAMPLES {
                if index != 0 {
                    sleep(COMPOSE_STATS_INTERVAL).await;
                }
                let Some(usage) = self.read_stats(&id).await? else {
                    return Ok(Err(changed()));
                };
                let elapsed = started.elapsed();
                samples.push(ComposeStatsSample {
                    elapsed_ms: elapsed.as_secs() * 1_000 + u64::from(elapsed.subsec_millis()),
                    usage,
                });
            }
            if self.compose_replica(project, service, &id).await? != before {
                return Ok(Err(changed()));
            }
            Ok(Ok(ComposeStatsSeries {
                container_id: id,
                samples,
            }))
        })
        .await?
    }

    async fn processes(&self, id: &str) -> Result<Vec<ContainerProcess>, ApiError> {
        let id = normalize_container_id(id)?;
        // Use the Engine's process table without fetching commands, usernames
        // or caller-supplied ps options.
        let path = format!("/containers/{id}/top?ps_args=-o%20pid,ppid,rss");
        self.read(async {
            let table: ProcessTable = match self.client.inventory_json(&path, MAX_INFO_BYTES).await
            {
                Ok(table) => table,
                Err(DockerError::Api { status: 404, .. }) => return Ok(None),
                Err(error) => return Err(error),
            };
            Ok(Some(table.into_processes()?))
        })
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "Docker container not found"))
    }

    async fn compose_projects(&self) -> Result<Vec<InventoryComposeProject>, ApiError> {
        // All containers, including stopped ones, filtered by the canonical Compose project label.
        const PATH: &str = "/containers/json?all=1&filters=%7B%22label%22%3A%5B%22com.docker.compose.project%22%5D%7D";
        self.read(async {
            let containers: Vec<ComposeContainer> = self
                .client
                .inventory_json(PATH, MAX_RESOURCE_LIST_BYTES)
                .await?;
            if containers.len() > MAX_RESOURCE_LIST_ITEMS {
                return Err(DockerError::Protocol("Too many Compose containers".into()));
            }

            let mut projects: BTreeMap<String, InventoryComposeProject> = BTreeMap::new();
            for container in containers {
                let Some(labels) = container.labels else {
                    continue;
                };
                let Some(name) = labels
                    .project
                    .filter(|name| validate_compose_project_name(name).is_ok())
                else {
                    continue;
                };
                let project = projects.entry(name).or_default();
                let running = container.state.eq_ignore_ascii_case("running");
                project.counts.add_container(running);
                if let Some(service) = labels
                    .service
                    .filter(|name| valid_compose_resource_name(name))
                {
                    project
                        .services
                        .entry(service)
                        .or_default()
                        .add_container(running);
                }
            }
            Ok(projects
                .into_iter()
                .map(|(name, mut project)| {
                    project.name = name;
                    project.status = compose_status_from_counts(
                        project.counts.running_containers,
                        project.counts.container_count,
                    );
                    project
                })
                .collect())
        })
        .await
    }

    async fn compose_services(&self, name: &str) -> Result<Vec<InventoryComposeService>, ApiError> {
        validate_compose_project_name(name)
            .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "Invalid Compose project name"))?;
        let path = compose_containers_path(name);
        self.read(async {
            let containers: Vec<ComposeServiceContainer> = self
                .client
                .inventory_json(&path, MAX_RESOURCE_LIST_BYTES)
                .await?;
            if containers.len() > MAX_RESOURCE_LIST_ITEMS {
                return Err(DockerError::Protocol("Too many Compose containers".into()));
            }

            let mut project_found = false;
            let mut members = BTreeMap::new();
            for container in containers {
                let Some(labels) = container.labels else {
                    continue;
                };
                // Recheck membership even when the Engine claims to filter it.
                if labels.project.as_deref() != Some(name) {
                    continue;
                }
                project_found = true;
                let Some(service) = labels
                    .service
                    .filter(|name| valid_compose_resource_name(name))
                else {
                    continue;
                };
                let id = container.id;
                let image_id = container
                    .image_id
                    .as_ref()
                    .and_then(Value::as_str)
                    .and_then(|id| parse_image_digest(id).ok())
                    .map(|digest| format!("sha256:{}", digest.to_ascii_lowercase()));
                // Engine API v1.52 adds Health to container summaries. Older
                // summaries can omit it, so keep health separate from State.
                let health = container
                    .health
                    .as_ref()
                    .and_then(|health| health.get("Status"))
                    .and_then(Value::as_str)
                    .and_then(|status| match status {
                        "starting" => Some(HealthStatus::Starting),
                        "healthy" => Some(HealthStatus::Healthy),
                        "unhealthy" => Some(HealthStatus::Unhealthy),
                        _ => None,
                    });
                if id.len() != 64
                    || !valid_container_id(&id)
                    || members
                        .insert(
                            id.to_ascii_lowercase(),
                            (service, container.state, image_id, health),
                        )
                        .is_some()
                {
                    return Err(DockerError::Protocol(
                        "Invalid or duplicate Compose container identity".into(),
                    ));
                }
            }
            if !project_found {
                return Ok(None);
            }

            let mut services: BTreeMap<String, InventoryComposeService> = BTreeMap::new();
            for (id, (service, state, image_id, health)) in members {
                let summary = services.entry(service).or_default();
                summary
                    .counts
                    .add_container(matches!(state, InspectionStatus::Running));
                summary.containers.push(InventoryComposeContainer {
                    id,
                    state,
                    image_id,
                    health,
                });
            }
            Ok(Some(
                services
                    .into_iter()
                    .map(|(name, mut service)| {
                        service.name = name;
                        service.status = compose_status_from_counts(
                            service.counts.running_containers,
                            service.counts.container_count,
                        );
                        service
                    })
                    .collect(),
            ))
        })
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "Compose project not found"))
    }

    async fn images(&self) -> Result<Vec<ImageSummary>, ApiError> {
        self.read(async {
            let mut images: Vec<ImageSummary> = self
                .client
                .inventory_json("/images/json?all=false", MAX_RESOURCE_LIST_BYTES)
                .await?;
            if images.len() > MAX_RESOURCE_LIST_ITEMS {
                return Err(DockerError::Protocol("Too many Docker images".into()));
            }
            for image in &mut images {
                image.classify_dangling();
            }
            Ok(images)
        })
        .await
    }

    async fn image(&self, id: &str) -> Result<ImageDetails, ApiError> {
        let id = format!("sha256:{}", parse_image_digest(id)?.to_ascii_lowercase());
        let path = format!("/images/{id}/json");
        self.read(async {
            let details: ImageDetails =
                match self.client.inventory_json(&path, MAX_INFO_BYTES).await {
                    Ok(details) => details,
                    Err(DockerError::Api { status: 404, .. }) => return Ok(None),
                    Err(error) => return Err(error),
                };
            if details.id != id {
                return Err(DockerError::Protocol(
                    "Invalid Docker image identity".into(),
                ));
            }
            Ok(Some(details))
        })
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "Docker image not found"))
    }

    async fn image_history(&self, id: &str) -> Result<Vec<ImageHistoryEntry>, ApiError> {
        let path = format!(
            "/images/sha256:{}/history",
            parse_image_digest(id)?.to_ascii_lowercase()
        );
        self.read(async {
            let entries: Vec<ImageHistoryEntry> = match self
                .client
                .inventory_json(&path, MAX_RESOURCE_LIST_BYTES)
                .await
            {
                Ok(entries) => entries,
                Err(DockerError::Api { status: 404, .. }) => return Ok(None),
                Err(error) => return Err(error),
            };
            if entries.len() > MAX_RESOURCE_LIST_ITEMS {
                return Err(DockerError::Protocol(
                    "Too many Docker image history entries".into(),
                ));
            }
            Ok(Some(entries))
        })
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "Docker image not found"))
    }

    async fn image_disk_usage(&self) -> Result<ImageDiskUsage, ApiError> {
        self.read(async {
            // Pin the schema and guarantee Engine honors the image-only filter.
            let usage: EngineImageDiskUsage = self
                .client
                .inventory_json("/v1.44/system/df?type=image", MAX_RESOURCE_LIST_BYTES)
                .await?;
            let image_count = usage.images.as_ref().map_or(0, Vec::len);
            if image_count > MAX_RESOURCE_LIST_ITEMS {
                return Err(DockerError::Protocol("Too many Docker images".into()));
            }
            Ok(ImageDiskUsage {
                total_bytes: usage.total_bytes,
                image_count,
            })
        })
        .await
    }

    async fn compose_volumes(&self, project: &str) -> Result<ComposeVolumeInventory, ApiError> {
        validate_compose_project_name(project)
            .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "Invalid Compose project name"))?;
        let filters = serde_json::json!({
            "label": [format!("{COMPOSE_PROJECT_LABEL}={project}"), COMPOSE_VOLUME_LABEL]
        });
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("filters", &filters.to_string())
            .finish();
        let path = format!("/volumes?{query}");
        self.read(async {
            let response: EngineComposeVolumes = self
                .client
                .inventory_json(&path, MAX_RESOURCE_LIST_BYTES)
                .await?;
            let volumes = response.volumes.unwrap_or_default();
            if response
                .warnings
                .is_some_and(|warnings| !warnings.is_empty())
                || volumes.len() > MAX_RESOURCE_LIST_ITEMS
            {
                return Err(DockerError::Protocol(
                    "Incomplete Docker volume list".into(),
                ));
            }

            let mut matching = BTreeMap::new();
            for volume in volumes {
                let Some(labels) = volume.labels else {
                    continue;
                };
                if labels.project.as_deref() != Some(project) {
                    continue;
                }
                let Some(volume_key) = labels.volume else {
                    continue;
                };
                if !valid_compose_resource_name(&volume.name)
                    || !valid_compose_resource_key(&volume_key)
                    || matching.len() == MAX_COMPOSE_VOLUMES
                {
                    return Err(DockerError::Protocol(
                        "Invalid or excessive Compose volumes".into(),
                    ));
                }
                let driver = valid_compose_resource_name(&volume.driver).then_some(volume.driver);
                if matching.insert(volume.name, (volume_key, driver)).is_some() {
                    return Err(DockerError::Protocol(
                        "Duplicate Compose volume name".into(),
                    ));
                }
            }
            Ok(ComposeVolumeInventory {
                project: project.to_owned(),
                volumes: matching
                    .into_iter()
                    .map(|(name, (volume_key, driver))| ComposeVolume {
                        name,
                        volume_key,
                        driver,
                    })
                    .collect(),
            })
        })
        .await
    }

    async fn compose_networks(&self, project: &str) -> Result<ComposeNetworkInventory, ApiError> {
        validate_compose_project_name(project)
            .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "Invalid Compose project name"))?;
        self.read(async {
            Ok(ComposeNetworkInventory {
                project: project.to_owned(),
                networks: self
                    .owned_compose_networks(project)
                    .await?
                    .into_values()
                    .map(|entry| entry.network)
                    .collect(),
            })
        })
        .await
    }

    async fn owned_compose_networks(
        &self,
        project: &str,
    ) -> Result<BTreeMap<String, OwnedComposeNetwork>, DockerError> {
        let filters = serde_json::json!({
            "label": [format!("{COMPOSE_PROJECT_LABEL}={project}"), COMPOSE_NETWORK_LABEL]
        });
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("filters", &filters.to_string())
            .finish();
        let path = format!("/networks?{query}");
        let networks: Vec<EngineComposeNetwork> = self
            .client
            .inventory_json(&path, MAX_RESOURCE_LIST_BYTES)
            .await?;
        if networks.len() > MAX_RESOURCE_LIST_ITEMS {
            return Err(DockerError::Protocol("Too many Docker networks".into()));
        }

        let mut matching = BTreeMap::new();
        for network in networks {
            let Some(labels) = network.labels else {
                continue;
            };
            if labels.project.as_deref() != Some(project) {
                continue;
            }
            let Some(network_key) = labels.network else {
                continue;
            };
            if !valid_compose_resource_name(&network.name)
                || !valid_compose_resource_key(&network_key)
                || matching.len() == MAX_COMPOSE_NETWORKS
            {
                return Err(DockerError::Protocol(
                    "Invalid or excessive Compose networks".into(),
                ));
            }
            let driver = valid_compose_resource_name(&network.driver).then_some(network.driver);
            let scope = match network.scope.as_str() {
                "local" => Some(ComposeNetworkScope::Local),
                "swarm" => Some(ComposeNetworkScope::Swarm),
                "global" => Some(ComposeNetworkScope::Global),
                _ => None,
            };
            let entry = OwnedComposeNetwork {
                id: network
                    .id
                    .as_ref()
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                network: ComposeNetwork {
                    name: network.name,
                    network_key,
                    driver,
                    scope,
                    internal: network.internal,
                },
            };
            if matching.insert(entry.network.name.clone(), entry).is_some() {
                return Err(DockerError::Protocol(
                    "Duplicate Compose network name".into(),
                ));
            }
        }
        Ok(matching)
    }

    async fn compose_topology(&self, project: &str) -> Result<ComposeTopology, ApiError> {
        validate_compose_project_name(project)
            .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "Invalid Compose project name"))?;
        let path = compose_containers_path(project);
        self.read(async {
            let networks = self.owned_compose_networks(project).await?;
            let containers = self
                .client
                .inventory_json(&path, MAX_RESOURCE_LIST_BYTES)
                .await?;
            project_topology(project, networks, containers)
        })
        .await
    }

    async fn volumes(&self) -> Result<Vec<InventoryVolume>, ApiError> {
        self.read(async {
            let response: VolumeList = self
                .client
                .inventory_json("/volumes", MAX_RESOURCE_LIST_BYTES)
                .await?;
            let volumes = response.volumes.unwrap_or_default();
            if volumes.len() > MAX_RESOURCE_LIST_ITEMS {
                return Err(DockerError::Protocol("Too many Docker volumes".into()));
            }
            Ok(volumes)
        })
        .await
    }

    async fn networks(&self) -> Result<Vec<InventoryNetwork>, ApiError> {
        self.read(async {
            let networks: Vec<InventoryNetwork> = self
                .client
                .inventory_json("/networks", MAX_RESOURCE_LIST_BYTES)
                .await?;
            if networks.len() > MAX_RESOURCE_LIST_ITEMS {
                return Err(DockerError::Protocol("Too many Docker networks".into()));
            }
            Ok(networks)
        })
        .await
    }

    async fn read<T>(
        &self,
        operation: impl Future<Output = Result<T, DockerError>>,
    ) -> Result<T, ApiError> {
        self.engine_request(READ_DEADLINE, operation).await
    }

    async fn engine_request<T>(
        &self,
        deadline: Duration,
        operation: impl Future<Output = Result<T, DockerError>>,
    ) -> Result<T, ApiError> {
        let _permit = self.requests.try_acquire().map_err(|_| {
            ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "Docker inventory is busy")
        })?;
        timeout(deadline, operation)
            .await
            .map_err(|_| ApiError::new(StatusCode::GATEWAY_TIMEOUT, "Docker inventory timed out"))?
            .map_err(|_| ApiError::new(StatusCode::BAD_GATEWAY, "Docker inventory unavailable"))
    }
}

fn action_ids(mut ids: Vec<String>, field: &str) -> Result<Arc<[String]>> {
    ensure!(
        ids.len() <= MAX_ACTION_ALLOWED_IDS
            && ids
                .iter()
                .all(|id| id.len() == 64 && valid_container_id(id)),
        "Docker {field} requires at most 64 full container IDs"
    );
    ids.iter_mut().for_each(|id| id.make_ascii_lowercase());
    ids.sort_unstable();
    ensure!(
        ids.windows(2).all(|pair| pair[0] != pair[1]),
        "Docker {field} must not contain duplicate container IDs"
    );
    Ok(ids.into())
}

fn full_action_id(id: &str) -> Result<String, ApiError> {
    if id.len() != 64 || !valid_container_id(id) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Docker container ID must be 64 hex digits",
        ));
    }
    Ok(id.to_ascii_lowercase())
}

async fn run_action<T: Send + 'static>(
    lock: OwnedMutexGuard<()>,
    action: impl Future<Output = Result<T, ApiError>> + Send + 'static,
) -> Result<T, ApiError> {
    // The Engine can finish a submitted mutation when the HTTP caller disconnects.
    // Keep the lock until the action and its bounded readback finish.
    tokio::spawn(async move {
        let _lock = lock;
        action.await
    })
    .await
    .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "Docker action failed"))?
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn container_event_projection_sorts_subsecond_records_and_bounds_input() -> Result<()> {
        let id = "a".repeat(64);
        let event = |action, nanos| json!({"Type":"container", "Actor":{"ID":id}, "Action":action, "time":42, "timeNano":nanos});
        let bytes = format!(
            "\u{1e}{}\n\u{1e}{}\n\u{1e}{}\n",
            event("restart", 42_900_000_000_i64),
            event("stop", 42_100_000_000_i64),
            event("pause", 41_900_000_000_i64)
        );
        let rows = project_container_events(bytes.as_bytes(), &id, 40, 44)?;
        assert_eq!(
            serde_json::to_value(rows)?,
            json!([
                {"at":"1970-01-01T00:00:42.9Z", "action":"restart"},
                {"at":"1970-01-01T00:00:42.1Z", "action":"stop"}
            ]),
        );
        let repeated = format!("{}\n", event("start", 0)).repeat(MAX_ENGINE_EVENTS + 1);
        assert!(project_container_events(repeated.as_bytes(), &id, 40, 44).is_err());
        Ok(())
    }

    #[test]
    fn only_an_enabled_unix_socket_configuration_prepares_inventory() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        assert!(Inventory::configured(&store)?.is_none());

        store.save(CONFIG_NAME, &json!({ "enable": false }))?;
        assert!(Inventory::configured(&store)?.is_none());
        for host in ["tcp://127.0.0.1:2375", "unix://relative.sock", ""] {
            store.save(CONFIG_NAME, &json!({ "host": host }))?;
            assert!(Inventory::configured(&store).is_err());
        }

        let socket = directory.path().join("not-listening.sock");
        store.save(
            CONFIG_NAME,
            &json!({ "host": format!("unix://{}", socket.display()) }),
        )?;
        assert!(Inventory::configured(&store)?.is_some());
        Ok(())
    }

    #[test]
    fn only_full_distinct_container_ids_enable_actions() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        let host = format!("unix://{}", directory.path().join("engine.sock").display());
        let oversized: Vec<String> = (0..=MAX_ACTION_ALLOWED_IDS)
            .map(|i| format!("{i:064x}"))
            .collect();
        for field in [
            "startAllowedContainerIds",
            "stopAllowedContainerIds",
            "restartAllowedContainerIds",
        ] {
            for ids in [
                vec!["a".repeat(12)],
                vec!["b".repeat(64), "B".repeat(64)],
                oversized.clone(),
            ] {
                store.save(CONFIG_NAME, &json!({ "host": host, (field): ids }))?;
                assert!(Inventory::configured(&store).is_err());
            }
            store.save(
                CONFIG_NAME,
                &json!({ "host": host, (field): ["a".repeat(64)] }),
            )?;
            assert!(Inventory::configured(&store)?.is_some());
        }
        Ok(())
    }

    #[tokio::test]
    async fn disruptive_actions_cannot_target_the_gateway_even_if_allowlisted() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        let host = format!("unix://{}", directory.path().join("engine.sock").display());
        let id = "a".repeat(64);
        store.save(
            CONFIG_NAME,
            &json!({ "host": host, "stopAllowedContainerIds": [id], "restartAllowedContainerIds": [id] }),
        )?;
        let mut inventory = Inventory::configured(&store)?.expect("enabled inventory");
        inventory.self_guard = Arc::new(SelfGuard::new(Arc::new(
            crate::self_protect::StaticSelfDetector::container_id(&id[..12]),
        )));
        let error = inventory
            .container_action(ContainerAction::Stop, &id)
            .await
            .unwrap_err();
        assert_eq!(error.status, StatusCode::FORBIDDEN);
        let error = inventory
            .restart_container(
                &id,
                RestartRequest {
                    started_at: "2026-12-05T00:00:00Z".into(),
                },
            )
            .await
            .err()
            .expect("restart must forbid the gateway");
        assert_eq!(error.status, StatusCode::FORBIDDEN);
        Ok(())
    }

    #[tokio::test]
    async fn lifecycle_actions_share_the_same_container_lock() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        let host = format!("unix://{}", directory.path().join("engine.sock").display());
        let id = "a".repeat(64);
        let other = "b".repeat(64);
        store.save(
            CONFIG_NAME,
            &json!({
                "host": host,
                "startAllowedContainerIds": [id, other],
                "restartAllowedContainerIds": [id],
            }),
        )?;
        let inventory = Inventory::configured(&store)?.expect("enabled inventory");
        let held = inventory.lock_action(&id).expect("configured action lock");
        assert!(inventory.lock_action(&other).is_ok());
        let start = inventory
            .container_action(ContainerAction::Start, &id)
            .await
            .unwrap_err();
        assert_eq!(start.status, StatusCode::CONFLICT);
        let restart = inventory
            .restart_container(
                &id,
                RestartRequest {
                    started_at: "2026-12-05T00:00:00Z".into(),
                },
            )
            .await
            .err()
            .expect("restart must respect the in-flight lock");
        assert_eq!(restart.status, StatusCode::CONFLICT);
        drop(held);
        assert!(inventory.lock_action(&id).is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_http_waiter_keeps_the_action_lock_until_completion() -> Result<()> {
        use tokio::sync::oneshot;

        let lock = Arc::new(Mutex::new(()));
        let guard = Arc::clone(&lock).try_lock_owned()?;
        let (entered, running) = oneshot::channel();
        let (finish, release) = oneshot::channel::<()>();
        let waiter = tokio::spawn(run_action(guard, async move {
            let _ = entered.send(());
            let _ = release.await;
            Ok(())
        }));
        timeout(READ_DEADLINE, running).await??;
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        assert!(lock.try_lock().is_err());
        finish.send(()).expect("action must outlive the waiter");
        let _released = timeout(READ_DEADLINE, lock.lock()).await?;
        Ok(())
    }
}
