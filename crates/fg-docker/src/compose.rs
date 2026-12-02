//! Docker Compose project aggregation, safe managed `compose/<name>/compose.yaml`
//! storage under `ConfigStore::data_dir("compose")`, and non-shell `docker compose`
//! CLI invocation with injectable runner for tests (WP-60).

use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail, ensure};
use fg_config::ConfigStore;
use fg_core::fsperm;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

use crate::client::{DockerClient, DockerError};
use crate::model::{ComposeProject, ComposeService, ComposeStatus, ContainerSummary, limits};
use crate::self_protect::SelfGuard;
use crate::tasks::{ProcessSignal, TaskError};
use crate::validate::validate_compose_project_name;

pub const COMPOSE_PROJECT_LABEL: &str = "com.docker.compose.project";
pub const COMPOSE_SERVICE_LABEL: &str = "com.docker.compose.service";
pub const COMPOSE_WORKDIR_LABEL: &str = "com.docker.compose.project.working_dir";
pub const COMPOSE_CONFIG_FILES_LABEL: &str = "com.docker.compose.project.config_files";

/// Output callback invoked for each stdout/stderr line from `docker compose`.
pub type LineSink = Arc<dyn Fn(String) + Send + Sync>;

/// Specification for a single `docker compose` invocation (always arg array, never a shell string).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComposeInvocation {
    pub program: String,
    pub args: Vec<String>,
    pub working_dir: PathBuf,
}

/// Injectable execution backend for `docker compose` commands.
pub trait ComposeRunner: Send + Sync {
    fn check_available(&self) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>>;

    fn run(
        &self,
        invocation: ComposeInvocation,
        on_line: LineSink,
        signal_rx: Option<mpsc::UnboundedReceiver<ProcessSignal>>,
    ) -> Pin<Box<dyn Future<Output = Result<(), TaskError>> + Send + '_>>;
}

/// Production runner executing `docker` directly via `tokio::process::Command` arg arrays
/// (never via `sh -c` or shell interpolation).
#[derive(Clone, Debug)]
pub struct CommandComposeRunner {
    program: String,
}

impl Default for CommandComposeRunner {
    fn default() -> Self {
        Self {
            program: "docker".to_owned(),
        }
    }
}

impl CommandComposeRunner {
    pub fn with_program(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
        }
    }
}

impl ComposeRunner for CommandComposeRunner {
    fn check_available(&self) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>> {
        let program = self.program.clone();
        Box::pin(async move {
            let output = Command::new(&program)
                .args(["compose", "version"])
                .output()
                .await
                .map_err(|_| "未检测到 docker compose 命令".to_owned())?;
            if output.status.success() {
                Ok(())
            } else {
                Err("未检测到 docker compose 命令".to_owned())
            }
        })
    }

    fn run(
        &self,
        invocation: ComposeInvocation,
        on_line: LineSink,
        mut signal_rx: Option<mpsc::UnboundedReceiver<ProcessSignal>>,
    ) -> Pin<Box<dyn Future<Output = Result<(), TaskError>> + Send + '_>> {
        let default_prog = self.program.clone();
        Box::pin(async move {
            let prog = if invocation.program.is_empty() {
                default_prog
            } else {
                invocation.program
            };
            let mut child = Command::new(&prog)
                .args(&invocation.args)
                .current_dir(&invocation.working_dir)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .map_err(|e| {
                    if e.kind() == std::io::ErrorKind::NotFound {
                        TaskError::Failed("未检测到 docker compose 命令".into())
                    } else {
                        TaskError::Failed(format!("启动 docker compose 失败: {e}"))
                    }
                })?;

            let stdout = child.stdout.take();
            let stderr = child.stderr.take();
            let out_sink = Arc::clone(&on_line);
            let out_task = tokio::spawn(async move {
                if let Some(out) = stdout {
                    let mut lines = BufReader::new(out).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        out_sink(line);
                    }
                }
            });
            let err_sink = Arc::clone(&on_line);
            let err_task = tokio::spawn(async move {
                if let Some(err) = stderr {
                    let mut lines = BufReader::new(err).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        err_sink(line);
                    }
                }
            });

            let mut cancelled = false;
            let status = loop {
                tokio::select! {
                    res = child.wait() => {
                        break res.map_err(|e| TaskError::Failed(format!("等待 docker compose 退出失败: {e}")))?;
                    }
                    sig = async {
                        match signal_rx.as_mut() {
                            Some(rx) => rx.recv().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        match sig {
                            Some(ProcessSignal::Interrupt) => {
                                cancelled = true;
                                send_sigint_or_kill(&mut child).await;
                            }
                            Some(ProcessSignal::Kill) => {
                                cancelled = true;
                                let _ = child.kill().await;
                            }
                            None => {
                                signal_rx = None;
                            }
                        }
                    }
                }
            };

            let _ = out_task.await;
            let _ = err_task.await;

            if cancelled {
                return Err(TaskError::Cancelled);
            }
            if status.success() {
                Ok(())
            } else {
                Err(TaskError::Failed(format!(
                    "docker compose 执行失败，退出码: {:?}",
                    status.code()
                )))
            }
        })
    }
}

/// Sends SIGINT to the child on Unix (via `/bin/kill -INT` avoiding unsafe FFI under
/// `#![forbid(unsafe_code)]`), falling back to `child.kill()` if unavailable.
async fn send_sigint_or_kill(child: &mut tokio::process::Child) {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        let ok = Command::new("kill")
            .args(["-INT", &pid.to_string()])
            .status()
            .await
            .is_ok_and(|s| s.success());
        if ok {
            return;
        }
    }
    let _ = child.kill().await;
}

/// Builds the safe arg-array [`ComposeInvocation`] for `docker compose`.
pub fn build_compose_invocation(
    project: &str,
    compose_file: &Path,
    working_dir: &Path,
    subcommand_args: &[&str],
) -> Result<ComposeInvocation> {
    validate_compose_project_name(project)?;
    let file_str = compose_file
        .to_str()
        .ok_or_else(|| anyhow!("compose 文件路径包含无效 UTF-8"))?;
    let mut args = vec![
        "compose".to_owned(),
        "-p".to_owned(),
        project.to_owned(),
        "-f".to_owned(),
        file_str.to_owned(),
    ];
    args.extend(subcommand_args.iter().map(|s| (*s).to_owned()));
    Ok(ComposeInvocation {
        program: "docker".to_owned(),
        args,
        working_dir: working_dir.to_path_buf(),
    })
}

/// Manages `compose/<name>/compose.yaml` files inside the `ConfigStore` data directory.
#[derive(Clone)]
pub struct ComposeStore {
    root: PathBuf,
}

impl ComposeStore {
    pub fn open(store: &ConfigStore) -> Result<Self> {
        let root = store.data_dir("compose")?;
        fsperm::mkdir_all(&root, 0o700).context("create compose root directory")?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolves and validates `<root>/<name>/compose.yaml`, strictly blocking path traversal.
    pub fn project_paths(&self, name: &str) -> Result<(PathBuf, PathBuf)> {
        validate_compose_project_name(name)?;
        let dir = self.root.join(name);
        let file = dir.join("compose.yaml");
        Ok((dir, file))
    }

    /// Lists managed project names stored under `compose/`.
    pub fn list_managed_names(&self) -> Vec<String> {
        let Ok(entries) = fs::read_dir(&self.root) else {
            return Vec::new();
        };
        let mut names = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            if let Some(name) = path.file_name().and_then(|s| s.to_str())
                && validate_compose_project_name(name).is_ok()
                && path.join("compose.yaml").is_file()
            {
                names.push(name.to_owned());
            }
        }
        names.sort();
        names
    }

    /// Reads `<root>/<name>/compose.yaml` (capped at 1 MiB).
    pub fn read_yaml(&self, name: &str) -> Result<String> {
        let (_, file) = self.project_paths(name)?;
        let meta = fs::metadata(&file).with_context(|| format!("Compose 文件不存在: {name}"))?;
        ensure!(
            meta.len() as usize <= limits::MAX_COMPOSE_FILE_BYTES,
            "Compose 文件超过大小上限 ({} 字节)",
            limits::MAX_COMPOSE_FILE_BYTES
        );
        fs::read_to_string(&file).with_context(|| format!("读取 Compose 文件失败: {name}"))
    }

    /// Writes `<root>/<name>/compose.yaml` with `0600` permissions (dir `0700`).
    pub fn write_yaml(&self, name: &str, content: &str) -> Result<(PathBuf, PathBuf)> {
        ensure!(!content.trim().is_empty(), "Compose 文件内容不能为空");
        ensure!(
            content.len() <= limits::MAX_COMPOSE_FILE_BYTES,
            "Compose 文件大小超过上限 ({} 字节)",
            limits::MAX_COMPOSE_FILE_BYTES
        );
        let (dir, file) = self.project_paths(name)?;
        fsperm::mkdir_all(&dir, 0o700).with_context(|| format!("创建 Compose 目录失败: {name}"))?;
        write_private_file(&file, content.as_bytes())
            .with_context(|| format!("写入 Compose 文件失败: {name}"))?;
        Ok((dir, file))
    }

    /// Deletes the managed project directory `<root>/<name>`.
    pub fn delete_project(&self, name: &str) -> Result<()> {
        let (dir, _) = self.project_paths(name)?;
        if dir.exists() {
            fs::remove_dir_all(&dir)
                .with_context(|| format!("删除 Compose 项目目录失败: {name}"))?;
        }
        Ok(())
    }

    pub fn is_managed(&self, name: &str) -> bool {
        self.project_paths(name)
            .map(|(_, file)| file.is_file())
            .unwrap_or(false)
    }
}

fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, bytes)
    }
}

/// Aggregates Compose projects from container `com.docker.compose.project` labels
/// and managed projects on disk.
pub fn aggregate_compose_projects(
    containers: &[ContainerSummary],
    compose_store: &ComposeStore,
    self_guard: &SelfGuard,
) -> Vec<ComposeProject> {
    let mut map: BTreeMap<String, ComposeProject> = BTreeMap::new();

    for name in compose_store.list_managed_names() {
        if let Ok((dir, file)) = compose_store.project_paths(&name) {
            map.insert(
                name.clone(),
                ComposeProject {
                    name: name.clone(),
                    status: ComposeStatus::Stopped,
                    managed: true,
                    working_dir: Some(dir.to_string_lossy().into_owned()),
                    config_file: Some(file.to_string_lossy().into_owned()),
                    is_self: self_guard.is_self_compose_project(&name),
                    services: Vec::new(),
                },
            );
        }
    }

    for c in containers {
        let Some(project_name) = c
            .labels
            .get(COMPOSE_PROJECT_LABEL)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let entry = map
            .entry(project_name.clone())
            .or_insert_with(|| ComposeProject {
                name: project_name.clone(),
                status: ComposeStatus::Stopped,
                managed: compose_store.is_managed(project_name),
                working_dir: c.labels.get(COMPOSE_WORKDIR_LABEL).cloned(),
                config_file: c
                    .labels
                    .get(COMPOSE_CONFIG_FILES_LABEL)
                    .and_then(|s| s.split(',').next())
                    .map(|s| s.trim().to_owned()),
                is_self: self_guard.is_self_compose_project(project_name),
                services: Vec::new(),
            });
        if entry.working_dir.is_none() {
            entry.working_dir = c.labels.get(COMPOSE_WORKDIR_LABEL).cloned();
        }
        if entry.config_file.is_none() {
            entry.config_file = c
                .labels
                .get(COMPOSE_CONFIG_FILES_LABEL)
                .and_then(|s| s.split(',').next())
                .map(|s| s.trim().to_owned());
        }
        let service_name = c
            .labels
            .get(COMPOSE_SERVICE_LABEL)
            .cloned()
            .unwrap_or_else(|| c.primary_name().to_owned());
        entry.services.push(ComposeService {
            name: service_name,
            container_id: c.id.clone(),
            container_name: c.primary_name().to_owned(),
            image: c.image.clone(),
            state: c.state.clone(),
            status: c.status.clone(),
        });
    }

    for proj in map.values_mut() {
        proj.services.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.container_name.cmp(&b.container_name))
        });
        proj.status = compute_compose_status(&proj.services);
    }

    map.into_values().collect()
}

pub fn compute_compose_status(services: &[ComposeService]) -> ComposeStatus {
    let running = services
        .iter()
        .filter(|s| s.state.eq_ignore_ascii_case("running"))
        .count();
    compose_status_from_counts(running, services.len())
}

pub(crate) fn compose_status_from_counts(running: usize, total: usize) -> ComposeStatus {
    if running == 0 {
        ComposeStatus::Stopped
    } else if running == total {
        ComposeStatus::Running
    } else {
        ComposeStatus::Partial
    }
}

/// Orders containers belonging to a Compose project so self container is placed last
/// (used when restarting a Compose project).
pub fn sort_project_containers_self_last(
    containers: &[ContainerSummary],
    project: &str,
    self_guard: &SelfGuard,
) -> Vec<ContainerSummary> {
    let mut matching: Vec<ContainerSummary> = containers
        .iter()
        .filter(|c| c.labels.get(COMPOSE_PROJECT_LABEL).map(String::as_str) == Some(project))
        .cloned()
        .collect();
    matching.sort_by(|a, b| {
        let a_self = self_guard.is_self_container(&a.id, containers);
        let b_self = self_guard.is_self_container(&b.id, containers);
        a_self
            .cmp(&b_self)
            .then_with(|| a.primary_name().cmp(b.primary_name()))
    });
    matching
}

/// Collects and merges logs across all containers in a Compose project, prefixing each line
/// with `[<service>] `.
pub async fn collect_compose_logs(
    client: &DockerClient,
    project: &str,
    timestamps: bool,
    tail: Option<usize>,
) -> Result<String, DockerError> {
    let containers = client.list_containers(true).await?;
    let mut matching: Vec<&ContainerSummary> = containers
        .iter()
        .filter(|c| c.labels.get(COMPOSE_PROJECT_LABEL).map(String::as_str) == Some(project))
        .collect();
    matching.sort_by(|a, b| a.primary_name().cmp(b.primary_name()));

    let mut merged = Vec::new();
    for c in matching {
        let svc = c
            .labels
            .get(COMPOSE_SERVICE_LABEL)
            .map(String::as_str)
            .unwrap_or_else(|| c.primary_name());
        let text = client
            .container_logs_snapshot(&c.id, timestamps, tail)
            .await
            .unwrap_or_default();
        for line in text.lines() {
            merged.push(format!("[{svc}] {line}"));
        }
    }
    Ok(merged.join("\n"))
}

/// Resolves the `(working_dir, compose_file)` for a Compose project, preferring managed storage.
pub fn resolve_project_file(
    compose_store: &ComposeStore,
    containers: &[ContainerSummary],
    project: &str,
) -> Result<(PathBuf, PathBuf)> {
    validate_compose_project_name(project)?;
    if compose_store.is_managed(project) {
        return compose_store.project_paths(project);
    }
    for c in containers {
        if c.labels.get(COMPOSE_PROJECT_LABEL).map(String::as_str) == Some(project) {
            let config = c
                .labels
                .get(COMPOSE_CONFIG_FILES_LABEL)
                .and_then(|s| s.split(',').next())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let workdir = c
                .labels
                .get(COMPOSE_WORKDIR_LABEL)
                .map(|s| s.trim())
                .filter(|s| !s.is_empty());
            if let Some(cfg) = config {
                let cfg_path = PathBuf::from(cfg);
                let dir = workdir
                    .map(PathBuf::from)
                    .or_else(|| cfg_path.parent().map(Path::to_path_buf))
                    .unwrap_or_else(|| PathBuf::from("."));
                return Ok((dir, cfg_path));
            }
        }
    }
    bail!("未找到 Compose 项目 {project} 的配置文件")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::self_protect::SelfInfo;

    #[test]
    fn compose_invoked_with_args_not_shell() {
        let inv = build_compose_invocation(
            "my-stack",
            Path::new("/cfg/compose/my-stack/compose.yaml"),
            Path::new("/cfg/compose/my-stack"),
            &["up", "-d", "--pull", "always"],
        )
        .unwrap();
        assert_eq!(inv.program, "docker");
        assert_eq!(
            inv.args,
            vec![
                "compose",
                "-p",
                "my-stack",
                "-f",
                "/cfg/compose/my-stack/compose.yaml",
                "up",
                "-d",
                "--pull",
                "always"
            ]
        );
        // Never invokes a shell.
        assert!(!inv.program.ends_with("sh"));
        assert!(!inv.args.iter().any(|a| a == "-c"));
    }

    #[test]
    fn compose_managed_project_written_under_config_dir_with_0600() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ConfigStore::open(tmp.path()).unwrap();
        let cstore = ComposeStore::open(&store).unwrap();

        // Path traversal rejected.
        assert!(cstore.write_yaml("../escape", "services: {}").is_err());
        assert!(cstore.write_yaml("a/b", "services: {}").is_err());

        let yaml = "services:\n  web:\n    image: nginx:alpine\n";
        let (dir, file) = cstore.write_yaml("web-stack", yaml).unwrap();
        assert!(dir.starts_with(store.dir().join("compose")));
        assert_eq!(file, dir.join("compose.yaml"));
        assert_eq!(cstore.read_yaml("web-stack").unwrap(), yaml);
        assert_eq!(cstore.list_managed_names(), vec!["web-stack"]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn compose_status_aggregation_and_self_last_order() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ConfigStore::open(tmp.path()).unwrap();
        let cstore = ComposeStore::open(&store).unwrap();
        let guard = SelfGuard::with_info(SelfInfo {
            container_id: Some("self11111111".into()),
            container_name: Some("ferrumgate".into()),
            compose_project: Some("core".into()),
        });

        let mut c1 = ContainerSummary {
            id: "self11111111".into(),
            names: vec!["/ferrumgate".into()],
            state: "running".into(),
            ..ContainerSummary::default()
        };
        c1.labels
            .insert(COMPOSE_PROJECT_LABEL.into(), "core".into());
        c1.labels.insert(COMPOSE_SERVICE_LABEL.into(), "fg".into());

        let mut c2 = ContainerSummary {
            id: "other2222222".into(),
            names: vec!["/redis".into()],
            state: "exited".into(),
            ..ContainerSummary::default()
        };
        c2.labels
            .insert(COMPOSE_PROJECT_LABEL.into(), "core".into());
        c2.labels
            .insert(COMPOSE_SERVICE_LABEL.into(), "redis".into());

        let projects = aggregate_compose_projects(&[c1.clone(), c2.clone()], &cstore, &guard);
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].name, "core");
        assert_eq!(projects[0].status, ComposeStatus::Partial);
        assert!(projects[0].is_self);

        let ordered = sort_project_containers_self_last(&[c1, c2], "core", &guard);
        assert_eq!(ordered[0].primary_name(), "redis");
        assert_eq!(ordered[1].primary_name(), "ferrumgate");
    }
}
