//! Instance processes (WP-66 step 3): one FileBrowser Quantum process per
//! instance, supervised through fg-proc. The config file lands 0600 in the
//! instance's own data dir; the admin password travels only through the
//! environment (Quantum expands the `${VAR}` reference in the config); a
//! missing source directory keeps the instance from starting and shows up
//! on the card.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use tokio::sync::Mutex as AsyncMutex;

use crate::model::{Instance, limits};

use fg_proc::{Owner, Spec as ProcSpec};

/// One instance's runtime state for the card view.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstanceStatus {
    pub key: String,
    pub running: bool,
    pub pid: Option<u32>,
    /// RFC 3339 start time.
    pub since: Option<String>,
    pub restarts: u32,
    /// Startup failure reason (missing binary, missing source dir, …).
    pub failed: Option<String>,
}

/// Drives the instance processes. `Proc::resolve` picks the binary
/// (configured `binPath` → config dir `bin/` → `PATH`).
pub struct InstanceRuntime {
    config_dir: PathBuf,
    proc: Option<Arc<fg_proc::Proc>>,
    logs: fg_proc::supervise::LogHandle,
    supervisors: Mutex<HashMap<String, SupervisedInstance>>,
    failures: Mutex<HashMap<String, String>>,
    /// The configured `binPath` mirror (set by the module on load and on
    /// settings saves); `None` → config dir `bin/` → `PATH`.
    configured_program_path: Mutex<Option<PathBuf>>,
    /// Serializes start/stop/restart per module so reconcile loops don't
    /// race the route handlers.
    op_lock: AsyncMutex<()>,
}

struct SupervisedInstance {
    process: Arc<fg_proc::supervise::Supervisor>,
    _published: Vec<Arc<Path>>,
}

impl InstanceRuntime {
    pub fn new(config_dir: PathBuf, proc: Arc<fg_proc::Proc>) -> Self {
        Self::with_proc(config_dir, Some(proc))
    }

    pub(crate) fn with_proc(config_dir: PathBuf, proc: Option<Arc<fg_proc::Proc>>) -> Self {
        Self {
            config_dir,
            proc,
            logs: fg_proc::supervise::LogHandle::tracing(),
            supervisors: Mutex::new(HashMap::new()),
            failures: Mutex::new(HashMap::new()),
            configured_program_path: Mutex::new(None),
            op_lock: AsyncMutex::new(()),
        }
    }

    /// Updates the configured binary path mirror (settings saves).
    pub fn set_program_path(&self, path: Option<PathBuf>) {
        *self.configured_program_path.lock().expect("path lock") = path;
    }

    /// The instance's data directory: `<config>/filebrowser/<key>/`.
    pub fn data_dir(&self, key: &str) -> PathBuf {
        self.config_dir.join(limits::DATA_DIR_NAME).join(key)
    }

    /// Writes the rendered Quantum config (0600, atomic replace).
    fn write_config(config_dir: &Path, instance: &Instance) -> std::io::Result<PathBuf> {
        use std::io::Write;

        let root = config_dir.canonicalize()?.join(limits::DATA_DIR_NAME);
        let dir = root.join(&instance.key);
        for path in [&root, &dir] {
            match std::fs::symlink_metadata(path) {
                Ok(metadata) if !metadata.is_dir() => {
                    return Err(std::io::Error::other("unsafe File Browser data directory"));
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            fg_core::fsperm::mkdir_all(path, 0o700)?;
            if path.canonicalize()? != *path {
                return Err(std::io::Error::other("unsafe File Browser data directory"));
            }
        }
        let path = dir.join("config.json");
        let rendered = crate::render::render_config(instance, &dir);
        let bytes = serde_json::to_vec_pretty(&rendered)
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        let mut temp = tempfile::NamedTempFile::new_in(dir)?;
        temp.write_all(&bytes)?;
        temp.persist(&path).map_err(|error| error.error)?;
        Ok(path)
    }

    /// The supervisor for one instance, created on demand.
    fn supervisor_for(
        &self,
        instance: &Instance,
        exe: &Path,
        config_path: &Path,
        published: Vec<Arc<Path>>,
    ) -> Arc<fg_proc::supervise::Supervisor> {
        let mut supervisors = self.supervisors.lock().expect("supervisors lock");
        if let Some(existing) = supervisors.get(&instance.key) {
            return Arc::clone(&existing.process);
        }
        let owner = Owner::new("filebrowser", instance.key.clone());
        let mut spec = ProcSpec::new(owner, exe);
        // Quantum loads the config from the CLI flag; the password arrives
        // through the environment and never appears in the arguments.
        spec.args.push("--config".into());
        spec.args.push(config_path.into());
        spec.env.push((
            limits::PASSWORD_ENV.into(),
            instance.admin_password.clone().into(),
        ));
        spec.cwd = Some(self.data_dir(&instance.key));
        let logs = if self.proc.is_none() {
            // Child output can contain arbitrary filenames or credentials.
            // The managed routes expose only supervisor state.
            fg_proc::supervise::LogHandle::new(|_, _| {})
        } else {
            self.logs.clone()
        };
        let supervisor = fg_proc::supervise::Supervisor::new(spec, logs);
        supervisors.insert(
            instance.key.clone(),
            SupervisedInstance {
                process: Arc::clone(&supervisor),
                _published: published,
            },
        );
        supervisor
    }

    fn supervisor_for_key(&self, key: &str) -> Option<Arc<fg_proc::supervise::Supervisor>> {
        self.supervisors
            .lock()
            .expect("supervisors lock")
            .get(key)
            .map(|value| value.process.clone())
    }

    /// Starts (or restarts with fresh settings) an enabled instance.
    /// Missing sources or a missing binary end up in the card's `failed`.
    pub async fn start(&self, instance: &Instance) -> Result<(), String> {
        let _op = self.op_lock.lock().await;
        let result = self.start_locked(instance).await;
        let mut failures = self.failures.lock().expect("instance failures lock");
        match &result {
            Ok(()) => {
                failures.remove(&instance.key);
            }
            Err(reason) => {
                failures.insert(instance.key.clone(), reason.clone());
            }
        }
        result
    }

    async fn start_locked(&self, instance: &Instance) -> Result<(), String> {
        if !crate::validate::safe_key(&instance.key) {
            return Err("invalid File Browser instance key".into());
        }
        let config_dir = self.config_dir.clone();
        let proc = self.proc.clone();
        let configured = self.program_path();
        let mut effective = instance.clone();
        let (exe, config_path, published) = tokio::task::spawn_blocking(move || {
            let mut published = Vec::with_capacity(effective.sources.len());
            for source in &mut effective.sources {
                let root = Path::new(&source.path)
                    .canonicalize()
                    .ok()
                    .filter(|path| path.is_dir())
                    .ok_or_else(|| "共享目录不存在".to_owned())?;
                let display = root
                    .to_str()
                    .filter(|path| proc.is_some() || !path.contains('$'))
                    .ok_or_else(|| "invalid File Browser source directory".to_owned())?;
                if crate::validate::source_overlaps_config_dir(&root, &config_dir) {
                    return Err("File Browser source overlaps the configuration directory".into());
                }
                source.path = display.to_owned();
                published.push(
                    fg_core::fsperm::publish_static_root(&root)
                        .map_err(|error| error.to_string())?,
                );
            }
            let exe = if let Some(proc) = &proc {
                proc.resolve(configured.as_deref(), "filebrowser")
                    .map(|(_, exe)| exe)
                    .ok_or_else(|| "程序未安装".to_owned())?
            } else {
                trusted_program(configured.as_deref(), &config_dir)?
            };
            let config_path =
                Self::write_config(&config_dir, &effective).map_err(|e| e.to_string())?;
            Ok::<_, String>((exe, config_path, published))
        })
        .await
        .map_err(|_| "File Browser preparation worker stopped".to_owned())??;
        let supervisor = self.supervisor_for(instance, &exe, &config_path, published);
        supervisor.start().await.map_err(|e| e.to_string())
    }

    fn program_path(&self) -> Option<PathBuf> {
        // The configured path lives in the settings; the runtime keeps a
        // mirror set by the module on load (see `set_program_path`).
        self.configured_program_path
            .lock()
            .expect("path lock")
            .clone()
    }

    /// Stops the instance if it is running; removing its supervisor lets
    /// the next start pick up a fresh spec.
    pub async fn stop(&self, key: &str) {
        let _op = self.op_lock.lock().await;
        if let Some(supervisor) = self.supervisor_for_key(key) {
            let _ = supervisor.stop().await;
        }
        self.supervisors
            .lock()
            .expect("supervisors lock")
            .remove(key);
        self.failures
            .lock()
            .expect("instance failures lock")
            .remove(key);
    }

    pub async fn restart(&self, instance: &Instance) -> Result<(), String> {
        self.stop(&instance.key).await;
        self.start(instance).await
    }

    /// Card view of one instance (running state from fg-proc).
    pub fn status(&self, instance: &Instance) -> InstanceStatus {
        let mut status = InstanceStatus {
            key: instance.key.clone(),
            ..InstanceStatus::default()
        };
        if let Some(supervisor) = self.supervisor_for_key(&instance.key) {
            let state = supervisor.state();
            status.running = state.running;
            status.pid = state.pid;
            status.restarts = state.restarts;
            status.failed = state.failed;
            status.since = state.since.map(rfc3339)
        }
        if status.failed.is_none() && instance.enable {
            status.failed = self
                .failures
                .lock()
                .expect("instance failures lock")
                .get(&instance.key)
                .cloned();
        }
        status
    }

    /// Stops everything under a bounded drain deadline.
    pub async fn stop_all(&self) {
        let _op = self.op_lock.lock().await;
        let instances = std::mem::take(&mut *self.supervisors.lock().expect("supervisors lock"));
        let mut stopping = tokio::task::JoinSet::new();
        for instance in instances.into_values() {
            stopping.spawn(async move {
                let _ = instance.process.stop().await;
                drop(instance);
            });
        }
        while stopping.join_next().await.is_some() {}
    }

    pub(crate) fn abort_all(&self) {
        self.supervisors.lock().expect("supervisors lock").clear();
    }

    /// 「恢复默认配置」: delete every instance's data directory (shared
    /// directories' contents are untouched) and keep the installed program.
    pub fn reset_data(&self, keys: &[String]) {
        for key in keys {
            if !crate::validate::safe_key(key) {
                continue;
            }
            let dir = self.data_dir(key);
            if dir.exists() {
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
        self.supervisors.lock().expect("supervisors lock").clear();
    }
}

pub(crate) fn trusted_program(path: Option<&Path>, config_dir: &Path) -> Result<PathBuf, String> {
    let path = path
        .filter(|path| path.is_absolute())
        .and_then(|path| path.canonicalize().ok())
        .ok_or_else(|| "File Browser requires an explicit absolute binPath".to_owned())?;
    if !path.is_file() {
        return Err("File Browser binPath must name an executable file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = config_dir
            .metadata()
            .map_err(|error| error.to_string())?
            .uid();
        for component in path.ancestors() {
            let metadata = component.metadata().map_err(|error| error.to_string())?;
            let mode = metadata.mode();
            let sticky_directory = metadata.is_dir() && mode & 0o1000 != 0;
            if (metadata.uid() != 0 && metadata.uid() != owner)
                || (mode & 0o022 != 0 && !sticky_directory)
                || (metadata.is_file() && (mode & 0o111 == 0 || mode & 0o6000 != 0))
            {
                return Err(
                    "File Browser binPath permissions do not allow trusted execution".into(),
                );
            }
        }
    }
    #[cfg(not(unix))]
    let _ = config_dir;
    Ok(path)
}

fn rfc3339(time: std::time::SystemTime) -> String {
    let seconds = time
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    match time::OffsetDateTime::from_unix_timestamp(seconds) {
        Ok(time) => time
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default(),
        Err(_) => String::new(),
    }
}
