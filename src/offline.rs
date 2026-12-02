//! The `fgate rollback` command: hand a rollback request to a running
//! instance, or apply it offline when nobody claims the file in time.

use std::{
    io::{BufRead, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result, bail, ensure};
use fg_config::{
    ConfigStore, DEFAULT_HISTORY_KEEP,
    confirm::GuardedRollbackPhase,
    rollback::{self, RollbackRequest},
};

/// How long to wait for a running instance to claim the request; must
/// exceed the service's two-second maintenance poll.
const CLAIM_WAIT: Duration = Duration::from_secs(6);
const CLAIM_POLL: Duration = Duration::from_millis(200);
const REQUEST_FILE: &str = "rollback-request.state";

pub struct RollbackOptions {
    pub config_dir: PathBuf,
    pub list: bool,
    pub list_config: Option<String>,
    pub pending: bool,
    pub restart: bool,
    pub last: bool,
    pub config: Option<String>,
    pub version: Option<String>,
    pub yes: bool,
}

/// Runs the rollback command; the return value is the process exit code.
pub fn run(options: RollbackOptions) -> Result<i32> {
    let RollbackOptions {
        config_dir,
        list,
        list_config,
        pending,
        restart,
        last,
        config,
        version,
        yes,
    } = options;
    ensure_config_directory(&config_dir)?;
    if let Some(name) = list_config {
        let (versions, truncated) = ConfigStore::recent_history_versions_at(&config_dir, &name)?;
        if versions.is_empty() {
            println!("配置 {name} 没有可回滚的配置历史");
        } else {
            println!("配置 {name}");
            println!("{:<28} 字节", "版本");
            for version in versions {
                println!("{:<28} {}", version.id, version.size);
            }
            if truncated {
                println!("仅显示最近 {DEFAULT_HISTORY_KEEP} 条，另有更早版本。");
            }
        }
        return Ok(0);
    }
    let store = ConfigStore::open(&config_dir)?;
    if list {
        list_candidates(&candidates(&store)?);
        list_guarded_candidate(&store);
        return Ok(0);
    }
    if pending {
        ensure!(!restart || cfg!(unix), "--pending --restart 仅支持 Unix");
        let generation = store
            .pending_generation()?
            .context("没有可回滚的待确认变更")?;
        if !yes && !confirm("回滚待确认变更")? {
            println!("已取消");
            return Ok(0);
        }
        if restart {
            ensure!(
                store.schedule_guarded_restart(&generation)?,
                "当前没有可通过重启回滚的已生效守护配置"
            );
            println!(
                "已登记回滚与重启请求。运行中的实例核验后将重启，离线实例将在下次启动时恢复。"
            );
        } else {
            ensure!(
                store.schedule_guarded_rollback(&generation)?,
                "待确认变更已改变或不支持命令行登记回滚"
            );
            println!("已安排在下次启动时回滚待确认变更");
        }
        return Ok(0);
    }
    let Some(candidate) = select(&store, last, config, version)? else {
        return Ok(0);
    };
    let name = format!(
        "配置 {} 到 {}",
        candidate.config,
        candidate
            .version
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default()
    );
    if !yes && !confirm(&format!("回滚 {name}"))? {
        println!("已取消");
        return Ok(0);
    }
    rollback::write_request(store.dir(), &candidate)?;
    copy_account_owner(store.dir());
    println!("回滚请求已提交：{name}");
    let request_path = store.dir().join(REQUEST_FILE);
    let deadline = std::time::Instant::now() + CLAIM_WAIT;
    while std::time::Instant::now() < deadline {
        if !request_path.exists() {
            println!("已交给运行中的实例处理，正在重启");
            return Ok(0);
        }
        std::thread::sleep(CLAIM_POLL);
    }
    // Nobody claimed the file: take it back and apply it here, offline.
    let Some(request) = rollback::take_request(store.dir())? else {
        println!("已交给运行中的实例处理，正在重启");
        return Ok(0);
    };
    let summary = rollback::apply_offline(&store, request)?;
    println!("{summary}");
    println!("已直接改写配置文件，下次启动生效；改写前的内容保存在配置历史中");
    Ok(0)
}

/// Refuses directories that are clearly not a FerrumGate configuration
/// directory, before opening (and thereby creating) anything.
fn ensure_config_directory(dir: &Path) -> Result<()> {
    let known = ["ferrumgate.json", "account.json", "gateway_origins.json"];
    if dir.is_dir() && known.iter().any(|file| dir.join(file).is_file()) {
        return Ok(());
    }
    bail!(
        "{} 不是 FerrumGate 的配置目录（未找到 {}）",
        dir.display(),
        known.join(" / ")
    )
}

/// Collects the newest archived version of every top-level configuration,
/// ordered by name for stable display and selection.
fn candidates(store: &ConfigStore) -> Result<Vec<RollbackRequest>> {
    let mut candidates = Vec::new();
    let created = time::OffsetDateTime::now_utc();
    for entry in std::fs::read_dir(store.dir()).context("list the configuration directory")? {
        let entry = entry.context("list the configuration directory")?;
        let path = entry.path();
        if !path.extension().is_some_and(|ext| ext == "json") {
            continue;
        }
        let Some(name) = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .map(str::to_owned)
        else {
            continue;
        };
        if let Some(newest) = store.newest_version_id(&name)? {
            candidates.push(RollbackRequest {
                config: name,
                version: Some(newest),
                last: false,
                pending: false,
                created_at: created,
            });
        }
    }
    candidates.sort_unstable_by(|a, b| a.config.cmp(&b.config));
    Ok(candidates)
}

fn list_candidates(candidates: &[RollbackRequest]) {
    if candidates.is_empty() {
        println!("没有可回滚的配置历史");
        return;
    }
    println!(
        "{:<4} {:<24} {}",
        "#",
        "配置".to_owned(),
        "最近版本".to_owned()
    );
    for (index, candidate) in candidates.iter().enumerate() {
        println!(
            "{:<4} {:<24} {}",
            index + 1,
            candidate.config,
            candidate
                .version
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_default()
        );
    }
}

fn list_guarded_candidate(store: &ConfigStore) {
    match store.guarded_rollback_summary(SystemTime::now()) {
        Ok(Some(summary)) => {
            let phase = match summary.phase {
                GuardedRollbackPhase::AwaitingRestart => "尚未重启生效",
                GuardedRollbackPhase::AwaitingConfirmation => "等待确认",
                GuardedRollbackPhase::Expired => "确认已超时",
            };
            let scheduled = if summary.scheduled {
                "已登记"
            } else {
                "未登记"
            };
            let subject = match summary.config {
                fg_config::confirm::GuardedConfig::Settings => "守护设置候选",
                fg_config::confirm::GuardedConfig::Webservice => "守护 Web 监听候选",
                fg_config::confirm::GuardedConfig::Portforward => "守护端口转发候选",
                fg_config::confirm::GuardedConfig::Protoroute => "守护协议分流候选",
            };
            println!("{subject}：{phase}");
            println!("下次启动回滚：{scheduled}");
            if summary.restart_requested {
                println!("运行实例重启请求：已登记");
            }
        }
        Ok(None) => {}
        Err(_) => eprintln!("无法核对守护配置候选状态。"),
    }
}

fn select(
    store: &ConfigStore,
    last: bool,
    config: Option<String>,
    version: Option<String>,
) -> Result<Option<RollbackRequest>> {
    if last {
        // Version ids are timestamp strings, so lexicographic order is time
        // order across configurations as well.
        let newest = candidates(store)?
            .into_iter()
            .max_by(|a, b| a.version.cmp(&b.version))
            .context("没有可回滚的配置历史")?;
        return Ok(Some(newest));
    }
    match (config, version) {
        (Some(name), Some(version)) => {
            let id = version
                .parse()
                .with_context(|| format!("无效的版本号 {version}"))?;
            ensure!(
                store.history_version_exists(&name, &id)?,
                "配置 {name} 没有版本 {version}"
            );
            Ok(Some(RollbackRequest {
                config: name,
                version: Some(id),
                last: false,
                pending: false,
                created_at: time::OffsetDateTime::now_utc(),
            }))
        }
        (None, None) => {
            let candidates = candidates(store)?;
            if candidates.is_empty() {
                println!("没有可回滚的配置历史");
                return Ok(None);
            }
            list_candidates(&candidates);
            print!("输入序号回滚（回车取消）：");
            std::io::stdout().flush()?;
            let mut line = String::new();
            std::io::stdin().lock().read_line(&mut line)?;
            let choice = line.trim();
            if choice.is_empty() {
                println!("已取消");
                return Ok(None);
            }
            let index: usize = choice
                .parse()
                .with_context(|| format!("无效的序号 {choice}"))?;
            candidates
                .get(index.wrapping_sub(1))
                .cloned()
                .map(Some)
                .with_context(|| format!("序号 {index} 超出范围"))
        }
        _ => bail!("--config 与 --version 需要同时提供"),
    }
}

fn confirm(what: &str) -> Result<bool> {
    print!("输入 yes {what}：");
    std::io::stdout().flush()?;
    let mut line = String::new();
    let read = std::io::stdin().lock().read_line(&mut line)?;
    if read == 0 {
        println!("（非交互环境请使用 --yes）");
        return Ok(false);
    }
    Ok(line.trim() == "yes")
}

/// The command line may run as root while the service runs as another user;
/// the request file must stay readable for it.
#[cfg(unix)]
fn copy_account_owner(dir: &Path) {
    use std::os::unix::fs::{MetadataExt, chown};

    let Ok(account) = std::fs::metadata(dir.join("account.json")) else {
        return;
    };
    let _ = chown(
        dir.join(REQUEST_FILE),
        Some(account.uid()),
        Some(account.gid()),
    );
}

#[cfg(not(unix))]
fn copy_account_owner(_dir: &Path) {}
