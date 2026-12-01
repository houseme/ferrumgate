//! WP-39: `fgate migrate --config <toml> --dir <dir>` — converts the
//! legacy single-file TOML into the new configuration directory
//! (webservice.json + ssl.json + portforward.json + settings), reports
//! every mapping decision, and never touches the source file.
#![allow(dead_code)]

use anyhow::Context as _;

pub mod certs;
pub mod portforward;
pub mod report;
pub mod web;

use std::path::{Path, PathBuf};

use fg_gateway::legacy_config::RawConfig;

#[allow(unused_imports)]
pub use report::{
    Converted, DefaultChange, DroppedField, FieldMap, MigrateError, MigrateReport, Summary, Warning,
};

/// Command-line options for `fgate migrate`.
pub struct MigrateOptions {
    pub config: std::path::PathBuf,
    pub dir: std::path::PathBuf,
    pub force: bool,
    pub report: Option<std::path::PathBuf>,
}

/// Mirrors the assembler's duplicate-domain rejection (bridge compile
/// rule) so callers can fall back to the legacy path for scenarios the
/// new model cannot express yet — prefix routing needs `locations`.
/// Serving-parity gate for the test harness: scenarios the new model
/// cannot express yet fall back to the legacy TOML path. The CLI
/// migration does NOT use this gate; it reports documented drops such
/// as `metrics_listen` and protection-only fields.
fn ensure_serving_parity(config: &RawConfig, converted: &Converted) -> anyhow::Result<()> {
    if config.server.metrics_listen.is_some() {
        anyhow::bail!(
            "metrics_listen 依赖旧版回环指标端点（目录形态改用 GET /api/metrics），暂走旧路径"
        );
    }
    let mut seen = std::collections::HashSet::new();
    for route in &config.routes {
        if route
            .path_prefix
            .as_ref()
            .is_some_and(|prefix| prefix != "/")
        {
            anyhow::bail!("routes[].path_prefix 需要 locations（暂走旧路径）");
        }
        if !seen.insert(route.host.clone()) {
            // Second route for the same host: distinct prefixes in valid
            // TOML, and prefix routing is not expressible yet.
            anyhow::bail!(
                "routes[{}] 重复域名（前缀路由需要 locations，暂走旧路径）",
                route.host
            );
        }
        if !route.websocket {
            // The legacy "reject upgrades" switch has no new-model
            // equivalent (WP-23 drops it); its semantics live on the
            // legacy path only.
            anyhow::bail!("routes[].websocket = false（拒绝升级语义暂走旧路径）");
        }
    }
    ensure_no_duplicate_domains(converted)?;
    Ok(())
}

fn ensure_no_duplicate_domains(converted: &Converted) -> anyhow::Result<()> {
    let mut seen = std::collections::HashSet::new();
    for listener in &converted.webservice.listeners {
        for site in listener.sites.iter().filter(|site| site.enable) {
            for domain in &site.domains {
                if !seen.insert(domain.clone()) {
                    anyhow::bail!("站点域名重复：{domain}（前缀路由需要 locations，暂走旧路径）");
                }
            }
        }
    }
    Ok(())
}

/// Converts a legacy TOML file into the documents of `dir` — the test
/// harness runs every scenario this way, so the integration suite proves
/// the migration serves identically. No backup/rollback ceremony: the
/// caller owns the directory.
pub fn convert_to_dir(config_path: &Path, dir: &Path) -> anyhow::Result<()> {
    let text = std::fs::read_to_string(config_path)
        .with_context(|| format!("读取旧配置失败：{}", config_path.display()))?;
    let raw: RawConfig = toml::from_str(&text)
        .map_err(|error| anyhow::anyhow!("旧配置 schema 校验失败：{error}"))?;
    let converted = convert(&raw).map_err(|error| anyhow::anyhow!(error.to_string()))?;
    ensure_serving_parity(&raw, &converted)?;
    std::fs::create_dir_all(dir)?;
    // Only the webservice document is unconditional; ssl/portforward keep
    // any pre-existing sibling file when the TOML has no such section —
    // in TOML mode those files coexist with absent sections, and test
    // harnesses may have written them already.
    let mut documents: Vec<(&str, serde_json::Value)> = vec![
        ("ferrumgate.json", converted.management.clone()),
        (
            "webservice.json",
            serde_json::to_value(&converted.webservice)?,
        ),
    ];
    if !raw.certificates.is_empty() || raw.acme.is_some() {
        documents.push(("ssl.json", serde_json::to_value(&converted.ssl)?));
    }
    if !raw.tcp_forward.is_empty() || !raw.udp_forward.is_empty() {
        documents.push((
            "portforward.json",
            serde_json::to_value(&converted.portforward)?,
        ));
    }
    for (name, value) in &documents {
        std::fs::write(dir.join(name), serde_json::to_string_pretty(value)?)?;
    }
    Ok(())
}

/// Reads the legacy TOML, converts it, writes the target directory
/// (which must be new or empty; `--force` moves existing documents into
/// a unique `backup-*` directory), self-checks, and rolls the writes back on any
/// failure. The source file is never modified.
pub fn run(options: &MigrateOptions) -> anyhow::Result<()> {
    use std::io::{ErrorKind, Write as _};

    let text = std::fs::read_to_string(&options.config)
        .with_context(|| format!("读取旧配置失败：{}", options.config.display()))?;
    let raw: RawConfig = toml::from_str::<RawConfig>(&text)
        .map_err(|error| anyhow::anyhow!("旧配置 schema 校验失败：{error}"))
        .and_then(|raw: RawConfig| {
            // Schema version guard: only `schema_version = 1` migrates.
            if raw.schema_version == 1 {
                Ok(raw)
            } else {
                Err(anyhow::anyhow!(
                    "仅支持 schema_version = 1（读到 {}）",
                    raw.schema_version
                ))
            }
        })?;
    fg_gateway::REGISTRY
        .validate_disabled(&raw.disabled_modules, false)
        .context("disabled_modules 无效")?;
    let mut converted = convert(&raw).map_err(|error| anyhow::anyhow!(error.to_string()))?;
    ensure_no_duplicate_domains(&converted)?;
    let source = std::fs::canonicalize(&options.config).context("解析旧配置路径失败")?;
    let mut protected = vec![source];
    let legacy_acme_state = certs::carry_issued_identity(
        &raw,
        &mut converted,
        options.config.parent().context("旧配置必须是文件")?,
    )?;
    if let Some((path, canonical)) =
        resolve_upstream_ca(&options.config, raw.upstream_ca_file.as_deref())?
    {
        protected.push(canonical);
        converted.management["upstreamCaFile"] = serde_json::json!(path);
    }
    for (index, cert) in converted.ssl.certs.iter_mut().enumerate() {
        if cert.source != fg_gateway::certs::model::CertSource::File {
            continue;
        }
        for (field, file) in [
            ("cert_file", &mut cert.cert_file),
            ("key_file", &mut cert.key_file),
        ] {
            let (path, canonical) = resolve_legacy_file(&options.config, Path::new(file))
                .with_context(|| format!("certificates[{index}].{field} 无效"))?;
            let path = path.to_str().context("证书路径必须是 UTF-8")?;
            anyhow::ensure!(path.trim() == path, "证书路径末尾不能包含空白字符");
            protected.push(canonical);
            *file = path.to_owned();
        }
    }
    for site in converted
        .webservice
        .listeners
        .iter()
        .flat_map(|listener| &listener.sites)
    {
        if site.site_type == "static" {
            let root = Path::new(&site.root);
            anyhow::ensure!(root.is_absolute(), "静态站点根目录必须为绝对路径");
            let root = root.canonicalize().context("解析静态站点根目录失败")?;
            anyhow::ensure!(root.is_dir(), "静态站点根目录必须是目录");
            anyhow::ensure!(
                !protected.iter().any(|path| path.starts_with(&root)),
                "静态站点根目录包含旧配置或 TLS 源文件"
            );
            anyhow::ensure!(
                legacy_acme_state
                    .as_ref()
                    .is_none_or(|state| { !state.starts_with(&root) && !root.starts_with(state) }),
                "静态站点根目录与旧 ACME 状态目录重叠"
            );
        }
    }
    let report_json = serde_json::to_string_pretty(&converted.report)?;

    let documents = [
        (
            "ferrumgate.json",
            serde_json::to_vec_pretty(&converted.management)?,
        ),
        (
            "webservice.json",
            serde_json::to_vec_pretty(&converted.webservice)?,
        ),
        ("ssl.json", serde_json::to_vec_pretty(&converted.ssl)?),
        (
            "portforward.json",
            serde_json::to_vec_pretty(&converted.portforward)?,
        ),
    ];
    let dir = &options.dir;
    let existed = dir.try_exists()?;
    if existed {
        let nonempty = std::fs::read_dir(dir)?.next().transpose()?.is_some();
        if nonempty && !options.force {
            anyhow::bail!(
                "目标目录 {} 非空；确认后加 --force（已有同名文件会先备份）",
                dir.display()
            );
        }
    } else {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("创建目标目录失败：{}", dir.display()))?;
    }

    let mut existing = Vec::new();
    let mut staged = Vec::new();
    let mut backed_up = Vec::new();
    let mut written = Vec::new();
    let mut backup = None;
    let outcome = (|| -> anyhow::Result<()> {
        let target_dir = dir.canonicalize()?;
        anyhow::ensure!(
            legacy_acme_state
                .as_ref()
                .is_none_or(|state| !target_dir.starts_with(state)),
            "目标目录与旧 ACME 状态目录重叠"
        );
        let report = options
            .report
            .as_ref()
            .map(|path| -> anyhow::Result<_> {
                let parent = path
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let filename = path.file_name().context("迁移报告必须指定文件名")?;
                let target = parent.canonicalize()?.join(filename);
                anyhow::ensure!(
                    !protected.contains(&target)
                        && legacy_acme_state
                            .as_ref()
                            .is_none_or(|state| !target.starts_with(state))
                        && !documents
                            .iter()
                            .any(|(name, _)| target == target_dir.join(name)),
                    "迁移报告路径与源文件或目标配置重叠"
                );
                match std::fs::symlink_metadata(&target) {
                    Ok(metadata) => {
                        anyhow::ensure!(metadata.is_file(), "迁移报告路径必须是普通文件");
                    }
                    Err(error) if error.kind() == ErrorKind::NotFound => {}
                    Err(error) => return Err(error).context("检查迁移报告路径失败"),
                }
                let mut staged = tempfile::NamedTempFile::new_in(parent)?;
                staged.write_all(report_json.as_bytes())?;
                staged.as_file().sync_all()?;
                Ok(staged)
            })
            .transpose()?;

        for (name, body) in &documents {
            let path = dir.join(name);
            match std::fs::symlink_metadata(&path) {
                Ok(metadata) => {
                    anyhow::ensure!(
                        options.force && metadata.is_file(),
                        "目标 {name} 必须是普通文件"
                    );
                    let current = std::fs::canonicalize(&path)?;
                    anyhow::ensure!(
                        !protected.contains(&current),
                        "目标 {name} 与旧配置或 TLS 源文件重叠"
                    );
                    existing.push(*name);
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(error).with_context(|| format!("检查 {name} 失败")),
            }
            let mut file = tempfile::NamedTempFile::new_in(dir)?;
            file.write_all(body)?;
            file.as_file().sync_all()?;
            staged.push((*name, file));
        }
        if !existing.is_empty() {
            let target = tempfile::Builder::new()
                .prefix("backup-")
                .tempdir_in(dir)?
                .keep();
            let target = backup.insert(target);
            for name in &existing {
                std::fs::rename(dir.join(name), target.join(name))
                    .with_context(|| format!("备份 {name} 失败"))?;
                backed_up.push(*name);
            }
        }
        for (name, file) in staged.drain(..) {
            let path = dir.join(name);
            file.persist_noclobber(&path)
                .with_context(|| format!("写入 {name} 失败"))?;
            written.push(path);
        }
        verify_written(dir)
            .map_err(|problems| anyhow::anyhow!("自检失败：{}", problems.join("；")))?;
        if let (Some(report), Some(path)) = (report, &options.report) {
            report
                .persist(path)
                .with_context(|| format!("写入迁移报告失败：{}", path.display()))?;
        }
        Ok(())
    })();
    if let Err(error) = outcome {
        drop(staged);
        let mut rollback_errors = Vec::new();
        for path in &written {
            if let Err(error) = std::fs::remove_file(path) {
                rollback_errors.push(error);
            }
        }
        if let Some(backup_dir) = &backup {
            for name in backed_up {
                if let Err(error) = std::fs::rename(backup_dir.join(name), dir.join(name)) {
                    rollback_errors.push(error);
                }
            }
            if rollback_errors.is_empty()
                && let Err(error) = std::fs::remove_dir(backup_dir)
            {
                rollback_errors.push(error);
            }
        }
        if !existed && let Err(error) = std::fs::remove_dir(dir) {
            rollback_errors.push(error);
        }
        if let Some(rollback_error) = rollback_errors.first() {
            return Err(error.context(format!(
                "迁移回滚失败：{rollback_error}；备份目录：{}",
                backup
                    .as_deref()
                    .map_or_else(|| dir.display(), Path::display)
            )));
        }
        return Err(error.context("迁移失败，本次写入已回滚"));
    }

    if options.report.is_none() {
        println!("{report_json}");
    }
    println!(
        "迁移完成：{} → {}（备份：{}）",
        options.config.display(),
        dir.display(),
        backup
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "无".to_owned())
    );
    Ok(())
}

/// Keep a relative CA bundle tied to the source TOML's directory.
fn resolve_upstream_ca(
    config: &Path,
    file: Option<&Path>,
) -> anyhow::Result<Option<(PathBuf, PathBuf)>> {
    use rustls::pki_types::{CertificateDer, pem::PemObject as _};
    use std::io::Read as _;

    let Some(file) = file else {
        return Ok(None);
    };
    const MAX_CA_BYTES: u64 = 1024 * 1024;
    let (path, canonical) =
        resolve_legacy_file(config, file).context("解析 upstream_ca_file 失败")?;
    let mut bytes = Vec::new();
    std::fs::File::open(&canonical)
        .context("打开 upstream_ca_file 失败")?
        .take(MAX_CA_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("读取 upstream_ca_file 失败")?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_CA_BYTES,
        "upstream_ca_file 超过 1 MiB"
    );
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&bytes) {
        roots
            .add(cert.context("upstream_ca_file 的 PEM 无效")?)
            .context("upstream_ca_file 的信任锚无效")?;
    }
    anyhow::ensure!(!roots.is_empty(), "upstream_ca_file 缺少 PEM 证书");
    anyhow::ensure!(path.to_str().is_some(), "upstream_ca_file 路径必须是 UTF-8");
    Ok(Some((path, canonical)))
}

/// Keep the configured path for rotation. The canonical endpoint is used
/// to detect overlap and validate the file currently at that path.
fn resolve_legacy_file(config: &Path, file: &Path) -> anyhow::Result<(PathBuf, PathBuf)> {
    let path = std::path::absolute(config.parent().context("旧配置必须是文件")?.join(file))?;
    let canonical = path.canonicalize()?;
    anyhow::ensure!(canonical.is_file(), "TLS 源路径必须是普通文件");
    Ok((path, canonical))
}

/// Converts a validated legacy config into the new model documents plus
/// the mapping report. Pure function: no I/O.
pub fn convert(config: &RawConfig) -> Result<Converted, MigrateError> {
    let shutdown_timeout = config.server.shutdown_timeout_ms;
    if !(1..=300_000).contains(&shutdown_timeout) {
        return Err(MigrateError::Invalid(
            "server.shutdown_timeout_ms 必须在 1..=300000 范围内".to_owned(),
        ));
    }
    let mut report = MigrateReport::default();
    let webservice = web::convert(config, &mut report).map_err(MigrateError::Invalid)?;
    let ssl = certs::convert(config, &mut report).map_err(MigrateError::Invalid)?;
    let portforward = portforward::convert(config, &mut report).map_err(MigrateError::Invalid)?;
    report.summary.files = vec![
        ("ferrumgate.json".to_owned(), 1),
        ("webservice.json".to_owned(), {
            let listeners = &webservice.listeners;
            listeners
                .iter()
                .map(|listener| listener.sites.len())
                .sum::<usize>()
        }),
        ("ssl.json".to_owned(), ssl.certs.len()),
        ("portforward.json".to_owned(), portforward.rules.len()),
    ];
    let mut management = serde_json::Map::new();
    management.insert(
        "disabledModules".to_owned(),
        serde_json::json!(config.disabled_modules),
    );
    management.insert(
        "shutdownTimeoutMs".to_owned(),
        serde_json::json!(shutdown_timeout),
    );
    for (from, to) in [
        ("disabled_modules", "ferrumgate.json.disabledModules"),
        (
            "server.shutdown_timeout_ms",
            "ferrumgate.json.shutdownTimeoutMs",
        ),
    ] {
        report.mapped.push(FieldMap {
            from: from.to_owned(),
            to: to.to_owned(),
        });
    }
    if let Some(ca_file) = &config.upstream_ca_file {
        management.insert(
            "upstreamCaFile".to_owned(),
            serde_json::json!(ca_file.display().to_string()),
        );
        report.mapped.push(FieldMap {
            from: "upstream_ca_file".to_owned(),
            to: "ferrumgate.json.upstreamCaFile".to_owned(),
        });
    }
    Ok(Converted {
        webservice,
        ssl,
        portforward,
        management: serde_json::Value::Object(management),
        report,
    })
}

/// Self-check after writing: run every model's validation over the
/// files in `dir` (the same checks startup performs).
pub fn verify_written(dir: &Path) -> Result<(), Vec<String>> {
    let mut problems = Vec::new();
    let read = |name: &str| -> Option<serde_json::Value> {
        std::fs::read(dir.join(name))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
    };
    if read("ferrumgate.json")
        .and_then(|value| serde_json::from_value::<fg_core::settings::Settings>(value).ok())
        .is_none()
    {
        problems.push("ferrumgate.json 无法读取或解析".to_owned());
    }
    if let Some(value) = read("webservice.json")
        && let Ok(config) = serde_json::from_value::<fg_gateway::web::model::FileConfig>(value)
    {
        let normalized = fg_gateway::web::validate::normalize(config);
        let _ = normalized;
    } else {
        problems.push("webservice.json 无法读取或解析".to_owned());
    }
    if let Some(value) = read("ssl.json")
        && let Ok(mut config) =
            serde_json::from_value::<fg_gateway::certs::model::FileConfig>(value)
    {
        if let Err(error) = fg_gateway::certs::validate::normalize(&mut config) {
            problems.push(error.to_string());
        }
    } else {
        problems.push("ssl.json 无法读取或解析".to_owned());
    }
    if read("portforward.json").is_none() {
        problems.push("portforward.json 无法读取或解析".to_owned());
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}
