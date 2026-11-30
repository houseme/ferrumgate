//! Pure validation, normalization, secret merging, and reference helpers (WP-60).

use std::collections::HashSet;

use anyhow::{Result, bail, ensure};
use serde_json::{Value, json};
use url::Url;

use crate::model::{ContainerSpec, RegistryLogin, Settings, limits};

/// Normalizes persisted settings (trims whitespace, applies default host, strips duplicate mirrors).
pub fn normalize_settings(mut settings: Settings) -> Settings {
    settings.host = settings.host.trim().to_owned();
    if settings.host.is_empty() {
        settings.host = limits::DEFAULT_HOST.to_owned();
    }

    let mut seen_mirrors = HashSet::new();
    let mut clean_mirrors = Vec::new();
    for m in settings.mirrors {
        let trimmed = m.trim().trim_end_matches('/').to_owned();
        if !trimmed.is_empty() && seen_mirrors.insert(trimmed.to_ascii_lowercase()) {
            clean_mirrors.push(trimmed);
        }
    }
    settings.mirrors = clean_mirrors;

    for reg in &mut settings.registries {
        reg.server = normalize_registry_host(&reg.server);
        reg.username = reg.username.trim().to_owned();
    }
    settings
}

/// Validates normalized `Settings`.
pub fn validate_settings(settings: &Settings) -> Result<()> {
    validate_host(&settings.host)?;

    ensure!(
        settings.mirrors.len() <= limits::MAX_MIRRORS,
        "镜像加速地址数量超过上限 ({})",
        limits::MAX_MIRRORS
    );
    for mirror in &settings.mirrors {
        validate_mirror_url(mirror)?;
    }

    ensure!(
        settings.registries.len() <= limits::MAX_REGISTRIES,
        "镜像仓库账号数量超过上限 ({})",
        limits::MAX_REGISTRIES
    );
    let mut seen_servers = HashSet::new();
    for reg in &settings.registries {
        validate_registry_login(reg)?;
        let key = format!(
            "{}::{}",
            reg.server.to_ascii_lowercase(),
            reg.username.to_ascii_lowercase()
        );
        ensure!(
            seen_servers.insert(key),
            "存在重复的仓库凭据: {}",
            reg.server
        );
    }

    ensure!(
        settings.auto_check_hours <= 24 * 30,
        "自动检查周期不能超过 720 小时"
    );
    Ok(())
}

/// Validates the Docker Engine host URI (`unix://`, `tcp://`, `http://`, `https://`).
pub fn validate_host(host: &str) -> Result<()> {
    let host = host.trim();
    ensure!(!host.is_empty(), "Docker 地址不能为空");
    if let Some(path) = host.strip_prefix("unix://") {
        ensure!(!path.is_empty(), "Unix 套接字路径不能为空");
        ensure!(
            path.starts_with('/'),
            "Unix 套接字路径必须为绝对路径: {host}"
        );
        ensure!(!path.contains('\0'), "Unix 套接字路径不能包含 NUL 字符");
        return Ok(());
    }
    if host.starts_with("tcp://") || host.starts_with("http://") || host.starts_with("https://") {
        let parsed = Url::parse(host).map_err(|e| anyhow::anyhow!("Docker 地址无效: {e}"))?;
        let scheme = parsed.scheme();
        ensure!(
            matches!(scheme, "tcp" | "http" | "https"),
            "不支持的 Docker 地址协议: {scheme}"
        );
        ensure!(
            parsed.host_str().is_some_and(|h| !h.is_empty()),
            "Docker 地址缺少主机名: {host}"
        );
        return Ok(());
    }
    bail!("Docker 地址协议必须为 unix://、tcp://、http:// 或 https://: {host}");
}

/// Validates a registry mirror URL or registry host (e.g. `https://mirror.example.com` or `mirror.example.com:5000`).
pub fn validate_mirror_url(mirror: &str) -> Result<()> {
    let trimmed = mirror.trim();
    ensure!(!trimmed.is_empty(), "镜像加速地址不能为空");
    ensure!(
        !trimmed.chars().any(char::is_whitespace),
        "镜像加速地址不能包含空白字符: {trimmed}"
    );
    ensure!(
        !trimmed.contains(".."),
        "镜像加速地址包含非法路径片段: {trimmed}"
    );
    let to_parse = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("https://{trimmed}")
    };
    let parsed = Url::parse(&to_parse).map_err(|e| anyhow::anyhow!("镜像加速地址无效: {e}"))?;
    ensure!(
        matches!(parsed.scheme(), "http" | "https"),
        "镜像加速地址仅支持 http 或 https 协议: {trimmed}"
    );
    ensure!(
        parsed.host_str().is_some_and(|h| !h.is_empty()),
        "镜像加速地址缺少主机名: {trimmed}"
    );
    ensure!(
        parsed.query().is_none() && parsed.fragment().is_none(),
        "镜像加速地址不能包含查询参数或片段: {trimmed}"
    );
    Ok(())
}

/// Validates a single registry credential entry.
pub fn validate_registry_login(reg: &RegistryLogin) -> Result<()> {
    let server = reg.server.trim();
    ensure!(!server.is_empty(), "仓库地址不能为空");
    ensure!(
        !server.chars().any(char::is_whitespace),
        "仓库地址不能包含空白字符: {server}"
    );
    ensure!(!server.contains(".."), "仓库地址包含非法路径片段: {server}");
    let to_parse = if server.contains("://") {
        server.to_owned()
    } else {
        format!("https://{server}")
    };
    let parsed = Url::parse(&to_parse).map_err(|e| anyhow::anyhow!("仓库地址无效: {e}"))?;
    ensure!(
        parsed.host_str().is_some_and(|h| !h.is_empty()),
        "仓库地址缺少主机名: {server}"
    );
    ensure!(!reg.username.trim().is_empty(), "仓库用户名不能为空");
    Ok(())
}

/// Returns a copy of `settings` with non-empty registry passwords replaced by `********`.
pub fn mask_settings(settings: &Settings) -> Settings {
    let mut out = settings.clone();
    for reg in &mut out.registries {
        if !reg.password.is_empty() {
            reg.password = limits::MASKED_SECRET.to_owned();
        }
    }
    out
}

/// Merges incoming `Settings` with `existing`: any registry entry whose incoming password
/// is empty or `********` retains the existing password for the same `(server, username)`
/// (or matching `server` when unique).
pub fn merge_settings(existing: &Settings, incoming: Settings) -> Settings {
    let mut merged = normalize_settings(incoming);
    for reg in &mut merged.registries {
        if reg.password.is_empty() || reg.password == limits::MASKED_SECRET {
            let found = existing
                .registries
                .iter()
                .find(|old| {
                    old.server.eq_ignore_ascii_case(&reg.server) && old.username == reg.username
                })
                .or_else(|| {
                    existing
                        .registries
                        .iter()
                        .find(|old| old.server.eq_ignore_ascii_case(&reg.server))
                });
            if let Some(old) = found {
                reg.password = old.password.clone();
            } else if reg.password == limits::MASKED_SECRET {
                reg.password.clear();
            }
        }
    }
    merged
}

/// Normalizes a registry server address to bare `host[:port]` (lowercase), mapping Docker Hub aliases to `docker.io`.
pub fn normalize_registry_host(server: &str) -> String {
    let mut s = server.trim();
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest;
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest;
    }
    let host = s
        .split('/')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match host.as_str() {
        "" | "index.docker.io" | "registry-1.docker.io" | "registry.hub.docker.com" => {
            "docker.io".to_owned()
        }
        other => other.to_owned(),
    }
}

/// Splits an image reference into `(registry_host, repository, tag_or_digest)`.
///
/// Examples:
/// - `nginx` -> `("docker.io", "library/nginx", "latest")`
/// - `nginx:1.25` -> `("docker.io", "library/nginx", "1.25")`
/// - `ghcr.io/org/app:v2` -> `("ghcr.io", "org/app", "v2")`
/// - `localhost:5000/app@sha256:abc` -> `("localhost:5000", "app", "@sha256:abc")`
pub fn split_image_ref(reference: &str) -> (String, String, String) {
    let reference = reference.trim();
    let (name_part, tag_part) = if let Some((name, digest)) = reference.split_once('@') {
        (name, format!("@{digest}"))
    } else {
        // Only treat `:` as tag separator if it appears after the last `/`.
        let last_slash = reference.rfind('/');
        if let Some(colon) = reference.rfind(':')
            && last_slash.is_none_or(|slash| colon > slash)
        {
            (&reference[..colon], reference[colon + 1..].to_owned())
        } else {
            (reference, "latest".to_owned())
        }
    };

    let (registry, repo) = match name_part.split_once('/') {
        Some((first, rest))
            if first.contains('.') || first.contains(':') || first == "localhost" =>
        {
            (normalize_registry_host(first), rest.to_owned())
        }
        Some(_) => ("docker.io".to_owned(), name_part.to_owned()),
        None => ("docker.io".to_owned(), format!("library/{name_part}")),
    };

    (registry, repo, tag_part)
}

/// Rewrites an image reference to pull through a registry mirror host.
/// Only Docker Hub images are rewritten with mirror prefix unless a mirror explicitly wraps them;
/// mirrors are stripped of scheme and trailing slash.
pub fn mirror_image_ref(mirror: &str, reference: &str) -> String {
    let mirror_host = mirror
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/');
    let (registry, repo, tag) = split_image_ref(reference);
    let suffix = if tag.starts_with('@') {
        tag
    } else {
        format!(":{tag}")
    };
    if registry == "docker.io" {
        format!("{mirror_host}/{repo}{suffix}")
    } else {
        format!("{mirror_host}/{registry}/{repo}{suffix}")
    }
}

/// Finds a matching [`RegistryLogin`] for an image reference.
pub fn find_registry_auth<'a>(
    reference: &str,
    registries: &'a [RegistryLogin],
) -> Option<&'a RegistryLogin> {
    let (registry, _, _) = split_image_ref(reference);
    registries
        .iter()
        .find(|r| normalize_registry_host(&r.server) == registry)
}

/// Validates a Compose project name: strictly `^[a-z0-9][a-z0-9_-]*$` (preventing path traversal).
pub fn validate_compose_project_name(name: &str) -> Result<()> {
    ensure!(!name.is_empty(), "Compose 项目名称不能为空");
    ensure!(
        name.len() <= limits::MAX_COMPOSE_PROJECT_NAME,
        "Compose 项目名称长度不能超过 {} 字符",
        limits::MAX_COMPOSE_PROJECT_NAME
    );
    let bytes = name.as_bytes();
    ensure!(
        bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit(),
        "Compose 项目名称必须以小写字母或数字开头: {name}"
    );
    ensure!(
        bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-'),
        "Compose 项目名称只能包含小写字母、数字、下划线或连字符: {name}"
    );
    Ok(())
}

/// Validates and normalizes an in-container absolute path, preventing NUL or traversal above `/`.
pub fn validate_container_path(path: &str) -> Result<String> {
    ensure!(!path.is_empty(), "路径不能为空");
    ensure!(!path.contains('\0'), "路径不能包含 NUL 字符");
    ensure!(path.starts_with('/'), "容器路径必须为绝对路径: {path}");
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                ensure!(!stack.is_empty(), "路径包含非法越界遍历: {path}");
                stack.pop();
            }
            normal => stack.push(normal),
        }
    }
    if stack.is_empty() {
        Ok("/".to_owned())
    } else {
        Ok(format!("/{}", stack.join("/")))
    }
}

/// Validates that a file's byte length is within the online edit limit (`<= 1 MiB`).
pub fn validate_file_edit_size(size: usize) -> Result<()> {
    ensure!(
        size <= limits::MAX_EDIT_FILE_BYTES,
        "文件大小 {} 字节超过在线编辑上限 ({} 字节)",
        size,
        limits::MAX_EDIT_FILE_BYTES
    );
    Ok(())
}

/// Validates a [`ContainerSpec`] before creating/editing a container.
pub fn validate_container_spec(spec: &ContainerSpec) -> Result<()> {
    let image = spec.image.trim();
    ensure!(!image.is_empty(), "容器镜像不能为空");
    ensure!(
        !image.chars().any(char::is_whitespace),
        "容器镜像名称不能包含空白字符"
    );
    if !spec.name.trim().is_empty() {
        let name = spec.name.trim();
        ensure!(
            name.bytes().enumerate().all(|(i, b)| {
                let valid = b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-');
                if i == 0 {
                    b.is_ascii_alphanumeric()
                } else {
                    valid
                }
            }),
            "容器名称格式非法: {name}"
        );
    }
    for port in &spec.ports {
        ensure!(port.container_port > 0, "容器端口必须大于 0");
        let proto = if port.protocol.is_empty() {
            "tcp"
        } else {
            port.protocol.as_str()
        };
        ensure!(
            matches!(proto, "tcp" | "udp" | "sctp"),
            "不支持的端口协议: {proto}"
        );
    }
    for mount in &spec.mounts {
        ensure!(!mount.source.trim().is_empty(), "挂载源路径/卷名不能为空");
        ensure!(
            mount.target.trim().starts_with('/'),
            "挂载目标路径必须为绝对路径: {}",
            mount.target
        );
    }
    if !spec.restart_policy.is_empty() {
        ensure!(
            matches!(
                spec.restart_policy.as_str(),
                "no" | "always" | "unless-stopped" | "on-failure"
            ),
            "不支持的重启策略: {}",
            spec.restart_policy
        );
    }
    Ok(())
}

/// Converts a high-level [`ContainerSpec`] into a Docker Engine `/containers/create` JSON payload.
pub fn container_spec_to_engine_json(spec: &ContainerSpec) -> Value {
    let mut exposed_ports = serde_json::Map::new();
    let mut port_bindings = serde_json::Map::new();
    for port in &spec.ports {
        let proto = if port.protocol.is_empty() {
            "tcp"
        } else {
            port.protocol.as_str()
        };
        let key = format!("{}/{}", port.container_port, proto);
        exposed_ports.insert(key.clone(), json!({}));
        let host_port = if port.host_port == 0 {
            String::new()
        } else {
            port.host_port.to_string()
        };
        port_bindings
            .entry(key)
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
            .expect("array")
            .push(json!({
                "HostIp": port.host_ip,
                "HostPort": host_port,
            }));
    }

    let binds: Vec<String> = spec
        .mounts
        .iter()
        .map(|m| {
            if m.read_only {
                format!("{}:{}:ro", m.source, m.target)
            } else {
                format!("{}:{}", m.source, m.target)
            }
        })
        .collect();

    let mut host_config = json!({
        "Binds": binds,
        "PortBindings": port_bindings,
        "Privileged": spec.privileged,
    });
    if !spec.network.is_empty() {
        host_config["NetworkMode"] = json!(spec.network);
    }
    if !spec.restart_policy.is_empty() {
        host_config["RestartPolicy"] = json!({
            "Name": spec.restart_policy,
            "MaximumRetryCount": if spec.restart_policy == "on-failure" { 5 } else { 0 },
        });
    }
    if !spec.cap_add.is_empty() {
        host_config["CapAdd"] = json!(spec.cap_add);
    }
    if !spec.cap_drop.is_empty() {
        host_config["CapDrop"] = json!(spec.cap_drop);
    }
    if !spec.devices.is_empty() {
        let devices: Vec<Value> = spec
            .devices
            .iter()
            .map(|d| {
                json!({
                    "PathOnHost": d.path_on_host,
                    "PathInContainer": d.path_in_container,
                    "CgroupPermissions": if d.cgroup_permissions.is_empty() { "rwm" } else { d.cgroup_permissions.as_str() },
                })
            })
            .collect();
        host_config["Devices"] = Value::Array(devices);
    }

    let mut body = json!({
        "Image": spec.image,
        "Env": spec.env,
        "ExposedPorts": exposed_ports,
        "Labels": spec.labels,
        "HostConfig": host_config,
    });
    if !spec.hostname.is_empty() {
        body["Hostname"] = json!(spec.hostname);
    }
    if !spec.user.is_empty() {
        body["User"] = json!(spec.user);
    }
    if !spec.working_dir.is_empty() {
        body["WorkingDir"] = json!(spec.working_dir);
    }
    if !spec.cmd.is_empty() {
        body["Cmd"] = json!(spec.cmd);
    }
    if !spec.entrypoint.is_empty() {
        body["Entrypoint"] = json!(spec.entrypoint);
    }
    if !spec.network.is_empty() && (!spec.ipv4_address.is_empty() || !spec.aliases.is_empty()) {
        let mut endpoint = serde_json::Map::new();
        if !spec.ipv4_address.is_empty() {
            endpoint.insert(
                "IPAMConfig".into(),
                json!({ "IPv4Address": spec.ipv4_address }),
            );
        }
        if !spec.aliases.is_empty() {
            endpoint.insert("Aliases".into(), json!(spec.aliases));
        }
        body["NetworkingConfig"] = json!({
            "EndpointsConfig": {
                spec.network.clone(): Value::Object(endpoint),
            }
        });
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_settings_hosts_and_mirrors() {
        let defaults = Settings::default();
        assert!(validate_settings(&defaults).is_ok());

        for good in [
            "unix:///var/run/docker.sock",
            "tcp://127.0.0.1:2375",
            "http://docker.internal:2375",
            "https://docker.internal:2376",
        ] {
            let s = Settings {
                host: good.into(),
                ..Default::default()
            };
            assert!(validate_settings(&s).is_ok(), "expected valid host: {good}");
        }

        for bad in [
            "",
            "unix://relative.sock",
            "ftp://example.com",
            "ssh://root@host",
            "tcp://",
        ] {
            let s = Settings {
                host: bad.into(),
                ..Default::default()
            };
            assert!(
                validate_settings(&s).is_err(),
                "expected invalid host: {bad}"
            );
        }

        let mut s = Settings {
            mirrors: vec![
                "https://mirror.example.com".into(),
                "hub.mirror.local:5000".into(),
            ],
            ..Default::default()
        };
        assert!(validate_settings(&s).is_ok());

        s.mirrors = vec!["https://mirror.example.com/../evil".into()];
        assert!(validate_settings(&s).is_err());
    }

    #[test]
    fn settings_mask_and_merge_preserves_password() {
        let existing = Settings {
            registries: vec![RegistryLogin {
                server: "ghcr.io".into(),
                username: "alice".into(),
                password: "super-secret-password".into(),
            }],
            ..Settings::default()
        };
        let masked = mask_settings(&existing);
        assert_eq!(masked.registries[0].password, limits::MASKED_SECRET);

        // Sending back masked or empty password preserves original secret.
        let merged = merge_settings(&existing, masked);
        assert_eq!(merged.registries[0].password, "super-secret-password");

        let mut empty_pw = existing.clone();
        empty_pw.registries[0].password = String::new();
        let merged_empty = merge_settings(&existing, empty_pw);
        assert_eq!(merged_empty.registries[0].password, "super-secret-password");

        // Sending a new password overwrites it.
        let mut rotated = existing.clone();
        rotated.registries[0].password = "new-secret".into();
        let merged_new = merge_settings(&existing, rotated);
        assert_eq!(merged_new.registries[0].password, "new-secret");
    }

    #[test]
    fn compose_project_name_prevents_path_traversal() {
        for good in ["app", "my-app_01", "a", "stack-2"] {
            assert!(validate_compose_project_name(good).is_ok(), "{good}");
        }
        for bad in [
            "", "../etc", "a/b", "a\\b", ".hidden", "-dash", "Upper", "a b", "..",
        ] {
            assert!(validate_compose_project_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn container_path_and_file_limit_validation() {
        assert_eq!(
            validate_container_path("/etc/nginx/../app.conf").unwrap(),
            "/etc/app.conf"
        );
        assert!(validate_container_path("/../etc/passwd").is_err());
        assert!(validate_container_path("relative/path").is_err());
        assert!(validate_file_edit_size(limits::MAX_EDIT_FILE_BYTES).is_ok());
        assert!(validate_file_edit_size(limits::MAX_EDIT_FILE_BYTES + 1).is_err());
    }

    #[test]
    fn split_and_mirror_image_refs() {
        assert_eq!(
            split_image_ref("nginx"),
            ("docker.io".into(), "library/nginx".into(), "latest".into())
        );
        assert_eq!(
            split_image_ref("ghcr.io/org/app:v1.2"),
            ("ghcr.io".into(), "org/app".into(), "v1.2".into())
        );
        assert_eq!(
            mirror_image_ref("https://mirror.example.com/", "nginx:1.25"),
            "mirror.example.com/library/nginx:1.25"
        );
        assert_eq!(
            mirror_image_ref("mirror.local:5000", "ghcr.io/org/app:v1"),
            "mirror.local:5000/ghcr.io/org/app:v1"
        );
    }
}
