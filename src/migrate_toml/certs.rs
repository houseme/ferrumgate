//! WP-39 step 3: the certificate mapping — legacy `[[certificates]]` and
//! `[acme]` into `ssl.json` (spec: docs/plan/WP-39-migrate-toml.md §3.3).
#![allow(dead_code)]

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};

use anyhow::Context as _;

use super::report::{Converted, DefaultChange, DroppedField, FieldMap, MigrateReport, Warning};
use fg_gateway::certs::model::{Cert, CertSource, Settings};
use fg_gateway::certs::validate::preflight_acme;
use fg_gateway::legacy_config::RawConfig;
use serde_json::{Value, json};

fn map(from: &str, report: &mut MigrateReport, to: &str) {
    report.mapped.push(FieldMap {
        from: from.to_owned(),
        to: to.to_owned(),
    });
}

fn drop_field(report: &mut MigrateReport, field: &str, reason: &str, hint: &str) {
    report.dropped.push(DroppedField {
        field: field.to_owned(),
        reason_key: reason.to_owned(),
        hint_key: hint.to_owned(),
    });
}

fn file_entry(host: &str, cert_file: &str, key_file: &str) -> Cert {
    Cert {
        remark: host.to_owned(),
        enable: true,
        source: CertSource::File,
        cert_file: cert_file.to_owned(),
        key_file: key_file.to_owned(),
        ..Cert::default()
    }
}

fn acme_entry(
    acme: &Value,
    settings: &mut Settings,
    report: &mut MigrateReport,
) -> Result<Cert, String> {
    let mut params = serde_json::Map::new();
    params.insert("domains".into(), acme["domains"].clone());
    params.insert("email".into(), acme["email"].clone());
    match acme["directory"].as_str() {
        Some(url) => {
            params.insert("ca".into(), json!("custom"));
            params.insert("directoryUrl".into(), json!(url));
        }
        None => {
            params.insert("ca".into(), json!("letsencrypt-staging"));
        }
    }
    let profile = acme["profile"].as_str();
    if let Some(profile) = profile {
        params.insert("profile".into(), json!(profile));
    }
    if acme["eab"].is_object() {
        params.insert("eabKid".into(), acme["eab"]["key_id"].clone());
        drop_field(
            report,
            "acme.eab.hmac_key_file",
            "EAB HMAC 以文件路径保存",
            "迁移后把 HMAC 值直接填入 ssl.json 的 eabHmac",
        );
    }
    if acme["dns01"].is_object() {
        if !acme["challenge_listen"].is_null() {
            return Err("acme.challenge_listen 只适用于 HTTP-01".to_owned());
        }
        let dns = &acme["dns01"];
        params.insert("challenge".into(), json!("dns"));
        params.insert("provider".into(), json!("cloudflare"));
        if let Some(zone) = dns["zone"].as_str() {
            params.insert("zone".into(), json!(zone));
        }
        params.insert("resolvers".into(), json!([dns["resolver"]]));
        let timeout = dns["propagation_timeout_secs"].as_u64().unwrap_or(120);
        if !(1..=240).contains(&timeout) {
            return Err("acme.dns01.propagation_timeout_secs 必须在 1..=240 范围内".into());
        }
        params.insert("propagationTimeout".into(), json!(timeout));
        if let Some(follow) = dns["follow_cname"].as_bool() {
            params.insert("disableCname".into(), json!(!follow));
        }
        drop_field(
            report,
            "acme.dns01.token_file",
            "旧版从文件读取 Cloudflare 令牌；迁移不复制令牌",
            "目录签发接入后配置提供方凭据",
        );
        for (field, path) in [
            ("zone_id", "acme.dns01.zone_id"),
            ("api_base", "acme.dns01.api_base"),
            ("api_ca_file", "acme.dns01.api_ca_file"),
        ] {
            if !dns[field].is_null() {
                drop_field(
                    report,
                    path,
                    "旧版 Cloudflare 客户端专用设置",
                    "保留旧配置供核对",
                );
            }
        }
    } else {
        params.insert("challenge".into(), json!("http"));
        if let Some(listen) = acme["challenge_listen"].as_str() {
            let listen = listen
                .parse::<SocketAddr>()
                .map_err(|_| "acme.challenge_listen 地址无效".to_owned())?;
            if listen.port() == 0 {
                return Err("acme.challenge_listen 的临时端口无法迁移，请指定固定端口".to_owned());
            }
            params.insert("httpPort".into(), json!(listen.port()));
            if listen.ip() != IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
                drop_field(
                    report,
                    "acme.challenge_listen",
                    "目录配置只记录 HTTP-01 端口，无法表达旧监听地址",
                    "目录签发接入后确认挑战监听地址及可达性",
                );
            }
        }
    }
    if let Some(hours) = acme["renew_before_hours"].as_u64() {
        if !(1..=720).contains(&hours) {
            return Err("acme.renew_before_hours 必须在 1..=720 范围内".to_owned());
        }
        let (field, effective_hours) = if profile == Some("shortlived") {
            settings.short_lived_renew_hours = hours.min(80) as u32;
            (
                "settings.shortLivedRenewHours",
                u64::from(settings.short_lived_renew_hours),
            )
        } else {
            settings.renew_before_days = hours.div_ceil(24) as u32;
            (
                "settings.renewBeforeDays",
                u64::from(settings.renew_before_days) * 24,
            )
        };
        map("acme.renew_before_hours", report, field);
        if effective_hours != hours {
            report.defaults_changed.push(DefaultChange {
                field: "acme.renew_before_hours".into(),
                old_effective: format!("{hours}h"),
                new_effective: format!("{effective_hours}h"),
            });
        }
    }
    if acme["dns01"].is_object() && !acme["ca_file"].is_null() {
        drop_field(
            report,
            "acme.ca_file",
            "目录 DNS-01 尚未装配 CA 信任文件",
            "保留旧 CA 信任配置",
        );
    }
    drop_field(
        report,
        "acme.accept_terms",
        "迁移产物保留为未授权新订单的草稿",
        "核对目录 CA 与私有状态后显式设置 acceptTerms",
    );
    drop_field(
        report,
        "acme.state_dir",
        "不会复制旧 ACME 账户或订单",
        "保留旧状态目录以备回退",
    );
    report.warnings.push(Warning {
        field: "acme".into(),
        message: "目录模式可复用现有证书。HTTP-01 需要显式授权及新建私有状态目录".into(),
    });
    let mut cert = Cert {
        enable: true,
        source: CertSource::Acme,
        acme: params,
        ..Cert::default()
    };
    cert.key = "acme".to_owned();
    cert.remark = acme["domains"]
        .as_array()
        .and_then(|domains| domains.first())
        .and_then(|first| first.as_str())
        .unwrap_or("acme")
        .to_owned();
    Ok(cert)
}

/// Converts the certificate section: file certificates keep their paths,
/// the ACME section becomes one entry.
pub fn convert(
    config: &RawConfig,
    report: &mut MigrateReport,
) -> Result<fg_gateway::certs::model::FileConfig, String> {
    let mut file = fg_gateway::certs::model::FileConfig::default();
    for entry in &config.certificates {
        // CertificateFiles fields are private; serde is the shared view.
        let Ok(value) = serde_json::to_value(entry) else {
            return Err("certificate 条目无法读取".to_owned());
        };
        let host = value
            .get("host")
            .and_then(|h| h.as_str())
            .unwrap_or_default();
        let cert_file = value
            .get("cert_file")
            .and_then(|c| c.as_str())
            .unwrap_or_default();
        let key_file = value
            .get("key_file")
            .and_then(|k| k.as_str())
            .unwrap_or_default();
        map("certificates[]", report, "ssl.certs[] source=file");
        file.certs.push(file_entry(host, cert_file, key_file));
    }
    if let Some(acme) = &config.acme {
        let acme_value = serde_json::to_value(acme).map_err(|_| "acme 段无法读取".to_owned())?;
        map("[acme]", report, "ssl.certs[] source=acme");
        let entry = acme_entry(&acme_value, &mut file.settings, report)?;
        file.settings.default_email = acme_value["email"].as_str().unwrap_or_default().to_owned();
        file.certs.push(entry);
        let tls_port = (config.server.http_enabled && config.server.tls)
            .then_some(config.server.listen.port());
        preflight_acme(&file, tls_port).map_err(|error| format!("{error:#}"))?;
    }
    Ok(file)
}

pub(super) fn carry_legacy_acme_state(
    raw: &RawConfig,
    converted: &mut Converted,
    config_dir: &Path,
) -> anyhow::Result<Vec<PathBuf>> {
    let Some(acme) = &raw.acme else {
        return Ok(Vec::new());
    };
    let cert = converted
        .ssl
        .certs
        .iter_mut()
        .find(|cert| cert.source == CertSource::Acme)
        .context("missing converted ACME entry")?;
    let mut directories = Vec::new();
    if cert.acme.get("challenge").and_then(Value::as_str) == Some("http")
        && let Some(file) = acme.migration_trust_file()
    {
        let path = std::path::absolute(config_dir.join(file)).context("解析旧 ACME CA 信任文件")?;
        let canonical = path.canonicalize().context("解析旧 ACME CA 信任文件")?;
        anyhow::ensure!(canonical.is_file(), "旧 ACME CA 信任文件必须为普通文件");
        anyhow::ensure!(
            path.to_str().is_some(),
            "旧 ACME CA 信任文件路径必须为 UTF-8"
        );
        directories.push(canonical);
        cert.acme.insert("caFile".into(), json!(path));
        map(
            "acme.ca_file",
            &mut converted.report,
            "ssl.certs[].acme.caFile",
        );
    }
    let state = acme.migration_state(config_dir)?;
    if let Some(state) = &state {
        directories.push(state.directory.clone());
    }
    if let Some(identity) = state.and_then(|state| state.identity) {
        cert.cert_pem = identity.cert_pem;
        cert.key_pem = identity.key_pem;
        cert.issued_profile = identity.issued_profile;
        map(
            "acme.state_dir/identity.pem",
            &mut converted.report,
            "ssl.certs[].certPem、keyPem、issuedProfile",
        );
    } else {
        converted.report.warnings.push(Warning {
            field: "acme.state_dir/identity.pem".into(),
            message: "旧状态目录没有签发证书。切换前按需配置上传或文件来源证书".into(),
        });
    }
    cert.deploys = acme.migration_deploy_targets(config_dir)?;
    if !cert.deploys.is_empty() {
        directories.extend(cert.deploys.iter().map(|target| {
            let path = PathBuf::from(&target.dir);
            path.canonicalize().unwrap_or(path)
        }));
        map(
            "acme.deploy",
            &mut converted.report,
            "ssl.certs[].deploys（停用草稿）",
        );
        converted.report.warnings.push(Warning {
            field: "acme.deploy".into(),
            message: "已保留停用的本机目标。旧目标的部署文件及所有权记录由原实例管理".into(),
        });
    }
    Ok(directories)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(toml_text: &str) -> RawConfig {
        toml::from_str::<RawConfig>(toml_text).expect("fixture parses")
    }

    const FIXTURE: &str = include_str!("../../tests/fixtures/toml/certs.toml");

    #[test]
    fn certificates_become_file_source_entries() {
        let mut report = MigrateReport::default();
        let file = convert(&config(FIXTURE), &mut report).expect("converts");
        let entry = file
            .certs
            .iter()
            .find(|cert| cert.source == CertSource::File)
            .expect("file entry");
        assert_eq!(entry.remark, "home.example.com");
        assert_eq!(entry.cert_file, "/etc/ssl/home.pem");
        assert_eq!(entry.key_file, "/etc/ssl/home.key");
        assert!(entry.enable);
    }

    #[test]
    fn acme_maps_to_custom_directory_and_short_lived_hours() {
        let mut report = MigrateReport::default();
        let file = convert(&config(FIXTURE), &mut report).expect("converts");
        let entry = file
            .certs
            .iter()
            .find(|cert| cert.source == CertSource::Acme)
            .expect("acme entry");
        assert_eq!(entry.acme["ca"], "custom");
        assert_eq!(entry.acme["directoryUrl"], "https://acme.example/dir");
        assert_eq!(entry.acme["profile"], "shortlived");
        assert_eq!(file.settings.short_lived_renew_hours, 50);
        assert!(!entry.acme.contains_key("renewBeforeDays"));
        assert!(file.settings.default_email.contains("@"));
        assert!(
            report
                .dropped
                .iter()
                .any(|d| d.field == "acme.accept_terms")
        );
        assert!(report.dropped.iter().any(|d| d.field == "acme.state_dir"));
    }

    #[test]
    fn dns01_maps_to_challenge_and_provider() {
        let mut report = MigrateReport::default();
        let file = convert(&config(FIXTURE), &mut report).expect("converts");
        let entry = file
            .certs
            .iter()
            .find(|cert| cert.source == CertSource::Acme)
            .expect("acme entry");
        assert_eq!(entry.acme["challenge"], "dns");
        assert_eq!(entry.acme["provider"], "cloudflare");
        assert_eq!(entry.acme["resolvers"], json!(["127.0.0.1:53"]));
        assert_eq!(entry.acme["propagationTimeout"], 120);
        assert!(!entry.acme.contains_key("credentials"));
        assert!(
            report
                .dropped
                .iter()
                .any(|d| d.field == "acme.dns01.token_file")
        );
        assert!(
            !report
                .dropped
                .iter()
                .any(|d| d.field == "acme.eab.hmac_key_file")
        );
    }
}
