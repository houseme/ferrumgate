//! Planning and validation for Web service configuration imports.

use std::{collections::HashSet, path::Path};

use anyhow::{Result, ensure};

use super::{
    model::{FileConfig, Listener},
    validate::{normalize, validate},
};

pub mod nginx;
pub mod npm;

use nginx::{ConvertOptions, NginxConfig, NginxImportReport, SiteDraft, SiteKind, convert_nginx};
use npm::{NpmExport, convert_npm};

type CandidateSite = (usize, SiteDraft, Option<&'static str>);

/// Prepares a single configuration candidate for preview or apply. Existing
/// listeners retain their settings and sites. Rules the current serving model
/// cannot represent are reported as skipped.
pub fn plan_nginx(
    parsed: &NginxConfig,
    config: FileConfig,
    certs: &[String],
    enable: bool,
) -> Result<(NginxImportReport, Option<FileConfig>)> {
    let plan = convert_nginx(parsed, &config.listeners, certs, &ConvertOptions { enable })?;
    let inherited_access = parsed.top.iter().any(|directive| {
        matches!(
            directive.name.as_str(),
            "allow" | "deny" | "auth_basic" | "auth_request"
        )
    });
    let unresolved_includes = !parsed.includes.is_empty();
    let drafts = plan
        .drafts
        .into_iter()
        .map(|(index, draft)| {
            let manual_migration = if inherited_access {
                Some("inherited access rules require manual migration")
            } else if unresolved_includes && draft.site.site_type == SiteKind::Close.as_str() {
                Some("unresolved includes require manual review of the close site")
            } else {
                None
            };
            (index, draft, manual_migration)
        })
        .collect();
    plan_candidate(config, plan.report, drafts, enable, "nginx")
}

/// Prepares a bounded Nginx Proxy Manager JSON import without reading source
/// paths or changing an existing listener's transport.
pub fn plan_npm(
    export: &NpmExport,
    config: FileConfig,
    certs: &[String],
    enable: bool,
    listener: Option<&str>,
) -> Result<(NginxImportReport, Option<FileConfig>)> {
    let mut plan = convert_npm(export, &config.listeners, certs, &ConvertOptions { enable })?;
    if let Some(key) = listener {
        let target = config
            .listeners
            .iter()
            .find(|listener| listener.key == key)
            .ok_or_else(|| anyhow::anyhow!("the import listener does not exist"))?;
        for listener in &mut plan.report.listeners {
            ensure!(
                listener.tls == target.tls,
                "the import listener must match the exported host protocol"
            );
            listener.existing = Some(target.name.clone());
            listener.existing_key = Some(target.key.clone());
            listener.listen_ip.clone_from(&target.listen_ip);
            listener.port = target.port;
        }
    }
    let drafts = plan
        .drafts
        .into_iter()
        .map(|(index, draft)| {
            (
                index,
                SiteDraft {
                    site: draft.site,
                    extras: draft.extras,
                    is_default: false,
                },
                draft.manual_migration,
            )
        })
        .collect();
    plan_candidate(config, plan.report, drafts, enable, "npm")
}

fn plan_candidate(
    mut config: FileConfig,
    mut report: NginxImportReport,
    mut drafts: Vec<CandidateSite>,
    enable: bool,
    source: &str,
) -> Result<(NginxImportReport, Option<FileConfig>)> {
    // A source may interleave hosts on different listeners.
    drafts.sort_by_key(|(index, ..)| *index);
    let mut drafts = drafts.into_iter();
    let mut imported = 0;
    for (index, listener) in report.listeners.iter_mut().enumerate() {
        let target = listener
            .existing_key
            .as_deref()
            .and_then(|key| config.listeners.iter_mut().find(|entry| entry.key == key));
        let mut new = Listener {
            name: format!("{source} {}:{}", listener.listen_ip, listener.port),
            network: "tcp".to_owned(),
            listen_ip: listener.listen_ip.clone(),
            port: listener.port,
            tls: listener.tls,
            ..Listener::default()
        };
        let is_new = target.is_none();
        let target = target.unwrap_or(&mut new);
        let mut domains: HashSet<String> = target
            .sites
            .iter()
            .flat_map(|site| &site.domains)
            .map(|domain| domain.trim().trim_end_matches('.').to_ascii_lowercase())
            .collect();

        for site_plan in listener
            .sites
            .iter_mut()
            .filter(|site| site.skipped.is_none())
        {
            let Some((
                group,
                SiteDraft {
                    mut site,
                    extras,
                    is_default,
                },
                manual_migration,
            )) = drafts.next()
            else {
                anyhow::bail!("incomplete import plan");
            };
            ensure!(group == index, "invalid import plan listener index");
            if is_default && !site.domains.iter().any(|domain| domain == "*") {
                site.domains.push("*".to_owned());
            }
            let unsupported = if manual_migration.is_some() {
                manual_migration
            } else if listener.http3 || listener.proxy_protocol || listener.plain_http {
                Some("listener transport options require manual migration")
            } else if !extras.locations.is_empty()
                || extras.autoindex
                || extras.client_max_body_size.is_some_and(|limit| limit > 0)
            {
                Some("site contains response, path or body options requiring manual migration")
            } else if !site.access_allow.is_empty()
                || !site.access_deny.is_empty()
                || (!matches!(site_plan.kind, SiteKind::Proxy)
                    && (site.basic_auth || site.forward_auth.is_some()))
            {
                Some("site access or authentication rules require manual migration")
            } else if site.domains.iter().any(|domain| domains.contains(domain)) {
                Some("a site already uses one of these domains on this listener")
            } else if enable && (!site_plan.warnings.is_empty() || !site_plan.ignored.is_empty()) {
                Some("review unconverted directives before enabling this site")
            } else {
                None
            };
            if let Some(reason) = unsupported {
                site_plan.skipped = Some(reason.to_owned());
                continue;
            }
            domains.extend(site.domains.iter().cloned());
            target.sites.push(site);
            imported += 1;
        }
        if is_new && !new.sites.is_empty() {
            new.enable = new.sites.iter().any(|site| site.enable);
            config.listeners.push(new);
        }
    }
    ensure!(drafts.next().is_none(), "extra drafts in import plan");
    report.skipped += report.sites - imported;
    report.sites = imported;
    if imported == 0 {
        return Ok((report, None));
    }
    config = normalize(config);
    ensure!(
        validate(&config).is_empty(),
        "invalid webservice configuration"
    );
    Ok((report, Some(config)))
}

/// Checks the current directory-mode serving constraints before committing
/// a configuration whose imported listeners or sites are enabled.
pub async fn check_nginx_candidate(config: &FileConfig, dir: &Path) -> Result<()> {
    let listeners = super::validate::active_listeners(config.settings.enable, &config.listeners)?;
    if config.settings.enable && config.settings.stats_enabled {
        super::obs::passive::validate_all(&listeners)?;
    }
    for listener in listeners {
        super::bridge::compile_routes_with_state(listener, dir, None, None, None)
            .await
            .map_err(|_| anyhow::anyhow!("invalid enabled Web routes"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nginx::parse_nginx;

    #[test]
    fn close_import_skips_scoped_returns_and_unresolved_control_flow() {
        for (input, reason) in [
            (
                "server { server_name close.test; location / { return 444; } }",
                "standalone server-level",
            ),
            (
                "server { server_name close.test; if ($host = close.test) { return 302 /login; } return 444; }",
                "standalone server-level",
            ),
            (
                "server { server_name close.test; return 200 ok; return 444; }",
                "standalone server-level",
            ),
            (
                "server { server_name close.test; return 444; return 200 ok; }",
                "standalone server-level",
            ),
            (
                "server { server_name close.test; include extra.conf; return 444; }",
                "unresolved includes",
            ),
        ] {
            let parsed = parse_nginx(input).unwrap();
            let (report, candidate) =
                plan_nginx(&parsed, FileConfig::default(), &[], false).unwrap();
            assert!(candidate.is_none(), "{input}");
            assert_eq!(report.skipped, 1, "{report:?}");
            assert!(
                report.listeners[0].sites[0]
                    .skipped
                    .as_ref()
                    .is_some_and(|message| message.contains(reason)),
                "{report:?}"
            );
        }
    }

    #[test]
    fn unsupported_access_and_path_rules_stay_out_of_candidate() {
        let parsed = parse_nginx(
            "server { server_name limited.test; deny 192.0.2.0/24; return 200 limited; }\n\
             server { server_name path.test; location /api/ { proxy_pass http://backend/; } }\n\
             server { server_name static.test; return 200 ready; }",
        )
        .unwrap();
        let (report, config) = plan_nginx(&parsed, FileConfig::default(), &[], false).unwrap();
        assert_eq!(report.sites, 1);
        assert_eq!(report.skipped, 2);
        assert!(report.listeners[0].sites[0].skipped.is_some());
        assert_eq!(report.listeners[0].sites[1].locations[0].prefix, "/api/");
        let config = config.unwrap();
        assert_eq!(config.listeners[0].sites[0].domains, ["static.test"]);
        assert!(!config.listeners[0].sites[0].enable);
    }

    #[test]
    fn npm_interleaved_groups_stage_hosts_under_the_correct_transport() {
        let export = npm::parse_npm(
            r#"[
                {"domainNames":["first.test"],"forwardHost":"upstream"},
                {"domainNames":["secure.test"],"forwardHost":"upstream","certificateId":7},
                {"domainNames":["second.test"],"forwardHost":"upstream"}
            ]"#,
        )
        .unwrap();
        let (report, config) = plan_npm(&export, FileConfig::default(), &[], false, None).unwrap();
        assert_eq!(report.sites, 3);
        assert_eq!(report.listeners[1].sites[0].cert_missing, ["secure.test"]);
        let config = config.unwrap();
        assert_eq!(config.listeners.len(), 2);
        assert!(!config.listeners[0].tls);
        assert_eq!(config.listeners[0].sites[1].domains, ["second.test"]);
        assert!(config.listeners[1].tls);
        assert!(config.listeners.iter().all(|listener| !listener.enable));
        assert!(
            config
                .listeners
                .iter()
                .flat_map(|listener| &listener.sites)
                .all(|site| !site.enable)
        );
    }
}
