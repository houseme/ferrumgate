//! Planning and validation for Web service configuration imports.

use std::collections::HashSet;

use anyhow::{Result, ensure};

use super::{
    model::{FileConfig, Listener},
    validate::{normalize, validate},
};

pub mod nginx;

use nginx::{ConvertOptions, NginxConfig, NginxImportReport, SiteDraft, SiteKind, convert_nginx};

/// Prepares a single configuration candidate for preview or apply. Existing
/// listeners retain their settings and sites. Rules the current serving model
/// cannot represent are reported as skipped.
pub fn plan_nginx(
    parsed: &NginxConfig,
    mut config: FileConfig,
    certs: &[String],
    enable: bool,
) -> Result<(NginxImportReport, Option<FileConfig>)> {
    let plan = convert_nginx(parsed, &config.listeners, certs, &ConvertOptions { enable })?;
    let mut report = plan.report;
    let inherited_access = parsed.top.iter().any(|directive| {
        matches!(
            directive.name.as_str(),
            "allow" | "deny" | "auth_basic" | "auth_request"
        )
    });
    let mut drafts = plan.drafts.into_iter();
    let mut imported = 0;
    for (index, listener) in report.listeners.iter_mut().enumerate() {
        let target = listener
            .existing_key
            .as_deref()
            .and_then(|key| config.listeners.iter_mut().find(|entry| entry.key == key));
        let mut new = Listener {
            name: format!("nginx {}:{}", listener.listen_ip, listener.port),
            enable,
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
            )) = drafts.next()
            else {
                anyhow::bail!("incomplete import plan");
            };
            ensure!(group == index, "invalid import plan listener index");
            if is_default && !site.domains.iter().any(|domain| domain == "*") {
                site.domains.push("*".to_owned());
            }
            let unsupported = if listener.http3 || listener.proxy_protocol || listener.plain_http {
                Some("listener transport options require manual migration")
            } else if matches!(site_plan.kind, SiteKind::Close)
                || !extras.locations.is_empty()
                || extras.autoindex
                || extras.client_max_body_size.is_some_and(|limit| limit > 0)
            {
                Some("site contains response, path or body options requiring manual migration")
            } else if inherited_access
                || !site.access_allow.is_empty()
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
pub async fn check_nginx_candidate(config: &FileConfig) -> Result<()> {
    let mut enabled = config.listeners.iter().filter(|listener| listener.enable);
    let Some(listener) = enabled.next() else {
        return Ok(());
    };
    ensure!(
        enabled.next().is_none(),
        "only one enabled Web listener is supported"
    );
    super::bridge::compile_routes(listener)
        .await
        .map_err(|_| anyhow::anyhow!("invalid enabled Web routes"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nginx::parse_nginx;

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
}
