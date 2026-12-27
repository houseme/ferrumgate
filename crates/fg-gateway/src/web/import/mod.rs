//! Planning and validation for Web service configuration imports.

use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

use anyhow::{Result, ensure};

use super::{
    model::{FileConfig, Listener},
    validate::{normalize, validate},
};

pub mod lucky;
pub mod nginx;
pub mod npm;

use nginx::{
    ConvertOptions, ImportError, ListenerPlan, NginxConfig, NginxImportReport, SiteDraft, SiteKind,
    convert_nginx,
};
use npm::{NpmExport, convert_npm};

use super::auth::users::hash_site_users;
use lucky::{LuckyDocument, LuckyPlan, convert_lucky};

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
    plan_candidate(
        config,
        plan.report,
        drafts,
        enable,
        &|_, plan: &ListenerPlan| source_listener_shell("nginx", plan),
    )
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
    plan_candidate(
        config,
        plan.report,
        drafts,
        enable,
        &|_, plan: &ListenerPlan| source_listener_shell("npm", plan),
    )
}

/// The Web service outcome for one Lucky document.
#[derive(Clone, Debug, PartialEq)]
pub struct LuckyWebPlan {
    /// Reverse-proxy rules found in the document.
    pub found: usize,
    /// The Web service is switched off: the rules were only counted.
    pub module_disabled: bool,
    pub report: NginxImportReport,
    pub candidate: Option<FileConfig>,
    /// Top-level keys the other modules' importers own.
    pub unhandled: Vec<String>,
    /// PROXY protocol trusted sources FerrumGate has no setting for.
    pub proxy_trusted_sources: Vec<String>,
}

impl LuckyWebPlan {
    /// Listeners that received at least one site.
    pub fn imported_listeners(&self) -> usize {
        self.report
            .listeners
            .iter()
            .filter(|listener| listener.sites.iter().any(|site| site.skipped.is_none()))
            .count()
    }
}

/// Plans the Web service part of one Lucky document against `config`.
/// `module_enabled` is the Web service's own switch: while it is off the
/// rules are counted for the report and nothing is written. `seal_users`
/// hashes the passwords of imported site users (bcrypt, so slow) — only an
/// import that is about to be saved pays for it.
pub fn plan_lucky(
    document: &LuckyDocument,
    config: FileConfig,
    certs: &[String],
    enable: bool,
    module_enabled: bool,
    seal_users: bool,
) -> Result<LuckyWebPlan> {
    let found = document.rule_count();
    let counted = LuckyWebPlan {
        found,
        module_disabled: false,
        report: NginxImportReport::default(),
        candidate: None,
        unhandled: document.unhandled_keys(),
        proxy_trusted_sources: document.proxy_trusted_sources(),
    };
    if found == 0 {
        return Ok(counted);
    }
    if !module_enabled {
        return Ok(LuckyWebPlan {
            module_disabled: true,
            ..counted
        });
    }
    let lucky = convert_lucky(
        document,
        &config.listeners,
        certs,
        &ConvertOptions { enable },
    )?;
    let LuckyPlan {
        plan,
        shells,
        unhandled,
        proxy_trusted_sources,
    } = lucky;
    let mut report = plan.report;
    let mut drafts = plan.drafts;
    if enable {
        let (listeners, warnings) = (&report.listeners, &mut report.warnings);
        hold_conflicting_ports(&config, &shells, listeners, &mut drafts, warnings);
    }
    if seal_users {
        for (_, draft) in &mut drafts {
            hash_site_users(&mut draft.site.users, &[]).map_err(|error| {
                ImportError::InvalidInput(format!("站点用户密码无法迁移：{error}"))
            })?;
        }
    }
    let (report, candidate) = plan_candidate(
        config,
        report,
        drafts
            .into_iter()
            .map(|(index, draft)| (index, draft, None))
            .collect(),
        enable,
        &|index, _| shells.get(index).cloned().unwrap_or_default(),
    )?;
    Ok(LuckyWebPlan {
        found,
        module_disabled: false,
        report,
        candidate,
        unhandled,
        proxy_trusted_sources,
    })
}

/// Lucky lets several rules share a port on different addresses; FerrumGate
/// gives an enabled port to one listener. A rule that would collide is
/// imported disabled, and the report says so.
fn hold_conflicting_ports(
    config: &FileConfig,
    shells: &[Listener],
    listeners: &[ListenerPlan],
    drafts: &mut [(usize, SiteDraft)],
    warnings: &mut Vec<String>,
) {
    let mut taken: HashMap<u16, String> = config
        .listeners
        .iter()
        .filter(|listener| listener.enable)
        .map(|listener| (listener.port, listener.name.clone()))
        .collect();
    for (index, shell) in shells.iter().enumerate() {
        // A rule merging into a saved listener shares that port legitimately.
        let merged = listeners
            .get(index)
            .is_some_and(|plan| plan.existing_key.is_some());
        if merged
            || !drafts
                .iter()
                .any(|(group, draft)| *group == index && draft.site.enable)
        {
            continue;
        }
        match taken.get(&shell.port) {
            Some(owner) => {
                for (group, draft) in drafts.iter_mut() {
                    if *group == index {
                        draft.site.enable = false;
                    }
                }
                warnings.push(format!(
                    "{}: 端口 {} 已被监听器 {} 占用，导入后保持停用",
                    shell.name, shell.port, owner
                ));
            }
            None => {
                taken.insert(shell.port, shell.name.clone());
            }
        }
    }
}

/// The listener an import creates for a report entry that matches no saved
/// listener, named after its source.
fn source_listener_shell(source: &'static str, plan: &ListenerPlan) -> Listener {
    Listener {
        name: format!("{source} {}:{}", plan.listen_ip, plan.port),
        network: "tcp".to_owned(),
        listen_ip: plan.listen_ip.clone(),
        port: plan.port,
        tls: plan.tls,
        ..Listener::default()
    }
}

/// Builds the single candidate for an import: every report listener either
/// merges into the saved listener it names (`existing_key`) or becomes a new
/// listener built by `shell`. Sites are skipped when they duplicate a
/// domain, need manual migration, or — for an import that enables — carry
/// anything the report flagged for review.
fn plan_candidate(
    mut config: FileConfig,
    mut report: NginxImportReport,
    mut drafts: Vec<CandidateSite>,
    enable: bool,
    shell: &dyn Fn(usize, &ListenerPlan) -> Listener,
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
        let mut new = shell(index, listener);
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
            } else if enable
                && site.enable
                && (!site_plan.warnings.is_empty() || !site_plan.ignored.is_empty())
            {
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

    fn lucky(value: serde_json::Value) -> LuckyDocument {
        lucky::parse_document(&lucky::LuckyEntry {
            name: "lucky_reverseproxy.lkcf".to_owned(),
            data: value.to_string().into_bytes(),
        })
        .unwrap()
    }

    #[test]
    fn lucky_plan_appends_disabled_listeners_and_merges_existing_sockets() {
        let mut config = FileConfig::default();
        config.listeners.push(Listener {
            key: "edge".to_owned(),
            name: "Existing".to_owned(),
            enable: true,
            listen_ip: "0.0.0.0".to_owned(),
            port: 443,
            tls: true,
            ..Listener::default()
        });
        let document = lucky(serde_json::json!({"ReverseProxyRuleList": [
            {"RuleName": "edge-443", "ListenPort": 443, "EnableTLS": true,
             "ProxyList": [{"Enable": true, "Domains": ["a.test"], "Locations": ["http://127.0.0.1:1"]}]},
            {"RuleName": "web", "ListenPort": 80, "Enable": true, "Network": "tcp", "AutoOptionsFirewall": true,
             "ProxyList": [
                {"Enable": true, "Domains": ["b.test"], "Locations": ["http://127.0.0.1:1"]},
                {"Enable": true, "Domains": ["a.test"], "Locations": ["http://127.0.0.1:2"]}
             ],
             "DefaultProxy": {"Locations": ["http://127.0.0.1:3"]}},
            {"RuleName": "dup", "ListenPort": 8080,
             "ProxyList": [{"Domains": ["c.test"], "Locations": ["http://127.0.0.1:1"]}]}
        ]}));
        let plan = plan_lucky(&document, config.clone(), &[], false, true, false).unwrap();
        assert_eq!((plan.found, plan.module_disabled), (3, false));
        assert_eq!(plan.imported_listeners(), 3);
        assert_eq!((plan.report.sites, plan.report.skipped), (5, 0));
        assert!(!plan.report.applied);
        assert_eq!(
            plan.report.listeners[0].existing_key.as_deref(),
            Some("edge")
        );

        let candidate = plan.candidate.unwrap();
        assert_eq!(candidate.listeners.len(), 3);
        // A rule on a saved socket joins that listener and keeps its settings.
        let edge = &candidate.listeners[0];
        assert_eq!(
            (&*edge.key, edge.enable, edge.sites.len()),
            ("edge", true, 1)
        );
        assert_eq!(edge.sites[0].domains, ["a.test"]);
        let web = &candidate.listeners[1];
        assert_eq!(
            (
                web.name.as_str(),
                web.network.as_str(),
                web.enable,
                web.auto_firewall
            ),
            ("web", "tcp", false, true)
        );
        assert!(web.sites.iter().all(|site| !site.enable));
        let domains: Vec<&str> = web
            .sites
            .iter()
            .map(|site| site.domains[0].as_str())
            .collect();
        // The default rule lands last as the catch-all site.
        assert_eq!(domains, ["b.test", "a.test", "*"]);
        assert_eq!(web.sites[2].targets, ["http://127.0.0.1:3"]);
        assert!(
            candidate
                .listeners
                .iter()
                .flat_map(|l| &l.sites)
                .all(|s| !s.enable)
        );

        // Importing the same document again adds nothing.
        let again = plan_lucky(&document, candidate.clone(), &[], false, true, false).unwrap();
        assert!(again.candidate.is_none());
        assert_eq!((again.report.sites, again.report.skipped), (0, 5));
        assert!(
            again
                .report
                .listeners
                .iter()
                .flat_map(|listener| &listener.sites)
                .all(|site| site
                    .skipped
                    .as_deref()
                    .is_some_and(|reason| reason.contains("already uses one of these domains")))
        );
    }

    #[test]
    fn lucky_plan_counts_rules_but_writes_nothing_while_the_module_is_off() {
        let document = lucky(serde_json::json!({"ReverseProxyRuleList": [
            {"RuleName": "web", "ListenPort": 80,
             "ProxyList": [{"Enable": true, "Domains": ["b.test"], "Locations": ["http://127.0.0.1:1"]}]}
        ]}));
        let plan = plan_lucky(&document, FileConfig::default(), &[], true, false, true).unwrap();
        assert!(plan.module_disabled);
        assert_eq!(plan.found, 1);
        assert!(plan.candidate.is_none());
        assert_eq!(plan.report, NginxImportReport::default());
    }

    #[test]
    fn lucky_plan_leaves_other_modules_documents_alone() {
        let document = lucky(serde_json::json!({
            "DDNSConfigure": {"Enable": true},
            "ProxyProtocolTrustedCIDRs": "10.0.0.0/8\n192.168.1.0/24"
        }));
        let plan = plan_lucky(&document, FileConfig::default(), &[], false, true, false).unwrap();
        assert_eq!((plan.found, plan.module_disabled), (0, false));
        assert!(plan.candidate.is_none());
        assert_eq!(plan.unhandled, ["DDNSConfigure"]);
        assert_eq!(plan.proxy_trusted_sources, ["10.0.0.0/8", "192.168.1.0/24"]);
    }

    #[test]
    fn lucky_plan_keeps_enabled_states_unless_a_port_is_taken_or_review_is_needed() {
        let mut config = FileConfig::default();
        config.listeners.push(Listener {
            key: "busy".to_owned(),
            name: "Busy".to_owned(),
            enable: true,
            listen_ip: "127.0.0.1".to_owned(),
            port: 8080,
            ..Listener::default()
        });
        let document = lucky(serde_json::json!({"ReverseProxyRuleList": [
            {"RuleName": "taken", "Enable": true, "ListenPort": 8080, "ListenIP": "0.0.0.0",
             "ProxyList": [{"Enable": true, "Domains": ["a.test"], "Locations": ["http://127.0.0.1:1"]}]},
            {"RuleName": "free", "Enable": true, "ListenPort": 9090,
             "ProxyList": [
                {"Enable": true, "Domains": ["b.test"], "Locations": ["http://127.0.0.1:1"]},
                {"Enable": true, "Domains": ["c.test"], "Locations": ["http://127.0.0.1:1"],
                 "SafeIPMode": "whitelist"},
                {"Enable": false, "Domains": ["d.test"], "Locations": ["http://127.0.0.1:1"]}
             ]}
        ]}));
        let plan = plan_lucky(&document, config, &[], true, true, false).unwrap();
        let candidate = plan.candidate.unwrap();
        // Port 8080 belongs to the enabled listener "Busy".
        let taken = candidate
            .listeners
            .iter()
            .find(|listener| listener.name == "taken")
            .unwrap();
        assert!(!taken.enable);
        assert!(taken.sites.iter().all(|site| !site.enable));
        assert!(
            plan.report
                .warnings
                .iter()
                .any(|warning| warning.contains("端口 8080 已被监听器 Busy 占用"))
        );
        // The free rule keeps Lucky's states: b.test on, d.test off, and
        // c.test is held back until its IP whitelist note is reviewed.
        let free = candidate
            .listeners
            .iter()
            .find(|listener| listener.name == "free")
            .unwrap();
        assert!(free.enable);
        assert_eq!((free.sites[0].enable, free.sites[1].enable), (true, false));
        let domains: Vec<&str> = free
            .sites
            .iter()
            .map(|site| site.domains[0].as_str())
            .collect();
        assert_eq!(domains, ["b.test", "d.test"]);
        assert_eq!(plan.report.skipped, 1);
        assert!(
            plan.report.listeners[1].sites[1]
                .skipped
                .as_deref()
                .is_some_and(|reason| reason.contains("review"))
        );
    }

    #[test]
    fn lucky_plan_seals_site_users_only_when_asked() {
        let document = lucky(serde_json::json!({"ReverseProxyRuleList": [
            {"RuleName": "web", "ListenPort": 80, "Enable": true,
             "ProxyList": [{"Enable": true, "Domains": ["a.test"], "Locations": ["http://127.0.0.1:1"],
                            "EnableBasicAuth": true, "BasicAuthUserList": ["alice:s3cret"]}]}
        ]}));
        let plain = plan_lucky(&document, FileConfig::default(), &[], true, true, false)
            .unwrap()
            .candidate
            .unwrap();
        assert_eq!(plain.listeners[0].sites[0].users, ["alice:s3cret"]);
        let sealed = plan_lucky(&document, FileConfig::default(), &[], true, true, true)
            .unwrap()
            .candidate
            .unwrap();
        let users = &sealed.listeners[0].sites[0].users;
        assert_eq!(users.len(), 1);
        assert!(users[0].starts_with("alice:$2"), "{users:?}");
        assert!(super::super::auth::users::verify_site_user(
            &users[0], "alice", "s3cret"
        ));
    }
}
