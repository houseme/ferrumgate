use std::{
    collections::BTreeSet,
    ffi::OsString,
    io::Write as _,
    net::IpAddr,
    num::NonZeroU32,
    path::Path,
    sync::{Arc, Mutex},
    time::SystemTime,
};

use anyhow::{Context as _, Result, ensure};
use fg_config::ConfigStore;
use fg_core::settings::Settings;
use fg_proc::{
    LogHandle, ManagedProcess, ObservedRestartError, Owner, PinnedExecutable, ProcessStatus, Spec,
    resolve::trusted_executable,
};
use tokio::sync::watch;

use crate::{
    FileConfig, MODULE_ID, Rule, Service, TunnelKind, model::limits, token::connector_token,
    tunnel::PROGRAM,
};

/// A startup-configured Cloudflare connector with an isolated child environment.
pub struct ManagedConnector {
    process: ManagedProcess,
    _config: tempfile::NamedTempFile,
    observation: Arc<Mutex<Observation>>,
    ingress: Option<IngressTarget>,
    program_snapshot: Option<PinnedExecutable>,
}

struct IngressTarget {
    key: String,
    account: String,
    tunnel: String,
    api_token: String,
}

/// Remote configuration metadata without origin URLs or credentials.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IngressSummary {
    version: u64,
    #[serde(skip)]
    comparable_version: Option<u64>,
    source: &'static str,
    rule_count: usize,
    catch_all_status: Option<u16>,
    has_origin_request: bool,
}

impl IngressSummary {
    /// Whether the observed, remotely managed configuration has the expected version.
    ///
    /// The comparison applies to this observation only. A writer must recheck
    /// the version before updating the configuration.
    pub fn matches_expected_version(&self, version: u64) -> bool {
        self.comparable_version == Some(version)
    }
}

/// A candidate validated locally before any Cloudflare request.
pub struct IngressCandidate {
    expected_version: u64,
    rules: Vec<Rule>,
    catch_all_status: u16,
}

impl IngressCandidate {
    /// Validates a complete ordered rule list and an explicit static fallback.
    pub fn checked(
        expected_version: u64,
        mut rules: Vec<Rule>,
        catch_all_status: u16,
    ) -> Option<Self> {
        if !(100..=599).contains(&catch_all_status)
            || rules.len() > 64
            || rules.iter().any(|rule| {
                rule.hostname.len() > 253
                    || rule.path.as_ref().is_some_and(|path| path.len() > 1024)
                    || rule.origin_request.is_some()
                    || !candidate_service(&rule.service)
            })
        {
            return None;
        }
        crate::normalize_rules(&mut rules).ok()?;
        Some(Self {
            expected_version,
            rules,
            catch_all_status,
        })
    }
}

fn candidate_service(service: &Service) -> bool {
    let Service::Url(text) = service else {
        return true;
    };
    if text.len() > 1024 || text.chars().any(char::is_control) {
        return false;
    }
    let text = text.trim();
    if matches!(text, "hello_world" | "bastion") {
        return true;
    }
    if let Some(path) = text
        .strip_prefix("unix:")
        .or_else(|| text.strip_prefix("unix+tls:"))
    {
        return path.starts_with('/');
    }
    url::Url::parse(text).is_ok_and(|url| {
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && url.port() != Some(0)
    })
}

/// A single Cloudflare observation. Raw provider rules stay inside this type.
pub struct IngressObservation {
    summary: IngressSummary,
    rules: Vec<Rule>,
    catch_all: Rule,
}

impl IngressObservation {
    /// Returns only the redacted inventory fields.
    pub fn summary(self) -> IngressSummary {
        self.summary
    }

    /// Compares the candidate with this observation of the requested version.
    pub fn preflight(self, candidate: IngressCandidate) -> Option<IngressPlan> {
        if !self
            .summary
            .matches_expected_version(candidate.expected_version)
        {
            return None;
        }
        let rules_changed = self.rules != candidate.rules;
        Some(IngressPlan {
            observed_version: self.summary.version,
            current_rule_count: self.rules.len(),
            candidate_rule_count: candidate.rules.len(),
            current_catch_all_status: self.catch_all.service.status(),
            candidate_catch_all_status: candidate.catch_all_status,
            rules_changed,
            catch_all_changed: self.catch_all.service
                != Service::HttpStatus(candidate.catch_all_status),
            current_rule_origin_override_count: self
                .rules
                .iter()
                .filter(|rule| rule.origin_request.is_some())
                .count(),
        })
    }
}

/// Redacted comparison with the observed configuration.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IngressPlan {
    observed_version: u64,
    current_rule_count: usize,
    candidate_rule_count: usize,
    current_catch_all_status: Option<u16>,
    candidate_catch_all_status: u16,
    rules_changed: bool,
    catch_all_changed: bool,
    current_rule_origin_override_count: usize,
}

#[derive(Default)]
struct Observation {
    pid: Option<u32>,
    quick_url: Option<String>,
    registered_edges: BTreeSet<u8>,
}

impl Observation {
    fn observe_registration(&mut self, line: &str) {
        let Some((index, registered)) = edge_registration(line) else {
            return;
        };
        if registered {
            self.registered_edges.insert(index);
        } else {
            self.registered_edges.remove(&index);
        }
    }
}

fn edge_registration(line: &str) -> Option<(u8, bool)> {
    fn registration_state(message: &str) -> Option<bool> {
        [
            ("Registered tunnel connection", true),
            ("Unregistered tunnel connection", false),
            ("Retrying connection in up to", false),
        ]
        .into_iter()
        .find_map(|(prefix, registered)| {
            let suffix = message.strip_prefix(prefix)?;
            (suffix.is_empty() || suffix.starts_with(' ')).then_some(registered)
        })
    }

    let line = line.trim_start();
    if line.starts_with('{') {
        #[derive(serde::Deserialize)]
        struct Event<'a> {
            message: &'a str,
            #[serde(rename = "connIndex")]
            index: u8,
        }
        let event: Event<'_> = serde_json::from_str(line).ok()?;
        return Some((event.index, registration_state(event.message)?));
    }

    let message = line.strip_prefix("INF ").unwrap_or(line);
    let registered = registration_state(message)?;
    let index = message
        .split_ascii_whitespace()
        .find_map(|field| field.strip_prefix("connIndex="))?
        .parse()
        .ok()?;
    Some((index, registered))
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorStatus {
    #[serde(flatten)]
    pub process: ProcessStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    /// A connection still registered according to this launch's output.
    pub edge_registered: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quick_url: Option<String>,
    pub program_pin_configured: bool,
    pub running_program_verified: bool,
}

impl ManagedConnector {
    pub(crate) fn new(store: &ConfigStore, config: FileConfig) -> Result<Self> {
        let (mut spec, ingress, quick, program_snapshot) = Self::startup_spec(store, config)?;

        // Explicit empty YAML suppresses the executable's default configuration
        // discovery. The token stays outside the argument vector and this file.
        let mut empty_config = tempfile::Builder::new()
            .prefix(".cloudflared-")
            .suffix(".yml")
            .tempfile_in(store.dir())?;
        empty_config.write_all(b"{}\n")?;
        spec.args.insert(1, "--config".into());
        spec.args
            .insert(2, empty_config.path().as_os_str().to_owned());

        let observation = Arc::new(Mutex::new(Observation::default()));
        let for_line = observation.clone();
        let for_start = observation.clone();
        let logs = LogHandle::new(move |_, line| {
            let mut current = for_line.lock().expect("cloudflared observation");
            if quick && current.quick_url.is_none() {
                current.quick_url = crate::tunnel::parse_quick_url(line);
            }
            current.observe_registration(line);
        })
        .with_start_notice(move |pid| {
            *for_start.lock().expect("cloudflared observation") = Observation {
                pid,
                ..Observation::default()
            };
        });
        Ok(Self {
            process: ManagedProcess::with_observer(spec, logs),
            _config: empty_config,
            observation,
            ingress,
            program_snapshot,
        })
    }

    /// Checks the supervised connector options and discards any verification snapshot.
    pub fn validate_startup(store: &ConfigStore, config: FileConfig) -> Result<()> {
        if config.manage_tunnel {
            Self::startup_spec(store, config)?;
        }
        Ok(())
    }

    fn startup_spec(
        store: &ConfigStore,
        config: FileConfig,
    ) -> Result<(Spec, Option<IngressTarget>, bool, Option<PinnedExecutable>)> {
        let mut enabled = config.tunnels.into_iter().filter(|tunnel| tunnel.enable);
        let tunnel = enabled
            .next()
            .context("managed cloudflared requires one enabled tunnel")?;
        ensure!(
            enabled.next().is_none(),
            "managed cloudflared supports one enabled tunnel",
        );
        ensure!(
            tunnel.extra_args.is_empty() && tunnel.extra_env.is_empty(),
            "managed cloudflared requires the fixed connector settings",
        );
        ensure!(
            !tunnel.key.is_empty()
                && tunnel.key.len() <= limits::NAME_MAX_CHARS
                && tunnel
                    .key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
            "invalid managed cloudflared tunnel key",
        );
        let configured = Path::new(config.settings.program_path.trim());
        let mut spec = Spec::new(Owner::new(MODULE_ID, &tunnel.key), configured);
        spec.clear_env = true;
        spec.args = vec![
            "tunnel".into(),
            "--no-autoupdate".into(),
            "--metrics".into(),
            "127.0.0.1:0".into(),
        ];
        let quick = tunnel.kind == TunnelKind::Quick;
        let mut ingress = None;
        match tunnel.kind {
            TunnelKind::Token => {
                ensure!(
                    tunnel.quick_url.is_none()
                        && tunnel.token.len() <= limits::MANAGED_TOKEN_MAX_BYTES,
                    "invalid managed cloudflared token settings",
                );
                let token =
                    connector_token(&tunnel.token).context("invalid managed cloudflared token")?;
                if let Some(api_token) = tunnel.api_token.filter(|value| {
                    !value.is_empty()
                        && value.len() <= 4096
                        && value != limits::SECRET_MASK
                        && value.bytes().all(|byte| byte.is_ascii_graphic())
                }) {
                    let identity =
                        crate::token::parse_token(&token).context("invalid tunnel identity")?;
                    ingress = Some(IngressTarget {
                        key: tunnel.key,
                        account: identity.account_tag,
                        tunnel: identity.tunnel_id,
                        api_token,
                    });
                }
                spec.args.push("run".into());
                spec.env = vec![(OsString::from(limits::TOKEN_ENV), token.into())];
            }
            TunnelKind::Quick => {
                ensure!(
                    tunnel.token.is_empty(),
                    "Quick Tunnel does not accept a connector token"
                );
                let raw = tunnel
                    .quick_url
                    .as_deref()
                    .context("Quick Tunnel requires an explicit loopback HTTP origin")?;
                let url = url::Url::parse(raw)
                    .map_err(|_| anyhow::anyhow!("invalid Quick Tunnel origin"))?;
                ensure!(
                    matches!(url.scheme(), "http" | "https")
                        && url.host().is_some_and(|host| match host {
                            url::Host::Ipv4(ip) => IpAddr::V4(ip).is_loopback(),
                            url::Host::Ipv6(ip) => IpAddr::V6(ip).is_loopback(),
                            url::Host::Domain(_) => false,
                        })
                        && url.username().is_empty()
                        && url.password().is_none()
                        && url.path() == "/"
                        && url.query().is_none()
                        && url.fragment().is_none()
                        && url.port_or_known_default().is_some_and(|port| port != 0),
                    "Quick Tunnel requires an explicit loopback HTTP origin",
                );
                spec.args.extend(["--url".into(), url.to_string().into()]);
            }
        }

        let program_snapshot = config
            .settings
            .program_sha256
            .as_deref()
            .map(|digest| PinnedExecutable::prepare(configured, store.dir(), PROGRAM, digest))
            .transpose()?;
        spec.exe = match &program_snapshot {
            Some(snapshot) => snapshot.path().to_owned(),
            None => trusted_executable(configured, store.dir())
                .context("validate managed cloudflared binPath")?,
        };

        Ok((spec, ingress, quick, program_snapshot))
    }

    pub fn status(&self) -> ConnectorStatus {
        let (process, since) = self.process.observed_status();
        let observation = self.observation.lock().expect("cloudflared observation");
        let current = process.running && process.pid.is_some() && observation.pid == process.pid;
        ConnectorStatus {
            process,
            since: since.and_then(|since| {
                time::OffsetDateTime::from(since)
                    .format(&time::format_description::well_known::Rfc3339)
                    .ok()
            }),
            quick_url: current.then(|| observation.quick_url.clone()).flatten(),
            edge_registered: current && !observation.registered_edges.is_empty(),
            program_pin_configured: self.program_snapshot.is_some(),
            running_program_verified: current && self.program_snapshot.is_some(),
        }
    }

    /// Restarts an observed connector using the verified program copy and startup settings.
    ///
    /// # Errors
    /// Returns an error if the connector is unpinned or if the observed restart cannot proceed.
    pub async fn restart_observed(
        &self,
        pid: NonZeroU32,
        since: SystemTime,
    ) -> Result<(), ObservedRestartError> {
        if self.program_snapshot.is_none() {
            return Err(ObservedRestartError::Stale);
        }
        self.process.restart_observed(pid, since).await
    }

    pub fn has_ingress(&self, key: &str) -> bool {
        self.ingress
            .as_ref()
            .is_some_and(|target| target.key == key)
    }

    pub async fn observe_ingress(
        &self,
        key: &str,
        http: crate::FetchFn,
    ) -> Result<Option<IngressObservation>, crate::CfError> {
        let Some(target) = self.ingress.as_ref().filter(|target| target.key == key) else {
            return Ok(None);
        };
        let client = crate::CfClient::new(limits::CF_ENDPOINT, &target.api_token, http);
        let (remote, reported_version) = client
            .get_config_with_version(&target.account, &target.tunnel)
            .await?;
        let (rules, catch_all) = crate::ingress::split_ingress(&remote.config)
            .map_err(|_| crate::CfError::Network("invalid remote ingress metadata".into()))?;
        let comparable_version = reported_version.filter(|_| {
            remote.source == "cloudflare"
                && remote.config.is_object()
                && (remote.tunnel_id.is_empty()
                    || remote.tunnel_id.eq_ignore_ascii_case(&target.tunnel))
        });
        let summary = IngressSummary {
            version: remote.version,
            comparable_version,
            source: match remote.source.as_str() {
                "cloudflare" => "cloudflare",
                "local" => "local",
                _ => "unknown",
            },
            rule_count: rules.len(),
            catch_all_status: catch_all.service.status(),
            has_origin_request: remote
                .config
                .get("originRequest")
                .is_some_and(|value| !value.is_null())
                || catch_all.origin_request.is_some()
                || rules.iter().any(|rule| rule.origin_request.is_some()),
        };
        Ok(Some(IngressObservation {
            summary,
            rules,
            catch_all,
        }))
    }

    pub async fn run(
        &self,
        outbound: watch::Receiver<Arc<Settings>>,
        drain: watch::Receiver<bool>,
    ) -> Result<()> {
        self.process.run(outbound, drain).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn edge_observation_updates_only_the_reported_connection() {
        let mut observation = Observation::default();
        for line in [
            "INF Registered tunnel connection connection=fixture connIndex=1 ip=192.0.2.1",
            "INF Registered tunnel connection connIndex=1",
            r#"{"message":"Registered tunnel connection","connIndex":2}"#,
            "INF Registered tunnel connection connIndex=256",
            "INF Registered tunnel connection",
        ] {
            observation.observe_registration(line);
        }
        assert_eq!(observation.registered_edges, BTreeSet::from([1, 2]));
        observation.observe_registration("INF Unregistered tunnel connection connIndex=0");
        observation.observe_registration("INF Retrying connection in up to 1s connIndex=1");
        assert_eq!(observation.registered_edges, BTreeSet::from([2]));
        observation.observe_registration("INF Unregistered tunnel connection connIndex=2");
        assert!(observation.registered_edges.is_empty());
    }

    #[tokio::test]
    async fn ingress_summary_filters_remote_identifiers_credentials_and_origins() -> Result<()> {
        let connector = ManagedConnector {
            process: ManagedProcess::new(Spec::new(Owner::new(MODULE_ID, "fixture"), "unused")),
            _config: tempfile::NamedTempFile::new()?,
            observation: Arc::new(Mutex::new(Observation::default())),
            ingress: Some(IngressTarget {
                key: "fixture".into(),
                account: "fixture-private-account".into(),
                tunnel: "fixture-private-tunnel".into(),
                api_token: "fixture-private-api-token".into(),
            }),
            program_snapshot: None,
        };
        let fetch: crate::FetchFn = Arc::new(|request| {
            Box::pin(async move {
                assert_eq!(request.method, "GET");
                assert_eq!(request.auth, "Bearer fixture-private-api-token");
                assert_eq!(
                    request.url.path(),
                    "/client/v4/accounts/fixture-private-account/cfd_tunnel/fixture-private-tunnel/configurations"
                );
                Ok(crate::cf_api::FetchResponse {
                    status: 200,
                    body: serde_json::to_vec(&json!({
                        "success": true,
                        "result": {
                            "tunnelId": "fixture-private-tunnel",
                            "version": 4,
                            "source": "cloudflare",
                            "config": {"ingress": [
                                {"hostname": "fixture-private-origin.test", "service": "http://fixture-private-backend.test:8080",
                                    "originRequest": {"httpHostHeader": "fixture-private-origin.test"}},
                                {"service": "http_status:404"}
                            ]}
                        }
                    }))?,
                })
            })
        });
        let summary = connector
            .observe_ingress("fixture", fetch.clone())
            .await?
            .expect("configured ingress")
            .summary();
        assert!(summary.matches_expected_version(4));
        assert!(!summary.matches_expected_version(5));
        assert_eq!(
            serde_json::to_value(summary)?,
            json!({
                "version": 4, "source": "cloudflare", "ruleCount": 1,
                "catchAllStatus": 404, "hasOriginRequest": true
            })
        );
        let candidate = IngressCandidate::checked(
            4,
            vec![Rule {
                hostname: "candidate.example.test".into(),
                service: Service::parse("https://candidate-private-backend.test/"),
                ..Rule::default()
            }],
            503,
        )
        .expect("valid candidate");
        let preview = connector
            .observe_ingress("fixture", fetch.clone())
            .await?
            .expect("configured ingress")
            .preflight(candidate)
            .expect("matching version");
        assert_eq!(
            serde_json::to_value(preview)?,
            json!({
                "observedVersion": 4, "currentRuleCount": 1, "candidateRuleCount": 1,
                "currentCatchAllStatus": 404, "candidateCatchAllStatus": 503,
                "rulesChanged": true, "catchAllChanged": true,
                "currentRuleOriginOverrideCount": 1
            })
        );
        let stale = IngressCandidate::checked(5, Vec::new(), 404).expect("valid candidate");
        assert!(
            connector
                .observe_ingress("fixture", fetch.clone())
                .await?
                .expect("configured ingress")
                .preflight(stale)
                .is_none()
        );
        assert!(connector.observe_ingress("another", fetch).await?.is_none());
        for (metadata, comparable) in [
            (json!({"version":0,"source":"cloudflare"}), true),
            (json!({"version":null,"source":"cloudflare"}), false),
            (json!({"source":"cloudflare"}), false),
            (json!({"version":0,"source":"local"}), false),
            (json!({"version":0,"source":"unknown"}), false),
            (
                json!({"version":0,"source":"cloudflare","tunnel_id":"another-tunnel"}),
                false,
            ),
        ] {
            let fetch: crate::FetchFn = Arc::new(move |request| {
                let response = json!({"success":true,"result":metadata});
                Box::pin(async move {
                    assert_eq!(request.method, "GET");
                    assert!(request.body.is_none());
                    Ok(crate::cf_api::FetchResponse {
                        status: 200,
                        body: serde_json::to_vec(&response)?,
                    })
                })
            });
            let observation = connector
                .observe_ingress("fixture", fetch)
                .await?
                .expect("configured ingress");
            assert_eq!(serde_json::to_value(&observation.summary)?["version"], 0);
            assert_eq!(observation.summary.matches_expected_version(0), comparable);
            let candidate = IngressCandidate::checked(0, Vec::new(), 404).expect("valid candidate");
            assert_eq!(observation.preflight(candidate).is_some(), comparable);
        }
        Ok(())
    }

    #[test]
    fn ingress_candidates_bound_explicit_rules_and_reject_origin_credentials() {
        let sample = Rule {
            hostname: "fixture.example.test".into(),
            service: Service::parse("https://fixture.test"),
            ..Rule::default()
        };
        assert!(IngressCandidate::checked(0, vec![sample.clone(); 64], 404).is_some());
        assert!(IngressCandidate::checked(0, vec![sample.clone(); 65], 404).is_none());
        assert!(IngressCandidate::checked(0, Vec::new(), 600).is_none());
        for service in [
            "https://fixture-user:fixture-secret@fixture.test",
            "https://fixture.test?fixture-secret",
            "https://fixture.test#fragment",
            "https://fixture.test:0",
            "https://fixture.test/non-root",
            "unix:relative.sock",
        ] {
            let rule = Rule {
                service: Service::parse(service),
                ..sample.clone()
            };
            assert!(IngressCandidate::checked(0, vec![rule], 404).is_none());
        }
        let invalid_path = Rule {
            path: Some("x".repeat(1025)),
            ..sample.clone()
        };
        assert!(IngressCandidate::checked(0, vec![invalid_path], 404).is_none());
        let implicit_catch_all = Rule {
            hostname: " ".into(),
            ..sample
        };
        assert!(IngressCandidate::checked(0, vec![implicit_catch_all], 404).is_none());
    }
}
