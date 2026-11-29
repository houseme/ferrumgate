//! Atomic all-or-nothing site batch operations and site bundle export/import
//! across listeners (WP-30).
//!
//! Every mutating operation works on a cloned [`FileConfig`] candidate, runs
//! normalization and full-file [`validate`], checks listener domain collisions,
//! and rejects the entire batch if any single item is invalid — guaranteeing
//! zero partial updates to live state.

use std::collections::{HashMap, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::web::compress::CompressConfig;
use crate::web::domains::normalize_pattern;
use crate::web::model::{CorsSite, ErrorPageSite, FileConfig, Listener, Site};
use crate::web::rate_limit::{RateLimit, RateLimitConfig};
use crate::web::validate::{Problem, normalize, validate};

/// Maximum number of sites accepted in a single batch create / patch / delete /
/// bundle import operation.
pub const MAX_BATCH_SITES: usize = 200;

/// Per-field or per-item validation problem returned on `400 Bad Request`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchProblem {
    pub field: String,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
}

/// Error returned by batch site operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BatchError {
    NotFound(String),
    InvalidInput(String),
    Problems(Vec<BatchProblem>),
}

impl fmt::Display for BatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(msg) => f.write_str(msg),
            Self::InvalidInput(msg) => f.write_str(msg),
            Self::Problems(problems) => {
                write!(
                    f,
                    "batch validation failed with {} problem(s)",
                    problems.len()
                )
            }
        }
    }
}

impl std::error::Error for BatchError {}

// ---------------------------------------------------------------------------
// Key & Domain Helpers
// ---------------------------------------------------------------------------

/// Checks whether a listener or site key satisfies the collection key contract.
pub fn valid_item_key(key: &str) -> bool {
    !key.is_empty()
        && key != "batch-delete"
        && key.len() <= 64
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn generate_unique_key(taken: &mut HashSet<String>) -> Result<String, BatchError> {
    use aws_lc_rs::rand::SecureRandom;

    let random = aws_lc_rs::rand::SystemRandom::new();
    for _ in 0..16 {
        let mut bytes = [0u8; 6];
        if random.fill(&mut bytes).is_err() {
            continue;
        }
        let key: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        if taken.insert(key.clone()) {
            return Ok(key);
        }
    }
    Err(BatchError::InvalidInput(
        "unable to generate unique site key".to_owned(),
    ))
}

fn canonical_domain(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn dedupe_canonical_domains(domains: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(domains.len());
    for raw in domains {
        let dom = canonical_domain(raw);
        if !dom.is_empty() && seen.insert(dom.clone()) {
            out.push(dom);
        }
    }
    out
}

fn locate_listener(listeners: &[Listener], key: &str) -> Result<usize, BatchError> {
    if !valid_item_key(key) {
        return Err(BatchError::InvalidInput(format!(
            "invalid listener key '{key}'"
        )));
    }
    listeners
        .iter()
        .position(|l| l.key == key)
        .ok_or_else(|| BatchError::NotFound(format!("listener '{key}' not found")))
}

fn map_file_problems(
    problems: Vec<Problem>,
    listener_idx: usize,
    batch_start_idx: Option<usize>,
) -> Vec<BatchProblem> {
    let prefix = format!("listeners[{listener_idx}].sites[");
    problems
        .into_iter()
        .map(|p| {
            if let Some(rest) = p.field.strip_prefix(&prefix)
                && let Some((idx_str, tail)) = rest.split_once(']')
                && let Ok(site_idx) = idx_str.parse::<usize>()
            {
                if let Some(start) = batch_start_idx
                    && site_idx >= start
                {
                    let rel = site_idx - start;
                    return BatchProblem {
                        field: format!("sites[{rel}]{tail}"),
                        reason: p.reason,
                        index: Some(rel),
                    };
                }
                return BatchProblem {
                    field: format!("sites[{site_idx}]{tail}"),
                    reason: p.reason,
                    index: Some(site_idx),
                };
            }
            BatchProblem {
                field: p.field,
                reason: p.reason,
                index: None,
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// 1. Batch Create Sites (`POST /api/webservice/listeners/{key}/sites-batch`)
// ---------------------------------------------------------------------------

/// Request payload for atomic batch site creation on a listener.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct BatchCreateSitesRequest {
    pub sites: Vec<Site>,
    /// Optional default group assigned to sites whose `group` is empty.
    #[serde(alias = "defaultGroup")]
    pub group: String,
}

/// Response returned when a batch create succeeds.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchCreateSitesResponse {
    pub created: usize,
    pub sites: Vec<Site>,
}

/// Atomically creates `1..=MAX_BATCH_SITES` sites on listener `listener_key`.
///
/// If any site fails validation or duplicates a domain on the listener (against
/// existing sites or another site in the same batch), the entire batch fails
/// with [`BatchError::Problems`] and `config` is left completely untouched.
pub fn batch_create_sites(
    config: &mut FileConfig,
    listener_key: &str,
    req: BatchCreateSitesRequest,
) -> Result<(BatchCreateSitesResponse, bool), BatchError> {
    let l_idx = locate_listener(&config.listeners, listener_key)?;
    if req.sites.is_empty() {
        return Err(BatchError::InvalidInput(
            "sites batch cannot be empty".to_owned(),
        ));
    }
    if req.sites.len() > MAX_BATCH_SITES {
        return Err(BatchError::InvalidInput(format!(
            "batch size {} exceeds maximum of {MAX_BATCH_SITES}",
            req.sites.len()
        )));
    }

    let mut candidate = config.clone();
    let base_idx = candidate.listeners[l_idx].sites.len();
    let default_group: String = req.group.trim().chars().take(64).collect();

    let mut taken_keys: HashSet<String> = candidate.listeners[l_idx]
        .sites
        .iter()
        .map(|s| s.key.clone())
        .collect();

    // Map normalized domain -> owner description on this listener.
    let mut domain_owners: HashMap<String, String> = HashMap::new();
    for existing_site in &candidate.listeners[l_idx].sites {
        let label = if existing_site.key.is_empty() {
            existing_site.name.clone()
        } else {
            existing_site.key.clone()
        };
        for dom in &existing_site.domains {
            let norm = canonical_domain(dom);
            if !norm.is_empty() {
                domain_owners.entry(norm).or_insert_with(|| label.clone());
            }
        }
    }

    let mut problems: Vec<BatchProblem> = Vec::new();
    let mut prepared: Vec<Site> = Vec::with_capacity(req.sites.len());

    for (i, mut site) in req.sites.into_iter().enumerate() {
        let trimmed_key = site.key.trim().to_owned();
        if trimmed_key.is_empty() {
            site.key = generate_unique_key(&mut taken_keys)?;
        } else if !valid_item_key(&trimmed_key) {
            problems.push(BatchProblem {
                field: format!("sites[{i}].key"),
                reason: format!("invalid site key '{trimmed_key}'"),
                index: Some(i),
            });
        } else if !taken_keys.insert(trimmed_key.clone()) {
            problems.push(BatchProblem {
                field: format!("sites[{i}].key"),
                reason: format!("duplicate site key '{trimmed_key}' on listener '{listener_key}'"),
                index: Some(i),
            });
        } else {
            site.key = trimmed_key;
        }

        if site.group.trim().is_empty() && !default_group.is_empty() {
            site.group = default_group.clone();
        }

        site.domains = dedupe_canonical_domains(&site.domains);
        if site.name.trim().is_empty()
            && let Some(first_dom) = site.domains.first()
        {
            site.name = first_dom.clone();
        }

        let owner_label = format!("batch[{i}] ({})", site.key);
        for (d_idx, dom) in site.domains.iter().enumerate() {
            if let Some(prev_owner) = domain_owners.get(dom) {
                problems.push(BatchProblem {
                    field: format!("sites[{i}].domains[{d_idx}]"),
                    reason: format!(
                        "domain '{dom}' is already used by site '{prev_owner}' on listener '{listener_key}'"
                    ),
                    index: Some(i),
                });
            } else {
                domain_owners.insert(dom.clone(), owner_label.clone());
            }
        }

        prepared.push(site);
    }

    candidate.listeners[l_idx].sites.extend(prepared);
    candidate = normalize(candidate);

    let model_problems = validate(&candidate);
    problems.extend(map_file_problems(model_problems, l_idx, Some(base_idx)));

    if !problems.is_empty() {
        return Err(BatchError::Problems(problems));
    }

    let created_sites = candidate.listeners[l_idx].sites[base_idx..].to_vec();
    let count = created_sites.len();
    *config = candidate;

    Ok((
        BatchCreateSitesResponse {
            created: count,
            sites: created_sites,
        },
        true,
    ))
}

// ---------------------------------------------------------------------------
// 2. Batch Update / Patch Sites (`PUT /api/webservice/listeners/{key}/sites-batch`)
// ---------------------------------------------------------------------------

/// HSTS header configuration applied via [`SitePatch`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct HstsPatch {
    pub enabled: bool,
    pub max_age_secs: u32,
    pub include_subdomains: bool,
    pub preload: bool,
}

impl Default for HstsPatch {
    fn default() -> Self {
        Self {
            enabled: false,
            max_age_secs: 63_072_000,
            include_subdomains: false,
            preload: false,
        }
    }
}

/// Substring / suffix domain replacement specification.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct DomainReplacement {
    pub from: String,
    pub to: String,
}

/// Fields that can be atomically patched across a batch of sites.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct SitePatch {
    pub enable: Option<bool>,
    pub group: Option<String>,
    #[serde(alias = "compress")]
    pub compression: Option<bool>,
    pub forwarded_headers: Option<bool>,
    pub hsts: Option<HstsPatch>,
    pub hsts_enabled: Option<bool>,
    pub waf: Option<Option<String>>,
    pub trust_auth_users: Option<bool>,
    pub rate_limit: Option<RateLimitConfig>,
    pub access_allow: Option<Vec<String>>,
    pub access_deny: Option<Vec<String>>,
    pub request_headers: Option<Vec<String>>,
    pub response_headers: Option<Vec<String>>,
    pub cors: Option<CorsSite>,
    pub error_page: Option<Option<ErrorPageSite>>,
    pub use_target_host: Option<bool>,
    pub insecure_skip_verify: Option<bool>,
    pub add_domains: Option<Vec<String>>,
    pub remove_domains: Option<Vec<String>>,
    pub replace_domain: Option<DomainReplacement>,
    pub remark: Option<String>,
}

/// Request payload for `PUT /api/webservice/listeners/{key}/sites-batch`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct BatchPatchSitesRequest {
    pub keys: Vec<String>,
    pub patch: Option<SitePatch>,
    #[serde(flatten)]
    pub inline: SitePatch,
}

impl BatchPatchSitesRequest {
    fn effective_patch(&self) -> &SitePatch {
        self.patch.as_ref().unwrap_or(&self.inline)
    }
}

/// Response returned by `PUT /api/webservice/listeners/{key}/sites-batch`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchPatchSitesResponse {
    pub changed: usize,
    pub unchanged: usize,
    pub sites: Vec<Site>,
}

fn validate_waf_policy(
    waf: &Option<String>,
    known_waf_policies: Option<&[String]>,
) -> Result<(), String> {
    let Some(policy) = waf else {
        return Ok(());
    };
    let trimmed = policy.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(format!("invalid WAF policy identifier '{trimmed}'"));
    }
    if let Some(known) = known_waf_policies
        && !known.iter().any(|k| k == trimmed)
    {
        return Err(format!("unknown WAF policy '{trimmed}'"));
    }
    Ok(())
}

fn apply_hsts_header(headers: &mut Vec<String>, hsts: &HstsPatch) {
    headers.retain(|line| {
        !line
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("strict-transport-security")
    });
    if hsts.enabled {
        let max_age = if hsts.max_age_secs == 0 {
            63_072_000
        } else {
            hsts.max_age_secs
        };
        let mut val = format!("Strict-Transport-Security: max-age={max_age}");
        if hsts.include_subdomains {
            val.push_str("; includeSubDomains");
        }
        if hsts.preload {
            val.push_str("; preload");
        }
        headers.push(val);
    }
}

fn apply_waf_marker_header(headers: &mut Vec<String>, waf: &Option<String>) {
    headers.retain(|line| {
        !line
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("x-fg-waf-policy")
    });
    if let Some(policy) = waf {
        let trimmed = policy.trim();
        if !trimmed.is_empty() {
            headers.push(format!("X-FG-WAF-Policy: {trimmed}"));
        }
    }
}

/// Atomically patches `1..=MAX_BATCH_SITES` sites on listener `listener_key`.
pub fn batch_patch_sites(
    config: &mut FileConfig,
    listener_key: &str,
    req: BatchPatchSitesRequest,
    known_waf_policies: Option<&[String]>,
) -> Result<(BatchPatchSitesResponse, bool), BatchError> {
    let l_idx = locate_listener(&config.listeners, listener_key)?;
    if req.keys.is_empty() || req.keys.len() > MAX_BATCH_SITES {
        return Err(BatchError::InvalidInput(format!(
            "expected between 1 and {MAX_BATCH_SITES} site keys"
        )));
    }
    let mut unique_keys = Vec::with_capacity(req.keys.len());
    let mut seen_keys = HashSet::with_capacity(req.keys.len());
    for k in &req.keys {
        if !valid_item_key(k) {
            return Err(BatchError::InvalidInput(format!("invalid site key '{k}'")));
        }
        if seen_keys.insert(k.clone()) {
            unique_keys.push(k.clone());
        }
    }

    let patch = req.effective_patch();
    let mut problems = Vec::new();

    // Pre-validate patch-wide settings (rateLimit, WAF policy).
    if let Some(ref rl_cfg) = patch.rate_limit
        && rl_cfg.enable
        && let Err(err) = RateLimit::from(rl_cfg).validate()
    {
        problems.push(BatchProblem {
            field: "rateLimit".to_owned(),
            reason: err.to_string(),
            index: None,
        });
    }
    if let Some(ref waf_opt) = patch.waf
        && let Err(reason) = validate_waf_policy(waf_opt, known_waf_policies)
    {
        problems.push(BatchProblem {
            field: "waf".to_owned(),
            reason,
            index: None,
        });
    }
    if let Some(ref rep) = patch.replace_domain
        && rep.from.trim().is_empty()
    {
        problems.push(BatchProblem {
            field: "replaceDomain.from".to_owned(),
            reason: "replaceDomain.from cannot be empty".to_owned(),
            index: None,
        });
    }
    if !problems.is_empty() {
        return Err(BatchError::Problems(problems));
    }

    // Verify all requested site keys exist on this listener before mutating.
    let before_normalized = normalize(config.clone());
    let mut candidate = before_normalized.clone();
    let mut target_indices = Vec::with_capacity(unique_keys.len());
    for key in &unique_keys {
        let Some(s_idx) = candidate.listeners[l_idx]
            .sites
            .iter()
            .position(|s| s.key == *key)
        else {
            return Err(BatchError::NotFound(format!(
                "site '{key}' not found on listener '{listener_key}'"
            )));
        };
        target_indices.push(s_idx);
    }

    let mutated_domains = patch.add_domains.is_some()
        || patch.remove_domains.is_some()
        || patch.replace_domain.is_some();

    for (req_pos, &s_idx) in target_indices.iter().enumerate() {
        let site = &mut candidate.listeners[l_idx].sites[s_idx];
        if let Some(en) = patch.enable {
            site.enable = en;
        }
        if let Some(ref grp) = patch.group {
            site.group = grp.trim().chars().take(64).collect();
        }
        if let Some(comp) = patch.compression {
            site.compression = if comp {
                Some(CompressConfig { enabled: true })
            } else {
                None
            };
        }
        if let Some(fh) = patch.forwarded_headers {
            site.forwarded_headers = fh;
        }
        if let Some(ref req_hdrs) = patch.request_headers {
            site.request_headers = req_hdrs.clone();
        }
        if let Some(ref resp_hdrs) = patch.response_headers {
            site.response_headers = resp_hdrs.clone();
        }
        if let Some(ref hsts) = patch.hsts {
            apply_hsts_header(&mut site.response_headers, hsts);
        } else if let Some(hsts_en) = patch.hsts_enabled {
            apply_hsts_header(
                &mut site.response_headers,
                &HstsPatch {
                    enabled: hsts_en,
                    ..HstsPatch::default()
                },
            );
        }
        if let Some(ref waf_opt) = patch.waf {
            apply_waf_marker_header(&mut site.request_headers, waf_opt);
        }
        if let Some(trust) = patch.trust_auth_users {
            site.trust_auth_users = trust;
        }
        if let Some(ref allow) = patch.access_allow {
            site.access_allow = allow.clone();
        }
        if let Some(ref deny) = patch.access_deny {
            site.access_deny = deny.clone();
        }
        if let Some(ref cors) = patch.cors {
            site.cors = cors.clone();
        }
        if let Some(ref ep) = patch.error_page {
            site.error_page = ep.clone();
        }
        if let Some(uth) = patch.use_target_host {
            site.use_target_host = uth;
        }
        if let Some(isv) = patch.insecure_skip_verify {
            site.insecure_skip_verify = isv;
        }
        if let Some(ref remark) = patch.remark {
            site.remark = remark.clone();
        }

        if let Some(ref add) = patch.add_domains {
            let mut combined = site.domains.clone();
            combined.extend(add.iter().cloned());
            site.domains = dedupe_canonical_domains(&combined);
        }
        if let Some(ref rem) = patch.remove_domains {
            let rem_set: HashSet<String> = rem.iter().map(|d| canonical_domain(d)).collect();
            site.domains
                .retain(|d| !rem_set.contains(&canonical_domain(d)));
        }
        if let Some(ref rep) = patch.replace_domain {
            let from = canonical_domain(&rep.from);
            let to = canonical_domain(&rep.to);
            let replaced: Vec<String> = site
                .domains
                .iter()
                .map(|d| canonical_domain(d).replace(&from, &to))
                .collect();
            site.domains = dedupe_canonical_domains(&replaced);
        }

        if mutated_domains && site.domains.is_empty() {
            problems.push(BatchProblem {
                field: format!("sites[{s_idx}].domains"),
                reason: format!("site '{}' cannot have all domains removed", site.key),
                index: Some(req_pos),
            });
        }
    }

    candidate = normalize(candidate);

    if mutated_domains {
        let mut seen_doms: HashMap<String, String> = HashMap::new();
        for (s_idx, site) in candidate.listeners[l_idx].sites.iter().enumerate() {
            for (d_idx, dom) in site.domains.iter().enumerate() {
                if let Some(first_owner) = seen_doms.get(dom) {
                    problems.push(BatchProblem {
                        field: format!("sites[{s_idx}].domains[{d_idx}]"),
                        reason: format!(
                            "domain '{dom}' conflicts between site '{}' and site '{first_owner}'",
                            site.key
                        ),
                        index: Some(s_idx),
                    });
                } else {
                    seen_doms.insert(dom.clone(), site.key.clone());
                }
            }
        }
    }

    let model_problems = validate(&candidate);
    problems.extend(map_file_problems(model_problems, l_idx, None));

    if !problems.is_empty() {
        return Err(BatchError::Problems(problems));
    }

    let mut changed = 0usize;
    let mut unchanged = 0usize;
    let mut updated_sites = Vec::with_capacity(target_indices.len());
    for &s_idx in &target_indices {
        let after = &candidate.listeners[l_idx].sites[s_idx];
        let before = &before_normalized.listeners[l_idx].sites[s_idx];
        if after != before {
            changed += 1;
        } else {
            unchanged += 1;
        }
        updated_sites.push(after.clone());
    }

    let any_changed = changed > 0;
    if any_changed {
        *config = candidate;
    }

    Ok((
        BatchPatchSitesResponse {
            changed,
            unchanged,
            sites: updated_sites,
        },
        any_changed,
    ))
}

// ---------------------------------------------------------------------------
// 3. Batch Delete Sites (`POST /api/webservice/listeners/{key}/sites-delete`)
// ---------------------------------------------------------------------------

/// Request payload for `POST /api/webservice/listeners/{key}/sites-delete`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct BatchDeleteSitesRequest {
    pub keys: Vec<String>,
}

/// Response returned by `POST /api/webservice/listeners/{key}/sites-delete`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchDeleteSitesResponse {
    pub removed: usize,
}

/// Atomically deletes `1..=MAX_BATCH_SITES` sites from listener `listener_key`.
///
/// Mirrors `fg-admin` collection batch delete semantics: every requested site
/// key must exist on the listener, otherwise no sites are removed.
pub fn batch_delete_sites(
    config: &mut FileConfig,
    listener_key: &str,
    req: BatchDeleteSitesRequest,
) -> Result<(BatchDeleteSitesResponse, bool), BatchError> {
    let l_idx = locate_listener(&config.listeners, listener_key)?;
    if req.keys.is_empty() || req.keys.len() > MAX_BATCH_SITES {
        return Err(BatchError::InvalidInput(format!(
            "expected between 1 and {MAX_BATCH_SITES} site keys"
        )));
    }

    let mut unique_keys = Vec::with_capacity(req.keys.len());
    let mut seen = HashSet::with_capacity(req.keys.len());
    for k in &req.keys {
        if !valid_item_key(k) {
            return Err(BatchError::InvalidInput(format!("invalid site key '{k}'")));
        }
        if seen.insert(k.clone()) {
            unique_keys.push(k.clone());
        }
    }

    let existing_keys: HashSet<&str> = config.listeners[l_idx]
        .sites
        .iter()
        .map(|s| s.key.as_str())
        .collect();
    for k in &unique_keys {
        if !existing_keys.contains(k.as_str()) {
            return Err(BatchError::NotFound(format!(
                "site '{k}' not found on listener '{listener_key}'"
            )));
        }
    }

    let mut candidate = config.clone();
    let remove_set: HashSet<&str> = unique_keys.iter().map(String::as_str).collect();
    candidate.listeners[l_idx]
        .sites
        .retain(|s| !remove_set.contains(s.key.as_str()));
    candidate = normalize(candidate);

    let model_problems = validate(&candidate);
    if !model_problems.is_empty() {
        return Err(BatchError::Problems(map_file_problems(
            model_problems,
            l_idx,
            None,
        )));
    }

    let removed = unique_keys.len();
    *config = candidate;
    Ok((BatchDeleteSitesResponse { removed }, removed > 0))
}

// ---------------------------------------------------------------------------
// 4. Cross-Listener Batch Move / Clone / Domain Ops (`POST /api/webservice/sites/batch`)
// ---------------------------------------------------------------------------

/// Identifies a single site on a specific listener (`WP-30 §3.2`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct SiteRef {
    pub listener: String,
    pub site: String,
}

/// Action performed by [`SiteBatchRequest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BatchAction {
    AddDomains,
    RemoveDomains,
    ReplaceDomains,
    SetOptions,
    Move,
    Clone,
}

/// Destination specification for `BatchAction::Move` and `BatchAction::Clone`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct MoveTarget {
    pub listener: String,
    pub group: Option<String>,
    pub before: Option<String>,
    pub after: Option<String>,
}

/// Before/after reference pair reported when moving or cloning sites across listeners.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteMoved {
    pub from: SiteRef,
    pub to: SiteRef,
}

/// Cross-listener batch operation request (`WP-30 §3.2`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SiteBatchRequest {
    pub sites: Vec<SiteRef>,
    pub action: BatchAction,
    #[serde(default)]
    pub domains: Vec<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub options: Option<SitePatch>,
    #[serde(alias = "move")]
    pub move_to: Option<MoveTarget>,
}

/// Result returned by [`execute_site_batch`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchResult {
    pub changed: usize,
    pub unchanged: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub moved: Vec<SiteMoved>,
}

/// Executes a cross-listener [`SiteBatchRequest`] atomically.
pub fn execute_site_batch(
    config: &mut FileConfig,
    req: SiteBatchRequest,
    known_waf_policies: Option<&[String]>,
) -> Result<(BatchResult, bool), BatchError> {
    if req.sites.is_empty() || req.sites.len() > MAX_BATCH_SITES {
        return Err(BatchError::InvalidInput(format!(
            "expected between 1 and {MAX_BATCH_SITES} site references"
        )));
    }

    // Deduplicate SiteRefs preserving order, verifying every listener & site exists.
    let before_normalized = normalize(config.clone());
    let mut unique_refs = Vec::with_capacity(req.sites.len());
    let mut seen_refs = HashSet::new();
    for sref in req.sites {
        let l_idx = locate_listener(&before_normalized.listeners, &sref.listener)?;
        if !before_normalized.listeners[l_idx]
            .sites
            .iter()
            .any(|s| s.key == sref.site)
        {
            return Err(BatchError::NotFound(format!(
                "site '{}' not found on listener '{}'",
                sref.site, sref.listener
            )));
        }
        if seen_refs.insert((sref.listener.clone(), sref.site.clone())) {
            unique_refs.push(sref);
        }
    }

    match req.action {
        BatchAction::AddDomains
        | BatchAction::RemoveDomains
        | BatchAction::ReplaceDomains
        | BatchAction::SetOptions => {
            let patch = match req.action {
                BatchAction::AddDomains => {
                    if req.domains.is_empty() {
                        return Err(BatchError::InvalidInput(
                            "domains cannot be empty for addDomains".to_owned(),
                        ));
                    }
                    SitePatch {
                        add_domains: Some(req.domains),
                        ..SitePatch::default()
                    }
                }
                BatchAction::RemoveDomains => {
                    if req.domains.is_empty() {
                        return Err(BatchError::InvalidInput(
                            "domains cannot be empty for removeDomains".to_owned(),
                        ));
                    }
                    SitePatch {
                        remove_domains: Some(req.domains),
                        ..SitePatch::default()
                    }
                }
                BatchAction::ReplaceDomains => {
                    let from = req.from.unwrap_or_default();
                    let to = req.to.unwrap_or_default();
                    if from.trim().is_empty() || to.trim().is_empty() {
                        return Err(BatchError::InvalidInput(
                            "from and to are required for replaceDomains".to_owned(),
                        ));
                    }
                    SitePatch {
                        replace_domain: Some(DomainReplacement { from, to }),
                        ..SitePatch::default()
                    }
                }
                BatchAction::SetOptions => req.options.ok_or_else(|| {
                    BatchError::InvalidInput("options is required for setOptions".to_owned())
                })?,
                BatchAction::Move | BatchAction::Clone => unreachable!(),
            };

            // Group refs by listener while applying all onto a single candidate.
            let mut candidate = before_normalized.clone();
            let mut by_listener: Vec<(String, Vec<String>)> = Vec::new();
            for sref in &unique_refs {
                if let Some(entry) = by_listener.iter_mut().find(|(lk, _)| *lk == sref.listener) {
                    entry.1.push(sref.site.clone());
                } else {
                    by_listener.push((sref.listener.clone(), vec![sref.site.clone()]));
                }
            }

            let mut total_changed = 0usize;
            let mut total_unchanged = 0usize;
            for (l_key, site_keys) in by_listener {
                let (res, _) = batch_patch_sites(
                    &mut candidate,
                    &l_key,
                    BatchPatchSitesRequest {
                        keys: site_keys,
                        patch: Some(patch.clone()),
                        inline: SitePatch::default(),
                    },
                    known_waf_policies,
                )?;
                total_changed += res.changed;
                total_unchanged += res.unchanged;
            }

            let any_changed = total_changed > 0;
            if any_changed {
                *config = candidate;
            }
            Ok((
                BatchResult {
                    changed: total_changed,
                    unchanged: total_unchanged,
                    moved: Vec::new(),
                },
                any_changed,
            ))
        }
        BatchAction::Move | BatchAction::Clone => {
            let is_clone = req.action == BatchAction::Clone;
            let target = req.move_to.ok_or_else(|| {
                BatchError::InvalidInput("moveTo is required for move/clone".to_owned())
            })?;
            let dst_idx = locate_listener(&before_normalized.listeners, &target.listener)?;
            if target.before.is_some() && target.after.is_some() {
                return Err(BatchError::InvalidInput(
                    "cannot specify both before and after in moveTo".to_owned(),
                ));
            }

            let mut candidate = before_normalized.clone();
            let mut extracted: Vec<(SiteRef, Site)> = Vec::new();
            let mut unchanged = 0usize;

            for sref in &unique_refs {
                if !is_clone && sref.listener == target.listener {
                    // WP-30 §3.3: sites already in the target listener stay put.
                    unchanged += 1;
                    continue;
                }
                let src_idx = locate_listener(&candidate.listeners, &sref.listener)?;
                let Some(pos) = candidate.listeners[src_idx]
                    .sites
                    .iter()
                    .position(|s| s.key == sref.site)
                else {
                    return Err(BatchError::NotFound(format!(
                        "site '{}' not found on listener '{}'",
                        sref.site, sref.listener
                    )));
                };
                let site = if is_clone {
                    candidate.listeners[src_idx].sites[pos].clone()
                } else {
                    candidate.listeners[src_idx].sites.remove(pos)
                };
                extracted.push((sref.clone(), site));
            }

            if extracted.is_empty() {
                return Ok((
                    BatchResult {
                        changed: 0,
                        unchanged,
                        moved: Vec::new(),
                    },
                    false,
                ));
            }

            let mut dst_keys: HashSet<String> = candidate.listeners[dst_idx]
                .sites
                .iter()
                .map(|s| s.key.clone())
                .collect();
            let mut dst_domains: HashMap<String, String> = HashMap::new();
            for s in &candidate.listeners[dst_idx].sites {
                for d in &s.domains {
                    dst_domains.insert(canonical_domain(d), s.key.clone());
                }
            }

            let mut problems = Vec::new();
            let mut ready_sites = Vec::with_capacity(extracted.len());
            let mut moved_records = Vec::with_capacity(extracted.len());

            for (idx, (from_ref, mut site)) in extracted.into_iter().enumerate() {
                // Clones always get a fresh key if cloning onto the same listener,
                // and moves get a fresh key on collision (WP-30 §3.3).
                if is_clone || !dst_keys.insert(site.key.clone()) {
                    site.key = generate_unique_key(&mut dst_keys)?;
                }
                if let Some(ref grp) = target.group {
                    site.group = grp.trim().chars().take(64).collect();
                }
                for (d_idx, dom) in site.domains.iter().enumerate() {
                    let norm = canonical_domain(dom);
                    if let Some(owner) = dst_domains.get(&norm) {
                        problems.push(BatchProblem {
                            field: format!("sites[{idx}].domains[{d_idx}]"),
                            reason: format!(
                                "domain '{norm}' conflicts with site '{owner}' on target listener '{}'",
                                target.listener
                            ),
                            index: Some(idx),
                        });
                    } else {
                        dst_domains.insert(norm, site.key.clone());
                    }
                }
                moved_records.push(SiteMoved {
                    from: from_ref,
                    to: SiteRef {
                        listener: target.listener.clone(),
                        site: site.key.clone(),
                    },
                });
                ready_sites.push(site);
            }

            // Determine insertion position (`before` / `after` / append).
            let insert_pos = if let Some(ref before_key) = target.before {
                candidate.listeners[dst_idx]
                    .sites
                    .iter()
                    .position(|s| s.key == *before_key)
                    .ok_or_else(|| {
                        BatchError::NotFound(format!(
                            "anchor site '{before_key}' not found on target listener '{}'",
                            target.listener
                        ))
                    })?
            } else if let Some(ref after_key) = target.after {
                let p = candidate.listeners[dst_idx]
                    .sites
                    .iter()
                    .position(|s| s.key == *after_key)
                    .ok_or_else(|| {
                        BatchError::NotFound(format!(
                            "anchor site '{after_key}' not found on target listener '{}'",
                            target.listener
                        ))
                    })?;
                p + 1
            } else {
                candidate.listeners[dst_idx].sites.len()
            };

            let changed = ready_sites.len();
            candidate.listeners[dst_idx]
                .sites
                .splice(insert_pos..insert_pos, ready_sites);
            candidate = normalize(candidate);

            let model_problems = validate(&candidate);
            problems.extend(map_file_problems(model_problems, dst_idx, None));
            if !problems.is_empty() {
                return Err(BatchError::Problems(problems));
            }

            *config = candidate;
            Ok((
                BatchResult {
                    changed,
                    unchanged,
                    moved: moved_records,
                },
                true,
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// 5. Site Bundle Export & Import (`POST /api/webservice/sites-export` & `sites-import`)
// ---------------------------------------------------------------------------

/// Request payload for `POST /api/webservice/sites-export`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct SitesExportRequest {
    /// Source listener key (when empty/None, exports across all listeners).
    pub listener: Option<String>,
    /// Optional subset of site keys to export (when empty, exports all sites).
    pub keys: Vec<String>,
}

/// Portable JSON site bundle produced by [`export_sites_bundle`] and consumed by
/// [`import_sites_bundle`].
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct SitesBundle {
    pub version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_listener: Option<String>,
    pub sites: Vec<Site>,
}

/// Conflict handling strategy when importing a [`SitesBundle`] into a listener.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BundleConflictMode {
    /// Reject the entire bundle with `400` if any domain collides.
    #[default]
    Reject,
    /// Skip colliding sites and import non-colliding sites.
    Skip,
}

/// Request payload for `POST /api/webservice/sites-import`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct SitesImportRequest {
    /// Target listener key to import sites into.
    pub listener: String,
    /// Optional wrapped bundle object (alternative to top-level `sites`).
    pub bundle: Option<SitesBundle>,
    /// Direct site array (used when `bundle` is `None`).
    pub sites: Vec<Site>,
    /// `false` (default) = preview only; `true` = persist & publish.
    pub apply: bool,
    /// `false` (default) imports sites disabled for safety; `true` enables them.
    pub enable: bool,
    /// Optional group override applied to imported sites.
    pub group: Option<String>,
    pub on_conflict: BundleConflictMode,
}

/// Per-site preview/apply entry returned by [`import_sites_bundle`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BundleSitePlan {
    pub key: String,
    pub name: String,
    pub domains: Vec<String>,
    pub site_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
}

/// Report returned by `POST /api/webservice/sites-import`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SitesImportReport {
    pub listener: String,
    pub imported: usize,
    pub skipped: usize,
    pub applied: bool,
    pub sites: Vec<BundleSitePlan>,
}

/// Exports matching sites from `config` as a portable [`SitesBundle`] (inline
/// user password hashes are scrubbed so credentials are never leaked in bundles).
pub fn export_sites_bundle(
    config: &FileConfig,
    req: &SitesExportRequest,
) -> Result<SitesBundle, BatchError> {
    let key_filter: Option<HashSet<&str>> =
        (!req.keys.is_empty()).then(|| req.keys.iter().map(String::as_str).collect());

    let mut exported = Vec::new();
    if let Some(ref listener_key) = req.listener
        && !listener_key.trim().is_empty()
    {
        let l_idx = locate_listener(&config.listeners, listener_key.trim())?;
        for site in &config.listeners[l_idx].sites {
            if key_filter
                .as_ref()
                .is_none_or(|set| set.contains(site.key.as_str()))
            {
                let mut cloned = site.clone();
                cloned.users.clear();
                exported.push(cloned);
            }
        }
        if let Some(ref set) = key_filter
            && exported.len() != set.len()
        {
            return Err(BatchError::NotFound(
                "one or more requested site keys were not found on listener".to_owned(),
            ));
        }
    } else {
        for listener in &config.listeners {
            for site in &listener.sites {
                if key_filter
                    .as_ref()
                    .is_none_or(|set| set.contains(site.key.as_str()))
                {
                    let mut cloned = site.clone();
                    cloned.users.clear();
                    exported.push(cloned);
                }
            }
        }
    }

    Ok(SitesBundle {
        version: 1,
        source_listener: req.listener.clone(),
        sites: exported,
    })
}

/// Plans (and when `req.apply == true`, prepares candidate `FileConfig` for)
/// importing a JSON site bundle onto `req.listener`.
pub fn plan_sites_bundle_import(
    config: &FileConfig,
    req: SitesImportRequest,
) -> Result<(SitesImportReport, Option<FileConfig>), BatchError> {
    let l_idx = locate_listener(&config.listeners, req.listener.trim())?;
    let incoming = match req.bundle {
        Some(bundle) => bundle.sites,
        None => req.sites,
    };
    if incoming.is_empty() {
        return Err(BatchError::InvalidInput(
            "site import bundle cannot be empty".to_owned(),
        ));
    }
    if incoming.len() > MAX_BATCH_SITES {
        return Err(BatchError::InvalidInput(format!(
            "bundle size {} exceeds maximum of {MAX_BATCH_SITES}",
            incoming.len()
        )));
    }

    let mut candidate = config.clone();
    let base_idx = candidate.listeners[l_idx].sites.len();
    let mut taken_keys: HashSet<String> = candidate.listeners[l_idx]
        .sites
        .iter()
        .map(|s| s.key.clone())
        .collect();
    let mut domain_owners: HashMap<String, String> = HashMap::new();
    for s in &candidate.listeners[l_idx].sites {
        for d in &s.domains {
            domain_owners.insert(canonical_domain(d), s.key.clone());
        }
    }

    let mut problems = Vec::new();
    let mut site_plans = Vec::with_capacity(incoming.len());
    let mut accepted_sites = Vec::new();

    for (i, mut site) in incoming.into_iter().enumerate() {
        site.users.clear();
        site.enable = req.enable;
        if let Some(ref grp) = req.group {
            site.group = grp.trim().chars().take(64).collect();
        }
        // Always assign a fresh key on bundle import when colliding or empty so
        // cloning exported sites onto another (or same) listener never clashes on key.
        let trimmed_key = site.key.trim().to_owned();
        if trimmed_key.is_empty()
            || !valid_item_key(&trimmed_key)
            || !taken_keys.insert(trimmed_key.clone())
        {
            site.key = generate_unique_key(&mut taken_keys)?;
        } else {
            site.key = trimmed_key;
        }

        site.domains = dedupe_canonical_domains(&site.domains);
        if site.domains.is_empty() {
            problems.push(BatchProblem {
                field: format!("sites[{i}].domains"),
                reason: "site requires at least one domain".to_owned(),
                index: Some(i),
            });
            continue;
        }
        for (d_idx, dom) in site.domains.iter().enumerate() {
            if let Err(err) = normalize_pattern(dom) {
                problems.push(BatchProblem {
                    field: format!("sites[{i}].domains[{d_idx}]"),
                    reason: err.to_string(),
                    index: Some(i),
                });
            }
        }

        let collision = site
            .domains
            .iter()
            .find_map(|d| domain_owners.get(d).map(|owner| (d.clone(), owner.clone())));
        if let Some((dom, owner)) = collision {
            match req.on_conflict {
                BundleConflictMode::Reject => {
                    problems.push(BatchProblem {
                        field: format!("sites[{i}].domains"),
                        reason: format!(
                            "domain '{dom}' conflicts with existing site '{owner}' on listener '{}'",
                            req.listener
                        ),
                        index: Some(i),
                    });
                    continue;
                }
                BundleConflictMode::Skip => {
                    site_plans.push(BundleSitePlan {
                        key: site.key,
                        name: site.name,
                        domains: site.domains,
                        site_type: site.site_type,
                        skipped: Some(format!("domain '{dom}' already used by site '{owner}'")),
                    });
                    continue;
                }
            }
        }

        for dom in &site.domains {
            domain_owners.insert(dom.clone(), site.key.clone());
        }
        site_plans.push(BundleSitePlan {
            key: site.key.clone(),
            name: site.name.clone(),
            domains: site.domains.clone(),
            site_type: site.site_type.clone(),
            skipped: None,
        });
        accepted_sites.push(site);
    }

    if !problems.is_empty() {
        return Err(BatchError::Problems(problems));
    }

    let imported = accepted_sites.len();
    let skipped = site_plans.iter().filter(|p| p.skipped.is_some()).count();

    if imported == 0 {
        return Ok((
            SitesImportReport {
                listener: req.listener,
                imported: 0,
                skipped,
                applied: false,
                sites: site_plans,
            },
            None,
        ));
    }

    candidate.listeners[l_idx].sites.extend(accepted_sites);
    candidate = normalize(candidate);

    let model_problems = validate(&candidate);
    if !model_problems.is_empty() {
        return Err(BatchError::Problems(map_file_problems(
            model_problems,
            l_idx,
            Some(base_idx),
        )));
    }

    let next_config = req.apply.then_some(candidate);
    Ok((
        SitesImportReport {
            listener: req.listener,
            imported,
            skipped,
            applied: false,
            sites: site_plans,
        },
        next_config,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::model::Settings;

    fn sample_config() -> FileConfig {
        normalize(FileConfig {
            settings: Settings::default(),
            listeners: vec![
                Listener {
                    key: "http80".to_owned(),
                    name: "HTTP".to_owned(),
                    enable: false,
                    network: "tcp".to_owned(),
                    listen_ip: "0.0.0.0".to_owned(),
                    port: 80,
                    sites: vec![Site {
                        key: "existing1".to_owned(),
                        name: "Base".to_owned(),
                        enable: false,
                        domains: vec!["base.example.com".to_owned()],
                        site_type: "proxy".to_owned(),
                        targets: vec!["http://127.0.0.1:8080".to_owned()],
                        ..Site::default()
                    }],
                    ..Listener::default()
                },
                Listener {
                    key: "https443".to_owned(),
                    name: "HTTPS".to_owned(),
                    enable: false,
                    network: "tcp".to_owned(),
                    listen_ip: "0.0.0.0".to_owned(),
                    port: 443,
                    tls: true,
                    sites: Vec::new(),
                    ..Listener::default()
                },
            ],
            panels: Vec::new(),
        })
    }

    #[test]
    fn batch_create_rolls_back_all_when_one_site_invalid() {
        let mut cfg = sample_config();
        let snapshot = cfg.clone();

        let mut sites = Vec::new();
        for i in 0..9 {
            sites.push(Site {
                domains: vec![format!("ok{i}.example.com")],
                site_type: "proxy".to_owned(),
                targets: vec!["http://127.0.0.1:9000".to_owned()],
                ..Site::default()
            });
        }
        // 10th site is invalid (proxy with empty targets).
        sites.push(Site {
            domains: vec!["broken.example.com".to_owned()],
            site_type: "proxy".to_owned(),
            targets: Vec::new(),
            ..Site::default()
        });

        let err = batch_create_sites(
            &mut cfg,
            "http80",
            BatchCreateSitesRequest {
                sites,
                group: "prod".to_owned(),
            },
        )
        .expect_err("must reject entire batch");

        match err {
            BatchError::Problems(probs) => {
                assert!(probs.iter().any(|p| p.index == Some(9)));
            }
            other => panic!("expected Problems, got {other:?}"),
        }
        assert_eq!(cfg, snapshot, "live config must remain untouched");
    }

    #[test]
    fn batch_patch_rejects_unknown_waf_policy() {
        let mut cfg = sample_config();
        let snapshot = cfg.clone();
        let known = vec!["strict".to_owned(), "balanced".to_owned()];

        let err = batch_patch_sites(
            &mut cfg,
            "http80",
            BatchPatchSitesRequest {
                keys: vec!["existing1".to_owned()],
                patch: Some(SitePatch {
                    waf: Some(Some("nonexistent".to_owned())),
                    ..SitePatch::default()
                }),
                inline: SitePatch::default(),
            },
            Some(&known),
        )
        .expect_err("unknown WAF policy must fail");

        assert!(matches!(err, BatchError::Problems(_)));
        assert_eq!(cfg, snapshot);
    }

    #[test]
    fn batch_move_regenerates_key_on_collision_and_preserves_order() {
        let mut cfg = sample_config();
        cfg.listeners[1].sites.push(Site {
            key: "existing1".to_owned(),
            name: "AlreadyOn443".to_owned(),
            enable: false,
            domains: vec!["other.example.com".to_owned()],
            site_type: "text".to_owned(),
            text_body: "hi".to_owned(),
            ..Site::default()
        });

        let (res, changed) = execute_site_batch(
            &mut cfg,
            SiteBatchRequest {
                sites: vec![SiteRef {
                    listener: "http80".to_owned(),
                    site: "existing1".to_owned(),
                }],
                action: BatchAction::Move,
                domains: Vec::new(),
                from: None,
                to: None,
                options: None,
                move_to: Some(MoveTarget {
                    listener: "https443".to_owned(),
                    group: Some("migrated".to_owned()),
                    before: Some("existing1".to_owned()),
                    after: None,
                }),
            },
            None,
        )
        .expect("move succeeds");

        assert!(changed);
        assert_eq!(res.changed, 1);
        assert_eq!(res.moved.len(), 1);
        assert_ne!(res.moved[0].to.site, "existing1");
        assert!(cfg.listeners[0].sites.is_empty());
        assert_eq!(cfg.listeners[1].sites.len(), 2);
        // Inserted BEFORE `existing1` on https443!
        assert_eq!(cfg.listeners[1].sites[0].key, res.moved[0].to.site);
        assert_eq!(cfg.listeners[1].sites[0].group, "migrated");
        assert_eq!(cfg.listeners[1].sites[1].key, "existing1");
    }
}
