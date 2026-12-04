//! WAF runtime provider (`WafProvider`, `WafManager`), compilation,
//! hit logging, Prometheus metrics, and `waf.blocked` event publishing
//! (WP-55 §3.2, §3.3 & §6).

use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use arc_swap::ArcSwap;
use axum::body::Bytes;
use fg_core::{
    events::{Event, EventBus, Kind},
    metrics::Sample,
};
use fg_waf_engine::{
    BodyLimitAction as EngineBodyLimitAction, RequestHead, RuleEngineMode, Waf, WafConfig,
};
use serde::Serialize;

use crate::{
    buffer::{BodyDecision, BodyPolicy, BodySkipReason, prepare_body},
    bypass::{BypassContext, BypassReason, check_bypass},
    crs,
    model::{BodyLimitAction, FileConfig, Instance, Mode, RuleSetKind, limits},
    safeline::{
        SafeLineClient, SafeLineRequest, SafeLineTransport, SafeLineVerdict, SystemTransport,
    },
    webdav_mode,
};

/// Final verdict returned by [`WafProvider::check`] / [`WafManager::check_async`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Request passed inspection (or was bypassed / instance missing, disabled, or failed to compile).
    Pass,
    /// Request was blocked with an HTTP status code, rendered response body, and optional event ID.
    Block {
        status: u16,
        body: Bytes,
        event_id: Option<String>,
    },
    /// Request matched in `detect` mode: hit was logged and counted, but request passes.
    DetectPass,
}

impl Verdict {
    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Block { .. })
    }

    pub fn is_pass(&self) -> bool {
        matches!(self, Self::Pass)
    }

    pub fn is_detect_pass(&self) -> bool {
        matches!(self, Self::DetectPass)
    }

    /// Returns the appropriate HTTP `Content-Type` header for a [`Verdict::Block`] payload.
    pub fn content_type(&self) -> &'static str {
        match self {
            Self::Block { body, .. } if body.starts_with(b"<!DOCTYPE html") => {
                "text/html; charset=utf-8"
            }
            Self::Block { .. } => "application/json; charset=utf-8",
            Self::Pass | Self::DetectPass => "text/plain; charset=utf-8",
        }
    }
}

/// Diagnostic outcome populated on [`WafRequest::outcome`] during inspection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestOutcome {
    /// Set to `Some("waf")` when blocked (mirrors WP-55 access log `deny = waf`).
    pub deny: Option<&'static str>,
    /// Populated when the request bypassed WAF & SafeLine.
    pub bypassed: Option<BypassReason>,
    /// Populated when request body inspection was skipped.
    pub body_skipped: Option<BodySkipReason>,
    /// Number of request body bytes inspected.
    pub body_inspected_bytes: usize,
    /// Number of trailing request body bytes left uninspected (forwarded untouched in `partial` or skipped mode).
    pub body_remainder_bytes: usize,
    /// Event ID assigned on block or detect hit.
    pub event_id: Option<String>,
    /// Rule IDs that matched during evaluation.
    pub matched_rule_ids: Vec<String>,
    /// Subsystem that produced the block/detect hit (`"seclang"`, `"safeline"`, or `"body_limit"`).
    pub source: Option<&'static str>,
}

/// One HTTP request passed to [`WafProvider::check`] or [`WafManager::check_async`].
#[derive(Clone, Debug)]
pub struct WafRequest<'a> {
    pub method: String,
    pub uri: String,
    pub protocol: String,
    pub host: String,
    pub headers: Vec<(String, String)>,
    pub remote_addr: Option<IpAddr>,
    pub body: &'a [u8],
    pub bypass: BypassContext,
    pub skip_body: bool,
    pub outcome: RequestOutcome,
}

impl<'a> WafRequest<'a> {
    pub fn new(method: impl Into<String>, uri: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            uri: uri.into(),
            protocol: "HTTP/1.1".to_owned(),
            host: String::new(),
            headers: Vec::new(),
            remote_addr: None,
            body: &[],
            bypass: BypassContext::default(),
            skip_body: false,
            outcome: RequestOutcome::default(),
        }
    }

    pub fn with_protocol(mut self, protocol: impl Into<String>) -> Self {
        self.protocol = protocol.into();
        self
    }

    pub fn with_host(mut self, host: impl Into<String>) -> Self {
        self.host = host.into();
        self
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn with_remote_addr(mut self, addr: IpAddr) -> Self {
        self.remote_addr = Some(addr);
        self
    }

    pub fn with_body(mut self, body: &'a [u8]) -> Self {
        self.body = body;
        self
    }

    pub fn with_bypass(mut self, bypass: BypassContext) -> Self {
        self.bypass = bypass;
        self
    }

    pub fn with_skip_body(mut self, skip_body: bool) -> Self {
        self.skip_body = skip_body;
        self
    }

    /// The inspected prefix of `self.body`.
    pub fn inspected_body(&self) -> &'a [u8] {
        let end = self.outcome.body_inspected_bytes.min(self.body.len());
        &self.body[..end]
    }

    /// The uninspected suffix of `self.body` (non-empty in `partial` or skipped mode).
    pub fn uninspected_remainder(&self) -> &'a [u8] {
        let start = self.outcome.body_inspected_bytes.min(self.body.len());
        &self.body[start..]
    }

    /// The full body to forward upstream (inspected prefix + untouched remainder).
    pub fn forwarded_body(&self) -> &'a [u8] {
        self.body
    }
}

/// Interface consumed by the web service pipeline (WP-55 §3.2).
pub trait WafProvider: Send + Sync {
    /// Returns `true` when `key` exists, is enabled, and compiled without error
    /// (compile-failed instances are treated as absent so requests pass).
    fn has(&self, key: &str) -> bool;

    /// Inspects a request against the WAF instance identified by `key`.
    fn check(&self, key: &str, req: &mut WafRequest<'_>) -> Verdict;
}

/// One recorded hit/block entry in the bounded in-memory log ring buffer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HitLogEntry {
    pub timestamp_secs: u64,
    pub event_id: String,
    pub instance_key: String,
    pub mode: String,
    pub action: String,
    pub source: String,
    pub client_ip: Option<String>,
    pub host: String,
    pub method: String,
    pub path: String,
    pub rule_id: String,
    pub message: String,
    pub status: u16,
}

/// Query filters for [`WafManager::query_logs`].
#[derive(Clone, Debug, Default)]
pub struct LogFilter {
    pub instance: Option<String>,
    pub host: Option<String>,
    pub client_ip: Option<String>,
    pub keyword: Option<String>,
}

/// Read-only runtime status surfaced on each item in `GET /api/waf/instances` (WP-55 §4).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceStatus {
    pub active: bool,
    pub rule_count: usize,
    pub last_error: Option<String>,
    pub blocked_count: u64,
    pub hit_count: u64,
    pub detected_count: u64,
    pub safeline_error: Option<String>,
    pub safeline_failures: u64,
}

#[derive(Default)]
struct InstanceCounters {
    requests: AtomicU64,
    hits: AtomicU64,
    blocked: AtomicU64,
    detected: AtomicU64,
    bypassed: AtomicU64,
    safeline_failures: AtomicU64,
    last_safeline_error: Mutex<Option<String>>,
}

#[derive(Clone)]
struct CompiledInstance {
    key: String,
    enable: bool,
    mode: Mode,
    body_policy: BodyPolicy,
    waf: Option<Waf>,
    safeline: Option<SafeLineClient>,
    compile_error: Option<String>,
    rule_count: usize,
    counters: Arc<InstanceCounters>,
}

impl CompiledInstance {
    fn is_active_native(&self) -> bool {
        self.enable && self.waf.is_some() && self.compile_error.is_none() && self.safeline.is_none()
    }
}

/// Compiled rules awaiting publication against the snapshot they were prepared from.
pub struct NativeRuleSwap {
    base: Arc<HashMap<String, Arc<CompiledInstance>>>,
    compiled: Arc<CompiledInstance>,
}

/// Why a native rule replacement could not be prepared.
#[derive(Debug, PartialEq, Eq)]
pub enum NativeRuleSwapError {
    /// The instance is inactive or no longer in the required mode.
    Unavailable,
    /// The candidate rules could not be compiled.
    InvalidRules,
}

/// Live WAF instance manager holding an atomically swappable map of compiled
/// instances, per-instance counters, hit logs, and optional `EventBus`.
pub struct WafManager {
    snapshot: ArcSwap<HashMap<String, Arc<CompiledInstance>>>,
    counters_by_key: Mutex<HashMap<String, Arc<InstanceCounters>>>,
    events: Option<EventBus>,
    transport: Arc<dyn SafeLineTransport>,
    logs: Mutex<VecDeque<HitLogEntry>>,
}

impl Default for WafManager {
    fn default() -> Self {
        Self::new(None, Arc::new(SystemTransport))
    }
}

impl WafManager {
    /// Creates an empty manager with optional [`EventBus`] and injectable [`SafeLineTransport`].
    pub fn new(events: Option<EventBus>, transport: Arc<dyn SafeLineTransport>) -> Self {
        Self {
            snapshot: ArcSwap::from_pointee(HashMap::new()),
            counters_by_key: Mutex::new(HashMap::new()),
            events,
            transport,
            logs: Mutex::new(VecDeque::with_capacity(limits::MAX_HIT_LOGS)),
        }
    }

    /// Convenience constructor compiling an initial [`FileConfig`].
    pub fn from_config(
        config: &FileConfig,
        events: Option<EventBus>,
        transport: Arc<dyn SafeLineTransport>,
    ) -> Self {
        let mgr = Self::new(events, transport);
        mgr.reload(config);
        mgr
    }

    /// Returns the configured [`SafeLineTransport`] (used by management API test route).
    pub fn transport(&self) -> Arc<dyn SafeLineTransport> {
        Arc::clone(&self.transport)
    }

    /// Compiles every instance in `config` and atomically publishes the new
    /// snapshot. Compile errors on individual instances are recorded cleanly
    /// without rejecting other valid instances.
    pub fn reload(&self, config: &FileConfig) {
        let mut map = HashMap::with_capacity(config.instances.len());
        let mut counter_table = self
            .counters_by_key
            .lock()
            .expect("waf counters lock poisoned");

        for inst in &config.instances {
            if inst.key.is_empty() {
                continue;
            }
            let counters = Arc::clone(
                counter_table
                    .entry(inst.key.clone())
                    .or_insert_with(|| Arc::new(InstanceCounters::default())),
            );
            let compiled = compile_instance(inst, counters, Arc::clone(&self.transport));
            map.insert(inst.key.clone(), Arc::new(compiled));
        }

        // Prune counter entries for deleted keys so memory stays bounded.
        counter_table.retain(|k, _| map.contains_key(k));
        drop(counter_table);

        self.snapshot.store(Arc::new(map));
    }

    /// Read-only runtime status for one instance key.
    pub fn instance_status(&self, key: &str) -> InstanceStatus {
        let snap = self.snapshot.load();
        let Some(inst) = snap.get(key) else {
            return InstanceStatus::default();
        };
        let safeline_error = inst
            .counters
            .last_safeline_error
            .lock()
            .expect("safeline error lock poisoned")
            .clone();
        InstanceStatus {
            active: inst.enable && inst.compile_error.is_none(),
            rule_count: inst.rule_count,
            last_error: inst.compile_error.clone(),
            blocked_count: inst.counters.blocked.load(Ordering::Relaxed),
            hit_count: inst.counters.hits.load(Ordering::Relaxed),
            detected_count: inst.counters.detected.load(Ordering::Relaxed),
            safeline_error,
            safeline_failures: inst.counters.safeline_failures.load(Ordering::Relaxed),
        }
    }

    /// Returns the actual mode of an active instance that uses only the native engine.
    pub fn native_enforcement_mode(&self, key: &str) -> Option<Mode> {
        let snapshot = self.snapshot.load();
        let instance = snapshot.get(key)?;
        instance.is_active_native().then_some(instance.mode)
    }

    /// Publishes blocking mode for an active native detection instance.
    ///
    /// The same rules, body policy, counters, and logs remain in use. A
    /// concurrent snapshot replacement causes this operation to return false.
    pub fn strengthen_native_enforcement(&self, key: &str) -> bool {
        let snapshot = self.snapshot.load_full();
        let Some(instance) = snapshot
            .get(key)
            .filter(|instance| instance.is_active_native() && instance.mode == Mode::Detect)
        else {
            return false;
        };
        let mut strengthened = instance.as_ref().clone();
        strengthened.mode = Mode::Block;
        let mut replacement = (*snapshot).clone();
        replacement.insert(key.to_owned(), Arc::new(strengthened));
        let previous = self
            .snapshot
            .compare_and_swap(&snapshot, Arc::new(replacement));
        Arc::ptr_eq(&snapshot, &previous)
    }

    /// Compiles a native candidate against the active instance and reuses its counters.
    ///
    /// # Errors
    /// Returns an error for an unavailable instance or a candidate that fails compilation.
    pub fn prepare_native_rule_swap(
        &self,
        candidate: &Instance,
    ) -> Result<NativeRuleSwap, NativeRuleSwapError> {
        let base = self.snapshot.load_full();
        let active = base
            .get(&candidate.key)
            .filter(|active| {
                active.is_active_native()
                    && candidate.enable
                    && !candidate.safeline.enable
                    && active.mode == candidate.mode
                    && active.body_policy
                        == BodyPolicy::new(
                            candidate.effective_body_limit_bytes(),
                            candidate.body_limit_action,
                            candidate.parsed_skip_body_paths(),
                        )
            })
            .ok_or(NativeRuleSwapError::Unavailable)?;
        let mut compiled = compile_instance(
            candidate,
            Arc::clone(&active.counters),
            Arc::clone(&self.transport),
        );
        let Some((candidate_waf, active_waf)) = compiled.waf.as_mut().zip(active.waf.as_ref())
        else {
            return Err(NativeRuleSwapError::InvalidRules);
        };
        if !candidate_waf.warnings().is_empty() {
            return Err(NativeRuleSwapError::InvalidRules);
        }
        if !candidate_waf.retain_inspection_state(active_waf) {
            return Err(NativeRuleSwapError::Unavailable);
        }
        Ok(NativeRuleSwap {
            base,
            compiled: Arc::new(compiled),
        })
    }

    /// Atomically publishes a prepared rule set if the base snapshot is still current.
    pub fn publish_native_rule_swap(&self, swap: NativeRuleSwap) -> bool {
        let mut replacement = (*swap.base).clone();
        replacement.insert(swap.compiled.key.clone(), swap.compiled);
        let previous = self
            .snapshot
            .compare_and_swap(&swap.base, Arc::new(replacement));
        Arc::ptr_eq(&swap.base, &previous)
    }

    /// Body policy for an enabled instance with a usable inspection engine.
    pub fn body_policy(&self, key: &str) -> Option<BodyPolicy> {
        let snap = self.snapshot.load();
        let instance = snap.get(key)?;
        (instance.enable && (instance.compile_error.is_none() || instance.safeline.is_some()))
            .then(|| instance.body_policy.clone())
    }

    /// Queries the bounded in-memory hit log buffer (most recent last).
    pub fn query_logs(&self, filter: &LogFilter) -> Vec<HitLogEntry> {
        let guard = self.logs.lock().expect("waf logs lock poisoned");
        let kw = filter.keyword.as_deref().map(str::to_ascii_lowercase);
        guard
            .iter()
            .filter(|entry| {
                if let Some(inst) = &filter.instance
                    && entry.instance_key != *inst
                {
                    return false;
                }
                if let Some(host) = &filter.host
                    && !entry.host.eq_ignore_ascii_case(host)
                {
                    return false;
                }
                if let Some(ip) = &filter.client_ip
                    && entry.client_ip.as_deref() != Some(ip.as_str())
                {
                    return false;
                }
                if let Some(needle) = &kw {
                    let hay = format!(
                        "{} {} {} {} {}",
                        entry.host, entry.path, entry.rule_id, entry.message, entry.event_id
                    )
                    .to_ascii_lowercase();
                    if !hay.contains(needle) {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect()
    }

    /// Clears the in-memory hit log buffer.
    pub fn clear_logs(&self) {
        self.logs.lock().expect("waf logs lock poisoned").clear();
    }

    /// Exports Prometheus `ferrumgate_waf_*` samples across all instances.
    pub fn samples(&self) -> Vec<Sample> {
        let snap = self.snapshot.load();
        let mut keys: Vec<&String> = snap.keys().collect();
        keys.sort();

        let total_instances = keys.len();
        let enabled_instances = keys
            .iter()
            .filter(|k| {
                let inst = &snap[**k];
                inst.enable && inst.compile_error.is_none()
            })
            .count();

        let mut out = Vec::with_capacity(2 + keys.len() * 8);
        out.push(Sample::gauge(
            "ferrumgate_waf_instances",
            "Total configured WAF instances",
            total_instances as f64,
        ));
        out.push(Sample::gauge(
            "ferrumgate_waf_instances_enabled",
            "Enabled and active WAF instances",
            enabled_instances as f64,
        ));

        for key in keys {
            let inst = &snap[key];
            let c = &inst.counters;
            out.push(
                Sample::counter(
                    "ferrumgate_waf_requests_total",
                    "Requests evaluated by a WAF instance",
                    c.requests.load(Ordering::Relaxed) as f64,
                )
                .label("instance", key),
            );
            out.push(
                Sample::counter(
                    "ferrumgate_waf_hits_total",
                    "Rule hits recorded by a WAF instance",
                    c.hits.load(Ordering::Relaxed) as f64,
                )
                .label("instance", key),
            );
            out.push(
                Sample::counter(
                    "ferrumgate_waf_blocked_total",
                    "Requests blocked by a WAF instance",
                    c.blocked.load(Ordering::Relaxed) as f64,
                )
                .label("instance", key),
            );
            out.push(
                Sample::counter(
                    "ferrumgate_waf_detected_total",
                    "Requests matched in detect mode by a WAF instance",
                    c.detected.load(Ordering::Relaxed) as f64,
                )
                .label("instance", key),
            );
            out.push(
                Sample::counter(
                    "ferrumgate_waf_bypassed_total",
                    "Requests that bypassed a WAF instance",
                    c.bypassed.load(Ordering::Relaxed) as f64,
                )
                .label("instance", key),
            );
            out.push(
                Sample::counter(
                    "ferrumgate_waf_safeline_failures_total",
                    "SafeLine detector failures for a WAF instance",
                    c.safeline_failures.load(Ordering::Relaxed) as f64,
                )
                .label("instance", key),
            );
            out.push(
                Sample::gauge(
                    "ferrumgate_waf_rules",
                    "Compiled SecLang rules in a WAF instance",
                    inst.rule_count as f64,
                )
                .label("instance", key),
            );
            out.push(
                Sample::gauge(
                    "ferrumgate_waf_compile_errors",
                    "Whether a WAF instance failed to compile (1 = error, 0 = ok)",
                    if inst.compile_error.is_some() {
                        1.0
                    } else {
                        0.0
                    },
                )
                .label("instance", key),
            );
        }

        out
    }

    /// Async inspection pipeline: bypass -> body buffer policy -> SafeLine -> SecLang.
    pub async fn check_async(&self, key: &str, req: &mut WafRequest<'_>) -> Verdict {
        let snap = self.snapshot.load();
        let Some(inst) = snap.get(key).cloned() else {
            return Verdict::Pass;
        };
        if !inst.enable {
            return Verdict::Pass;
        }
        // Compile-failed instances without SafeLine pass cleanly.
        if inst.compile_error.is_some() && inst.safeline.is_none() {
            return Verdict::Pass;
        }

        // 1. Bypass rules (bypass BOTH SafeLine and SecLang).
        if let Some(reason) = check_bypass(&req.bypass) {
            inst.counters.bypassed.fetch_add(1, Ordering::Relaxed);
            req.outcome.bypassed = Some(reason);
            return Verdict::Pass;
        }

        inst.counters.requests.fetch_add(1, Ordering::Relaxed);

        // 2. Request body buffering / limit / skip strategy.
        let (inspected_body, skip_body_for_engines) = match prepare_body(
            &inst.body_policy,
            &req.protocol,
            &req.uri,
            &req.headers,
            req.skip_body,
            req.body,
        ) {
            BodyDecision::RejectTooLarge { limit, observed } => {
                let event_id = generate_event_id();
                let msg = format!("Request body length {observed} exceeds limit of {limit} bytes");
                inst.counters.hits.fetch_add(1, Ordering::Relaxed);
                inst.counters.blocked.fetch_add(1, Ordering::Relaxed);
                req.outcome.deny = Some("waf");
                req.outcome.event_id = Some(event_id.clone());
                req.outcome.source = Some("body_limit");
                req.outcome.matched_rule_ids.push("body_limit".to_owned());

                self.record_hit_and_event(
                    &inst,
                    req,
                    "blocked",
                    "body_limit",
                    "body_limit",
                    &msg,
                    413,
                    &event_id,
                    true,
                );
                let body = render_block_body(&req.headers, 413, &event_id, Some(&msg));
                return Verdict::Block {
                    status: 413,
                    body,
                    event_id: Some(event_id),
                };
            }
            BodyDecision::Skipped { reason } => {
                req.outcome.body_skipped = Some(reason);
                req.outcome.body_inspected_bytes = 0;
                req.outcome.body_remainder_bytes = req.body.len();
                (Vec::new(), true)
            }
            BodyDecision::Inspect {
                inspected,
                remainder,
                ..
            } => {
                req.outcome.body_inspected_bytes = inspected.len();
                req.outcome.body_remainder_bytes = remainder.len();
                (inspected, false)
            }
        };

        let mut detected_any = false;

        // 3. Optional SafeLine external detector (runs before SecLang rule sets).
        if let Some(sl_client) = &inst.safeline {
            let sl_req = SafeLineRequest {
                method: &req.method,
                uri: &req.uri,
                protocol: &req.protocol,
                host: &req.host,
                headers: &req.headers,
                remote_addr: req.remote_addr,
                body: &inspected_body,
                skip_body: skip_body_for_engines,
            };
            match sl_client.inspect(&sl_req).await {
                Ok(SafeLineVerdict::Block {
                    status,
                    event_id,
                    reason,
                }) => {
                    let eid = event_id.unwrap_or_else(generate_event_id);
                    let msg = reason.unwrap_or_else(|| "Blocked by SafeLine detector".to_owned());
                    inst.counters.hits.fetch_add(1, Ordering::Relaxed);
                    req.outcome.event_id = Some(eid.clone());
                    req.outcome.source = Some("safeline");
                    req.outcome.matched_rule_ids.push("safeline".to_owned());

                    match inst.mode {
                        Mode::Detect => {
                            inst.counters.detected.fetch_add(1, Ordering::Relaxed);
                            self.record_hit_and_event(
                                &inst, req, "detected", "safeline", "safeline", &msg, status, &eid,
                                false,
                            );
                            detected_any = true;
                        }
                        Mode::Block => {
                            inst.counters.blocked.fetch_add(1, Ordering::Relaxed);
                            req.outcome.deny = Some("waf");
                            self.record_hit_and_event(
                                &inst, req, "blocked", "safeline", "safeline", &msg, status, &eid,
                                true,
                            );
                            let body = render_block_body(&req.headers, status, &eid, Some(&msg));
                            return Verdict::Block {
                                status,
                                body,
                                event_id: Some(eid),
                            };
                        }
                    }
                }
                Ok(SafeLineVerdict::Pass) => {}
                Err(err) => {
                    inst.counters
                        .safeline_failures
                        .fetch_add(1, Ordering::Relaxed);
                    *inst
                        .counters
                        .last_safeline_error
                        .lock()
                        .expect("safeline error lock poisoned") = Some(err.to_string());
                    tracing::warn!(
                        instance = %inst.key,
                        %err,
                        fail_closed = sl_client.fail_closed(),
                        "SafeLine detector unavailable"
                    );
                    if sl_client.fail_closed() {
                        let eid = generate_event_id();
                        let msg = "WAF detector unavailable".to_owned();
                        inst.counters.blocked.fetch_add(1, Ordering::Relaxed);
                        req.outcome.deny = Some("waf");
                        req.outcome.event_id = Some(eid.clone());
                        req.outcome.source = Some("safeline");
                        req.outcome
                            .matched_rule_ids
                            .push("safeline_unavailable".to_owned());
                        self.record_hit_and_event(
                            &inst,
                            req,
                            "blocked",
                            "safeline",
                            "safeline_unavailable",
                            &msg,
                            503,
                            &eid,
                            true,
                        );
                        let body = render_block_body(&req.headers, 503, &eid, Some(&msg));
                        return Verdict::Block {
                            status: 503,
                            body,
                            event_id: Some(eid),
                        };
                    }
                }
            }
        }

        // 4. Local SecLang engine evaluation.
        if let Some(waf) = &inst.waf
            && let Some(verdict) = self.eval_seclang(&inst, waf, req, &inspected_body)
        {
            return verdict;
        }

        if detected_any {
            Verdict::DetectPass
        } else {
            Verdict::Pass
        }
    }

    fn eval_seclang(
        &self,
        inst: &CompiledInstance,
        waf: &Waf,
        req: &mut WafRequest<'_>,
        inspected_body: &[u8],
    ) -> Option<Verdict> {
        let mut headers = req.headers.clone();
        if !req.host.is_empty()
            && !headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("host"))
        {
            headers.push(("Host".to_owned(), req.host.clone()));
        }

        let head = RequestHead {
            method: req.method.clone(),
            uri: req.uri.clone(),
            protocol: if req.protocol.is_empty() {
                "HTTP/1.1".to_owned()
            } else {
                req.protocol.clone()
            },
            headers,
            remote_addr: req.remote_addr,
        };

        let mut tx = waf.new_transaction();
        tx.process_request_headers(&head);
        tx.process_request_body(inspected_body);
        tx.process_logging();

        let matched = tx.matched_rules();
        if !matched.is_empty() {
            inst.counters
                .hits
                .fetch_add(matched.len() as u64, Ordering::Relaxed);
            for m in matched {
                req.outcome.matched_rule_ids.push(m.id.to_string());
            }
        }

        let intervention = tx.intervention()?;
        let event_id = generate_event_id();
        let rule_id = intervention.rule_id.to_string();
        let msg = if intervention.message.is_empty() {
            "Request blocked by WAF rule".to_owned()
        } else {
            intervention.message.clone()
        };
        let status = intervention.status;

        req.outcome.event_id = Some(event_id.clone());
        req.outcome.source = Some("seclang");

        match inst.mode {
            Mode::Detect => {
                inst.counters.detected.fetch_add(1, Ordering::Relaxed);
                tracing::info!(
                    instance = %inst.key,
                    rule_id = %rule_id,
                    status,
                    path = %sanitize_visitor_text(request_path(&req.uri)),
                    "WAF detect-only hit"
                );
                self.record_hit_and_event(
                    inst, req, "detected", "seclang", &rule_id, &msg, status, &event_id, false,
                );
                Some(Verdict::DetectPass)
            }
            Mode::Block => {
                inst.counters.blocked.fetch_add(1, Ordering::Relaxed);
                req.outcome.deny = Some("waf");
                tracing::warn!(
                    instance = %inst.key,
                    rule_id = %rule_id,
                    status,
                    event_id = %event_id,
                    path = %sanitize_visitor_text(request_path(&req.uri)),
                    "WAF blocked request"
                );
                self.record_hit_and_event(
                    inst, req, "blocked", "seclang", &rule_id, &msg, status, &event_id, true,
                );
                let body = render_block_body(&req.headers, status, &event_id, Some(&msg));
                Some(Verdict::Block {
                    status,
                    body,
                    event_id: Some(event_id),
                })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_hit_and_event(
        &self,
        inst: &CompiledInstance,
        req: &WafRequest<'_>,
        action: &str,
        source: &str,
        rule_id: &str,
        message: &str,
        status: u16,
        event_id: &str,
        emit_block_event: bool,
    ) {
        let host = sanitize_visitor_text(effective_host(req));
        let path = sanitize_visitor_text(request_path(&req.uri));
        let method = sanitize_visitor_text(&req.method);
        let safe_msg = sanitize_visitor_text(message);
        let safe_rule = sanitize_visitor_text(rule_id);
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        {
            let mut logs = self.logs.lock().expect("waf logs lock poisoned");
            if logs.len() >= limits::MAX_HIT_LOGS {
                logs.pop_front();
            }
            logs.push_back(HitLogEntry {
                timestamp_secs: now_secs,
                event_id: event_id.to_owned(),
                instance_key: inst.key.clone(),
                mode: inst.mode.as_str().to_owned(),
                action: action.to_owned(),
                source: source.to_owned(),
                client_ip: req.remote_addr.map(|ip| ip.to_string()),
                host: host.clone(),
                method: method.clone(),
                path: path.clone(),
                rule_id: safe_rule.clone(),
                message: safe_msg.clone(),
                status,
            });
        }

        if emit_block_event && let Some(bus) = &self.events {
            let ip_str = req.remote_addr.map(|ip| ip.to_string());
            let inst_key = inst.key.clone();
            let eid = event_id.to_owned();
            let src = source.to_owned();
            bus.publish_with(move || {
                let mut event = Event::new(Kind::WafBlocked, "waf");
                event.args = vec![("rule", safe_rule.clone()), ("path", path.clone())];
                event.fields = vec![
                    ("instance", inst_key),
                    ("rule", safe_rule),
                    ("status", status.to_string()),
                    ("method", method),
                    ("host", host),
                    ("path", path),
                    ("eventId", eid),
                    ("source", src),
                    ("deny", "waf".to_owned()),
                    ("message", safe_msg),
                ];
                if let Some(ip) = ip_str {
                    event.fields.push(("ip", ip));
                }
                event
            });
        }
    }
}

impl WafProvider for WafManager {
    fn has(&self, key: &str) -> bool {
        let snap = self.snapshot.load();
        snap.get(key)
            .is_some_and(|inst| inst.enable && inst.compile_error.is_none())
    }

    fn check(&self, key: &str, req: &mut WafRequest<'_>) -> Verdict {
        let needs_async = {
            let snap = self.snapshot.load();
            snap.get(key)
                .is_some_and(|inst| inst.enable && inst.safeline.is_some())
        };

        if !needs_async {
            // Fast synchronous path: zero Tokio overhead when SafeLine is not enabled.
            return self.check_sync_no_safeline(key, req);
        }

        match tokio::runtime::Handle::try_current() {
            Ok(handle) => match handle.runtime_flavor() {
                tokio::runtime::RuntimeFlavor::MultiThread => {
                    tokio::task::block_in_place(|| handle.block_on(self.check_async(key, req)))
                }
                _ => std::thread::scope(|scope| {
                    scope
                        .spawn(|| {
                            let rt = tokio::runtime::Builder::new_current_thread()
                                .enable_all()
                                .build()
                                .expect("build local tokio runtime");
                            rt.block_on(self.check_async(key, req))
                        })
                        .join()
                        .expect("waf check worker thread panicked")
                }),
            },
            Err(_) => {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("build local tokio runtime");
                rt.block_on(self.check_async(key, req))
            }
        }
    }
}

impl WafManager {
    fn check_sync_no_safeline(&self, key: &str, req: &mut WafRequest<'_>) -> Verdict {
        let snap = self.snapshot.load();
        let Some(inst) = snap.get(key).cloned() else {
            return Verdict::Pass;
        };
        if !inst.enable || inst.compile_error.is_some() {
            return Verdict::Pass;
        }
        if let Some(reason) = check_bypass(&req.bypass) {
            inst.counters.bypassed.fetch_add(1, Ordering::Relaxed);
            req.outcome.bypassed = Some(reason);
            return Verdict::Pass;
        }

        inst.counters.requests.fetch_add(1, Ordering::Relaxed);

        let inspected_body = match prepare_body(
            &inst.body_policy,
            &req.protocol,
            &req.uri,
            &req.headers,
            req.skip_body,
            req.body,
        ) {
            BodyDecision::RejectTooLarge { limit, observed } => {
                let event_id = generate_event_id();
                let msg = format!("Request body length {observed} exceeds limit of {limit} bytes");
                inst.counters.hits.fetch_add(1, Ordering::Relaxed);
                inst.counters.blocked.fetch_add(1, Ordering::Relaxed);
                req.outcome.deny = Some("waf");
                req.outcome.event_id = Some(event_id.clone());
                req.outcome.source = Some("body_limit");
                req.outcome.matched_rule_ids.push("body_limit".to_owned());
                self.record_hit_and_event(
                    &inst,
                    req,
                    "blocked",
                    "body_limit",
                    "body_limit",
                    &msg,
                    413,
                    &event_id,
                    true,
                );
                let body = render_block_body(&req.headers, 413, &event_id, Some(&msg));
                return Verdict::Block {
                    status: 413,
                    body,
                    event_id: Some(event_id),
                };
            }
            BodyDecision::Skipped { reason } => {
                req.outcome.body_skipped = Some(reason);
                req.outcome.body_inspected_bytes = 0;
                req.outcome.body_remainder_bytes = req.body.len();
                Vec::new()
            }
            BodyDecision::Inspect {
                inspected,
                remainder,
                ..
            } => {
                req.outcome.body_inspected_bytes = inspected.len();
                req.outcome.body_remainder_bytes = remainder.len();
                inspected
            }
        };

        if let Some(waf) = &inst.waf
            && let Some(verdict) = self.eval_seclang(&inst, waf, req, &inspected_body)
        {
            return verdict;
        }

        Verdict::Pass
    }
}

/// Compiles one [`Instance`] into an immutable [`CompiledInstance`].
fn compile_instance(
    inst: &Instance,
    counters: Arc<InstanceCounters>,
    transport: Arc<dyn SafeLineTransport>,
) -> CompiledInstance {
    let body_policy = BodyPolicy::new(
        inst.effective_body_limit_bytes(),
        inst.body_limit_action,
        inst.parsed_skip_body_paths(),
    );

    let mut compile_errors: Vec<String> = Vec::new();

    // Build SafeLine client if enabled.
    let safeline = if inst.safeline.enable {
        match SafeLineClient::with_transport(&inst.safeline, transport) {
            Ok(client) => Some(client),
            Err(err) => {
                compile_errors.push(err.to_string());
                None
            }
        }
    } else {
        None
    };

    // Assemble SecLang source in exact `rule_sets` order.
    let mut seclang_src = webdav_mode::seclang_directives(inst.webdav);
    for (idx, rs) in inst.rule_sets.iter().enumerate() {
        if !rs.enable {
            continue;
        }
        match rs.kind {
            RuleSetKind::Crs => match crs::resolve_selector(&rs.param) {
                Ok(src) => {
                    seclang_src.push_str(&src);
                    seclang_src.push('\n');
                }
                Err(err) => {
                    compile_errors.push(format!("ruleSets[{idx}]: {err}"));
                }
            },
            RuleSetKind::Custom => {
                seclang_src.push_str(&rs.param);
                seclang_src.push('\n');
            }
        }
    }

    let waf_config = WafConfig {
        paranoia_level: inst
            .paranoia
            .clamp(limits::MIN_PARANOIA, limits::MAX_PARANOIA),
        inbound_threshold: inst.effective_inbound_threshold(),
        outbound_threshold: inst.effective_outbound_threshold(),
        regex_prefilter: inst.effective_regex_prefilter(),
        request_body_limit: inst.effective_body_limit_bytes(),
        request_body_limit_action: match inst.body_limit_action {
            BodyLimitAction::Reject => EngineBodyLimitAction::Reject,
            BodyLimitAction::Partial => EngineBodyLimitAction::ProcessPartial,
        },
        webdav: inst.webdav,
        rule_engine: RuleEngineMode::On,
        ..WafConfig::default()
    };

    let (waf, rule_count) = if compile_errors.is_empty() {
        match Waf::from_seclang(waf_config, &seclang_src) {
            Ok(compiled) => {
                let count = compiled.rule_count();
                (Some(compiled), count)
            }
            Err(errs) => {
                for e in errs {
                    compile_errors.push(e.to_string());
                }
                (None, 0)
            }
        }
    } else {
        (None, 0)
    };

    let compile_error = if compile_errors.is_empty() {
        None
    } else {
        Some(compile_errors.join("; "))
    };

    CompiledInstance {
        key: inst.key.clone(),
        enable: inst.enable,
        mode: inst.mode,
        body_policy,
        waf,
        safeline,
        compile_error,
        rule_count,
        counters,
    }
}

/// Validates compilation of a single [`Instance`] without mutating manager state.
/// Returns `Ok(rule_count)` or `Err(reason)` so the management API can report
/// syntax errors immediately on save/check.
pub fn try_compile_instance(inst: &Instance) -> Result<usize, String> {
    let compiled = compile_instance(
        inst,
        Arc::new(InstanceCounters::default()),
        Arc::new(SystemTransport),
    );
    match compiled.compile_error {
        Some(err) => Err(err),
        None => Ok(compiled.rule_count),
    }
}

fn effective_host<'a>(req: &'a WafRequest<'_>) -> &'a str {
    if !req.host.is_empty() {
        return &req.host;
    }
    req.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("")
}

fn request_path(uri: &str) -> &str {
    uri.split_once('?').map_or(uri, |(p, _)| p)
}

/// Strips ASCII control characters (including CR/LF/NUL) and caps length for
/// visitor-controlled text placed in logs and events.
pub fn sanitize_visitor_text(raw: &str) -> String {
    const MAX_LEN: usize = 512;
    let mut out = String::with_capacity(raw.len().min(MAX_LEN));
    for ch in raw.chars() {
        if out.len() >= MAX_LEN {
            break;
        }
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn accepts_html(headers: &[(String, String)]) -> bool {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("accept"))
        .is_some_and(|(_, val)| val.to_ascii_lowercase().contains("text/html"))
}

/// Renders an HTML block page for browser clients (`Accept: text/html`) or a
/// structured JSON error payload for non-browser clients (WP-55 §3.3).
pub fn render_block_body(
    headers: &[(String, String)],
    status: u16,
    event_id: &str,
    reason: Option<&str>,
) -> Bytes {
    let safe_eid = sanitize_visitor_text(event_id);
    if accepts_html(headers) {
        let escaped_eid = escape_html(&safe_eid);
        let html = format!(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <title>{status} Blocked</title></head>\
             <body><h1>Request Blocked ({status})</h1>\
             <p>Your request was blocked by the Web Application Firewall.</p>\
             <p>Event ID: <code>{escaped_eid}</code></p></body></html>"
        );
        Bytes::from(html)
    } else {
        let payload = serde_json::json!({
            "error": reason.map(sanitize_visitor_text).unwrap_or_else(|| "blocked by WAF".to_owned()),
            "status": status,
            "event_id": safe_eid,
        });
        Bytes::from(serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec()))
    }
}

fn generate_event_id() -> String {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).expect("OS RNG unavailable");
    let mut out = String::with_capacity(16);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}
