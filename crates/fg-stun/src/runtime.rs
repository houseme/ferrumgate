//! Mapping-keep runtime (WP-42 §3.3): one loop per enabled rule drives the
//! pure [`Channel`] state machine — periodic binding heartbeats keep the
//! NAT mapping alive, every response updates the mapping, changes are
//! published as `stun.changed` events, and the reachability check confirms
//! the mapped port forwards from the outside. Each rule owns a
//! [`CancellationToken`]; draining cancels in-flight operations and waits
//! out [`limits::SHUTDOWN_DEADLINE`] before returning.
//!
//! The discovered public endpoints are published as a read-only
//! [`Arc<RuntimeSnapshot>`] (conventions §2: hot-path consumers read one
//! snapshot) for the L4 / protocol-routing modules; the metrics surface
//! exposes `ferrumgate_stun_up{rule}` and
//! `ferrumgate_stun_connections_total{rule}`. The optional firewall group
//! (WP-37) receives the channel port via `want` when a rule enables
//! auto-firewall; the assembler injects it through [`crate::Deps`].

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use fg_core::events::{Event, EventBus, Kind};
use fg_core::metrics::Sample;
use fg_net::fwopen::{Group, for_bound};
use fg_net::openports::Proto as FwProto;
use regex::Regex;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{RwLock as AsyncRwLock, watch};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::channel::{Action, Channel, Timings, Transition};
use crate::model::{BindMode, FileConfig, Proto, Rule, Settings, WebhookConfig, limits};
use crate::notify::{self, Notification};
use crate::stun::client::{self, ClientError, ConsistencyReport, ConsistencyVerdict, QueryOutcome};
use crate::upnp::{self, MappingResult, MappingTarget};
use crate::validate::{effective_keep_alive, effective_servers};

/// Module-level settings a rule loop captures when it starts; config
/// changes restart the loops, so these stay consistent for the loop's
/// lifetime.
#[derive(Clone, Debug)]
struct EntrySettings {
    addr_check: u32,
    global_servers: Vec<String>,
    global_keep_alive: Vec<String>,
    global_webhook: WebhookConfig,
}

impl EntrySettings {
    fn capture(config: &FileConfig) -> Self {
        Self {
            addr_check: config.settings.addr_check_interval,
            global_servers: config.settings.stun_servers.clone(),
            global_keep_alive: config.settings.keep_alive_servers.clone(),
            global_webhook: config.settings.webhook.clone(),
        }
    }
}

/// Notification configuration of one loop incarnation, resolved at spawn
/// time (config changes restart the loops). `last_notified` suppresses
/// duplicate webhook / script runs for the same endpoint (a `Ready`
/// confirmation after `Mapped` must not re-fire).
#[derive(Debug)]
struct EntryNotify {
    webhook: WebhookConfig,
    webhook_only_on_change: bool,
    script_enable: bool,
    script: String,
    last_notified: Mutex<Option<SocketAddr>>,
}

impl EntryNotify {
    /// Resolves the effective webhook (global when the rule opts in).
    fn from_rule(rule: &Rule, settings: &EntrySettings) -> Self {
        Self {
            webhook: if rule.use_global_webhook {
                settings.global_webhook.clone()
            } else {
                rule.webhook.clone()
            },
            webhook_only_on_change: rule.webhook_only_on_change,
            script_enable: rule.script_enable,
            script: rule.script.clone(),
            last_notified: Mutex::new(None),
        }
    }
}

/// Read-only view of one rule channel for the management UI and the L4
/// consumers.
#[derive(Clone, Debug, PartialEq)]
pub struct EntryStatus {
    pub key: String,
    pub name: String,
    pub protocol: Proto,
    /// `binding` / `mapped` / `checking` / `ready` / `lost`.
    pub state: &'static str,
    pub local_addr: Option<SocketAddr>,
    /// The mapping discovered via STUN.
    pub public_addr: Option<SocketAddr>,
    /// When the current mapping was learned.
    pub since: Option<SystemTime>,
    /// When the active channel last received a successful binding response.
    pub last_binding_at: Option<SystemTime>,
    /// Monotonic observation of the same successful response, for status age.
    pub(crate) last_binding_observed: Option<Instant>,
    pub last_error: Option<String>,
    /// Whether several STUN servers agreed on the mapping (`None` when the
    /// probe could not compare at least two endpoints).
    pub nat_consistent: Option<bool>,
    /// Firewall-opening status text (WP-37), empty when not registered.
    pub firewall: String,
    pub(crate) gateway_mapping: GatewayMapping,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GatewayMapping {
    Waiting,
    Retrying {
        backend: &'static str,
        endpoint: SocketAddr,
        next_attempt: Instant,
    },
    Confirmed {
        backend: &'static str,
        endpoint: SocketAddr,
        external_port: u16,
        /// A permanent mapping has no deadline. Use monotonic time when
        /// deciding if a lease is still valid, and wall time for display.
        expiry: Option<(Instant, SystemTime)>,
        next_attempt: Option<Instant>,
        renewal_failed: bool,
    },
    Stopped,
}

/// The published snapshot: all active rule channels.
#[derive(Clone, Debug, PartialEq)]
pub struct RuntimeSnapshot {
    pub generated_at: SystemTime,
    pub entries: Vec<EntryStatus>,
}

/// Mutable per-rule status shared between the loop and the publisher.
#[derive(Debug)]
struct EntryView {
    state: &'static str,
    local_addr: Option<SocketAddr>,
    public_addr: Option<SocketAddr>,
    since: Option<SystemTime>,
    last_binding: Option<(SystemTime, Instant)>,
    last_error: Option<String>,
    nat_consistent: Option<bool>,
    gateway_mapping: GatewayMapping,
}

impl EntryView {
    fn binding() -> Self {
        Self {
            state: "binding",
            local_addr: None,
            public_addr: None,
            since: None,
            last_binding: None,
            last_error: None,
            nat_consistent: None,
            gateway_mapping: GatewayMapping::Waiting,
        }
    }
}

#[derive(Debug)]
struct EntryHandle {
    key: String,
    name: String,
    protocol: Proto,
    loop_id: u64,
    view: Mutex<EntryView>,
    notify: Arc<EntryNotify>,
}

struct RuleLoop {
    id: u64,
    stop: CancellationToken,
    done: CancellationToken,
}

/// The STUN mapping runtime. Share it (`Arc`) between the module loop
/// ([`Runtime::run`]), the management routes ([`Runtime::restart`]) and the
/// L4 / protoroute consumers ([`Runtime::snapshot`]).
pub struct Runtime {
    config: Arc<AsyncRwLock<FileConfig>>,
    snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
    events: Option<EventBus>,
    fw_open: Option<Arc<Group>>,
    directory: bool,
    exec_root: CancellationToken,
    tasks: Arc<tokio::sync::Mutex<JoinSet<()>>>,
    /// Live task count; wakes the module loop so a manual restart's new
    /// loop is joined promptly.
    task_count_tx: watch::Sender<usize>,
    task_count_rx: watch::Receiver<usize>,
    /// Serializes lifecycle changes and records whether restarts are allowed.
    rule_changes: tokio::sync::Mutex<bool>,
    loops: Mutex<BTreeMap<String, RuleLoop>>,
    handles: Mutex<BTreeMap<String, Arc<EntryHandle>>>,
    connections: Mutex<BTreeMap<String, u64>>,
    pub(crate) udp_sessions: Arc<tokio::sync::Semaphore>,
    reload_tx: watch::Sender<u64>,
    reload_rx: watch::Receiver<u64>,
    next_loop_id: AtomicU64,
    inflight_ops: AtomicUsize,
}

impl Runtime {
    /// Creates a runtime over the shared desired config. The event bus and
    /// the firewall group are optional (injected by the assembler when
    /// present).
    pub fn new(
        config: Arc<AsyncRwLock<FileConfig>>,
        events: Option<EventBus>,
        fw_open: Option<Arc<Group>>,
    ) -> Self {
        let (reload_tx, reload_rx) = watch::channel(0);
        let (task_count_tx, task_count_rx) = watch::channel(0);
        Self {
            config,
            snapshot: Arc::new(ArcSwap::from_pointee(RuntimeSnapshot {
                generated_at: SystemTime::now(),
                entries: Vec::new(),
            })),
            events,
            fw_open,
            directory: false,
            exec_root: CancellationToken::new(),
            tasks: Arc::new(tokio::sync::Mutex::new(JoinSet::new())),
            task_count_tx,
            task_count_rx,
            rule_changes: tokio::sync::Mutex::new(true),
            loops: Mutex::new(BTreeMap::new()),
            handles: Mutex::new(BTreeMap::new()),
            connections: Mutex::new(BTreeMap::new()),
            udp_sessions: Arc::new(tokio::sync::Semaphore::new(crate::forward::TOTAL_SESSIONS)),
            reload_tx,
            reload_rx,
            next_loop_id: AtomicU64::new(1),
            inflight_ops: AtomicUsize::new(0),
        }
    }

    pub(crate) fn for_directory(mut self) -> Self {
        self.directory = true;
        self
    }

    /// The change hook for the routes: bumps the generation so the module
    /// loop restarts every rule loop.
    pub fn on_change_handle(self: &Arc<Self>) -> Arc<dyn Fn() + Send + Sync> {
        let runtime = Arc::clone(self);
        Arc::new(move || {
            runtime.reload_tx.send_modify(|generation| *generation += 1);
        })
    }

    /// The latest read-only snapshot for L4 / protoroute consumers and the
    /// management UI.
    pub fn snapshot(&self) -> Arc<RuntimeSnapshot> {
        Arc::clone(&*self.snapshot.load())
    }

    /// Resolves an active rule by key or unique name, with keys taking precedence.
    pub fn mapped_endpoint(&self, rule: &str) -> Option<SocketAddr> {
        let snapshot = self.snapshot.load();
        let endpoint = |entry: &EntryStatus| {
            if self.exports_mapping(entry.protocol) {
                entry.public_addr
            } else {
                None
            }
        };
        if let Ok(index) = snapshot
            .entries
            .binary_search_by(|entry| entry.key.as_str().cmp(rule))
        {
            return endpoint(&snapshot.entries[index]);
        }
        let mut matches = snapshot.entries.iter().filter(|entry| entry.name == rule);
        let entry = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        endpoint(entry)
    }

    // Directory TCP is a diagnostic observation, not a mapping for other
    // modules to consume or publish.
    fn exports_mapping(&self, protocol: Proto) -> bool {
        !self.directory || protocol != Proto::Tcp
    }

    /// Prometheus samples for the global metrics endpoint.
    pub fn metrics(&self) -> Vec<Sample> {
        let snapshot = self.snapshot.load_full();
        let connections = self.connections.lock().expect("connections lock");
        snapshot
            .entries
            .iter()
            .flat_map(|entry| {
                let forwarded = connections.get(&entry.key).copied().unwrap_or(0);
                [
                    Sample::gauge(
                        "ferrumgate_stun_up",
                        "STUN rule has a confirmed public mapping",
                        u8::from(entry.state == "ready") as f64,
                    )
                    .label("rule", entry.key.clone()),
                    Sample::counter(
                        "ferrumgate_stun_connections_total",
                        "Connections forwarded through STUN channels",
                        forwarded as f64,
                    )
                    .label("rule", entry.key.clone()),
                ]
            })
            .collect()
    }

    /// Counts one forwarded connection (the built-in forward calls this
    /// once a session starts; WP-42 step 9).
    pub fn record_connection(&self, key: &str) {
        *self
            .connections
            .lock()
            .expect("connections lock")
            .entry(key.to_owned())
            .or_insert(0) += 1;
    }

    /// Firewall-opening status text for one rule (WP-37 integration).
    pub fn firewall_status(&self, key: &str) -> String {
        self.fw_open
            .as_ref()
            .map(|group| group.status(key))
            .unwrap_or_default()
    }

    /// Whether the module switch is on (self-check surface).
    pub async fn module_enabled(&self) -> bool {
        self.config.read().await.settings.enable
    }

    /// Operations currently in flight (binding rounds / checks).
    pub fn inflight(&self) -> usize {
        self.inflight_ops.load(Ordering::SeqCst)
    }

    /// Manually restarts one rule after its previous loop finishes cleanup.
    /// Returns `false` when unavailable or when cleanup reaches its deadline.
    pub async fn restart(self: &Arc<Self>, key: &str) -> bool {
        let accepting = self.rule_changes.lock().await;
        if !*accepting || self.exec_root.is_cancelled() {
            return false;
        }
        let previous = self.loops.lock().expect("loops lock").get(key).map(|rule| {
            rule.stop.cancel();
            rule.done.clone()
        });
        if let Some(previous) = previous
            && tokio::time::timeout(limits::SHUTDOWN_DEADLINE, previous.cancelled())
                .await
                .is_err()
        {
            return false;
        }
        if self.exec_root.is_cancelled() {
            return false;
        }
        let (rule, settings) = {
            let config = self.config.read().await;
            if !config.settings.enable {
                return false;
            }
            let Some(rule) = config
                .rules
                .iter()
                .find(|rule| rule.key == key && rule.enable)
            else {
                return false;
            };
            (rule.clone(), EntrySettings::capture(&config))
        };
        self.spawn_rule(rule, settings).await;
        self.publish();
        true
    }

    /// Runs the module: spawns a loop per enabled rule and restarts them on
    /// config changes until `drain` fires. Draining cancels the in-flight
    /// operations and waits out the shutdown deadline before the firewall
    /// registrations are revoked.
    pub async fn run(self: Arc<Self>, drain: watch::Receiver<bool>) -> anyhow::Result<()> {
        self.run_with_policy(drain, None).await
    }

    pub(crate) async fn run_with_policy(
        self: Arc<Self>,
        mut drain: watch::Receiver<bool>,
        mut outbound: Option<watch::Receiver<Arc<fg_core::settings::Settings>>>,
    ) -> anyhow::Result<()> {
        let managed = outbound.is_some();
        let _cancel_on_drop = self.exec_root.clone().drop_guard();
        if drain.has_changed().is_err() || *drain.borrow_and_update() {
            return Ok(());
        }
        let mut allowed = outbound.as_mut().is_none_or(|policy| {
            policy.has_changed().is_ok() && !policy.borrow_and_update().restrict_outbound
        });
        let mut reload_rx = self.reload_rx.clone();
        let mut task_count_rx = self.task_count_rx.clone();
        let mut generation = *reload_rx.borrow_and_update();
        {
            let mut accepting = self.rule_changes.lock().await;
            *accepting = allowed;
            if allowed {
                self.spawn_enabled().await;
            }
        }
        loop {
            let tasks_pending = *task_count_rx.borrow_and_update() > 0;
            tokio::select! {
                biased;
                _ = async { let _ = drain.wait_for(|stopping| *stopping).await; } => break,
                changed = async {
                    match outbound.as_mut() {
                        Some(policy) => policy.changed().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if changed.is_err() {
                        break;
                    }
                    let next_allowed = outbound
                        .as_mut()
                        .is_none_or(|policy| !policy.borrow_and_update().restrict_outbound);
                    if next_allowed != allowed {
                        let mut accepting = self.rule_changes.lock().await;
                        allowed = next_allowed;
                        *accepting = allowed;
                        if allowed {
                            self.spawn_enabled().await;
                        } else {
                            self.stop_rule_tasks().await;
                        }
                    }
                }
                changed = reload_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let current = *reload_rx.borrow_and_update();
                    if current != generation {
                        generation = current;
                        if allowed {
                            let mut accepting = self.rule_changes.lock().await;
                            self.stop_rule_tasks().await;
                            *accepting = drain.has_changed().is_ok()
                                && !*drain.borrow()
                                && outbound.as_ref().is_none_or(|policy| {
                                    policy.has_changed().is_ok() && !policy.borrow().restrict_outbound
                                });
                            if *accepting {
                                self.spawn_enabled().await;
                            }
                        }
                    }
                }
                changed = task_count_rx.changed() => {
                    // A loop was spawned or finished: re-evaluate the join
                    // arm below on the next iteration.
                    if changed.is_err() {
                        break;
                    }
                }
                Some(result) = async {
                    let mut tasks = self.tasks.lock().await;
                    tasks.join_next().await
                }, if tasks_pending => {
                    self.task_count_tx.send_modify(|count| *count = count.saturating_sub(1));
                    if let Err(error) = result {
                        tracing::warn!(module = "stun", %error, "stun rule loop failed");
                    }
                }
            }
        }
        self.exec_root.cancel();
        let mut accepting = self.rule_changes.lock().await;
        *accepting = false;
        self.stop_rule_tasks().await;
        if !managed && let Some(group) = &self.fw_open {
            group.shutdown(Duration::from_secs(2)).await;
        }
        Ok(())
    }

    // Await owned gateway cleanup before allowing another generation to
    // acquire the same port. A stuck task still has a bounded shutdown.
    async fn stop_rule_tasks(&self) {
        self.stop_loops();
        let mut tasks = self.tasks.lock().await;
        if tokio::time::timeout(limits::SHUTDOWN_DEADLINE, async {
            while tasks.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            tracing::warn!(
                module = "stun",
                "STUN rules did not drain before the deadline"
            );
            tasks.shutdown().await;
        }
        self.task_count_tx.send_replace(0);
        self.inflight_ops.store(0, Ordering::SeqCst);
        let remaining = std::mem::take(&mut *self.handles.lock().expect("handles lock"));
        for key in remaining.keys() {
            self.revoke_firewall(key);
        }
        self.publish();
    }

    async fn spawn_enabled(self: &Arc<Self>) {
        if !self.config.read().await.settings.enable {
            return;
        }
        let (settings, rules) = {
            let config = self.config.read().await;
            (EntrySettings::capture(&config), config.rules.clone())
        };
        for rule in rules.iter().filter(|rule| rule.enable).cloned() {
            self.spawn_rule(rule, settings.clone()).await;
        }
        self.publish();
    }

    fn stop_loops(&self) {
        let loops = std::mem::take(&mut *self.loops.lock().expect("loops lock"));
        for rule in loops.into_values() {
            rule.stop.cancel();
        }
    }

    async fn spawn_rule(self: &Arc<Self>, rule: Rule, settings: EntrySettings) {
        let loop_id = self.next_loop_id.fetch_add(1, Ordering::SeqCst);
        let token = self.exec_root.child_token();
        let done = CancellationToken::new();
        self.loops.lock().expect("loops lock").insert(
            rule.key.clone(),
            RuleLoop {
                id: loop_id,
                stop: token.clone(),
                done: done.clone(),
            },
        );
        let notify = Arc::new(EntryNotify::from_rule(&rule, &settings));
        let handle = Arc::new(EntryHandle {
            key: rule.key.clone(),
            name: rule.name.clone(),
            protocol: rule.protocol,
            loop_id,
            view: Mutex::new(EntryView::binding()),
            notify,
        });
        self.handles
            .lock()
            .expect("handles lock")
            .insert(rule.key.clone(), Arc::clone(&handle));
        let runtime = Arc::clone(self);
        let signal = done.drop_guard();
        self.tasks.lock().await.spawn(async move {
            let _signal = signal;
            entry_loop(runtime, rule, settings, token, handle).await;
        });
        // The count tracks unjoined tasks; the module loop's join arm
        // decrements it as reaped results come back.
        self.task_count_tx.send_modify(|count| *count += 1);
    }

    // -- status helpers used by the entry loops --------------------------

    fn handle(&self, key: &str) -> Option<Arc<EntryHandle>> {
        self.handles.lock().expect("handles lock").get(key).cloned()
    }

    fn update_view(&self, key: &str, apply: impl FnOnce(&mut EntryView)) {
        if let Some(handle) = self.handle(key)
            && let Ok(mut view) = handle.view.lock()
        {
            apply(&mut view);
        }
    }

    fn sync_state(&self, key: &str, channel: &Channel, binding_observed: Option<Instant>) {
        let state = channel.state();
        self.update_view(key, |view| {
            view.state = state.as_str();
            view.public_addr = state.mapped();
            view.since = state.since();
            if let Some(observed) = binding_observed {
                view.last_binding = channel.last_binding_at().map(|at| (at, observed));
            }
        });
    }

    fn set_local_addr(&self, key: &str, addr: SocketAddr) {
        self.update_view(key, |view| view.local_addr = Some(addr));
    }

    fn set_last_error(&self, key: &str, error: Option<String>) {
        self.update_view(key, |view| view.last_error = error);
    }

    fn set_consistent(&self, key: &str, consistent: Option<bool>) {
        self.update_view(key, |view| view.nat_consistent = consistent);
    }

    fn open_firewall(&self, rule: &Rule, bind: SocketAddr, only_v6: bool) {
        if !rule.auto_firewall {
            return;
        }
        let Some(group) = &self.fw_open else {
            return;
        };
        let fw_proto = match rule.protocol {
            Proto::Tcp => FwProto::Tcp,
            Proto::Udp => FwProto::Udp,
        };
        group.want(&rule.key, for_bound(fw_proto, bind, only_v6));
    }

    fn revoke_firewall(&self, key: &str) {
        if let Some(group) = &self.fw_open {
            group.want(key, Vec::new());
        }
    }

    /// Applies a transition: logs and publishes `stun.changed` on mapping
    /// changes (the webhook / script notifications are dispatched by the
    /// loops through [`Runtime::notify_round`]).
    fn apply_transition(&self, handle: &EntryHandle, transition: &Transition) {
        match transition {
            Transition::None => {}
            Transition::Mapped { .. } | Transition::Ready { .. } => {
                tracing::info!(
                    module = "stun",
                    rule = %handle.name,
                    addr = ?handle
                        .view
                        .lock()
                        .ok()
                        .and_then(|view| view.public_addr),
                    "STUN mapping established"
                );
            }
            Transition::Changed { old, new } => {
                tracing::info!(
                    module = "stun",
                    rule = %handle.name,
                    old = %old,
                    new = %new,
                    "STUN mapping changed"
                );
                if self.exports_mapping(handle.protocol)
                    && let Some(bus) = &self.events
                {
                    // Subscribers resolve the new endpoint from the snapshot.
                    self.publish();
                    bus.publish_with(|| {
                        let mut event = Event::new(Kind::StunChanged, "stun");
                        event.args = vec![
                            ("rule", handle.name.clone()),
                            ("ip", new.ip().to_string()),
                            ("port", new.port().to_string()),
                        ];
                        event.fields = vec![
                            ("rule", handle.name.clone()),
                            ("ruleKey", handle.key.clone()),
                            ("ip", new.ip().to_string()),
                            ("port", new.port().to_string()),
                            ("old", old.to_string()),
                            ("new", new.to_string()),
                        ];
                        event.dedup = Some(format!("{}:{new}", handle.key));
                        event
                    });
                }
            }
            Transition::Lost { reason } => {
                tracing::warn!(
                    module = "stun",
                    rule = %handle.name,
                    reason,
                    "STUN mapping lost"
                );
            }
        }
    }

    /// Notification dispatch for one successful binding round (WP-42 §3.3
    /// "地址变化的通知"): the script runs on the first endpoint and on real
    /// changes; the webhook fires on every success unless
    /// `webhookOnlyOnChange` limits it to changes. Deliveries run in
    /// detached tasks so the channel loop never waits on them.
    fn notify_round(
        self: &Arc<Self>,
        handle: &Arc<EntryHandle>,
        endpoint: SocketAddr,
        changed: bool,
        token: &CancellationToken,
    ) {
        if !self.exports_mapping(handle.protocol) {
            return;
        }
        let is_change = {
            let mut last = handle.notify.last_notified.lock().expect("notify lock");
            let previous = *last;
            let is_change = changed || previous.is_none();
            if previous != Some(endpoint) {
                *last = Some(endpoint);
            }
            is_change
        };
        let notif = Notification::new(&handle.name, endpoint, is_change, SystemTime::now());
        let notify = &handle.notify;
        // Webhook: every successful round unless onlyOnChange restricts it
        // to real changes.
        if (!notify.webhook_only_on_change || is_change) && !notify.webhook.url.trim().is_empty() {
            let webhook = notify.webhook.clone();
            let notif = notif.clone();
            let cancel = token.child_token();
            tokio::spawn(async move {
                match notify::deliver_webhook(&webhook, &notif, &cancel).await {
                    Ok(()) => tracing::info!(
                        module = "stun",
                        rule = %notif.rule_name,
                        "Webhook 通知已发送"
                    ),
                    Err(error) if error.contains("已停止") => {}
                    Err(error) => tracing::warn!(
                        module = "stun",
                        rule = %notif.rule_name,
                        %error,
                        "Webhook 通知失败"
                    ),
                }
            });
        }
        // Script: on the first endpoint and on changes only.
        if is_change && notify.script_enable && !notify.script.trim().is_empty() {
            let script = notify.script.clone();
            let cancel = token.child_token();
            tokio::spawn(async move {
                let outcome = notify::run_script(&script, &notif, &cancel).await;
                tracing::info!(
                    module = "stun",
                    rule = %notif.rule_name,
                    success = outcome.success,
                    output = %outcome.output,
                    "通知脚本执行结束"
                );
            });
        }
    }

    fn publish(&self) {
        let handles = self.handles.lock().expect("handles lock");
        let mut entries: Vec<EntryStatus> = handles
            .values()
            .map(|handle| {
                let view = handle.view.lock().expect("view lock");
                EntryStatus {
                    key: handle.key.clone(),
                    name: handle.name.clone(),
                    protocol: handle.protocol,
                    state: view.state,
                    local_addr: view.local_addr,
                    public_addr: view.public_addr,
                    since: view.since,
                    last_binding_at: view.last_binding.map(|(at, _)| at),
                    last_binding_observed: view.last_binding.map(|(_, observed)| observed),
                    last_error: view.last_error.clone(),
                    nat_consistent: view.nat_consistent,
                    firewall: self.firewall_status(&handle.key),
                    gateway_mapping: view.gateway_mapping,
                }
            })
            .collect();
        entries.sort_by(|a, b| a.key.cmp(&b.key));
        self.snapshot.store(Arc::new(RuntimeSnapshot {
            generated_at: SystemTime::now(),
            entries,
        }));
    }
}

/// Resolves the rule's local bind address (auto / ip / interface / regex).
pub fn resolve_bind(rule: &Rule) -> Result<SocketAddr, String> {
    let port = rule.local_port;
    match rule.bind.mode {
        BindMode::Ip => {
            let ip: IpAddr = rule
                .bind
                .ip
                .parse()
                .map_err(|error| format!("无法解析绑定 IP {}: {error}", rule.bind.ip))?;
            Ok(SocketAddr::new(ip, port))
        }
        BindMode::Interface => named_interface(&rule.bind.interface, port)
            .ok_or_else(|| format!("未找到网卡 {}", rule.bind.interface)),
        BindMode::Regex => {
            let pattern = Regex::new(&rule.bind.regex)
                .map_err(|error| format!("网卡匹配正则无效: {error}"))?;
            let interfaces =
                if_addrs::get_if_addrs().map_err(|error| format!("枚举网卡失败: {error}"))?;
            interfaces
                .iter()
                .find(|iface| pattern.is_match(&iface.name))
                .map(|iface| SocketAddr::new(iface.ip(), port))
                .ok_or_else(|| format!("没有网卡匹配 {}", rule.bind.regex))
        }
        BindMode::Auto => {
            let interfaces =
                if_addrs::get_if_addrs().map_err(|error| format!("枚举网卡失败: {error}"))?;
            let pick = interfaces
                .iter()
                .map(|iface| iface.ip())
                .filter(|ip| !ip.is_loopback())
                .find(|ip| ip.is_ipv4())
                .or_else(|| {
                    interfaces
                        .iter()
                        .map(|iface| iface.ip())
                        .find(|ip| !ip.is_loopback())
                });
            Ok(SocketAddr::new(
                pick.unwrap_or(IpAddr::from([0, 0, 0, 0])),
                port,
            ))
        }
    }
}

fn named_interface(name: &str, port: u16) -> Option<SocketAddr> {
    let interfaces = if_addrs::get_if_addrs().ok()?;
    interfaces
        .iter()
        .find(|iface| iface.name == name)
        .map(|iface| SocketAddr::new(iface.ip(), port))
}

/// Keep mapping ownership inside the rule loop and join its teardown
/// before allowing a replacement binding.
async fn run_channel(
    runtime: &Runtime,
    rule: &Rule,
    local: SocketAddr,
    token: &CancellationToken,
    handle: &EntryHandle,
    channel: impl Future<Output = ()>,
) {
    if !rule.upnp && !rule.natpmp {
        channel.await;
        return;
    }
    let mapping_token = token.child_token();
    tokio::join!(
        async {
            channel.await;
            mapping_token.cancel();
        },
        port_mapping_loop(runtime, rule, local, &mapping_token, handle),
    );
}

/// Builds the mapping target from the rule plus the bound channel socket.
fn mapping_target(rule: &Rule, local: SocketAddr) -> MappingTarget {
    MappingTarget {
        upnp_gateway: rule
            .upnp_gateway
            .trim()
            .parse::<IpAddr>()
            .ok()
            .filter(|_| !rule.upnp_gateway.trim().is_empty()),
        upnp_control_url: (!rule.upnp_control_url.trim().is_empty())
            .then(|| rule.upnp_control_url.trim().to_owned()),
        natpmp_gateway: parse_natpmp_gateway(&rule.natpmp_gateway),
        protocol: rule.protocol,
        internal_ip: local.ip(),
        internal_host: (!rule.upnp_local_host.trim().is_empty())
            .then(|| rule.upnp_local_host.trim().to_owned()),
        channel_port: local.port(),
        upnp_internal_port: rule.upnp_internal_port,
        description: rule.name.clone(),
    }
}

/// Parses the NAT-PMP gateway setting: an IP literal (default port 5351)
/// or `IP:port`.
pub(crate) fn parse_natpmp_gateway(raw: &str) -> Option<SocketAddr> {
    let (host, port) =
        crate::validate::parse_host_port(raw.trim(), crate::upnp::natpmp::DEFAULT_PORT)?;
    let ip = host.parse::<IpAddr>().ok()?;
    Some(SocketAddr::new(ip, port))
}

/// Time between checks for a changed STUN endpoint while a lease is idle.
const GATEWAY_MAPPING_RECHECK: Duration = Duration::from_secs(1);
/// Bound retries when the gateway rejects a mapping or a renewal.
const GATEWAY_MAPPING_RETRY_MIN: Duration = Duration::from_secs(1);
const GATEWAY_MAPPING_RETRY_MAX: Duration = Duration::from_secs(30);

/// Keeps the gateway port mapping aligned with the channel's public
/// endpoint: (re)maps on endpoint changes, refreshes at half lease and
/// deletes the mapping on exit (WP-42 §3.3 "停止规则时 DeletePortMapping").
async fn port_mapping_loop(
    runtime: &Runtime,
    rule: &Rule,
    local: SocketAddr,
    token: &CancellationToken,
    handle: &EntryHandle,
) {
    let target = mapping_target(rule, local);
    let use_upnp = rule.upnp;
    let backend = if use_upnp { "upnp" } else { "natpmp" };
    let mut applied: Option<MappingResult> = None;
    let mut built_for: Option<SocketAddr> = None;
    let mut next_attempt = Instant::now();
    let publish_mapping = |state| {
        // Update this incarnation only. A superseding rule must not inherit
        // an older loop's lease state or teardown result.
        handle.view.lock().expect("view lock").gateway_mapping = state;
        runtime.publish();
    };
    let mut mapping = GatewayMapping::Waiting;
    loop {
        if token.is_cancelled() {
            break;
        }
        let public = handle.view.lock().expect("view lock").public_addr;
        if built_for != public {
            mapping = GatewayMapping::Waiting;
            publish_mapping(mapping);
            if let Some(old) = applied.take() {
                let cleanup = cleanup_token();
                upnp::teardown_mapping(&target, &old, upnp::control_timeout(), &cleanup).await;
            }
            built_for = public;
            next_attempt = Instant::now();
        }
        if let Some(public) = public
            && Instant::now() >= next_attempt
            && !applied.as_ref().is_some_and(|result| result.permanent)
        {
            if token.is_cancelled() {
                break;
            }
            runtime.inflight_ops.fetch_add(1, Ordering::SeqCst);
            let result = upnp::setup_or_renew_mapping(
                &target,
                Some(public),
                use_upnp,
                applied.as_ref().map(|lease| lease.external_port),
                upnp::control_timeout(),
                token,
            )
            .await;
            runtime.inflight_ops.fetch_sub(1, Ordering::SeqCst);
            match result {
                Ok(result) if token.is_cancelled() => {
                    applied = Some(result);
                    break;
                }
                Ok(result) => {
                    let confirmed = Instant::now();
                    let lifetime = Duration::from_secs(u64::from(result.lease_secs));
                    next_attempt = confirmed + lifetime / 2;
                    mapping = GatewayMapping::Confirmed {
                        backend: result.backend,
                        endpoint: public,
                        external_port: result.external_port,
                        expiry: (!result.permanent)
                            .then(|| (confirmed + lifetime, SystemTime::now() + lifetime)),
                        next_attempt: (!result.permanent).then_some(next_attempt),
                        renewal_failed: false,
                    };
                    publish_mapping(mapping);
                    applied = Some(result);
                }
                Err(upnp::UpnpError::Cancelled) => break,
                Err(error) => {
                    tracing::warn!(module = "stun", rule = %rule.name, %error, "端口映射失败，稍后重试");
                    let now = Instant::now();
                    next_attempt = match &mut mapping {
                        GatewayMapping::Confirmed {
                            expiry,
                            next_attempt: scheduled,
                            renewal_failed,
                            ..
                        } => {
                            *renewal_failed = true;
                            // Leave another chance to renew before expiry, with
                            // a minimum delay to avoid pounding a failing gateway.
                            let delay = expiry
                                .and_then(|(deadline, _)| deadline.checked_duration_since(now))
                                .map(|remaining| {
                                    (remaining / 2)
                                        .clamp(GATEWAY_MAPPING_RETRY_MIN, GATEWAY_MAPPING_RETRY_MAX)
                                })
                                .unwrap_or(GATEWAY_MAPPING_RETRY_MAX);
                            let retry = now + delay;
                            *scheduled = Some(retry);
                            retry
                        }
                        _ => {
                            let retry = now + GATEWAY_MAPPING_RETRY_MAX;
                            mapping = GatewayMapping::Retrying {
                                backend,
                                endpoint: public,
                                next_attempt: retry,
                            };
                            retry
                        }
                    };
                    publish_mapping(mapping);
                }
            }
        }
        let recheck = Instant::now() + GATEWAY_MAPPING_RECHECK;
        let wake_at =
            if built_for.is_some() && !applied.as_ref().is_some_and(|lease| lease.permanent) {
                recheck.min(next_attempt)
            } else {
                recheck
            };
        tokio::select! {
            biased;
            _ = token.cancelled() => break,
            _ = tokio::time::sleep_until(wake_at.into()) => {}
        }
    }
    publish_mapping(GatewayMapping::Stopped);
    // Loop stopped: delete the mapping with a fresh grace token so the
    // removal survives the loop's own cancellation.
    if let Some(applied) = applied {
        let cleanup = cleanup_token();
        upnp::teardown_mapping(&target, &applied, upnp::control_timeout(), &cleanup).await;
    }
}

/// A short-lived token that cancels itself after the cleanup grace so a
/// shutdown cannot hang on the mapping deletion.
fn cleanup_token() -> CancellationToken {
    let token = CancellationToken::new();
    let grace = token.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        grace.cancel();
    });
    token
}

/// One rule channel loop: owns the local socket, drives the state machine
/// and cleans up on exit. `handle` identifies this incarnation; a newer
/// incarnation (manual restart) owns the shared registrations afterwards.
async fn entry_loop(
    runtime: Arc<Runtime>,
    rule: Rule,
    settings: EntrySettings,
    token: CancellationToken,
    handle: Arc<EntryHandle>,
) {
    let key = rule.key.clone();
    let timing = Timings::from_rule(&rule, settings.addr_check);

    let Some(bind) = retry(&token, 3, || resolve_bind(&rule)).await else {
        runtime.set_last_error(
            &key,
            Some("绑定地址解析失败，请检查规则的绑定设置".to_owned()),
        );
        runtime.publish();
        finish_entry(&runtime, &handle, &key).await;
        return;
    };
    let live_settings = live_settings(&runtime, &settings).await;
    let server_list = effective_servers(&rule, &live_settings);
    let servers = client::resolve_servers(&server_list).await;
    if servers.len() < server_list.len() {
        tracing::warn!(
            module = "stun",
            rule = %rule.name,
            "部分 STUN 服务器无法解析，已跳过"
        );
    }
    if servers.is_empty() {
        runtime.set_last_error(&key, Some("没有可用的 STUN 服务器".to_owned()));
        runtime.publish();
        finish_entry(&runtime, &handle, &key).await;
        return;
    }
    match rule.protocol {
        Proto::Udp => {
            let Some(socket) = retry_opt(&token, 3, || UdpSocket::bind(bind)).await else {
                runtime.set_last_error(&key, Some("绑定本地端口失败".to_owned()));
                runtime.publish();
                finish_entry(&runtime, &handle, &key).await;
                return;
            };
            let local = socket.local_addr().ok().unwrap_or(bind);
            runtime.set_local_addr(&key, local);
            let forward = crate::forward::Forward::from_rule(&rule, local);
            if forward.is_some()
                && let Ok(address) = socket.local_addr()
            {
                runtime.open_firewall(
                    &rule,
                    address,
                    socket2::SockRef::from(&socket).only_v6().unwrap_or(true),
                );
            }
            let socket = Arc::new(socket);
            let channel = async {
                let mut input = client::UdpInput {
                    socket: &socket,
                    control: None,
                };
                if let Some(forward) = forward {
                    let (tx, rx) = tokio::sync::mpsc::channel(16);
                    input.control = Some(rx);
                    let forward_stop = token.child_token();
                    tokio::join!(
                        async {
                            udp_channel(
                                &runtime,
                                &servers,
                                &mut input,
                                &forward_stop,
                                &handle,
                                &timing,
                            )
                            .await;
                            forward_stop.cancel();
                        },
                        async {
                            forward
                                .run(
                                    socket.clone(),
                                    &servers,
                                    runtime.clone(),
                                    &key,
                                    tx,
                                    &forward_stop,
                                )
                                .await;
                            forward_stop.cancel();
                        },
                    );
                } else {
                    udp_channel(&runtime, &servers, &mut input, &token, &handle, &timing).await;
                }
            };
            run_channel(&runtime, &rule, local, &token, &handle, channel).await;
        }
        Proto::Tcp if runtime.directory => {
            tcp_channel(&runtime, servers, Some(bind), &token, &handle, &timing).await;
        }
        Proto::Tcp => {
            let Some(listener) = retry_opt(&token, 3, || TcpListener::bind(bind)).await else {
                runtime.set_last_error(&key, Some("绑定本地端口失败".to_owned()));
                runtime.publish();
                finish_entry(&runtime, &handle, &key).await;
                return;
            };
            let local = listener.local_addr().ok().unwrap_or(bind);
            runtime.set_local_addr(&key, local);
            if let Ok(address) = listener.local_addr() {
                runtime.open_firewall(
                    &rule,
                    address,
                    socket2::SockRef::from(&listener).only_v6().unwrap_or(true),
                );
            }
            let tcp_token = token.child_token();
            let channel = async {
                tokio::join!(
                    async {
                        tcp_channel(&runtime, servers, None, &tcp_token, &handle, &timing).await;
                        tcp_token.cancel();
                    },
                    async {
                        // Keep connections to the configured targets between
                        // STUN heartbeats. Resolution and connection setup
                        // are cancellable along with the binding channel.
                        let keep_alive = effective_keep_alive(&rule, &live_settings);
                        let peers = tokio::select! {
                            biased;
                            () = tcp_token.cancelled() => return,
                            peers = client::resolve_servers(&keep_alive) => peers,
                        };
                        let peers: Vec<_> = peers
                            .into_iter()
                            .take(limits::KEEP_ALIVE_CONNECTIONS_MAX)
                            .collect();
                        if !peers.is_empty() {
                            keep_alive_loop(&rule.name, &peers, &tcp_token).await;
                        }
                    },
                );
            };
            run_channel(&runtime, &rule, local, &token, &handle, channel).await;
            // The bound port stays owned until the gateway mapping is removed.
            drop(listener);
        }
    }
    finish_entry(&runtime, &handle, &key).await;
}

/// Cleanup shared by every exit path: revoke the firewall registration and
/// drop the status entry when this incarnation is still the current one.
async fn finish_entry(runtime: &Arc<Runtime>, handle: &Arc<EntryHandle>, key: &str) {
    let superseded = {
        let loops = runtime.loops.lock().expect("loops lock");
        loops.get(key).is_some_and(|rule| rule.id != handle.loop_id)
    };
    if !superseded {
        runtime.revoke_firewall(key);
        runtime.handles.lock().expect("handles lock").remove(key);
    }
    runtime.publish();
}

/// The module settings as they are right now, with the values captured at
/// loop start as fallback.
async fn live_settings(runtime: &Runtime, captured: &EntrySettings) -> Settings {
    let config = runtime.config.read().await;
    Settings {
        stun_servers: if config.settings.stun_servers.is_empty() {
            captured.global_servers.clone()
        } else {
            config.settings.stun_servers.clone()
        },
        keep_alive_servers: if config.settings.keep_alive_servers.is_empty() {
            captured.global_keep_alive.clone()
        } else {
            config.settings.keep_alive_servers.clone()
        },
        ..config.settings.clone()
    }
}

/// Retries a fallible operation up to `attempts` times with a short pause,
/// stopping early when the token fires.
async fn retry<T, F: FnMut() -> Result<T, E>, E>(
    token: &CancellationToken,
    attempts: u32,
    mut operation: F,
) -> Option<T> {
    for attempt in 0..attempts {
        if token.is_cancelled() {
            return None;
        }
        match operation() {
            Ok(value) => return Some(value),
            Err(_) if attempt + 1 < attempts => {}
            Err(_) => return None,
        }
        tokio::select! {
            biased;
            _ = token.cancelled() => return None,
            _ = tokio::time::sleep(Duration::from_millis(500)) => {}
        }
    }
    None
}

/// Same retry shape for async fallible operations.
async fn retry_opt<T, E, Fut, F>(
    token: &CancellationToken,
    attempts: u32,
    mut operation: F,
) -> Option<T>
where
    Fut: std::future::Future<Output = Result<T, E>>,
    F: FnMut() -> Fut,
{
    for attempt in 0..attempts {
        if token.is_cancelled() {
            return None;
        }
        match operation().await {
            Ok(value) => return Some(value),
            Err(_) if attempt + 1 < attempts => {}
            Err(_) => return None,
        }
        tokio::select! {
            biased;
            _ = token.cancelled() => return None,
            _ = tokio::time::sleep(Duration::from_millis(500)) => {}
        }
    }
    None
}

/// The UDP channel: binding heartbeats over the channel socket (the same
/// socket future inbound traffic uses), reachability probes from it too.
async fn udp_channel(
    runtime: &Arc<Runtime>,
    servers: &[SocketAddr],
    input: &mut client::UdpInput<'_>,
    token: &CancellationToken,
    handle: &Arc<EntryHandle>,
    timing: &Timings,
) {
    let key = handle.key.as_str();
    let mut channel = Channel::new(SystemTime::now());
    runtime.sync_state(key, &channel, None);
    runtime.publish();
    loop {
        if token.is_cancelled() {
            return;
        }
        for action in channel.tick(SystemTime::now(), timing) {
            match action {
                Action::SendBinding => {
                    channel.mark_attempt(SystemTime::now());
                    runtime.inflight_ops.fetch_add(1, Ordering::SeqCst);
                    let result = client::query_servers_udp_on_input(
                        input,
                        servers,
                        timing.stun_timeout,
                        token,
                    )
                    .await;
                    runtime.inflight_ops.fetch_sub(1, Ordering::SeqCst);
                    if token.is_cancelled() {
                        return;
                    }
                    match result {
                        Ok(QueryOutcome { mapped, .. }) => {
                            let (at, observed) = (SystemTime::now(), Instant::now());
                            runtime.set_last_error(key, None);
                            let transition = channel.on_mapped(mapped, at, timing);
                            runtime.sync_state(key, &channel, Some(observed));
                            runtime.apply_transition(handle, &transition);
                            runtime.notify_round(
                                handle,
                                mapped,
                                matches!(transition, Transition::Changed { .. }),
                                token,
                            );
                            probe_consistency(
                                runtime,
                                handle,
                                servers,
                                input,
                                timing,
                                token,
                                &transition,
                            )
                            .await;
                        }
                        Err(errors) => {
                            if cancelled(&errors) {
                                return;
                            }
                            runtime.set_last_error(key, Some(binding_error(&errors)));
                            let transition = channel.on_timeout(SystemTime::now(), timing);
                            runtime.sync_state(key, &channel, None);
                            runtime.apply_transition(handle, &transition);
                        }
                    }
                    runtime.publish();
                }
                Action::Check => {
                    let Some(public) = channel.state().mapped() else {
                        continue;
                    };
                    channel.mark_check(SystemTime::now());
                    runtime.sync_state(key, &channel, None);
                    runtime.publish();
                    runtime.inflight_ops.fetch_add(1, Ordering::SeqCst);
                    let ok =
                        client::binding_udp_once_input(input, public, timing.stun_timeout, token)
                            .await
                            .is_ok();
                    runtime.inflight_ops.fetch_sub(1, Ordering::SeqCst);
                    if token.is_cancelled() {
                        return;
                    }
                    let transition = channel.on_check(ok, SystemTime::now(), timing);
                    runtime.sync_state(key, &channel, None);
                    runtime.apply_transition(handle, &transition);
                    runtime.publish();
                }
            }
        }
        wait_for(&channel, timing, token).await;
    }
}

/// Drives binding rounds on a persistent TCP control connection. Directory
/// diagnostics pin its source address and publish the actual local endpoint.
async fn tcp_channel(
    runtime: &Arc<Runtime>,
    servers: Vec<SocketAddr>,
    local_bind: Option<SocketAddr>,
    token: &CancellationToken,
    handle: &Arc<EntryHandle>,
    timing: &Timings,
) {
    let key = handle.key.as_str();
    let mut channel = Channel::new(SystemTime::now());
    let mut control: Option<(SocketAddr, TcpStream)> = None;
    runtime.sync_state(key, &channel, None);
    runtime.publish();
    loop {
        if token.is_cancelled() {
            return;
        }
        for action in channel.tick(SystemTime::now(), timing) {
            match action {
                Action::SendBinding => {
                    channel.mark_attempt(SystemTime::now());
                    runtime.inflight_ops.fetch_add(1, Ordering::SeqCst);
                    let result = tcp_binding_round(
                        &mut control,
                        &servers,
                        local_bind,
                        timing.stun_timeout,
                        token,
                    )
                    .await;
                    runtime.inflight_ops.fetch_sub(1, Ordering::SeqCst);
                    if token.is_cancelled() {
                        return;
                    }
                    if local_bind.is_some() {
                        let local = control
                            .as_ref()
                            .and_then(|(_, stream)| stream.local_addr().ok());
                        runtime.update_view(key, |view| view.local_addr = local);
                    }
                    match result {
                        Ok(QueryOutcome { mapped, .. }) => {
                            let (at, observed) = (SystemTime::now(), Instant::now());
                            runtime.set_last_error(key, None);
                            let transition = channel.on_mapped(mapped, at, timing);
                            runtime.sync_state(key, &channel, Some(observed));
                            runtime.apply_transition(handle, &transition);
                            runtime.notify_round(
                                handle,
                                mapped,
                                matches!(transition, Transition::Changed { .. }),
                                token,
                            );
                        }
                        Err(errors) => {
                            if cancelled(&errors) {
                                return;
                            }
                            runtime.set_last_error(key, Some(binding_error(&errors)));
                            let transition = channel.on_timeout(SystemTime::now(), timing);
                            runtime.sync_state(key, &channel, None);
                            runtime.apply_transition(handle, &transition);
                        }
                    }
                    runtime.publish();
                }
                Action::Check => {
                    if local_bind.is_some() {
                        continue;
                    }
                    let Some(public) = channel.state().mapped() else {
                        continue;
                    };
                    channel.mark_check(SystemTime::now());
                    runtime.sync_state(key, &channel, None);
                    runtime.publish();
                    runtime.inflight_ops.fetch_add(1, Ordering::SeqCst);
                    let probe = client::connect_tcp(public, timing.stun_timeout, token).await;
                    runtime.inflight_ops.fetch_sub(1, Ordering::SeqCst);
                    if token.is_cancelled() {
                        return;
                    }
                    let ok = probe.is_ok();
                    let transition = channel.on_check(ok, SystemTime::now(), timing);
                    runtime.sync_state(key, &channel, None);
                    runtime.apply_transition(handle, &transition);
                    runtime.publish();
                }
            }
        }
        wait_for(&channel, timing, token).await;
    }
}

/// Sleeps until the channel's next deadline (or a cancellation).
async fn wait_for(channel: &Channel, timing: &Timings, token: &CancellationToken) {
    let Some(deadline) = channel.next_deadline(timing, SystemTime::now()) else {
        // Lost without auto-retry: park until a manual restart cancels the
        // loop.
        tokio::select! {
            biased;
            _ = token.cancelled() => {}
        }
        return;
    };
    let wait = deadline
        .duration_since(SystemTime::now())
        .unwrap_or(Duration::ZERO);
    tokio::select! {
        biased;
        _ = token.cancelled() => {}
        _ = tokio::time::sleep(wait) => {}
    }
}

/// One TCP binding round: reuse the control connection when it is alive,
/// otherwise reconnect to the servers in order.
async fn tcp_binding_round(
    control: &mut Option<(SocketAddr, TcpStream)>,
    servers: &[SocketAddr],
    local_bind: Option<SocketAddr>,
    timeout: Duration,
    token: &CancellationToken,
) -> Result<QueryOutcome, Vec<ClientError>> {
    let mut errors = Vec::new();
    if let Some((server, stream)) = control.as_mut() {
        match client::binding_tcp_once(stream, timeout, token).await {
            Ok(mapped) => {
                return Ok(QueryOutcome {
                    server: *server,
                    mapped,
                });
            }
            Err(ClientError::Cancelled) => return Err(vec![ClientError::Cancelled]),
            Err(error) => {
                errors.push(error);
                *control = None;
            }
        }
    }
    for server in servers {
        let mut stream = match client::connect_tcp_from(*server, local_bind, timeout, token).await {
            Ok(stream) => stream,
            Err(ClientError::Cancelled) => return Err(vec![ClientError::Cancelled]),
            Err(error) => {
                errors.push(error);
                continue;
            }
        };
        match client::binding_tcp_once(&mut stream, timeout, token).await {
            Ok(mapped) => {
                *control = Some((*server, stream));
                return Ok(QueryOutcome {
                    server: *server,
                    mapped,
                });
            }
            Err(ClientError::Cancelled) => return Err(vec![ClientError::Cancelled]),
            Err(error) => errors.push(error),
        }
    }
    Err(errors)
}

/// Concurrent consistency probe after a fresh (or changed) mapping: more
/// than one server is required for a real comparison, a single server is
/// trivially consistent with itself.
async fn probe_consistency(
    runtime: &Arc<Runtime>,
    handle: &Arc<EntryHandle>,
    servers: &[SocketAddr],
    input: &mut client::UdpInput<'_>,
    timing: &Timings,
    token: &CancellationToken,
    transition: &Transition,
) {
    if !matches!(
        transition,
        Transition::Mapped { .. } | Transition::Changed { .. }
    ) {
        return;
    }
    let report: ConsistencyReport = if servers.len() > 1 {
        client::check_consistency_input(input, servers, timing.stun_timeout, token).await
    } else {
        ConsistencyReport {
            pairs: Vec::new(),
            verdict: ConsistencyVerdict::Consistent,
        }
    };
    if token.is_cancelled() {
        return;
    }
    let consistent = match report.verdict {
        ConsistencyVerdict::Unknown => None,
        ConsistencyVerdict::Consistent => Some(true),
        ConsistencyVerdict::PortDivergent | ConsistencyVerdict::IpDivergent => Some(false),
    };
    runtime.set_consistent(&handle.key, consistent);
    if consistent == Some(false) {
        tracing::debug!(
            module = "stun",
            rule = %handle.name,
            verdict = ?report.verdict,
            "STUN 服务器返回的映射不一致（可能为端口受限或对称型 NAT）"
        );
    }
}

/// TCP keep-alive: one long-lived connection per target, reconnecting with
/// the configured delay when it drops.
async fn keep_alive_loop(name: &str, servers: &[SocketAddr], token: &CancellationToken) {
    let mut index = 0usize;
    while !token.is_cancelled() {
        let server = servers[index % servers.len()];
        index += 1;
        match client::connect_tcp(server, limits::KEEP_ALIVE_CONNECT_TIMEOUT, token).await {
            Ok(mut stream) => {
                tracing::debug!(
                    module = "stun",
                    rule = %name,
                    target = %server,
                    "TCP keep-alive connection established"
                );
                let mut buf = [0u8; 512];
                loop {
                    tokio::select! {
                        biased;
                        _ = token.cancelled() => return,
                        result = stream.read(&mut buf) => {
                            match result {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {}
                            }
                        }
                    }
                }
                tracing::debug!(
                    module = "stun",
                    rule = %name,
                    target = %server,
                    "TCP keep-alive connection dropped"
                );
            }
            _ => {
                tracing::debug!(
                    module = "stun",
                    rule = %name,
                    target = %server,
                    "TCP keep-alive connect failed"
                );
            }
        }
        tokio::select! {
            biased;
            _ = token.cancelled() => return,
            _ = tokio::time::sleep(limits::KEEP_ALIVE_RECONNECT_DELAY) => {}
        }
    }
}

fn cancelled(errors: &[ClientError]) -> bool {
    errors
        .iter()
        .any(|error| matches!(error, ClientError::Cancelled))
}

fn binding_error(errors: &[ClientError]) -> String {
    if errors.is_empty() {
        return "STUN 查询失败：没有可用的服务器".to_owned();
    }
    format!(
        "STUN 查询失败：{}",
        errors
            .iter()
            .map(|error| error.to_string())
            .collect::<Vec<_>>()
            .join("；")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handle_with(key: &str, state: &'static str) -> Arc<EntryHandle> {
        Arc::new(EntryHandle {
            key: key.to_owned(),
            name: key.to_owned(),
            protocol: Proto::Udp,
            loop_id: 1,
            view: Mutex::new(EntryView {
                state,
                nat_consistent: Some(true),
                ..EntryView::binding()
            }),
            notify: Arc::new(EntryNotify {
                webhook: WebhookConfig::default(),
                webhook_only_on_change: false,
                script_enable: false,
                script: String::new(),
                last_notified: Mutex::new(None),
            }),
        })
    }

    #[test]
    fn directory_tcp_observations_are_not_mapping_inputs() {
        let config = Arc::new(AsyncRwLock::new(FileConfig::default()));
        let runtime = Runtime::new(config, None, None).for_directory();
        let mut tcp = handle_with("diagnostic", "ready");
        Arc::get_mut(&mut tcp).unwrap().protocol = Proto::Tcp;
        let udp = handle_with("mapping", "ready");
        let address = "127.0.0.1:10000".parse().unwrap();
        for handle in [&tcp, &udp] {
            handle.view.lock().unwrap().public_addr = Some(address);
            runtime
                .handles
                .lock()
                .unwrap()
                .insert(handle.key.clone(), Arc::clone(handle));
        }
        runtime.publish();
        assert_eq!(runtime.snapshot().entries[0].public_addr, Some(address));
        assert_eq!(runtime.mapped_endpoint("diagnostic"), None);
        assert_eq!(runtime.mapped_endpoint("mapping"), Some(address));
    }

    #[tokio::test]
    async fn metrics_up_and_connections_reflect_snapshot() {
        let config = Arc::new(AsyncRwLock::new(FileConfig::default()));
        let runtime = Runtime::new(config, None, None);
        runtime.record_connection("ready1");
        runtime.record_connection("ready1");
        runtime.record_connection("lost1");
        {
            let mut handles = runtime.handles.lock().expect("handles lock");
            handles.insert("ready1".to_owned(), handle_with("ready1", "ready"));
            handles.insert("lost1".to_owned(), handle_with("lost1", "lost"));
        }
        runtime.publish();
        let metrics = runtime.metrics();
        let up = |key: &str| -> f64 {
            metrics
                .iter()
                .find(|sample| {
                    sample.name == "ferrumgate_stun_up"
                        && sample.labels.get("rule").map(String::as_str) == Some(key)
                })
                .map(|sample| sample.value)
                .expect("up sample")
        };
        let forwarded = |key: &str| -> f64 {
            metrics
                .iter()
                .find(|sample| {
                    sample.name == "ferrumgate_stun_connections_total"
                        && sample.labels.get("rule").map(String::as_str) == Some(key)
                })
                .map(|sample| sample.value)
                .expect("counter sample")
        };
        assert_eq!(up("ready1"), 1.0);
        assert_eq!(up("lost1"), 0.0);
        assert_eq!(forwarded("ready1"), 2.0);
        assert_eq!(forwarded("lost1"), 1.0);
    }

    #[tokio::test]
    async fn resolve_bind_modes_map_to_local_addresses() {
        let mut rule = Rule {
            local_port: 40_000,
            ..Rule::default()
        };
        rule.bind.mode = BindMode::Ip;
        rule.bind.ip = "127.0.0.1".into();
        assert_eq!(
            resolve_bind(&rule).expect("ip mode"),
            "127.0.0.1:40000".parse::<SocketAddr>().expect("addr")
        );
        rule.bind.ip = "not-an-ip".into();
        assert!(resolve_bind(&rule).is_err());
        // Interface mode with an interface that cannot exist.
        rule.bind.mode = BindMode::Interface;
        rule.bind.interface = "definitely-not-an-interface-42".into();
        assert!(resolve_bind(&rule).is_err());
    }
}
