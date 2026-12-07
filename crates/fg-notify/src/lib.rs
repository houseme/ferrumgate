//! WP-68 通知中心（可选模块，feature `notify`）：订阅
//! `fg_core::events` 事件总线，按规则把事件推送到 14 种渠道。`notify.json`
//! 的模型与校验、规则匹配（通配、级别、静默去重）、消息模板、投递机制
//! （10/30/60 秒重试时间线、`notify/pending.json` 待补推队列与翻倍等待）、
//! 代理选择（全局 / 渠道覆盖）、内置规则模板、最近投递、测试发送与管理
//! 接口。模块布局与分层遵循 `docs/plan/00-conventions.md` §2，行为细节见
//! `docs/plan/WP-68-notify.md`。
//!
//! 根进程从显式的 `notify.json` 装配模块：
//!
//! ```ignore
//! if let Some(module) = fg_notify::Module::configured(store, events, deps)? {
//!     let router = module.mount_admin(router);
//!     fg_core::module::Module::run(module, drain).await?;
//! }
//! ```
//!
//! 事件 → 渠道的映射由规则决定（`rule_matches`）：事件类型通配、级别
//! 过滤、静默窗口去重；每条匹配的规则 × 渠道渲染一条消息立即发送。其他
//! 模块不需要调用通知中心——它们只发布事件；唯一例外是「测试发送」接口。
//!
//! `Deps` 里可注入的能力（约定 §3.4）：全局更新代理地址（「使用全局更新
//! 代理」时取用，来自更新检查设置）与服务端语言（通知语言留空时跟随）。

#![forbid(unsafe_code)]

pub mod channels;
pub mod deliver;
#[path = "match.rs"]
pub mod match_rules;
pub mod model;
pub mod proxy;
pub mod routes;
pub mod templates;
pub mod validate;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use crate::{channels::DeliveryError, model::limits};

use anyhow::{Context, Result};
use fg_config::{ConfigStore, Loaded};
use fg_core::events::{Event, EventBus, Kind, Subscription};
use tokio::sync::{Notify, RwLock, Semaphore, watch};
use tokio_util::sync::CancellationToken;

pub use channels::Message;
pub use deliver::{DeliveryRecord, History, Outcome, PendingMessage, PendingQueue, RetryPolicy};
pub use match_rules::{Dedup, rule_matches, silence_key, wildcard_matches};
pub use model::{
    Channel, ChannelConfig, ChannelKind, ChannelProxy, FileConfig, Rule, Settings, SettingsProxy,
    Silence, SmtpSecurity,
};
pub use routes::{PersistFn, RoutesState, mount};
pub use templates::{RuleTemplate, TEMPLATES, make_rule};
pub use validate::{Problem, merge_channel, normalize, validate};

/// The module's configuration file (`notify.json`).
pub const CONFIG_NAME: &str = model::FILE_NAME;

/// External capabilities injected by the assembler (conventions §3.4).
#[derive(Clone, Default)]
pub struct Deps {
    /// The global update proxy URL (empty/None = unset) for the「使用全局
    /// 更新代理」proxy choices.
    pub update_proxy: Option<Arc<dyn Fn() -> Option<String> + Send + Sync>>,
    /// The server language used when there is no built notification preference.
    pub server_language: Option<Arc<dyn Fn() -> String + Send + Sync>>,
    /// Whether new outbound delivery attempts are currently prohibited.
    pub restrict_outbound: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
}

/// Mutable dispatch state behind one mutex: dedup windows, the pending
/// queue and the recent-delivery records.
struct DispatchState {
    dedup: match_rules::Dedup,
    pending: PendingQueue,
    pending_dirty: bool,
    in_flight_channel: Option<String>,
    history: History,
}

/// Clears the overflow protection even if the backfill future is dropped.
struct BackfillHead<'a>(&'a Mutex<DispatchState>);

impl Drop for BackfillHead<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.lock() {
            state.in_flight_channel = None;
        }
    }
}

/// The dispatcher: matches events against the rules, renders and sends
/// messages (with the retry timeline), owns the pending queue and its
/// persistence, and answers the management reads (history, pending,
/// test-send).
pub struct Dispatcher {
    config: Arc<RwLock<FileConfig>>,
    state: Mutex<DispatchState>,
    pending_path: PathBuf,
    deps: Deps,
    kick: Arc<Notify>,
    root: CancellationToken,
    sends: Arc<tokio::sync::Semaphore>,
    backfill_attempt: tokio::sync::Mutex<()>,
}

impl Dispatcher {
    /// Builds a dispatcher over the live config; the pending queue is
    /// loaded from `pending_path` (a broken file starts empty with a
    /// warning, the config UI can always clear it).
    fn new(config: Arc<RwLock<FileConfig>>, pending_path: PathBuf, deps: Deps) -> Arc<Self> {
        let mut pending = PendingQueue::load(&pending_path).unwrap_or_else(|_| {
            tracing::warn!(path = %pending_path.display(), "pending queue ignored");
            PendingQueue::default()
        });
        let pending_dirty = pending.bound_provider_holds(SystemTime::now());
        let backlog = pending.total();
        if backlog > 0 {
            tracing::info!(count = backlog, "restored the notify pending queue");
        }
        Arc::new(Self {
            config,
            state: Mutex::new(DispatchState {
                dedup: match_rules::Dedup::default(),
                pending,
                pending_dirty,
                in_flight_channel: None,
                history: History::default(),
            }),
            pending_path,
            deps,
            kick: Arc::new(Notify::new()),
            root: CancellationToken::new(),
            sends: Arc::new(tokio::sync::Semaphore::new(limits::SEND_CONCURRENCY_MAX)),
            backfill_attempt: tokio::sync::Mutex::new(()),
        })
    }

    fn language(&self, settings: &Settings) -> &'static str {
        let built_language = |tag: &str| {
            fg_i18n::lang::normalize(tag).filter(|normalized| fg_i18n::BUILT.contains(normalized))
        };
        built_language(&settings.language)
            .or_else(|| {
                let server_language = self.deps.server_language.as_ref()?;
                built_language(&server_language())
            })
            .unwrap_or(fg_i18n::SOURCE)
    }

    /// The global update proxy URL, if provided.
    fn update_proxy(&self) -> Option<String> {
        self.deps
            .update_proxy
            .as_ref()
            .and_then(|update| update())
            .filter(|url| !url.trim().is_empty())
    }

    /// The effective proxy for one channel send.
    fn effective_proxy(&self, settings: &Settings, channel: &Channel) -> proxy::Effective {
        proxy::resolve(
            &settings.proxy,
            &channel.proxy,
            self.update_proxy().as_deref(),
        )
    }

    fn outbound_restricted(&self) -> bool {
        self.deps
            .restrict_outbound
            .as_ref()
            .is_some_and(|restricted| restricted())
    }

    async fn send_channel(
        &self,
        channel: &Channel,
        message: &Message,
        effective: &proxy::Effective,
    ) -> Result<(), DeliveryError> {
        if self.outbound_restricted() {
            return Err("notification outbound delivery restricted"
                .to_owned()
                .into());
        }
        channels::send_with_retry_deadline(channel, message, effective, &self.root).await
    }

    /// Subscribes to the event bus; the handler renders and spawns the
    /// channel sends, so the bus queue never waits on SMTP.
    fn subscribe(self: &Arc<Self>, events: &EventBus) -> Result<Subscription> {
        let dispatcher = Arc::clone(self);
        events
            .subscribe(move |event| {
                let dispatcher = Arc::clone(&dispatcher);
                async move { dispatcher.handle_event(event).await }
            })
            .context("subscribing the notify dispatcher")
    }

    /// Matches one event against the rules and starts one delivery task
    /// per matched (rule, channel) pair. Never blocks on channel I/O.
    pub async fn handle_event(self: &Arc<Self>, event: Arc<Event>) {
        if self.root.is_cancelled() || self.outbound_restricted() {
            return;
        }
        let config = self.config.read().await;
        let settings = &config.settings;
        let mut lang = None;
        let policy = RetryPolicy::from_settings(settings.effective_retries());
        let pending_on = settings.effective_pending_hours() > 0;
        let now = SystemTime::now();
        let name = event.kind.info().name;
        for rule in &config.rules {
            if !rule_matches(rule, &event) {
                continue;
            }
            let lang = *lang.get_or_insert_with(|| self.language(settings));
            let template = if rule.template.is_empty() {
                limits::DEFAULT_TEMPLATE
            } else {
                rule.template.as_str()
            };
            let mut message = build_message(&event, settings, lang, template);
            // Silence: the rendered dedup key may only send once per window.
            if let Some(silence) = &rule.silence {
                let key = {
                    let resolver = message.resolver();
                    silence_key(rule, &event, &resolver)
                };
                let Some(key) = key else {
                    continue;
                };
                let window = Duration::from_secs(u64::from(silence.window_minutes) * 60);
                let allowed = {
                    let mut state = self.lock();
                    state.dedup.should_send(&key, window, now)
                };
                if !allowed {
                    continue;
                }
            }
            let body = {
                let resolver = message.resolver();
                channels::render_values(template, &resolver)
            };
            message.body = body;
            for key in &rule.channels {
                let Some(channel) = config
                    .channels
                    .iter()
                    .find(|channel| channel.key == *key && channel.enable)
                else {
                    continue;
                };
                let Ok(permit) = Arc::clone(&self.sends).try_acquire_owned() else {
                    self.record(
                        &mut self.lock(),
                        &channel.key,
                        name,
                        Outcome::Dropped(0),
                        0,
                        Some("notification delivery limit reached".to_owned()),
                    );
                    return;
                };
                let channel = channel.clone();
                let message = message.clone();
                let dispatcher = Arc::clone(self);
                tokio::spawn(async move {
                    let _permit = permit;
                    dispatcher
                        .deliver_live(channel, message, name, policy, pending_on)
                        .await;
                });
            }
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, DispatchState> {
        self.state.lock().expect("notify dispatcher state")
    }

    /// A route-test dispatcher with an empty pending file in the temp
    /// directory (nothing is persisted unless a message queues).
    #[cfg(test)]
    pub(crate) fn for_tests(config: Arc<RwLock<FileConfig>>) -> Arc<Self> {
        let path = std::env::temp_dir().join(format!(
            "fg-notify-routes-{}-pending.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        Self::new(config, path, Deps::default())
    }

    /// Records a delivery outcome in the bounded history.
    fn record(
        &self,
        state: &mut DispatchState,
        channel: &str,
        event: &str,
        outcome: Outcome,
        attempts: u32,
        error: Option<String>,
    ) {
        tracing::debug!(
            channel,
            event,
            outcome = outcome.as_str(),
            attempts,
            error = error.as_deref().unwrap_or(""),
            "notify delivery"
        );
        state.history.push(DeliveryRecord {
            at: SystemTime::now(),
            event: event.to_owned(),
            channel: channel.to_owned(),
            outcome,
            attempts,
            error,
        });
    }

    /// Writes the pending queue and remembers a failed checkpoint so no later
    /// backfill starts until the current in-memory queue is recoverable.
    fn persist_pending(&self, state: &mut DispatchState) -> bool {
        state.pending_dirty = match state.pending.save(&self.pending_path) {
            Ok(()) => false,
            Err(error) => {
                tracing::warn!(%error, "persisting the notify pending queue failed");
                true
            }
        };
        !state.pending_dirty
    }

    /// One live delivery: the retry timeline (10s/30s/60s/…), then the
    /// pending queue. A channel with a backlog skips the timeline (the
    /// channel is known to be down) and a live success kicks the backfill.
    async fn deliver_live(
        self: &Arc<Self>,
        channel: Channel,
        message: Message,
        event_name: &'static str,
        policy: RetryPolicy,
        pending_on: bool,
    ) {
        let effective = {
            let config = self.config.read().await;
            self.effective_proxy(&config.settings, &channel)
        };
        // No retry timeline while the channel is backlogged.
        let attempts = if self.lock().pending.has_backlog(&channel.key) {
            1
        } else {
            policy.attempts()
        };
        let mut attempt = 0u32;
        let last_error = loop {
            if !channel_enabled(&*self.config.read().await, &channel.key) {
                self.record(
                    &mut self.lock(),
                    &channel.key,
                    event_name,
                    Outcome::Dropped(attempt),
                    attempt,
                    Some("渠道已删除或停用".to_owned()),
                );
                return;
            }
            if self
                .lock()
                .pending
                .provider_delays_channel(&channel.key, SystemTime::now())
            {
                break "通知渠道处于 HTTP 退避期".to_owned().into();
            }
            attempt += 1;
            match self.send_channel(&channel, &message, &effective).await {
                Ok(()) => {
                    let had_backlog = {
                        let mut state = self.lock();
                        let backlog = state.pending.channels.get(&channel.key);
                        let had_backlog = backlog.is_some_and(|queue| !queue.messages.is_empty());
                        if backlog.is_some_and(|queue| {
                            queue.next_attempt.is_some() || queue.wait_seconds != 0
                        }) {
                            state.pending.reset_wait(&channel.key);
                            self.persist_pending(&mut state);
                        }
                        self.record(
                            &mut state,
                            &channel.key,
                            event_name,
                            Outcome::Sent,
                            attempt,
                            None,
                        );
                        had_backlog
                    };
                    if had_backlog {
                        self.kick.notify_one();
                    }
                    return;
                }
                Err(mut error) => {
                    if let Some(deadline) = error.provider_not_before.as_mut() {
                        if attempt < attempts
                            && let Some(delay) = policy.delay(attempt)
                        {
                            *deadline = (*deadline).max(SystemTime::now() + delay);
                        }
                        break error;
                    }
                    if attempt >= attempts {
                        break error;
                    }
                    let delay = policy.delay(attempt).unwrap_or(Duration::from_secs(60));
                    tokio::select! {
                        biased;
                        _ = self.root.cancelled() => {
                            // Shutting down: queue instead of losing the message
                            // when pending is enabled.
                            break error;
                        }
                        _ = tokio::time::sleep(delay) => {}
                    }
                }
            }
        };
        // Retries exhausted (or shut down mid-retry): pending or dropped.
        let config = self.config.read().await;
        let mut state = self.lock();
        if !channel_enabled(&config, &channel.key) {
            self.record(
                &mut state,
                &channel.key,
                event_name,
                Outcome::Dropped(attempt),
                attempt,
                Some("渠道已删除或停用".to_owned()),
            );
            return;
        }
        let hold_changed = last_error
            .provider_not_before
            .is_some_and(|deadline| state.pending.hold_for_provider(&channel.key, deadline));
        if !pending_on {
            self.record(
                &mut state,
                &channel.key,
                event_name,
                Outcome::Dropped(attempt),
                attempt,
                Some(last_error.message),
            );
            if hold_changed {
                self.persist_pending(&mut state);
            }
            return;
        }
        let DispatchState {
            pending,
            in_flight_channel,
            ..
        } = &mut *state;
        let dropped = pending.push_with_in_flight(
            &channel.key,
            PendingMessage {
                enqueued_at: SystemTime::now(),
                event: event_name.to_owned(),
                title: message.title,
                body: message.body,
            },
            in_flight_channel.as_deref(),
        );
        if let Some(oldest) = dropped {
            self.record(
                &mut state,
                &channel.key,
                &oldest.event,
                Outcome::Dropped(0),
                0,
                Some("渠道积压已满，丢弃最早的一条".to_owned()),
            );
        }
        self.record(
            &mut state,
            &channel.key,
            event_name,
            Outcome::Pending,
            attempt,
            Some(last_error.message),
        );
        self.persist_pending(&mut state);
        if state
            .pending
            .provider_delays_channel(&channel.key, SystemTime::now())
        {
            self.kick.notify_one();
        }
    }

    /// The periodic backfill pass: drops expired/removed-channel backlog
    /// entries, then sends due messages per channel (earliest first; a
    /// failure doubles the wait; a success lets the rest run immediately).
    /// The state mutex is never held across a send.
    async fn backfill_pass(self: &Arc<Self>) {
        // Paused outbound never mutates a persisted backlog (in particular
        // on demo startup). The first allowed pass applies retention.
        if self.root.is_cancelled() || self.outbound_restricted() {
            return;
        }
        let config = self.config.read().await;
        let retention =
            Duration::from_secs(u64::from(config.settings.effective_pending_hours()) * 3600);
        let now = SystemTime::now();
        // Phase 1 (locked): drop removed/disabled channels and expired
        // messages, with failure records.
        let keys = {
            let mut state = self.lock();
            let mut changed = state.pending.bound_provider_holds(now) || state.pending_dirty;
            let live: std::collections::BTreeSet<&str> = config
                .channels
                .iter()
                .filter(|channel| channel.enable)
                .map(|channel| channel.key.as_str())
                .collect();
            let pending_channels: Vec<_> = state.pending.channels.keys().cloned().collect();
            for key in pending_channels {
                if !live.contains(key.as_str()) {
                    let reason = "渠道已删除或停用".to_owned();
                    for message in state.pending.drop_channel(&key) {
                        self.record(
                            &mut state,
                            &key,
                            &message.event,
                            Outcome::Dropped(0),
                            0,
                            Some(reason.clone()),
                        );
                    }
                    changed = true;
                }
            }
            // Retention zero disables the queue entirely.
            if retention.is_zero() {
                for (key, message) in state.pending.clear() {
                    self.record(
                        &mut state,
                        &key,
                        &message.event,
                        Outcome::Dropped(0),
                        0,
                        Some("补推已停用".to_owned()),
                    );
                    changed = true;
                }
            } else {
                for (key, message) in state.pending.sweep(retention, now) {
                    self.record(
                        &mut state,
                        &key,
                        &message.event,
                        Outcome::Dropped(0),
                        0,
                        Some("超过补推保留时长".to_owned()),
                    );
                    changed = true;
                }
            }
            if changed && !self.persist_pending(&mut state) {
                return;
            }
            state.pending.channel_keys()
        };
        drop(config);
        // Phase 2 (unlocked sends): per channel, earliest first, stop on
        // the first failure (the next attempt waits doubled).
        for key in keys {
            loop {
                if self.root.is_cancelled() || self.outbound_restricted() {
                    break;
                }
                let Ok(_attempt) = self.backfill_attempt.try_lock() else {
                    break;
                };
                let Ok(_permit) = self.sends.try_acquire() else {
                    break;
                };
                let Some((channel, effective, message)) = ({
                    // Select the endpoint and its pending item from the same
                    // enabled generation before releasing the config guard.
                    let live = self.config.read().await;
                    let found = live
                        .channels
                        .iter()
                        .find(|channel| channel.key == key && channel.enable);
                    found.and_then(|channel| {
                        let mut state = self.lock();
                        if state.pending_dirty {
                            return None;
                        }
                        let message = state.pending.take_due(&key, SystemTime::now())?;
                        let effective = self.effective_proxy(&live.settings, channel);
                        // The head must stay in the checkpoint while its receipt is pending.
                        state.in_flight_channel = Some(key.clone());
                        Some((channel.clone(), effective, message))
                    })
                }) else {
                    break;
                };
                let _head = BackfillHead(&self.state);
                let event_name = message.event.clone();
                let result = self
                    .send_channel(&channel, &backfill_message(&message), &effective)
                    .await;
                let mut state = self.lock();
                let head = state
                    .pending
                    .channels
                    .get(&key)
                    .and_then(|backlog| backlog.messages.front());
                if head != Some(&message) {
                    break;
                }
                let sent = result.is_ok();
                match result {
                    Ok(()) => {
                        state.pending.pop(&key);
                        self.record(&mut state, &key, &event_name, Outcome::Sent, 1, None);
                    }
                    Err(error) => {
                        if let Some(deadline) = error.provider_not_before {
                            state.pending.hold_for_provider(&key, deadline);
                        }
                        state.pending.on_failure(&key, SystemTime::now());
                        self.record(
                            &mut state,
                            &key,
                            &event_name,
                            Outcome::Pending,
                            1,
                            Some(error.message),
                        );
                    }
                }
                // Once a provider has acknowledged a send, persist its removal
                // before attempting another item. A crash while a provider
                // outcome is unknown can still replay that single message.
                if !self.persist_pending(&mut state) {
                    return;
                }
                if !sent {
                    break;
                }
            }
        }
    }

    /// The backfill loop: runs at provider deadlines, on kicks, and every 30 seconds.
    async fn run_backfill(self: Arc<Self>, cancel: CancellationToken) {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let now = SystemTime::now();
            let provider_due = self
                .lock()
                .pending
                .channels
                .values()
                .filter(|backlog| {
                    !backlog.messages.is_empty() && backlog.provider_not_before.is_some()
                })
                .filter_map(|backlog| backlog.next_attempt_at()?.duration_since(now).ok())
                .filter(|delay| !delay.is_zero())
                .min();
            let wait_for_provider = async {
                if let Some(delay) = provider_due {
                    tokio::time::sleep(delay).await;
                } else {
                    std::future::pending().await
                }
            };
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = self.kick.notified() => {}
                _ = interval.tick() => {}
                _ = wait_for_provider => {}
            }
            self.backfill_pass().await;
        }
    }

    /// The bounded recent-deliveries list (oldest first).
    pub fn history(&self) -> Vec<DeliveryRecord> {
        self.lock().history.snapshot()
    }

    pub(crate) fn history_matching(
        &self,
        limit: usize,
        matches: impl Fn(&DeliveryRecord) -> bool,
    ) -> Vec<DeliveryRecord> {
        self.lock().history.snapshot_matching(limit, matches)
    }

    /// A JSON view of the pending queue (message bodies stay in the
    /// 0600 file; the API shows titles only).
    pub fn pending_view(&self) -> serde_json::Value {
        let state = self.lock();
        let channels: Vec<serde_json::Value> = state
            .pending
            .channels
            .iter()
            .filter(|(_, backlog)| !backlog.messages.is_empty())
            .map(|(key, backlog)| {
                serde_json::json!({
                    "key": key,
                    "count": backlog.messages.len(),
                    "waitSeconds": backlog.wait_seconds,
                    "nextAttempt": backlog.next_attempt_at().map(rfc3339),
                    "messages": backlog.messages.iter().map(|message| {
                        serde_json::json!({
                            "enqueuedAt": rfc3339(message.enqueued_at),
                            "event": message.event,
                            "title": message.title,
                        })
                    }).collect::<Vec<_>>(),
                })
            })
            .collect();
        serde_json::json!({ "channels": channels, "total": state.pending.total() })
    }

    /// Pending delivery counts and retry times for configured channels,
    /// with an aggregate count for entries whose channel is no longer configured.
    /// Pending deadlines use one wall-clock sample, rounded up to whole seconds.
    fn pending_summary(&self, configured: &[Channel]) -> serde_json::Value {
        let configured_keys: BTreeSet<&str> = configured
            .iter()
            .map(|channel| channel.key.as_str())
            .collect();
        let state = self.lock();
        let observed_at = SystemTime::now();
        let mut total = 0;
        let channels: Vec<serde_json::Value> = configured
            .iter()
            .filter_map(|channel| {
                let backlog = state.pending.channels.get(&channel.key)?;
                let count = backlog.messages.len();
                if count == 0 {
                    return None;
                }
                total += count;
                let mut summary = serde_json::json!({
                    "key": channel.key,
                    "name": channel.name,
                    "count": count,
                    "nextAttempt": backlog.next_attempt_at().map(rfc3339),
                });
                if let Some(next) = backlog.next_attempt_at() {
                    let remaining = next.duration_since(observed_at).unwrap_or_default();
                    let seconds = remaining
                        .as_secs()
                        .saturating_add(u64::from(remaining.subsec_nanos() != 0));
                    summary["retryDelaySeconds"] = seconds.into();
                }
                Some(summary)
            })
            .collect();
        let unconfigured_count: usize = state
            .pending
            .channels
            .iter()
            .filter(|(key, _)| !configured_keys.contains(key.as_str()))
            .map(|(_, backlog)| backlog.messages.len())
            .sum();
        serde_json::json!({
            "channels": channels,
            "total": total,
            "unconfiguredCount": unconfigured_count,
        })
    }

    /// The number of queued messages.
    pub fn pending_total(&self) -> usize {
        self.lock().pending.total()
    }

    pub(crate) fn has_channel_backlog(&self, key: &str) -> bool {
        self.lock().pending.has_backlog(key)
    }

    /// Checkpoints an empty backlog and retains provider deadlines.
    fn clear_pending(&self) -> Result<usize, deliver::SaveError> {
        let mut state = self.lock();
        let count = state.pending.total();
        if count == 0 && !state.pending_dirty {
            return Ok(0);
        }

        let mut candidate = PendingQueue::default();
        for (key, backlog) in &state.pending.channels {
            if let Some(deadline) = backlog.provider_not_before {
                candidate.hold_for_provider(key, deadline);
            }
        }
        let saved = match candidate.save(&self.pending_path) {
            Ok(()) => Ok(()),
            // The rename has already published the candidate. Keep memory
            // consistent and require another checkpoint before backfill.
            Err(error @ deliver::SaveError::DirectorySync(_)) => Err(error),
            Err(error) => return Err(error),
        };
        let previous = std::mem::replace(&mut state.pending, candidate);
        state.pending_dirty = saved.is_err();
        if state.pending_dirty {
            self.kick.notify_one();
        }
        for (key, backlog) in previous.channels {
            for message in backlog.messages {
                self.record(
                    &mut state,
                    &key,
                    &message.event,
                    Outcome::Dropped(0),
                    0,
                    Some("手动放弃全部待补推".to_owned()),
                );
            }
        }
        saved.map(|()| count)
    }

    /// Drops one channel's backlog (its channel was deleted or disabled);
    /// returns how many messages were given up.
    pub fn drop_channel_backlog(&self, key: &str) -> usize {
        self.drop_channels_backlog([key])
    }

    pub(crate) fn drop_channels_backlog<'a>(
        &self,
        keys: impl IntoIterator<Item = &'a str>,
    ) -> usize {
        let mut keys = keys.into_iter().peekable();
        if keys.peek().is_none() {
            return 0;
        }
        let mut state = self.lock();
        let mut count = 0;
        let mut changed = false;
        for key in keys {
            changed |= state.pending.channels.contains_key(key);
            for message in state.pending.drop_channel(key) {
                count += 1;
                self.record(
                    &mut state,
                    key,
                    &message.event,
                    Outcome::Dropped(0),
                    0,
                    Some("渠道已删除或停用".to_owned()),
                );
            }
        }
        if changed {
            self.persist_pending(&mut state);
        }
        count
    }

    /// One test send (no retry, no pending; the outcome is recorded).
    pub async fn test_send(self: &Arc<Self>, channel: &Channel) -> Result<(), String> {
        let _permit = self
            .sends
            .try_acquire()
            .map_err(|_| "notification delivery limit reached".to_owned())?;
        let config = self.config.read().await;
        let settings = config.settings.clone();
        let lang = self.language(&settings);
        let effective = self.effective_proxy(&settings, channel);
        drop(config);
        let message = Message {
            title: test_title(&settings.server_name, lang),
            body: fg_i18n::tr!(lang, "这是一条来自 FerrumGate 的测试通知。"),
            kind: "notify.test".to_owned(),
            level: model::level_json::label(fg_core::events::Level::Info).to_owned(),
            time: rfc3339(SystemTime::now()),
            server: settings.server_name.clone(),
            vars: BTreeMap::new(),
        };
        let result = self
            .send_channel(channel, &message, &effective)
            .await
            .map_err(|error| error.message);
        let mut state = self.lock();
        match &result {
            Ok(()) => self.record(
                &mut state,
                &channel.key,
                "notify.test",
                Outcome::Sent,
                1,
                None,
            ),
            Err(error) => self.record(
                &mut state,
                &channel.key,
                "notify.test",
                Outcome::Dropped(1),
                1,
                Some(error.clone()),
            ),
        }
        result
    }
}

/// Builds the message for one event before the rule template renders the
/// body: translated title (with the server-name prefix), translated
/// message text and the event variables.
fn channel_enabled(config: &FileConfig, key: &str) -> bool {
    config
        .channels
        .iter()
        .any(|channel| channel.key == key && channel.enable)
}

fn build_message(event: &Event, settings: &Settings, lang: &str, template: &str) -> Message {
    enum DefaultFallback<'a> {
        BackupDone {
            filename: &'a str,
            target: &'a str,
        },
        BackupFailed {
            target: &'a str,
            error: &'a str,
        },
        DdnsFailed {
            task: &'a str,
            task_key: &'a str,
            record: Option<&'a str>,
            error: &'a str,
        },
        PerfAlert {
            rule: &'a str,
            metric: &'a str,
            op: &'a str,
            threshold: &'a str,
            value: &'a str,
        },
        PerfRecovered {
            rule_and_metric: Option<(&'a str, &'a str)>,
            reason: String,
        },
        UpstreamHealth {
            site: &'a str,
            available: bool,
        },
    }

    let info = event.kind.info();
    let fallback = if matches!(
        event.kind,
        Kind::BackupDone
            | Kind::BackupFailed
            | Kind::DdnsFailed
            | Kind::PerfAlert
            | Kind::PerfRecovered
            | Kind::UpstreamDown
            | Kind::UpstreamUp
    ) && event.message_key == info.description_key
        && template == limits::DEFAULT_TEMPLATE
    {
        let arg = |name| {
            event
                .args
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.as_str())
                .filter(|value| !value.is_empty())
        };
        match event.kind {
            Kind::BackupDone => arg("filename")
                .zip(arg("target"))
                .map(|(filename, target)| DefaultFallback::BackupDone { filename, target }),
            Kind::BackupFailed => arg("target")
                .zip(arg("error"))
                .map(|(target, error)| DefaultFallback::BackupFailed { target, error }),
            Kind::DdnsFailed if event.module == "ddns" => {
                // The producer includes the record name only for record failures.
                let record = arg("record");
                arg("task")
                    .zip(arg("taskKey"))
                    .zip(arg("error"))
                    .filter(|_| event.args.len() == 3 + usize::from(record.is_some()))
                    .map(|((task, task_key), error)| DefaultFallback::DdnsFailed {
                        task,
                        task_key,
                        record,
                        error,
                    })
            }
            Kind::PerfAlert if event.module == "perf" => {
                let expected_args = 6 + usize::from(arg("object").is_some());
                match ["rule", "metric", "op", "threshold", "ruleKey", "value"].map(arg) {
                    [
                        Some(rule),
                        Some(metric),
                        Some(op),
                        Some(threshold),
                        Some(_),
                        Some(value),
                    ] if event.args.len() == expected_args => Some(DefaultFallback::PerfAlert {
                        rule,
                        metric,
                        op,
                        threshold,
                        value,
                    }),
                    _ => None,
                }
            }
            Kind::PerfRecovered if event.module == "perf" => {
                let metric = arg("metric");
                let expected_args =
                    3 + usize::from(metric.is_some()) + usize::from(arg("object").is_some());
                match ["rule", "ruleKey", "reason"].map(arg) {
                    [Some(rule), Some(_), Some(reason)] if event.args.len() == expected_args => {
                        perf_recovery_reason(lang, reason).map(|reason| {
                            DefaultFallback::PerfRecovered {
                                // Without metadata the producer uses the internal key as `rule`.
                                rule_and_metric: metric.map(|metric| (rule, metric)),
                                reason,
                            }
                        })
                    }
                    _ => None,
                }
            }
            Kind::UpstreamDown | Kind::UpstreamUp
                if event.module == "webservice" && event.args.len() == 2 =>
            {
                arg("site")
                    .zip(arg("upstream"))
                    .map(|(site, _)| DefaultFallback::UpstreamHealth {
                        site,
                        available: event.kind == Kind::UpstreamUp,
                    })
            }
            _ => None,
        }
    } else {
        None
    };
    let mut title = fg_i18n::tr(lang, info.title_key);
    if title == info.title_key {
        title = match &fallback {
            Some(DefaultFallback::BackupDone { .. }) => fg_i18n::tr!(lang, "配置备份完成"),
            Some(DefaultFallback::BackupFailed { .. }) => fg_i18n::tr!(lang, "配置备份失败"),
            Some(DefaultFallback::DdnsFailed {
                record: Some(_), ..
            }) => fg_i18n::tr!(lang, "DDNS 记录同步失败"),
            Some(DefaultFallback::DdnsFailed { .. }) => fg_i18n::tr!(lang, "DDNS 同步失败"),
            Some(DefaultFallback::PerfAlert { .. }) => fg_i18n::tr!(lang, "性能告警"),
            Some(DefaultFallback::PerfRecovered { .. }) => fg_i18n::tr!(lang, "性能告警已结束"),
            Some(DefaultFallback::UpstreamHealth { available, .. }) => {
                if *available {
                    fg_i18n::tr!(lang, "站点上游恢复可用")
                } else {
                    fg_i18n::tr!(lang, "站点上游健康检查失败")
                }
            }
            None => info.name.to_owned(),
        };
    }
    if !settings.server_name.is_empty() {
        title = format!("[{}] {}", settings.server_name, title);
    }
    let mut body = fg_i18n::tr_args(lang, event.message_key, &event.args);
    if body == event.message_key {
        body = match fallback {
            Some(DefaultFallback::BackupDone { filename, target }) => fg_i18n::tr!(
                lang,
                "已创建配置备份 {filename}，目标为 {target}。",
                filename = filename,
                target = target,
            ),
            Some(DefaultFallback::BackupFailed { target, error }) => fg_i18n::tr!(
                lang,
                "无法创建配置备份，目标为 {target}。{error}",
                target = target,
                error = error,
            ),
            Some(DefaultFallback::DdnsFailed {
                task,
                task_key,
                record: Some(record),
                error,
            }) => fg_i18n::tr!(
                lang,
                "DDNS 任务 {task}（{taskKey}）的记录 {record} 同步失败。{error}",
                task = task,
                taskKey = task_key,
                record = record,
                error = error,
            ),
            Some(DefaultFallback::DdnsFailed {
                task,
                task_key,
                record: None,
                error,
            }) => fg_i18n::tr!(
                lang,
                "DDNS 任务 {task}（{taskKey}）同步失败。{error}",
                task = task,
                taskKey = task_key,
                error = error,
            ),
            Some(DefaultFallback::PerfAlert {
                rule,
                metric,
                op,
                threshold,
                value,
            }) => fg_i18n::tr!(
                lang,
                "性能规则 {rule} 已触发。条件为 {metric} {op} {threshold}，当前值为 {value}。",
                rule = rule,
                metric = metric,
                op = op,
                threshold = threshold,
                value = value,
            ),
            Some(DefaultFallback::PerfRecovered {
                rule_and_metric: Some((rule, metric)),
                reason,
            }) => fg_i18n::tr!(
                lang,
                "性能规则 {rule} 的告警已结束，指标为 {metric}。原因是{reason}。",
                rule = rule,
                metric = metric,
                reason = reason,
            ),
            Some(DefaultFallback::PerfRecovered {
                rule_and_metric: None,
                reason,
            }) => fg_i18n::tr!(lang, "性能告警已结束。原因是{reason}。", reason = reason),
            Some(DefaultFallback::UpstreamHealth { site, available }) => {
                if available {
                    fg_i18n::tr!(lang, "站点 {site} 的一个上游节点已恢复可用。", site = site,)
                } else {
                    fg_i18n::tr!(
                        lang,
                        "站点 {site} 的一个上游节点未通过健康检查。",
                        site = site,
                    )
                }
            }
            None if event.args.is_empty() => info.name.to_owned(),
            None => event
                .args
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
                .join("、"),
        };
    }
    let mut vars = BTreeMap::new();
    for (name, value) in &event.args {
        vars.insert((*name).to_owned(), value.clone());
    }
    for (name, value) in &event.fields {
        vars.entry((*name).to_owned())
            .or_insert_with(|| value.clone());
    }
    Message {
        title,
        body,
        kind: info.name.to_owned(),
        level: model::level_json::label(event.level).to_owned(),
        time: rfc3339(event.time),
        server: settings.server_name.clone(),
        vars,
    }
}

fn perf_recovery_reason(lang: &str, reason: &str) -> Option<String> {
    Some(match reason {
        "conditionCleared" => fg_i18n::tr!(lang, "触发条件已解除"),
        "insufficientRequests" => fg_i18n::tr!(lang, "请求量不足"),
        "ruleEdited" => fg_i18n::tr!(lang, "规则已修改"),
        "ruleDisabled" => fg_i18n::tr!(lang, "规则已停用"),
        "ruleDeleted" => fg_i18n::tr!(lang, "规则已删除"),
        _ => return None,
    })
}

/// A queued message renders with the stored title/body as-is.
fn backfill_message(message: &PendingMessage) -> Message {
    Message {
        title: message.title.clone(),
        body: message.body.clone(),
        kind: message.event.clone(),
        level: String::new(),
        time: rfc3339(message.enqueued_at),
        server: String::new(),
        vars: BTreeMap::new(),
    }
}

fn test_title(server_name: &str, lang: &str) -> String {
    let title = fg_i18n::tr!(lang, "通知测试");
    if server_name.is_empty() {
        title
    } else {
        format!("[{server_name}] {title}")
    }
}

/// UTC RFC 3339 for records and views.
pub fn rfc3339(time: SystemTime) -> String {
    time::OffsetDateTime::from(time)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

/// The notify module: owns the loaded config, the dispatcher and the
/// routes. The assembler creates it after the config store and event bus
/// exist, mounts [`Module::mount`] under the management router and hands
/// the module to the registry.
pub struct Module {
    events: EventBus,
    dispatcher: Arc<Dispatcher>,
    state: Arc<RoutesState>,
    endpoint_revision_key: [u8; 32],
}

impl Module {
    /// Loads `notify.json` (missing file → defaults), normalizes it,
    /// restores the pending queue from `<config>/notify/pending.json` and
    /// prepares the routes. Validation problems are logged and still
    /// listed by the management API (the UI can fix them).
    pub fn new(store: Arc<ConfigStore>, events: EventBus, deps: Deps) -> Result<Self> {
        let config = match store.load::<FileConfig>(CONFIG_NAME)? {
            Loaded::Found(config) => normalize(config),
            Loaded::Missing => FileConfig::default(),
        };
        for problem in validate(&config) {
            tracing::warn!(
                field = %problem.field,
                reason = %problem.reason,
                "notify.json has a problem; fix it in the management UI"
            );
        }
        Self::from_config(store, events, deps, config)
    }

    /// Prepares only an explicitly configured instance. Invalid settings
    /// are rejected before subscribing to events or starting deliveries.
    pub fn configured(
        store: Arc<ConfigStore>,
        events: EventBus,
        deps: Deps,
    ) -> Result<Option<Self>> {
        let Loaded::Found(config) = store.load::<FileConfig>(CONFIG_NAME)? else {
            return Ok(None);
        };
        let config = normalize(config);
        let problems = validate(&config);
        anyhow::ensure!(
            problems.is_empty(),
            "invalid notify.json ({} validation problems)",
            problems.len()
        );
        Self::from_config(store, events, deps, config).map(Some)
    }

    fn from_config(
        store: Arc<ConfigStore>,
        events: EventBus,
        deps: Deps,
        config: FileConfig,
    ) -> Result<Self> {
        let mut endpoint_revision_key = [0; 32];
        getrandom::fill(&mut endpoint_revision_key)
            .map_err(|_| anyhow::anyhow!("generate notification endpoint revision key"))?;
        let config = Arc::new(RwLock::new(config));
        let notify_dir = store.data_dir(model::FILE_NAME)?;
        let pending_path = notify_dir.join(model::limits::PENDING_FILE_NAME);
        let dispatcher = Dispatcher::new(Arc::clone(&config), pending_path, deps);
        let persist_store = Arc::clone(&store);
        let persist: PersistFn = Arc::new(move |current, candidate| {
            let raw = persist_store.load_raw(CONFIG_NAME)?;
            let disk: FileConfig = match raw.as_deref() {
                Some(bytes) => match serde_json::from_slice(bytes) {
                    Ok(disk) => disk,
                    Err(_) => return Ok(false),
                },
                None => FileConfig::default(),
            };
            if normalize(disk.clone()) != *current {
                return Ok(false);
            }
            let mut disk = disk;
            if candidate.channels != current.channels {
                // Narrow edits leave unrelated stored fields untouched,
                // including their original spelling and defaults.
                let limited_edit =
                    current.channels.len() == candidate.channels.len()
                        && current.channels.iter().zip(&candidate.channels).all(
                            |(before, after)| {
                                if before == after {
                                    return true;
                                }
                                let mut updated = before.clone();
                                updated.enable = after.enable;
                                updated.name.clone_from(&after.name);
                                updated.remark.clone_from(&after.remark);
                                updated.group.clone_from(&after.group);
                                updated.config.url.clone_from(&after.config.url);
                                updated.config.headers.clone_from(&after.config.headers);
                                updated.config.timeout_ms = after.config.timeout_ms;
                                &updated == after
                            },
                        );
                if limited_edit {
                    for (saved, (before, after)) in disk
                        .channels
                        .iter_mut()
                        .zip(current.channels.iter().zip(&candidate.channels))
                    {
                        if before.enable != after.enable {
                            saved.enable = after.enable;
                        }
                        if before.name != after.name {
                            saved.name.clone_from(&after.name);
                        }
                        if before.remark != after.remark {
                            saved.remark.clone_from(&after.remark);
                        }
                        if before.group != after.group {
                            saved.group.clone_from(&after.group);
                        }
                        if before.config.url != after.config.url {
                            saved.config.url.clone_from(&after.config.url);
                        }
                        if before.config.headers != after.config.headers {
                            saved.config.headers.clone_from(&after.config.headers);
                        }
                        if before.config.timeout_ms != after.config.timeout_ms {
                            saved.config.timeout_ms = after.config.timeout_ms;
                        }
                    }
                } else if let Some(appended) =
                    candidate.channels.strip_prefix(current.channels.as_slice())
                {
                    disk.channels.extend_from_slice(appended);
                } else if candidate.channels.len() == current.channels.len() {
                    // A pure permutation moves original stored channel values
                    // so sorting never canonicalizes delivery settings.
                    let mut stored: BTreeMap<_, _> = current
                        .channels
                        .iter()
                        .zip(std::mem::take(&mut disk.channels))
                        .map(|(before, saved)| (before.key.as_str(), (before, saved)))
                        .collect();
                    let reordered = candidate
                        .channels
                        .iter()
                        .map(|after| {
                            let (before, saved) = stored.remove(after.key.as_str())?;
                            (before == after).then_some(saved)
                        })
                        .collect::<Option<Vec<_>>>();
                    disk.channels = reordered.unwrap_or_else(|| candidate.channels.clone());
                } else {
                    disk.channels.clone_from(&candidate.channels);
                }
            }
            if candidate.rules != current.rules {
                let display_only = current.rules.len() == candidate.rules.len()
                    && current
                        .rules
                        .iter()
                        .zip(&candidate.rules)
                        .all(|(before, after)| {
                            if before == after {
                                return true;
                            }
                            let mut updated = before.clone();
                            updated.name.clone_from(&after.name);
                            updated.remark.clone_from(&after.remark);
                            updated == *after
                        });
                if display_only {
                    for (saved, (before, after)) in disk
                        .rules
                        .iter_mut()
                        .zip(current.rules.iter().zip(&candidate.rules))
                    {
                        if before.name != after.name {
                            saved.name.clone_from(&after.name);
                        }
                        if before.remark != after.remark {
                            saved.remark.clone_from(&after.remark);
                        }
                    }
                } else {
                    disk.rules.clone_from(&candidate.rules);
                }
            }
            if candidate.settings != current.settings {
                disk.settings.clone_from(&candidate.settings);
            }
            persist_store
                .save_if_unchanged(CONFIG_NAME, raw.as_deref(), &disk)
                .map(|saved| saved.is_some())
                .with_context(|| format!("save {CONFIG_NAME}.json"))
        });
        let on_change_dispatcher = Arc::clone(&dispatcher);
        let on_change: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            // Config changed: the next backfill pass re-checks channels and
            // retention.
            on_change_dispatcher.kick.notify_one();
        });
        let state = Arc::new(RoutesState {
            config: Arc::clone(&config),
            writer: Arc::new(Semaphore::new(1)),
            persist,
            on_change,
            dispatcher: Arc::clone(&dispatcher),
        });
        Ok(Self {
            events,
            dispatcher,
            state,
            endpoint_revision_key,
        })
    }

    /// Adds the management routes (`/api/notify/…`) to the assembler's
    /// router. Authentication is applied by the surrounding management
    /// router (permission domain `notify`).
    pub fn mount(&self, router: axum::Router) -> axum::Router {
        routes::mount(router, Arc::clone(&self.state))
    }

    /// Registers protected notification operations on the management API.
    pub fn mount_admin(&self, router: fg_admin::ApiRouter) -> fg_admin::ApiRouter {
        routes::mount_admin(router, Arc::clone(&self.state), self.endpoint_revision_key)
    }

    /// The live desired config snapshot (already normalized once loaded).
    pub fn config(&self) -> Arc<RwLock<FileConfig>> {
        Arc::clone(&self.state.config)
    }

    /// The dispatcher handle (history/pending reads and test sends from
    /// other tooling, tests).
    pub fn dispatcher(&self) -> Arc<Dispatcher> {
        Arc::clone(&self.dispatcher)
    }
}

impl fg_core::module::Module for Module {
    const ID: &'static str = "notify";

    /// Subscribes to the event bus and runs the backfill loop until the
    /// drain signal; the subscription is removed on the way out.
    async fn run(self, mut drain: watch::Receiver<bool>) -> Result<()> {
        let cancel = self.dispatcher.root.clone();
        let _cancel_on_exit = cancel.clone().drop_guard();
        if *drain.borrow() {
            return Ok(());
        }
        let subscription = self.dispatcher.subscribe(&self.events)?;
        let backfill = Arc::clone(&self.dispatcher).run_backfill(cancel.clone());
        tokio::pin!(backfill);
        tokio::select! {
            biased;
            _ = drain.wait_for(|&draining| draining) => {}
            () = &mut backfill => return Ok(()),
        }
        tracing::info!(module = "notify", "draining the notify module");
        cancel.cancel();
        drop(subscription);
        tokio::time::timeout(Duration::from_secs(2), async {
            backfill.await;
            let _idle = self
                .dispatcher
                .sends
                .acquire_many(limits::SEND_CONCURRENCY_MAX as u32)
                .await;
        })
        .await
        .context("notification drain deadline exceeded")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_message_translates_and_prefixes_server_name() {
        let settings = Settings {
            server_name: "home".into(),
            ..Settings::default()
        };
        let mut event = Event::new(Kind::DdnsChanged, "ddns");
        event.args = vec![("domain", "example.com".to_owned())];
        let message = build_message(&event, &settings, "", limits::DEFAULT_TEMPLATE);
        assert_eq!(message.title, "[home] ddns.changed");
        assert_eq!(message.body, "domain=example.com");
        assert_eq!(message.kind, "ddns.changed");
        assert_eq!(message.level, "info");
        assert_eq!(
            message.vars.get("domain").map(String::as_str),
            Some("example.com")
        );
        // Without a server name the title stays bare.
        let settings = Settings::default();
        let message = build_message(&event, &settings, "", limits::DEFAULT_TEMPLATE);
        assert_eq!(message.title, "ddns.changed");
    }

    #[test]
    fn backup_success_localizes_only_the_complete_default_event() {
        let settings = Settings {
            server_name: "srv".into(),
            ..Settings::default()
        };
        let mut event = Event::new(Kind::BackupDone, "backup");
        event.args = vec![
            ("filename", "fixture.zip".into()),
            ("target", "local".into()),
        ];

        let source = build_message(&event, &settings, fg_i18n::SOURCE, limits::DEFAULT_TEMPLATE);
        assert_eq!(source.title, "[srv] 配置备份完成");
        assert_eq!(source.body, "已创建配置备份 fixture.zip，目标为 local。");
        let english = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        if fg_i18n::BUILT.contains(&"en") {
            assert_eq!(english.title, "[srv] Configuration backup complete");
            assert_eq!(
                english.body,
                "Created configuration backup fixture.zip for local."
            );
        } else {
            assert_eq!(english.title, source.title);
            assert_eq!(english.body, source.body);
        }
        assert_eq!(english.vars["filename"], "fixture.zip");
        let template = "Custom {title} / {message} / {target}";
        let custom = build_message(&event, &settings, "en", template);
        assert_eq!(
            channels::render_values(template, &custom.resolver()),
            "Custom [srv] backup.done / filename=fixture.zip、target=local / local"
        );

        event.message_key = "Backup saved at {target}";
        let override_message = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        assert_eq!(override_message.title, "[srv] backup.done");
        assert_eq!(override_message.body, "Backup saved at local");

        event.message_key = Kind::BackupDone.info().description_key;
        event.args.pop();
        let incomplete = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        assert_eq!(incomplete.title, "[srv] backup.done");
        assert_eq!(incomplete.body, "filename=fixture.zip");
    }

    #[test]
    fn backup_failure_localizes_only_the_complete_default_event() {
        let settings = Settings::default();
        let mut event = Event::new(Kind::BackupFailed, "backup");
        event.args = vec![
            ("target", "local".into()),
            ("error", "Synthetic failure".into()),
        ];

        let source = build_message(&event, &settings, fg_i18n::SOURCE, limits::DEFAULT_TEMPLATE);
        assert_eq!(source.title, "配置备份失败");
        assert_eq!(
            source.body,
            "无法创建配置备份，目标为 local。Synthetic failure"
        );
        let english = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        if fg_i18n::BUILT.contains(&"en") {
            assert_eq!(english.title, "Configuration backup failed");
            assert_eq!(
                english.body,
                "Could not create the configuration backup for local. Synthetic failure"
            );
        } else {
            assert_eq!(english.title, source.title);
            assert_eq!(english.body, source.body);
        }
        assert_eq!(english.vars.len(), 2);
        assert_eq!(english.vars["error"], "Synthetic failure");

        let template = "Own message {message}";
        let custom = build_message(&event, &settings, "en", template);
        assert_eq!(custom.title, "backup.failed");
        assert_eq!(
            channels::render_values(template, &custom.resolver()),
            "Own message target=local、error=Synthetic failure"
        );

        event.message_key = "Backup at {target} failed";
        let custom = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        assert_eq!(custom.title, "backup.failed");
        assert_eq!(custom.body, "Backup at local failed");

        event.message_key = Kind::BackupFailed.info().description_key;
        event.args.pop();
        let incomplete = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        assert_eq!(incomplete.title, "backup.failed");
        assert_eq!(incomplete.body, "target=local");
    }

    #[test]
    fn ddns_round_failure_localizes_only_the_complete_default_event() {
        let settings = Settings::default();
        let mut event = Event::new(Kind::DdnsFailed, "ddns");
        event.args = vec![
            ("task", "Fixture DDNS".into()),
            ("taskKey", "fixture-key".into()),
            ("error", "DDNS synchronization failed".into()),
        ];
        event.fields.push(("value", "private-marker".into()));
        let source = build_message(&event, &settings, fg_i18n::SOURCE, limits::DEFAULT_TEMPLATE);
        assert_eq!(source.title, "DDNS 同步失败");
        assert_eq!(
            source.body,
            "DDNS 任务 Fixture DDNS（fixture-key）同步失败。DDNS synchronization failed"
        );
        let english = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        if fg_i18n::BUILT.contains(&"en") {
            assert_eq!(english.title, "DDNS synchronization failed");
            assert_eq!(
                english.body,
                "DDNS task Fixture DDNS (fixture-key) could not be synchronized. DDNS synchronization failed"
            );
        } else {
            assert_eq!(english.title, source.title);
            assert_eq!(english.body, source.body);
        }
        assert!(!english.body.contains("private-marker"));

        let template = "Own message {message}";
        let custom = build_message(&event, &settings, "en", template);
        assert_eq!(custom.title, "ddns.failed");
        assert_eq!(
            channels::render_values(template, &custom.resolver()),
            "Own message task=Fixture DDNS、taskKey=fixture-key、error=DDNS synchronization failed"
        );

        event.message_key = "Custom failure for {task}";
        let overridden = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        assert_eq!(overridden.title, "ddns.failed");
        assert_eq!(overridden.body, "Custom failure for Fixture DDNS");

        event.message_key = Kind::DdnsFailed.info().description_key;
        event.args.truncate(2);
        let incomplete = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        assert_eq!(incomplete.title, "ddns.failed");
        assert_eq!(incomplete.body, "task=Fixture DDNS、taskKey=fixture-key");
    }

    #[test]
    fn ddns_record_failure_localizes_only_the_complete_default_event() {
        let settings = Settings::default();
        let mut event = Event::new(Kind::DdnsFailed, "ddns");
        event.args = vec![
            ("task", "Fixture DDNS".into()),
            ("taskKey", "fixture-key".into()),
            ("record", "fixture.example.test".into()),
            ("error", "RateLimited".into()),
        ];
        event.fields.push(("value", "private-marker".into()));
        let source = build_message(&event, &settings, fg_i18n::SOURCE, limits::DEFAULT_TEMPLATE);
        assert_eq!(source.title, "DDNS 记录同步失败");
        assert_eq!(
            source.body,
            "DDNS 任务 Fixture DDNS（fixture-key）的记录 fixture.example.test 同步失败。RateLimited"
        );
        let english = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        if fg_i18n::BUILT.contains(&"en") {
            assert_eq!(english.title, "DDNS record synchronization failed");
            assert_eq!(
                english.body,
                "DDNS task Fixture DDNS (fixture-key) failed to synchronize record fixture.example.test. RateLimited"
            );
        } else {
            assert_eq!(english.title, source.title);
            assert_eq!(english.body, source.body);
        }
        assert!(!english.body.contains("private-marker"));

        let template = "Own message {message}";
        let custom = build_message(&event, &settings, "en", template);
        assert_eq!(custom.title, "ddns.failed");
        assert_eq!(
            channels::render_values(template, &custom.resolver()),
            "Own message task=Fixture DDNS、taskKey=fixture-key、record=fixture.example.test、error=RateLimited"
        );

        event.message_key = "Custom failure for {record}";
        let overridden = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        assert_eq!(overridden.title, "ddns.failed");
        assert_eq!(overridden.body, "Custom failure for fixture.example.test");

        event.message_key = Kind::DdnsFailed.info().description_key;
        event.args[2].1.clear();
        let incomplete = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        assert_eq!(incomplete.title, "ddns.failed");
        assert_eq!(
            incomplete.body,
            "task=Fixture DDNS、taskKey=fixture-key、record=、error=RateLimited"
        );
    }

    #[test]
    fn perf_alert_localizes_only_the_complete_default_event() {
        let settings = Settings::default();
        let mut event = Event::new(Kind::PerfAlert, "perf");
        event.args = vec![
            ("rule", "CPU limit".into()),
            ("metric", "hostCpu".into()),
            ("op", ">".into()),
            ("threshold", "80".into()),
            ("ruleKey", "internal-rule-key".into()),
            ("value", "91".into()),
        ];
        event.fields.push(("context", "private-field".into()));
        let source = build_message(&event, &settings, fg_i18n::SOURCE, limits::DEFAULT_TEMPLATE);
        assert_eq!(source.title, "性能告警");
        assert_eq!(
            source.body,
            "性能规则 CPU limit 已触发。条件为 hostCpu > 80，当前值为 91。"
        );

        event.args[0].1 = "Site traffic".into();
        event.args[1].1 = "siteQps".into();
        event.args.push(("object", "internal-object".into()));
        let english = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        if fg_i18n::BUILT.contains(&"en") {
            assert_eq!(english.title, "Performance alert");
            assert_eq!(
                english.body,
                "Performance rule Site traffic triggered. Condition: siteQps > 80. Current value: 91."
            );
        } else {
            assert_eq!(english.title, source.title);
            assert_eq!(
                english.body,
                "性能规则 Site traffic 已触发。条件为 siteQps > 80，当前值为 91。"
            );
        }
        for internal in ["internal-rule-key", "internal-object", "private-field"] {
            assert!(!english.body.contains(internal));
        }

        let template = "Own message {ruleKey} {object}";
        let custom = build_message(&event, &settings, "en", template);
        assert_eq!(custom.title, "perf.alert");
        assert_eq!(
            channels::render_values(template, &custom.resolver()),
            "Own message internal-rule-key internal-object"
        );

        event.message_key = "Rule {rule} triggered";
        let overridden = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        assert_eq!(overridden.title, "perf.alert");
        assert_eq!(overridden.body, "Rule Site traffic triggered");

        event.message_key = Kind::PerfAlert.info().description_key;
        event.args[6].0 = "threshold";
        let duplicate = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        assert_eq!(duplicate.title, "perf.alert");

        event
            .args
            .retain(|(name, _)| matches!(*name, "rule" | "ruleKey" | "value"));
        let legacy = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        assert_eq!(legacy.title, "perf.alert");
        assert_eq!(
            legacy.body,
            "rule=Site traffic、ruleKey=internal-rule-key、value=91"
        );
    }

    #[test]
    fn perf_recovery_localizes_each_production_reason_without_identifiers() {
        let settings = Settings::default();
        let mut event = Event::new(Kind::PerfRecovered, "perf");
        event.args = vec![
            ("rule", "Site traffic".into()),
            ("ruleKey", "private-rule-key".into()),
            ("reason", String::new()),
            ("metric", "siteQps".into()),
            ("object", "private-object".into()),
        ];
        event.fields.push(("context", "private-field".into()));
        for (reason, expected) in [
            ("conditionCleared", "触发条件已解除"),
            ("insufficientRequests", "请求量不足"),
            ("ruleEdited", "规则已修改"),
            ("ruleDisabled", "规则已停用"),
            ("ruleDeleted", "规则已删除"),
        ] {
            event.args[2].1 = reason.into();
            let source =
                build_message(&event, &settings, fg_i18n::SOURCE, limits::DEFAULT_TEMPLATE);
            assert_eq!(source.title, "性能告警已结束");
            assert_eq!(
                source.body,
                format!("性能规则 Site traffic 的告警已结束，指标为 siteQps。原因是{expected}。")
            );
        }

        let english = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        if fg_i18n::BUILT.contains(&"en") {
            assert_eq!(english.title, "Performance alert ended");
            assert_eq!(
                english.body,
                "The alert for performance rule Site traffic monitoring siteQps ended because the rule was deleted."
            );
        }

        event.args[0].1 = "private-rule-key".into();
        event.args.remove(3);
        let plain = build_message(&event, &settings, fg_i18n::SOURCE, limits::DEFAULT_TEMPLATE);
        assert_eq!(plain.title, "性能告警已结束");
        assert_eq!(plain.body, "性能告警已结束。原因是规则已删除。");
    }

    #[test]
    fn perf_recovery_preserves_custom_and_unknown_event_templates() {
        let settings = Settings::default();
        let mut event = Event::new(Kind::PerfRecovered, "perf");
        event.args = vec![
            ("rule", "CPU limit".into()),
            ("ruleKey", "private-rule-key".into()),
            ("reason", "ruleDisabled".into()),
            ("metric", "hostCpu".into()),
        ];
        let template = "Own message {ruleKey} {reason}";
        let custom = build_message(&event, &settings, "en", template);
        assert_eq!(custom.title, "perf.recovered");
        assert_eq!(
            channels::render_values(template, &custom.resolver()),
            "Own message private-rule-key ruleDisabled"
        );

        event.message_key = "Recovery for {rule}";
        let overridden = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        assert_eq!(overridden.title, "perf.recovered");
        assert_eq!(overridden.body, "Recovery for CPU limit");

        event.message_key = Kind::PerfRecovered.info().description_key;
        event.args[2].1 = "legacyReason".into();
        let legacy = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        assert_eq!(legacy.title, "perf.recovered");
        assert!(legacy.body.contains("reason=legacyReason"));

        event.args[2].1 = "ruleDisabled".into();
        event.args.push(("reason", "ruleDeleted".into()));
        let duplicate = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        assert_eq!(duplicate.title, "perf.recovered");
    }

    #[test]
    fn upstream_health_transitions_localize_without_backend_addresses() {
        let settings = Settings::default();
        for (kind, source_title, source_body, english_title, english_body) in [
            (
                Kind::UpstreamDown,
                "站点上游健康检查失败",
                "站点 app.test 的一个上游节点未通过健康检查。",
                "Site upstream health check failed",
                "An upstream for app.test failed its health check.",
            ),
            (
                Kind::UpstreamUp,
                "站点上游恢复可用",
                "站点 app.test 的一个上游节点已恢复可用。",
                "Site upstream available again",
                "An upstream for app.test is available again.",
            ),
        ] {
            let mut event = Event::new(kind, "webservice");
            event.args = vec![
                ("upstream", "private-backend.test:8443".into()),
                ("site", "app.test".into()),
            ];
            event.fields.push(("extra", "private-field".into()));
            let source =
                build_message(&event, &settings, fg_i18n::SOURCE, limits::DEFAULT_TEMPLATE);
            assert_eq!(source.title, source_title);
            assert_eq!(source.body, source_body);
            let english = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
            if fg_i18n::BUILT.contains(&"en") {
                assert_eq!(english.title, english_title);
                assert_eq!(english.body, english_body);
            } else {
                assert_eq!(english.title, source.title);
                assert_eq!(english.body, source.body);
            }
        }
    }

    #[test]
    fn upstream_health_preserves_custom_and_unrecognized_events() {
        let settings = Settings::default();
        let mut event = Event::new(Kind::UpstreamDown, "webservice");
        event.args = vec![
            ("site", "app.test".into()),
            ("upstream", "private-backend.test:8443".into()),
        ];
        let template = "Own message {site} {upstream}";
        let custom = build_message(&event, &settings, "en", template);
        assert_eq!(custom.title, "upstream.down");
        assert_eq!(
            channels::render_values(template, &custom.resolver()),
            "Own message app.test private-backend.test:8443"
        );

        event.message_key = "Custom health for {site}";
        let overridden = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        assert_eq!(overridden.title, "upstream.down");
        assert_eq!(overridden.body, "Custom health for app.test");

        event.message_key = Kind::UpstreamDown.info().description_key;
        event.module = "other";
        let other = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        assert_eq!(other.title, "upstream.down");

        event.module = "webservice";
        event.args[1].0 = "site";
        let duplicate = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        assert_eq!(duplicate.title, "upstream.down");

        event.args[1].0 = "upstream";
        event.args[0].1.clear();
        let incomplete = build_message(&event, &settings, "en", limits::DEFAULT_TEMPLATE);
        assert_eq!(incomplete.title, "upstream.down");
    }

    #[test]
    fn message_template_renders_rule_variables() {
        let settings = Settings {
            server_name: "srv".into(),
            ..Settings::default()
        };
        let mut event = Event::new(Kind::AuthFailed, "auth");
        event.args = vec![("sourceAddr", "10.0.0.9".to_owned())];
        let message = build_message(&event, &settings, "", limits::DEFAULT_TEMPLATE);
        let resolver = message.resolver();
        let rendered = channels::render_values(
            "{title} | {kind}/{level} from {sourceAddr} at {time}",
            &resolver,
        );
        assert!(
            rendered.starts_with("[srv] auth.failed | auth.failed/warn from 10.0.0.9"),
            "{rendered}"
        );
    }
}
