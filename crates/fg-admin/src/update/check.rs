//! Periodic and on-demand update checker with single-flight deduplication,
//! 30-second manual throttle, request-lifecycle decoupling, response size caps,
//! and EventBus notification publishing.

use std::{
    future::Future,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use fg_core::events::{Event, EventBus, Kind};
use time::OffsetDateTime;
use tokio::sync::watch;

use super::{
    advisories::{
        DEFAULT_REPO_BASE, GhAdvisory, GhRelease, parse_advisories_for_repo,
        parse_releases_for_repo,
    },
    cache::{
        PendingNotification, UpdateCache, UpdateView, compute_view, load_cache, next_check,
        pending_notifications, save_cache,
    },
    programs::{PROGRAM_CHECK_TIMEOUT, ProgramChecker, check_programs},
    upgrade::support::UpgradeSupport,
};

/// Minimum gap between manual update checks (30 seconds).
pub const MANUAL_CHECK_MIN_GAP: Duration = Duration::from_secs(30);

/// Total timeout for a single update check (1 minute).
pub const CHECK_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum response body size for GitHub releases list (8 MiB).
pub const MAX_RELEASES_BODY: u64 = 8 << 20;

/// Maximum response body size for GitHub security advisories (4 MiB).
pub const MAX_ADVISORIES_BODY: u64 = 4 << 20;

/// Default GitHub REST API base URL for FerrumGate.
pub const DEFAULT_API_BASE: &str = "https://api.github.com/repos/houseme/ferrumgate";

/// Default package name matched against GitHub Security Advisories.
pub const DEFAULT_SELF_PACKAGE: &str = "ferrumgate";

/// Parameters passed to the injectable HTTP fetcher.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchRequest {
    pub url: String,
    pub max_bytes: u64,
    pub timeout: Duration,
    pub proxy: Option<String>,
    pub restrict_outbound: bool,
}

/// Response returned by the injectable HTTP fetcher.
#[derive(Clone, Debug)]
pub struct FetchResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Boxed future returned by [`FetchFn`].
pub type FetchFuture = Pin<Box<dyn Future<Output = Result<FetchResponse>> + Send>>;

/// Injectable anonymous HTTP GET fetcher.
pub type FetchFn = Arc<dyn Fn(FetchRequest) -> FetchFuture + Send + Sync>;

/// Live subset of global settings read by update checks and online upgrades.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdateSettingsSnapshot {
    pub disable_update_check: bool,
    pub update_proxy: String,
    pub restrict_outbound: bool,
}

impl UpdateSettingsSnapshot {
    fn auto_check_allowed(&self) -> bool {
        !self.disable_update_check && !self.restrict_outbound && self.update_proxy.trim().is_empty()
    }
}

/// Configuration and dependencies for [`UpdateChecker`].
pub struct UpdateCheckerConfig {
    pub config_dir: PathBuf,
    pub current_version: String,
    pub repo_base: String,
    pub api_base: String,
    pub self_package: String,
    pub settings: Arc<dyn Fn() -> UpdateSettingsSnapshot + Send + Sync>,
    pub self_upgrade: Arc<dyn Fn() -> UpgradeSupport + Send + Sync>,
    pub fetcher: FetchFn,
    pub events: Option<EventBus>,
    pub programs: Vec<ProgramChecker>,
    pub check_timeout: Duration,
    pub program_timeout: Duration,
    pub now_fn: Option<Arc<dyn Fn() -> OffsetDateTime + Send + Sync>>,
}

impl UpdateCheckerConfig {
    pub fn new(
        config_dir: PathBuf,
        current_version: impl Into<String>,
        fetcher: FetchFn,
        self_upgrade: Arc<dyn Fn() -> UpgradeSupport + Send + Sync>,
    ) -> Self {
        Self {
            config_dir,
            current_version: current_version.into(),
            repo_base: DEFAULT_REPO_BASE.to_owned(),
            api_base: DEFAULT_API_BASE.to_owned(),
            self_package: DEFAULT_SELF_PACKAGE.to_owned(),
            settings: Arc::new(UpdateSettingsSnapshot::default),
            self_upgrade,
            fetcher,
            events: None,
            programs: Vec::new(),
            check_timeout: CHECK_TIMEOUT,
            program_timeout: PROGRAM_CHECK_TIMEOUT,
            now_fn: None,
        }
    }
}

struct InFlight {
    rx: watch::Receiver<Option<UpdateView>>,
}

struct CacheState {
    data: UpdateCache,
    display: Option<Arc<UpdateView>>,
}

/// Coordinates periodic and manual update checks, caching, deduplication, and
/// notifications.
pub struct UpdateChecker {
    config: UpdateCheckerConfig,
    cache: Mutex<CacheState>,
    in_flight: tokio::sync::Mutex<Option<InFlight>>,
}

impl UpdateChecker {
    pub fn new(config: UpdateCheckerConfig) -> Arc<Self> {
        let cache = load_cache(&config.config_dir);
        Self::with_cache(config, cache)
    }

    /// Uses a cache loaded by the caller on a blocking worker.
    pub fn with_cache(config: UpdateCheckerConfig, cache: UpdateCache) -> Arc<Self> {
        Arc::new(Self {
            config,
            cache: Mutex::new(CacheState {
                data: cache,
                display: None,
            }),
            in_flight: tokio::sync::Mutex::new(None),
        })
    }

    fn now(&self) -> OffsetDateTime {
        match &self.config.now_fn {
            Some(f) => f(),
            None => OffsetDateTime::now_utc(),
        }
    }

    /// Returns the computed update view from cache without making any network
    /// calls. Used by `/api/system/update/state` and read-only callers of
    /// `/api/system/update`.
    pub fn view(&self) -> UpdateView {
        let cache = self.cached();
        let settings = (self.config.settings)();
        compute_view(
            &cache,
            &self.config.current_version,
            !settings.disable_update_check,
            (self.config.self_upgrade)(),
        )
    }

    /// Returns a snapshot of the persisted cache.
    pub fn cached(&self) -> UpdateCache {
        self.cache
            .lock()
            .expect("update cache lock poisoned")
            .data
            .clone()
    }

    pub(super) fn display_view(&self) -> Arc<UpdateView> {
        let auto_check = self.settings().auto_check_allowed();
        let mut cache = self.cache.lock().expect("update cache lock poisoned");
        if let Some(view) = &cache.display
            && view.auto_check == auto_check
        {
            return Arc::clone(view);
        }
        let view = Arc::new(super::state::cached_view(
            cache.data.clone(),
            &self.config.current_version,
            auto_check,
        ));
        cache.display = Some(Arc::clone(&view));
        view
    }

    pub(super) fn settings(&self) -> UpdateSettingsSnapshot {
        (self.config.settings)()
    }

    /// Triggers an update check (decoupled from the caller's request lifetime).
    ///
    /// When `manual` is `true`:
    /// - Concurrent calls join the same in-flight check rather than issuing
    ///   duplicate network requests.
    /// - Calls within [`MANUAL_CHECK_MIN_GAP`] (30s) of the last attempt
    ///   (whether it succeeded or failed) return the cached view immediately.
    pub async fn check_now(self: &Arc<Self>, manual: bool) -> UpdateView {
        let (_cancel_tx, cancel) = watch::channel(false);
        self.check_now_with_cancel(manual, cancel).await
    }

    pub(super) async fn check_now_with_cancel(
        self: &Arc<Self>,
        manual: bool,
        cancel: watch::Receiver<bool>,
    ) -> UpdateView {
        let mut rx = {
            let mut guard = self.in_flight.lock().await;
            if let Some(flight) = guard.as_ref() {
                flight.rx.clone()
            } else {
                if manual && self.within_manual_throttle() {
                    return self.view();
                }
                let (tx, rx) = watch::channel(None);
                *guard = Some(InFlight { rx: rx.clone() });
                let checker = Arc::clone(self);
                // Detach from caller future so dropping an HTTP request never
                // aborts or marks an in-progress update check as failed.
                tokio::spawn(async move {
                    let view = checker.execute_check(cancel).await;
                    {
                        let mut guard = checker.in_flight.lock().await;
                        *guard = None;
                    }
                    let _ = tx.send(Some(view));
                });
                rx
            }
        };

        loop {
            if let Some(view) = rx.borrow().clone() {
                return view;
            }
            if rx.changed().await.is_err() {
                return self.view();
            }
        }
    }

    /// Runs a single check directly with an explicit cancellation signal.
    ///
    /// If canceled before completion, the failure is NOT recorded in the cache
    /// and existing managed program records are preserved.
    pub async fn run_check_once(self: &Arc<Self>, cancel: watch::Receiver<bool>) -> UpdateView {
        self.execute_check(cancel).await
    }

    /// Schedules shared release checks according to [`next_check`] while the
    /// live outbound policy permits them. Stops when draining or when either
    /// watch closes.
    pub async fn run_scheduler<T: Send + Sync>(
        self: Arc<Self>,
        mut settings_changed: watch::Receiver<T>,
        mut drain: watch::Receiver<bool>,
    ) {
        loop {
            if *drain.borrow()
                || drain.has_changed().is_err()
                || settings_changed.has_changed().is_err()
            {
                return;
            }
            let allowed = self.settings().auto_check_allowed();
            let (delay, attempted_at) = {
                let cache = self.cache.lock().expect("update cache lock poisoned");
                (
                    next_check(&cache.data, self.now()),
                    (cache.data.checked_at, cache.data.failed_at),
                )
            };
            let timer = tokio::time::sleep(delay);
            tokio::pin!(timer);
            loop {
                tokio::select! {
                    biased;
                    result = drain.changed() => {
                        if result.is_err() || *drain.borrow() {
                            return;
                        }
                    }
                    result = settings_changed.changed() => {
                        if result.is_err() {
                            return;
                        }
                        if allowed != self.settings().auto_check_allowed() {
                            break;
                        }
                    }
                    _ = &mut timer, if allowed => {
                        let attempt_unchanged = {
                            let cache = self.cache.lock().expect("update cache lock poisoned");
                            (cache.data.checked_at, cache.data.failed_at) == attempted_at
                        };
                        if attempt_unchanged && self.settings().auto_check_allowed() {
                            // Join an active manual attempt. The throttle also
                            // covers a manual attempt finishing after the cache check.
                            let check_drain = drain.clone();
                            tokio::select! {
                                biased;
                                _ = drain.wait_for(|&draining| draining) => return,
                                _ = self.check_now_with_cancel(true, check_drain) => {}
                            }
                        }
                        break;
                    }
                }
            }
        }
    }

    fn within_manual_throttle(&self) -> bool {
        let now = self.now();
        let state = self.cache.lock().expect("update cache lock poisoned");
        let cache = &state.data;
        let last = match (cache.checked_at, cache.failed_at) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let Some(last) = last else {
            return false;
        };
        let elapsed = now - last;
        if elapsed.is_negative() {
            return false;
        }
        let elapsed_std = Duration::new(
            elapsed.whole_seconds() as u64,
            elapsed.subsec_nanoseconds() as u32,
        );
        elapsed_std < MANUAL_CHECK_MIN_GAP
    }

    async fn execute_check(&self, mut cancel: watch::Receiver<bool>) -> UpdateView {
        if *cancel.borrow() {
            return self.view();
        }
        let settings = (self.config.settings)();
        let proxy = (!settings.update_proxy.trim().is_empty())
            .then(|| settings.update_proxy.trim().to_owned());
        let restrict_outbound = settings.restrict_outbound;
        let api_base = self.config.api_base.trim_end_matches('/');
        let releases_url = format!("{api_base}/releases?per_page=100");
        let advisories_url = format!("{api_base}/security-advisories?state=published&per_page=100");

        let fetch_future = async {
            let releases_resp = (self.config.fetcher)(FetchRequest {
                url: releases_url,
                max_bytes: MAX_RELEASES_BODY,
                timeout: self.config.check_timeout,
                proxy: proxy.clone(),
                restrict_outbound,
            })
            .await
            .context("fetch releases")?;
            ensure!(
                releases_resp.status == 200,
                "releases endpoint returned HTTP {}",
                releases_resp.status
            );
            ensure!(
                releases_resp.body.len() as u64 <= MAX_RELEASES_BODY,
                "releases response exceeds {} bytes",
                MAX_RELEASES_BODY
            );
            let releases: Vec<GhRelease> =
                serde_json::from_slice(&releases_resp.body).context("parse releases JSON")?;

            let advisories_resp = (self.config.fetcher)(FetchRequest {
                url: advisories_url,
                max_bytes: MAX_ADVISORIES_BODY,
                timeout: self.config.check_timeout,
                proxy,
                restrict_outbound,
            })
            .await
            .context("fetch security advisories")?;
            ensure!(
                advisories_resp.status == 200,
                "security advisories endpoint returned HTTP {}",
                advisories_resp.status
            );
            ensure!(
                advisories_resp.body.len() as u64 <= MAX_ADVISORIES_BODY,
                "security advisories response exceeds {} bytes",
                MAX_ADVISORIES_BODY
            );
            let advisories: Vec<GhAdvisory> = serde_json::from_slice(&advisories_resp.body)
                .context("parse security advisories JSON")?;

            Ok::<_, anyhow::Error>((releases, advisories))
        };

        let fetched = tokio::select! {
            biased;
            () = super::programs::wait_for_cancel(&mut cancel) => {
                return self.view();
            }
            res = tokio::time::timeout(self.config.check_timeout, fetch_future) => res,
        };

        if *cancel.borrow() {
            return self.view();
        }

        let now = self.now();
        let (releases, advisories) = match fetched {
            Ok(Ok(data)) => data,
            Ok(Err(err)) => {
                self.record_failure(now, err.to_string()).await;
                return self.view();
            }
            Err(_) => {
                self.record_failure(now, "update check timed out".into())
                    .await;
                return self.view();
            }
        };

        let (latest, notes, security_releases) =
            parse_releases_for_repo(&releases, &self.config.repo_base);
        let parsed_advisories = parse_advisories_for_repo(
            &advisories,
            &self.config.self_package,
            &self.config.repo_base,
        );

        let existing_programs = self
            .cache
            .lock()
            .expect("update cache lock poisoned")
            .data
            .programs
            .clone();
        let updated_programs = if self.config.programs.is_empty() {
            existing_programs
        } else {
            check_programs(
                &self.config.programs,
                &existing_programs,
                &mut cancel,
                self.config.program_timeout,
                now,
            )
            .await
        };

        if *cancel.borrow() {
            return self.view();
        }

        let self_upgrade = (self.config.self_upgrade)();
        let auto_check = !self.settings().disable_update_check;

        let (view, pending, snapshot_to_save) = {
            let mut state = self.cache.lock().expect("update cache lock poisoned");
            state.display = None;
            let cache = &mut state.data;
            cache.checked_at = Some(now);
            cache.failed_at = None;
            cache.error = None;
            cache.latest = latest;
            cache.notes = notes;
            cache.security_releases = security_releases;
            cache.advisories = parsed_advisories;
            cache.programs = updated_programs;

            let view = compute_view(
                cache,
                &self.config.current_version,
                auto_check,
                self_upgrade,
            );
            let pending = pending_notifications(cache, &view);
            for item in &pending {
                cache.notified.insert(item.dedup_key(), now);
            }
            (view, pending, cache.clone())
        };

        self.persist(snapshot_to_save).await;

        if let Some(bus) = &self.config.events {
            publish_notifications(bus, &pending);
        }

        view
    }

    async fn record_failure(&self, now: OffsetDateTime, message: String) {
        let snapshot = {
            let mut state = self.cache.lock().expect("update cache lock poisoned");
            state.display = None;
            let cache = &mut state.data;
            cache.failed_at = Some(now);
            cache.error = Some(message);
            cache.clone()
        };
        self.persist(snapshot).await;
    }

    async fn persist(&self, snapshot: UpdateCache) {
        let dir = self.config.config_dir.clone();
        match tokio::task::spawn_blocking(move || save_cache(&dir, &snapshot)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::warn!(%error, "failed to save update cache"),
            Err(error) => tracing::warn!(%error, "failed to join update cache writer"),
        }
    }
}

fn publish_notifications(bus: &EventBus, pending: &[PendingNotification]) {
    for item in pending {
        match item {
            PendingNotification::Advisory(adv) => {
                let mut event = Event::new(Kind::SystemSecurity, "update");
                event.args.push(("ghsa", adv.ghsa_id.clone()));
                event.args.push(("summary", adv.summary.clone()));
                event.args.push(("url", adv.url.clone()));
                event.dedup = Some(item.dedup_key());
                bus.publish(event);
            }
            PendingNotification::SecurityRelease(rel) => {
                let mut event = Event::new(Kind::SystemSecurity, "update");
                event.args.push(("version", rel.tag.clone()));
                event.args.push(("url", rel.url.clone()));
                event.dedup = Some(item.dedup_key());
                bus.publish(event);
            }
            PendingNotification::NewVersion(rel) => {
                let mut event = Event::new(Kind::SystemUpdate, "update");
                event.args.push(("version", rel.tag.clone()));
                event.args.push(("url", rel.url.clone()));
                event.dedup = Some(item.dedup_key());
                bus.publish(event);
            }
        }
    }
}
