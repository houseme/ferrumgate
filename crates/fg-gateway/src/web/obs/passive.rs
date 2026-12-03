//! Anonymous site counters for the directory-mode proxy.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, atomic::Ordering},
    time::{Duration, SystemTime},
};

use anyhow::{Result, ensure};
use serde::Serialize;

use super::{
    ObsHub, SiteMeta, SiteObs,
    minute_ring::unix_minute,
    recorder::{DenyKind, status_class_index},
};
use crate::web::model::Listener;

/// The preallocated rings belong only to explicitly enabled sites.
const MAX_OBSERVED_SITES: usize = 64;

pub(crate) fn validate_listener(listener: &Listener) -> Result<()> {
    ensure!(
        !listener.key.trim().is_empty(),
        "site statistics require a listener key"
    );
    let mut keys = HashSet::new();
    for site in listener.sites.iter().filter(|site| site.enable) {
        ensure!(
            !site.key.trim().is_empty() && keys.insert(site.key.as_str()),
            "site statistics require nonempty, distinct site keys"
        );
        ensure!(
            keys.len() <= MAX_OBSERVED_SITES,
            "site statistics support at most {MAX_OBSERVED_SITES} enabled sites"
        );
    }
    Ok(())
}

pub(crate) fn prepare(listener: &Listener, previous: Option<&ObsHub>) -> Result<Arc<ObsHub>> {
    prepare_all(&[listener], previous)
}

pub(crate) fn prepare_all(
    listeners: &[&Listener],
    previous: Option<&ObsHub>,
) -> Result<Arc<ObsHub>> {
    validate_all(listeners)?;
    let hub = ObsHub::default();
    for listener in listeners {
        attach_listener(&hub, listener, previous);
    }
    Ok(Arc::new(hub))
}

pub(crate) fn validate_all(listeners: &[&Listener]) -> Result<()> {
    ensure!(
        listeners
            .iter()
            .flat_map(|listener| &listener.sites)
            .filter(|site| site.enable)
            .take(MAX_OBSERVED_SITES + 1)
            .count()
            <= MAX_OBSERVED_SITES,
        "site statistics support at most {MAX_OBSERVED_SITES} enabled sites across Web listeners"
    );
    for listener in listeners {
        validate_listener(listener)?;
    }
    Ok(())
}

fn attach_listener(hub: &ObsHub, listener: &Listener, previous: Option<&ObsHub>) {
    let target = format!("{}:{}", listener.listen_ip, listener.port);
    let live = hub.register_listener(&listener.key, &listener.name, &target, true);
    let mut sites = HashMap::new();
    let mut order = Vec::new();
    for site in listener.sites.iter().filter(|site| site.enable) {
        let mut meta = SiteMeta::from_site(site, false);
        // Backend and redirect URLs and local paths are irrelevant to this view.
        meta.target_label = None;
        let observed = previous
            .and_then(|hub| hub.site(&listener.key, &site.key))
            .filter(|obs| obs.listener_name == listener.name && obs.meta_snapshot() == meta)
            .unwrap_or_else(|| Arc::new(SiteObs::new(&listener.key, &listener.name, meta)));
        order.push(site.key.clone());
        sites.insert(site.key.clone(), observed);
    }
    *live.sites.write().unwrap_or_else(|err| err.into_inner()) = sites;
    *live
        .site_order
        .write()
        .unwrap_or_else(|err| err.into_inner()) = order;
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct Topology {
    /// Wall-clock time at the start of the counter collection.
    #[serde(skip_serializing_if = "Option::is_none")]
    sampled_at_unix_ms: Option<u64>,
    active_requests: u64,
    status_counts: StatusCounts,
    listeners: Vec<ListenerTopology>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ListenerTopology {
    key: String,
    active_requests: u64,
    status_counts: StatusCounts,
    sites: Vec<SiteTopology>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SiteTopology {
    key: String,
    site_type: String,
    active_requests: u32,
    requests: u64,
    status_counts: StatusCounts,
}

#[derive(Clone, Copy, Default, Serialize)]
struct StatusCounts {
    #[serde(rename = "2xx")]
    successful: u64,
    #[serde(rename = "3xx")]
    redirection: u64,
    #[serde(rename = "4xx")]
    client_error: u64,
    #[serde(rename = "5xx")]
    server_error: u64,
}

impl StatusCounts {
    fn sample(site: &SiteObs) -> Self {
        let [successful, redirection, client_error, server_error] = site
            .cum_by_class
            .each_ref()
            .map(|value| value.load(Ordering::Relaxed));
        Self {
            successful,
            redirection,
            client_error,
            server_error,
        }
    }

    fn accumulate(&mut self, counts: Self) {
        self.successful = self.successful.saturating_add(counts.successful);
        self.redirection = self.redirection.saturating_add(counts.redirection);
        self.client_error = self.client_error.saturating_add(counts.client_error);
        self.server_error = self.server_error.saturating_add(counts.server_error);
    }
}

/// Projects the bounded directory snapshot without endpoint addresses, domains,
/// paths, or visitor details. Each total sums the same samples as its rows.
pub(super) fn topology(hub: &ObsHub) -> impl Serialize {
    let sampled_at_unix_ms = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| elapsed.as_millis().try_into().ok());
    let order = hub
        .listener_order
        .read()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    let mut view = Topology {
        sampled_at_unix_ms,
        ..Topology::default()
    };
    for key in order {
        let Some(listener) = hub.listener(&key) else {
            continue;
        };
        let site_order = listener
            .site_order
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        let mut sites = Vec::with_capacity(site_order.len());
        let mut active_requests = 0;
        let mut status_counts = StatusCounts::default();
        for site_key in site_order {
            let Some(site) = listener.site(&site_key) else {
                continue;
            };
            let site_active = site.topo.active.load(Ordering::Relaxed);
            active_requests += u64::from(site_active);
            let site_status = StatusCounts::sample(&site);
            status_counts.accumulate(site_status);
            sites.push(SiteTopology {
                key: site_key,
                site_type: site
                    .meta
                    .read()
                    .unwrap_or_else(|err| err.into_inner())
                    .site_type
                    .clone(),
                active_requests: site_active,
                requests: site.topo.cum_requests.load(Ordering::Relaxed),
                status_counts: site_status,
            });
        }
        view.active_requests += active_requests;
        view.status_counts.accumulate(status_counts);
        view.listeners.push(ListenerTopology {
            key,
            active_requests,
            status_counts,
            sites,
        });
    }
    view
}

pub(crate) fn record(site: &SiteObs, status: u16, elapsed: Duration) -> i64 {
    let minute = unix_minute(SystemTime::now());
    site.topo.cum_requests.fetch_add(1, Ordering::Relaxed);
    if let Some(class) = status_class_index(status) {
        site.cum_by_class[class].fetch_add(1, Ordering::Relaxed);
    }
    if status == 444 || status >= 500 {
        site.topo.cum_errors.fetch_add(1, Ordering::Relaxed);
    }
    if status >= 200 {
        site.latency.observe_cumulative(elapsed);
    }
    site.minute_ring.record(
        minute,
        status,
        DenyKind::None,
        0,
        0,
        (status >= 200).then_some(elapsed),
        None,
        None,
    );
    minute
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::model::Site;

    #[test]
    fn statistics_reject_duplicate_and_excess_site_keys() {
        let mut listener = Listener {
            key: "edge".into(),
            sites: (0..MAX_OBSERVED_SITES)
                .map(|id| Site {
                    key: format!("site-{id}"),
                    ..Site::default()
                })
                .collect(),
            ..Listener::default()
        };
        assert!(validate_listener(&listener).is_ok());
        listener.sites.push(Site {
            key: "extra".into(),
            ..Site::default()
        });
        assert!(
            validate_listener(&listener)
                .unwrap_err()
                .to_string()
                .contains("at most")
        );
        listener.sites.pop();
        listener.sites[1].key = listener.sites[0].key.clone();
        assert!(validate_listener(&listener).is_err());
    }
}
