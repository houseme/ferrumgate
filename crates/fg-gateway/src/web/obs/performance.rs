//! Rolling deltas from opt-in gateway counters. Only the background sampler
//! touches this state.

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Weak, atomic::Ordering},
    time::{Duration, Instant},
};

use crate::config::Routes;
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};

use super::{
    ObsHub, SiteObs,
    latency::{LATENCY_BUCKETS, quantile_from_counts},
    minute_ring::BackendPerfSnapshot,
    routes::pool_status,
};

const WINDOW: Duration = Duration::from_secs(60);
// The perf module samples every five seconds. Keep a baseline plus twelve samples.
const MAX_SAMPLES: usize = 13;
const KEY_ESCAPE: &AsciiSet = &CONTROLS.add(b'/').add(b'%');

#[derive(Default)]
pub struct SitePerfSampler {
    sites: HashMap<(String, String), SiteWindow>,
}

pub struct SiteWindowSnapshot {
    pub key: String,
    pub active: u64,
    pub qps: Option<f64>,
    pub err5xx: Option<f64>,
    pub latency_p95: Option<f64>,
    pub window_requests: u64,
    pub window_span: Duration,
    pub backends: Vec<BackendPerfSnapshot>,
    pub backends_truncated: bool,
}

struct SiteWindow {
    source: Weak<SiteObs>,
    samples: VecDeque<Counters>,
}

struct Counters {
    at: Instant,
    requests: u64,
    errors: u64,
    latency: [(u64, u64); LATENCY_BUCKETS],
}

impl SitePerfSampler {
    pub(crate) fn sample<'a>(
        &mut self,
        hub: Option<&ObsHub>,
        routes: impl Fn(&str) -> Option<&'a Routes>,
        now: Instant,
    ) -> Vec<SiteWindowSnapshot> {
        let Some(hub) = hub else {
            self.sites.clear();
            return Vec::new();
        };
        let mut previous = std::mem::take(&mut self.sites);
        let mut out = Vec::new();
        let listeners = hub.listeners.read().unwrap_or_else(|err| err.into_inner());
        let listener_order = hub
            .listener_order
            .read()
            .unwrap_or_else(|err| err.into_inner());
        for listener_key in listener_order.iter() {
            let Some(listener) = listeners.get(listener_key) else {
                continue;
            };
            let routes = routes(listener_key);
            let sites = listener.sites.read().unwrap_or_else(|err| err.into_inner());
            let site_order = listener
                .site_order
                .read()
                .unwrap_or_else(|err| err.into_inner());
            for site_key in site_order.iter() {
                let Some(site) = sites.get(site_key) else {
                    continue;
                };
                let key = (listener_key.clone(), site_key.clone());
                let source = Arc::downgrade(site);
                let mut window = previous
                    .remove(&key)
                    .filter(|window| window.source.ptr_eq(&source))
                    .unwrap_or_else(|| SiteWindow {
                        source,
                        samples: VecDeque::with_capacity(MAX_SAMPLES),
                    });
                let sample_key = if listener_order.len() > 1 {
                    format!(
                        "{}/{}",
                        utf8_percent_encode(listener_key, KEY_ESCAPE),
                        utf8_percent_encode(site_key, KEY_ESCAPE),
                    )
                } else {
                    site_key.clone()
                };
                let mut sample = window.observe(sample_key, site, now);
                if let Some(routes) = routes {
                    let (rows, truncated) = pool_status(routes, site, &site.meta_snapshot());
                    sample.backends_truncated = truncated;
                    sample.backends = rows
                        .into_iter()
                        .map(|row| {
                            let domain = row.domain_index;
                            let backend = row.backend_index;
                            let name = match row.location_index {
                                Some(location) => format!("d{domain}:l{location}:b{backend}"),
                                None => format!("d{domain}:b{backend}"),
                            };
                            BackendPerfSnapshot {
                                name,
                                healthy: row.health.healthy,
                                conns: u64::from(row.health.conns),
                            }
                        })
                        .collect();
                }
                out.push(sample);
                self.sites.insert(key, window);
            }
        }
        out
    }
}

impl SiteWindow {
    fn observe(&mut self, key: String, site: &SiteObs, now: Instant) -> SiteWindowSnapshot {
        let current = Counters {
            at: now,
            requests: site.topo.cum_requests.load(Ordering::Relaxed),
            errors: site.cum_by_class[3].load(Ordering::Relaxed),
            latency: site.latency.cumulative_counts(),
        };
        if self
            .samples
            .back()
            .is_some_and(|prev| current.requests < prev.requests || current.errors < prev.errors)
        {
            self.samples.clear();
        }
        while self.samples.front().is_some_and(|sample| {
            self.samples.len() >= MAX_SAMPLES || now.duration_since(sample.at) > WINDOW
        }) {
            self.samples.pop_front();
        }
        let mut view = SiteWindowSnapshot {
            key,
            active: u64::from(site.topo.active.load(Ordering::Relaxed)),
            qps: None,
            err5xx: None,
            latency_p95: None,
            window_requests: 0,
            window_span: Duration::ZERO,
            backends: Vec::new(),
            backends_truncated: false,
        };
        if let Some(oldest) = self.samples.front() {
            let span = now.duration_since(oldest.at);
            if !span.is_zero() {
                let requests = current.requests - oldest.requests;
                let errors = (current.errors - oldest.errors).min(requests);
                let counts = std::array::from_fn(|idx| {
                    let (count, total) = current.latency[idx];
                    let (prev_count, prev_total) = oldest.latency[idx];
                    (
                        count.saturating_sub(prev_count),
                        total.saturating_sub(prev_total),
                    )
                });
                view.qps = Some(requests as f64 / span.as_secs_f64());
                view.err5xx = (requests != 0).then_some(errors as f64 / requests as f64 * 100.0);
                view.latency_p95 = quantile_from_counts(&counts, 0.95)
                    .map(|duration| duration.as_secs_f64() * 1000.0);
                view.window_requests = requests;
                view.window_span = span;
            }
        }
        self.samples.push_back(current);
        view
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::{
        model::{Listener, Site},
        obs::passive,
    };

    #[test]
    fn samples_window_reset_and_site_replacement() -> anyhow::Result<()> {
        let listener = Listener {
            key: "edge".to_owned(),
            sites: vec![Site {
                key: "test".to_owned(),
                ..Site::default()
            }],
            ..Listener::default()
        };
        let hub = passive::prepare(&listener, None)?;
        let site = hub.site("edge", "test").unwrap();
        let now = Instant::now();
        let mut sampler = SitePerfSampler::default();
        let baseline = sampler.sample(Some(&hub), |_| None, now);
        assert_eq!(baseline[0].qps, None);
        assert_eq!(baseline[0].active, 0);

        site.topo.inc_active();
        site.topo.cum_requests.store(20, Ordering::Relaxed);
        site.cum_by_class[3].store(2, Ordering::Relaxed);
        site.latency.observe_cumulative(Duration::from_millis(10));
        let window = sampler.sample(Some(&hub), |_| None, now + Duration::from_secs(5));
        assert_eq!(window[0].active, 1);
        assert_eq!(window[0].qps, Some(4.0));
        assert_eq!(window[0].err5xx, Some(10.0));
        assert_eq!(window[0].latency_p95, Some(10.0));
        assert_eq!(window[0].window_requests, 20);

        let late = sampler.sample(Some(&hub), |_| None, now + Duration::from_secs(66));
        assert_eq!(late[0].qps, None);
        assert_eq!(late[0].latency_p95, None);
        site.reset();
        let reset = sampler.sample(Some(&hub), |_| None, now + Duration::from_secs(71));
        assert_eq!(reset[0].qps, None);
        assert_eq!(reset[0].active, 1);
        site.topo.dec_active();

        let reloaded = passive::prepare(&listener, None)?;
        let replaced = sampler.sample(Some(&reloaded), |_| None, now + Duration::from_secs(76));
        assert_eq!(replaced[0].window_span, Duration::ZERO);
        assert_eq!(replaced[0].active, 0);
        assert!(sampler.sample(None, |_| None, now).is_empty());
        assert!(sampler.sites.is_empty());
        Ok(())
    }
}
