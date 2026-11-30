use std::sync::{Arc, Mutex};

use fg_gateway::{WebObservations, web::obs::performance::SitePerfSampler};
use fg_perf::{BackendSnapshot, SiteSnapshot, SiteStatsReader};

pub(super) fn site_reader(observations: WebObservations) -> SiteStatsReader {
    let sampler = Mutex::new(SitePerfSampler::default());
    Arc::new(move || {
        let mut sampler = sampler.lock().unwrap_or_else(|err| err.into_inner());
        observations
            .perf_sites(&mut sampler)
            .into_iter()
            .map(|site| SiteSnapshot {
                name: site.key,
                active: Some(site.active),
                qps: site.qps,
                err5xx: site.err5xx,
                latency_p95: site.latency_p95,
                window_requests: site.window_requests,
                window_span: site.window_span,
                backends: site
                    .backends
                    .into_iter()
                    .map(|backend| BackendSnapshot {
                        name: backend.name,
                        healthy: backend.healthy,
                        conns: backend.conns,
                    })
                    .collect(),
                backends_truncated: site.backends_truncated,
            })
            .collect()
    })
}
