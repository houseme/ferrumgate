//! Anonymous site counters for the directory-mode proxy.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{Duration, SystemTime},
};

use anyhow::{Result, ensure};

use super::{ObsHub, SiteMeta, SiteObs, minute_ring::unix_minute, recorder::DenyKind};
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
    validate_listener(listener)?;
    let hub = ObsHub::default();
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
    Ok(Arc::new(hub))
}

pub(crate) fn record(site: &SiteObs, status: u16, elapsed: Duration) {
    site.minute_ring.record(
        unix_minute(SystemTime::now()),
        status,
        DenyKind::None,
        0,
        0,
        (status >= 200).then_some(elapsed),
        None,
        None,
    );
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
