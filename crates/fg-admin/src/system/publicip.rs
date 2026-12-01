//! Public address lookup with in-memory caching: `GET` reads the last
//! result without any outbound request, `POST` refreshes it (admin
//! sessions only). Concurrent refreshes share one lookup; results within
//! ten seconds are served from the cache.

use std::{net::IpAddr, sync::Arc, time::Duration};

use axum::{Json, http::Method};
use schemars::JsonSchema;
use serde::Serialize;
use tokio::{
    sync::{Mutex, watch},
    time::Instant,
};

use crate::{ApiRouter, RouteModels};
use fg_core::check::BoxFut;

/// Repeated refreshes within this window return the cached result.
pub const MIN_INTERVAL: Duration = Duration::from_secs(10);
/// One refresh resolves both families within this budget.
const LOOKUP_BUDGET: Duration = Duration::from_secs(30);

/// One address family of the lookup.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Ipv4,
    Ipv6,
}

/// Performs one lookup for a family; tests replace this.
pub type Lookup = Arc<dyn Fn(Family) -> BoxFut<'static, Result<IpAddr, String>> + Send + Sync>;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PublicIpResult {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<IpAddr>,
    /// Failure reasons keyed by family ("ipv4" / "ipv6").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errors: Option<std::collections::BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<String>,
}

struct Inner {
    last: Option<(PublicIpResult, Instant)>,
    pending: Option<watch::Receiver<Option<PublicIpResult>>>,
}

pub struct PublicIpCache {
    lookup: Lookup,
    inner: Arc<Mutex<Inner>>,
}

impl PublicIpCache {
    pub fn new(lookup: Lookup) -> Self {
        Self {
            lookup,
            inner: Arc::new(Mutex::new(Inner {
                last: None,
                pending: None,
            })),
        }
    }

    /// The last result without any outbound request.
    pub async fn get(&self) -> PublicIpResult {
        self.inner
            .lock()
            .await
            .last
            .as_ref()
            .map(|(result, _)| result.clone())
            .unwrap_or_default()
    }

    /// Joins the current refresh or starts one independently of the initiating
    /// request, so client cancellation cannot cause duplicate lookups.
    pub async fn refresh(&self) -> PublicIpResult {
        let mut pending = {
            let mut inner = self.inner.lock().await;
            if let Some((result, checked)) = &inner.last
                && checked.elapsed() < MIN_INTERVAL
            {
                return result.clone();
            }
            if let Some(pending) = &inner.pending
                && pending.has_changed().is_ok()
            {
                pending.clone()
            } else {
                let (result, pending) = watch::channel(None);
                inner.pending = Some(pending.clone());
                let lookup = self.lookup.clone();
                let state = self.inner.clone();
                tokio::spawn(async move {
                    let lookup_family = |family| {
                        let lookup = &lookup;
                        async move {
                            tokio::time::timeout(LOOKUP_BUDGET, lookup(family))
                                .await
                                .unwrap_or_else(|_| Err("查询超时".to_owned()))
                        }
                    };
                    let (v4, v6) =
                        tokio::join!(lookup_family(Family::Ipv4), lookup_family(Family::Ipv6));
                    let snapshot = Self::combine(v4, v6);
                    let mut state = state.lock().await;
                    state.last = Some((snapshot.clone(), Instant::now()));
                    result.send_replace(Some(snapshot));
                    state.pending = None;
                });
                pending
            }
        };
        let _ = pending.wait_for(Option::is_some).await;
        pending.borrow().clone().unwrap_or_else(|| {
            Self::combine(Err("查询中断".to_owned()), Err("查询中断".to_owned()))
        })
    }

    fn combine(v4: Result<IpAddr, String>, v6: Result<IpAddr, String>) -> PublicIpResult {
        let mut result = PublicIpResult {
            ipv4: v4.clone().ok(),
            ipv6: v6.clone().ok(),
            errors: None,
            checked_at: Some(
                time::OffsetDateTime::now_utc()
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap_or_default(),
            ),
        };
        let failures: Vec<(String, String)> = [
            v4.err().map(|error| ("ipv4".to_owned(), error)),
            v6.err().map(|error| ("ipv6".to_owned(), error)),
        ]
        .into_iter()
        .flatten()
        .collect();
        if !failures.is_empty() {
            result.errors = Some(failures.into_iter().collect());
        }
        result
    }

    /// Wires `GET` (status:read) and `POST` (admin session) on the router.
    pub(super) fn mount(self, router: ApiRouter) -> ApiRouter {
        let cache = Arc::new(self);
        let read = cache.clone();
        let refresh = cache;
        router
            .modeled_route(
                Method::GET,
                "/api/system/public-ip",
                "Get the last public address result",
                RouteModels::default().response::<PublicIpResult>(),
                move || {
                    let cache = read.clone();
                    async move { Json(cache.get().await) }
                },
            )
            .modeled_route(
                Method::POST,
                "/api/system/public-ip",
                "Refresh the public address (contacts public services)",
                RouteModels::default().response::<PublicIpResult>(),
                move || {
                    let cache = refresh.clone();
                    async move { Json(cache.refresh().await) }
                },
            )
    }
}
