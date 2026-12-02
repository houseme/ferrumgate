use std::sync::Arc;

use anyhow::{Result, ensure};
use axum::{
    Json,
    extract::{Path, Query, rejection::QueryRejection},
    http::{Method, StatusCode},
    response::IntoResponse as _,
};
use fg_admin::{ApiError, ApiRouter, RouteModels, SettingsState};
use fg_cloudflared::{CloudflaredInventory, ManagedConnector};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{Request, body::Bytes, header};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::{Semaphore, watch};

pub(super) struct Module {
    inventory: CloudflaredInventory,
    managed: Option<Arc<ManagedConnector>>,
    outbound: watch::Receiver<Arc<fg_core::settings::Settings>>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct IngressSummaryQuery {
    /// Compare the expected version with the currently observed remote configuration.
    expected_version: Option<u64>,
}

impl Module {
    pub(super) fn mount(&self, router: ApiRouter) -> ApiRouter {
        mount(
            router,
            &self.inventory,
            self.managed.clone(),
            Some(self.outbound.clone()),
        )
    }

    pub(super) async fn run(self, drain: watch::Receiver<bool>) -> Result<()> {
        if let Some(connector) = self.managed {
            connector.run(self.outbound, drain).await?;
        }
        Ok(())
    }
}

pub(super) fn prepare(
    store: &ConfigStore,
    settings: &SettingsState,
    demo: bool,
) -> Result<Option<Module>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|id| id == fg_cloudflared::MODULE_ID)
    {
        return Ok(None);
    }
    Ok(
        CloudflaredInventory::prepare(store)?.map(|(inventory, managed)| Module {
            inventory,
            managed: managed.map(Arc::new),
            outbound: settings.subscribe(),
        }),
    )
}

pub(super) fn mount(
    router: ApiRouter,
    inventory: &CloudflaredInventory,
    managed: Option<Arc<ManagedConnector>>,
    policy: Option<watch::Receiver<Arc<fg_core::settings::Settings>>>,
) -> ApiRouter {
    let inventory = Arc::new(inventory.clone());
    let ingress_connector = managed.clone();
    let fetch = managed.as_ref().map(|_| ingress_fetcher());
    let inflight = Arc::new(Semaphore::new(4));
    router
        .route(
            Method::GET,
            "/api/cloudflared/tunnels",
            "List configured Cloudflare Tunnel metadata",
            move || async move { Json(&inventory.tunnels).into_response() },
        )
        .route(
            Method::GET,
            "/api/cloudflared/status",
            "Get Cloudflare Tunnel inventory status",
            move || async move {
                let mut status = json!({
                    "configured": true,
                    "readOnly": true,
                    "runtimeActive": false,
                });
                if let Some(connector) = managed {
                    let state = connector.status();
                    status["runtimeActive"] = json!(state.process.running);
                    status["connector"] = json!(state);
                }
                Json(status)
            },
        )
        .modeled_route(
            Method::GET,
            "/api/cloudflared/tunnels/{key}/ingress-summary",
            "Get Cloudflare Tunnel ingress metadata",
            RouteModels::default().query::<IngressSummaryQuery>(),
            move |Path(key): Path<String>, query: Result<Query<IngressSummaryQuery>, QueryRejection>| async move {
                let Query(query) = query.map_err(|_| {
                    ApiError::new(StatusCode::BAD_REQUEST, "invalid Cloudflare ingress query")
                })?;
                let (Some(connector), Some(fetch), Some(mut policy)) = (ingress_connector, fetch, policy) else {
                    return Err(ingress_unavailable());
                };
                if !connector.has_ingress(&key) {
                    return Err(ingress_unavailable());
                }
                let _permit = inflight.try_acquire().map_err(|_| {
                    ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "Cloudflare ingress query is busy")
                })?;
                let blocked = || ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "Cloudflare ingress outbound request is restricted");
                tokio::select! {
                    biased;
                    () = async { let _ = policy.wait_for(|settings| settings.restrict_outbound).await; } => Err(blocked()),
                    result = connector.ingress_summary(&key, fetch) => match result {
                        Ok(Some(summary)) if query.expected_version.is_some_and(|expected| !summary.matches_expected_version(expected)) =>
                            Err(ApiError::new(StatusCode::CONFLICT, "Cloudflare ingress version changed or could not be verified")),
                        Ok(Some(summary)) => Ok(Json(summary)),
                        Ok(None) => Err(ingress_unavailable()),
                        Err(_) => Err(ApiError::new(StatusCode::BAD_GATEWAY, "Cloudflare ingress query failed")),
                    },
                }
            },
        )
}

fn ingress_unavailable() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "Cloudflare ingress metadata is not configured",
    )
}

fn ingress_fetcher() -> fg_cloudflared::FetchFn {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("default protocol versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let client = Client::builder(TokioExecutor::new())
        .retry_canceled_requests(false)
        .build(
            HttpsConnectorBuilder::new()
                .with_tls_config(tls)
                .https_only()
                .enable_http1()
                .build(),
        );
    Arc::new(move |request| {
        let client = client.clone();
        Box::pin(async move {
            ensure!(
                request.method == "GET"
                    && request.body.is_none()
                    && request.url.origin().ascii_serialization() == "https://api.cloudflare.com",
                "invalid Cloudflare ingress query",
            );
            let message = Request::get(request.url.as_str())
                .header(header::AUTHORIZATION, request.auth)
                .header(header::ACCEPT, "application/json")
                .header(header::USER_AGENT, "FerrumGate")
                .body(Empty::<Bytes>::new())?;
            let response = client.request(message).await?;
            let status = response.status();
            let body = if status.is_success() {
                Limited::new(
                    response.into_body(),
                    fg_cloudflared::model::limits::CF_RESPONSE_MAX_BYTES as usize,
                )
                .collect()
                .await
                .map_err(|_| anyhow::anyhow!("invalid or oversized Cloudflare response"))?
                .to_bytes()
                .to_vec()
            } else {
                Vec::new()
            };
            Ok(fg_cloudflared::cf_api::FetchResponse {
                status: status.as_u16(),
                body,
            })
        })
    })
}
