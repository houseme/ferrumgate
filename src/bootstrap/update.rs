use std::{future::Future, sync::Arc};

use anyhow::{Context, ensure};
use fg_admin::{
    ApiRouter, SettingsState,
    update::{
        DEFAULT_API_BASE, FetchFn, FetchRequest, FetchResponse, UpdateCache, UpdateChecker,
        UpdateCheckerConfig, UpdateSettingsSnapshot, UpgradeSupport, mount_cached_state,
        mount_manual_check, upgrade::mount_checksums_preflight_with_staging,
    },
};
use fg_config::ConfigStore;
use fg_core::settings::Settings;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{Request, body::Bytes, header};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use tokio::sync::watch;

pub(super) fn mount(
    router: ApiRouter,
    cache: UpdateCache,
    store: &ConfigStore,
    settings: &SettingsState,
    drain: watch::Receiver<bool>,
) -> (ApiRouter, impl Future<Output = ()> + use<>) {
    let current_version = env!("CARGO_PKG_VERSION");
    let (router, scheduler) = if fg_admin::demo::enabled() {
        (mount_cached_state(router, cache, current_version), None)
    } else {
        let auto_check = std::env::var_os("FERRUMGATE_AUTO_UPDATE_CHECK").is_some_and(|v| v == "1");
        // This transport is direct only. Never bypass a configured deployment proxy.
        let environment_proxy = ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
            .iter()
            .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()));
        let live = settings.subscribe();
        let mut config = UpdateCheckerConfig::new(
            store.dir().to_owned(),
            current_version,
            fetcher(live.clone(), environment_proxy),
            Arc::new(|| UpgradeSupport {
                supported: false,
                reason: None,
                executable: None,
                custom: option_env!("FERRUMGATE_CUSTOM_BUILD")
                    .is_some_and(|value| value == "1" || value.eq_ignore_ascii_case("true")),
            }),
        );
        let setting_events = live.clone();
        config.settings = Arc::new(move || {
            let current = live.borrow();
            UpdateSettingsSnapshot {
                disable_update_check: !auto_check || current.disable_update_check,
                restrict_outbound: outbound_restricted(&current, environment_proxy),
                ..UpdateSettingsSnapshot::default()
            }
        });
        let checker = UpdateChecker::with_cache(config, cache);
        (
            mount_manual_check(
                mount_checksums_preflight_with_staging(router, store.dir()),
                checker.clone(),
                drain.clone(),
            ),
            auto_check.then_some((checker, setting_events)),
        )
    };
    (router, async move {
        if let Some((checker, settings)) = scheduler {
            checker.run_scheduler(settings, drain).await;
        }
    })
}

fn outbound_restricted(settings: &Settings, environment_proxy: bool) -> bool {
    settings.restrict_outbound || !settings.update_proxy.trim().is_empty() || environment_proxy
}

fn fetcher(settings: watch::Receiver<Arc<Settings>>, environment_proxy: bool) -> FetchFn {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("default protocol versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_only()
        .enable_http1()
        .build();
    let client = Client::builder(TokioExecutor::new())
        .retry_canceled_requests(false)
        .build(connector);
    Arc::new(move |request: FetchRequest| {
        let mut settings = settings.clone();
        let client = client.clone();
        Box::pin(async move {
            ensure!(
                !request.restrict_outbound
                    && request.proxy.is_none()
                    && !outbound_restricted(&settings.borrow(), environment_proxy),
                "outbound update request blocked"
            );
            ensure!(
                matches!(
                    request.url.strip_prefix(DEFAULT_API_BASE),
                    Some(
                        "/releases?per_page=100"
                            | "/security-advisories?state=published&per_page=100"
                    )
                ),
                "unrecognized release source"
            );
            let request_head = Request::get(request.url.as_str())
                .header(header::USER_AGENT, "FerrumGate")
                .header(header::ACCEPT, "application/vnd.github+json")
                .body(Empty::<Bytes>::new())?;
            let fetch = async {
                let response = client
                    .request(request_head)
                    .await
                    .context("release source request")?;
                let status = response.status();
                let body = if status.is_success() {
                    Limited::new(response.into_body(), usize::try_from(request.max_bytes)?)
                        .collect()
                        .await
                        .map_err(|_| {
                            anyhow::anyhow!("invalid or oversized release source response")
                        })?
                        .to_bytes()
                        .to_vec()
                } else {
                    Vec::new()
                };
                Ok(FetchResponse {
                    status: status.as_u16(),
                    body,
                })
            };
            tokio::select! {
                biased;
                _ = settings.wait_for(|current| outbound_restricted(current, environment_proxy)) => {
                    anyhow::bail!("outbound update request blocked")
                }
                result = fetch => result,
            }
        })
    })
}
