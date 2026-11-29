use std::sync::Arc;

use axum::{
    Json,
    http::{Method, StatusCode},
};
use fg_admin::{ApiJson, ApiRouter};
use fg_config::ConfigStore;
use fg_gateway::l4::portforward::{
    FileConfig, normalize,
    routes::{Failure, Group, group_rules},
};
use serde_json::json;
use tokio::sync::Semaphore;

const CONFIG: &str = "portforward";
const MAX_CONFIG_WORKERS: usize = 2;
// The data-plane loader rejects portforward.json above 1 MiB.
const MAX_CONFIG_BYTES: usize = 1024 * 1024;

struct PortforwardAdmin {
    store: Arc<ConfigStore>,
    workers: Arc<Semaphore>,
}

pub(super) fn mount(router: ApiRouter, store: Arc<ConfigStore>) -> ApiRouter {
    let admin = Arc::new(PortforwardAdmin {
        store,
        workers: Arc::new(Semaphore::new(MAX_CONFIG_WORKERS)),
    });
    let rules = admin.clone();
    let settings = admin.clone();
    router
        .route(
            Method::GET,
            "/api/portforward/rules",
            "List configured port forwards",
            move || rules.with_config(|_, _, config| Ok(normalize(config).rules)),
        )
        .route(
            Method::GET,
            "/api/portforward/settings",
            "Get port forwarding settings",
            move || settings.with_config(|_, _, config| Ok(normalize(config).settings)),
        )
        .route(
            Method::PUT,
            "/api/portforward/rules-group",
            "Change port forwarding rule groups",
            move |ApiJson(Group { keys, group }): ApiJson<Group>| {
                admin.with_config(move |store, raw, mut config| {
                    // Group labels are only collection metadata. Preserve every
                    // forwarding field and avoid reloading active listeners.
                    if !group_rules(&mut config, keys, group)? {
                        return Ok(json!({"ok": true}));
                    }
                    let size = serde_json::to_vec_pretty(&config)
                        .map(|bytes| bytes.len())
                        .map_err(|_| {
                            internal("could not serialize port forwarding configuration")
                        })?;
                    if size >= MAX_CONFIG_BYTES {
                        return Err(Failure::Api(
                            StatusCode::BAD_REQUEST,
                            "port forwarding configuration would exceed 1 MiB",
                        ));
                    }
                    if store
                        .save_if_unchanged(CONFIG, raw, &config)
                        .map_err(|_| internal("could not save port forwarding configuration"))?
                        .is_none()
                    {
                        return Err(Failure::Api(
                            StatusCode::CONFLICT,
                            "port forwarding configuration changed; read it and retry",
                        ));
                    }
                    Ok(json!({"ok": true}))
                })
            },
        )
}

impl PortforwardAdmin {
    async fn with_config<T: Send + 'static>(
        self: Arc<Self>,
        apply: impl FnOnce(&ConfigStore, Option<&[u8]>, FileConfig) -> Result<T, Failure>
        + Send
        + 'static,
    ) -> Result<Json<T>, Failure> {
        let permit = self.workers.clone().try_acquire_owned().map_err(|_| {
            Failure::Api(
                StatusCode::SERVICE_UNAVAILABLE,
                "port forwarding configuration is busy",
            )
        })?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let raw = self
                .store
                .load_raw(CONFIG)
                .map_err(|_| internal("could not read port forwarding configuration"))?;
            if raw
                .as_ref()
                .is_some_and(|bytes| bytes.len() > MAX_CONFIG_BYTES)
            {
                return Err(internal(
                    "saved port forwarding configuration exceeds 1 MiB",
                ));
            }
            let config = raw
                .as_deref()
                .map(serde_json::from_slice::<FileConfig>)
                .transpose()
                .map_err(|_| internal("invalid saved port forwarding configuration"))?
                .unwrap_or_default();
            apply(&self.store, raw.as_deref(), config).map(Json)
        })
        .await
        .map_err(|_| internal("port forwarding configuration operation failed"))?
    }
}

fn internal(message: &'static str) -> Failure {
    Failure::Api(StatusCode::INTERNAL_SERVER_ERROR, message)
}
