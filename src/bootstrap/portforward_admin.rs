use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, rejection::PathRejection},
    http::{HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
};
use fg_admin::{ApiJson, ApiRouter};
use fg_config::ConfigStore;
use fg_gateway::l4::portforward::{
    FileConfig, Rule, Settings, normalize,
    routes::{self, BatchEnable, Change, Enable, Failure, Group, Keys},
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
            move || rules.with_config(|_, _, config| Ok(Json(normalize(config).rules))),
        )
        .route(
            Method::GET,
            "/api/portforward/settings",
            "Get port forwarding settings",
            move || settings.with_config(|_, _, config| Ok(Json(normalize(config).settings))),
        )
        .route(
            Method::POST,
            "/api/portforward/rules",
            "Create port forwarding rule",
            {
                let admin = admin.clone();
                move |ApiJson(rule): ApiJson<Rule>| {
                    admin.change(true, move |config| routes::create_rule(config, rule))
                }
            },
        )
        .route(
            Method::POST,
            "/api/portforward/rules/{key}/copy",
            "Copy port forwarding rule",
            {
                let admin = admin.clone();
                move |key: Result<Path<String>, PathRejection>, ApiJson(rule): ApiJson<Rule>| {
                    admin.change(true, move |config| {
                        routes::copy_rule(config, item_key(key)?, rule)
                    })
                }
            },
        )
        .route(
            Method::PUT,
            "/api/portforward/rules/{key}",
            "Replace port forwarding rule",
            {
                let admin = admin.clone();
                move |key: Result<Path<String>, PathRejection>, ApiJson(rule): ApiJson<Rule>| {
                    admin.change(true, move |config| {
                        routes::replace_rule(config, item_key(key)?, rule)
                    })
                }
            },
        )
        .route(
            Method::DELETE,
            "/api/portforward/rules/{key}",
            "Delete port forwarding rule",
            {
                let admin = admin.clone();
                move |key: Result<Path<String>, PathRejection>| {
                    admin.change(true, move |config| {
                        routes::delete_rule(config, item_key(key)?)
                    })
                }
            },
        )
        .route(
            Method::PUT,
            "/api/portforward/rules/{key}/enable",
            "Enable or disable port forwarding rule",
            {
                let admin = admin.clone();
                move |key: Result<Path<String>, PathRejection>,
                      ApiJson(Enable { enable }): ApiJson<Enable>| {
                    admin.change(true, move |config| {
                        routes::enable_rule(config, item_key(key)?, enable)
                    })
                }
            },
        )
        .route(
            Method::PUT,
            "/api/portforward/rules-order",
            "Order port forwarding rules",
            {
                let admin = admin.clone();
                move |ApiJson(Keys { keys }): ApiJson<Keys>| {
                    admin.change(false, move |config| routes::order_rules(config, keys))
                }
            },
        )
        .route(
            Method::PUT,
            "/api/portforward/rules-enable",
            "Enable or disable port forwarding rules",
            {
                let admin = admin.clone();
                move |ApiJson(BatchEnable { keys, enable }): ApiJson<BatchEnable>| {
                    admin.change(true, move |config| {
                        routes::enable_rules(config, keys, enable)
                    })
                }
            },
        )
        .route(
            Method::PUT,
            "/api/portforward/rules-group",
            "Change port forwarding rule groups",
            {
                let admin = admin.clone();
                move |ApiJson(Group { keys, group }): ApiJson<Group>| {
                    admin.change(false, move |config| {
                        let changed = routes::group_rules(config, keys, group)?;
                        Ok((Json(json!({"ok": true})), changed))
                    })
                }
            },
        )
        .route(
            Method::POST,
            "/api/portforward/rules-delete",
            "Delete port forwarding rules",
            {
                let admin = admin.clone();
                move |ApiJson(Keys { keys }): ApiJson<Keys>| {
                    admin.change(true, move |config| routes::delete_rules(config, keys))
                }
            },
        )
        .route(
            Method::PUT,
            "/api/portforward/settings",
            "Replace port forwarding settings",
            move |ApiJson(settings): ApiJson<Settings>| {
                admin.change(true, move |config| {
                    routes::replace_settings(config, settings)
                })
            },
        )
}

impl PortforwardAdmin {
    async fn change<T: IntoResponse + Send + 'static>(
        self: Arc<Self>,
        restart: bool,
        apply: impl FnOnce(&mut FileConfig) -> Change<T> + Send + 'static,
    ) -> Result<Response, Failure> {
        let (value, changed) = self
            .with_config(move |store, raw, mut config| {
                let (value, changed) = apply(&mut config)?;
                if !changed {
                    return Ok((value, false));
                }
                let size = serde_json::to_vec_pretty(&config)
                    .map(|bytes| bytes.len())
                    .map_err(|_| internal("could not serialize port forwarding configuration"))?;
                if size >= MAX_CONFIG_BYTES {
                    return Err(Failure::Api(
                        StatusCode::BAD_REQUEST,
                        "port forwarding configuration would exceed 1 MiB",
                    ));
                }
                if restart {
                    routes::check_candidate(&config)?;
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
                Ok((value, true))
            })
            .await?;
        let mut response = value.into_response();
        if changed && restart {
            response.headers_mut().insert(
                "x-ferrumgate-activation",
                HeaderValue::from_static("restart"),
            );
        }
        Ok(response)
    }

    async fn with_config<T: Send + 'static>(
        self: Arc<Self>,
        apply: impl FnOnce(&ConfigStore, Option<&[u8]>, FileConfig) -> Result<T, Failure>
        + Send
        + 'static,
    ) -> Result<T, Failure> {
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
            apply(&self.store, raw.as_deref(), config)
        })
        .await
        .map_err(|_| internal("port forwarding configuration operation failed"))?
    }
}

fn item_key(path: Result<Path<String>, PathRejection>) -> Result<String, Failure> {
    path.map(|Path(key)| key)
        .map_err(|_| Failure::Api(StatusCode::BAD_REQUEST, "invalid item key"))
}

fn internal(message: &'static str) -> Failure {
    Failure::Api(StatusCode::INTERNAL_SERVER_ERROR, message)
}
