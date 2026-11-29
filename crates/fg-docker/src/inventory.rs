//! Directory-mode Docker inventory backed by an explicitly configured local socket.

use std::{sync::Arc, time::Duration};

use anyhow::{Result, anyhow, ensure};
use axum::{
    Json,
    extract::Query,
    http::{Method, StatusCode},
};
use fg_admin::{ApiError, ApiRouter};
use fg_config::{ConfigStore, Loaded};
use serde::{Deserialize, Serialize};
use tokio::{sync::Semaphore, time::timeout};

use crate::{
    CONFIG_NAME,
    client::DockerClient,
    model::{ContainerFilter, ContainerSummary, DockerVersion, Settings, SystemInfo},
    redact::redact_container_summary,
    validate::validate_host,
};

const MAX_ACTIVE_READS: usize = 4;
const READ_DEADLINE: Duration = Duration::from_secs(3);
const MAX_INFO_BYTES: usize = 256 * 1024;
const MAX_CONTAINER_BYTES: usize = 4 * 1024 * 1024;

/// The request-driven Docker inventory does not run Docker workers.
#[derive(Clone)]
pub struct Inventory {
    client: DockerClient,
    reads: Arc<Semaphore>,
}

#[derive(Serialize)]
struct EngineInfo {
    info: SystemInfo,
    version: DockerVersion,
}

#[derive(Deserialize)]
struct ContainerQuery {
    #[serde(default)]
    status: ContainerFilter,
}

impl Inventory {
    /// Prepares read-only access when an enabled `docker.json` names a Unix socket.
    /// Startup does not connect to the Docker Engine.
    pub fn configured(store: &ConfigStore) -> Result<Option<Self>> {
        let Loaded::Found(settings) = store.load::<Settings>(CONFIG_NAME)? else {
            return Ok(None);
        };
        if !settings.enable {
            return Ok(None);
        }
        let host = settings.host.trim();
        ensure!(
            host.starts_with("unix://") && validate_host(host).is_ok(),
            "Docker inventory requires a valid absolute Unix socket in docker.json"
        );
        let client = DockerClient::from_host(host)
            .map_err(|_| anyhow!("Docker inventory cannot use Unix sockets on this platform"))?;
        Ok(Some(Self {
            client,
            reads: Arc::new(Semaphore::new(MAX_ACTIVE_READS)),
        }))
    }

    /// Registers only the engine summary and container collection under `docker:read`.
    pub fn mount_admin(&self, router: ApiRouter) -> ApiRouter {
        let info = self.clone();
        let containers = self.clone();
        router
            .route(
                Method::GET,
                "/api/docker/info",
                "Read local Docker Engine information",
                move || async move { info.info().await.map(Json) },
            )
            .route(
                Method::GET,
                "/api/docker/containers",
                "List local Docker containers with redacted metadata",
                move |Query(query): Query<ContainerQuery>| async move {
                    containers.containers(query.status).await.map(Json)
                },
            )
    }

    async fn info(&self) -> Result<EngineInfo, ApiError> {
        self.read(async {
            let mut info: SystemInfo = self.client.inventory_json("/info", MAX_INFO_BYTES).await?;
            let version = self
                .client
                .inventory_json("/version", MAX_INFO_BYTES)
                .await?;
            info.id.clear();
            info.name.clear();
            Ok(EngineInfo { info, version })
        })
        .await
    }

    async fn containers(&self, status: ContainerFilter) -> Result<Vec<ContainerSummary>, ApiError> {
        self.read(async {
            let mut entries: Vec<ContainerSummary> = self
                .client
                .inventory_json("/containers/json?all=1", MAX_CONTAINER_BYTES)
                .await?;
            entries.retain(|entry| entry.matches_filter(status));
            for entry in &mut entries {
                redact_container_summary(entry);
                entry.labels.clear();
                entry.is_self = false;
            }
            Ok(entries)
        })
        .await
    }

    async fn read<T>(
        &self,
        operation: impl Future<Output = Result<T, crate::client::DockerError>>,
    ) -> Result<T, ApiError> {
        let _permit = self.reads.try_acquire().map_err(|_| {
            ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "Docker inventory is busy")
        })?;
        timeout(READ_DEADLINE, operation)
            .await
            .map_err(|_| ApiError::new(StatusCode::GATEWAY_TIMEOUT, "Docker inventory timed out"))?
            .map_err(|_| ApiError::new(StatusCode::BAD_GATEWAY, "Docker inventory unavailable"))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_an_enabled_unix_socket_configuration_prepares_inventory() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        assert!(Inventory::configured(&store)?.is_none());

        store.save(CONFIG_NAME, &json!({ "enable": false }))?;
        assert!(Inventory::configured(&store)?.is_none());
        for host in ["tcp://127.0.0.1:2375", "unix://relative.sock", ""] {
            store.save(CONFIG_NAME, &json!({ "host": host }))?;
            assert!(Inventory::configured(&store).is_err());
        }

        let socket = directory.path().join("not-listening.sock");
        store.save(
            CONFIG_NAME,
            &json!({ "host": format!("unix://{}", socket.display()) }),
        )?;
        assert!(Inventory::configured(&store)?.is_some());
        Ok(())
    }
}
