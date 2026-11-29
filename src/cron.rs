use std::sync::Arc;

use anyhow::Result;
use fg_admin::SettingsState;
use fg_config::ConfigStore;
use fg_cron::{Deps, Module, exec::http::execute};

/// Prepares cron only when its configuration exists and the module is enabled.
pub(crate) fn prepare(store: Arc<ConfigStore>, settings: &SettingsState) -> Result<Option<Module>> {
    let settings = settings.subscribe();
    if settings
        .borrow()
        .disabled_modules
        .iter()
        .any(|id| id == "cron")
    {
        return Ok(None);
    }
    Module::configured(
        store,
        Deps {
            settings: Some(settings.clone()),
            http: Some(Arc::new(move |request| {
                let restricted = settings.borrow().restrict_outbound;
                Box::pin(async move {
                    anyhow::ensure!(
                        !restricted,
                        "cron HTTP requires unrestricted outbound access"
                    );
                    execute(request).await
                })
            })),
            ..Deps::default()
        },
    )
}
