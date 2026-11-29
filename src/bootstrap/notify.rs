use std::sync::Arc;

use anyhow::Result;
use fg_admin::SettingsState;
use fg_config::ConfigStore;
use fg_core::events::EventBus;
use fg_notify::{Deps, Module};

/// Loads notifications only when notify.json is present and enabled.
pub(super) fn prepare(
    store: Arc<ConfigStore>,
    events: EventBus,
    settings: &SettingsState,
) -> Result<Option<Module>> {
    let settings = settings.subscribe();
    if settings
        .borrow()
        .disabled_modules
        .iter()
        .any(|id| id == "notify")
    {
        return Ok(None);
    }

    let proxy = settings.clone();
    let language = settings.clone();
    Module::configured(
        store,
        events,
        Deps {
            update_proxy: Some(Arc::new(move || {
                let settings = proxy.borrow();
                (!settings.update_proxy.is_empty()).then(|| settings.update_proxy.clone())
            })),
            server_language: Some(Arc::new(move || {
                let settings = language.borrow();
                fg_i18n::lang::server_language(&settings.language, &settings.ui_language, |name| {
                    std::env::var(name).ok()
                })
                .to_owned()
            })),
            restrict_outbound: Some(Arc::new(move || {
                fg_admin::demo::enabled() || settings.borrow().restrict_outbound
            })),
        },
    )
}
