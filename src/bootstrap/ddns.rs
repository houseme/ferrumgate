use std::sync::Arc;

use anyhow::Result;
use fg_admin::SettingsState;
use fg_config::ConfigStore;
use fg_core::events::EventBus;
use fg_ddns::{Deps, Module, StunLookup};

/// Prepares DDNS when the operator has supplied a configuration file.
pub(super) fn prepare(
    store: Arc<ConfigStore>,
    events: EventBus,
    settings: &SettingsState,
    stun: Option<StunLookup>,
) -> Result<Option<Module>> {
    let settings = settings.subscribe();
    if settings
        .borrow()
        .disabled_modules
        .iter()
        .any(|id| id == "ddns")
    {
        return Ok(None);
    }
    Module::configured(
        store,
        Deps {
            events: Some(events),
            stun,
            outbound_blocked: Some(Arc::new(move || {
                let mut settings = settings.clone();
                Box::pin(async move {
                    if !fg_admin::demo::enabled() {
                        let _ = settings
                            .wait_for(|snapshot| snapshot.restrict_outbound)
                            .await;
                    }
                })
            })),
            ..Deps::default()
        },
    )
}
