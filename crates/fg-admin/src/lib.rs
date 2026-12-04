#![forbid(unsafe_code)]

pub mod access;
mod assets;
mod audit;
mod changeset;
mod collection;
pub mod confirm;
pub mod demo;
pub mod fnos;
pub mod gateway;
mod http;
mod item_json;
mod localize;
mod login;
mod logs;
mod models;
mod oauth_routes;
mod passkey_routes;
mod readonly_routes;
mod redact;
mod response;
mod router;
pub mod scope;
mod security_score;
mod settings_api;
mod system;
mod token_routes;
pub mod update;
mod upload;

pub use assets::{AdminAssets, Asset};
pub use audit::{AuditLog, Category, Entry};
pub use changeset::{
    CombinedListenerCheck, ListenerBatchCheck, ListenerBatchChecks, ListenerPreflightCandidate,
    ListenerPreflightModule, PORTFORWARD_LISTENER_PREVIEW, WEB_LISTENER_PREVIEW,
};

pub use changeset::RiskView;
pub use changeset::{PortforwardListenerCandidate, PortforwardListenerCheck};
pub use collection::{Collection, CollectionPaths, ItemChange, SECRET_MASK, keep_secret};
pub use fnos::mount_fnos_login;
pub use http::{ApiError, ApiJson};
pub use localize::{Localizer, RequestLanguage, Translation};
pub use login::SessionCookies;
pub use models::RouteModels;
pub use oauth_routes::ManagedThirdLogin;
pub use router::{Admin, ApiCatalogue, ApiRouter, Principal, ReadOnly, StreamPolicy};
pub use security_score::SecurityExposure;
pub use settings_api::SettingsState;
pub use system::onboarding::mark_fresh_install;
pub use system::{
    SystemRoutes,
    metrics::ModuleSamples,
    probe, publicip,
    selfcheck::{ClockLookup, ModuleSelfchecks},
};
