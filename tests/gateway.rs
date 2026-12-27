#![forbid(unsafe_code)]

#[cfg(unix)]
#[path = "gateway/acme.rs"]
mod acme;
#[cfg(unix)]
#[path = "gateway/admin.rs"]
mod admin;
#[path = "gateway/backends.rs"]
mod backends;
#[path = "gateway/common.rs"]
mod common;
#[path = "gateway/http.rs"]
mod http;
#[path = "gateway/http2.rs"]
mod http2;
#[path = "gateway/logging.rs"]
mod logging;
#[cfg(unix)]
#[path = "gateway/lucky_import.rs"]
mod lucky_import;
#[path = "gateway/metrics.rs"]
mod metrics;
#[path = "gateway/modules.rs"]
mod modules;
#[cfg(unix)]
#[path = "gateway/nginx_import.rs"]
mod nginx_import;
#[path = "gateway/site.rs"]
mod site;
#[path = "gateway/tcp.rs"]
mod tcp;
#[path = "gateway/tls.rs"]
mod tls;
#[path = "gateway/udp.rs"]
mod udp;
#[path = "gateway/websocket.rs"]
mod websocket;
#[cfg(unix)]
#[path = "gateway/wp23_idle_upload.rs"]
mod wp23_idle_upload;
#[cfg(unix)]
#[path = "gateway/wp27_compression.rs"]
mod wp27_compression;
#[cfg(unix)]
#[path = "gateway/wp27_error_pages.rs"]
mod wp27_error_pages;
#[cfg(unix)]
#[path = "gateway/wp27_rate_limit.rs"]
mod wp27_rate_limit;
#[cfg(unix)]
#[path = "gateway/wp29_panel.rs"]
mod wp29_panel;
