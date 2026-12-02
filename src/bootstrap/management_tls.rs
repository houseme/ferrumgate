//! Direct management HTTPS shares the running directory certificate generation.

use std::{fmt, sync::Arc};

use anyhow::{Context, Result, ensure};
use axum::{
    extract::{Request, State},
    http::{Method, StatusCode, Uri, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use fg_auth::passkey::Url;
use fg_core::settings::management_bind_address;
use fg_gateway::DirectoryCertificates;
use rustls::{
    ServerConfig,
    crypto::aws_lc_rs,
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

pub(super) struct ManagementTls {
    pub listener: TcpListener,
    pub acceptor: TlsAcceptor,
    pub identity: Arc<ManagementIdentity>,
}

impl ManagementTls {
    pub(super) async fn bind(
        address: &str,
        origin: Option<&Url>,
        certificates: Option<DirectoryCertificates>,
    ) -> Result<Self> {
        let address = management_bind_address(address).context("invalid HTTPS listen address")?;
        ensure!(
            address.ip().is_loopback(),
            "management HTTPS listener must bind to loopback"
        );
        let origin = origin
            .filter(|origin| origin.scheme() == "https")
            .context("management HTTPS requires an explicit HTTPS origin")?;
        let name = origin
            .domain()
            .context("management HTTPS requires a DNS origin")?;
        let certificates = certificates
            .context("management HTTPS requires the shared directory certificate module")?;
        let target = origin.origin().ascii_serialization();
        let authority = target
            .strip_prefix("https://")
            .context("invalid management HTTPS origin")?
            .to_owned();
        let identity = Arc::new(ManagementIdentity {
            name: name.to_owned(),
            authority,
            target,
            certificates,
        });
        ensure!(
            identity.certificate().is_some(),
            "no current directory certificate matches the management HTTPS origin"
        );
        let mut config =
            ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_cert_resolver(identity.clone());
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let listener = TcpListener::bind(address)
            .await
            .context("bind management HTTPS listener")?;
        Ok(Self {
            listener,
            acceptor: TlsAcceptor::from(Arc::new(config)),
            identity,
        })
    }
}

pub(super) struct ManagementIdentity {
    name: String,
    authority: String,
    target: String,
    certificates: DirectoryCertificates,
}

impl ManagementIdentity {
    fn certificate(&self) -> Option<Arc<CertifiedKey>> {
        self.certificates.select(&self.name)
    }

    fn matches_authority(&self, authority: &str) -> bool {
        self.authority.eq_ignore_ascii_case(authority)
            || (self.authority == self.name
                && authority
                    .strip_suffix(":443")
                    .is_some_and(|name| name.eq_ignore_ascii_case(&self.name)))
    }

    fn matches_origin(&self, origin: &Uri) -> bool {
        origin.scheme_str() == Some("https")
            && origin.path() == "/"
            && origin.query().is_none()
            && origin
                .authority()
                .is_some_and(|authority| self.matches_authority(authority.as_str()))
    }
}

impl fmt::Debug for ManagementIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagementIdentity").finish_non_exhaustive()
    }
}

impl ResolvesServerCert for ManagementIdentity {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        hello
            .server_name()
            .filter(|name| name.eq_ignore_ascii_case(&self.name))?;
        self.certificate()
    }
}

pub(super) async fn enforce_identity(
    State(identity): State<Arc<ManagementIdentity>>,
    request: Request,
    next: Next,
) -> Response {
    let mut hosts = request.headers().get_all(header::HOST).iter();
    let authority = request.uri().authority().map(|value| value.as_str());
    let valid_host = match hosts.next() {
        Some(host) => host
            .to_str()
            .is_ok_and(|host| identity.matches_authority(host)),
        None => authority.is_some_and(|value| identity.matches_authority(value)),
    };
    if !valid_host
        || hosts.next().is_some()
        || authority.is_some_and(|value| !identity.matches_authority(value))
        || request
            .uri()
            .scheme_str()
            .is_some_and(|scheme| scheme != "https")
    {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    }
    let mut origins = request.headers().get_all(header::ORIGIN).iter();
    if origins.next().is_some_and(|value| {
        !value
            .to_str()
            .ok()
            .and_then(|text| text.parse::<Uri>().ok())
            .is_some_and(|origin| identity.matches_origin(&origin))
    }) || origins.next().is_some()
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(request).await
}

pub(super) async fn force_https(
    State(identity): State<Option<Arc<ManagementIdentity>>>,
    request: Request,
    _next: Next,
) -> Response {
    if !matches!(request.method(), &Method::GET | &Method::HEAD) {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    }
    let Some(identity) = identity.filter(|identity| identity.certificate().is_some()) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let path = request
        .uri()
        .path_and_query()
        .map_or(request.uri().path(), |value| value.as_str());
    (
        StatusCode::FOUND,
        [(header::LOCATION, format!("{}{path}", identity.target))],
    )
        .into_response()
}
