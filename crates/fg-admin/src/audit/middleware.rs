//! The audit middleware, mounted inside authentication so each record can
//! name the actor, and around the handler so the status code is final.

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use axum::{
    extract::{ConnectInfo, Request, State},
    http::Extensions,
    middleware::Next,
    response::Response,
};
use fg_auth::{Identity, token::TokenIdentity};
use fg_net::ClientAddr;

use super::{AuditLog, Entry, rules, timestamp};
use crate::scope::module_of;

pub(crate) async fn observe(
    State(audit): State<Arc<AuditLog>>,
    request: Request,
    next: Next,
) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let category = rules::classify(&method, &path);
    let extensions = request.extensions();
    let actor = category.and_then(|_| actor_of(extensions));
    let source = actor.as_ref().and_then(|_| source_of(extensions));
    let response = next.run(request).await;
    if let (Some(category), Some(actor), Some((ip, via))) = (category, actor, source) {
        audit.record(Entry {
            time: timestamp(),
            actor,
            ip,
            via,
            category,
            module: module_of(&path).unwrap_or_default().to_owned(),
            method: method.as_str().to_owned(),
            path,
            status: response.status().as_u16(),
            detail: String::new(),
        });
    }
    response
}

pub(crate) fn source_of(extensions: &Extensions) -> Option<(IpAddr, Option<SocketAddr>)> {
    if let Some(source) = extensions
        .get::<ClientAddr>()
        .filter(|source| source.verified)
    {
        return Some((source.ip, source.via));
    }
    extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|peer| (peer.ip(), None))
}

fn actor_of(extensions: &Extensions) -> Option<String> {
    if let Some(identity) = extensions.get::<Identity>() {
        return Some(identity.username.clone());
    }
    extensions
        .get::<TokenIdentity>()
        .map(|token| format!("api-token:{}", token.name()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fg_net::{ProxyTrust, client_addr};

    #[test]
    fn audit_attribution_uses_only_verified_forwarding() {
        let proxy: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let direct: SocketAddr = "192.0.2.1:1234".parse().unwrap();
        let visitor: IpAddr = "198.51.100.1".parse().unwrap();
        let trust = ProxyTrust {
            enabled: true,
            ..ProxyTrust::default()
        };
        for (peer, forwarded, expected) in [
            (proxy, Some("198.51.100.1"), (visitor, Some(proxy))),
            (direct, Some("198.51.100.1"), (direct.ip(), None)),
            (proxy, None, (proxy.ip(), None)),
        ] {
            let mut extensions = Extensions::new();
            extensions.insert(ConnectInfo(peer));
            extensions.insert(client_addr::resolve(peer, forwarded, None, &trust));
            assert_eq!(source_of(&extensions), Some(expected));
        }
    }
}
