use std::{borrow::Cow, fmt};

use axum::http::Method;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Read,
    Write,
}

impl Level {
    fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope<'a> {
    pub domain: Cow<'a, str>,
    pub level: Level,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Access<'a> {
    Any,
    SessionOnly,
    Public,
    Scope(Scope<'a>),
    All(&'static [Scope<'static>]),
}

impl Access<'_> {
    pub(crate) fn into_owned(self) -> Access<'static> {
        match self {
            Self::Any => Access::Any,
            Self::SessionOnly => Access::SessionOnly,
            Self::Public => Access::Public,
            Self::All(scopes) => Access::All(scopes),
            Self::Scope(scope) => Access::Scope(Scope {
                domain: Cow::Owned(scope.domain.into_owned()),
                level: scope.level,
            }),
        }
    }

    pub fn allows_token(&self, grants: &[String]) -> bool {
        let allows = |scope: &Scope<'_>| can_access(grants, &scope.domain, scope.level);
        match self {
            Self::Any => true,
            Self::SessionOnly | Self::Public => false,
            Self::Scope(scope) => allows(scope),
            Self::All(scopes) => scopes.iter().all(allows),
        }
    }

    pub(crate) fn allows_unredacted(&self, grants: &[String]) -> bool {
        let can_write = |scope: &Scope<'_>| can_access(grants, &scope.domain, Level::Write);
        match self {
            Self::Any => can_access(grants, "*", Level::Write),
            Self::SessionOnly | Self::Public => false,
            Self::Scope(scope) => can_write(scope),
            Self::All(scopes) => scopes.iter().all(can_write),
        }
    }

    pub fn read_only(&self) -> bool {
        match self {
            Self::Any => true,
            Self::SessionOnly | Self::Public => false,
            Self::Scope(scope) => scope.level == Level::Read,
            Self::All(scopes) => scopes.iter().all(|scope| scope.level == Level::Read),
        }
    }
}

fn can_access(grants: &[String], domain: &str, needed: Level) -> bool {
    grants.iter().any(|grant| {
        grant == "*"
            || grant.split_once(':').is_some_and(|(granted, level)| {
                (granted == "*" || granted == domain)
                    && (level == "write" || level == needed.name())
            })
    })
}

impl fmt::Display for Access<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Any => Ok(()),
            Self::SessionOnly => f.write_str("!denied"),
            Self::Public => f.write_str("!public"),
            Self::Scope(scope) => write!(f, "{}:{}", scope.domain, scope.level.name()),
            Self::All(scopes) => {
                for (index, scope) in scopes.iter().enumerate() {
                    if index != 0 {
                        f.write_str(",")?;
                    }
                    write!(f, "{}:{}", scope.domain, scope.level.name())?;
                }
                Ok(())
            }
        }
    }
}

const FORBIDDEN: &[&str] = &[
    "/api/account",
    "/api/audit",
    "/api/history",
    "/api/tokens",
    "/api/system/settings",
    "/api/system/token",
    "/api/system/backup",
    "/api/system/diagnostics",
    "/api/system/restore",
    "/api/system/restart",
    "/api/system/confirm",
    "/api/system/changeset",
    "/api/system/access-path",
    "/api/system/upgrade",
    "/api/system/selfcheck",
    "/api/system/onboarding",
    "/api/system/probe",
    "/api/webterminal/security",
    "/api/webservice/auth-users",
    "/api/backup/local",
    "/api/login",
    "/api/logout",
];
const FILE_USERS: &[Scope<'_>] = &[
    Scope {
        domain: Cow::Borrowed("webdav"),
        level: Level::Write,
    },
    Scope {
        domain: Cow::Borrowed("ftp"),
        level: Level::Write,
    },
    Scope {
        domain: Cow::Borrowed("smb"),
        level: Level::Write,
    },
];
const WOL_READ: &[Scope<'_>] = &[
    Scope {
        domain: Cow::Borrowed("wol"),
        level: Level::Read,
    },
    Scope {
        domain: Cow::Borrowed("webterminal"),
        level: Level::Read,
    },
];
const WOL_WRITE: &[Scope<'_>] = &[
    Scope {
        domain: Cow::Borrowed("wol"),
        level: Level::Write,
    },
    Scope {
        domain: Cow::Borrowed("webterminal"),
        level: Level::Write,
    },
];

pub fn module_of(path: &str) -> Option<&str> {
    let module = path.strip_prefix("/api/")?.split('/').next()?;
    (!module.is_empty()).then_some(module)
}

pub(crate) fn bootstrap_route(method: &Method, path: &str) -> bool {
    matches!(
        (method, path),
        (
            &Method::POST,
            "/api/login"
                | "/api/logout"
                | "/api/login/passkey/begin"
                | "/api/login/passkey/finish"
                | "/api/login/demo"
                | "/api/login/fnos"
        ) | (
            &Method::GET | &Method::HEAD,
            "/api/login/providers"
                | "/api/login/oauth/start"
                | "/api/login/oauth/callback"
                | "/api/demo"
        )
    )
}

pub fn required<'a>(method: &Method, path: &'a str) -> Access<'a> {
    let Some(module) = module_of(path) else {
        return Access::SessionOnly;
    };
    if bootstrap_route(method, path) {
        return Access::Public;
    }
    if FORBIDDEN.iter().any(|prefix| {
        path == *prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }) || matches!(
        (method, path),
        (
            &Method::PUT,
            "/api/easytier/settings"
                | "/api/tailscale/settings"
                | "/api/netbird/settings"
                | "/api/cloudflared/settings/activation"
        ) | (&Method::GET, "/api/backup/secrets")
            | (&Method::POST, "/api/backup/retention-preview")
            | (&Method::POST, "/api/cloudflared/restart")
            | (&Method::POST, "/api/easytier/instance/restart")
            | (&Method::POST, "/api/netbird/instance/restart")
            | (&Method::POST, "/api/tailscale/instance/restart")
            | (&Method::POST, "/api/system/public-ip" | "/api/fileusers")
    ) {
        return Access::SessionOnly;
    }
    let scope = |domain, level| {
        Access::Scope(Scope {
            domain: Cow::Borrowed(domain),
            level,
        })
    };
    if *method == Method::POST && path == "/api/system/update" {
        return scope("status", Level::Write);
    }
    match path {
        "/api/session" | "/api/openapi.json" | "/api/geoip/lookup" => return Access::Any,
        "/api/status"
        | "/api/system/info"
        | "/api/system/update"
        | "/api/system/update/state"
        | "/api/system/public-ip" => return scope("status", Level::Read),
        "/api/metrics" => return scope("metrics", Level::Read),
        "/api/logs" | "/api/logs/sources" | "/api/logs/export" | "/api/logs/window" => {
            return scope("logs", Level::Read);
        }
        "/api/import/lucky" => return scope("import", Level::Write),
        // WP-25 第三方登录: the secret reveal endpoints always demand
        // the write scope, even though they answer a GET.
        "/api/webservice/settings/secrets/oauth"
        | "/api/webservice/settings/secrets/marker" => {
            return scope("webservice", Level::Write);
        }
        _ => {}
    }
    let tail = path[5 + module.len()..]
        .strip_prefix('/')
        .unwrap_or_default();
    if tail.starts_with("public/") {
        return Access::Public;
    }
    let read = matches!(*method, Method::GET | Method::HEAD);
    if *method == Method::POST
        && module == "ssl"
        && tail
            .strip_prefix("certs/")
            .and_then(|item| item.split_once('/'))
            .is_some_and(|(key, operation)| !key.is_empty() && operation == "deploy-local")
    {
        return Access::SessionOnly;
    }
    if *method == Method::POST
        && module == "frp"
        && tail
            .split_once('/')
            .filter(|(collection, _)| matches!(*collection, "clients" | "servers"))
            .and_then(|(_, item)| item.split_once('/'))
            .is_some_and(|(key, operation)| !key.is_empty() && operation == "restart")
    {
        return Access::SessionOnly;
    }
    if *method == Method::POST
        && module == "docker"
        && tail
            .strip_prefix("security/")
            .and_then(|item| item.split_once('/'))
            .is_some_and(|(action, id)| {
                matches!(
                    action,
                    "container-start" | "container-stop" | "container-restart"
                ) && !id.is_empty()
                    && !id.contains('/')
            })
    {
        return Access::SessionOnly;
    }
    if module == "protoroute"
        && tail
            .strip_prefix("rules/")
            .and_then(|item| item.split_once('/'))
            .is_some_and(|(key, action)| {
                !key.is_empty()
                    && ((*method == Method::POST && action == "listeners")
                        || (*method == Method::DELETE
                            && action
                                .strip_prefix("listeners/")
                                .is_some_and(|port| !port.is_empty() && !port.contains('/'))))
            })
    {
        return Access::SessionOnly;
    }
    if read
        && module == "webservice"
        && tail
            .strip_prefix("panels/")
            .and_then(|item| item.split_once('/'))
            .is_some_and(|(key, action)| !key.is_empty() && action == "links")
    {
        return Access::SessionOnly;
    }
    if module == "webservice"
        && tail
            .strip_prefix("listeners/")
            .and_then(|item| item.split_once('/'))
            .is_some_and(|(key, action)| {
                !key.is_empty()
                    && matches!(
                        (method, action),
                        (&Method::POST, "port/preview" | "secondary-port/preview")
                            | (&Method::PUT, "port" | "secondary-port")
                    )
            })
    {
        return Access::SessionOnly;
    }
    if !read && tail == "shared-users" && matches!(module, "webdav" | "ftp" | "smb") {
        return Access::All(FILE_USERS);
    }
    if *method == Method::PUT
        && module == "notify"
        && tail
            .strip_prefix("channels/")
            .and_then(|item| item.split_once('/'))
            .is_some_and(|(key, action)| {
                !key.is_empty() && matches!(action, "webhook-bearer" | "webhook-timeout")
            })
    {
        return Access::SessionOnly;
    }
    if read
        && module == "storage"
        && tail
            .strip_prefix("files/")
            .and_then(|item| item.split_once('/'))
            .is_some_and(|(key, action)| !key.is_empty() && action == "webdav-stream")
    {
        return Access::SessionOnly;
    }
    if *method == Method::POST
        && module == "storage"
        && tail
            .strip_prefix("mounts/")
            .and_then(|item| item.split_once('/'))
            .is_some_and(|(key, action)| {
                !key.is_empty()
                    && matches!(
                        action,
                        "webdav-list-child"
                            | "webdav-file-stat"
                            | "webdav-file-download"
                            | "webdav-file-range"
                            | "webdav-file-sha256"
                    )
            })
    {
        return Access::SessionOnly;
    }
    if module == "waf"
        && tail
            .strip_prefix("instances/")
            .and_then(|item| item.split_once('/'))
            .is_some_and(|(key, action)| {
                !key.is_empty()
                    && matches!(
                        (method, action),
                        (&Method::PUT, "enforcement")
                            | (&Method::POST, "enforcement/apply" | "rules/apply")
                    )
            })
    {
        return Access::SessionOnly;
    }
    if module == "wol" {
        if *method == Method::GET && tail == "ssh-targets" {
            return Access::All(WOL_READ);
        }
        if (*method == Method::POST && tail == "devices")
            || tail.strip_prefix("devices/").is_some_and(|path| {
                matches!(
                    (method, path.split_once('/')),
                    (&Method::PUT, None) | (&Method::POST, Some((_, "copy" | "shutdown")))
                )
            })
        {
            return Access::All(WOL_WRITE);
        }
    }
    let sensitive = !matches!(tail, "logs/export" | "logs/sources")
        && tail.split('/').any(|segment| {
            matches!(
                segment,
                "ws" | "exec"
                    | "download"
                    | "export"
                    | "read"
                    | "config"
                    | "preview-archive"
                    | "secrets"
                    | "files"
                    | "sftp"
            )
        });
    scope(
        module,
        if read && !sensitive {
            Level::Read
        } else {
            Level::Write
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_docker_container_actions_require_administrator_sessions() {
        for path in [
            "/api/docker/security/container-start/{id}",
            "/api/docker/security/container-stop/{id}",
            "/api/docker/security/container-restart/{id}",
        ] {
            let access = required(&Method::POST, path);
            assert_eq!(access, Access::SessionOnly);
            assert!(!access.allows_token(&["*".to_owned()]));
            assert_ne!(required(&Method::GET, path), Access::SessionOnly);
        }
        assert_ne!(
            required(&Method::POST, "/api/docker/security/container-stop/a/b"),
            Access::SessionOnly,
        );
    }
}
