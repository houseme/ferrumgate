use std::{
    fmt::Write,
    sync::{Arc, LazyLock},
};

use axum::{
    Extension, Json,
    extract::Path,
    http::{Method, StatusCode},
    response::{IntoResponse, Response},
};
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels};
use fg_auth::{Identity, Role};
use fg_gateway::web::{FileConfig, auth::password, model::AuthUserSite, routes::Failure};
use serde::{Deserialize, Serialize};

use super::{ConfigChange, WebAdmin, edit_config, internal, read_config};

const PASSWORD: &str = "/api/webservice/auth-users/{id}/password";
const PASSWORD_BODY_MAX: u64 = 1024;
static REVISION_KEY: LazyLock<Result<[u8; 32], getrandom::Error>> = LazyLock::new(|| {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key)?;
    Ok(key)
});

#[derive(Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
struct PasswordVersion {
    id: String,
    revision: String,
    totp_enabled: bool,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct PasswordReset {
    #[schemars(regex(pattern = "^[0-9a-f]{64}$"))]
    revision: String,
    /// At least eight Unicode characters and at most 72 UTF-8 bytes.
    #[schemars(length(min = 8, max = 72))]
    password: String,
}

#[derive(Serialize, schemars::JsonSchema)]
struct PasswordSaved {
    id: String,
}

pub(super) fn mount(router: ApiRouter, state: Arc<WebAdmin>) -> ApiRouter {
    let read = state.clone();
    router
        .modeled_route(
            Method::GET,
            PASSWORD,
            "Read shared Web password reset eligibility",
            RouteModels::default().response::<PasswordVersion>(),
            move |Path(id): Path<String>, identity: Option<Extension<Identity>>| async move {
                admin_session(identity)?;
                let config = read_config(read).await?;
                let user = eligible_user(&config, &id)?;
                let key = REVISION_KEY.as_ref().map_err(|_| internal())?;
                let mut revision = String::with_capacity(64);
                for byte in password::reset_revision(key, user) {
                    write!(revision, "{byte:02x}").expect("writing to a String cannot fail");
                }
                Ok::<_, ApiError>(Json(PasswordVersion {
                    id,
                    revision,
                    totp_enabled: !user.totp_secret.is_empty(),
                }))
            },
        )
        .modeled_upload_route(
            Method::PUT,
            PASSWORD,
            "Stage a shared Web user password reset",
            PASSWORD_BODY_MAX,
            RouteModels::default()
                .request::<PasswordReset>()
                .response::<PasswordSaved>(),
            move |Path(id): Path<String>,
                  identity: Option<Extension<Identity>>,
                  ApiJson(reset): ApiJson<PasswordReset>| async move {
                if let Err(error) = admin_session(identity) {
                    return error.into_response();
                }
                stage_reset(state, id, reset).await
            },
        )
}

fn admin_session(identity: Option<Extension<Identity>>) -> Result<(), ApiError> {
    if identity.is_some_and(|Extension(identity)| {
        identity.role == Role::Admin && identity.password_issue().is_empty()
    }) {
        return Ok(());
    }
    Err(ApiError::new(
        StatusCode::FORBIDDEN,
        "administrator session required",
    ))
}

fn eligible_user<'a>(config: &'a FileConfig, id: &str) -> Result<&'a AuthUserSite, ApiError> {
    let unavailable = || {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "shared Web password reset unavailable",
        )
    };
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
    {
        return Err(unavailable());
    }
    let users = &config.settings.auth_users;
    let mut same_id = users.iter().filter(|user| user.id == id);
    let user = same_id.next().ok_or_else(unavailable)?;
    if same_id.next().is_some()
        || user.name.is_empty()
        || users
            .iter()
            .filter(|candidate| candidate.name == user.name)
            .nth(1)
            .is_some()
        || !fg_gateway::web::oidc::validate::is_bcrypt_hash(&user.password)
    {
        return Err(unavailable());
    }
    Ok(user)
}

async fn stage_reset(state: Arc<WebAdmin>, id: String, reset: PasswordReset) -> Response {
    let Some(revision) = decode_revision(&reset.revision) else {
        return ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid shared Web password revision",
        )
        .into_response();
    };
    if !password::valid_reset_password(&reset.password) {
        return ApiError::new(
            StatusCode::BAD_REQUEST,
            "shared Web password must contain at least 8 characters and at most 72 bytes",
        )
        .into_response();
    }
    let key = match REVISION_KEY.as_ref() {
        Ok(key) => key,
        Err(_) => return internal().into_response(),
    };
    edit_config(state, move |config| {
        let stale = || {
            Failure::Api(
                StatusCode::PRECONDITION_FAILED,
                "shared Web credentials have changed; read them again",
            )
        };
        let user = eligible_user(config, &id).map_err(|_| stale())?;
        if !password::matches_reset_revision(key, user, &revision) {
            return Err(stale());
        }
        let hash = password::hash_reset_password(&reset.password).map_err(|_| {
            Failure::Api(
                StatusCode::INTERNAL_SERVER_ERROR,
                "shared Web password reset failed",
            )
        })?;
        let user = config
            .settings
            .auth_users
            .iter_mut()
            .find(|user| user.id == id)
            .ok_or_else(stale)?;
        user.password = hash;
        Ok((Json(PasswordSaved { id }), ConfigChange::Restart))
    })
    .await
}

fn decode_revision(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 {
        return None;
    }
    let nibble = |byte| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let mut decoded = [0; 32];
    for (byte, pair) in decoded.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
        *byte = nibble(pair[0])? << 4 | nibble(pair[1])?;
    }
    Some(decoded)
}
