use serde::{Deserialize, Serialize};

use super::{PASSKEYS_PATH, Passkey, PasswordStatus, bounded, unique_key};
use crate::{
    api::{self, Error, Role},
    webauthn,
};

pub(super) const PATH: &str = "api/account/password-login";

#[derive(Clone, PartialEq, Eq)]
pub(super) enum Change {
    Enable,
    Disable(Passkey),
}

impl Change {
    pub(super) fn disabled(&self) -> bool {
        matches!(self, Self::Disable(_))
    }

    pub(super) fn permits(&self, current: &PasswordStatus, keys: Option<&[Passkey]>) -> bool {
        match self {
            Self::Enable => current.disabled,
            Self::Disable(verified) => {
                !current.disabled
                    && keys.is_some_and(|keys| {
                        keys.len() == current.passkeys
                            && unique_key(keys, &verified.id) == Some(verified)
                    })
            }
        }
    }
}

#[derive(Serialize)]
struct Request<'a> {
    disabled: bool,
    password: &'a str,
}

#[derive(Deserialize)]
struct Reply {
    ok: bool,
}

pub(super) async fn verify_disable() -> Result<Passkey, &'static str> {
    const SESSION_CHANGED: &str = "无法核对当前管理员会话，请重新登录后重试。";
    const CREDENTIAL_CHANGED: &str = "已验证的 Passkey 已变化，请刷新清单后重新验证。";
    let before = api::session().await.map_err(|_| SESSION_CHANGED)?;
    if before.role != Role::Admin || before.requires_password_change() {
        return Err(SESSION_CHANGED);
    }
    let id = webauthn::sign_in().await.map_err(|notice| notice.0)?;
    let after = api::session().await.map_err(|_| SESSION_CHANGED)?;
    if after.role != Role::Admin
        || after.requires_password_change()
        || after.username != before.username
    {
        return Err(SESSION_CHANGED);
    }
    let keys = api::get(PASSKEYS_PATH)
        .await
        .and_then(bounded)
        .map_err(|_| CREDENTIAL_CHANGED)?;
    unique_key(&keys, &id).cloned().ok_or(CREDENTIAL_CHANGED)
}

pub(super) async fn save(change: &Change, password: &str) -> Result<PasswordStatus, Error> {
    let before = api::get::<PasswordStatus>(PATH).await?;
    let keys = if change.disabled() {
        Some(api::get(PASSKEYS_PATH).await.and_then(bounded)?)
    } else {
        None
    };
    if !change.permits(&before, keys.as_deref()) {
        return Err(Error::BadResponse);
    }
    let disabled = change.disabled();
    let reply: Reply = api::put(PATH, &Request { disabled, password }).await?;
    if !reply.ok {
        return Err(Error::BadResponse);
    }
    let saved: PasswordStatus = api::get(PATH).await?;
    (saved.disabled == disabled && (!disabled || saved.passkeys > 0))
        .then_some(saved)
        .ok_or(Error::BadResponse)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switching_off_requires_the_exact_verified_current_credential() {
        let key = Passkey {
            id: "native-key_A".to_owned(),
            name: "日常验证器".to_owned(),
            created_at: "2026-12-02T01:00:00Z".to_owned(),
        };
        let enabled = PasswordStatus {
            disabled: false,
            passkeys: 1,
        };
        let disabled = PasswordStatus {
            disabled: true,
            passkeys: 0,
        };
        let disable = Change::Disable(key.clone());
        assert!(disable.permits(&enabled, Some(std::slice::from_ref(&key))));
        assert!(!disable.permits(&enabled, None));
        let other = Passkey {
            id: "other-key_A".to_owned(),
            ..key
        };
        assert!(!disable.permits(&enabled, Some(&[other])));
        assert!(!disable.permits(&disabled, Some(&[])));
        assert!(Change::Enable.permits(&disabled, None));
        assert!(!Change::Enable.permits(&enabled, None));
    }
}
