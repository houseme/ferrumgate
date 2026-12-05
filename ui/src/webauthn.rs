use serde::Serialize;
use serde_json::Value;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    CredentialCreationOptions, CredentialRequestOptions, Window,
    js_sys::{Function, JSON, Reflect},
};

use crate::{
    LocalizedText,
    api::{self, Error},
};

#[derive(Clone, Copy)]
pub(crate) enum Ceremony {
    Registration,
    Authentication,
}

pub(crate) enum BrowserError {
    Unsupported,
    InvalidOptions,
    Incomplete,
}

pub(crate) struct Proof {
    pub(crate) id: String,
    pub(crate) challenge: String,
    pub(crate) credential: Value,
}

#[derive(Serialize)]
struct Assertion<'a> {
    challenge: &'a str,
    credential: &'a Value,
}

// WebAuthn credential IDs contain up to 1023 bytes, encoded without padding.
pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 1364
        && id.len() % 4 != 1
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn parser(window: &Window, ceremony: Ceremony) -> Option<(JsValue, Function)> {
    if !window.is_secure_context() {
        return None;
    }
    // The browser's WebAuthn JSON methods are available without opting in to
    // the crate-wide unstable web-sys API flag.
    let method = match ceremony {
        Ceremony::Registration => "parseCreationOptionsFromJSON",
        Ceremony::Authentication => "parseRequestOptionsFromJSON",
    };
    let constructor = Reflect::get(window, &"PublicKeyCredential".into()).ok()?;
    let parse = Reflect::get(&constructor, &method.into())
        .ok()?
        .dyn_into::<Function>()
        .ok()?;
    Some((constructor, parse))
}

pub(crate) fn available(ceremony: Ceremony) -> bool {
    web_sys::window()
        .and_then(|window| parser(&window, ceremony))
        .is_some()
}

fn challenge(value: &Value) -> Option<&str> {
    value
        .get("challenge")
        .and_then(Value::as_str)
        .filter(|challenge| (16..=128).contains(&challenge.len()) && valid_id(challenge))
}

fn allowed_credentials<'a>(request: &'a Value, host: &str) -> Option<&'a [Value]> {
    let allowed = request.get("allowCredentials")?.as_array()?;
    (request.get("rpId")?.as_str()? == host
        && request.get("userVerification")?.as_str()? == "required"
        && (1..=180_000).contains(&request.get("timeout")?.as_u64()?)
        && (1..=10).contains(&allowed.len())
        && allowed.iter().all(|entry| {
            entry.get("type").and_then(Value::as_str) == Some("public-key")
                && entry
                    .get("id")
                    .and_then(Value::as_str)
                    .is_some_and(valid_id)
        }))
    .then_some(allowed.as_slice())
}

pub(crate) async fn prove(ceremony: Ceremony, request: Value) -> Result<Proof, BrowserError> {
    let window = web_sys::window().ok_or(BrowserError::Unsupported)?;
    let (constructor, parse) = parser(&window, ceremony).ok_or(BrowserError::Unsupported)?;
    let challenge = challenge(&request)
        .ok_or(BrowserError::InvalidOptions)?
        .to_owned();
    let allowed = match ceremony {
        Ceremony::Authentication => {
            let host = window
                .location()
                .hostname()
                .map_err(|_| BrowserError::Unsupported)?;
            Some(allowed_credentials(&request, &host).ok_or(BrowserError::InvalidOptions)?)
        }
        Ceremony::Registration => None,
    };
    let json = request.to_string();
    if json.len() > 32 * 1024 {
        return Err(BrowserError::InvalidOptions);
    }
    let raw = JSON::parse(&json).map_err(|_| BrowserError::InvalidOptions)?;
    let parsed = parse
        .call1(&constructor, &raw)
        .map_err(|_| BrowserError::InvalidOptions)?;
    let credentials = window.navigator().credentials();
    let pending = match ceremony {
        Ceremony::Registration => {
            let options = CredentialCreationOptions::new();
            options.set_public_key(&parsed.unchecked_into());
            credentials.create_with_options(&options)
        }
        Ceremony::Authentication => {
            let options = CredentialRequestOptions::new();
            options.set_public_key(&parsed.unchecked_into());
            credentials.get_with_options(&options)
        }
    };
    let credential = JsFuture::from(pending.map_err(|_| BrowserError::Incomplete)?)
        .await
        .map_err(|_| BrowserError::Incomplete)?;
    let json = JSON::stringify(&credential)
        .ok()
        .and_then(|value| value.as_string())
        .filter(|value| value.len() <= 64 * 1024)
        .ok_or(BrowserError::Incomplete)?;
    let credential: Value = serde_json::from_str(&json).map_err(|_| BrowserError::Incomplete)?;
    let id = credential
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| valid_id(id))
        .ok_or(BrowserError::Incomplete)?
        .to_owned();
    if allowed.is_some_and(|entries| {
        !entries
            .iter()
            .any(|entry| entry.get("id").and_then(Value::as_str) == Some(id.as_str()))
    }) {
        return Err(BrowserError::Incomplete);
    }
    Ok(Proof {
        id,
        challenge,
        credential,
    })
}

fn sign_in_error(error: &Error) -> LocalizedText {
    match error {
        Error::Http(400 | 401) => LocalizedText(
            "Passkey 验证未通过。请重试或使用密码登录。",
            "Passkey verification failed. Try again or sign in with your password.",
        ),
        Error::Http(404) => LocalizedText(
            "当前管理入口未提供 Passkey 登录。",
            "Passkey sign-in is unavailable at this management endpoint.",
        ),
        _ => error.into(),
    }
}

pub(crate) async fn sign_in() -> Result<String, LocalizedText> {
    const UNSUPPORTED: LocalizedText = LocalizedText(
        "当前浏览器或地址无法使用 Passkey。",
        "This browser or address does not support passkeys.",
    );
    if !available(Ceremony::Authentication) {
        return Err(UNSUPPORTED);
    }
    let request = api::post_without_body("api/login/passkey/begin")
        .await
        .map_err(|error| sign_in_error(&error))?;
    let proof = prove(Ceremony::Authentication, request)
        .await
        .map_err(|error| match error {
            BrowserError::Unsupported => UNSUPPORTED,
            BrowserError::InvalidOptions => LocalizedText(
                "管理服务返回的 Passkey 验证参数无效。",
                "The management service returned invalid passkey verification options.",
            ),
            BrowserError::Incomplete => LocalizedText(
                "验证器未完成登录。请重试或使用密码登录。",
                "The authenticator did not complete sign-in. Try again or use your password.",
            ),
        })?;
    api::finish_passkey_login(&Assertion {
        challenge: &proof.challenge,
        credential: &proof.credential,
    })
    .await
    .map_err(|error| sign_in_error(&error))?;
    Ok(proof.id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn assertion_options_require_current_host_verified_user_and_bounded_credentials() {
        let request = json!({
            "rpId": "management.example.test",
            "userVerification": "required",
            "timeout": 180_000,
            "allowCredentials": [{"type": "public-key", "id": "valid-id"}],
        });
        assert!(allowed_credentials(&request, "management.example.test").is_some());
        assert!(allowed_credentials(&request, "other.management.example.test").is_none());
        for (field, value) in [
            ("userVerification", json!("preferred")),
            ("timeout", json!(180_001)),
            ("allowCredentials", json!([])),
            (
                "allowCredentials",
                json!([{"type": "password", "id": "valid-id"}]),
            ),
        ] {
            let mut invalid = request.clone();
            invalid[field] = value;
            assert!(
                allowed_credentials(&invalid, "management.example.test").is_none(),
                "{field}"
            );
        }
    }

    #[test]
    fn authentication_sends_only_the_native_assertion_and_original_challenge() {
        let request = json!({"rpId":"localhost","challenge":"0123456789abcde_"});
        let credential = json!({"id":"passkey-identifier","type":"public-key","response":{}});
        let assertion = Assertion {
            challenge: challenge(&request).unwrap(),
            credential: &credential,
        };
        assert_eq!(
            serde_json::to_value(assertion).unwrap(),
            json!({"challenge":"0123456789abcde_","credential":credential}),
        );
        for bad in [
            json!({}),
            json!({"challenge":"tooShort"}),
            json!({"challenge":"../0123456789abcd"}),
        ] {
            assert!(challenge(&bad).is_none());
        }
    }

    #[test]
    fn unavailable_or_failed_passkey_sign_in_uses_fixed_passkey_notices() {
        assert_eq!(
            sign_in_error(&Error::Http(404)).0,
            "当前管理入口未提供 Passkey 登录。"
        );
        assert_eq!(
            sign_in_error(&Error::Http(401)).0,
            "Passkey 验证未通过。请重试或使用密码登录。"
        );
        assert_eq!(
            sign_in_error(&Error::Http(429)).0,
            Error::Http(429).notice()
        );
        assert_eq!(
            sign_in_error(&Error::Http(401)).1,
            "Passkey verification failed. Try again or sign in with your password."
        );
    }
}
