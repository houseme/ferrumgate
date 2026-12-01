use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    CredentialCreationOptions, Window,
    js_sys::{Function, JSON, Reflect},
};

use super::{PASSKEYS_PATH, valid_id, write_notice};
use crate::api::{self, Error};

pub(super) struct Proof {
    pub(super) id: String,
    challenge: String,
    credential: Value,
}

#[derive(Serialize)]
struct Registration<'a> {
    name: &'a str,
    password: &'a str,
    challenge: &'a str,
    credential: &'a Value,
}

impl Proof {
    pub(super) async fn save<T: DeserializeOwned>(
        &self,
        name: &str,
        password: &str,
    ) -> Result<T, Error> {
        api::post(
            PASSKEYS_PATH,
            &Registration {
                name,
                password,
                challenge: &self.challenge,
                credential: &self.credential,
            },
        )
        .await
    }
}

fn registration_parser(window: &Window) -> Option<(wasm_bindgen::JsValue, Function)> {
    if !window.is_secure_context() {
        return None;
    }
    // These WebAuthn JSON methods are stable in browsers. The typed web-sys
    // bindings for them still require the crate-wide unstable API flag.
    let constructor = Reflect::get(window, &"PublicKeyCredential".into()).ok()?;
    let parse = Reflect::get(&constructor, &"parseCreationOptionsFromJSON".into())
        .ok()?
        .dyn_into::<Function>()
        .ok()?;
    Some((constructor, parse))
}

pub(super) fn available() -> bool {
    web_sys::window()
        .and_then(|window| registration_parser(&window))
        .is_some()
}

pub(super) async fn begin() -> Result<Proof, &'static str> {
    const UNSUPPORTED: &str = "当前浏览器或地址无法登记 Passkey。";
    const BAD_OPTIONS: &str = "服务返回的 Passkey 登记参数无效。";
    const INCOMPLETE: &str = "验证器未完成 Passkey 登记。";
    let window = web_sys::window().ok_or(UNSUPPORTED)?;
    let (constructor, parse) = registration_parser(&window).ok_or(UNSUPPORTED)?;
    let request = api::post_without_body::<Value>("api/account/passkeys/begin")
        .await
        .map_err(|error| write_notice(&error))?;
    let challenge = request
        .get("challenge")
        .and_then(Value::as_str)
        .filter(|challenge| (16..=128).contains(&challenge.len()) && valid_id(challenge))
        .ok_or(BAD_OPTIONS)?
        .to_owned();
    let raw = JSON::parse(&request.to_string()).map_err(|_| BAD_OPTIONS)?;
    let parsed = parse.call1(&constructor, &raw).map_err(|_| BAD_OPTIONS)?;
    let options = CredentialCreationOptions::new();
    options.set_public_key(&parsed.unchecked_into());
    let promise = window
        .navigator()
        .credentials()
        .create_with_options(&options)
        .map_err(|_| INCOMPLETE)?;
    let credential = JsFuture::from(promise).await.map_err(|_| INCOMPLETE)?;
    let json = JSON::stringify(&credential)
        .ok()
        .and_then(|value| value.as_string())
        .filter(|value| value.len() <= 64 * 1024)
        .ok_or(INCOMPLETE)?;
    let credential: Value = serde_json::from_str(&json).map_err(|_| INCOMPLETE)?;
    let id = credential
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| valid_id(id))
        .ok_or(INCOMPLETE)?
        .to_owned();
    Ok(Proof {
        id,
        challenge,
        credential,
    })
}
