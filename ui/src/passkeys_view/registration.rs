use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;

use super::{PASSKEYS_PATH, write_notice};
use crate::{
    api::{self, Error},
    webauthn::{self, BrowserError, Ceremony, Proof},
};

#[derive(Serialize)]
struct Registration<'a> {
    name: &'a str,
    password: &'a str,
    challenge: &'a str,
    credential: &'a Value,
}

pub(super) async fn save<T: DeserializeOwned>(
    proof: &Proof,
    name: &str,
    password: &str,
) -> Result<T, Error> {
    api::post(
        PASSKEYS_PATH,
        &Registration {
            name,
            password,
            challenge: &proof.challenge,
            credential: &proof.credential,
        },
    )
    .await
}

pub(super) async fn begin() -> Result<Proof, &'static str> {
    let request = api::post_without_body("api/account/passkeys/begin")
        .await
        .map_err(|error| write_notice(&error))?;
    webauthn::prove(Ceremony::Registration, request)
        .await
        .map_err(|error| match error {
            BrowserError::Unsupported => "当前浏览器或地址无法登记 Passkey。",
            BrowserError::InvalidOptions => "服务返回的 Passkey 登记参数无效。",
            BrowserError::Incomplete => "验证器未完成 Passkey 登记。",
        })
}
