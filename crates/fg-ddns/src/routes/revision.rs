use axum::http::StatusCode;
use data_encoding::BASE64URL_NOPAD;
use fg_admin::ApiError;
use hmac::{KeyInit, Mac, SimpleHmac};
use sha2::Sha256;

use super::valid_key;

pub(super) fn new_key() -> Option<[u8; 32]> {
    let mut key = [0; 32];
    getrandom::fill(&mut key).ok().map(|_| key)
}

pub(super) fn operation_key(key: Option<[u8; 32]>, task_key: &str) -> Result<[u8; 32], ApiError> {
    if !valid_key(task_key) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"));
    }
    key.ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "DDNS revision service is unavailable",
        )
    })
}

pub(super) fn decode(revision: &str, invalid: &'static str) -> Result<[u8; 32], ApiError> {
    let mut tag = [0; 32];
    if revision.len() != 43
        || BASE64URL_NOPAD
            .decode_mut(revision.as_bytes(), &mut tag)
            .is_err()
    {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, invalid));
    }
    Ok(tag)
}

pub(super) fn authenticator(
    domain: &[u8],
    key: &[u8; 32],
    task_key: &str,
    raw: &[u8],
) -> SimpleHmac<Sha256> {
    let mut mac = SimpleHmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(domain);
    mac.update(b"\0");
    mac.update(task_key.as_bytes());
    mac.update(b"\0");
    mac.update(raw);
    mac
}
