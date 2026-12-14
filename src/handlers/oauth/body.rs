use super::error::OAuthError;
use axum::body::Bytes;
use axum::http::{HeaderMap, header};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};

pub const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";
const JSON_CONTENT_TYPE: &str = "application/json";

pub fn has_media_type(headers: &HeaderMap, media_type: &str) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|received| received.trim().eq_ignore_ascii_case(media_type))
}

pub fn read_json<T: DeserializeOwned>(
    headers: &HeaderMap,
    body: Option<Bytes>,
) -> Result<T, OAuthError> {
    let body = body
        .filter(|_| has_media_type(headers, JSON_CONTENT_TYPE))
        .ok_or(OAuthError::InvalidRequest)?;
    serde_json::from_slice(&body).map_err(|_| OAuthError::InvalidRequest)
}

pub fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}
