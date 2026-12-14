use super::error::OAuthError;
use crate::error::AppError;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

pub const ACCESS_DENIED: &str = "access_denied";
pub const INVALID_REQUEST: &str = "invalid_request";
pub const UNSUPPORTED_RESPONSE_TYPE: &str = "unsupported_response_type";

#[derive(Clone, Copy)]
pub enum ClientOutcome<'a> {
    Code(&'a str),
    Error(&'static str),
}

impl<'a> ClientOutcome<'a> {
    fn parameter(self) -> (&'static str, &'a str) {
        match self {
            ClientOutcome::Code(code) => ("code", code),
            ClientOutcome::Error(error) => ("error", error),
        }
    }
}

pub fn client_redirect(
    redirect_uri: &str,
    outcome: ClientOutcome<'_>,
    state: Option<&str>,
) -> Result<Response, OAuthError> {
    let (name, value) = outcome.parameter();
    let mut location = format!("{redirect_uri}?{name}={}", percent_encode(value));
    if let Some(state) = state {
        location.push_str("&state=");
        location.push_str(&percent_encode(state));
    }
    found(location)
}

pub fn found(location: String) -> Result<Response, OAuthError> {
    let location = HeaderValue::try_from(location).map_err(|_| AppError::Internal)?;
    Ok((StatusCode::FOUND, [(header::LOCATION, location)]).into_response())
}

pub fn percent_encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if is_unreserved(byte) {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}
