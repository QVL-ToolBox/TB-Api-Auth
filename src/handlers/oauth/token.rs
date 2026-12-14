use super::body::{present, read_json};
use super::error::OAuthError;
use super::exchange::exchange_code;
use crate::config::oauth::OAuthConfig;
use crate::error::AppError;
use crate::handlers::session::{
    Client, IssuedSession, Origin, SessionBody, Transport, open_session, rotate_refresh,
};
use crate::state::AppState;
use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

const AUTHORIZATION_CODE_GRANT: &str = "authorization_code";
const REFRESH_TOKEN_GRANT: &str = "refresh_token";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenRequest {
    #[serde(default, deserialize_with = "present")]
    pub grant_type: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub client_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub redirect_uri: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub code: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub code_verifier: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub refresh_token: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub device_secret: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub client_secret: Option<serde_json::Value>,
}

#[derive(Serialize)]
struct TokenResponse {
    #[serde(flatten)]
    session: SessionBody,
    refresh_token: String,
    device_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_secret: Option<String>,
}

pub async fn token(
    State(state): State<AppState>,
    Extension(oauth): Extension<Arc<OAuthConfig>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, OAuthError> {
    let request: TokenRequest = read_json(&headers, body.ok())?;
    let client_ip = state.trusted_proxies.resolve(peer, &headers);
    enforce_token_quota(&state, &oauth, client_ip, request.client_id.as_deref())?;
    if request.client_secret.is_some() || headers.contains_key(header::AUTHORIZATION) {
        return Err(OAuthError::InvalidClient);
    }
    match request.grant_type.as_deref() {
        Some(AUTHORIZATION_CODE_GRANT) => exchange_code(&state, &oauth, &request, client_ip).await,
        Some(REFRESH_TOKEN_GRANT) => refresh(&state, &oauth, &request, client_ip).await,
        Some(_) => Err(OAuthError::UnsupportedGrantType),
        None => Err(OAuthError::InvalidRequest),
    }
}

async fn refresh(
    state: &AppState,
    oauth: &OAuthConfig,
    request: &TokenRequest,
    client_ip: IpAddr,
) -> Result<Response, OAuthError> {
    let (Some(client_id), Some(refresh_token)) = (
        request.client_id.as_deref(),
        request.refresh_token.as_deref(),
    ) else {
        return Err(OAuthError::InvalidRequest);
    };
    let client = oauth.client(client_id).ok_or(OAuthError::InvalidClient)?;
    let transport = Transport::Native {
        client_id: &client.client_id,
    };
    let device_secret = request.device_secret.as_deref();
    let (user, consumed) = rotate_refresh(state, refresh_token, device_secret, transport)
        .await
        .map_err(grant_failure)?;
    let issued = open_session(
        state,
        &user,
        Origin::Refresh(&consumed),
        native_client(client_ip, device_secret),
    )
    .await
    .map_err(grant_failure)?;
    token_response(issued)
}

pub fn enforce_token_quota(
    state: &AppState,
    oauth: &OAuthConfig,
    client_ip: IpAddr,
    client_id: Option<&str>,
) -> Result<(), AppError> {
    let declared_client_id = client_id
        .and_then(|client_id| oauth.client(client_id))
        .map(|client| client.client_id.as_str());
    let key = format!("{client_ip}|{}", declared_client_id.unwrap_or_default());
    state.rate_limiters.oauth_token.enforce(key)
}

pub fn native_client(ip: IpAddr, device_secret: Option<&str>) -> Client<'_> {
    Client {
        user_agent: None,
        ip,
        device_secret,
    }
}

pub fn grant_failure(error: AppError) -> OAuthError {
    match error {
        AppError::DeviceNotAllowed | AppError::Internal => OAuthError::App(error),
        _ => OAuthError::InvalidGrant,
    }
}

pub fn token_response(issued: IssuedSession) -> Result<Response, OAuthError> {
    let device_id = issued.native_device_id.ok_or(AppError::Internal)?;
    let response = TokenResponse {
        session: issued.body,
        refresh_token: issued.refresh_token,
        device_id,
        device_secret: issued.learned_device_secret,
    };
    Ok(Json(response).into_response())
}
