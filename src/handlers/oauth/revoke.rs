use super::body::read_json;
use super::error::OAuthError;
use super::token::enforce_token_quota;
use crate::config::oauth::OAuthConfig;
use crate::handlers::session::{SIGNED_OUT_MESSAGE, Transport, revoke_family_of};
use crate::state::AppState;
use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevocationRequest {
    client_id: String,
    refresh_token: String,
}

pub async fn revoke(
    State(state): State<AppState>,
    Extension(oauth): Extension<Arc<OAuthConfig>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<Value>, OAuthError> {
    let request: RevocationRequest = read_json(&headers, body.ok())?;
    let client_ip = state.trusted_proxies.resolve(peer, &headers);
    enforce_token_quota(&state, &oauth, client_ip, Some(&request.client_id))?;
    let client = oauth
        .client(&request.client_id)
        .ok_or(OAuthError::InvalidClient)?;
    let transport = Transport::Native {
        client_id: &client.client_id,
    };
    revoke_family_of(&state, &request.refresh_token, transport).await;
    Ok(Json(json!({ "message": SIGNED_OUT_MESSAGE })))
}
