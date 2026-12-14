use super::body::{FORM_CONTENT_TYPE, has_media_type};
use super::browser_session_user;
use super::error::{OAuthError, storage_failure};
use super::redirect::{ACCESS_DENIED, ClientOutcome, client_redirect};
use crate::config::oauth::OAuthConfig;
use crate::domain::user::AccountStatus;
use crate::error::AppError;
use crate::repository::oauth_grants::OAuthGrant;
use crate::services::secure_token;
use crate::state::AppState;
use axum::Extension;
use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, header};
use axum::response::Response;
use mongodb::bson::oid::ObjectId;
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmationForm {
    request_id: String,
    decision: Decision,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Decision {
    Allow,
    Deny,
}

pub async fn confirm(
    State(state): State<AppState>,
    Extension(oauth): Extension<Arc<OAuthConfig>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, OAuthError> {
    let client_ip = state.trusted_proxies.resolve(peer, &headers);
    state
        .rate_limiters
        .oauth_confirmation
        .enforce(client_ip.to_string())?;
    ensure_trusted_origin(&oauth, &headers)?;
    let user_id = browser_session_user(&state, &headers)
        .await
        .ok_or(OAuthError::InvalidRequest)?;
    let form = read_form(&headers, body.ok())?;
    let request_hash = secure_token::hash(&form.request_id);
    if !is_active_account(&state, user_id).await? {
        return decline(
            &state,
            &oauth,
            &request_hash,
            user_id,
            Refusal::InactiveAccount,
        )
        .await;
    }
    match form.decision {
        Decision::Allow => allow(&state, &oauth, &request_hash, user_id).await,
        Decision::Deny => decline(&state, &oauth, &request_hash, user_id, Refusal::ByUser).await,
    }
}

#[derive(Clone, Copy)]
enum Refusal {
    ByUser,
    InactiveAccount,
}

fn ensure_trusted_origin(oauth: &OAuthConfig, headers: &HeaderMap) -> Result<(), OAuthError> {
    let expected = oauth.public_origin();
    let expected = expected.as_deref().map(str::as_bytes);
    let trusted = headers
        .get_all(header::ORIGIN)
        .iter()
        .all(|origin| Some(origin.as_bytes()) == expected);
    if trusted {
        Ok(())
    } else {
        Err(AppError::Forbidden("origine de la confirmation refusée").into())
    }
}

fn read_form(headers: &HeaderMap, body: Option<Bytes>) -> Result<ConfirmationForm, OAuthError> {
    let body = body
        .filter(|_| has_media_type(headers, FORM_CONTENT_TYPE))
        .ok_or(OAuthError::InvalidRequest)?;
    serde_urlencoded::from_bytes(&body).map_err(|_| OAuthError::InvalidRequest)
}

async fn is_active_account(state: &AppState, user_id: ObjectId) -> Result<bool, OAuthError> {
    let user = state
        .users
        .find_by_id(user_id)
        .await
        .map_err(storage_failure)?
        .ok_or(OAuthError::InvalidRequest)?;
    Ok(user.status == AccountStatus::Active)
}

async fn allow(
    state: &AppState,
    oauth: &OAuthConfig,
    request_hash: &str,
    user_id: ObjectId,
) -> Result<Response, OAuthError> {
    let code = secure_token::generate();
    let grant = state
        .oauth_grants
        .confirm_request(request_hash, user_id, &secure_token::hash(&code))
        .await
        .map_err(storage_failure)?
        .ok_or(OAuthError::InvalidRequest)?;
    tracing::info!(
        user_id = %user_id,
        client_id = %grant.client_id,
        "Autorisation native confirmée : code émis"
    );
    redirect_to_client(oauth, &grant, ClientOutcome::Code(&code))
}

async fn decline(
    state: &AppState,
    oauth: &OAuthConfig,
    request_hash: &str,
    user_id: ObjectId,
    refusal: Refusal,
) -> Result<Response, OAuthError> {
    let grant = state
        .oauth_grants
        .deny_request(request_hash, user_id)
        .await
        .map_err(storage_failure)?
        .ok_or(OAuthError::InvalidRequest)?;
    match refusal {
        Refusal::ByUser => tracing::info!(
            user_id = %user_id,
            client_id = %grant.client_id,
            "Autorisation native refusée par l'utilisateur"
        ),
        Refusal::InactiveAccount => tracing::info!(
            user_id = %user_id,
            client_id = %grant.client_id,
            "Autorisation native refusée : compte non actif"
        ),
    }
    redirect_to_client(oauth, &grant, ClientOutcome::Error(ACCESS_DENIED))
}

fn redirect_to_client(
    oauth: &OAuthConfig,
    grant: &OAuthGrant,
    outcome: ClientOutcome<'_>,
) -> Result<Response, OAuthError> {
    let redirect_uri = oauth
        .client(&grant.client_id)
        .and_then(|client| client.declared_redirect_uri(&grant.redirect_uri))
        .ok_or(OAuthError::InvalidRequest)?;
    client_redirect(redirect_uri, outcome, Some(&grant.state))
}
