use super::browser_session_user;
use super::error::{OAuthError, storage_failure};
use super::page::ConfirmationPage;
use super::query::QueryParams;
use super::redirect::{
    ACCESS_DENIED, ClientOutcome, INVALID_REQUEST, UNSUPPORTED_RESPONSE_TYPE, client_redirect,
    found, percent_encode,
};
use crate::config::oauth::{OAuthClientConfig, OAuthConfig};
use crate::domain::user::{AccountStatus, User};
use crate::error::AppError;
use crate::repository::oauth_grants::AuthorizationRequest;
use crate::services::revocation::clean_up_if_account_deleted;
use crate::services::secure_token;
use crate::state::AppState;
use axum::Extension;
use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use std::sync::Arc;

const RESPONSE_TYPE_CODE: &str = "code";
const CODE_CHALLENGE_METHOD_S256: &str = "S256";
const CODE_CHALLENGE_LENGTH: usize = 43;
const MAX_STATE_CHARS: usize = 512;

struct AuthorizationParams<'a> {
    client: &'a OAuthClientConfig,
    redirect_uri: &'a str,
    code_challenge: &'a str,
    state: &'a str,
}

struct RequestRejection<'a> {
    error: &'static str,
    state: Option<&'a str>,
}

pub async fn authorize(
    State(state): State<AppState>,
    Extension(oauth): Extension<Arc<OAuthConfig>>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Result<Response, OAuthError> {
    let oauth: &OAuthConfig = &oauth;
    let query = query.unwrap_or_default();
    let params = QueryParams::parse(&query).ok_or(OAuthError::InvalidRequest)?;
    let (client, redirect_uri) =
        registered_client(oauth, &params).ok_or(OAuthError::InvalidRequest)?;
    let request = match validate_request(&params, client, redirect_uri) {
        Ok(request) => request,
        Err(rejection) => {
            return client_redirect(
                redirect_uri,
                ClientOutcome::Error(rejection.error),
                rejection.state,
            );
        }
    };
    let Some(user) = signed_in_user(&state, &headers).await? else {
        return found(login_location(oauth, &query));
    };
    if user.status != AccountStatus::Active {
        return client_redirect(
            redirect_uri,
            ClientOutcome::Error(ACCESS_DENIED),
            Some(request.state),
        );
    }
    if state.settings.config.outdated_terms(&user) {
        return found(login_location(oauth, &query));
    }
    show_confirmation(&state, oauth, request, &user).await
}

fn registered_client<'a>(
    oauth: &'a OAuthConfig,
    params: &QueryParams,
) -> Option<(&'a OAuthClientConfig, &'a str)> {
    let client = oauth.client(params.get("client_id")?)?;
    let redirect_uri = client.declared_redirect_uri(params.get("redirect_uri")?)?;
    Some((client, redirect_uri))
}

fn validate_request<'a>(
    params: &'a QueryParams,
    client: &'a OAuthClientConfig,
    redirect_uri: &'a str,
) -> Result<AuthorizationParams<'a>, RequestRejection<'a>> {
    let state = params.get("state").filter(|state| is_valid_state(state));
    if params.get("response_type") != Some(RESPONSE_TYPE_CODE) {
        return Err(RequestRejection {
            error: UNSUPPORTED_RESPONSE_TYPE,
            state,
        });
    }
    let code_challenge = params
        .get("code_challenge")
        .filter(|challenge| is_valid_code_challenge(challenge));
    let uses_s256 = params.get("code_challenge_method") == Some(CODE_CHALLENGE_METHOD_S256);
    match (code_challenge, state) {
        (Some(code_challenge), Some(state)) if uses_s256 => Ok(AuthorizationParams {
            client,
            redirect_uri,
            code_challenge,
            state,
        }),
        _ => Err(RequestRejection {
            error: INVALID_REQUEST,
            state,
        }),
    }
}

fn is_valid_state(state: &str) -> bool {
    !state.is_empty() && state.chars().count() <= MAX_STATE_CHARS
}

fn is_valid_code_challenge(challenge: &str) -> bool {
    challenge.len() == CODE_CHALLENGE_LENGTH
        && challenge
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

async fn signed_in_user(state: &AppState, headers: &HeaderMap) -> Result<Option<User>, OAuthError> {
    let Some(user_id) = browser_session_user(state, headers).await else {
        return Ok(None);
    };
    state
        .users
        .find_by_id(user_id)
        .await
        .map_err(storage_failure)
}

fn login_location(oauth: &OAuthConfig, query: &str) -> String {
    let authorize_target = format!("{}?{query}", oauth.authorize_path);
    format!(
        "{}?redirect={}",
        oauth.login_url,
        percent_encode(&authorize_target)
    )
}

async fn show_confirmation(
    state: &AppState,
    oauth: &OAuthConfig,
    request: AuthorizationParams<'_>,
    user: &User,
) -> Result<Response, OAuthError> {
    let user_id = user.id.ok_or(AppError::Internal)?;
    let request_id = secure_token::generate();
    let grant = state
        .oauth_grants
        .replace_pending_request(
            secure_token::hash(&request_id),
            AuthorizationRequest {
                user_id,
                client_id: request.client.client_id.clone(),
                redirect_uri: request.redirect_uri.to_string(),
                code_challenge: request.code_challenge.to_string(),
                state: request.state.to_string(),
            },
        )
        .await
        .map_err(storage_failure)?;
    if clean_up_if_account_deleted(state, user_id).await? {
        return Err(OAuthError::InvalidRequest);
    }
    Ok(ConfirmationPage {
        client_name: &request.client.name,
        account_email: &user.email,
        form_action: &oauth.authorize_path,
        request_id: &request_id,
        redirect_uri: &grant.redirect_uri,
    }
    .into_response())
}
