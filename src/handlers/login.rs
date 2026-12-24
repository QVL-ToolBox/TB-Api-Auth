use crate::domain::terms::TermsAcceptance;
use crate::domain::user::{AccountStatus, User, normalize_email};
use crate::error::AppError;
use crate::handlers::cookie_session::{
    Session, cookie_client, into_cookie_session, read_device_secret,
};
use crate::handlers::session::{Origin, ensure_login_device_allowed, open_session};
use crate::state::AppState;
use crate::validation;
use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use serde::Deserialize;
use std::net::SocketAddr;
use validator::Validate;

#[derive(Deserialize, Validate)]
pub struct LoginRequest {
    #[validate(email(message = "format d'email invalide"))]
    pub email: String,
    #[validate(length(min = 1, message = "mot de passe requis"))]
    pub password: String,

    #[serde(default)]
    pub accepted_terms_version: Option<String>,
}

pub async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    payload: Result<Json<LoginRequest>, JsonRejection>,
) -> Result<Session, AppError> {
    let Json(mut request) = payload?;
    validation::check(&request)?;

    let client_ip = state.trusted_proxies.resolve(peer, &headers);
    state
        .rate_limiters
        .login
        .enforce(format!("{client_ip}|{}", normalize_email(&request.email)))?;

    let accepted_terms_version = request
        .accepted_terms_version
        .take()
        .filter(|version| !version.trim().is_empty());
    let mut user = authenticate(&state, request).await?;
    let device_secret = read_device_secret(&state, &headers);
    if let Some(accepted_version) = accepted_terms_version.as_deref() {
        accept_updated_terms(
            &state,
            &mut user,
            accepted_version,
            device_secret.as_deref(),
        )
        .await?;
    }
    let client = cookie_client(&headers, client_ip, device_secret.as_deref());
    let issued = open_session(&state, &user, Origin::Login, client).await?;
    record_login_event(&state, &user).await;
    Ok(into_cookie_session(&state, issued))
}

async fn authenticate(state: &AppState, request: LoginRequest) -> Result<User, AppError> {
    let user = state
        .users
        .find_by_email(&request.email)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Recherche utilisateur en échec");
            AppError::Internal
        })?;

    let stored_hash = user.as_ref().and_then(|user| user.password_hash.clone());
    let password_matches = state
        .password_checker
        .verify_on_blocking_pool(request.password, stored_hash)
        .await;

    user.filter(|_| password_matches)
        .ok_or(AppError::Unauthorized)
}

async fn accept_updated_terms(
    state: &AppState,
    user: &mut User,
    accepted_version: &str,
    device_secret: Option<&str>,
) -> Result<(), AppError> {
    let config = &state.settings.config;
    if user.status != AccountStatus::Active || !config.outdated_terms(user) {
        return Ok(());
    }
    if accepted_version != config.terms_version() {
        return Err(AppError::TermsVersionMismatch);
    }
    ensure_login_device_allowed(user, device_secret)?;

    let user_id = user.id.ok_or(AppError::Internal)?;
    let acceptance = TermsAcceptance::now(accepted_version);
    state
        .users
        .record_terms_acceptance(user_id, &acceptance)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Enregistrement de l'acceptation des CGU en échec");
            AppError::Internal
        })?;
    tracing::info!(
        user_id = %user_id,
        terms_version = %acceptance.version,
        "Nouvelle version des CGU acceptée"
    );
    user.accept_terms(acceptance);
    Ok(())
}

async fn record_login_event(state: &AppState, user: &User) {
    let Some(user_id) = user.id else { return };
    let config = &state.settings.config;
    let portals: Vec<String> = user
        .roles
        .iter()
        .filter(|role| config.portal(role).is_some())
        .cloned()
        .collect();
    if let Err(e) = state.login_events.record(user_id, &portals).await {
        tracing::warn!(error = %e, "Enregistrement de l'événement de connexion en échec");
    }
}
