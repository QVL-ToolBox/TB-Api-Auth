use crate::domain::user::normalize_email;
use crate::error::AppError;
use crate::middleware::auth::AuthUser;
use crate::services::{password, secure_token};
use crate::state::AppState;
use crate::validation;
use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use mongodb::bson::oid::ObjectId;
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;
use validator::Validate;

#[derive(Deserialize, Validate)]
pub struct ForgotRequest {
    #[validate(email(message = "format d'email invalide"))]
    pub email: String,
}

#[derive(Deserialize, Validate)]
pub struct ResetRequest {
    #[validate(length(min = 1, message = "token requis"))]
    pub token: String,
    #[validate(custom(function = "crate::validation::validate_password_strength"))]
    pub new_password: String,
}

#[derive(Deserialize, Validate)]
pub struct ChangePasswordRequest {
    #[validate(length(min = 1, message = "mot de passe actuel requis"))]
    pub current_password: String,
    #[validate(custom(function = "crate::validation::validate_password_strength"))]
    pub new_password: String,
}

pub async fn change(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    payload: Result<Json<ChangePasswordRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let Json(request) = payload?;
    validation::check(&request)?;

    let user_id = ObjectId::parse_str(&claims.sub).map_err(|_| AppError::InvalidToken)?;
    let user = state
        .users
        .find_by_id(user_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Lecture utilisateur en échec");
            AppError::Internal
        })?
        .ok_or(AppError::InvalidToken)?;

    if !state
        .password_checker
        .verify_on_blocking_pool(request.current_password, user.password_hash)
        .await
    {
        return Err(AppError::Unauthorized);
    }

    let password_hash = password::hash(&request.new_password).map_err(|_| AppError::Internal)?;
    if !state
        .users
        .update_password(user_id, &password_hash)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Mise à jour du mot de passe en échec");
            AppError::Internal
        })?
    {
        return Err(AppError::InvalidToken);
    }

    if let Err(e) = state.refresh_tokens.revoke_all_for_user(user_id).await {
        tracing::error!(error = %e, "Révocation des refresh tokens en échec");
    }

    tracing::info!(user_id = %user_id, "Mot de passe changé");
    Ok((
        StatusCode::OK,
        Json(json!({ "message": "Mot de passe changé." })),
    ))
}

pub async fn forgot(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    payload: Result<Json<ForgotRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let Json(request) = payload?;
    validation::check(&request)?;

    let client_ip = state.trusted_proxies.resolve(peer, &headers);
    state
        .rate_limiters
        .forgot
        .enforce(format!("{client_ip}|{}", normalize_email(&request.email)))?;

    send_reset_link(&state, &request.email).await?;

    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "message": "Si un compte existe pour cet email, un lien de réinitialisation a été envoyé."
        })),
    ))
}

async fn send_reset_link(state: &AppState, email: &str) -> Result<(), AppError> {
    let Some(mailer) = &state.password_reset_mailer else {
        return Ok(());
    };
    let Some(user) = state.users.find_by_email(email).await.map_err(|e| {
        tracing::error!(error = %e, "Recherche utilisateur en échec");
        AppError::Internal
    })?
    else {
        return Ok(());
    };
    let user_id = user.id.ok_or(AppError::Internal)?;
    let token = secure_token::generate();

    state
        .reset_tokens
        .replace_for_user(user_id, &secure_token::hash(&token), mailer.token_ttl())
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Enregistrement du token de reset en échec");
            AppError::Internal
        })?;

    let mailer = Arc::clone(mailer);
    let recipient = user.email;
    tokio::spawn(async move {
        mailer.send_link(&recipient, &token).await;
    });
    Ok(())
}

pub async fn reset(
    State(state): State<AppState>,
    payload: Result<Json<ResetRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let Json(request) = payload?;

    validation::check(&request)?;

    let consumed = state
        .reset_tokens
        .consume(&secure_token::hash(&request.token))
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Consommation du token de reset en échec");
            AppError::Internal
        })?
        .ok_or_else(|| AppError::Validation("token invalide ou expiré".to_string()))?;

    let password_hash = password::hash(&request.new_password).map_err(|_| AppError::Internal)?;
    let updated = state
        .users
        .update_password(consumed.user_id, &password_hash)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Mise à jour du mot de passe en échec");
            AppError::Internal
        })?;

    if !updated {
        return Err(AppError::Validation("token invalide ou expiré".to_string()));
    }

    if let Err(e) = state
        .refresh_tokens
        .revoke_all_for_user(consumed.user_id)
        .await
    {
        tracing::error!(error = %e, "Révocation des refresh tokens en échec");
    }

    tracing::info!(user_id = %consumed.user_id, "Mot de passe réinitialisé");
    Ok((
        StatusCode::OK,
        Json(json!({ "message": "Mot de passe réinitialisé." })),
    ))
}
