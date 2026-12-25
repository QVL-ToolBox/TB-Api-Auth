use crate::error::AppError;
use crate::services::email_verification::VerificationLink;
use crate::services::secure_token;
use crate::state::AppState;
use crate::validation;
use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use validator::Validate;

#[derive(Deserialize, Validate)]
pub struct VerifyEmailRequest {
    #[validate(length(min = 1, message = "token requis"))]
    pub token: String,
}

#[derive(Deserialize, Validate)]
pub struct ResendRequest {
    #[validate(email(message = "format d'email invalide"))]
    pub email: String,
}

pub async fn verify(
    State(state): State<AppState>,
    payload: Result<Json<VerifyEmailRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let Json(request) = payload?;
    validation::check(&request)?;

    let activated = state
        .users
        .activate_by_email_verification(&secure_token::hash(&request.token))
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Activation du compte par email en échec");
            AppError::Internal
        })?
        .ok_or_else(AppError::invalid_link_token)?;

    if let Some(user_id) = activated.id {
        tracing::info!(user_id = %user_id, "Adresse email vérifiée : compte activé");
    }
    Ok((
        StatusCode::OK,
        Json(json!({ "message": "Adresse email vérifiée, compte activé." })),
    ))
}

pub async fn resend(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    payload: Result<Json<ResendRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let Json(request) = payload?;
    validation::check(&request)?;

    let client_ip = state.trusted_proxies.resolve(peer, &headers);
    state
        .rate_limiters
        .email_verification
        .enforce_for_email(client_ip, &request.email)?;
    state.email_quota.enforce(client_ip)?;

    renew_link(&state, &request.email).await?;

    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "message": "Si un compte attend la vérification de cet email, un nouveau lien a été envoyé."
        })),
    ))
}

async fn renew_link(state: &AppState, email: &str) -> Result<(), AppError> {
    let Some(mailer) = &state.email_verification_mailer else {
        return Ok(());
    };
    let link = VerificationLink::issue(mailer, email);
    let renewed = state
        .users
        .renew_email_verification(link.verification())
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Renouvellement du lien de vérification en échec");
            AppError::Internal
        })?;
    if renewed {
        link.send();
    }
    Ok(())
}
