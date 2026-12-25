use crate::domain::terms::{TermsAcceptance, declared_version};
use crate::domain::user::{AccountStatus, User};
use crate::error::AppError;
use crate::repository::users::RepositoryError;
use crate::services::email_verification::VerificationLink;
use crate::services::password;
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
use validator::Validate;

#[derive(Deserialize, Validate)]
pub struct RegisterRequest {
    #[validate(length(min = 1, message = "le nom est requis"))]
    pub name: String,
    #[validate(email(message = "format d'email invalide"))]
    pub email: String,
    #[validate(custom(function = "crate::validation::validate_password_strength"))]
    pub password: String,

    #[serde(default)]
    pub accepted_terms_version: Option<String>,
}

pub async fn register(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    payload: Result<Json<RegisterRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let Json(request) = payload?;

    let registration_enabled = state
        .settings_repo
        .registration_enabled()
        .await
        .map_err(|_| AppError::Internal)?;
    if !registration_enabled {
        return Err(AppError::Forbidden("les inscriptions sont désactivées"));
    }

    validation::check(&request)?;
    if request.name.trim().is_empty() {
        return Err(AppError::Validation("le nom est requis".to_string()));
    }

    let accepted_version = declared_version(request.accepted_terms_version.as_deref())
        .ok_or(AppError::TermsNotAccepted)?;
    if accepted_version != state.settings.config.terms_version() {
        return Err(AppError::TermsVersionMismatch);
    }

    if state.email_verification_mailer.is_some() {
        let client_ip = state.trusted_proxies.resolve(peer, &headers);
        state.email_quota.enforce(client_ip)?;
    }

    let password_hash = password::hash(&request.password).map_err(|_| AppError::Internal)?;

    let mut user = User::new(
        &request.email,
        password_hash,
        state.settings.config.registration.default_roles.clone(),
    );
    user.name = request.name.trim().to_string();
    user.status = AccountStatus::PendingValidation;
    user.accept_terms(TermsAcceptance::now(accepted_version));
    let verification_link = state
        .email_verification_mailer
        .as_ref()
        .map(|mailer| VerificationLink::issue(mailer, &user.email));
    user.email_verification = verification_link
        .as_ref()
        .map(|link| link.verification().clone());

    let user_id = insert_user(&state, &user).await?;
    let email_verification_required = verification_link.is_some();
    if let Some(link) = verification_link {
        link.send();
    }

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "user_id": user_id.to_hex(),
            "email_verification_required": email_verification_required,
        })),
    ))
}

async fn insert_user(state: &AppState, user: &User) -> Result<ObjectId, AppError> {
    state.users.insert(user).await.map_err(|error| match error {
        RepositoryError::DuplicateEmail => AppError::Conflict("email déjà utilisé"),
        RepositoryError::Database(e) => {
            tracing::error!(error = %e, "Insertion utilisateur en échec");
            AppError::Internal
        }
    })
}
