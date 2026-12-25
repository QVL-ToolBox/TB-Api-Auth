use crate::domain::terms::TermsAcceptance;
use crate::domain::user::{AccountStatus, User};
use crate::error::AppError;
use crate::handlers::cookie_session::expired_cookies;
use crate::handlers::me::{DeviceResponse, MeResponse, horodatage, load_user, profile};
use crate::handlers::session::refusal_for_account;
use crate::middleware::auth::AuthUser;
use crate::repository::login_events::LoginEvent;
use crate::services::account_erasure::erase_account;
use crate::services::jwt::Claims;
use crate::state::AppState;
use crate::validation;
use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::header;
use axum::response::IntoResponse;
use mongodb::bson::DateTime;
use mongodb::bson::oid::ObjectId;
use serde::{Deserialize, Serialize};
use validator::Validate;

const EXPORT_DISPOSITION: &str = "attachment; filename=\"account-export.json\"";

#[derive(Deserialize, Validate)]
pub struct PasswordConfirmation {
    #[validate(length(min = 1, message = "mot de passe requis"))]
    pub password: String,
}

#[derive(Serialize)]
pub struct AccountExport {
    pub exported_at: String,
    pub service: String,
    pub profile: ExportedProfile,
    pub terms_acceptances: Vec<ExportedTermsAcceptance>,
    pub devices: Vec<DeviceResponse>,
    pub logins: Vec<ExportedLogin>,
    pub other_services: Vec<String>,
}

#[derive(Serialize)]
pub struct ExportedProfile {
    pub user_id: String,
    pub name: String,
    pub email: String,
    pub roles: Vec<String>,
    pub status: AccountStatus,
    pub whitelist_only: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Serialize)]
pub struct ExportedTermsAcceptance {
    pub version: String,
    pub accepted_at: String,
}

impl From<TermsAcceptance> for ExportedTermsAcceptance {
    fn from(acceptance: TermsAcceptance) -> Self {
        Self {
            version: acceptance.version,
            accepted_at: horodatage(acceptance.accepted_at),
        }
    }
}

#[derive(Serialize)]
pub struct ExportedLogin {
    pub at: String,
    pub portals: Vec<String>,
}

impl From<LoginEvent> for ExportedLogin {
    fn from(event: LoginEvent) -> Self {
        Self {
            at: horodatage(event.created_at),
            portals: event.portals,
        }
    }
}

pub async fn export(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    payload: Result<Json<PasswordConfirmation>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let (user_id, user) = confirm_identity(&state, &claims, payload).await?;
    let logins = state
        .login_events
        .list_for_user(user_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Lecture de l'historique des connexions en échec");
            AppError::Internal
        })?;
    let export = account_export(&state, user, logins);

    tracing::info!(user_id = %user_id, "Données du compte exportées");
    Ok((
        [
            (header::CONTENT_DISPOSITION, EXPORT_DISPOSITION),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Json(export),
    ))
}

pub async fn delete(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    payload: Result<Json<PasswordConfirmation>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let (user_id, _) = confirm_identity(&state, &claims, payload).await?;
    let report = erase_account(&state, user_id)
        .await
        .map_err(session_of_deleted_account)?;

    let token_config = &state.settings.config.token;
    let expired = expired_cookies(
        &state,
        [
            token_config.access_cookie_name(),
            token_config.refresh_cookie_name(),
            token_config.device_cookie_name(),
        ],
    );
    Ok((expired, Json(report)))
}

async fn confirm_identity(
    state: &AppState,
    claims: &Claims,
    payload: Result<Json<PasswordConfirmation>, JsonRejection>,
) -> Result<(ObjectId, User), AppError> {
    let Json(request) = payload?;
    validation::check(&request)?;
    state
        .rate_limiters
        .personal_data
        .enforce(claims.sub.clone())?;

    let user = load_user(state, &claims.sub).await?;
    let user_id = user.id.ok_or(AppError::Internal)?;
    if !state
        .password_checker
        .verify_on_blocking_pool(request.password, user.password_hash.clone())
        .await
    {
        tracing::info!(user_id = %user_id, "Données personnelles : mot de passe refusé");
        return Err(AppError::InvalidPassword);
    }
    match refusal_for_account(state, &user) {
        Some(refusal) => Err(refusal),
        None => Ok((user_id, user)),
    }
}

fn session_of_deleted_account(error: AppError) -> AppError {
    match error {
        AppError::NotFound(_) => AppError::InvalidToken,
        other => other,
    }
}

fn account_export(state: &AppState, user: User, logins: Vec<LoginEvent>) -> AccountExport {
    let config = &state.settings.config;
    let terms_acceptances = user.terms_history();
    let updated_at = horodatage(user.updated_at);
    let MeResponse {
        user_id,
        name,
        email,
        roles,
        status,
        whitelist_only,
        devices,
        created_at,
    } = profile(user);

    AccountExport {
        exported_at: horodatage(DateTime::now()),
        service: config.project.name.clone(),
        profile: ExportedProfile {
            user_id,
            name,
            email,
            roles,
            status,
            whitelist_only,
            created_at,
            updated_at,
        },
        terms_acceptances: terms_acceptances.into_iter().map(Into::into).collect(),
        devices,
        logins: logins.into_iter().map(Into::into).collect(),
        other_services: config.other_services(),
    }
}
