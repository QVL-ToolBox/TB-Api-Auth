use crate::domain::user::{AccountStatus, User};
use crate::error::AppError;
use crate::handlers::me::{MeResponse, profile};
use crate::middleware::auth::{ADMIN_ROLE, PortalAdmin};
use crate::repository::users::RepositoryError;
use crate::services::jwt::Claims;
use crate::services::password;
use crate::state::AppState;
use crate::validation;
use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use mongodb::bson::oid::ObjectId;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use validator::{Validate, ValidationError};

fn validate_role_names(roles: &[String]) -> Result<(), ValidationError> {
    if roles.iter().any(|role| role.trim().is_empty()) {
        let mut error = ValidationError::new("role_empty");
        error.message = Some(Cow::Borrowed("les rôles ne peuvent pas être vides"));
        return Err(error);
    }
    Ok(())
}

const DEFAULT_LIMIT: i64 = 20;
const MAX_LIMIT: i64 = 100;

#[derive(Deserialize)]
pub struct ListQuery {
    pub page: Option<u64>,
    pub limit: Option<i64>,

    pub email: Option<String>,

    pub status: Option<String>,
}

#[derive(Serialize)]
pub struct UserListResponse {
    pub users: Vec<MeResponse>,
    pub page: u64,
    pub limit: i64,
    pub total: u64,
}

struct Pagination {
    page: u64,
    limit: i64,
    skip: u64,
}

fn paginate(page: Option<u64>, limit: Option<i64>) -> Pagination {
    let page = page.unwrap_or(1).max(1);
    let limit = limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let skip = (page - 1) * limit as u64;
    Pagination { page, limit, skip }
}

async fn paginated_users(
    state: &AppState,
    pagination: Pagination,
    email: Option<&str>,
    status: Option<AccountStatus>,
    failure_context: &'static str,
) -> Result<Json<UserListResponse>, AppError> {
    let (users, total) = state
        .users
        .list(pagination.skip, pagination.limit, email, status)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "{}", failure_context);
            AppError::Internal
        })?;

    Ok(Json(UserListResponse {
        users: users.into_iter().map(profile).collect(),
        page: pagination.page,
        limit: pagination.limit,
        total,
    }))
}

pub async fn list_users(
    State(state): State<AppState>,
    PortalAdmin(_admin): PortalAdmin,
    Query(query): Query<ListQuery>,
) -> Result<Json<UserListResponse>, AppError> {
    let status = query.status.as_deref().map(parse_status).transpose()?;
    paginated_users(
        &state,
        paginate(query.page, query.limit),
        query.email.as_deref(),
        status,
        "Liste des utilisateurs en échec",
    )
    .await
}

pub async fn list_pending(
    State(state): State<AppState>,
    PortalAdmin(_admin): PortalAdmin,
    Query(query): Query<ListQuery>,
) -> Result<Json<UserListResponse>, AppError> {
    paginated_users(
        &state,
        paginate(query.page, query.limit),
        None,
        Some(AccountStatus::PendingValidation),
        "Liste des comptes en attente en échec",
    )
    .await
}

#[derive(Deserialize, Validate)]
pub struct UpdateRolesRequest {
    #[validate(custom(function = "validate_role_names"))]
    pub roles: Vec<String>,
}

pub async fn update_roles(
    State(state): State<AppState>,
    PortalAdmin(admin): PortalAdmin,
    Path(id): Path<String>,
    payload: Result<Json<UpdateRolesRequest>, JsonRejection>,
) -> Result<Json<MeResponse>, AppError> {
    let Json(request) = payload?;
    validation::check(&request)?;

    for role in &request.roles {
        let exists = state.roles.exists(role).await.map_err(|e| {
            tracing::error!(error = %e, "Vérification du rôle en échec");
            AppError::Internal
        })?;
        if !exists {
            return Err(AppError::Validation(format!(
                "rôle inexistant dans le catalogue : {role}"
            )));
        }
    }

    let user_id = parse_target_id(&id)?;
    let write_roles = || replace_roles(&state, user_id, &request.roles);
    if grants_admin(&request.roles) {
        write_roles().await?;
    } else {
        withdraw_admin_access(&state, user_id, write_roles).await?;
    }

    tracing::info!(
        admin_id = %admin.sub,
        target_id = %user_id,
        roles = ?request.roles,
        "Admin : rôles remplacés"
    );

    load_profile(&state, user_id).await
}

#[derive(Deserialize, Validate)]
pub struct UpdateWhitelistRequest {
    pub whitelist_only: bool,
}

pub async fn update_whitelist(
    State(state): State<AppState>,
    PortalAdmin(admin): PortalAdmin,
    Path(id): Path<String>,
    payload: Result<Json<UpdateWhitelistRequest>, JsonRejection>,
) -> Result<Json<MeResponse>, AppError> {
    let Json(request) = payload?;
    validation::check(&request)?;

    let user_id = parse_target_id(&id)?;

    if request.whitelist_only {
        let user = find_target(&state, user_id).await?;
        if user.devices.is_empty() {
            return Err(AppError::Validation(
                "restreindre aux appareils autorisés sans aucun appareil reconnu verrouillerait le compte définitivement"
                    .to_string(),
            ));
        }
    }

    let updated = state
        .users
        .update_whitelist(user_id, request.whitelist_only)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Mise à jour de la whitelist en échec");
            AppError::Internal
        })?;
    if !updated {
        return Err(AppError::NotFound("utilisateur inconnu"));
    }

    tracing::info!(
        admin_id = %admin.sub,
        target_id = %user_id,
        whitelist_only = request.whitelist_only,
        "Admin : restriction aux appareils autorisés mise à jour"
    );

    load_profile(&state, user_id).await
}

pub async fn delete_device(
    State(state): State<AppState>,
    PortalAdmin(admin): PortalAdmin,
    Path((id, device_id)): Path<(String, String)>,
) -> Result<Json<MeResponse>, AppError> {
    let user_id = parse_target_id(&id)?;
    let user = find_target(&state, user_id).await?;

    if user.whitelist_only && user.devices.len() <= 1 {
        return Err(AppError::Validation(
            "retirer le dernier appareil d'un compte restreint le verrouillerait définitivement"
                .to_string(),
        ));
    }

    let removed = state
        .users
        .remove_device(user_id, &device_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Révocation de l'appareil en échec");
            AppError::Internal
        })?;
    if !removed {
        return Err(AppError::NotFound("appareil inconnu"));
    }

    tracing::info!(
        admin_id = %admin.sub,
        target_id = %user_id,
        device_id = %device_id,
        "Admin : appareil révoqué"
    );

    load_profile(&state, user_id).await
}

#[derive(Deserialize, Validate)]
pub struct UpdateStatusRequest {
    pub status: AccountStatus,
}

pub async fn update_status(
    State(state): State<AppState>,
    PortalAdmin(admin): PortalAdmin,
    Path(id): Path<String>,
    payload: Result<Json<UpdateStatusRequest>, JsonRejection>,
) -> Result<Json<MeResponse>, AppError> {
    let Json(request) = payload?;
    validation::check(&request)?;

    let user_id = parse_target_id(&id)?;
    let write_status = || change_status(&state, user_id, request.status);
    if request.status == AccountStatus::Active {
        write_status().await?;
    } else {
        ensure_not_self(&admin, user_id)?;
        withdraw_admin_access(&state, user_id, write_status).await?;
        revoke_sessions(&state, user_id).await;
    }

    tracing::info!(
        admin_id = %admin.sub,
        target_id = %user_id,
        status = ?request.status,
        "Admin : statut du compte modifié"
    );

    load_profile(&state, user_id).await
}

#[derive(Deserialize, Validate)]
pub struct UpdateUserRequest {
    #[validate(length(min = 1, message = "le nom est requis"))]
    pub name: String,
    #[validate(email(message = "format d'email invalide"))]
    pub email: String,
}

pub async fn update_user(
    State(state): State<AppState>,
    PortalAdmin(admin): PortalAdmin,
    Path(id): Path<String>,
    payload: Result<Json<UpdateUserRequest>, JsonRejection>,
) -> Result<Json<MeResponse>, AppError> {
    let Json(request) = payload?;
    request
        .validate()
        .map_err(|_| AppError::Validation("nom ou email invalide".to_string()))?;
    if request.name.trim().is_empty() {
        return Err(AppError::Validation("le nom est requis".to_string()));
    }

    let user_id = parse_target_id(&id)?;
    let email = request.email.trim().to_lowercase();
    match state.users.update_email(user_id, &email).await {
        Ok(true) => {}
        Ok(false) => return Err(AppError::NotFound("utilisateur inconnu")),
        Err(RepositoryError::DuplicateEmail) => {
            return Err(AppError::Conflict("email déjà utilisé"));
        }
        Err(RepositoryError::Database(e)) => {
            tracing::error!(error = %e, "Mise à jour de l'email (admin) en échec");
            return Err(AppError::Internal);
        }
    }

    state
        .users
        .update_name(user_id, request.name.trim())
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Mise à jour du nom (admin) en échec");
            AppError::Internal
        })?;

    tracing::info!(admin_id = %admin.sub, target_id = %user_id, "Admin : profil modifié");
    load_profile(&state, user_id).await
}

pub async fn get_user(
    State(state): State<AppState>,
    PortalAdmin(_admin): PortalAdmin,
    Path(id): Path<String>,
) -> Result<Json<MeResponse>, AppError> {
    let user_id = parse_target_id(&id)?;
    load_profile(&state, user_id).await
}

pub async fn delete_user(
    State(state): State<AppState>,
    PortalAdmin(admin): PortalAdmin,
    Path(id): Path<String>,
) -> Result<StatusCode, AppError> {
    let user_id = parse_target_id(&id)?;
    ensure_not_self(&admin, user_id)?;
    withdraw_admin_access(&state, user_id, || delete_account(&state, user_id)).await?;

    tracing::info!(admin_id = %admin.sub, target_id = %user_id, "Admin : compte supprimé");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Validate)]
pub struct UpdatePasswordRequest {
    #[validate(custom(function = "crate::validation::validate_password_strength"))]
    pub password: String,
}

pub async fn update_password(
    State(state): State<AppState>,
    PortalAdmin(admin): PortalAdmin,
    Path(id): Path<String>,
    payload: Result<Json<UpdatePasswordRequest>, JsonRejection>,
) -> Result<StatusCode, AppError> {
    let Json(request) = payload?;
    validation::check(&request)?;

    let user_id = parse_target_id(&id)?;
    let hash = password::hash(&request.password).map_err(|_| AppError::Internal)?;
    let updated = state
        .users
        .update_password(user_id, &hash)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Réinitialisation du mot de passe en échec");
            AppError::Internal
        })?;
    if !updated {
        return Err(AppError::NotFound("utilisateur inconnu"));
    }

    tracing::info!(admin_id = %admin.sub, target_id = %user_id, "Admin : mot de passe réinitialisé");
    Ok(StatusCode::NO_CONTENT)
}

fn parse_status(raw: &str) -> Result<AccountStatus, AppError> {
    match raw {
        "active" => Ok(AccountStatus::Active),
        "disabled" => Ok(AccountStatus::Disabled),
        "pending_validation" | "pending" => Ok(AccountStatus::PendingValidation),
        other => Err(AppError::Validation(format!("statut inconnu : {other}"))),
    }
}

fn parse_target_id(id: &str) -> Result<ObjectId, AppError> {
    ObjectId::parse_str(id).map_err(|_| AppError::NotFound("utilisateur inconnu"))
}

async fn find_target(state: &AppState, user_id: ObjectId) -> Result<User, AppError> {
    state
        .users
        .find_by_id(user_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Lecture utilisateur en échec");
            AppError::Internal
        })?
        .ok_or(AppError::NotFound("utilisateur inconnu"))
}

async fn load_profile(state: &AppState, user_id: ObjectId) -> Result<Json<MeResponse>, AppError> {
    let user = find_target(state, user_id).await?;
    Ok(Json(profile(user)))
}

fn grants_admin(roles: &[String]) -> bool {
    roles.iter().any(|role| role == ADMIN_ROLE)
}

fn is_active_admin(user: &User) -> bool {
    user.status == AccountStatus::Active && grants_admin(&user.roles)
}

fn ensure_not_self(admin: &Claims, target_id: ObjectId) -> Result<(), AppError> {
    if admin.sub == target_id.to_hex() {
        return Err(AppError::SelfModification);
    }
    Ok(())
}

async fn withdraw_admin_access<F, Fut>(
    state: &AppState,
    target_id: ObjectId,
    withdraw: F,
) -> Result<(), AppError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<(), AppError>>,
{
    let _guard = state.users.lock_admin_withdrawals().await;
    ensure_not_last_admin(state, target_id).await?;
    withdraw().await
}

async fn ensure_not_last_admin(state: &AppState, target_id: ObjectId) -> Result<(), AppError> {
    let target = find_target(state, target_id).await?;
    if !is_active_admin(&target) {
        return Ok(());
    }
    let other_active_admins = state
        .users
        .count_other_active_with_role(ADMIN_ROLE, target_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Comptage des administrateurs actifs en échec");
            AppError::Internal
        })?;
    if other_active_admins == 0 {
        return Err(AppError::LastAdmin);
    }
    Ok(())
}

async fn replace_roles(
    state: &AppState,
    user_id: ObjectId,
    roles: &[String],
) -> Result<(), AppError> {
    let updated = state
        .users
        .update_roles(user_id, roles)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Mise à jour des rôles en échec");
            AppError::Internal
        })?;
    require_found(updated)
}

async fn change_status(
    state: &AppState,
    user_id: ObjectId,
    status: AccountStatus,
) -> Result<(), AppError> {
    let updated = state
        .users
        .update_status(user_id, status)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Mise à jour du statut en échec");
            AppError::Internal
        })?;
    require_found(updated)
}

async fn delete_account(state: &AppState, user_id: ObjectId) -> Result<(), AppError> {
    let deleted = state.users.delete(user_id).await.map_err(|e| {
        tracing::error!(error = %e, "Suppression du compte en échec");
        AppError::Internal
    })?;
    require_found(deleted)
}

async fn revoke_sessions(state: &AppState, user_id: ObjectId) {
    if let Err(e) = state.refresh_tokens.revoke_all_for_user(user_id).await {
        tracing::error!(error = %e, "Révocation des refresh tokens en échec");
    }
}

fn require_found(found: bool) -> Result<(), AppError> {
    if found {
        Ok(())
    } else {
        Err(AppError::NotFound("utilisateur inconnu"))
    }
}
