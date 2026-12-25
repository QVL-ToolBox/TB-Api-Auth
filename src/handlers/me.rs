use crate::domain::user::{AccountStatus, User};
use crate::error::AppError;
use crate::middleware::auth::AuthUser;
use crate::repository::users::RepositoryError;
use crate::services::revocation;
use crate::state::AppState;
use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use mongodb::bson::oid::ObjectId;
use serde::{Deserialize, Serialize};
use validator::Validate;

#[derive(Serialize)]
pub struct MeResponse {
    pub user_id: String,
    pub name: String,
    pub email: String,
    pub roles: Vec<String>,

    pub status: AccountStatus,
    pub whitelist_only: bool,

    pub devices: Vec<DeviceResponse>,
    pub created_at: String,
}

#[derive(Serialize)]
pub struct DeviceResponse {
    pub id: String,
    pub label: String,
    pub first_seen: String,
    pub last_seen: String,
    pub last_ip: Option<String>,
}

#[derive(Deserialize, Validate)]
pub struct UpdateMeRequest {
    #[validate(email(message = "format d'email invalide"))]
    pub email: String,
}

pub async fn get_me(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
) -> Result<Json<MeResponse>, AppError> {
    let user = load_active_user(&state, &claims.sub).await?;
    Ok(Json(profile(user)))
}

pub async fn update_me(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    payload: Result<Json<UpdateMeRequest>, JsonRejection>,
) -> Result<Json<MeResponse>, AppError> {
    let Json(request) = payload?;
    request
        .validate()
        .map_err(|_| AppError::Validation("format d'email invalide".to_string()))?;

    load_active_user(&state, &claims.sub).await?;
    let id = parse_user_id(&claims.sub)?;
    let email = request.email.trim().to_lowercase();

    match state.users.update_email(id, &email).await {
        Ok(true) => {}

        Ok(false) => return Err(AppError::InvalidToken),
        Err(RepositoryError::DuplicateEmail) => {
            return Err(AppError::Conflict("email déjà utilisé"));
        }
        Err(RepositoryError::Database(e)) => {
            tracing::error!(error = %e, "Mise à jour de l'email en échec");
            return Err(AppError::Internal);
        }
    }

    let user = load_active_user(&state, &claims.sub).await?;
    Ok(Json(profile(user)))
}

pub async fn delete_device(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(device_id): Path<String>,
) -> Result<Json<MeResponse>, AppError> {
    let mut user = load_active_user(&state, &claims.sub).await?;
    if !user.has_device(&device_id) {
        return Err(AppError::NotFound("appareil inconnu"));
    }
    revocation::withdraw_device(&state, &user, &device_id).await?;
    user.devices.retain(|device| device.id != device_id);
    Ok(Json(profile(user)))
}

pub async fn load_active_user(state: &AppState, sub: &str) -> Result<User, AppError> {
    let user = load_user(state, sub).await?;
    if user.status == AccountStatus::Active {
        Ok(user)
    } else {
        Err(AppError::InvalidToken)
    }
}

pub async fn load_user(state: &AppState, sub: &str) -> Result<User, AppError> {
    let id = parse_user_id(sub)?;
    state
        .users
        .find_by_id(id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Lecture du profil en échec");
            AppError::Internal
        })?
        .ok_or(AppError::InvalidToken)
}

fn parse_user_id(sub: &str) -> Result<ObjectId, AppError> {
    ObjectId::parse_str(sub).map_err(|_| AppError::InvalidToken)
}

pub fn profile(user: User) -> MeResponse {
    let mut devices = user.devices;
    devices.sort_by_key(|device| std::cmp::Reverse(device.last_seen));

    MeResponse {
        user_id: user.id.map(|id| id.to_hex()).unwrap_or_default(),
        name: user.name,
        email: user.email,
        roles: user.roles,
        status: user.status,
        whitelist_only: user.whitelist_only,
        devices: devices
            .into_iter()
            .map(|device| DeviceResponse {
                id: device.id,
                label: device.label,
                first_seen: horodatage(device.first_seen),
                last_seen: horodatage(device.last_seen),
                last_ip: device.last_ip,
            })
            .collect(),
        created_at: horodatage(user.created_at),
    }
}

pub fn horodatage(date: mongodb::bson::DateTime) -> String {
    date.try_to_rfc3339_string().unwrap_or_default()
}
