use crate::domain::user::{AccountStatus, User};
use crate::error::AppError;
use crate::middleware::auth::ADMIN_ROLE;
use crate::state::AppState;
use mongodb::bson::oid::ObjectId;

pub fn grants_admin(roles: &[String]) -> bool {
    roles.iter().any(|role| role == ADMIN_ROLE)
}

pub async fn find_target(state: &AppState, user_id: ObjectId) -> Result<User, AppError> {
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

pub async fn withdraw_admin_access<F, Fut>(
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

pub fn is_active_admin(user: &User) -> bool {
    user.status == AccountStatus::Active && grants_admin(&user.roles)
}
