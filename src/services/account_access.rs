use crate::domain::user::AccountStatus;
use crate::error::AppError;
use crate::repository::users::AccountAccess;
use crate::services::jwt::Claims;
use crate::state::AppState;
use mongodb::bson::oid::ObjectId;

pub async fn require_usable_account(
    state: &AppState,
    claims: &Claims,
) -> Result<AccountAccess, AppError> {
    let user_id = ObjectId::parse_str(&claims.sub).map_err(|_| AppError::InvalidToken)?;
    let account = state
        .users
        .find_access(user_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Relecture du compte en échec");
            AppError::Internal
        })?
        .ok_or(AppError::InvalidToken)?;
    if account.status == AccountStatus::Active || claims.erasure {
        Ok(account)
    } else {
        Err(AppError::InvalidToken)
    }
}
