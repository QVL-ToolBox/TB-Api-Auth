use crate::domain::user::User;
use crate::error::AppError;
use crate::repository::users::DeviceRemoval;
use crate::state::AppState;
use mongodb::bson::oid::ObjectId;

const LAST_DEVICE_REFUSAL: &str =
    "retirer le dernier appareil d'un compte restreint le verrouillerait définitivement";

pub async fn revoke_all_sessions(state: &AppState, user_id: ObjectId) {
    if let Err(e) = state.users.mark_sessions_revoked(user_id).await {
        tracing::error!(error = %e, "Marquage de la révocation des sessions en échec");
    }
    if let Err(e) = state.refresh_tokens.revoke_all_for_user(user_id).await {
        tracing::error!(error = %e, "Révocation des refresh tokens en échec");
    }
    if let Err(e) = state.oauth_grants.delete_unconsumed_for_user(user_id).await {
        tracing::error!(error = %e, "Suppression des autorisations natives en attente en échec");
    }
}

pub async fn erase_sessions(state: &AppState, user_id: ObjectId) -> Result<(), AppError> {
    state
        .users
        .mark_sessions_revoked(user_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Marquage de la révocation des sessions en échec");
            AppError::Internal
        })?;
    delete_session_documents(state, user_id).await
}

pub async fn delete_session_documents(state: &AppState, user_id: ObjectId) -> Result<(), AppError> {
    let (refresh_tokens, reset_tokens, oauth_grants) = tokio::join!(
        state.refresh_tokens.delete_for_user(user_id),
        state.reset_tokens.delete_for_user(user_id),
        state.oauth_grants.delete_for_user(user_id),
    );
    refresh_tokens
        .and(reset_tokens)
        .and(oauth_grants)
        .map_err(|e| {
            tracing::error!(
                error = %e,
                user_id = %user_id,
                "Effacement des documents de session en échec"
            );
            AppError::Internal
        })?;
    Ok(())
}

pub async fn clean_up_if_account_deleted(
    state: &AppState,
    user_id: ObjectId,
) -> Result<bool, AppError> {
    let account_exists = state.users.exists(user_id).await.map_err(|e| {
        tracing::error!(error = %e, "Vérification de l'existence du compte en échec");
        AppError::Internal
    })?;
    if account_exists {
        return Ok(false);
    }
    delete_session_documents(state, user_id).await?;
    tracing::warn!(
        user_id = %user_id,
        "Émission annulée : compte supprimé entre-temps, documents de session effacés"
    );
    Ok(true)
}

pub async fn revoke_family(state: &AppState, family_id: ObjectId) {
    if let Err(error) = state.refresh_tokens.revoke_family(family_id).await {
        tracing::error!(
            error = %error,
            family_id = %family_id,
            "Révocation de la famille de refresh tokens en échec"
        );
    }
}

pub async fn withdraw_device(
    state: &AppState,
    user: &User,
    device_id: &str,
) -> Result<(), AppError> {
    if user.whitelist_only && user.devices.len() <= 1 {
        return Err(last_device_refusal());
    }

    let user_id = user.id.ok_or(AppError::Internal)?;
    match remove_device(state, user, user_id, device_id).await? {
        DeviceRemoval::Removed => {}
        DeviceRemoval::NotFound => return Err(AppError::NotFound("appareil inconnu")),
        DeviceRemoval::LastDevice => return Err(last_device_refusal()),
    }
    let revoked = revoke_device_sessions(state, user_id, device_id).await?;
    tracing::info!(
        user_id = %user_id,
        device_id = %device_id,
        revoked,
        "Appareil retiré : sessions natives révoquées"
    );
    Ok(())
}

fn last_device_refusal() -> AppError {
    AppError::Validation(LAST_DEVICE_REFUSAL.to_string())
}

async fn remove_device(
    state: &AppState,
    user: &User,
    user_id: ObjectId,
    device_id: &str,
) -> Result<DeviceRemoval, AppError> {
    let removal = if user.whitelist_only {
        state
            .users
            .remove_device_keeping_another(user_id, device_id)
            .await
    } else {
        state
            .users
            .remove_device(user_id, device_id)
            .await
            .map(removal_outcome)
    };
    removal.map_err(|e| {
        tracing::error!(error = %e, "Révocation de l'appareil en échec");
        AppError::Internal
    })
}

fn removal_outcome(removed: bool) -> DeviceRemoval {
    if removed {
        DeviceRemoval::Removed
    } else {
        DeviceRemoval::NotFound
    }
}

async fn revoke_device_sessions(
    state: &AppState,
    user_id: ObjectId,
    device_id: &str,
) -> Result<u64, AppError> {
    state
        .refresh_tokens
        .revoke_device(user_id, device_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Révocation des sessions de l'appareil en échec");
            AppError::Internal
        })
}
