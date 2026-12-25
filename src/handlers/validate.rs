use crate::config::{Config, PortalConfig};
use crate::error::AppError;
use crate::services::account_access::require_usable_account;
use crate::services::jwt::Claims;
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, header};
use serde::Serialize;

pub const PORTAL_HEADER: &str = "x-portal";

#[derive(Serialize)]
pub struct ValidateResponse {
    pub user_id: String,
    pub role: String,
}

pub async fn validate(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ValidateResponse>, AppError> {
    let token = bearer_token(&headers).ok_or(AppError::InvalidToken)?;
    let claims = state
        .jwt
        .validate(token)
        .map_err(|_| AppError::InvalidToken)?;

    let config = &state.settings.config;
    let portal = require_known_portal(config, &headers)?;

    if claims.roles.is_empty() {
        return Err(AppError::Forbidden("aucun rôle attribué"));
    }

    if !config.admits(portal, &claims.roles) {
        return Err(AppError::Forbidden("rôle non autorisé sur ce portail"));
    }

    ensure_portal_audience(&claims, portal)?;
    require_usable_account(&state, &claims).await?;

    let role = claims.roles.join(",");

    Ok(Json(ValidateResponse {
        user_id: claims.sub,
        role,
    }))
}

fn require_known_portal<'a>(
    config: &'a Config,
    headers: &HeaderMap,
) -> Result<&'a PortalConfig, AppError> {
    let portal = headers
        .get(PORTAL_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| AppError::Validation("header X-Portal manquant".to_string()))?;
    config
        .portal_from_header(portal)
        .ok_or(AppError::Forbidden("portail inconnu"))
}

fn ensure_portal_audience(claims: &Claims, portal: &PortalConfig) -> Result<(), AppError> {
    if claims.has_audience(&portal.audience) {
        Ok(())
    } else {
        Err(AppError::Forbidden("audience du portail absente du token"))
    }
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = value.strip_prefix("Bearer ")?.trim();
    (!token.is_empty()).then_some(token)
}
