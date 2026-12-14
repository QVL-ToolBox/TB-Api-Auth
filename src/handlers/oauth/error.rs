use crate::error::AppError;
use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

pub enum OAuthError {
    InvalidRequest,
    InvalidClient,
    InvalidGrant,
    UnsupportedGrantType,
    App(AppError),
}

impl From<AppError> for OAuthError {
    fn from(error: AppError) -> Self {
        OAuthError::App(error)
    }
}

impl IntoResponse for OAuthError {
    fn into_response(self) -> Response {
        let (error, message) = match self {
            OAuthError::InvalidRequest => ("invalid_request", "Requête invalide."),
            OAuthError::InvalidClient => ("invalid_client", "Client invalide."),
            OAuthError::InvalidGrant => ("invalid_grant", "Autorisation refusée."),
            OAuthError::UnsupportedGrantType => (
                "unsupported_grant_type",
                "Type d'autorisation non pris en charge.",
            ),
            OAuthError::App(error) => return error.into_response(),
        };
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": error, "message": message })),
        )
            .into_response()
    }
}

pub fn storage_failure(error: mongodb::error::Error) -> OAuthError {
    tracing::error!(error = %error, "Accès à la base en échec pendant une autorisation native");
    OAuthError::App(AppError::Internal)
}
