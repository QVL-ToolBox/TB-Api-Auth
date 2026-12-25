use crate::config::oauth::OAuthConfig;
use crate::handlers;
use crate::middleware::tracing::correlation_and_access_log;
use crate::state::AppState;
use axum::extract::DefaultBodyLimit;
use axum::middleware::{from_fn, map_response};
use axum::routing::{delete, get, post, put};
use axum::{Extension, Router};
use std::sync::Arc;

pub const API_VERSION_PREFIX: &str = "/v1";
const OAUTH_BODY_LIMIT_BYTES: usize = 8 * 1024;

pub fn router(state: AppState) -> Router {
    let internal_api_enabled = state.settings.secrets.internal_api_secret.is_some();
    let email_verification_enabled = state.email_verification_mailer.is_some();
    let oauth = state.settings.config.oauth.clone();
    let public = public_routes().merge(email_verification_routes(email_verification_enabled));
    Router::new()
        .merge(operational_routes())
        .nest(API_VERSION_PREFIX, public.clone())
        .nest(API_VERSION_PREFIX, oauth_routes(oauth))
        .merge(public)
        .merge(internal_routes(internal_api_enabled))
        .layer(from_fn(correlation_and_access_log))
        .with_state(state)
}

fn operational_routes() -> Router<AppState> {
    Router::new()
        .route("/health", get(handlers::health::health))
        .route("/ping", get(handlers::ping::ping))
}

fn internal_routes(enabled: bool) -> Router<AppState> {
    if !enabled {
        return Router::new();
    }
    Router::new().route(
        "/internal/users/resolve",
        post(handlers::internal::resolve_users),
    )
}

fn email_verification_routes(enabled: bool) -> Router<AppState> {
    if !enabled {
        return Router::new();
    }
    Router::new()
        .route("/verify-email", post(handlers::email_verification::verify))
        .route(
            "/verify-email/resend",
            post(handlers::email_verification::resend),
        )
}

fn oauth_routes(oauth: Option<OAuthConfig>) -> Router<AppState> {
    let Some(oauth) = oauth else {
        return Router::new();
    };
    let authorization = Router::new()
        .route(
            "/oauth/authorize",
            get(handlers::oauth::authorize).post(handlers::oauth::confirm),
        )
        .layer(map_response(handlers::oauth::with_authorize_headers));
    let tokens = Router::new()
        .route("/oauth/token", post(handlers::oauth::token))
        .route("/oauth/revoke", post(handlers::oauth::revoke))
        .layer(map_response(handlers::oauth::with_token_headers));
    authorization
        .merge(tokens)
        .layer(DefaultBodyLimit::max(OAUTH_BODY_LIMIT_BYTES))
        .layer(Extension(Arc::new(oauth)))
}

fn public_routes() -> Router<AppState> {
    Router::new()
        .route("/register", post(handlers::register::register))
        .route("/login", post(handlers::login::login))
        .route("/refresh", post(handlers::cookie_session::refresh))
        .route("/logout", post(handlers::cookie_session::logout))
        .route("/validate", get(handlers::validate::validate))
        .route("/password/forgot", post(handlers::password::forgot))
        .route("/password/reset", post(handlers::password::reset))
        .route("/password", put(handlers::password::change))
        .route(
            "/settings/registration",
            get(handlers::settings::get_registration).put(handlers::settings::update_registration),
        )
        .route(
            "/me",
            get(handlers::me::get_me).put(handlers::me::update_me),
        )
        .route("/me/export", post(handlers::personal_data::export))
        .route("/me/delete", post(handlers::personal_data::delete))
        .route(
            "/me/devices/{device_id}",
            delete(handlers::me::delete_device),
        )
        .route("/users", get(handlers::admin::list_users))
        .route("/users/pending", get(handlers::admin::list_pending))
        .route(
            "/users/{id}",
            get(handlers::admin::get_user)
                .put(handlers::admin::update_user)
                .delete(handlers::admin::delete_user),
        )
        .route("/users/{id}/status", put(handlers::admin::update_status))
        .route(
            "/users/{id}/password",
            put(handlers::admin::update_password),
        )
        .route("/users/{id}/roles", put(handlers::admin::update_roles))
        .route("/analytics/traffic", get(handlers::analytics::traffic))
        .route(
            "/users/{id}/whitelist",
            put(handlers::admin::update_whitelist),
        )
        .route(
            "/users/{id}/devices/{device_id}",
            delete(handlers::admin::delete_device),
        )
        .route(
            "/roles",
            get(handlers::roles::list_roles).post(handlers::roles::create_role),
        )
        .route("/roles/{id}", delete(handlers::roles::delete_role))
        .route("/portals", get(handlers::portals::list_portals))
}
