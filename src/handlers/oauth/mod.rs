mod authorize;
mod body;
mod confirm;
pub mod error;
mod exchange;
mod headers;
mod page;
mod pkce;
mod query;
mod redirect;
mod revoke;
mod token;

pub use authorize::authorize;
pub use confirm::confirm;
pub use headers::{with_authorize_headers, with_token_headers};
pub use revoke::revoke;
pub use token::token;

use crate::services::cookie;
use crate::services::web_session::web_session_user;
use crate::state::AppState;
use axum::http::HeaderMap;
use mongodb::bson::oid::ObjectId;

async fn browser_session_user(state: &AppState, headers: &HeaderMap) -> Option<ObjectId> {
    let token_config = &state.settings.config.token;
    let access_cookie = cookie::value(headers, &token_config.access_cookie_name());
    let refresh_cookie = cookie::value(headers, &token_config.refresh_cookie_name());
    web_session_user(state, access_cookie.as_deref(), refresh_cookie.as_deref()).await
}
