use crate::repository::refresh_tokens::RefreshToken;
use crate::services::secure_token;
use crate::state::AppState;
use mongodb::bson::oid::ObjectId;

pub async fn web_session_user(
    state: &AppState,
    access_cookie: Option<&str>,
    refresh_cookie: Option<&str>,
) -> Option<ObjectId> {
    let user_id = access_token_user(state, access_cookie?)?;
    let refresh_token = active_web_refresh_token(state, refresh_cookie?).await?;
    (refresh_token.user_id == user_id).then_some(user_id)
}

fn access_token_user(state: &AppState, access_token: &str) -> Option<ObjectId> {
    let claims = state.jwt.validate(access_token).ok()?;
    ObjectId::parse_str(&claims.sub).ok()
}

async fn active_web_refresh_token(state: &AppState, refresh_token: &str) -> Option<RefreshToken> {
    state
        .refresh_tokens
        .find_active_web_token(&secure_token::hash(refresh_token))
        .await
        .inspect_err(|error| tracing::error!(error = %error, "Lecture de la session web en échec"))
        .ok()
        .flatten()
}
