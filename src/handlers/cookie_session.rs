use crate::error::AppError;
use crate::handlers::session::{
    Client, IssuedSession, Origin, SIGNED_OUT_MESSAGE, SessionBody, Transport, open_session,
    revoke_family_of, rotate_refresh,
};
use crate::services::{cookie, device};
use crate::state::AppState;
use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, header};
use axum::response::{AppendHeaders, IntoResponse};
use serde_json::json;
use std::net::{IpAddr, SocketAddr};

pub struct Session {
    body: SessionBody,
    cookies: Vec<String>,
}

impl IntoResponse for Session {
    fn into_response(self) -> axum::response::Response {
        let entetes: Vec<(header::HeaderName, String)> = self
            .cookies
            .into_iter()
            .map(|valeur| (header::SET_COOKIE, valeur))
            .collect();
        (AppendHeaders(entetes), Json(self.body)).into_response()
    }
}

pub fn into_cookie_session(state: &AppState, issued: IssuedSession) -> Session {
    let token_config = &state.settings.config.token;
    let cookie_secure = state.settings.config.cookie_secure_effective();
    let cookie_domain = token_config.cookie_domain.as_deref();

    let device_cookie = issued.learned_device_secret.map(|secret| {
        device::build_cookie(
            &token_config.device_cookie_name(),
            &secret,
            cookie_secure,
            cookie_domain,
        )
    });
    let mut cookies = vec![
        cookie::build(
            &token_config.access_cookie_name(),
            &issued.body.access_token,
            state.jwt.ttl_seconds(),
            cookie_secure,
            cookie_domain,
        ),
        cookie::build(
            &token_config.refresh_cookie_name(),
            &issued.refresh_token,
            issued.refresh_ttl.as_secs(),
            cookie_secure,
            cookie_domain,
        ),
    ];
    cookies.extend(device_cookie);

    Session {
        body: issued.body,
        cookies,
    }
}

pub fn read_device_secret(state: &AppState, headers: &HeaderMap) -> Option<String> {
    device::secret_presente(headers, &state.settings.config.token.device_cookie_name())
}

pub fn cookie_client<'a>(
    headers: &'a HeaderMap,
    ip: IpAddr,
    device_secret: Option<&'a str>,
) -> Client<'a> {
    Client {
        user_agent: headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok()),
        ip,
        device_secret,
    }
}

pub async fn refresh(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Session, AppError> {
    let client_ip = state.trusted_proxies.resolve(peer, &headers);
    state.rate_limiters.refresh.enforce(client_ip.to_string())?;

    let token = cookie::value(&headers, &state.settings.config.token.refresh_cookie_name())
        .ok_or(AppError::InvalidToken)?;
    let device_secret = read_device_secret(&state, &headers);
    let client = cookie_client(&headers, client_ip, device_secret.as_deref());

    let (user, consumed) =
        rotate_refresh(&state, &token, client.device_secret, Transport::Web).await?;
    let issued = open_session(&state, &user, Origin::Refresh(&consumed), client).await?;
    Ok(into_cookie_session(&state, issued))
}

pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let token_config = &state.settings.config.token;
    if let Some(token) = cookie::value(&headers, &token_config.refresh_cookie_name()) {
        revoke_family_of(&state, &token, Transport::Web).await;
    }

    let expired = expired_cookies(
        &state,
        [
            token_config.access_cookie_name(),
            token_config.refresh_cookie_name(),
        ],
    );
    (expired, Json(json!({ "message": SIGNED_OUT_MESSAGE })))
}

pub fn expired_cookies<const N: usize>(
    state: &AppState,
    names: [String; N],
) -> AppendHeaders<[(header::HeaderName, String); N]> {
    let cookie_secure = state.settings.config.cookie_secure_effective();
    let cookie_domain = state.settings.config.token.cookie_domain.as_deref();
    AppendHeaders(names.map(|name| {
        (
            header::SET_COOKIE,
            cookie::build(&name, "", 0, cookie_secure, cookie_domain),
        )
    }))
}
