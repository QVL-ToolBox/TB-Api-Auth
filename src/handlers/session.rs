use crate::domain::user::{AccountStatus, User};
use crate::error::AppError;
use crate::repository::refresh_tokens::RotationOutcome;
use crate::services::{cookie, device, secure_token};
use crate::state::AppState;
use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, header};
use axum::response::{AppendHeaders, IntoResponse};
use mongodb::bson::oid::ObjectId;
use serde::Serialize;
use serde_json::json;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

#[derive(Serialize)]
pub struct SessionBody {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: u64,
}

pub struct Session {
    pub body: SessionBody,
    pub cookies: Vec<String>,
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

#[derive(Clone, Copy)]
pub enum Origin {
    Login,
    Refresh { family_id: ObjectId },
}

impl Origin {
    fn family_id(self) -> ObjectId {
        match self {
            Origin::Login => ObjectId::new(),
            Origin::Refresh { family_id } => family_id,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Client<'a> {
    pub headers: &'a HeaderMap,
    pub ip: IpAddr,
}

pub async fn open_session(
    state: &AppState,
    user: &User,
    origin: Origin,
    client: Client<'_>,
) -> Result<Session, AppError> {
    ensure_account_active(state, user, origin).await?;

    let device_cookie = match origin {
        Origin::Login => resolve_login_device(state, user, client).await?,
        Origin::Refresh { .. } => {
            touch_known_device(state, user, client).await;
            None
        }
    };

    issue_session(state, user, origin.family_id(), device_cookie).await
}

async fn ensure_account_active(
    state: &AppState,
    user: &User,
    origin: Origin,
) -> Result<(), AppError> {
    let Some(refusal) = refusal_for_status(user.status) else {
        return Ok(());
    };
    if let Origin::Refresh { family_id } = origin {
        state.refresh_tokens.revoke_family(family_id).await.ok();
        if let Some(user_id) = user.id {
            tracing::info!(
                user_id = %user_id,
                status = ?user.status,
                "Renouvellement refusé : compte non actif, famille révoquée"
            );
        }
    }
    Err(refusal)
}

fn refusal_for_status(status: AccountStatus) -> Option<AppError> {
    match status {
        AccountStatus::Active => None,
        AccountStatus::PendingValidation => Some(AppError::AccountPending),
        AccountStatus::Disabled => Some(AppError::AccountDisabled),
    }
}

async fn issue_session(
    state: &AppState,
    user: &User,
    family_id: ObjectId,
    device_cookie: Option<String>,
) -> Result<Session, AppError> {
    let user_id = user.id.ok_or(AppError::Internal)?;
    let access_token = state.jwt.issue(user).map_err(|e| {
        tracing::error!(error = %e, "Émission du token en échec");
        AppError::Internal
    })?;

    let refresh_token = secure_token::generate();
    let refresh_ttl = Duration::from_secs(state.settings.config.token.refresh_ttl_days * 24 * 3600);
    state
        .refresh_tokens
        .create(
            user_id,
            family_id,
            &secure_token::hash(&refresh_token),
            refresh_ttl,
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Enregistrement du refresh token en échec");
            AppError::Internal
        })?;

    let token_config = &state.settings.config.token;
    let cookie_secure = state.settings.config.cookie_secure_effective();
    let mut cookies = vec![
        cookie::build(
            &token_config.access_cookie_name(),
            &access_token,
            state.jwt.ttl_seconds(),
            cookie_secure,
            token_config.cookie_domain.as_deref(),
        ),
        cookie::build(
            &token_config.refresh_cookie_name(),
            &refresh_token,
            refresh_ttl.as_secs(),
            cookie_secure,
            token_config.cookie_domain.as_deref(),
        ),
    ];
    cookies.extend(device_cookie);

    Ok(Session {
        body: SessionBody {
            access_token,
            token_type: "Bearer",
            expires_in: state.jwt.ttl_seconds(),
        },
        cookies,
    })
}

async fn resolve_login_device(
    state: &AppState,
    user: &User,
    client: Client<'_>,
) -> Result<Option<String>, AppError> {
    if touch_known_device(state, user, client).await {
        return Ok(None);
    }

    if user.whitelist_only {
        tracing::info!(
            user_id = ?user.id,
            "Connexion refusée : appareil inconnu sur un compte verrouillé"
        );
        return Err(AppError::DeviceNotAllowed);
    }

    let label = device::label_depuis_user_agent(
        client
            .headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok()),
    );
    let (appareil, secret) = device::creer(label, Some(client.ip.to_string()));

    let Some(user_id) = user.id else {
        return Ok(None);
    };
    if let Err(e) = state.users.add_device(user_id, &appareil).await {
        tracing::warn!(error = %e, "Enregistrement du nouvel appareil en échec");
        return Ok(None);
    }
    tracing::info!(user_id = %user_id, device_id = %appareil.id, label = %appareil.label, "Nouvel appareil appris");

    let token_config = &state.settings.config.token;
    Ok(Some(device::build_cookie(
        &token_config.device_cookie_name(),
        &secret,
        state.settings.config.cookie_secure_effective(),
        token_config.cookie_domain.as_deref(),
    )))
}

fn known_device_fingerprint(state: &AppState, user: &User, headers: &HeaderMap) -> Option<String> {
    let device_cookie_name = state.settings.config.token.device_cookie_name();
    device::secret_presente(headers, &device_cookie_name)
        .map(|secret| secure_token::hash(&secret))
        .filter(|fingerprint| user.device_par_empreinte(fingerprint).is_some())
}

async fn touch_known_device(state: &AppState, user: &User, client: Client<'_>) -> bool {
    let Some(fingerprint) = known_device_fingerprint(state, user, client.headers) else {
        return false;
    };
    record_device_visit(state, user, &fingerprint, client.ip).await;
    true
}

async fn record_device_visit(state: &AppState, user: &User, secret_hash: &str, client_ip: IpAddr) {
    let Some(user_id) = user.id else { return };
    if let Err(e) = state
        .users
        .touch_device(user_id, secret_hash, Some(&client_ip.to_string()))
        .await
    {
        tracing::warn!(error = %e, "Mise à jour de la dernière visite de l'appareil en échec");
    }
}

pub async fn refresh(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, AppError> {
    let client_ip = state.trusted_proxies.resolve(peer, &headers);
    state.rate_limiters.refresh.enforce(client_ip.to_string())?;

    let token = cookie::value(&headers, &state.settings.config.token.refresh_cookie_name())
        .ok_or(AppError::InvalidToken)?;
    let empreinte_token = secure_token::hash(&token);

    refuser_si_appareil_inconnu(&state, &empreinte_token, &headers).await?;

    let outcome = state
        .refresh_tokens
        .consume_for_rotation(&empreinte_token)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Rotation du refresh token en échec");
            AppError::Internal
        })?;

    let consumed = match outcome {
        RotationOutcome::Rotated(token) => token,
        RotationOutcome::ReuseDetected(token) => {
            let revoked = state
                .refresh_tokens
                .revoke_family(token.family_id)
                .await
                .unwrap_or(0);
            tracing::warn!(
                user_id = %token.user_id,
                family_id = %token.family_id,
                revoked,
                "Réutilisation d'un refresh token déjà tourné : famille révoquée (vol suspecté)"
            );
            return Err(AppError::InvalidToken);
        }
        RotationOutcome::Unknown => return Err(AppError::InvalidToken),
    };

    let user = state
        .users
        .find_by_id(consumed.user_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Lecture utilisateur en échec");
            AppError::Internal
        })?;
    let Some(user) = user else {
        state
            .refresh_tokens
            .revoke_family(consumed.family_id)
            .await
            .ok();
        return Err(AppError::InvalidToken);
    };

    open_session(
        &state,
        &user,
        Origin::Refresh {
            family_id: consumed.family_id,
        },
        Client {
            headers: &headers,
            ip: client_ip,
        },
    )
    .await
}

async fn refuser_si_appareil_inconnu(
    state: &AppState,
    empreinte_token: &str,
    headers: &HeaderMap,
) -> Result<(), AppError> {
    let Ok(Some(refresh)) = state.refresh_tokens.find_by_hash(empreinte_token).await else {
        return Ok(());
    };
    let Ok(Some(user)) = state.users.find_by_id(refresh.user_id).await else {
        return Ok(());
    };
    if !user.whitelist_only || known_device_fingerprint(state, &user, headers).is_some() {
        return Ok(());
    }

    tracing::info!(
        user_id = %refresh.user_id,
        "Renouvellement refusé : appareil inconnu sur un compte verrouillé"
    );
    Err(AppError::InvalidToken)
}

pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let token = cookie::value(&headers, &state.settings.config.token.refresh_cookie_name());

    if let Some(token) = token
        && let Ok(Some(found)) = state
            .refresh_tokens
            .find_by_hash(&secure_token::hash(&token))
            .await
    {
        state
            .refresh_tokens
            .revoke_family(found.family_id)
            .await
            .ok();
        tracing::info!(user_id = %found.user_id, "Déconnexion : famille de refresh tokens révoquée");
    }

    let token_config = &state.settings.config.token;
    let cookie_secure = state.settings.config.cookie_secure_effective();
    let expired = [
        cookie::build(
            &token_config.access_cookie_name(),
            "",
            0,
            cookie_secure,
            token_config.cookie_domain.as_deref(),
        ),
        cookie::build(
            &token_config.refresh_cookie_name(),
            "",
            0,
            cookie_secure,
            token_config.cookie_domain.as_deref(),
        ),
    ];
    (
        AppendHeaders([
            (header::SET_COOKIE, expired[0].clone()),
            (header::SET_COOKIE, expired[1].clone()),
        ]),
        Json(json!({ "message": "Déconnecté." })),
    )
}
