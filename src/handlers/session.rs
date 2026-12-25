use crate::config::oauth::OAuthConfig;
use crate::domain::device::Device;
use crate::domain::user::{AccountStatus, User};
use crate::error::AppError;
use crate::repository::refresh_tokens::{NativeFamily, RefreshToken, RotationOutcome};
use crate::services::{device, revocation, secure_token};
use crate::state::AppState;
use mongodb::bson::DateTime;
use mongodb::bson::oid::ObjectId;
use serde::Serialize;
use std::net::IpAddr;
use std::time::Duration;

#[derive(Serialize)]
pub struct SessionBody {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: u64,
}

pub struct IssuedSession {
    pub body: SessionBody,
    pub refresh_token: String,
    pub refresh_ttl: Duration,
    pub learned_device_secret: Option<String>,
    pub native_device_id: Option<String>,
}

impl IssuedSession {
    pub fn enrolled_device_id(&self) -> Option<&str> {
        self.learned_device_secret.as_ref()?;
        self.native_device_id.as_deref()
    }
}

pub const SIGNED_OUT_MESSAGE: &str = "Déconnecté.";

#[derive(Clone, Copy)]
pub enum Origin<'a> {
    Login,
    Refresh(&'a RefreshToken),
    Authorization(NativeAuthorization<'a>),
}

impl Origin<'_> {
    fn family_id(self) -> ObjectId {
        match self {
            Origin::Login => ObjectId::new(),
            Origin::Refresh(token) => token.family_id,
            Origin::Authorization(authorization) => authorization.family_id,
        }
    }

    fn deleted_account_refusal(self) -> AppError {
        match self {
            Origin::Login => AppError::Unauthorized,
            Origin::Refresh(_) | Origin::Authorization(_) => AppError::InvalidToken,
        }
    }

    fn lineage(self, user_id: ObjectId) -> Option<Lineage> {
        match self {
            Origin::Login => None,
            Origin::Refresh(token) => Some(Lineage {
                family_id: token.family_id,
                user_id,
                credential_issued_at: token.created_at,
            }),
            Origin::Authorization(authorization) => Some(Lineage {
                family_id: authorization.family_id,
                user_id,
                credential_issued_at: authorization.granted_at,
            }),
        }
    }
}

#[derive(Clone, Copy)]
pub struct NativeAuthorization<'a> {
    pub family_id: ObjectId,
    pub client_id: &'a str,
    pub device_label: &'a str,
    pub granted_at: DateTime,
}

#[derive(Clone, Copy)]
struct Lineage {
    family_id: ObjectId,
    user_id: ObjectId,
    credential_issued_at: DateTime,
}

#[derive(Clone, Copy)]
pub enum Transport<'a> {
    Web,
    Native { client_id: &'a str },
}

impl Transport<'_> {
    fn admits(self, token: &RefreshToken) -> bool {
        match self {
            Transport::Web => token.client_id.is_none(),
            Transport::Native { client_id } => token.client_id.as_deref() == Some(client_id),
        }
    }

    fn is_native(self) -> bool {
        matches!(self, Transport::Native { .. })
    }
}

#[derive(Clone, Copy)]
pub struct Client<'a> {
    pub user_agent: Option<&'a str>,
    pub ip: IpAddr,
    pub device_secret: Option<&'a str>,
}

struct SessionBinding {
    learned_device_secret: Option<String>,
    native_family: Option<NativeFamily>,
}

impl SessionBinding {
    fn enrolled_device_id(&self) -> Option<String> {
        self.learned_device_secret.as_ref()?;
        Some(self.native_family.as_ref()?.device_id.clone())
    }
}

pub async fn open_session(
    state: &AppState,
    user: &User,
    origin: Origin<'_>,
    client: Client<'_>,
) -> Result<IssuedSession, AppError> {
    ensure_account_active(state, user, origin).await?;
    ensure_terms_current(state, user, origin).await?;

    let binding = match origin {
        Origin::Login => SessionBinding {
            learned_device_secret: resolve_login_device(state, user, client).await?,
            native_family: None,
        },
        Origin::Refresh(token) => {
            touch_known_device(state, user, client).await;
            SessionBinding {
                learned_device_secret: None,
                native_family: token.native_family(),
            }
        }
        Origin::Authorization(authorization) => {
            resolve_native_device(state, user, client, authorization).await?
        }
    };

    let enrolled_device_id = binding.enrolled_device_id();
    let issued = issue_surviving_session(state, user, origin, binding).await;
    if let (Err(_), Some(user_id), Some(device_id)) = (&issued, user.id, enrolled_device_id) {
        forget_enrolled_device(state, user_id, &device_id).await;
    }
    issued
}

async fn issue_surviving_session(
    state: &AppState,
    user: &User,
    origin: Origin<'_>,
    binding: SessionBinding,
) -> Result<IssuedSession, AppError> {
    let user_id = user.id.ok_or(AppError::Internal)?;
    let issued = issue_session(state, user, origin.family_id(), binding).await?;
    if revocation::clean_up_if_account_deleted(state, user_id).await? {
        return Err(origin.deleted_account_refusal());
    }
    if let Some(lineage) = origin.lineage(user_id) {
        ensure_lineage_survived(state, lineage).await?;
    }
    Ok(issued)
}

async fn ensure_lineage_survived(state: &AppState, lineage: Lineage) -> Result<(), AppError> {
    if !revoked_during_issue(state, lineage).await? {
        return Ok(());
    }
    revocation::revoke_family(state, lineage.family_id).await;
    tracing::warn!(
        user_id = %lineage.user_id,
        family_id = %lineage.family_id,
        "Émission annulée : révocation survenue pendant l'émission, famille révoquée"
    );
    Err(AppError::InvalidToken)
}

async fn revoked_during_issue(state: &AppState, lineage: Lineage) -> Result<bool, AppError> {
    let (family_revoked, sessions_revoked_at) = tokio::try_join!(
        state.refresh_tokens.is_family_revoked(lineage.family_id),
        state.users.sessions_revoked_at(lineage.user_id),
    )
    .map_err(revocation_marker_unreadable)?;
    let revoked_globally =
        sessions_revoked_at.is_some_and(|revoked_at| lineage.credential_issued_at <= revoked_at);
    Ok(family_revoked || revoked_globally)
}

fn revocation_marker_unreadable(error: mongodb::error::Error) -> AppError {
    tracing::error!(error = %error, "Lecture du marqueur de révocation en échec");
    AppError::Internal
}

pub async fn forget_enrolled_device(state: &AppState, user_id: ObjectId, device_id: &str) {
    if let Err(e) = state.users.remove_device(user_id, device_id).await {
        tracing::warn!(error = %e, "Retrait de l'appareil natif orphelin en échec");
    }
}

pub async fn rotate_refresh(
    state: &AppState,
    refresh_token: &str,
    device_secret: Option<&str>,
    transport: Transport<'_>,
) -> Result<(User, RefreshToken), AppError> {
    let empreinte_token = secure_token::hash(refresh_token);

    let stored = state
        .refresh_tokens
        .find_by_hash(&empreinte_token)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Lecture du refresh token en échec");
            AppError::Internal
        })?;
    match stored {
        Some(stored) => check_before_rotation(state, &stored, device_secret, transport).await?,
        None if transport.is_native() => return Err(AppError::InvalidToken),
        None => {}
    }
    let consumed = consume_for_rotation(state, &empreinte_token).await?;

    let user = state
        .users
        .find_by_id(consumed.user_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Lecture utilisateur en échec");
            AppError::Internal
        })?;
    let Some(user) = user else {
        revocation::revoke_family(state, consumed.family_id).await;
        return Err(AppError::InvalidToken);
    };

    Ok((user, consumed))
}

pub async fn revoke_family_of(state: &AppState, refresh_token: &str, transport: Transport<'_>) {
    let Ok(Some(found)) = state
        .refresh_tokens
        .find_by_hash(&secure_token::hash(refresh_token))
        .await
    else {
        return;
    };
    if !transport.admits(&found) {
        return;
    }
    revocation::revoke_family(state, found.family_id).await;
    tracing::info!(user_id = %found.user_id, "Déconnexion : famille de refresh tokens révoquée");
}

async fn ensure_account_active(
    state: &AppState,
    user: &User,
    origin: Origin<'_>,
) -> Result<(), AppError> {
    let Some(refusal) = refusal_for_account(state, user) else {
        return Ok(());
    };
    if let Origin::Refresh(token) = origin {
        revocation::revoke_family(state, token.family_id).await;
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

async fn ensure_terms_current(
    state: &AppState,
    user: &User,
    origin: Origin<'_>,
) -> Result<(), AppError> {
    if !state.settings.config.outdated_terms(user) {
        return Ok(());
    }
    match origin {
        Origin::Login => Err(AppError::TermsUpdateRequired),
        Origin::Refresh(token) => {
            revocation::revoke_family(state, token.family_id).await;
            tracing::info!(
                user_id = %token.user_id,
                "Renouvellement refusé : CGU à accepter, famille révoquée"
            );
            Err(AppError::InvalidToken)
        }
        Origin::Authorization(authorization) => {
            tracing::info!(
                user_id = ?user.id,
                client_id = %authorization.client_id,
                "Session native refusée : CGU à accepter"
            );
            Err(AppError::InvalidToken)
        }
    }
}

pub fn refusal_for_account(state: &AppState, user: &User) -> Option<AppError> {
    match user.status {
        AccountStatus::Active => None,
        AccountStatus::PendingValidation if can_verify_email(state, user) => {
            Some(AppError::EmailNotVerified)
        }
        AccountStatus::PendingValidation => Some(AppError::AccountPending),
        AccountStatus::Disabled => Some(AppError::AccountDisabled),
    }
}

fn can_verify_email(state: &AppState, user: &User) -> bool {
    state.email_verification_mailer.is_some() && user.email_verification.is_some()
}

async fn issue_session(
    state: &AppState,
    user: &User,
    family_id: ObjectId,
    binding: SessionBinding,
) -> Result<IssuedSession, AppError> {
    let user_id = user.id.ok_or(AppError::Internal)?;
    let access_token = state.jwt.issue(user).map_err(|e| {
        tracing::error!(error = %e, "Émission du token en échec");
        AppError::Internal
    })?;

    let refresh_token = secure_token::generate();
    let native_family = binding.native_family;
    let refresh_ttl = refresh_lifetime(state, native_family.as_ref())?;
    state
        .refresh_tokens
        .create(
            user_id,
            family_id,
            &secure_token::hash(&refresh_token),
            refresh_ttl,
            native_family.as_ref(),
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Enregistrement du refresh token en échec");
            AppError::Internal
        })?;

    Ok(IssuedSession {
        body: SessionBody {
            access_token,
            token_type: "Bearer",
            expires_in: state.jwt.ttl_seconds(),
        },
        refresh_token,
        refresh_ttl,
        learned_device_secret: binding.learned_device_secret,
        native_device_id: native_family.map(|family| family.device_id),
    })
}

fn refresh_lifetime(
    state: &AppState,
    native_family: Option<&NativeFamily>,
) -> Result<Duration, AppError> {
    if native_family.is_none() {
        return Ok(Duration::from_secs(
            state.settings.config.token.refresh_ttl_days * 24 * 3600,
        ));
    }
    Ok(native_settings(state)?.refresh_idle())
}

fn native_settings(state: &AppState) -> Result<&OAuthConfig, AppError> {
    state
        .settings
        .config
        .oauth
        .as_ref()
        .ok_or(AppError::Internal)
}

pub fn ensure_login_device_allowed(
    user: &User,
    device_secret: Option<&str>,
) -> Result<(), AppError> {
    if !user.whitelist_only || known_device(user, device_secret).is_some() {
        return Ok(());
    }
    tracing::info!(
        user_id = ?user.id,
        "Connexion refusée : appareil inconnu sur un compte verrouillé"
    );
    Err(AppError::DeviceNotAllowed)
}

async fn resolve_login_device(
    state: &AppState,
    user: &User,
    client: Client<'_>,
) -> Result<Option<String>, AppError> {
    if touch_known_device(state, user, client).await {
        return Ok(None);
    }

    ensure_login_device_allowed(user, client.device_secret)?;

    let label = device::label_depuis_user_agent(client.user_agent);
    let (appareil, secret) = device::creer(label, Some(client.ip.to_string()));

    let Some(user_id) = user.id else {
        return Ok(None);
    };
    if let Err(e) = state.users.add_device(user_id, &appareil).await {
        tracing::warn!(error = %e, "Enregistrement du nouvel appareil en échec");
        return Ok(None);
    }
    tracing::info!(user_id = %user_id, device_id = %appareil.id, label = %appareil.label, "Nouvel appareil appris");

    Ok(Some(secret))
}

async fn resolve_native_device(
    state: &AppState,
    user: &User,
    client: Client<'_>,
    authorization: NativeAuthorization<'_>,
) -> Result<SessionBinding, AppError> {
    let family_lifetime = native_settings(state)?.family_lifetime();
    let (device_id, learned_device_secret) = match known_device(user, client.device_secret) {
        Some(known) => {
            record_device_visit(state, user, &known.secret_hash, client.ip).await;
            (known.id.clone(), None)
        }
        None => {
            let (enrolled, secret) =
                enroll_native_device(state, user, client, authorization.device_label).await?;
            (enrolled.id, Some(secret))
        }
    };
    Ok(SessionBinding {
        learned_device_secret,
        native_family: Some(NativeFamily::open(
            authorization.client_id.to_string(),
            device_id,
            family_lifetime,
        )),
    })
}

async fn enroll_native_device(
    state: &AppState,
    user: &User,
    client: Client<'_>,
    label: &str,
) -> Result<(Device, String), AppError> {
    if user.whitelist_only {
        tracing::info!(
            user_id = ?user.id,
            "Session native refusée : appareil inconnu sur un compte verrouillé"
        );
        return Err(AppError::DeviceNotAllowed);
    }

    let user_id = user.id.ok_or(AppError::Internal)?;
    let (enrolled, secret) = device::creer(label.to_string(), Some(client.ip.to_string()));
    state
        .users
        .add_device(user_id, &enrolled)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Enregistrement de l'appareil natif en échec");
            AppError::Internal
        })?;
    tracing::info!(user_id = %user_id, device_id = %enrolled.id, "Nouvel appareil natif appris");

    Ok((enrolled, secret))
}

fn known_device<'u>(user: &'u User, device_secret: Option<&str>) -> Option<&'u Device> {
    user.device_par_empreinte(&secure_token::hash(device_secret?))
}

fn known_device_fingerprint(user: &User, device_secret: Option<&str>) -> Option<String> {
    known_device(user, device_secret).map(|device| device.secret_hash.clone())
}

async fn touch_known_device(state: &AppState, user: &User, client: Client<'_>) -> bool {
    let Some(fingerprint) = known_device_fingerprint(user, client.device_secret) else {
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

async fn check_before_rotation(
    state: &AppState,
    refresh: &RefreshToken,
    device_secret: Option<&str>,
    transport: Transport<'_>,
) -> Result<(), AppError> {
    if !transport.admits(refresh) {
        tracing::warn!(
            user_id = %refresh.user_id,
            family_id = %refresh.family_id,
            "Renouvellement refusé : jeton présenté hors de son transport"
        );
        return Err(AppError::InvalidToken);
    }
    match transport {
        Transport::Web => check_web_device(state, refresh, device_secret).await,
        Transport::Native { .. } => check_native_device(state, refresh, device_secret).await,
    }
}

async fn check_web_device(
    state: &AppState,
    refresh: &RefreshToken,
    device_secret: Option<&str>,
) -> Result<(), AppError> {
    let Ok(Some(user)) = state.users.find_by_id(refresh.user_id).await else {
        return Ok(());
    };
    if !user.whitelist_only || known_device_fingerprint(&user, device_secret).is_some() {
        return Ok(());
    }

    tracing::info!(
        user_id = %refresh.user_id,
        "Renouvellement refusé : appareil inconnu sur un compte verrouillé"
    );
    Err(AppError::InvalidToken)
}

async fn check_native_device(
    state: &AppState,
    refresh: &RefreshToken,
    device_secret: Option<&str>,
) -> Result<(), AppError> {
    let native_family = refresh.native_family();
    if native_family.is_none_or(|family| family.has_expired()) {
        return Err(AppError::InvalidToken);
    }
    let owner = state.users.find_by_id(refresh.user_id).await.map_err(|e| {
        tracing::error!(error = %e, "Lecture utilisateur en échec");
        AppError::Internal
    })?;
    let Some(owner) = owner else {
        revocation::revoke_family(state, refresh.family_id).await;
        return Err(AppError::InvalidToken);
    };
    let bound_device = known_device(&owner, device_secret)
        .is_some_and(|device| refresh.device_id.as_deref() == Some(device.id.as_str()));
    if bound_device {
        return Ok(());
    }

    tracing::warn!(
        user_id = %refresh.user_id,
        family_id = %refresh.family_id,
        device_id = ?refresh.device_id,
        "Renouvellement natif refusé : secret d'appareil absent ou étranger à la famille"
    );
    Err(AppError::InvalidToken)
}

async fn consume_for_rotation(
    state: &AppState,
    empreinte_token: &str,
) -> Result<RefreshToken, AppError> {
    let outcome = state
        .refresh_tokens
        .consume_for_rotation(empreinte_token)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Rotation du refresh token en échec");
            AppError::Internal
        })?;

    match outcome {
        RotationOutcome::Rotated(token) => Ok(token),
        RotationOutcome::ReuseDetected(token) => {
            revocation::revoke_family(state, token.family_id).await;
            tracing::warn!(
                user_id = %token.user_id,
                family_id = %token.family_id,
                "Réutilisation d'un refresh token déjà tourné : famille révoquée (vol suspecté)"
            );
            Err(AppError::InvalidToken)
        }
        RotationOutcome::Unknown => Err(AppError::InvalidToken),
    }
}
