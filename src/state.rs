use crate::config::Settings;
use crate::repository::login_events::LoginEventRepository;
use crate::repository::oauth_grants::OAuthGrantRepository;
use crate::repository::refresh_tokens::RefreshTokenRepository;
use crate::repository::reset_tokens::ResetTokenRepository;
use crate::repository::roles::RoleRepository;
use crate::repository::settings::SettingsRepository;
use crate::repository::users::UserRepository;
use crate::services::client_ip::TrustedProxies;
use crate::services::jwt::JwtService;
use crate::services::mail::PasswordResetMailer;
use crate::services::password::PasswordChecker;
use crate::services::rate_limit::RateLimiters;
use mongodb::Database;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub settings: Arc<Settings>,

    pub db: Database,
    pub users: UserRepository,

    pub roles: RoleRepository,

    pub settings_repo: SettingsRepository,

    pub login_events: LoginEventRepository,

    pub reset_tokens: ResetTokenRepository,

    pub refresh_tokens: RefreshTokenRepository,

    pub oauth_grants: OAuthGrantRepository,
    pub jwt: Arc<JwtService>,

    pub password_reset_mailer: Option<Arc<PasswordResetMailer>>,

    pub trusted_proxies: TrustedProxies,

    pub rate_limiters: Arc<RateLimiters>,

    pub password_checker: PasswordChecker,
}

impl AppState {
    pub fn new(
        settings: Settings,
        db: Database,
        password_reset_mailer: Option<PasswordResetMailer>,
        password_checker: PasswordChecker,
    ) -> Self {
        let jwt = Arc::new(JwtService::new(
            &settings.secrets.jwt_secret,
            &settings.config.token,
            &settings.config.portals,
        ));
        let trusted_proxies = TrustedProxies::from_env();
        let rate_limiters = Arc::new(RateLimiters::from_config(&settings.rate_limit));
        Self {
            settings: Arc::new(settings),
            users: UserRepository::new(&db),
            roles: RoleRepository::new(&db),
            settings_repo: SettingsRepository::new(&db),
            login_events: LoginEventRepository::new(&db),
            reset_tokens: ResetTokenRepository::new(&db),
            refresh_tokens: RefreshTokenRepository::new(&db),
            oauth_grants: OAuthGrantRepository::new(&db),
            db,
            jwt,
            password_reset_mailer: password_reset_mailer.map(Arc::new),
            trusted_proxies,
            rate_limiters,
            password_checker,
        }
    }
}
