use crate::AUTH_VERSION;
use crate::config::{self, ConfigError, Settings};
use crate::domain::user::User;
use crate::middleware::auth::ADMIN_ROLE;
use crate::repository::roles::PortalRoleError;
use crate::repository::users::RepositoryError;
use crate::repository::{self, DatabaseError};
use crate::routes;
use crate::services::mail::{
    LinkMailer, build_email_verification_mailer, build_password_reset_mailer,
};
use crate::services::password::{self, PasswordChecker};
use crate::services::rate_limit::{EmailQuota, EmailQuotaConfig, RateLimiters};
use crate::state::AppState;
use missive::MailError;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

const RATE_LIMIT_CLEANUP_PERIOD: Duration = Duration::from_secs(60);
const ADMIN_DISPLAY_NAME: &str = "Administrateur";

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RunError {
    #[error("configuration invalide : {0}")]
    Config(#[from] ConfigError),
    #[error("configuration mail invalide : {0}")]
    Mail(#[source] MailError),
    #[error("MongoDB injoignable : {0}")]
    Database(#[from] DatabaseError),
    #[error("création des index MongoDB en échec : {0}")]
    Indexes(#[source] mongodb::error::Error),
    #[error("seed des rôles portail en échec : {0}")]
    PortalRoles(#[source] mongodb::error::Error),
    #[error(
        "rôle portail impossible à créer : le nom « {0} » est déjà pris par un autre rôle (sub ou rattaché à un autre portail)"
    )]
    PortalRoleNameTaken(String),
    #[error("reprise des acceptations des CGU en échec : {0}")]
    TermsAcceptances(#[source] mongodb::error::Error),
    #[error("seed de l'administrateur en échec : {0}")]
    AdminSeed(#[from] AdminSeedError),
    #[error("préparation de la vérification des mots de passe en échec : {0}")]
    PasswordChecker(argon2::password_hash::Error),
    #[error("écoute sur {addr} refusée : {source}")]
    Bind {
        addr: SocketAddr,
        source: std::io::Error,
    },
    #[error("erreur serveur : {0}")]
    Serve(#[source] std::io::Error),
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AdminSeedError {
    #[error("{0}")]
    Repository(#[from] RepositoryError),
    #[error("erreur base de données : {0}")]
    Database(#[from] mongodb::error::Error),
    #[error("hachage du mot de passe : {0}")]
    PasswordHash(argon2::password_hash::Error),
    #[error("compte administrateur existant sans identifiant")]
    MissingUserId,
}

pub async fn run(config_path: &str, version: &str) -> Result<(), RunError> {
    dotenvy::dotenv().ok();

    let (loaded, email_quota) = load_configuration(config_path).inspect_err(|error| {
        eprintln!("Démarrage impossible — configuration invalide : {error}");
    })?;
    let settings = Settings {
        version: version.to_string(),
        ..loaded
    };

    init_tracing(&settings.config.server.log_level);

    serve(settings, &email_quota).await.inspect_err(log_failure)
}

fn load_configuration(config_path: &str) -> Result<(Settings, EmailQuotaConfig), ConfigError> {
    let settings = config::load(config_path)?;
    let email_quota = if settings.config.email_verification.is_some() {
        config::load_email_quota()?
    } else {
        EmailQuotaConfig::default()
    };
    Ok((settings, email_quota))
}

async fn serve(settings: Settings, email_quota: &EmailQuotaConfig) -> Result<(), RunError> {
    let password_reset_mailer = build_password_reset_mailer_or_warn(&settings)?;
    let email_verification_mailer =
        build_email_verification_mailer(&settings.config).map_err(RunError::Mail)?;
    let password_checker = PasswordChecker::generate().map_err(RunError::PasswordChecker)?;
    let db = repository::connect(&settings.secrets.mongo_uri).await?;

    let state = AppState::new(settings, db, password_reset_mailer, password_checker)
        .with_email_verification_mailer(email_verification_mailer)
        .with_email_quota(email_quota);
    prepare_database(&state).await?;
    spawn_rate_limit_cleanup(state.rate_limiters.clone(), state.email_quota.clone());

    listen(state).await
}

fn build_password_reset_mailer_or_warn(
    settings: &Settings,
) -> Result<Option<LinkMailer>, RunError> {
    let mailer = build_password_reset_mailer(&settings.config).map_err(RunError::Mail)?;
    if mailer.is_none() {
        tracing::warn!(
            "Section [mail] absente : aucun lien de réinitialisation du mot de passe ne sera envoyé"
        );
    }
    Ok(mailer)
}

async fn prepare_database(state: &AppState) -> Result<(), RunError> {
    ensure_indexes(state).await.map_err(RunError::Indexes)?;
    ensure_oauth_indexes(state)
        .await
        .map_err(RunError::Indexes)?;
    ensure_email_verification_index(state)
        .await
        .map_err(RunError::Indexes)?;
    state
        .roles
        .ensure_portal_roles(&state.settings.config.portals)
        .await
        .map_err(portal_roles_failure)?;
    backfill_terms_acceptances(state)
        .await
        .map_err(RunError::TermsAcceptances)?;
    seed_admin(state).await?;
    Ok(())
}

async fn backfill_terms_acceptances(state: &AppState) -> Result<(), mongodb::error::Error> {
    if state.settings.config.terms.is_none() {
        return Ok(());
    }
    let backfilled = state.users.backfill_terms_acceptances().await?;
    if backfilled > 0 {
        tracing::info!(backfilled, "Historique des acceptations des CGU initialisé");
    }
    Ok(())
}

fn portal_roles_failure(error: PortalRoleError) -> RunError {
    match error {
        PortalRoleError::NameTaken(name) => RunError::PortalRoleNameTaken(name),
        PortalRoleError::Database(e) => RunError::PortalRoles(e),
    }
}

async fn ensure_indexes(state: &AppState) -> Result<(), mongodb::error::Error> {
    state.users.ensure_indexes().await?;
    state.roles.ensure_indexes().await?;
    state.reset_tokens.ensure_indexes().await?;
    state.login_events.ensure_indexes().await?;
    state.refresh_tokens.ensure_indexes().await
}

async fn ensure_oauth_indexes(state: &AppState) -> Result<(), mongodb::error::Error> {
    if state.settings.config.oauth.is_none() {
        return Ok(());
    }
    state.oauth_grants.ensure_indexes().await
}

async fn ensure_email_verification_index(state: &AppState) -> Result<(), mongodb::error::Error> {
    if state.email_verification_mailer.is_none() {
        return Ok(());
    }
    state.users.ensure_email_verification_index().await
}

async fn listen(state: AppState) -> Result<(), RunError> {
    let server = &state.settings.config.server;
    let addr = SocketAddr::new(server.host, server.port);
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|source| RunError::Bind { addr, source })?;

    tracing::info!(
        %addr,
        service = %state.settings.config.project.name,
        version = %state.settings.version,
        auth_version = AUTH_VERSION,
        "Service d'authentification démarré"
    );
    serve_until(listener, state, shutdown_signal()).await
}

async fn serve_until(
    listener: TcpListener,
    state: AppState,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), RunError> {
    let service = routes::router(state).into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, service)
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(RunError::Serve)
}

async fn shutdown_signal() {
    tokio::select! {
        () = interrupt_signal() => {}
        () = terminate_signal() => {}
    }
    tracing::info!("Signal d'arrêt reçu, arrêt propre du serveur");
}

async fn interrupt_signal() {
    if let Err(error) = tokio::signal::ctrl_c().await {
        tracing::error!(%error, "Écoute du signal SIGINT impossible");
        std::future::pending::<()>().await;
    }
}

#[cfg(unix)]
async fn terminate_signal() {
    use tokio::signal::unix::{SignalKind, signal};

    match signal(SignalKind::terminate()) {
        Ok(mut sigterm) => {
            sigterm.recv().await;
        }
        Err(error) => {
            tracing::error!(%error, "Écoute du signal SIGTERM impossible");
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(not(unix))]
async fn terminate_signal() {
    std::future::pending::<()>().await;
}

fn log_failure(error: &RunError) {
    match error {
        RunError::Serve(_) => tracing::error!(error = %error, "Arrêt du serveur"),
        _ => tracing::error!(error = %error, "Démarrage impossible"),
    }
}

fn spawn_rate_limit_cleanup(rate_limiters: Arc<RateLimiters>, email_quota: Arc<EmailQuota>) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(RATE_LIMIT_CLEANUP_PERIOD);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            rate_limiters.cleanup();
            email_quota.cleanup();
        }
    });
}

async fn seed_admin(state: &AppState) -> Result<(), AdminSeedError> {
    let secrets = &state.settings.secrets;
    let (Some(email), Some(admin_password)) = (&secrets.admin_email, &secrets.admin_password)
    else {
        tracing::info!("Seed admin ignoré : ADMIN_EMAIL / ADMIN_PASSWORD absents");
        return Ok(());
    };

    match state.users.find_by_email(email).await? {
        Some(existing) => grant_admin_role(state, existing).await,
        None => create_admin(state, email, admin_password).await,
    }
}

async fn grant_admin_role(state: &AppState, existing: User) -> Result<(), AdminSeedError> {
    if existing.roles.iter().any(|role| role == ADMIN_ROLE) {
        tracing::info!("Administrateur déjà présent avec le rôle, seed ignoré");
        return Ok(());
    }

    let user_id = existing.id.ok_or(AdminSeedError::MissingUserId)?;
    let mut roles = existing.roles;
    roles.push(ADMIN_ROLE.to_string());
    state.users.cancel_email_verification(user_id).await?;
    state.users.update_roles(user_id, &roles).await?;
    tracing::info!("Rôle admin ajouté au compte administrateur existant");
    Ok(())
}

async fn create_admin(
    state: &AppState,
    email: &str,
    admin_password: &str,
) -> Result<(), AdminSeedError> {
    let password_hash = password::hash(admin_password).map_err(AdminSeedError::PasswordHash)?;
    let mut user = User::new(email, password_hash, vec![ADMIN_ROLE.to_string()]);
    user.name = ADMIN_DISPLAY_NAME.to_string();

    match state.users.insert(&user).await {
        Ok(id) => {
            tracing::info!(user_id = %id, "Administrateur créé");
            Ok(())
        }
        Err(RepositoryError::DuplicateEmail) => {
            tracing::info!("Administrateur déjà présent, seed ignoré");
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

fn init_tracing(level: &str) {
    let filter = tracing_subscriber::EnvFilter::try_new(level.to_lowercase())
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .try_init()
        .ok();
}

#[cfg(test)]
mod tests {
    use super::serve_until;
    use crate::config::{
        Config, Environment, PortalConfig, ProjectConfig, RegistrationConfig, Secrets,
        ServerConfig, Settings, TokenConfig,
    };
    use crate::services::password::PasswordChecker;
    use crate::services::rate_limit::{RateLimitConfig, RateLimitRule};
    use crate::state::AppState;
    use std::net::SocketAddr;
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    const SLOW_DATABASE_TIMEOUT: Duration = Duration::from_millis(1500);
    const SIGNAL_DELAY: Duration = Duration::from_millis(300);
    const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(10);

    fn rule(max: u32) -> RateLimitRule {
        RateLimitRule {
            max,
            window: Duration::from_secs(60),
        }
    }

    fn slow_database() -> mongodb::Database {
        let options = mongodb::options::ClientOptions::builder()
            .hosts(vec![mongodb::options::ServerAddress::Tcp {
                host: "localhost".to_string(),
                port: Some(1),
            }])
            .server_selection_timeout(SLOW_DATABASE_TIMEOUT)
            .build();
        mongodb::Client::with_options(options)
            .unwrap()
            .database("serve_until")
    }

    fn state() -> AppState {
        let config = Config {
            project: ProjectConfig {
                name: "auth".to_string(),
                env_prefix: "TEST".to_string(),
            },
            environment: Environment::Dev,
            server: ServerConfig {
                host: std::net::Ipv4Addr::LOCALHOST.into(),
                port: 0,
                log_level: "INFO".to_string(),
            },
            token: TokenConfig {
                cookie_domain: None,
                ttl_minutes: 15,
                cookie_prefix: "test".to_string(),
                cookie_secure: false,
                refresh_ttl_days: 7,
                issuer: "issuer".to_string(),
                audience: "auth".to_string(),
            },
            portals: vec![PortalConfig {
                name: "admin".into(),
                audience: "admin".to_string(),
                open: false,
                personal_data_path: None,
            }],
            registration: RegistrationConfig {
                default_roles: Vec::new(),
            },
            mail: None,
            password_reset: None,
            email_verification: None,
            oauth: None,
            terms: None,
            account: None,
        };
        let secrets = Secrets {
            jwt_secret: "un-secret-jwt-de-test-suffisamment-long!!".to_string(),
            internal_api_secret: None,
            mongo_uri: "mongodb://localhost:1/serve_until".to_string(),
            admin_email: None,
            admin_password: None,
        };
        AppState::new(
            Settings {
                config,
                secrets,
                rate_limit: RateLimitConfig {
                    login: rule(100),
                    forgot: rule(100),
                    forgot_ip: rule(100),
                    refresh: rule(100),
                    token: rule(100),
                },
                version: "0.0.0-test".to_string(),
            },
            slow_database(),
            None,
            PasswordChecker::generate().unwrap(),
        )
    }

    async fn start_server() -> (
        SocketAddr,
        oneshot::Sender<()>,
        tokio::task::JoinHandle<Result<(), super::RunError>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown, signal) = oneshot::channel::<()>();
        let server = tokio::spawn(serve_until(listener, state(), async {
            let _ = signal.await;
        }));
        (addr, shutdown, server)
    }

    #[tokio::test]
    async fn serve_until_termine_la_requete_en_cours_puis_renvoie_ok() {
        let (addr, shutdown, server) = start_server().await;
        let request = tokio::spawn(
            reqwest::Client::new()
                .post(format!("http://{addr}/login"))
                .json(&serde_json::json!({
                    "email": "arret-propre@test.fr",
                    "password": "Bon-Mot-De-Passe1"
                }))
                .send(),
        );
        tokio::time::sleep(SIGNAL_DELAY).await;
        assert!(
            !request.is_finished(),
            "la requete doit etre en cours au moment du signal"
        );

        shutdown.send(()).unwrap();

        let response = request
            .await
            .unwrap()
            .expect("la requete lancee avant le signal doit recevoir sa reponse");
        response.bytes().await.expect("corps de reponse complet");
        let result = tokio::time::timeout(SHUTDOWN_DEADLINE, server)
            .await
            .expect("serve_until doit se terminer apres le signal")
            .unwrap();
        assert!(
            result.is_ok(),
            "serve_until doit renvoyer Ok(()) : {result:?}"
        );
    }

    #[tokio::test]
    async fn serve_until_sans_requete_en_cours_renvoie_ok_et_libere_le_port() {
        let (addr, shutdown, server) = start_server().await;

        shutdown.send(()).unwrap();

        let result = tokio::time::timeout(SHUTDOWN_DEADLINE, server)
            .await
            .expect("serve_until doit se terminer apres le signal")
            .unwrap();
        assert!(
            result.is_ok(),
            "serve_until doit renvoyer Ok(()) : {result:?}"
        );
        assert!(tokio::net::TcpStream::connect(addr).await.is_err());
    }
}
