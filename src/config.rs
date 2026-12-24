use crate::AUTH_VERSION;
use crate::domain::role::Portal;
use crate::domain::terms::DEFAULT_TERMS_VERSION;
use crate::domain::user::User;
use crate::services::mail::RESET_LINK_PLACEHOLDER;
use crate::services::rate_limit::{RateLimitConfig, RateLimitRule};
use crate::validation::{PASSWORD_MIN_CHARS, validate_password_strength};
use figment::Figment;
use figment::providers::{Env, Format, Toml};
use missive::MailConfig;
use serde::Deserialize;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::time::Duration;

pub mod account;
pub mod oauth;

pub const MIN_JWT_SECRET_BYTES: usize = 32;
pub const MIN_INTERNAL_API_SECRET_BYTES: usize = 32;
pub const ENV_PREFIX_SEPARATOR: &str = "__";
pub const PORTAL_HEADER_PREFIX: &str = "portail_";
const MAX_TERMS_VERSION_CHARS: usize = 64;
const MAIL_SECTION: &str = "mail";
const PASSWORD_RESET_SECTION: &str = "password_reset";
const MAIL_PASSWORD_KEY: &str = "mail.password";

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    #[error("fichier de configuration introuvable : {0}")]
    FileNotFound(String),
    #[error("fichier de configuration invalide : {0}")]
    File(Box<figment::Error>),
    #[error(
        "project.env_prefix invalide : « {0} » (majuscules, chiffres et _, commence par une lettre, sans _ final ni __)"
    )]
    InvalidEnvPrefix(String),
    #[error("valeur de configuration obligatoire vide : {0}")]
    EmptyValue(&'static str),
    #[error("variable d'environnement requise manquante ou vide : {0}")]
    MissingSecret(&'static str),
    #[error("JWT_SECRET trop court : {0} octets (minimum {MIN_JWT_SECRET_BYTES})")]
    WeakJwtSecret(usize),
    #[error(
        "INTERNAL_API_SECRET trop court : {0} octets (minimum {MIN_INTERNAL_API_SECRET_BYTES})"
    )]
    WeakInternalApiSecret(usize),
    #[error(
        "ADMIN_PASSWORD trop faible : {PASSWORD_MIN_CHARS} caractères minimum, une majuscule, une minuscule, un chiffre, un caractère spécial, et absent des listes de mots de passe compromis"
    )]
    WeakAdminPassword,
    #[error("valeur invalide pour {0} : {1:?}")]
    InvalidValue(&'static str, String),
    #[error("token.cookie_prefix invalide : « {0} » (minuscules et chiffres uniquement)")]
    InvalidCookiePrefix(String),
    #[error("nom de portail invalide : « {0} » (minuscules, chiffres, _ et - uniquement)")]
    InvalidPortalName(String),
    #[error("portail déclaré plusieurs fois : {0}")]
    DuplicatePortal(String),
    #[error(
        "audience « {audience} » de {owner} déjà utilisée (les audiences des portails et token.audience doivent être distinctes)"
    )]
    DuplicateAudience { owner: String, audience: String },
    #[error("audience « {audience} » de {owner} entourée d'espaces")]
    PaddedAudience { owner: String, audience: String },
    #[error("aucun portail « {admin} » déclaré dans [[portals]]", admin = Portal::ADMIN)]
    MissingAdminPortal,
    #[error("le portail « {admin} » ne peut pas être déclaré open", admin = Portal::ADMIN)]
    OpenAdminPortal,
    #[error(
        "registration.default_roles ne peut pas contenir le rôle privilégié « {0} » : il s'attribue uniquement par l'administration"
    )]
    PrivilegedDefaultRole(String),
    #[error("les sections [mail] et [password_reset] vont ensemble : section [{0}] absente")]
    IncompleteMailSetup(&'static str),
    #[error("{0} interdit dans le fichier de configuration : utiliser la variable {1}")]
    SecretInFile(&'static str, String),
    #[error("{key} doit contenir le placeholder {placeholder}")]
    MissingPlaceholder {
        key: &'static str,
        placeholder: &'static str,
    },
    #[error("client OAuth déclaré plusieurs fois : {0}")]
    DuplicateOAuthClient(String),
    #[error(
        "personal_data_path du portail « {portal} » invalide : « {path} » (commence par un seul /, sans ?, #, %, \\, espace ni ..)"
    )]
    InvalidPersonalDataPath { portal: String, path: String },
    #[error(
        "le portail « {0} » déclare personal_data_path : account.gateway_url est alors obligatoire"
    )]
    MissingGatewayUrl(String),
    #[error("le portail « {admin} » ne peut pas déclarer personal_data_path", admin = Portal::ADMIN)]
    AdminPersonalDataPath,
}

impl From<figment::Error> for ConfigError {
    fn from(e: figment::Error) -> Self {
        ConfigError::File(Box::new(e))
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub project: ProjectConfig,
    #[serde(default)]
    pub environment: Environment,
    pub server: ServerConfig,
    pub token: TokenConfig,
    #[serde(default)]
    pub portals: Vec<PortalConfig>,
    #[serde(default)]
    pub registration: RegistrationConfig,
    #[serde(default)]
    pub mail: Option<MailConfig>,
    #[serde(default)]
    pub password_reset: Option<PasswordResetConfig>,
    #[serde(default)]
    pub oauth: Option<oauth::OAuthConfig>,
    #[serde(default)]
    pub terms: Option<TermsConfig>,
    #[serde(default)]
    pub account: Option<account::AccountConfig>,
}

impl Config {
    pub fn cookie_secure_effective(&self) -> bool {
        match self.environment {
            Environment::Prod => true,
            Environment::Dev => self.token.cookie_secure,
        }
    }

    pub fn portal(&self, name: &str) -> Option<&PortalConfig> {
        self.portals.iter().find(|portal| portal.is_named(name))
    }

    pub fn portal_from_header(&self, header_value: &str) -> Option<&PortalConfig> {
        header_value
            .strip_prefix(PORTAL_HEADER_PREFIX)
            .and_then(|name| self.portal(name))
    }

    pub fn portal_names(&self) -> impl Iterator<Item = &Portal> {
        self.portals.iter().map(|portal| &portal.name)
    }

    pub fn admits(&self, portal: &PortalConfig, roles: &[String]) -> bool {
        portal_admits(&self.portals, portal, roles)
    }

    pub fn terms_version(&self) -> &str {
        self.terms
            .as_ref()
            .map_or(DEFAULT_TERMS_VERSION, |terms| terms.version.as_str())
    }

    pub fn outdated_terms(&self, user: &User) -> bool {
        self.terms
            .as_ref()
            .is_some_and(|terms| user.terms_version.as_deref() != Some(terms.version.as_str()))
    }

    pub fn other_services(&self) -> Vec<String> {
        self.service_names(|_| true)
    }

    pub fn covered_services(&self) -> Vec<String> {
        self.service_names(|portal| portal.personal_data_path.is_some())
    }

    pub fn uncovered_services(&self) -> Vec<String> {
        self.service_names(|portal| portal.personal_data_path.is_none())
    }

    fn service_names(&self, selected: impl Fn(&PortalConfig) -> bool) -> Vec<String> {
        self.portals
            .iter()
            .filter(|portal| !portal.name.is_admin() && selected(portal))
            .map(|portal| portal.name.to_string())
            .collect()
    }

    pub fn personal_data_url(&self, portal: &PortalConfig) -> Option<String> {
        let gateway_url = self.account.as_ref()?.gateway_url.as_deref()?;
        let path = portal.personal_data_path.as_deref()?;
        Some(format!("{gateway_url}{path}"))
    }
}

pub fn portal_admits(portals: &[PortalConfig], portal: &PortalConfig, roles: &[String]) -> bool {
    if portal.open {
        has_portal_role(portals, roles)
    } else {
        roles.iter().any(|role| portal.is_named(role))
    }
}

fn has_portal_role(portals: &[PortalConfig], roles: &[String]) -> bool {
    roles
        .iter()
        .any(|role| portals.iter().any(|portal| portal.is_named(role)))
}

#[derive(Debug, Clone, Deserialize)]
pub struct PortalConfig {
    pub name: Portal,
    pub audience: String,
    #[serde(default)]
    pub open: bool,
    #[serde(default)]
    pub personal_data_path: Option<String>,
}

impl PortalConfig {
    fn is_named(&self, name: &str) -> bool {
        self.name.as_str() == name
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProjectConfig {
    pub name: String,
    pub env_prefix: String,
}

impl ProjectConfig {
    pub fn env_variable_prefix(&self) -> Result<String, ConfigError> {
        if is_valid_env_prefix(&self.env_prefix) {
            Ok(format!("{}{ENV_PREFIX_SEPARATOR}", self.env_prefix))
        } else {
            Err(ConfigError::InvalidEnvPrefix(self.env_prefix.clone()))
        }
    }
}

fn is_valid_env_prefix(prefix: &str) -> bool {
    prefix.starts_with(|c: char| c.is_ascii_uppercase())
        && !prefix.ends_with('_')
        && !prefix.contains(ENV_PREFIX_SEPARATOR)
        && prefix
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    #[default]
    Dev,
    Prod,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PasswordResetConfig {
    pub url: String,

    pub product_name: String,

    #[serde(default = "default_reset_ttl")]
    pub ttl_minutes: u64,

    #[serde(default)]
    pub subject: Option<String>,

    #[serde(default)]
    pub body: Option<String>,
}

fn default_reset_ttl() -> u64 {
    30
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_host")]
    pub host: IpAddr,
    pub port: u16,
    #[serde(default = "default_log_level")]
    pub log_level: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TokenConfig {
    pub ttl_minutes: u64,

    pub cookie_prefix: String,

    #[serde(default)]
    pub cookie_secure: bool,

    #[serde(default = "default_refresh_ttl_days")]
    pub refresh_ttl_days: u64,

    pub issuer: String,

    pub audience: String,

    #[serde(default)]
    pub cookie_domain: Option<String>,
}

impl TokenConfig {
    pub fn access_cookie_name(&self) -> String {
        format!("{}_token", self.cookie_prefix)
    }

    pub fn refresh_cookie_name(&self) -> String {
        format!("{}_refresh", self.cookie_prefix)
    }

    pub fn device_cookie_name(&self) -> String {
        format!("{}_device", self.cookie_prefix)
    }
}

fn default_refresh_ttl_days() -> u64 {
    7
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RegistrationConfig {
    #[serde(default)]
    pub default_roles: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TermsConfig {
    pub version: String,
}

#[derive(Clone)]
pub struct Secrets {
    pub jwt_secret: String,
    pub internal_api_secret: Option<String>,
    pub mongo_uri: String,
    pub admin_email: Option<String>,
    pub admin_password: Option<String>,
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secrets")
            .field("jwt_secret", &"***")
            .field(
                "internal_api_secret",
                &self.internal_api_secret.as_deref().map(|_| "***"),
            )
            .field("mongo_uri", &"***")
            .field("admin_email", &self.admin_email.as_deref().map(|_| "***"))
            .field(
                "admin_password",
                &self.admin_password.as_deref().map(|_| "***"),
            )
            .finish_non_exhaustive()
    }
}

pub struct Settings {
    pub config: Config,
    pub secrets: Secrets,
    pub rate_limit: RateLimitConfig,
    pub version: String,
}

#[derive(Deserialize)]
struct ProjectSection {
    project: ProjectConfig,
}

pub fn load(path: &str) -> Result<Settings, ConfigError> {
    ensure_file_exists(path)?;
    let file = Figment::new().merge(Toml::file_exact(path));
    let env_prefix = read_env_prefix(&file)?;
    ensure_mail_password_not_in_file(&file, &env_prefix)?;
    let mut config: Config = file
        .merge(Env::prefixed(&env_prefix).split(ENV_PREFIX_SEPARATOR))
        .extract()?;

    apply_env_overrides(&mut config);
    ensure_required_values(&config)?;
    validate_config(&config)?;
    ensure_mail_setup(&config)?;
    oauth::validate(config.oauth.as_ref(), config.environment)?;

    let secrets = load_secrets()?;
    validate_secrets(&secrets)?;
    let rate_limit = load_rate_limit()?;
    Ok(Settings {
        config,
        secrets,
        rate_limit,
        version: AUTH_VERSION.to_string(),
    })
}

fn ensure_file_exists(path: &str) -> Result<(), ConfigError> {
    if Path::new(path).is_file() {
        Ok(())
    } else {
        Err(ConfigError::FileNotFound(path.to_string()))
    }
}

fn read_env_prefix(file: &Figment) -> Result<String, ConfigError> {
    let ProjectSection { project } = file.extract()?;
    project.env_variable_prefix()
}

fn apply_env_overrides(config: &mut Config) {
    if let Some(port_str) = optional("PORT")
        && let Ok(port) = port_str.parse::<u16>()
    {
        config.server.port = port;
    }

    if let Some(issuer) = optional("JWT_ISSUER") {
        config.token.issuer = issuer;
    }
}

pub fn ensure_required_values(config: &Config) -> Result<(), ConfigError> {
    let required = [
        ("project.name", &config.project.name),
        ("token.cookie_prefix", &config.token.cookie_prefix),
        ("token.issuer", &config.token.issuer),
        ("token.audience", &config.token.audience),
    ];
    let portal_audiences = config
        .portals
        .iter()
        .map(|portal| ("portals.audience", &portal.audience));
    ensure_not_blank(required.into_iter().chain(portal_audiences))
}

fn ensure_not_blank<'a, V>(
    values: impl IntoIterator<Item = (&'static str, &'a V)>,
) -> Result<(), ConfigError>
where
    V: AsRef<str> + ?Sized + 'a,
{
    match values
        .into_iter()
        .find(|(_, value)| value.as_ref().trim().is_empty())
    {
        Some((name, _)) => Err(ConfigError::EmptyValue(name)),
        None => Ok(()),
    }
}

fn validate_config(config: &Config) -> Result<(), ConfigError> {
    validate_cookie_prefix(&config.token.cookie_prefix)?;
    validate_portals(&config.portals)?;
    validate_audiences(config)?;
    validate_registration(&config.registration)?;
    validate_terms(config.terms.as_ref())?;
    account::validate(config.account.as_ref(), &config.portals)
}

fn validate_terms(terms: Option<&TermsConfig>) -> Result<(), ConfigError> {
    match terms {
        Some(terms) if !is_valid_terms_version(&terms.version) => Err(ConfigError::InvalidValue(
            "terms.version",
            terms.version.clone(),
        )),
        _ => Ok(()),
    }
}

fn is_valid_terms_version(version: &str) -> bool {
    !version.is_empty()
        && version.trim() == version
        && version.chars().count() <= MAX_TERMS_VERSION_CHARS
        && !version.chars().any(char::is_control)
}

fn validate_cookie_prefix(cookie_prefix: &str) -> Result<(), ConfigError> {
    if is_valid_cookie_prefix(cookie_prefix) {
        Ok(())
    } else {
        Err(ConfigError::InvalidCookiePrefix(cookie_prefix.to_string()))
    }
}

fn is_valid_cookie_prefix(cookie_prefix: &str) -> bool {
    !cookie_prefix.is_empty()
        && cookie_prefix
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

fn validate_portals(portals: &[PortalConfig]) -> Result<(), ConfigError> {
    let mut names = HashSet::new();
    for portal in portals {
        let name = portal.name.as_str();
        if !is_valid_portal_name(name) {
            return Err(ConfigError::InvalidPortalName(name.to_string()));
        }
        if !names.insert(name) {
            return Err(ConfigError::DuplicatePortal(name.to_string()));
        }
    }
    match portals.iter().find(|portal| portal.name.is_admin()) {
        None => Err(ConfigError::MissingAdminPortal),
        Some(admin) if admin.open => Err(ConfigError::OpenAdminPortal),
        Some(_) => Ok(()),
    }
}

fn is_valid_portal_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

fn validate_audiences(config: &Config) -> Result<(), ConfigError> {
    let mut seen = HashSet::new();
    for (owner, audience) in audiences_with_owner(config) {
        if audience.trim() != audience {
            return Err(ConfigError::PaddedAudience {
                owner,
                audience: audience.to_string(),
            });
        }
        if !seen.insert(audience) {
            return Err(ConfigError::DuplicateAudience {
                owner,
                audience: audience.to_string(),
            });
        }
    }
    Ok(())
}

fn audiences_with_owner(config: &Config) -> impl Iterator<Item = (String, &str)> {
    let self_audience = ("token.audience".to_string(), config.token.audience.as_str());
    let portal_audiences = config.portals.iter().map(|portal| {
        (
            format!("portail « {} »", portal.name),
            portal.audience.as_str(),
        )
    });
    std::iter::once(self_audience).chain(portal_audiences)
}

fn validate_registration(registration: &RegistrationConfig) -> Result<(), ConfigError> {
    match registration
        .default_roles
        .iter()
        .map(|role| role.trim())
        .find(|role| *role == Portal::ADMIN)
    {
        Some(role) => Err(ConfigError::PrivilegedDefaultRole(role.to_string())),
        None => Ok(()),
    }
}

fn ensure_mail_password_not_in_file(file: &Figment, env_prefix: &str) -> Result<(), ConfigError> {
    if file.contains(MAIL_PASSWORD_KEY) {
        Err(ConfigError::SecretInFile(
            MAIL_PASSWORD_KEY,
            format!("{env_prefix}MAIL{ENV_PREFIX_SEPARATOR}PASSWORD"),
        ))
    } else {
        Ok(())
    }
}

fn ensure_mail_setup(config: &Config) -> Result<(), ConfigError> {
    match (&config.mail, &config.password_reset) {
        (Some(_), Some(password_reset)) => ensure_password_reset_values(password_reset),
        (Some(_), None) => Err(ConfigError::IncompleteMailSetup(PASSWORD_RESET_SECTION)),
        (None, Some(_)) => Err(ConfigError::IncompleteMailSetup(MAIL_SECTION)),
        (None, None) => Ok(()),
    }
}

fn ensure_password_reset_values(password_reset: &PasswordResetConfig) -> Result<(), ConfigError> {
    ensure_not_blank([
        ("password_reset.url", &password_reset.url),
        ("password_reset.product_name", &password_reset.product_name),
    ])?;
    ensure_no_control_character("password_reset.product_name", &password_reset.product_name)?;
    if let Some(subject) = &password_reset.subject {
        ensure_custom_subject(subject)?;
    }
    if let Some(body) = &password_reset.body {
        ensure_custom_body(body)?;
    }
    Ok(())
}

fn ensure_custom_subject(subject: &str) -> Result<(), ConfigError> {
    ensure_not_blank([("password_reset.subject", subject)])?;
    ensure_no_control_character("password_reset.subject", subject)
}

fn ensure_custom_body(body: &str) -> Result<(), ConfigError> {
    ensure_not_blank([("password_reset.body", body)])?;
    if body.contains(RESET_LINK_PLACEHOLDER) {
        Ok(())
    } else {
        Err(ConfigError::MissingPlaceholder {
            key: "password_reset.body",
            placeholder: RESET_LINK_PLACEHOLDER,
        })
    }
}

fn ensure_no_control_character(key: &'static str, value: &str) -> Result<(), ConfigError> {
    if value.chars().any(char::is_control) {
        Err(ConfigError::InvalidValue(key, value.to_string()))
    } else {
        Ok(())
    }
}

fn load_rate_limit() -> Result<RateLimitConfig, ConfigError> {
    Ok(RateLimitConfig {
        login: RateLimitRule {
            max: rate_limit_max("AUTH_RATE_LIMIT_LOGIN_MAX", 5)?,
            window: rate_limit_window("AUTH_RATE_LIMIT_LOGIN_WINDOW_SECS", 300)?,
        },
        forgot: RateLimitRule {
            max: rate_limit_max("AUTH_RATE_LIMIT_FORGOT_MAX", 3)?,
            window: rate_limit_window("AUTH_RATE_LIMIT_FORGOT_WINDOW_SECS", 900)?,
        },
        refresh: RateLimitRule {
            max: rate_limit_max("AUTH_RATE_LIMIT_REFRESH_MAX", 30)?,
            window: rate_limit_window("AUTH_RATE_LIMIT_REFRESH_WINDOW_SECS", 60)?,
        },
        token: RateLimitRule {
            max: rate_limit_max("AUTH_RATE_LIMIT_TOKEN_MAX", 30)?,
            window: rate_limit_window("AUTH_RATE_LIMIT_TOKEN_WINDOW_SECS", 60)?,
        },
    })
}

fn rate_limit_max(name: &'static str, default: u32) -> Result<u32, ConfigError> {
    match optional(name) {
        None => Ok(default),
        Some(raw) => raw
            .parse::<u32>()
            .ok()
            .filter(|max| *max > 0)
            .ok_or_else(|| ConfigError::InvalidValue(name, raw)),
    }
}

fn rate_limit_window(name: &'static str, default_secs: u64) -> Result<Duration, ConfigError> {
    match optional(name) {
        None => Ok(Duration::from_secs(default_secs)),
        Some(raw) => raw
            .parse::<u64>()
            .ok()
            .filter(|secs| *secs > 0)
            .map(Duration::from_secs)
            .ok_or_else(|| ConfigError::InvalidValue(name, raw)),
    }
}

fn load_secrets() -> Result<Secrets, ConfigError> {
    Ok(Secrets {
        jwt_secret: require("JWT_SECRET")?,
        internal_api_secret: optional("INTERNAL_API_SECRET"),
        mongo_uri: require("MONGO_URI")?,
        admin_email: optional("ADMIN_EMAIL"),
        admin_password: optional("ADMIN_PASSWORD"),
    })
}

fn require(name: &'static str) -> Result<String, ConfigError> {
    optional(name).ok_or(ConfigError::MissingSecret(name))
}

fn optional(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn validate_secrets(secrets: &Secrets) -> Result<(), ConfigError> {
    let jwt_len = secrets.jwt_secret.len();
    if jwt_len < MIN_JWT_SECRET_BYTES {
        return Err(ConfigError::WeakJwtSecret(jwt_len));
    }
    if let Some(internal_len) = secrets.internal_api_secret.as_ref().map(String::len)
        && internal_len < MIN_INTERNAL_API_SECRET_BYTES
    {
        return Err(ConfigError::WeakInternalApiSecret(internal_len));
    }
    if let Some(admin_password) = &secrets.admin_password {
        validate_password_strength(admin_password).map_err(|_| ConfigError::WeakAdminPassword)?;
    }
    Ok(())
}

fn default_host() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

fn default_log_level() -> String {
    "INFO".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG_MINIMALE: &str = r#"
        [project]
        name = "test"
        env_prefix = "TEST"

        [server]
        port = 8081

        [token]
        ttl_minutes = 15
        cookie_prefix = "test"
        issuer = "test-issuer"
        audience = "test-auth"

        [[portals]]
        name = "admin"
        audience = "test-admin"
    "#;

    fn secrets(jwt_secret: &str) -> Secrets {
        Secrets {
            jwt_secret: jwt_secret.to_string(),
            internal_api_secret: Some("un-secret-interne-suffisamment-long-aussi!".to_string()),
            mongo_uri: "mongodb://localhost:27017/test".to_string(),
            admin_email: None,
            admin_password: None,
        }
    }

    #[test]
    fn secret_jwt_trop_court_rejete() {
        let err = validate_secrets(&secrets("trop-court")).unwrap_err();
        assert!(matches!(err, ConfigError::WeakJwtSecret(10)));
    }

    #[test]
    fn secret_jwt_valide_accepte() {
        let ok = validate_secrets(&secrets("un-secret-suffisamment-long-pour-hs256!!"));
        assert!(ok.is_ok());
    }

    #[test]
    fn config_toml_valide_chargee() {
        let config: Config = Figment::new()
            .merge(Toml::string(CONFIG_MINIMALE))
            .extract()
            .expect("la config minimale doit se charger");
        assert_eq!(config.server.port, 8081);
        assert_eq!(config.server.log_level, "INFO");
        assert_eq!(config.token.ttl_minutes, 15);
        assert!(!config.token.cookie_secure);
        assert!(config.registration.default_roles.is_empty());
        assert!(ensure_required_values(&config).is_ok());
    }

    #[test]
    fn config_toml_invalide_rejetee() {
        let result: Result<Config, _> = Figment::new()
            .merge(Toml::string("[server]\nport = \"pas-un-port\""))
            .extract();
        assert!(result.is_err());
    }

    #[test]
    fn debug_des_secrets_ne_fuite_rien() {
        let s = secrets("un-secret-suffisamment-long-pour-hs256!!");
        let dump = format!("{s:?}");
        assert!(!dump.contains("hs256"));
        assert!(!dump.contains("mongodb://"));
    }
}
