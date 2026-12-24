use super::{ConfigError, Environment};
use serde::Deserialize;
use std::collections::HashSet;
use std::ops::RangeInclusive;
use std::time::Duration;

const HTTPS_SCHEME: &str = "https";
const HTTP_SCHEME: &str = "http";
const HTTPS_DEFAULT_PORT: u16 = 443;
const HTTP_DEFAULT_PORT: u16 = 80;
const AUTHORITY_MARKER: &str = "//";
const CLIENT_ID_LENGTH: RangeInclusive<usize> = 3..=64;
const CLIENT_NAME_LENGTH: RangeInclusive<usize> = 1..=64;
const REFRESH_IDLE_DAYS: RangeInclusive<u64> = 1..=90;
const FAMILY_MAX_DAYS: RangeInclusive<u64> = 1..=180;
const SECONDS_PER_DAY: u64 = 24 * 3600;
const FORBIDDEN_LOGIN_URL_CHARACTERS: [char; 3] = ['?', '#', '@'];
const FORBIDDEN_PATH_CHARACTERS: [char; 4] = ['?', '#', '%', '\\'];
const FORBIDDEN_REDIRECT_URI_CHARACTERS: [char; 10] =
    ['*', '?', '#', '%', '\\', '@', ';', ',', '\'', '"'];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthConfig {
    pub login_url: String,
    pub authorize_path: String,
    #[serde(default = "default_refresh_idle_days")]
    pub refresh_idle_days: u64,
    #[serde(default = "default_family_max_days")]
    pub family_max_days: u64,
    #[serde(default)]
    pub clients: Vec<OAuthClientConfig>,
}

impl OAuthConfig {
    pub fn client(&self, client_id: &str) -> Option<&OAuthClientConfig> {
        self.clients
            .iter()
            .find(|client| client.client_id == client_id)
    }

    pub fn public_origin(&self) -> Option<String> {
        let (scheme, rest) = self.login_url.split_once(':')?;
        Some(format!("{scheme}:{AUTHORITY_MARKER}{}", authority(rest)?))
    }

    pub fn refresh_idle(&self) -> Duration {
        Duration::from_secs(self.refresh_idle_days * SECONDS_PER_DAY)
    }

    pub fn family_lifetime(&self) -> Duration {
        Duration::from_secs(self.family_max_days * SECONDS_PER_DAY)
    }
}

fn default_refresh_idle_days() -> u64 {
    30
}

fn default_family_max_days() -> u64 {
    90
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthClientConfig {
    pub client_id: String,
    pub name: String,
    pub redirect_uris: Vec<String>,
}

impl OAuthClientConfig {
    pub fn declared_redirect_uri(&self, candidate: &str) -> Option<&str> {
        self.redirect_uris
            .iter()
            .map(String::as_str)
            .find(|declared| *declared == candidate)
    }
}

pub fn form_action_source(redirect_uri: &str) -> String {
    match redirect_uri.split_once(':') {
        Some((HTTPS_SCHEME, rest)) => format!(
            "{HTTPS_SCHEME}:{AUTHORITY_MARKER}{}",
            authority(rest).unwrap_or_default()
        ),
        Some((scheme, _)) => format!("{scheme}:"),
        None => String::new(),
    }
}

pub fn validate(oauth: Option<&OAuthConfig>, environment: Environment) -> Result<(), ConfigError> {
    let Some(oauth) = oauth else {
        return Ok(());
    };
    ensure(
        is_valid_login_url(&oauth.login_url, environment),
        "oauth.login_url",
        &oauth.login_url,
    )?;
    ensure(
        is_plain_absolute_path(&oauth.authorize_path),
        "oauth.authorize_path",
        &oauth.authorize_path,
    )?;
    validate_lifetimes(oauth)?;
    validate_clients(&oauth.clients)
}

fn authority(hierarchical_part: &str) -> Option<&str> {
    let rest = hierarchical_part.strip_prefix(AUTHORITY_MARKER)?;
    let end = rest.find('/').unwrap_or(rest.len());
    Some(&rest[..end])
}

fn ensure(valid: bool, key: &'static str, value: &str) -> Result<(), ConfigError> {
    if valid {
        Ok(())
    } else {
        Err(ConfigError::InvalidValue(key, value.to_string()))
    }
}

fn is_valid_login_url(login_url: &str, environment: Environment) -> bool {
    let Some((scheme, rest)) = login_url.split_once(':') else {
        return false;
    };
    is_allowed_login_scheme(scheme, environment)
        && authority(rest).is_some_and(|host_and_port| {
            is_valid_authority(host_and_port) && !has_default_port(scheme, host_and_port)
        })
        && login_url
            .chars()
            .all(|c| c.is_ascii_graphic() && !FORBIDDEN_LOGIN_URL_CHARACTERS.contains(&c))
}

fn is_allowed_login_scheme(scheme: &str, environment: Environment) -> bool {
    scheme == HTTPS_SCHEME || (scheme == HTTP_SCHEME && environment == Environment::Dev)
}

fn has_default_port(scheme: &str, authority: &str) -> bool {
    let default_port = if scheme == HTTPS_SCHEME {
        HTTPS_DEFAULT_PORT
    } else {
        HTTP_DEFAULT_PORT
    };
    authority
        .split_once(':')
        .is_some_and(|(_, port)| port.parse::<u16>() == Ok(default_port))
}

pub(super) fn is_valid_authority(authority: &str) -> bool {
    match authority.split_once(':') {
        Some((host, port)) => is_valid_host(host) && is_valid_port(port),
        None => is_valid_host(authority),
    }
}

fn is_valid_host(host: &str) -> bool {
    !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

pub(super) fn is_plain_absolute_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with(AUTHORITY_MARKER)
        && path
            .chars()
            .all(|c| c.is_ascii_graphic() && !FORBIDDEN_PATH_CHARACTERS.contains(&c))
}

fn validate_lifetimes(oauth: &OAuthConfig) -> Result<(), ConfigError> {
    ensure(
        REFRESH_IDLE_DAYS.contains(&oauth.refresh_idle_days),
        "oauth.refresh_idle_days",
        &oauth.refresh_idle_days.to_string(),
    )?;
    ensure(
        FAMILY_MAX_DAYS.contains(&oauth.family_max_days)
            && oauth.family_max_days >= oauth.refresh_idle_days,
        "oauth.family_max_days",
        &oauth.family_max_days.to_string(),
    )
}

fn validate_clients(clients: &[OAuthClientConfig]) -> Result<(), ConfigError> {
    if clients.is_empty() {
        return Err(ConfigError::EmptyValue("oauth.clients"));
    }
    let mut client_ids = HashSet::new();
    for client in clients {
        validate_client(client)?;
        if !client_ids.insert(client.client_id.as_str()) {
            return Err(ConfigError::DuplicateOAuthClient(client.client_id.clone()));
        }
    }
    Ok(())
}

fn validate_client(client: &OAuthClientConfig) -> Result<(), ConfigError> {
    ensure(
        is_valid_client_id(&client.client_id),
        "oauth.clients.client_id",
        &client.client_id,
    )?;
    ensure(
        is_valid_client_name(&client.name),
        "oauth.clients.name",
        &client.name,
    )?;
    if client.redirect_uris.is_empty() {
        return Err(ConfigError::EmptyValue("oauth.clients.redirect_uris"));
    }
    client.redirect_uris.iter().try_for_each(|redirect_uri| {
        ensure(
            is_valid_redirect_uri(redirect_uri),
            "oauth.clients.redirect_uris",
            redirect_uri,
        )
    })
}

fn is_valid_client_id(client_id: &str) -> bool {
    CLIENT_ID_LENGTH.contains(&client_id.len())
        && client_id.chars().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_' || c == '-'
        })
}

fn is_valid_client_name(name: &str) -> bool {
    CLIENT_NAME_LENGTH.contains(&name.chars().count())
        && !name.trim().is_empty()
        && !name.chars().any(char::is_control)
}

fn is_valid_redirect_uri(redirect_uri: &str) -> bool {
    let Some((scheme, rest)) = redirect_uri.split_once(':') else {
        return false;
    };
    let has_valid_target = match scheme {
        HTTPS_SCHEME => authority(rest).is_some_and(is_valid_authority),
        _ => is_private_scheme(scheme) && !rest.is_empty(),
    };
    has_valid_target
        && redirect_uri
            .chars()
            .all(|c| c.is_ascii_graphic() && !FORBIDDEN_REDIRECT_URI_CHARACTERS.contains(&c))
}

fn is_private_scheme(scheme: &str) -> bool {
    scheme.starts_with(|c: char| c.is_ascii_lowercase())
        && scheme.contains('.')
        && !scheme.ends_with('.')
        && !scheme.contains("..")
        && scheme
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-' | '+'))
}
