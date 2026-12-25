use super::{ConfigError, ensure_not_blank};
use crate::services::mail::LINK_PLACEHOLDER;
use serde::Deserialize;

pub type PasswordResetConfig = LinkMailConfig<30>;
pub type EmailVerificationConfig = LinkMailConfig<1440>;

pub const PASSWORD_RESET_KEYS: LinkMailKeys = LinkMailKeys {
    url: "password_reset.url",
    product_name: "password_reset.product_name",
    subject: "password_reset.subject",
    body: "password_reset.body",
};

pub const EMAIL_VERIFICATION_KEYS: LinkMailKeys = LinkMailKeys {
    url: "email_verification.url",
    product_name: "email_verification.product_name",
    subject: "email_verification.subject",
    body: "email_verification.body",
};

pub struct LinkMailKeys {
    url: &'static str,
    product_name: &'static str,
    subject: &'static str,
    body: &'static str,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LinkMailConfig<const DEFAULT_TTL_MINUTES: u64> {
    pub url: String,

    pub product_name: String,

    #[serde(default = "default_ttl_minutes::<DEFAULT_TTL_MINUTES>")]
    pub ttl_minutes: u64,

    #[serde(default)]
    pub subject: Option<String>,

    #[serde(default)]
    pub body: Option<String>,
}

fn default_ttl_minutes<const MINUTES: u64>() -> u64 {
    MINUTES
}

impl<const DEFAULT_TTL_MINUTES: u64> LinkMailConfig<DEFAULT_TTL_MINUTES> {
    pub fn validate(&self, keys: &LinkMailKeys) -> Result<(), ConfigError> {
        ensure_not_blank([
            (keys.url, &self.url),
            (keys.product_name, &self.product_name),
        ])?;
        ensure_no_control_character(keys.product_name, &self.product_name)?;
        if let Some(subject) = &self.subject {
            ensure_custom_subject(keys.subject, subject)?;
        }
        if let Some(body) = &self.body {
            ensure_custom_body(keys.body, body)?;
        }
        Ok(())
    }
}

fn ensure_custom_subject(key: &'static str, subject: &str) -> Result<(), ConfigError> {
    ensure_not_blank([(key, subject)])?;
    ensure_no_control_character(key, subject)
}

fn ensure_custom_body(key: &'static str, body: &str) -> Result<(), ConfigError> {
    ensure_not_blank([(key, body)])?;
    if body.contains(LINK_PLACEHOLDER) {
        Ok(())
    } else {
        Err(ConfigError::MissingPlaceholder {
            key,
            placeholder: LINK_PLACEHOLDER,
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
