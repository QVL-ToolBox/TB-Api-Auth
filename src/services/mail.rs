use crate::config::{Config, Environment, PasswordResetConfig};
use missive::{Body, MailError, Mailer};
use std::time::Duration;

pub const RESET_LINK_PLACEHOLDER: &str = "{url}";
const PRODUCT_NAME_PLACEHOLDER: &str = "{product_name}";
const TTL_MINUTES_PLACEHOLDER: &str = "{ttl_minutes}";
const PLACEHOLDER_OPENING: char = '{';
const DEFAULT_SUBJECT: &str = "Réinitialisation de votre mot de passe {product_name}";
const DEFAULT_BODY: &str = "Bonjour,\n\nPour définir un nouveau mot de passe, ouvrez ce lien \
     (valable {ttl_minutes} minutes) :\n{url}\n\n\
     Si vous n'êtes pas à l'origine de cette demande, ignorez cet email.";

impl From<Environment> for missive::Environment {
    fn from(environment: Environment) -> Self {
        match environment {
            Environment::Dev => missive::Environment::Dev,
            Environment::Prod => missive::Environment::Prod,
        }
    }
}

pub fn build_password_reset_mailer(
    config: &Config,
) -> Result<Option<PasswordResetMailer>, MailError> {
    let (Some(mail), Some(password_reset)) = (&config.mail, &config.password_reset) else {
        return Ok(None);
    };
    let mailer = Mailer::new(mail, config.environment.into())?;
    Ok(Some(PasswordResetMailer {
        mailer,
        config: password_reset.clone(),
    }))
}

pub struct PasswordResetMailer {
    mailer: Mailer,
    config: PasswordResetConfig,
}

impl PasswordResetMailer {
    pub fn token_ttl(&self) -> Duration {
        Duration::from_secs(self.config.ttl_minutes * 60)
    }

    pub async fn send_link(&self, to: &str, token: &str) {
        let link = self.reset_link(token);
        let subject = self.render(self.subject_template(), &link);
        let text = self.render(self.body_template(), &link);
        if let Err(error) = self.mailer.send(to, &subject, Body::Text(&text)).await {
            tracing::error!(error = %error, "Envoi du mail de réinitialisation en échec");
        }
    }

    fn reset_link(&self, token: &str) -> String {
        format!("{}?token={token}", self.config.url)
    }

    fn subject_template(&self) -> &str {
        self.config.subject.as_deref().unwrap_or(DEFAULT_SUBJECT)
    }

    fn body_template(&self) -> &str {
        self.config.body.as_deref().unwrap_or(DEFAULT_BODY)
    }

    fn render(&self, template: &str, link: &str) -> String {
        let ttl_minutes = self.config.ttl_minutes.to_string();
        fill_placeholders(
            template,
            &[
                (PRODUCT_NAME_PLACEHOLDER, self.config.product_name.as_str()),
                (RESET_LINK_PLACEHOLDER, link),
                (TTL_MINUTES_PLACEHOLDER, ttl_minutes.as_str()),
            ],
        )
    }
}

fn fill_placeholders(template: &str, values: &[(&str, &str)]) -> String {
    let mut filled = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find(PLACEHOLDER_OPENING) {
        filled.push_str(&rest[..start]);
        let tail = &rest[start..];
        match values
            .iter()
            .find(|(placeholder, _)| tail.starts_with(*placeholder))
        {
            Some((placeholder, value)) => {
                filled.push_str(value);
                rest = &tail[placeholder.len()..];
            }
            None => {
                filled.push(PLACEHOLDER_OPENING);
                rest = &tail[PLACEHOLDER_OPENING.len_utf8()..];
            }
        }
    }
    filled.push_str(rest);
    filled
}
