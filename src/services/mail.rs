use crate::config::link_mail::LinkMailConfig;
use crate::config::{Config, Environment};
use missive::{Body, MailError, Mailer};
use std::sync::Arc;
use std::time::Duration;

pub const LINK_PLACEHOLDER: &str = "{url}";
const PRODUCT_NAME_PLACEHOLDER: &str = "{product_name}";
const TTL_MINUTES_PLACEHOLDER: &str = "{ttl_minutes}";
const PLACEHOLDER_OPENING: char = '{';

const PASSWORD_RESET_TEXTS: LinkMailTexts = LinkMailTexts {
    default_subject: "Réinitialisation de votre mot de passe {product_name}",
    default_body: "Bonjour,\n\nPour définir un nouveau mot de passe, ouvrez ce lien \
         (valable {ttl_minutes} minutes) :\n{url}\n\n\
         Si vous n'êtes pas à l'origine de cette demande, ignorez cet email.",
    failure_context: "Envoi du mail de réinitialisation en échec",
};

const EMAIL_VERIFICATION_TEXTS: LinkMailTexts = LinkMailTexts {
    default_subject: "Activez votre compte {product_name}",
    default_body: "Bonjour,\n\nPour activer votre compte {product_name}, ouvrez ce lien :\n{url}\n\n\
         Ce lien a une durée limitée. S'il a expiré, demandez-en un nouveau.\n\n\
         Si vous n'avez pas créé de compte, ignorez cet email et n'ouvrez pas le lien.",
    failure_context: "Envoi du mail de vérification de l'adresse en échec",
};

impl From<Environment> for missive::Environment {
    fn from(environment: Environment) -> Self {
        match environment {
            Environment::Dev => missive::Environment::Dev,
            Environment::Prod => missive::Environment::Prod,
        }
    }
}

struct LinkMailTexts {
    default_subject: &'static str,
    default_body: &'static str,
    failure_context: &'static str,
}

pub fn build_password_reset_mailer(config: &Config) -> Result<Option<LinkMailer>, MailError> {
    build_link_mailer(config, config.password_reset.as_ref(), PASSWORD_RESET_TEXTS)
}

pub fn build_email_verification_mailer(config: &Config) -> Result<Option<LinkMailer>, MailError> {
    build_link_mailer(
        config,
        config.email_verification.as_ref(),
        EMAIL_VERIFICATION_TEXTS,
    )
}

fn build_link_mailer<const DEFAULT_TTL_MINUTES: u64>(
    config: &Config,
    link_mail: Option<&LinkMailConfig<DEFAULT_TTL_MINUTES>>,
    texts: LinkMailTexts,
) -> Result<Option<LinkMailer>, MailError> {
    let (Some(mail), Some(link_mail)) = (&config.mail, link_mail) else {
        return Ok(None);
    };
    let mailer = Mailer::new(mail, config.environment.into())?;
    Ok(Some(LinkMailer {
        mailer,
        url: link_mail.url.clone(),
        product_name: link_mail.product_name.clone(),
        ttl_minutes: link_mail.ttl_minutes,
        subject: custom_or_default(link_mail.subject.as_deref(), texts.default_subject),
        body: custom_or_default(link_mail.body.as_deref(), texts.default_body),
        failure_context: texts.failure_context,
    }))
}

fn custom_or_default(custom: Option<&str>, default: &str) -> String {
    custom.unwrap_or(default).to_string()
}

pub struct LinkMailer {
    mailer: Mailer,
    url: String,
    product_name: String,
    ttl_minutes: u64,
    subject: String,
    body: String,
    failure_context: &'static str,
}

impl LinkMailer {
    pub fn token_ttl(&self) -> Duration {
        Duration::from_secs(self.ttl_minutes * 60)
    }

    pub fn send_in_background(self: Arc<Self>, recipient: String, token: String) {
        tokio::spawn(async move {
            self.send_link(&recipient, &token).await;
        });
    }

    async fn send_link(&self, to: &str, token: &str) {
        let link = self.link(token);
        let subject = self.render(&self.subject, &link);
        let text = self.render(&self.body, &link);
        if let Err(error) = self.mailer.send(to, &subject, Body::Text(&text)).await {
            tracing::error!(error = %error, "{}", self.failure_context);
        }
    }

    fn link(&self, token: &str) -> String {
        format!("{}?token={token}", self.url)
    }

    fn render(&self, template: &str, link: &str) -> String {
        let ttl_minutes = self.ttl_minutes.to_string();
        fill_placeholders(
            template,
            &[
                (PRODUCT_NAME_PLACEHOLDER, self.product_name.as_str()),
                (LINK_PLACEHOLDER, link),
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
