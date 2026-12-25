use crate::domain::email_verification::EmailVerification;
use crate::domain::user::normalize_email;
use crate::repository::later_than;
use crate::services::mail::LinkMailer;
use crate::services::secure_token;
use mongodb::bson::DateTime;
use std::sync::Arc;

pub struct VerificationLink {
    mailer: Arc<LinkMailer>,
    token: String,
    verification: EmailVerification,
}

impl VerificationLink {
    pub fn issue(mailer: &Arc<LinkMailer>, email: &str) -> Self {
        let token = secure_token::generate();
        let verification = EmailVerification {
            sent_to: normalize_email(email),
            token_hash: secure_token::hash(&token),
            expires_at: later_than(DateTime::now(), mailer.token_ttl()),
        };
        Self {
            mailer: Arc::clone(mailer),
            token,
            verification,
        }
    }

    pub fn verification(&self) -> &EmailVerification {
        &self.verification
    }

    pub fn send(self) {
        self.mailer
            .send_in_background(self.verification.sent_to, self.token);
    }
}
