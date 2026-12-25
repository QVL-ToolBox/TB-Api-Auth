use mongodb::bson::DateTime;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailVerification {
    pub sent_to: String,
    pub token_hash: String,
    pub expires_at: DateTime,
}
