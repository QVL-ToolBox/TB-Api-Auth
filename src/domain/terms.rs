use mongodb::bson::DateTime;
use serde::{Deserialize, Serialize};

pub const DEFAULT_TERMS_VERSION: &str = "v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TermsAcceptance {
    pub version: String,
    pub accepted_at: DateTime,
}

impl TermsAcceptance {
    pub fn now(version: &str) -> Self {
        Self {
            version: version.to_string(),
            accepted_at: DateTime::now(),
        }
    }
}

pub fn declared_version(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim).filter(|version| !version.is_empty())
}
