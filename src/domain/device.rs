use mongodb::bson::DateTime;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    pub id: String,

    pub secret_hash: String,

    #[serde(default)]
    pub label: String,

    pub first_seen: DateTime,
    pub last_seen: DateTime,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_ip: Option<String>,
}

impl Device {
    pub fn new(id: String, secret_hash: String, label: String, last_ip: Option<String>) -> Self {
        let now = DateTime::now();
        Self {
            id,
            secret_hash,
            label,
            first_seen: now,
            last_seen: now,
            last_ip,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn un_appareil_neuf_a_ses_deux_dates_egales() {
        let appareil = Device::new(
            "abc".to_string(),
            "empreinte".to_string(),
            "Chrome sur Windows".to_string(),
            Some("203.0.113.7".to_string()),
        );
        assert_eq!(appareil.first_seen, appareil.last_seen);
        assert_eq!(appareil.last_ip.as_deref(), Some("203.0.113.7"));
    }

    #[test]
    fn le_secret_n_est_pas_dans_la_structure() {
        let appareil = Device::new(
            "abc".to_string(),
            "empreinte".to_string(),
            String::new(),
            None,
        );
        let json = serde_json::to_string(&appareil).unwrap();
        assert!(json.contains("secret_hash"));
        assert!(!json.contains("\"secret\""));
    }
}
