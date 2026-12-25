use crate::domain::device::Device;
use crate::domain::email_verification::EmailVerification;
use crate::domain::terms::TermsAcceptance;
use mongodb::bson::DateTime;
use mongodb::bson::oid::ObjectId;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    #[serde(rename = "_id", skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,

    #[serde(default)]
    pub name: String,

    pub email: String,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hash: Option<String>,

    #[serde(default, deserialize_with = "deserialize_roles")]
    pub roles: Vec<String>,

    #[serde(default)]
    pub status: AccountStatus,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_verification: Option<EmailVerification>,

    #[serde(default)]
    pub whitelist_only: bool,

    #[serde(default)]
    pub devices: Vec<Device>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_accepted_at: Option<DateTime>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_version: Option<String>,

    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub terms_acceptances: Vec<TermsAcceptance>,
    pub created_at: DateTime,
    pub updated_at: DateTime,
}

pub fn normalize_email(raw: &str) -> String {
    raw.trim().to_lowercase()
}

pub fn deserialize_roles<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum RolesFormat {
        Flat(Vec<String>),
        PerPortalMany(HashMap<String, Vec<String>>),
        PerPortalOne(HashMap<String, String>),
    }

    let collected = match RolesFormat::deserialize(deserializer)? {
        RolesFormat::Flat(roles) => roles,
        RolesFormat::PerPortalMany(map) => map.into_values().flatten().collect(),
        RolesFormat::PerPortalOne(map) => map.into_values().collect(),
    };

    let mut seen = HashSet::new();
    Ok(collected
        .into_iter()
        .filter(|role| seen.insert(role.clone()))
        .collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum AccountStatus {
    #[default]
    PendingValidation,

    Active,

    Disabled,
}

impl User {
    pub fn new(email: &str, password_hash: String, roles: Vec<String>) -> Self {
        let now = DateTime::now();
        Self {
            id: None,
            name: String::new(),
            email: normalize_email(email),
            password_hash: Some(password_hash),
            roles,
            status: AccountStatus::Active,
            email_verification: None,
            whitelist_only: false,
            devices: Vec::new(),
            terms_accepted_at: None,
            terms_version: None,
            terms_acceptances: Vec::new(),
            created_at: now,
            updated_at: now,
        }
    }

    pub fn accept_terms(&mut self, acceptance: TermsAcceptance) {
        self.terms_accepted_at = Some(acceptance.accepted_at);
        self.terms_version = Some(acceptance.version.clone());
        self.terms_acceptances.push(acceptance);
    }

    pub fn terms_history(&self) -> Vec<TermsAcceptance> {
        if !self.terms_acceptances.is_empty() {
            return self.terms_acceptances.clone();
        }
        self.terms_version
            .clone()
            .zip(self.terms_accepted_at)
            .map(|(version, accepted_at)| TermsAcceptance {
                version,
                accepted_at,
            })
            .into_iter()
            .collect()
    }

    pub fn device_par_empreinte(&self, secret_hash: &str) -> Option<&Device> {
        self.devices
            .iter()
            .find(|device| device.secret_hash == secret_hash)
    }

    pub fn has_device(&self, device_id: &str) -> bool {
        self.devices.iter().any(|device| device.id == device_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_normalise_en_lowercase() {
        let user = User::new("  Martin@Example.COM ", "hash".to_string(), Vec::new());
        assert_eq!(user.email, "martin@example.com");
        assert!(user.roles.is_empty());
        assert!(!user.whitelist_only);
        assert!(user.devices.is_empty());
    }

    #[test]
    fn un_appareil_se_retrouve_par_son_empreinte() {
        use crate::domain::device::Device;

        let mut user = User::new("a@b.c", "hash".to_string(), Vec::new());
        user.devices.push(Device::new(
            "appareil-1".to_string(),
            "empreinte-1".to_string(),
            "Chrome sur Windows".to_string(),
            None,
        ));

        assert_eq!(
            user.device_par_empreinte("empreinte-1")
                .map(|d| d.id.as_str()),
            Some("appareil-1")
        );
        assert!(user.device_par_empreinte("empreinte-inconnue").is_none());
    }

    #[test]
    fn statut_par_defaut_non_permissif() {
        assert_eq!(AccountStatus::default(), AccountStatus::PendingValidation);
    }

    #[test]
    fn nouveau_compte_via_constructeur_actif() {
        let user = User::new("a@b.c", "hash".to_string(), Vec::new());
        assert_eq!(user.status, AccountStatus::Active);
        assert_eq!(user.name, "");
    }

    #[test]
    fn user_deserialise_sans_statut_est_en_attente() {
        let reference = User::new("x@y.z", "h".to_string(), Vec::new());
        let mut document = mongodb::bson::to_document(&reference).unwrap();
        document.remove("status");
        let user: User = mongodb::bson::from_document(document).unwrap();
        assert_eq!(user.status, AccountStatus::PendingValidation);
    }
}
