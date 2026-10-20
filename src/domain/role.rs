use mongodb::bson::DateTime;
use mongodb::bson::oid::ObjectId;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Portal(String);

impl Portal {
    pub const ADMIN: &'static str = "admin";

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_admin(&self) -> bool {
        self.0 == Self::ADMIN
    }
}

impl From<&str> for Portal {
    fn from(name: &str) -> Self {
        Self(name.to_string())
    }
}

impl fmt::Display for Portal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoleKind {
    Portal,
    Sub,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Role {
    #[serde(rename = "_id", skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,

    pub name: String,
    pub portal: Portal,
    pub kind: RoleKind,
    pub created_at: DateTime,
}

impl Role {
    pub fn portal_role(portal: &Portal) -> Self {
        Self {
            id: None,
            name: portal.as_str().to_string(),
            portal: portal.clone(),
            kind: RoleKind::Portal,
            created_at: DateTime::now(),
        }
    }

    pub fn sub_role(name: &str, portal: Portal) -> Self {
        Self {
            id: None,
            name: name.trim().to_string(),
            portal,
            kind: RoleKind::Sub,
            created_at: DateTime::now(),
        }
    }

    pub fn is_portal_role(&self) -> bool {
        matches!(self.kind, RoleKind::Portal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sub_role_trim_le_nom() {
        let role = Role::sub_role("  editor ", Portal::from(Portal::ADMIN));
        assert_eq!(role.name, "editor");
        assert_eq!(role.portal, Portal::from(Portal::ADMIN));
        assert_eq!(role.kind, RoleKind::Sub);
        assert!(role.id.is_none());
    }

    #[test]
    fn portal_role_porte_le_nom_du_portail() {
        let role = Role::portal_role(&Portal::from("drive"));
        assert_eq!(role.name, "drive");
        assert!(role.is_portal_role());
    }
}
