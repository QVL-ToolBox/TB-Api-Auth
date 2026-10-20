use crate::config::PortalConfig;
use crate::domain::role::{Portal, Role};
use mongodb::bson::doc;
use mongodb::bson::oid::ObjectId;
use mongodb::options::IndexOptions;
use mongodb::{Collection, Database, IndexModel};

const DUPLICATE_KEY_CODE: i32 = 11000;

#[derive(Debug, thiserror::Error)]
pub enum RoleError {
    #[error("rôle déjà défini")]
    Duplicate,
    #[error("erreur base de données : {0}")]
    Database(#[from] mongodb::error::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum PortalRoleError {
    #[error(
        "le nom « {0} » est déjà pris par un rôle qui n'est pas le rôle portail du portail « {0} »"
    )]
    NameTaken(String),
    #[error("erreur base de données : {0}")]
    Database(#[from] mongodb::error::Error),
}

#[derive(Clone)]
pub struct RoleRepository {
    collection: Collection<Role>,
}

impl RoleRepository {
    pub fn new(db: &Database) -> Self {
        Self {
            collection: db.collection("roles"),
        }
    }

    pub async fn ensure_indexes(&self) -> Result<(), mongodb::error::Error> {
        let index = IndexModel::builder()
            .keys(doc! { "name": 1 })
            .options(IndexOptions::builder().unique(true).build())
            .build();
        self.collection.create_index(index).await?;
        Ok(())
    }

    pub async fn ensure_portal_roles(
        &self,
        portals: &[PortalConfig],
    ) -> Result<(), PortalRoleError> {
        self.warn_about_unknown_portals(portals).await?;
        for portal in portals {
            self.ensure_portal_role(&portal.name).await?;
        }
        Ok(())
    }

    async fn ensure_portal_role(&self, portal: &Portal) -> Result<(), PortalRoleError> {
        match self.insert(&Role::portal_role(portal)).await {
            Ok(_) => Ok(()),
            Err(RoleError::Duplicate) => self.ensure_existing_is_portal_role(portal).await,
            Err(RoleError::Database(e)) => Err(e.into()),
        }
    }

    async fn ensure_existing_is_portal_role(&self, portal: &Portal) -> Result<(), PortalRoleError> {
        let existing = self
            .collection
            .find_one(doc! { "name": portal.as_str() })
            .await?;
        match existing {
            Some(role) if role.is_portal_role() && role.portal == *portal => Ok(()),
            _ => Err(PortalRoleError::NameTaken(portal.to_string())),
        }
    }

    async fn warn_about_unknown_portals(
        &self,
        known_portals: &[PortalConfig],
    ) -> Result<(), mongodb::error::Error> {
        let known_names: Vec<&str> = known_portals
            .iter()
            .map(|portal| portal.name.as_str())
            .collect();
        let mut cursor = self
            .collection
            .find(doc! { "portal": { "$nin": known_names } })
            .await?;
        while cursor.advance().await? {
            let role = cursor.deserialize_current()?;
            tracing::warn!(
                role = %role.name,
                portal = %role.portal,
                "Rôle rattaché à un portail absent de la configuration, conservé"
            );
        }
        Ok(())
    }

    pub async fn find_by_id(&self, id: ObjectId) -> Result<Option<Role>, mongodb::error::Error> {
        self.collection.find_one(doc! { "_id": id }).await
    }

    pub async fn insert(&self, role: &Role) -> Result<ObjectId, RoleError> {
        match self.collection.insert_one(role).await {
            Ok(result) => Ok(result
                .inserted_id
                .as_object_id()
                .expect("MongoDB génère un ObjectId à l'insertion")),
            Err(e) if is_duplicate_key(&e) => Err(RoleError::Duplicate),
            Err(e) => Err(RoleError::Database(e)),
        }
    }

    pub async fn list(&self) -> Result<Vec<Role>, mongodb::error::Error> {
        let mut cursor = self
            .collection
            .find(doc! {})
            .sort(doc! { "name": 1 })
            .await?;
        let mut roles = Vec::new();
        while cursor.advance().await? {
            roles.push(cursor.deserialize_current()?);
        }
        Ok(roles)
    }

    pub async fn delete(&self, id: ObjectId) -> Result<bool, mongodb::error::Error> {
        let result = self.collection.delete_one(doc! { "_id": id }).await?;
        Ok(result.deleted_count == 1)
    }

    pub async fn exists(&self, name: &str) -> Result<bool, mongodb::error::Error> {
        let found = self
            .collection
            .find_one(doc! { "name": name.trim() })
            .await?;
        Ok(found.is_some())
    }
}

fn is_duplicate_key(e: &mongodb::error::Error) -> bool {
    use mongodb::error::{ErrorKind, WriteFailure};
    matches!(
        &*e.kind,
        ErrorKind::Write(WriteFailure::WriteError(write_error))
            if write_error.code == DUPLICATE_KEY_CODE
    )
}
