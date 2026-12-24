use super::later_than;
use mongodb::bson::oid::ObjectId;
use mongodb::bson::{DateTime, Document, doc};
use mongodb::options::IndexOptions;
use mongodb::{Collection, Database, IndexModel};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Serialize, Deserialize)]
pub struct RefreshToken {
    pub user_id: ObjectId,
    pub family_id: ObjectId,
    pub token_hash: String,
    pub expires_at: DateTime,
    pub revoked: bool,
    pub created_at: DateTime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family_expires_at: Option<DateTime>,
}

impl RefreshToken {
    pub fn native_family(&self) -> Option<NativeFamily> {
        Some(NativeFamily {
            client_id: self.client_id.clone()?,
            device_id: self.device_id.clone()?,
            expires_at: self.family_expires_at?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct NativeFamily {
    pub client_id: String,
    pub device_id: String,
    pub expires_at: DateTime,
}

impl NativeFamily {
    pub fn open(client_id: String, device_id: String, lifetime: Duration) -> Self {
        Self {
            client_id,
            device_id,
            expires_at: later_than(DateTime::now(), lifetime),
        }
    }

    pub fn remaining_lifetime(&self) -> Duration {
        let remaining_millis =
            self.expires_at.timestamp_millis() - DateTime::now().timestamp_millis();
        Duration::from_millis(remaining_millis.max(0) as u64)
    }

    pub fn has_expired(&self) -> bool {
        self.remaining_lifetime().is_zero()
    }
}

pub enum RotationOutcome {
    Rotated(RefreshToken),

    ReuseDetected(RefreshToken),

    Unknown,
}

const REVOKED_FAMILY_MEMORY: Duration = Duration::from_secs(180 * 24 * 3600);

#[derive(Clone)]
pub struct RefreshTokenRepository {
    collection: Collection<RefreshToken>,
    revoked_families: Collection<Document>,
}

impl RefreshTokenRepository {
    pub fn new(db: &Database) -> Self {
        Self {
            collection: db.collection("refresh_tokens"),
            revoked_families: db.collection("revoked_families"),
        }
    }

    pub async fn ensure_indexes(&self) -> Result<(), mongodb::error::Error> {
        let ttl = IndexModel::builder()
            .keys(doc! { "expires_at": 1 })
            .options(
                IndexOptions::builder()
                    .expire_after(Duration::from_secs(0))
                    .build(),
            )
            .build();
        let unique_hash = IndexModel::builder()
            .keys(doc! { "token_hash": 1 })
            .options(IndexOptions::builder().unique(true).build())
            .build();
        let family = IndexModel::builder().keys(doc! { "family_id": 1 }).build();
        let user = IndexModel::builder().keys(doc! { "user_id": 1 }).build();
        self.collection.create_index(ttl).await?;
        self.collection.create_index(unique_hash).await?;
        self.collection.create_index(family).await?;
        self.collection.create_index(user).await?;
        self.ensure_revoked_family_indexes().await
    }

    async fn ensure_revoked_family_indexes(&self) -> Result<(), mongodb::error::Error> {
        let unique_family = IndexModel::builder()
            .keys(doc! { "family_id": 1 })
            .options(IndexOptions::builder().unique(true).build())
            .build();
        let ttl = IndexModel::builder()
            .keys(doc! { "revoked_at": 1 })
            .options(
                IndexOptions::builder()
                    .expire_after(REVOKED_FAMILY_MEMORY)
                    .build(),
            )
            .build();
        self.revoked_families.create_index(unique_family).await?;
        self.revoked_families.create_index(ttl).await?;
        Ok(())
    }

    pub async fn create(
        &self,
        user_id: ObjectId,
        family_id: ObjectId,
        token_hash: &str,
        ttl: Duration,
        native_family: Option<&NativeFamily>,
    ) -> Result<(), mongodb::error::Error> {
        let now = DateTime::now();
        let idle_expiry = later_than(now, ttl);
        let expires_at = match native_family {
            Some(family) => idle_expiry.min(family.expires_at),
            None => idle_expiry,
        };
        self.collection
            .insert_one(RefreshToken {
                user_id,
                family_id,
                token_hash: token_hash.to_string(),
                expires_at,
                revoked: false,
                created_at: now,
                client_id: native_family.map(|family| family.client_id.clone()),
                device_id: native_family.map(|family| family.device_id.clone()),
                family_expires_at: native_family.map(|family| family.expires_at),
            })
            .await?;
        Ok(())
    }

    pub async fn consume_for_rotation(
        &self,
        token_hash: &str,
    ) -> Result<RotationOutcome, mongodb::error::Error> {
        let rotated = self
            .collection
            .find_one_and_update(
                doc! {
                    "token_hash": token_hash,
                    "revoked": false,
                    "expires_at": { "$gt": DateTime::now() },
                },
                doc! { "$set": { "revoked": true } },
            )
            .await?;
        if let Some(token) = rotated {
            return Ok(RotationOutcome::Rotated(token));
        }

        match self
            .collection
            .find_one(doc! { "token_hash": token_hash })
            .await?
        {
            Some(token) if token.revoked => Ok(RotationOutcome::ReuseDetected(token)),
            _ => Ok(RotationOutcome::Unknown),
        }
    }

    pub async fn revoke_family(&self, family_id: ObjectId) -> Result<(), mongodb::error::Error> {
        let marked = self.mark_family_revoked(family_id).await;
        let revoked = self.revoke_matching(doc! { "family_id": family_id }).await;
        marked.and(revoked.map(|_| ()))
    }

    pub async fn is_family_revoked(
        &self,
        family_id: ObjectId,
    ) -> Result<bool, mongodb::error::Error> {
        let markers = self
            .revoked_families
            .count_documents(doc! { "family_id": family_id })
            .await?;
        Ok(markers > 0)
    }

    async fn mark_family_revoked(&self, family_id: ObjectId) -> Result<(), mongodb::error::Error> {
        self.revoked_families
            .update_one(
                doc! { "family_id": family_id },
                doc! { "$set": { "revoked_at": DateTime::now() } },
            )
            .upsert(true)
            .await?;
        Ok(())
    }

    pub async fn revoke_all_for_user(
        &self,
        user_id: ObjectId,
    ) -> Result<u64, mongodb::error::Error> {
        self.revoke_matching(doc! { "user_id": user_id }).await
    }

    pub async fn delete_for_user(&self, user_id: ObjectId) -> Result<u64, mongodb::error::Error> {
        let result = self
            .collection
            .delete_many(doc! { "user_id": user_id })
            .await?;
        Ok(result.deleted_count)
    }

    pub async fn revoke_device(
        &self,
        user_id: ObjectId,
        device_id: &str,
    ) -> Result<u64, mongodb::error::Error> {
        self.revoke_matching(doc! { "user_id": user_id, "device_id": device_id })
            .await
    }

    pub async fn find_by_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<RefreshToken>, mongodb::error::Error> {
        self.collection
            .find_one(doc! { "token_hash": token_hash })
            .await
    }

    pub async fn find_active_web_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<RefreshToken>, mongodb::error::Error> {
        self.collection
            .find_one(doc! {
                "token_hash": token_hash,
                "revoked": false,
                "expires_at": { "$gt": DateTime::now() },
                "client_id": null,
            })
            .await
    }

    async fn revoke_matching(&self, mut filter: Document) -> Result<u64, mongodb::error::Error> {
        filter.insert("revoked", false);
        let result = self
            .collection
            .update_many(filter, doc! { "$set": { "revoked": true } })
            .await?;
        Ok(result.modified_count)
    }
}
