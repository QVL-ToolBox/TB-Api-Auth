use crate::domain::device::Device;
use crate::domain::email_verification::EmailVerification;
use crate::domain::terms::TermsAcceptance;
use crate::domain::user::{AccountStatus, User, deserialize_roles, normalize_email};
use mongodb::bson::oid::ObjectId;
use mongodb::bson::{DateTime, Document, doc};
use mongodb::options::IndexOptions;
use mongodb::{Collection, Database, IndexModel};
use serde::Deserialize;
use std::sync::Arc;
use tokio::sync::{Mutex, MutexGuard};

const DUPLICATE_KEY_CODE: i32 = 11000;

#[derive(Debug, thiserror::Error)]
pub enum RepositoryError {
    #[error("email déjà utilisé")]
    DuplicateEmail,
    #[error("erreur base de données : {0}")]
    Database(#[from] mongodb::error::Error),
}

pub enum DeviceRemoval {
    Removed,
    NotFound,
    LastDevice,
}

#[derive(Deserialize)]
pub struct AccountAccess {
    #[serde(default)]
    pub status: AccountStatus,

    #[serde(default, deserialize_with = "deserialize_roles")]
    pub roles: Vec<String>,
}

#[derive(Deserialize)]
struct SessionsRevocation {
    sessions_revoked_at: Option<DateTime>,
}

#[derive(Clone)]
pub struct UserRepository {
    collection: Collection<User>,
    admin_withdrawal: Arc<Mutex<()>>,
}

impl UserRepository {
    pub fn new(db: &Database) -> Self {
        Self {
            collection: db.collection("users"),
            admin_withdrawal: Arc::new(Mutex::new(())),
        }
    }

    pub async fn lock_admin_withdrawals(&self) -> MutexGuard<'_, ()> {
        self.admin_withdrawal.lock().await
    }

    pub async fn count_other_active_with_role(
        &self,
        role: &str,
        excluded: ObjectId,
    ) -> Result<u64, mongodb::error::Error> {
        let mut cursor = self
            .collection
            .find(doc! {
                "_id": { "$ne": excluded },
                "status": status_bson(AccountStatus::Active),
            })
            .await?;
        let mut count = 0;
        while cursor.advance().await? {
            let user = cursor.deserialize_current()?;
            if user.roles.iter().any(|granted| granted == role) {
                count += 1;
            }
        }
        Ok(count)
    }

    pub async fn ensure_indexes(&self) -> Result<(), mongodb::error::Error> {
        let index = IndexModel::builder()
            .keys(doc! { "email": 1 })
            .options(IndexOptions::builder().unique(true).build())
            .build();
        self.collection.create_index(index).await?;
        Ok(())
    }

    pub async fn ensure_email_verification_index(&self) -> Result<(), mongodb::error::Error> {
        let index = IndexModel::builder()
            .keys(doc! { "email_verification.token_hash": 1 })
            .options(IndexOptions::builder().sparse(true).build())
            .build();
        self.collection.create_index(index).await?;
        Ok(())
    }

    pub async fn insert(&self, user: &User) -> Result<ObjectId, RepositoryError> {
        match self.collection.insert_one(user).await {
            Ok(result) => Ok(result
                .inserted_id
                .as_object_id()
                .expect("MongoDB génère un ObjectId à l'insertion")),
            Err(e) if is_duplicate_key(&e) => Err(RepositoryError::DuplicateEmail),
            Err(e) => Err(RepositoryError::Database(e)),
        }
    }

    pub async fn find_by_email(&self, email: &str) -> Result<Option<User>, mongodb::error::Error> {
        self.collection
            .find_one(doc! { "email": normalize_email(email) })
            .await
    }

    pub async fn find_by_id(&self, id: ObjectId) -> Result<Option<User>, mongodb::error::Error> {
        self.collection.find_one(doc! { "_id": id }).await
    }

    pub async fn find_access(
        &self,
        id: ObjectId,
    ) -> Result<Option<AccountAccess>, mongodb::error::Error> {
        self.collection
            .clone_with_type::<AccountAccess>()
            .find_one(doc! { "_id": id })
            .projection(doc! { "_id": 0, "status": 1, "roles": 1 })
            .await
    }

    pub async fn exists(&self, id: ObjectId) -> Result<bool, mongodb::error::Error> {
        let accounts = self.collection.count_documents(doc! { "_id": id }).await?;
        Ok(accounts > 0)
    }

    pub async fn list(
        &self,
        skip: u64,
        limit: i64,
        email: Option<&str>,
        status: Option<AccountStatus>,
    ) -> Result<(Vec<User>, u64), mongodb::error::Error> {
        let mut filter = mongodb::bson::Document::new();
        if let Some(email) = email {
            filter.insert("email", normalize_email(email));
        }
        if let Some(status) = status {
            filter.insert("status", status_bson(status));
        }
        let total = self.collection.count_documents(filter.clone()).await?;
        let mut cursor = self
            .collection
            .find(filter)
            .sort(doc! { "created_at": 1, "_id": 1 })
            .skip(skip)
            .limit(limit)
            .await?;
        let mut users = Vec::new();
        while cursor.advance().await? {
            users.push(cursor.deserialize_current()?);
        }
        Ok((users, total))
    }

    pub async fn update_roles(
        &self,
        id: ObjectId,
        roles: &[String],
    ) -> Result<bool, mongodb::error::Error> {
        let roles_bson = mongodb::bson::to_bson(roles).expect("map de chaînes sérialisable");
        let update = doc! { "$set": {
            "roles": roles_bson,
            "updated_at": DateTime::now(),
        } };
        let result = self
            .collection
            .update_one(doc! { "_id": id }, update)
            .await?;
        Ok(result.matched_count == 1)
    }

    pub async fn update_whitelist(
        &self,
        id: ObjectId,
        whitelist_only: bool,
    ) -> Result<bool, mongodb::error::Error> {
        let update = doc! { "$set": {
            "whitelist_only": whitelist_only,
            "updated_at": DateTime::now(),
        } };
        let result = self
            .collection
            .update_one(doc! { "_id": id }, update)
            .await?;
        Ok(result.matched_count == 1)
    }

    pub async fn add_device(
        &self,
        id: ObjectId,
        device: &Device,
    ) -> Result<bool, mongodb::error::Error> {
        let device_bson = mongodb::bson::to_bson(device).expect("appareil sérialisable");
        let update = doc! {
            "$push": { "devices": device_bson },
            "$set": { "updated_at": DateTime::now() },
        };
        let result = self
            .collection
            .update_one(doc! { "_id": id }, update)
            .await?;
        Ok(result.matched_count == 1)
    }

    pub async fn touch_device(
        &self,
        id: ObjectId,
        secret_hash: &str,
        last_ip: Option<&str>,
    ) -> Result<bool, mongodb::error::Error> {
        let update = doc! { "$set": {
            "devices.$[appareil].last_seen": DateTime::now(),
            "devices.$[appareil].last_ip": last_ip,
        } };
        let result = self
            .collection
            .update_one(doc! { "_id": id }, update)
            .array_filters(vec![doc! { "appareil.secret_hash": secret_hash }])
            .await?;
        Ok(result.matched_count == 1)
    }

    pub async fn remove_device(
        &self,
        id: ObjectId,
        device_id: &str,
    ) -> Result<bool, mongodb::error::Error> {
        let update = doc! {
            "$pull": { "devices": { "id": device_id } },
            "$set": { "updated_at": DateTime::now() },
        };
        let result = self
            .collection
            .update_one(doc! { "_id": id }, update)
            .await?;
        Ok(result.modified_count == 1)
    }

    pub async fn remove_device_keeping_another(
        &self,
        id: ObjectId,
        device_id: &str,
    ) -> Result<DeviceRemoval, mongodb::error::Error> {
        let update = doc! {
            "$pull": { "devices": { "id": device_id } },
            "$set": { "updated_at": DateTime::now() },
        };
        let filter = doc! { "_id": id, "devices.1": { "$exists": true } };
        let result = self.collection.update_one(filter, update).await?;
        Ok(match (result.matched_count, result.modified_count) {
            (0, _) => DeviceRemoval::LastDevice,
            (_, 1) => DeviceRemoval::Removed,
            _ => DeviceRemoval::NotFound,
        })
    }

    pub async fn count_created_since(&self, since: DateTime) -> Result<u64, mongodb::error::Error> {
        self.collection
            .count_documents(doc! { "created_at": { "$gte": since } })
            .await
    }

    pub async fn update_password(
        &self,
        id: ObjectId,
        password_hash: &str,
    ) -> Result<bool, mongodb::error::Error> {
        let update = doc! { "$set": {
            "password_hash": password_hash,
            "updated_at": DateTime::now(),
        } };
        let result = self
            .collection
            .update_one(doc! { "_id": id }, update)
            .await?;
        Ok(result.matched_count == 1)
    }

    pub async fn record_terms_acceptance(
        &self,
        id: ObjectId,
        acceptance: &TermsAcceptance,
    ) -> Result<(), mongodb::error::Error> {
        let version = acceptance.version.as_str();
        let accepted_at = acceptance.accepted_at;
        let filter = doc! { "_id": id, "terms_version": { "$ne": version } };
        let literal_version = doc! { "$literal": version };
        let new_entry = doc! { "version": literal_version.clone(), "accepted_at": accepted_at };
        let update = vec![doc! { "$set": {
            "terms_acceptances": { "$concatArrays": [terms_history_expression(), [new_entry]] },
            "terms_version": literal_version,
            "terms_accepted_at": accepted_at,
            "updated_at": DateTime::now(),
        } }];
        self.collection.update_one(filter, update).await?;
        Ok(())
    }

    pub async fn backfill_terms_acceptances(&self) -> Result<u64, mongodb::error::Error> {
        let filter = doc! {
            "terms_version": { "$type": "string" },
            "terms_accepted_at": { "$type": "date" },
            "terms_acceptances": { "$exists": false },
        };
        let update = vec![doc! { "$set": {
            "terms_acceptances": [last_acceptance_expression()],
        } }];
        let result = self.collection.update_many(filter, update).await?;
        Ok(result.modified_count)
    }

    pub async fn mark_sessions_revoked(&self, id: ObjectId) -> Result<(), mongodb::error::Error> {
        let update = doc! { "$set": {
            "sessions_revoked_at": DateTime::now(),
        } };
        self.collection
            .update_one(doc! { "_id": id }, update)
            .await?;
        Ok(())
    }

    pub async fn sessions_revoked_at(
        &self,
        id: ObjectId,
    ) -> Result<Option<DateTime>, mongodb::error::Error> {
        let revocation = self
            .collection
            .clone_with_type::<SessionsRevocation>()
            .find_one(doc! { "_id": id })
            .projection(doc! { "sessions_revoked_at": 1 })
            .await?;
        Ok(revocation.and_then(|found| found.sessions_revoked_at))
    }

    pub async fn update_email(&self, id: ObjectId, email: &str) -> Result<bool, RepositoryError> {
        let update = doc! { "$set": {
            "email": email,
            "updated_at": DateTime::now(),
        } };
        match self.collection.update_one(doc! { "_id": id }, update).await {
            Ok(result) => Ok(result.matched_count == 1),
            Err(e) if is_duplicate_key(&e) => Err(RepositoryError::DuplicateEmail),
            Err(e) => Err(RepositoryError::Database(e)),
        }
    }

    pub async fn update_name(
        &self,
        id: ObjectId,
        name: &str,
    ) -> Result<bool, mongodb::error::Error> {
        let update = doc! { "$set": {
            "name": name,
            "updated_at": DateTime::now(),
        } };
        let result = self
            .collection
            .update_one(doc! { "_id": id }, update)
            .await?;
        Ok(result.matched_count == 1)
    }

    pub async fn update_status(
        &self,
        id: ObjectId,
        status: AccountStatus,
    ) -> Result<bool, mongodb::error::Error> {
        let update = doc! {
            "$set": {
                "status": status_bson(status),
                "updated_at": DateTime::now(),
            },
            "$unset": { "email_verification": "" },
        };
        let result = self
            .collection
            .update_one(doc! { "_id": id }, update)
            .await?;
        Ok(result.matched_count == 1)
    }

    pub async fn renew_email_verification(
        &self,
        verification: &EmailVerification,
    ) -> Result<bool, mongodb::error::Error> {
        let filter = doc! {
            "email": verification.sent_to.as_str(),
            "status": status_bson(AccountStatus::PendingValidation),
            "email_verification": { "$exists": true },
        };
        let verification_bson =
            mongodb::bson::to_bson(verification).expect("vérification sérialisable");
        let update = doc! { "$set": { "email_verification": verification_bson } };
        let result = self.collection.update_one(filter, update).await?;
        Ok(result.matched_count == 1)
    }

    pub async fn activate_by_email_verification(
        &self,
        token_hash: &str,
    ) -> Result<Option<User>, mongodb::error::Error> {
        let now = DateTime::now();
        let filter = doc! {
            "email_verification.token_hash": token_hash,
            "email_verification.expires_at": { "$gt": now },
            "status": status_bson(AccountStatus::PendingValidation),
            "$expr": { "$eq": ["$email", "$email_verification.sent_to"] },
        };
        let update = doc! {
            "$set": {
                "status": status_bson(AccountStatus::Active),
                "updated_at": now,
            },
            "$unset": { "email_verification": "" },
        };
        self.collection.find_one_and_update(filter, update).await
    }

    pub async fn cancel_email_verification(
        &self,
        id: ObjectId,
    ) -> Result<(), mongodb::error::Error> {
        let update = doc! { "$unset": { "email_verification": "" } };
        self.collection
            .update_one(doc! { "_id": id }, update)
            .await?;
        Ok(())
    }

    pub async fn delete(&self, id: ObjectId) -> Result<bool, mongodb::error::Error> {
        let result = self.collection.delete_one(doc! { "_id": id }).await?;
        Ok(result.deleted_count == 1)
    }
}

fn last_acceptance_expression() -> Document {
    doc! { "version": "$terms_version", "accepted_at": "$terms_accepted_at" }
}

fn terms_history_expression() -> Document {
    let has_last_acceptance = doc! { "$and": [
        { "$eq": [{ "$type": "$terms_version" }, "string"] },
        { "$eq": [{ "$type": "$terms_accepted_at" }, "date"] },
    ] };
    let history_from_last_acceptance = doc! {
        "$cond": [has_last_acceptance, [last_acceptance_expression()], []],
    };
    doc! { "$cond": [
        { "$isArray": "$terms_acceptances" },
        "$terms_acceptances",
        history_from_last_acceptance,
    ] }
}

fn status_bson(status: AccountStatus) -> mongodb::bson::Bson {
    mongodb::bson::to_bson(&status).expect("statut sérialisable")
}

fn is_duplicate_key(e: &mongodb::error::Error) -> bool {
    use mongodb::error::{ErrorKind, WriteFailure};
    matches!(
        &*e.kind,
        ErrorKind::Write(WriteFailure::WriteError(write_error))
            if write_error.code == DUPLICATE_KEY_CODE
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn test_db() -> Database {
        let client = mongodb::Client::with_uri_str("mongodb://localhost:27017")
            .await
            .expect("MongoDB locale requise pour les tests d'intégration");
        client.database(&format!("auth_test_{}", ObjectId::new()))
    }

    fn user(email: &str) -> User {
        User::new(email, "$argon2id$test".to_string(), Vec::new())
    }

    #[tokio::test]
    async fn doublon_email_renvoie_une_erreur_propre() {
        let db = test_db().await;
        let repo = UserRepository::new(&db);
        repo.ensure_indexes().await.unwrap();

        repo.insert(&user("doublon@test.fr")).await.unwrap();

        let err = repo.insert(&user("Doublon@Test.FR")).await.unwrap_err();
        assert!(matches!(err, RepositoryError::DuplicateEmail));

        db.drop().await.unwrap();
    }

    #[tokio::test]
    async fn find_by_email_normalise_la_recherche() {
        let db = test_db().await;
        let repo = UserRepository::new(&db);
        repo.ensure_indexes().await.unwrap();

        let id = repo.insert(&user("martin@test.fr")).await.unwrap();
        let found = repo.find_by_email("  MARTIN@test.FR ").await.unwrap();
        assert_eq!(found.expect("utilisateur trouvé").id, Some(id));

        let absent = repo.find_by_email("inconnu@test.fr").await.unwrap();
        assert!(absent.is_none());

        db.drop().await.unwrap();
    }
}
