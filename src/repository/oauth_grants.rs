use super::later_than;
use mongodb::bson::oid::ObjectId;
use mongodb::bson::{DateTime, Document, doc};
use mongodb::options::{IndexOptions, ReturnDocument};
use mongodb::{Collection, Database, IndexModel};
use serde::{Deserialize, Serialize};
use std::time::Duration;

const REQUEST_TTL: Duration = Duration::from_secs(5 * 60);
const CODE_TTL: Duration = Duration::from_secs(60);
const REPLAY_MEMORY: Duration = Duration::from_secs(10 * 60);

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantStatus {
    Pending,
    Confirmed,
    Consumed,
}

impl GrantStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            GrantStatus::Pending => "pending",
            GrantStatus::Confirmed => "confirmed",
            GrantStatus::Consumed => "consumed",
        }
    }
}

pub struct AuthorizationRequest {
    pub user_id: ObjectId,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub state: String,
}

#[derive(Serialize, Deserialize)]
pub struct OAuthGrant {
    pub request_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_hash: Option<String>,
    pub user_id: ObjectId,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub state: String,
    pub status: GrantStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family_id: Option<ObjectId>,
    #[serde(default)]
    pub replayed: bool,
    pub expires_at: DateTime,
    pub created_at: DateTime,
}

impl OAuthGrant {
    fn pending(request_hash: String, request: AuthorizationRequest) -> Self {
        let now = DateTime::now();
        Self {
            request_hash,
            code_hash: None,
            user_id: request.user_id,
            client_id: request.client_id,
            redirect_uri: request.redirect_uri,
            code_challenge: request.code_challenge,
            state: request.state,
            status: GrantStatus::Pending,
            family_id: None,
            replayed: false,
            expires_at: later_than(now, REQUEST_TTL),
            created_at: now,
        }
    }
}

#[derive(Clone)]
pub struct OAuthGrantRepository {
    collection: Collection<OAuthGrant>,
}

impl OAuthGrantRepository {
    pub fn new(db: &Database) -> Self {
        Self {
            collection: db.collection("oauth_grants"),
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
        let unique_request = IndexModel::builder()
            .keys(doc! { "request_hash": 1 })
            .options(IndexOptions::builder().unique(true).build())
            .build();
        let unique_code = IndexModel::builder()
            .keys(doc! { "code_hash": 1 })
            .options(IndexOptions::builder().unique(true).sparse(true).build())
            .build();
        let owner = IndexModel::builder()
            .keys(doc! { "user_id": 1, "client_id": 1 })
            .build();
        for index in [ttl, unique_request, unique_code, owner] {
            self.collection.create_index(index).await?;
        }
        Ok(())
    }

    pub async fn replace_pending_request(
        &self,
        request_hash: String,
        request: AuthorizationRequest,
    ) -> Result<OAuthGrant, mongodb::error::Error> {
        self.collection
            .delete_many(doc! {
                "user_id": request.user_id,
                "client_id": request.client_id.as_str(),
                "status": GrantStatus::Pending.as_str(),
            })
            .await?;
        let grant = OAuthGrant::pending(request_hash, request);
        self.collection.insert_one(&grant).await?;
        Ok(grant)
    }

    pub async fn confirm_request(
        &self,
        request_hash: &str,
        user_id: ObjectId,
        code_hash: &str,
    ) -> Result<Option<OAuthGrant>, mongodb::error::Error> {
        self.collection
            .find_one_and_update(
                awaiting_decision(request_hash, user_id),
                doc! { "$set": {
                    "status": GrantStatus::Confirmed.as_str(),
                    "code_hash": code_hash,
                    "expires_at": from_now(CODE_TTL),
                } },
            )
            .await
    }

    pub async fn deny_request(
        &self,
        request_hash: &str,
        user_id: ObjectId,
    ) -> Result<Option<OAuthGrant>, mongodb::error::Error> {
        self.collection
            .find_one_and_update(
                awaiting_decision(request_hash, user_id),
                doc! { "$set": { "status": GrantStatus::Consumed.as_str() } },
            )
            .await
    }

    pub async fn consume_code(
        &self,
        code_hash: &str,
        family_id: ObjectId,
    ) -> Result<Option<OAuthGrant>, mongodb::error::Error> {
        self.collection
            .find_one_and_update(
                doc! {
                    "code_hash": code_hash,
                    "status": GrantStatus::Confirmed.as_str(),
                    "expires_at": { "$gt": DateTime::now() },
                },
                doc! { "$set": {
                    "status": GrantStatus::Consumed.as_str(),
                    "family_id": family_id,
                    "expires_at": from_now(REPLAY_MEMORY),
                } },
            )
            .return_document(ReturnDocument::After)
            .await
    }

    pub async fn mark_replayed(
        &self,
        code_hash: &str,
    ) -> Result<Option<OAuthGrant>, mongodb::error::Error> {
        self.collection
            .find_one_and_update(
                doc! {
                    "code_hash": code_hash,
                    "status": GrantStatus::Consumed.as_str(),
                },
                doc! { "$set": { "replayed": true } },
            )
            .return_document(ReturnDocument::After)
            .await
    }

    pub async fn find_by_code_hash(
        &self,
        code_hash: &str,
    ) -> Result<Option<OAuthGrant>, mongodb::error::Error> {
        self.collection
            .find_one(doc! { "code_hash": code_hash })
            .await
    }

    pub async fn delete_unconsumed_for_user(
        &self,
        user_id: ObjectId,
    ) -> Result<u64, mongodb::error::Error> {
        let result = self
            .collection
            .delete_many(doc! {
                "user_id": user_id,
                "status": { "$ne": GrantStatus::Consumed.as_str() },
            })
            .await?;
        Ok(result.deleted_count)
    }

    pub async fn delete_for_user(&self, user_id: ObjectId) -> Result<u64, mongodb::error::Error> {
        let result = self
            .collection
            .delete_many(doc! { "user_id": user_id })
            .await?;
        Ok(result.deleted_count)
    }
}

fn awaiting_decision(request_hash: &str, user_id: ObjectId) -> Document {
    doc! {
        "request_hash": request_hash,
        "user_id": user_id,
        "status": GrantStatus::Pending.as_str(),
        "expires_at": { "$gt": DateTime::now() },
    }
}

fn from_now(delay: Duration) -> DateTime {
    later_than(DateTime::now(), delay)
}
