#![allow(dead_code)]

use crate::common::*;
use auth::testing::{AppState, User, hash_password, hash_secure_token, router};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use mongodb::Database;
use mongodb::bson::oid::ObjectId;
use mongodb::bson::{Bson, Document, doc};
use std::sync::OnceLock;
use tower::ServiceExt;

pub const UNKNOWN_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaa";

pub struct Admin {
    pub user: User,
    pub token: String,
    pub refresh_token: String,
}

impl Admin {
    pub fn id(&self) -> ObjectId {
        self.user.id.unwrap()
    }

    pub fn hex(&self) -> String {
        self.id().to_hex()
    }
}

pub async fn admin_with_session(state: &AppState, db: &Database, email: &str) -> Admin {
    let user = seed_admin(state, email).await;
    set_status_in_db(db, user.id.unwrap(), "active").await;
    let (token, refresh_token) = open_session(state, email).await;
    Admin {
        user,
        token,
        refresh_token,
    }
}

pub async fn admin_with_token(state: &AppState, db: &Database, email: &str) -> Admin {
    static PASSWORD_HASH: OnceLock<String> = OnceLock::new();
    let hash = PASSWORD_HASH.get_or_init(|| hash_password(PASSWORD).unwrap());
    let mut user = User::new(email, hash.clone(), vec!["admin".to_string()]);
    user.id = Some(state.users.insert(&user).await.unwrap());
    set_status_in_db(db, user.id.unwrap(), "active").await;
    let token = state.jwt.issue(&user).unwrap();
    Admin {
        user,
        token,
        refresh_token: String::new(),
    }
}

pub async fn open_session(state: &AppState, email: &str) -> (String, String) {
    let response = post_json(
        router(state.clone()),
        "/login",
        &format!(r#"{{"email": "{email}", "password": "{PASSWORD}"}}"#),
        &[],
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "login de préparation");
    (
        response.body["access_token"].as_str().unwrap().to_string(),
        refresh_token_from_cookies(&response.set_cookies),
    )
}

pub async fn refresh(state: &AppState, refresh_token: &str) -> TestResponse {
    post_json(
        router(state.clone()),
        "/refresh",
        "",
        &[("Cookie", &format!("{REFRESH_COOKIE}={refresh_token}"))],
    )
    .await
}

pub async fn admin_call(
    state: &AppState,
    method: Method,
    path: &str,
    token: &str,
    body: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    if body.is_some() {
        request = request.header(header::CONTENT_TYPE, "application/json");
    }
    let request = request
        .body(Body::from(body.unwrap_or_default().to_string()))
        .unwrap();
    let response = router(state.clone())
        .oneshot(with_connect_info(request))
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

pub async fn put_status(
    state: &AppState,
    token: &str,
    target: &str,
    status: &str,
) -> (StatusCode, serde_json::Value) {
    admin_call(
        state,
        Method::PUT,
        &format!("/users/{target}/status"),
        token,
        Some(&format!(r#"{{"status": "{status}"}}"#)),
    )
    .await
}

pub async fn put_roles(
    state: &AppState,
    token: &str,
    target: &str,
    roles: &str,
) -> (StatusCode, serde_json::Value) {
    admin_call(
        state,
        Method::PUT,
        &format!("/users/{target}/roles"),
        token,
        Some(&format!(r#"{{"roles": {roles}}}"#)),
    )
    .await
}

pub async fn delete_user(
    state: &AppState,
    token: &str,
    target: &str,
) -> (StatusCode, serde_json::Value) {
    admin_call(
        state,
        Method::DELETE,
        &format!("/users/{target}"),
        token,
        None,
    )
    .await
}

pub async fn user_document(db: &Database, id: ObjectId) -> Option<Document> {
    db.collection::<Document>("users")
        .find_one(doc! { "_id": id })
        .await
        .unwrap()
}

pub async fn set_status_in_db(db: &Database, id: ObjectId, status: &str) {
    db.collection::<Document>("users")
        .update_one(doc! { "_id": id }, doc! { "$set": { "status": status } })
        .await
        .unwrap();
}

pub async fn set_roles_in_db(db: &Database, id: ObjectId, roles: &[&str]) {
    set_raw_roles_in_db(db, id, roles.into()).await;
}

pub async fn set_raw_roles_in_db(db: &Database, id: ObjectId, roles: Bson) {
    db.collection::<Document>("users")
        .update_one(doc! { "_id": id }, doc! { "$set": { "roles": roles } })
        .await
        .unwrap();
}

pub async fn refresh_tokens_of(db: &Database, filter: Document) -> Vec<Document> {
    let mut cursor = db
        .collection::<Document>("refresh_tokens")
        .find(filter)
        .await
        .unwrap();
    let mut tokens = Vec::new();
    while cursor.advance().await.unwrap() {
        tokens.push(cursor.deserialize_current().unwrap());
    }
    tokens
}

pub async fn user_refresh_tokens(db: &Database, id: ObjectId) -> Vec<Document> {
    refresh_tokens_of(db, doc! { "user_id": id }).await
}

pub async fn family_of(db: &Database, refresh_token: &str) -> Vec<Document> {
    let current = db
        .collection::<Document>("refresh_tokens")
        .find_one(doc! { "token_hash": hash_secure_token(refresh_token) })
        .await
        .unwrap()
        .expect("refresh token présent en base");
    let family_id = current.get("family_id").unwrap().clone();
    refresh_tokens_of(db, doc! { "family_id": family_id }).await
}

pub fn is_revoked(token: &Document) -> bool {
    token.get_bool("revoked").unwrap_or(false)
}

pub fn all_revoked(tokens: &[Document]) -> bool {
    !tokens.is_empty() && tokens.iter().all(is_revoked)
}

pub fn none_revoked(tokens: &[Document]) -> bool {
    !tokens.is_empty() && tokens.iter().all(|t| !is_revoked(t))
}

pub async fn active_admin_count(db: &Database) -> u64 {
    db.collection::<Document>("users")
        .count_documents(doc! { "roles": "admin", "status": "active" })
        .await
        .unwrap()
}
