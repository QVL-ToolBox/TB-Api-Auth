#![allow(dead_code)]

use crate::common::*;
use auth::testing::{AppState, Config, RateLimitRule, Settings, User, router};
use auth::testing::{Environment, build_password_reset_mailer, hash_password};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use mongodb::Database;
use mongodb::bson::oid::ObjectId;
use mongodb::bson::{Bson, Document, doc};
use std::time::Duration;
use tower::ServiceExt;

pub const WRONG_PASSWORD: &str = "Mauvais-Mot-De-Passe9";
pub const UNREADABLE_HASH: &str = "ceci-n-est-pas-un-hash-phc";
pub const TRUNCATED_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$";

pub struct RawResponse {
    pub status: StatusCode,
    pub content_type: Option<String>,
    pub set_cookies: Vec<String>,
    pub body: Vec<u8>,
}

impl RawResponse {
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or(serde_json::Value::Null)
    }
}

pub enum StoredHash {
    Absent,
    Null,
    Value(&'static str),
}

impl StoredHash {
    pub fn label(&self) -> String {
        match self {
            StoredHash::Absent => "absent".to_string(),
            StoredHash::Null => "null".to_string(),
            StoredHash::Value(value) => format!("{value:?}"),
        }
    }
}

pub fn every_unusable_hash() -> Vec<StoredHash> {
    vec![
        StoredHash::Absent,
        StoredHash::Null,
        StoredHash::Value(""),
        StoredHash::Value(UNREADABLE_HASH),
        StoredHash::Value(TRUNCATED_HASH),
    ]
}

pub fn state_without_login_quota(db: &Database) -> AppState {
    state_without_login_quota_for(db, test_config(Environment::Dev, false, Vec::new()))
}

pub fn state_without_login_quota_for(db: &Database, config: Config) -> AppState {
    let password_reset_mailer = build_password_reset_mailer(&config).unwrap();
    let mut rate_limit = test_rate_limit();
    rate_limit.login = RateLimitRule {
        max: 100_000,
        window: Duration::from_secs(300),
    };
    rate_limit.refresh = RateLimitRule {
        max: 100_000,
        window: Duration::from_secs(60),
    };
    AppState::new(
        Settings {
            config,
            secrets: test_secrets(),
            rate_limit,
            version: PROJECT_VERSION.to_string(),
        },
        db.clone(),
        password_reset_mailer,
        password_checker(),
    )
}

pub async fn prepared_state(db: &Database) -> AppState {
    prepared_state_for(db, test_config(Environment::Dev, false, Vec::new())).await
}

pub async fn prepared_state_for(db: &Database, config: Config) -> AppState {
    let state = state_without_login_quota_for(db, config);
    state.users.ensure_indexes().await.unwrap();
    state.roles.ensure_indexes().await.unwrap();
    state.reset_tokens.ensure_indexes().await.unwrap();
    state
}

pub async fn send_raw(state: &AppState, request: Request<Body>) -> RawResponse {
    let response = router(state.clone())
        .oneshot(with_connect_info(request))
        .await
        .unwrap();
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .map(|value| value.to_str().unwrap().to_string());
    let set_cookies = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap().to_string())
        .collect();
    let body = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    RawResponse {
        status,
        content_type,
        set_cookies,
        body,
    }
}

pub fn login_body(email: &str, password: &str) -> String {
    serde_json::json!({ "email": email, "password": password }).to_string()
}

pub async fn login_raw(state: &AppState, email: &str, password: &str) -> RawResponse {
    login_raw_with_cookie(state, email, password, None).await
}

pub async fn login_raw_with_cookie(
    state: &AppState,
    email: &str,
    password: &str,
    cookie: Option<&str>,
) -> RawResponse {
    let mut request = Request::post("/login").header(header::CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    send_raw(
        state,
        request
            .body(Body::from(login_body(email, password)))
            .unwrap(),
    )
    .await
}

pub async fn refresh_raw(state: &AppState, cookie: &str) -> RawResponse {
    let request = Request::post("/refresh")
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .unwrap();
    send_raw(state, request).await
}

pub fn refresh_cookie(refresh_token: &str) -> String {
    format!("{REFRESH_COOKIE}={refresh_token}")
}

pub fn cookie_value(set_cookies: &[String], name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    set_cookies.iter().find_map(|cookie| {
        let value = cookie.strip_prefix(&prefix)?.split(';').next()?.trim();
        (!value.is_empty()).then(|| value.to_string())
    })
}

pub fn cookie_attributes(set_cookies: &[String], name: &str) -> Option<Vec<String>> {
    let prefix = format!("{name}=");
    let cookie = set_cookies
        .iter()
        .find(|cookie| cookie.starts_with(&prefix))?;
    let mut attributes: Vec<String> = cookie
        .split(';')
        .skip(1)
        .map(|attribute| attribute.trim().to_ascii_lowercase())
        .collect();
    attributes.sort();
    Some(attributes)
}

pub fn has_cookie(set_cookies: &[String], name: &str) -> bool {
    let prefix = format!("{name}=");
    set_cookies.iter().any(|cookie| cookie.starts_with(&prefix))
}

pub async fn seed_active_user(state: &AppState, db: &Database, email: &str) -> ObjectId {
    seed_active_user_with_roles(state, db, email, &[]).await
}

pub async fn seed_active_user_with_roles(
    state: &AppState,
    db: &Database,
    email: &str,
    roles: &[&str],
) -> ObjectId {
    let user = User::new(
        email,
        hash_password(PASSWORD).unwrap(),
        roles.iter().map(|role| role.to_string()).collect(),
    );
    let id = state.users.insert(&user).await.unwrap();
    set_fields(db, id, doc! { "status": "active" }).await;
    id
}

pub async fn seed_user_without_password(state: &AppState, email: &str) -> ObjectId {
    let mut user = User::new(email, hash_password(PASSWORD).unwrap(), Vec::new());
    user.password_hash = None;
    state.users.insert(&user).await.unwrap()
}

pub async fn set_fields(db: &Database, id: ObjectId, fields: Document) {
    db.collection::<Document>("users")
        .update_one(doc! { "_id": id }, doc! { "$set": fields })
        .await
        .unwrap();
}

pub async fn store_hash(db: &Database, id: ObjectId, stored: &StoredHash) {
    let update = match stored {
        StoredHash::Absent => doc! { "$unset": { "password_hash": "" } },
        StoredHash::Null => doc! { "$set": { "password_hash": Bson::Null } },
        StoredHash::Value(value) => doc! { "$set": { "password_hash": *value } },
    };
    db.collection::<Document>("users")
        .update_one(doc! { "_id": id }, update)
        .await
        .unwrap();
}

pub async fn delete_user_in_db(db: &Database, id: ObjectId) {
    db.collection::<Document>("users")
        .delete_one(doc! { "_id": id })
        .await
        .unwrap();
}

pub async fn reference_wrong_password_response(state: &AppState, db: &Database) -> RawResponse {
    let email = format!("reference-{}@test.fr", ObjectId::new().to_hex());
    seed_active_user(state, db, &email).await;
    let response = login_raw(state, &email, WRONG_PASSWORD).await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED, "référence");
    response
}

pub fn assert_same_as_wrong_password(reference: &RawResponse, actual: &RawResponse, case: &str) {
    assert_eq!(actual.status, StatusCode::UNAUTHORIZED, "{case} : statut");
    assert_eq!(
        String::from_utf8_lossy(&actual.body),
        String::from_utf8_lossy(&reference.body),
        "{case} : corps"
    );
    assert_eq!(actual.body, reference.body, "{case} : octets du corps");
    assert_eq!(
        actual.content_type, reference.content_type,
        "{case} : Content-Type"
    );
    assert!(
        actual.set_cookies.is_empty(),
        "{case} : aucun Set-Cookie attendu, reçu {:?}",
        actual.set_cookies
    );
}

pub async fn login_and_refresh_token(state: &AppState, email: &str) -> RawResponse {
    let response = login_raw(state, email, PASSWORD).await;
    assert_eq!(response.status, StatusCode::OK, "login de préparation");
    response
}

pub fn refresh_token_of(response: &RawResponse) -> String {
    cookie_value(&response.set_cookies, REFRESH_COOKIE).expect("cookie de refresh posé")
}

pub fn access_token_of(response: &RawResponse) -> String {
    response.json()["access_token"]
        .as_str()
        .expect("access_token dans le corps")
        .to_string()
}

pub fn payload(token: &str) -> serde_json::Value {
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
    validation.validate_aud = false;
    validation.validate_exp = false;
    validation.required_spec_claims = std::collections::HashSet::new();
    jsonwebtoken::decode::<serde_json::Value>(
        token,
        &jsonwebtoken::DecodingKey::from_secret(JWT_SECRET.as_bytes()),
        &validation,
    )
    .expect("payload lisible")
    .claims
}
