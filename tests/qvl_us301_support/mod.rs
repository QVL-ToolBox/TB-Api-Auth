#![allow(dead_code)]

use crate::common::*;
use crate::qvl_us300_support::*;
use auth::testing::{
    AppState, Config, Environment, OAuthConfig, Settings, build_password_reset_mailer,
};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use mongodb::bson::oid::ObjectId;
use mongodb::bson::{Document, doc};
use serde_json::{Value, json};
use std::io;
use std::sync::{Arc, Mutex};
use tracing::instrument::WithSubscriber;
use tracing_subscriber::fmt::MakeWriter;

pub const TOKEN_ROUTE: &str = "/v1/oauth/token";
pub const REVOKE_ROUTE: &str = "/v1/oauth/revoke";
pub const ROOT_TOKEN_ROUTE: &str = "/oauth/token";
pub const ROOT_REVOKE_ROUTE: &str = "/oauth/revoke";
pub const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
pub const JSON_CONTENT_TYPE: &str = "application/json";
pub const NEW_PASSWORD: &str = "Example-New-Strong-1";
pub const INVALID_REQUEST_BODY: &str =
    r#"{"error":"invalid_request","message":"Requête invalide."}"#;
pub const INVALID_CLIENT_BODY: &str = r#"{"error":"invalid_client","message":"Client invalide."}"#;
pub const INVALID_GRANT_BODY: &str =
    r#"{"error":"invalid_grant","message":"Autorisation refusée."}"#;
pub const UNSUPPORTED_GRANT_BODY: &str =
    r#"{"error":"unsupported_grant_type","message":"Type d'autorisation non pris en charge."}"#;
pub const REVOKED_BODY: &str = r#"{"message":"Déconnecté."}"#;
const EMAIL_POLL_ATTEMPTS: u32 = 250;
const EMAIL_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(20);

#[derive(Clone, Debug)]
pub struct NativeTokens {
    pub access: String,
    pub refresh: String,
    pub device_id: String,
    pub device_secret: Option<String>,
}

impl NativeTokens {
    pub fn from_reply(reply: &Reply) -> Self {
        let body = reply.json();
        Self {
            access: body["access_token"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            refresh: body["refresh_token"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            device_id: body["device_id"].as_str().unwrap_or_default().to_string(),
            device_secret: body["device_secret"].as_str().map(str::to_string),
        }
    }

    pub fn secret(&self) -> &str {
        self.device_secret
            .as_deref()
            .expect("secret d'appareil rendu")
    }

    pub fn bearer(&self) -> String {
        format!("Bearer {}", self.access)
    }
}

pub fn exchange_body(code: &str, device_secret: Option<&str>) -> Value {
    let mut body = json!({
        "grant_type": "authorization_code",
        "client_id": ANDROID_CLIENT,
        "redirect_uri": ANDROID_URI,
        "code": code,
        "code_verifier": VERIFIER,
    });
    if let Some(secret) = device_secret {
        body["device_secret"] = json!(secret);
    }
    body
}

pub fn refresh_body(refresh_token: &str, device_secret: &str) -> Value {
    json!({
        "grant_type": "refresh_token",
        "client_id": ANDROID_CLIENT,
        "refresh_token": refresh_token,
        "device_secret": device_secret,
    })
}

pub fn revoke_body(client_id: &str, refresh_token: &str) -> Value {
    json!({ "client_id": client_id, "refresh_token": refresh_token })
}

pub fn with_field(mut body: Value, key: &str, value: Value) -> Value {
    body[key] = value;
    body
}

pub fn without_field(mut body: Value, key: &str) -> Value {
    body.as_object_mut().unwrap().remove(key);
    body
}

impl Fixture {
    pub async fn post_body(
        &self,
        uri: &str,
        content_type: Option<&str>,
        body: &str,
        extra: &[(&str, &str)],
    ) -> Reply {
        let mut request = Request::post(uri);
        if let Some(content_type) = content_type {
            request = request.header(header::CONTENT_TYPE, content_type);
        }
        for (name, value) in extra {
            request = request.header(*name, *value);
        }
        self.send(request.body(Body::from(body.to_string())).unwrap())
            .await
    }

    pub async fn token(&self, body: &Value) -> Reply {
        self.post_body(TOKEN_ROUTE, Some(JSON_CONTENT_TYPE), &body.to_string(), &[])
            .await
    }

    pub async fn token_with(&self, body: &Value, extra: &[(&str, &str)]) -> Reply {
        self.post_body(
            TOKEN_ROUTE,
            Some(JSON_CONTENT_TYPE),
            &body.to_string(),
            extra,
        )
        .await
    }

    pub async fn revoke(&self, body: &Value) -> Reply {
        self.post_body(
            REVOKE_ROUTE,
            Some(JSON_CONTENT_TYPE),
            &body.to_string(),
            &[],
        )
        .await
    }

    pub async fn authorized_code(&self, session: &Session) -> String {
        let request_id = self
            .open_request(session, ANDROID_CLIENT, ANDROID_URI)
            .await;
        self.code_for(session, &request_id).await
    }

    pub async fn code_for(&self, session: &Session, request_id: &str) -> String {
        let reply = self.confirm(session, request_id, "allow").await;
        assert_eq!(
            reply.status,
            StatusCode::FOUND,
            "confirmation de préparation"
        );
        reply
            .redirect_param(ANDROID_URI, "code")
            .expect("code dans la redirection")
    }

    pub async fn exchange(&self, code: &str, device_secret: Option<&str>) -> Reply {
        self.token(&exchange_body(code, device_secret)).await
    }

    pub async fn native_login(
        &self,
        session: &Session,
        device_secret: Option<&str>,
    ) -> NativeTokens {
        let code = self.authorized_code(session).await;
        let reply = self.exchange(&code, device_secret).await;
        assert_eq!(
            reply.status,
            StatusCode::OK,
            "échange de préparation : {}",
            reply.text()
        );
        NativeTokens::from_reply(&reply)
    }

    pub async fn native_user(&self, email: &str) -> (ObjectId, Session, NativeTokens) {
        let (id, session) = self.signed_in(email).await;
        let tokens = self.native_login(&session, None).await;
        (id, session, tokens)
    }

    pub async fn refresh_native(&self, refresh_token: &str, device_secret: &str) -> Reply {
        self.token(&refresh_body(refresh_token, device_secret))
            .await
    }

    pub async fn rotated(&self, tokens: &NativeTokens) -> NativeTokens {
        let reply = self.refresh_native(&tokens.refresh, tokens.secret()).await;
        assert_eq!(
            reply.status,
            StatusCode::OK,
            "rotation de préparation : {}",
            reply.text()
        );
        NativeTokens {
            device_secret: tokens.device_secret.clone(),
            ..NativeTokens::from_reply(&reply)
        }
    }

    pub async fn web_refresh(&self, refresh_token: &str) -> Reply {
        self.send(
            Request::post("/v1/refresh")
                .header(header::COOKIE, format!("{REFRESH_COOKIE}={refresh_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
    }

    pub async fn bearer(
        &self,
        method: Method,
        uri: &str,
        token: &str,
        body: Option<&str>,
    ) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, JSON_CONTENT_TYPE);
        }
        let body = body.map(str::to_string).unwrap_or_default();
        self.send(request.body(Body::from(body)).unwrap()).await
    }

    pub async fn admin_token(&self, email: &str) -> String {
        crate::qvl_us111_support::seed_active_user_with_roles(
            &self.state,
            &self.db,
            email,
            &["admin"],
        )
        .await;
        self.login(email).await.access
    }

    pub async fn whitelist_user(&self, email: &str, labels: &[&str]) -> (ObjectId, Vec<String>) {
        let (user, secrets) = seed_whitelist_user(&self.state, email, labels).await;
        let id = user.id.unwrap();
        self.set_user_fields(id, doc! { "status": "active" }).await;
        (id, secrets)
    }

    pub async fn login_with_device(&self, email: &str, device_secret: &str) -> Session {
        let request = Request::post("/login")
            .header(header::CONTENT_TYPE, JSON_CONTENT_TYPE)
            .header(header::COOKIE, cookie_appareil(device_secret))
            .body(Body::from(
                json!({ "email": email, "password": PASSWORD }).to_string(),
            ))
            .unwrap();
        let reply = self.send(request).await;
        assert_eq!(
            reply.status,
            StatusCode::OK,
            "connexion avec appareil : {}",
            reply.text()
        );
        Session {
            access: reply.json()["access_token"].as_str().unwrap().to_string(),
            refresh: reply
                .cookie(REFRESH_COOKIE)
                .expect("cookie de refresh posé"),
        }
    }

    pub async fn user_document(&self, id: ObjectId) -> Option<Document> {
        self.db
            .collection::<Document>("users")
            .find_one(doc! { "_id": id })
            .await
            .unwrap()
    }

    pub async fn device_count(&self, id: ObjectId) -> usize {
        self.user_document(id)
            .await
            .and_then(|user| user.get_array("devices").ok().map(Vec::len))
            .unwrap_or(0)
    }

    pub async fn device_labels(&self, id: ObjectId) -> Vec<String> {
        self.user_document(id)
            .await
            .and_then(|user| user.get_array("devices").ok().cloned())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|device| {
                device
                    .as_document()
                    .and_then(|device| device.get_str("label").ok().map(str::to_string))
            })
            .collect()
    }

    pub async fn refresh_document(&self, refresh_token: &str) -> Document {
        self.db
            .collection::<Document>(REFRESH_TOKENS)
            .find_one(doc! { "token_hash": auth::testing::hash_secure_token(refresh_token) })
            .await
            .unwrap()
            .expect("jeton de rafraîchissement présent en base")
    }

    pub async fn set_refresh_fields(&self, refresh_token: &str, fields: Document) {
        self.db
            .collection::<Document>(REFRESH_TOKENS)
            .update_one(
                doc! { "token_hash": auth::testing::hash_secure_token(refresh_token) },
                doc! { "$set": fields },
            )
            .await
            .unwrap();
    }

    pub async fn grant_of_code(&self, code: &str) -> Document {
        self.db
            .collection::<Document>(GRANTS)
            .find_one(doc! { "code_hash": auth::testing::hash_secure_token(code) })
            .await
            .unwrap()
            .expect("grant du code présent en base")
    }

    pub async fn set_grant_fields_by_code(&self, code: &str, fields: Document) {
        self.db
            .collection::<Document>(GRANTS)
            .update_one(
                doc! { "code_hash": auth::testing::hash_secure_token(code) },
                doc! { "$set": fields },
            )
            .await
            .unwrap();
    }

    pub async fn live_refresh_tokens_of(&self, id: ObjectId) -> usize {
        self.refresh_tokens()
            .await
            .iter()
            .filter(|token| token.get_object_id("user_id").ok() == Some(id))
            .filter(|token| !token.get_bool("revoked").unwrap_or(false))
            .count()
    }

    pub async fn live_native_tokens_of(&self, id: ObjectId) -> usize {
        self.refresh_tokens()
            .await
            .iter()
            .filter(|token| token.get_object_id("user_id").ok() == Some(id))
            .filter(|token| token.contains_key("client_id"))
            .filter(|token| !token.get_bool("revoked").unwrap_or(false))
            .count()
    }

    pub async fn open_grants_of(&self, id: ObjectId) -> usize {
        self.grants()
            .await
            .iter()
            .filter(|grant| grant.get_object_id("user_id").ok() == Some(id))
            .filter(|grant| grant.get_str("status").ok() != Some("consumed"))
            .count()
    }
}

pub fn past_date(seconds_ago: i64) -> mongodb::bson::DateTime {
    mongodb::bson::DateTime::from_millis(
        mongodb::bson::DateTime::now().timestamp_millis() - seconds_ago * 1000,
    )
}

pub fn assert_token_headers(reply: &Reply, case: &str) {
    assert_eq!(
        reply.header("cache-control").as_deref(),
        Some("no-store"),
        "{case} : Cache-Control"
    );
    assert_eq!(
        reply.header("pragma").as_deref(),
        Some("no-cache"),
        "{case} : Pragma"
    );
    assert!(
        reply.set_cookies().is_empty(),
        "{case} : aucun Set-Cookie attendu, reçu {:?}",
        reply.set_cookies()
    );
    assert!(
        reply.header("www-authenticate").is_none(),
        "{case} : aucun WWW-Authenticate"
    );
    assert!(
        reply.header("access-control-allow-origin").is_none(),
        "{case} : aucun en-tête CORS"
    );
}

pub fn assert_oauth_error(reply: &Reply, status: StatusCode, body: &str, case: &str) {
    assert_eq!(reply.status, status, "{case} : statut ({})", reply.text());
    assert_eq!(reply.text(), body, "{case} : corps exact");
    assert_token_headers(reply, case);
}

pub fn assert_invalid_grant(reply: &Reply, case: &str) {
    assert_oauth_error(reply, StatusCode::BAD_REQUEST, INVALID_GRANT_BODY, case);
}

pub fn assert_invalid_request_body(reply: &Reply, case: &str) {
    assert_oauth_error(reply, StatusCode::BAD_REQUEST, INVALID_REQUEST_BODY, case);
}

pub fn assert_invalid_client(reply: &Reply, case: &str) {
    assert_oauth_error(reply, StatusCode::BAD_REQUEST, INVALID_CLIENT_BODY, case);
}

pub fn assert_issued(reply: &Reply, case: &str) -> NativeTokens {
    assert_eq!(
        reply.status,
        StatusCode::OK,
        "{case} : statut ({})",
        reply.text()
    );
    assert_token_headers(reply, case);
    let body = reply.json();
    assert_eq!(body["token_type"], "Bearer", "{case} : token_type");
    assert_eq!(body["expires_in"], 900, "{case} : expires_in");
    let tokens = NativeTokens::from_reply(reply);
    assert!(is_hex(&tokens.refresh, 64), "{case} : refresh_token {body}");
    assert!(is_hex(&tokens.device_id, 16), "{case} : device_id {body}");
    assert!(!tokens.access.is_empty(), "{case} : access_token");
    tokens
}

pub fn is_hex(value: &str, length: usize) -> bool {
    value.len() == length && value.chars().all(|c| c.is_ascii_hexdigit())
}

pub async fn fixture_with_lifetimes(refresh_idle_days: u64, family_max_days: u64) -> Fixture {
    let db = test_db().await;
    let oauth = OAuthConfig {
        refresh_idle_days,
        family_max_days,
        ..oauth_config()
    };
    let state = state_with(&db, Some(oauth), 100_000);
    state.users.ensure_indexes().await.unwrap();
    state.roles.ensure_indexes().await.unwrap();
    Fixture { db, state }
}

pub async fn fixture_with_mail() -> (Fixture, Outbox) {
    let (smtp_port, outbox) = spawn_smtp_server().await;
    let db = test_db().await;
    let config = with_local_mail(
        Config {
            oauth: Some(oauth_config()),
            ..test_config(Environment::Dev, false, Vec::new())
        },
        smtp_port,
    );
    let password_reset_mailer = build_password_reset_mailer(&config).unwrap();
    let state = AppState::new(
        Settings {
            config,
            secrets: test_secrets(),
            rate_limit: rate_limit(100_000),
            version: PROJECT_VERSION.to_string(),
        },
        db.clone(),
        password_reset_mailer,
        password_checker(),
    );
    state.users.ensure_indexes().await.unwrap();
    state.roles.ensure_indexes().await.unwrap();
    state.reset_tokens.ensure_indexes().await.unwrap();
    (Fixture { db, state }, outbox)
}

pub async fn reset_token_by_mail(fixture: &Fixture, outbox: &Outbox, email: &str) -> String {
    outbox.lock().unwrap().clear();
    let reply = fixture
        .post_body(
            "/password/forgot",
            Some(JSON_CONTENT_TYPE),
            &json!({ "email": email }).to_string(),
            &[],
        )
        .await;
    assert!(
        reply.status.is_success(),
        "demande de réinitialisation : {}",
        reply.text()
    );
    for _ in 0..EMAIL_POLL_ATTEMPTS {
        if let Some(mail) = outbox.lock().unwrap().first().cloned() {
            return mail
                .body
                .split("token=")
                .nth(1)
                .and_then(|rest| rest.split_whitespace().next())
                .expect("lien de réinitialisation")
                .to_string();
        }
        tokio::time::sleep(EMAIL_POLL_INTERVAL).await;
    }
    panic!("aucun email capturé");
}

#[derive(Clone, Default)]
pub struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

impl CapturedLogs {
    fn raw(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).to_string()
    }
}

impl io::Write for CapturedLogs {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for CapturedLogs {
    type Writer = CapturedLogs;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

pub async fn traced<T>(journey: impl Future<Output = T>) -> (String, T) {
    let logs = CapturedLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(logs.clone())
        .finish();
    let result = journey.with_subscriber(subscriber).await;
    (logs.raw(), result)
}

pub fn assert_no_secret_in(raw: &str, secrets: &[String]) {
    assert!(!raw.is_empty(), "aucun journal capturé");
    for secret in secrets {
        assert!(!raw.contains(secret.as_str()), "secret {secret} journalisé");
        if is_hex(secret, 64) {
            assert!(!raw.contains(&secret[..16]), "début de {secret} journalisé");
        }
    }
}
