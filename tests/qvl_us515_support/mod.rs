#![allow(dead_code)]

use crate::common::*;
use crate::qvl_us108_support::*;
use crate::us110::{BASE_CONFIG, load_settings, mail_section, password_reset_section};
use auth::testing::{
    AppState, DEFAULT_TERMS_VERSION, EmailQuotaConfig, RateLimitRule, Settings,
    build_email_verification_mailer, build_password_reset_mailer, router,
};
use axum::http::{Method, StatusCode};
use mongodb::Database;
use mongodb::bson::oid::ObjectId;
use mongodb::bson::{Document, doc};
use std::time::Duration;

pub const VERIFY_URL: &str = "http://localhost:3000/verify-email";
pub const EMAIL: &str = "nouvelle@maloe.test";
pub const DEFAULT_ROLE: &str = "maloe";
pub const ADMIN: &str = "racine@maloe.test";

pub fn verification_section(extra: &str) -> String {
    format!("\n[email_verification]\nurl = \"{VERIFY_URL}\"\nproduct_name = \"Maloe\"\n{extra}")
}

pub fn registration_section() -> String {
    format!("\n[registration]\ndefault_roles = [\"{DEFAULT_ROLE}\"]\n")
}

pub fn full_config(port: u16, verification: &str) -> String {
    format!(
        "{}{}{}{}{verification}",
        BASE_CONFIG.replace(
            "cookie_prefix = \"us110\"",
            &format!("cookie_prefix = \"{COOKIE_PREFIX}\"")
        ),
        registration_section(),
        mail_section(port),
        password_reset_section("\"Maloe\"")
    )
}

pub fn generous(max: u32) -> RateLimitRule {
    RateLimitRule {
        max,
        window: Duration::from_secs(900),
    }
}

pub fn settings_for(content: &str) -> Settings {
    let mut settings = load_settings(content, &[]).expect("configuration valide");
    settings.rate_limit.login = generous(100_000);
    settings.rate_limit.forgot = generous(100_000);
    settings.rate_limit.refresh = generous(100_000);
    settings.rate_limit.token = generous(100_000);
    settings
}

pub async fn build_state(db: &Database, settings: Settings) -> AppState {
    let reset = build_password_reset_mailer(&settings.config).expect("mailer de reset");
    let verification =
        build_email_verification_mailer(&settings.config).expect("mailer d'activation");
    let state = AppState::new(settings, db.clone(), reset, password_checker())
        .with_email_verification_mailer(verification)
        .with_email_quota(&EmailQuotaConfig {
            per_ip: generous(100_000),
            global: generous(100_000),
        });
    state.users.ensure_indexes().await.unwrap();
    state.roles.ensure_indexes().await.unwrap();
    state.reset_tokens.ensure_indexes().await.unwrap();
    state
}

pub struct Ctx {
    pub db: Database,
    pub state: AppState,
    pub outbox: Outbox,
    pub port: u16,
}

impl Ctx {
    pub async fn new() -> Self {
        Self::with_section(&verification_section("")).await
    }

    pub async fn with_section(verification: &str) -> Self {
        let db = test_db().await;
        let (port, outbox) = spawn_smtp_server().await;
        let port = port.get();
        let state = build_state(&db, settings_for(&full_config(port, verification))).await;
        Self {
            db,
            state,
            outbox,
            port,
        }
    }

    pub async fn without_section(&self) -> AppState {
        build_state(&self.db, settings_for(&full_config(self.port, ""))).await
    }

    pub async fn finish(self) {
        self.db.drop().await.unwrap();
    }

    pub async fn post(&self, path: &str, body: serde_json::Value) -> TestResponse {
        send_json(&self.state, path, body).await
    }

    pub async fn register(&self, email: &str) -> TestResponse {
        register_on(&self.state, email).await
    }

    pub async fn login(&self, email: &str) -> TestResponse {
        self.login_with(email, PASSWORD).await
    }

    pub async fn login_with(&self, email: &str, password: &str) -> TestResponse {
        self.post(
            "/login",
            serde_json::json!({ "email": email, "password": password }),
        )
        .await
    }

    pub async fn verify(&self, token: &str) -> TestResponse {
        self.post("/verify-email", serde_json::json!({ "token": token }))
            .await
    }

    pub async fn resend(&self, email: &str) -> TestResponse {
        self.post(
            "/verify-email/resend",
            serde_json::json!({ "email": email }),
        )
        .await
    }

    pub fn links_to(&self, email: &str) -> Vec<String> {
        links(&self.outbox, VERIFY_URL, email)
    }

    pub async fn wait_links(&self, email: &str, count: usize) -> Vec<String> {
        wait_links(&self.outbox, VERIFY_URL, email, count).await
    }

    pub async fn registered(&self, email: &str) -> (ObjectId, String) {
        let response = self.register(email).await;
        assert_eq!(response.status, StatusCode::CREATED, "{}", response.body);
        let token = self.wait_links(email, 1).await.remove(0);
        (self.id_of(email).await, token)
    }

    pub async fn id_of(&self, email: &str) -> ObjectId {
        self.db
            .collection::<Document>("users")
            .find_one(doc! { "email": email })
            .await
            .unwrap()
            .expect("compte en base")
            .get_object_id("_id")
            .unwrap()
    }

    pub async fn document(&self, id: ObjectId) -> Document {
        user_document(&self.db, id).await.expect("document")
    }

    pub async fn status_of(&self, id: ObjectId) -> String {
        self.document(id)
            .await
            .get_str("status")
            .unwrap()
            .to_string()
    }

    pub async fn admin(&self) -> Admin {
        admin_with_token(&self.state, &self.db, ADMIN).await
    }

    pub async fn set_status(&self, admin: &Admin, id: ObjectId, status: &str) {
        let (code, body) = put_status(&self.state, &admin.token, &id.to_hex(), status).await;
        assert!(code.is_success(), "statut {status} : {code} {body}");
    }

    pub async fn set_email(&self, admin: &Admin, id: ObjectId, email: &str) {
        let (code, body) = admin_call(
            &self.state,
            Method::PUT,
            &format!("/users/{}", id.to_hex()),
            &admin.token,
            Some(&serde_json::json!({ "name": "Nouveau nom", "email": email }).to_string()),
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{body}");
    }

    pub async fn assert_refused(&self, token: &str, case: &str) {
        let response = self.verify(token).await;
        assert_eq!(
            response.status,
            StatusCode::BAD_REQUEST,
            "{case} : {}",
            response.body
        );
    }

    pub async fn assert_resend_silent(&self, email: &str, case: &str) {
        let before = self.outbox.lock().unwrap().len();
        let response = self.resend(email).await;
        assert_eq!(response.status, StatusCode::ACCEPTED, "{case}");
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(
            self.outbox.lock().unwrap().len(),
            before,
            "{case} : aucun mail attendu"
        );
    }
}

pub async fn send_json(state: &AppState, path: &str, body: serde_json::Value) -> TestResponse {
    post_json(router(state.clone()), path, &body.to_string(), &[]).await
}

pub async fn register_on(state: &AppState, email: &str) -> TestResponse {
    send_json(
        state,
        "/register",
        serde_json::json!({
            "name": "Nouvelle",
            "email": email,
            "password": PASSWORD,
            "accepted_terms_version": DEFAULT_TERMS_VERSION,
        }),
    )
    .await
}

pub fn links(outbox: &Outbox, url: &str, email: &str) -> Vec<String> {
    let prefix = format!("{url}?token=");
    outbox
        .lock()
        .unwrap()
        .iter()
        .filter(|mail| mail.to == email)
        .filter_map(|mail| mail.body.split(&prefix).nth(1).map(str::to_string))
        .map(|rest| {
            rest.split(|c: char| c.is_whitespace() || c == '"' || c == '<')
                .next()
                .unwrap()
                .to_string()
        })
        .collect()
}

pub async fn wait_links(outbox: &Outbox, url: &str, email: &str, count: usize) -> Vec<String> {
    for _ in 0..250 {
        let found = links(outbox, url, email);
        if found.len() >= count {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{count} lien(s) {url} attendu(s) pour {email}");
}
