#![allow(dead_code)]

use crate::common::*;
use auth::testing::{
    AppState, Config, Environment, OAuthClientConfig, OAuthConfig, RateLimitConfig, RateLimitRule,
    Settings, build_password_reset_mailer, hash_secure_token, router,
};
use auth::{RunError, run};
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use mongodb::Database;
use mongodb::bson::oid::ObjectId;
use mongodb::bson::{Document, doc};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;
use tower::ServiceExt;

pub const LOGIN_URL: &str = "https://auth.example.com/login";
pub const PUBLIC_ORIGIN: &str = "https://auth.example.com";
pub const AUTHORIZE_PATH: &str = "/api/auth/v1/oauth/authorize";
pub const AUTHORIZE_ROUTE: &str = "/v1/oauth/authorize";
pub const ROOT_AUTHORIZE_ROUTE: &str = "/oauth/authorize";
pub const ANDROID_CLIENT: &str = "example-android";
pub const ANDROID_NAME: &str = "Example pour Android";
pub const ANDROID_URI: &str = "com.example.app:/oauth/callback";
pub const MULTI_CLIENT: &str = "example-multi";
pub const MULTI_NAME: &str = "Démo <b>\"Multi\"</b> l'appli";
pub const MULTI_PRIVATE_URI: &str = "com.example.multi:/oauth/callback";
pub const MULTI_HTTPS_URI: &str = "https://app.example.com:8443/oauth/callback";
pub const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
pub const STATE: &str = "etat-opaque-123";
pub const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";
pub const GRANTS: &str = "oauth_grants";
pub const REFRESH_TOKENS: &str = "refresh_tokens";
pub const UNREACHABLE_MONGO_URI: &str =
    "mongodb://localhost:1/qvl_us300?serverSelectionTimeoutMS=200&connectTimeoutMS=200";
const GENEROUS_QUOTA: RateLimitRule = RateLimitRule {
    max: 100_000,
    window: Duration::from_secs(60),
};

pub fn oauth_config() -> OAuthConfig {
    OAuthConfig {
        login_url: LOGIN_URL.to_string(),
        authorize_path: AUTHORIZE_PATH.to_string(),
        refresh_idle_days: 30,
        family_max_days: 90,
        clients: vec![
            OAuthClientConfig {
                client_id: ANDROID_CLIENT.to_string(),
                name: ANDROID_NAME.to_string(),
                redirect_uris: vec![ANDROID_URI.to_string()],
            },
            OAuthClientConfig {
                client_id: MULTI_CLIENT.to_string(),
                name: MULTI_NAME.to_string(),
                redirect_uris: vec![MULTI_PRIVATE_URI.to_string(), MULTI_HTTPS_URI.to_string()],
            },
        ],
    }
}

pub fn rate_limit(confirmation_quota: u32) -> RateLimitConfig {
    let mut rules = test_rate_limit();
    rules.login = GENEROUS_QUOTA;
    rules.refresh = GENEROUS_QUOTA;
    rules.token = RateLimitRule {
        max: confirmation_quota,
        window: Duration::from_secs(60),
    };
    rules
}

pub fn state_with(db: &Database, oauth: Option<OAuthConfig>, confirmation_quota: u32) -> AppState {
    let config = Config {
        oauth,
        ..test_config(Environment::Dev, false, Vec::new())
    };
    let password_reset_mailer = build_password_reset_mailer(&config).unwrap();
    AppState::new(
        Settings {
            config,
            secrets: test_secrets(),
            rate_limit: rate_limit(confirmation_quota),
            version: PROJECT_VERSION.to_string(),
        },
        db.clone(),
        password_reset_mailer,
        password_checker(),
    )
}

pub struct Fixture {
    pub db: Database,
    pub state: AppState,
}

impl Fixture {
    pub async fn with_oauth() -> Self {
        Self::build(Some(oauth_config()), 100_000).await
    }

    pub async fn without_oauth() -> Self {
        Self::build(None, 100_000).await
    }

    pub async fn with_confirmation_quota(quota: u32) -> Self {
        Self::build(Some(oauth_config()), quota).await
    }

    async fn build(oauth: Option<OAuthConfig>, quota: u32) -> Self {
        let db = test_db().await;
        let state = state_with(&db, oauth, quota);
        state.users.ensure_indexes().await.unwrap();
        state.roles.ensure_indexes().await.unwrap();
        Self { db, state }
    }

    pub async fn finish(self) {
        self.db.drop().await.unwrap();
    }

    pub async fn send(&self, request: Request<Body>) -> Reply {
        let response = router(self.state.clone())
            .oneshot(with_connect_info(request))
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        Reply {
            status,
            headers,
            body,
        }
    }

    pub async fn get(&self, uri: &str, cookie: Option<&str>) -> Reply {
        self.get_with(uri, cookie, &[]).await
    }

    pub async fn get_with(&self, uri: &str, cookie: Option<&str>, extra: &[(&str, &str)]) -> Reply {
        let mut request = Request::get(uri);
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, cookie);
        }
        for (name, value) in extra {
            request = request.header(*name, *value);
        }
        self.send(request.body(Body::empty()).unwrap()).await
    }

    pub async fn confirm(&self, session: &Session, request_id: &str, decision: &str) -> Reply {
        self.post_form(
            AUTHORIZE_ROUTE,
            Some(&session.cookie()),
            &form(&[("request_id", request_id), ("decision", decision)]),
            &[],
        )
        .await
    }

    pub async fn post_form(
        &self,
        uri: &str,
        cookie: Option<&str>,
        body: &str,
        extra: &[(&str, &str)],
    ) -> Reply {
        let mut request = Request::post(uri).header(header::CONTENT_TYPE, FORM_CONTENT_TYPE);
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, cookie);
        }
        for (name, value) in extra {
            request = request.header(*name, *value);
        }
        self.send(request.body(Body::from(body.to_string())).unwrap())
            .await
    }

    pub async fn post_raw(
        &self,
        uri: &str,
        content_type: Option<&str>,
        cookie: &str,
        body: &str,
    ) -> Reply {
        let mut request = Request::post(uri).header(header::COOKIE, cookie);
        if let Some(content_type) = content_type {
            request = request.header(header::CONTENT_TYPE, content_type);
        }
        self.send(request.body(Body::from(body.to_string())).unwrap())
            .await
    }

    pub async fn request(&self, method: Method, uri: &str, cookie: &str) -> Reply {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .unwrap();
        self.send(request).await
    }

    pub async fn user(&self, email: &str) -> ObjectId {
        crate::qvl_us111_support::seed_active_user(&self.state, &self.db, email).await
    }

    pub async fn login(&self, email: &str) -> Session {
        let request = Request::post("/login")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({ "email": email, "password": PASSWORD }).to_string(),
            ))
            .unwrap();
        let reply = self.send(request).await;
        assert_eq!(reply.status, StatusCode::OK, "connexion de préparation");
        Session {
            access: reply.json()["access_token"].as_str().unwrap().to_string(),
            refresh: reply
                .cookie(REFRESH_COOKIE)
                .expect("cookie de refresh posé"),
        }
    }

    pub async fn signed_in(&self, email: &str) -> (ObjectId, Session) {
        let id = self.user(email).await;
        (id, self.login(email).await)
    }

    pub async fn open_request(
        &self,
        session: &Session,
        client_id: &str,
        redirect_uri: &str,
    ) -> String {
        let reply = self
            .get(
                &authorize_uri(&valid_params(client_id, redirect_uri)),
                Some(&session.cookie()),
            )
            .await;
        assert_eq!(
            reply.status,
            StatusCode::OK,
            "page de confirmation attendue"
        );
        reply.request_id()
    }

    pub async fn grants(&self) -> Vec<Document> {
        documents(&self.db, GRANTS).await
    }

    pub async fn grant_of(&self, request_id: &str) -> Document {
        self.db
            .collection::<Document>(GRANTS)
            .find_one(doc! { "request_hash": hash_secure_token(request_id) })
            .await
            .unwrap()
            .expect("demande présente en base")
    }

    pub async fn grant_status(&self, request_id: &str) -> String {
        self.grant_of(request_id)
            .await
            .get_str("status")
            .unwrap()
            .to_string()
    }

    pub async fn expire_grant(&self, request_id: &str) {
        self.db
            .collection::<Document>(GRANTS)
            .update_one(
                doc! { "request_hash": hash_secure_token(request_id) },
                doc! { "$set": { "expires_at": past() } },
            )
            .await
            .unwrap();
    }

    pub async fn refresh_tokens(&self) -> Vec<Document> {
        documents(&self.db, REFRESH_TOKENS).await
    }

    pub async fn expire_refresh_tokens(&self) {
        self.db
            .collection::<Document>(REFRESH_TOKENS)
            .update_many(doc! {}, doc! { "$set": { "expires_at": past() } })
            .await
            .unwrap();
    }

    pub async fn set_user_fields(&self, id: ObjectId, fields: Document) {
        crate::qvl_us111_support::set_fields(&self.db, id, fields).await;
    }
}

fn past() -> mongodb::bson::DateTime {
    mongodb::bson::DateTime::from_millis(mongodb::bson::DateTime::now().timestamp_millis() - 60_000)
}

pub async fn documents(db: &Database, collection: &str) -> Vec<Document> {
    let mut cursor = db
        .collection::<Document>(collection)
        .find(doc! {})
        .await
        .unwrap();
    let mut all = Vec::new();
    while cursor.advance().await.unwrap() {
        all.push(cursor.deserialize_current().unwrap());
    }
    all
}

pub struct Session {
    pub access: String,
    pub refresh: String,
}

impl Session {
    pub fn cookie(&self) -> String {
        format!(
            "{ACCESS_COOKIE}={}; {REFRESH_COOKIE}={}",
            self.access, self.refresh
        )
    }
}

pub fn session_cookie(access: &str, refresh: &str) -> String {
    format!("{ACCESS_COOKIE}={access}; {REFRESH_COOKIE}={refresh}")
}

pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or(serde_json::Value::Null)
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }

    pub fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .map(|value| value.to_str().unwrap().to_string())
    }

    pub fn location(&self) -> String {
        self.header("location").expect("en-tête Location attendu")
    }

    pub fn set_cookies(&self) -> Vec<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|value| value.to_str().unwrap().to_string())
            .collect()
    }

    pub fn cookie(&self, name: &str) -> Option<String> {
        crate::qvl_us111_support::cookie_value(&self.set_cookies(), name)
    }

    pub fn request_id(&self) -> String {
        hidden_value(&self.text(), "request_id").expect("champ caché request_id dans la page")
    }

    pub fn redirect_params(&self, redirect_uri: &str) -> Vec<(String, String)> {
        let location = self.location();
        let query = location
            .strip_prefix(redirect_uri)
            .and_then(|rest| rest.strip_prefix('?'))
            .unwrap_or_else(|| panic!("Location {location} ne commence pas par {redirect_uri}?"));
        serde_urlencoded::from_str(query).unwrap()
    }

    pub fn redirect_keys(&self, redirect_uri: &str) -> Vec<String> {
        self.redirect_params(redirect_uri)
            .into_iter()
            .map(|(key, _)| key)
            .collect()
    }

    pub fn redirect_param(&self, redirect_uri: &str, key: &str) -> Option<String> {
        self.redirect_params(redirect_uri)
            .into_iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }

    pub fn csp_directives(&self) -> Vec<String> {
        self.header("content-security-policy")
            .expect("en-tête Content-Security-Policy attendu")
            .split(';')
            .map(|directive| directive.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|directive| !directive.is_empty())
            .collect()
    }
}

fn hidden_value(html: &str, field: &str) -> Option<String> {
    html.split('<')
        .filter(|tag| tag.starts_with("input"))
        .map(|tag| tag.split('>').next().unwrap_or_default())
        .find(|tag| attribute(tag, "name").as_deref() == Some(field))
        .and_then(|tag| attribute(tag, "value"))
}

fn attribute(tag: &str, name: &str) -> Option<String> {
    ['"', '\''].into_iter().find_map(|quote| {
        let marker = format!("{name}={quote}");
        let start = tag.find(&marker)? + marker.len();
        let end = tag[start..].find(quote)? + start;
        Some(tag[start..end].to_string())
    })
}

pub fn form(pairs: &[(&str, &str)]) -> String {
    serde_urlencoded::to_string(pairs).unwrap()
}

pub fn valid_params(client_id: &str, redirect_uri: &str) -> Vec<(String, String)> {
    [
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("response_type", "code"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
        ("state", STATE),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_string(), value.to_string()))
    .collect()
}

pub fn android_params() -> Vec<(String, String)> {
    valid_params(ANDROID_CLIENT, ANDROID_URI)
}

pub fn with_param(params: Vec<(String, String)>, key: &str, value: &str) -> Vec<(String, String)> {
    let mut replaced: Vec<(String, String)> = without_param(params, key);
    replaced.push((key.to_string(), value.to_string()));
    replaced
}

pub fn without_param(params: Vec<(String, String)>, key: &str) -> Vec<(String, String)> {
    params.into_iter().filter(|(name, _)| name != key).collect()
}

pub fn authorize_uri(params: &[(String, String)]) -> String {
    format!("{AUTHORIZE_ROUTE}?{}", query_string(params))
}

pub fn query_string(params: &[(String, String)]) -> String {
    serde_urlencoded::to_string(params).unwrap()
}

pub fn assert_authorize_headers(reply: &Reply, case: &str) {
    assert_eq!(
        reply.header("cache-control").as_deref(),
        Some("no-store"),
        "{case} : Cache-Control"
    );
    assert_eq!(
        reply.header("referrer-policy").as_deref(),
        Some("no-referrer"),
        "{case} : Referrer-Policy"
    );
    assert!(
        reply.set_cookies().is_empty(),
        "{case} : aucun Set-Cookie attendu, reçu {:?}",
        reply.set_cookies()
    );
}

pub fn assert_invalid_request(reply: &Reply, case: &str) {
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{case} : statut");
    assert_eq!(reply.json()["error"], "invalid_request", "{case} : corps");
    assert!(
        reply.header("location").is_none(),
        "{case} : aucun Location"
    );
    assert_authorize_headers(reply, case);
}

pub fn assert_login_redirect(reply: &Reply, received_query: &str, case: &str) {
    assert_eq!(reply.status, StatusCode::FOUND, "{case} : statut");
    let location = reply.location();
    let redirect = location
        .strip_prefix(&format!("{LOGIN_URL}?redirect="))
        .unwrap_or_else(|| panic!("{case} : Location {location} hors login_url"));
    let decoded: Vec<(String, String)> =
        serde_urlencoded::from_str(&format!("redirect={redirect}")).unwrap();
    assert_eq!(
        decoded,
        vec![(
            "redirect".to_string(),
            format!("{AUTHORIZE_PATH}?{received_query}")
        )],
        "{case} : cible de retour"
    );
    assert_authorize_headers(reply, case);
}

static ENVIRONMENT_LOCK: Mutex<()> = Mutex::new(());
static FILE_COUNTER: AtomicUsize = AtomicUsize::new(0);
const MANAGED_VARIABLES: [&str; 6] = [
    "JWT_SECRET",
    "MONGO_URI",
    "PORT",
    "ADMIN_EMAIL",
    "ADMIN_PASSWORD",
    "INTERNAL_API_SECRET",
];

pub const BASE_TOML: &str = r#"
[project]
name = "us300"
env_prefix = "US300"

[server]
port = 0

[token]
ttl_minutes = 15
cookie_prefix = "us300"
issuer = "us300-issuer"
audience = "us300-auth"

[[portals]]
name = "admin"
audience = "us300-admin"
"#;

pub fn oauth_toml(clients: &str) -> String {
    format!(
        "{BASE_TOML}\n[oauth]\nlogin_url = \"{LOGIN_URL}\"\nauthorize_path = \"{AUTHORIZE_PATH}\"\n{clients}"
    )
}

pub fn client_toml(client_id: &str, redirect_uris: &[&str]) -> String {
    let uris = redirect_uris
        .iter()
        .map(|uri| toml_string(uri))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "\n[[oauth.clients]]\nclient_id = {}\nname = \"Client de test\"\nredirect_uris = [{uris}]\n",
        toml_string(client_id)
    )
}

pub fn toml_string(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

struct ProcessEnvironment {
    previous: Vec<(String, Option<String>)>,
    _lock: MutexGuard<'static, ()>,
}

impl ProcessEnvironment {
    fn with(mongo_uri: &str, port: &str) -> Self {
        let lock = ENVIRONMENT_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let previous = MANAGED_VARIABLES
            .iter()
            .map(|name| (name.to_string(), std::env::var(name).ok()))
            .collect();
        for name in MANAGED_VARIABLES {
            set_variable(name, None);
        }
        set_variable("JWT_SECRET", Some(JWT_SECRET));
        set_variable("MONGO_URI", Some(mongo_uri));
        set_variable("PORT", Some(port));
        Self {
            previous,
            _lock: lock,
        }
    }
}

impl Drop for ProcessEnvironment {
    fn drop(&mut self) {
        for (name, value) in &self.previous {
            set_variable(name, value.as_deref());
        }
    }
}

fn set_variable(name: &str, value: Option<&str>) {
    match value {
        Some(value) => unsafe { std::env::set_var(name, value) },
        None => unsafe { std::env::remove_var(name) },
    }
}

struct ConfigFile {
    path: PathBuf,
}

impl ConfigFile {
    fn write(content: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "qvl_us300_{}_{}.toml",
            std::process::id(),
            FILE_COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::write(&path, content).expect("écriture de la configuration");
        Self { path }
    }

    fn path(&self) -> String {
        self.path.to_str().expect("chemin UTF-8").to_string()
    }
}

impl Drop for ConfigFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

pub fn startup_result(toml: &str) -> Result<(), RunError> {
    let _environment = ProcessEnvironment::with(UNREACHABLE_MONGO_URI, "0");
    let file = ConfigFile::write(toml);
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(run(&file.path(), PROJECT_VERSION))
}

pub fn assert_refused_at_startup(toml: &str, case: &str) {
    match startup_result(toml) {
        Err(RunError::Config(_)) => {}
        Err(other) => panic!("{case} : démarrage non refusé par la configuration ({other})"),
        Ok(()) => panic!("{case} : démarrage accepté à tort"),
    }
}

pub fn assert_accepted_at_startup(toml: &str, case: &str) {
    if let Err(RunError::Config(error)) = startup_result(toml) {
        panic!("{case} : configuration valide refusée ({error})");
    }
}

pub struct RunningService {
    pub base_url: String,
    pub database: Database,
    _environment: ProcessEnvironment,
    _file: ConfigFile,
    task: tokio::task::JoinHandle<Result<(), RunError>>,
}

impl RunningService {
    pub async fn start(toml: &str) -> Self {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
            .to_string();
        let database_name = format!("auth_test_us300_{}", ObjectId::new());
        let environment =
            ProcessEnvironment::with(&format!("mongodb://localhost:27017/{database_name}"), &port);
        let file = ConfigFile::write(toml);
        let path = file.path();
        let task = tokio::spawn(async move { run(&path, PROJECT_VERSION).await });
        let service = Self {
            base_url: format!("http://127.0.0.1:{port}"),
            database: mongodb::Client::with_uri_str("mongodb://localhost:27017")
                .await
                .unwrap()
                .database(&database_name),
            _environment: environment,
            _file: file,
            task,
        };
        service.wait_until_ready().await;
        service
    }

    async fn wait_until_ready(&self) {
        for _ in 0..150 {
            assert!(
                !self.task.is_finished(),
                "le service s'est arrêté au démarrage"
            );
            if reqwest::get(format!("{}/ping", self.base_url))
                .await
                .is_ok()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("le service ne répond pas sur {}", self.base_url);
    }

    pub async fn status_of(&self, path: &str) -> StatusCode {
        let status = reqwest::get(format!("{}{path}", self.base_url))
            .await
            .unwrap()
            .status()
            .as_u16();
        StatusCode::from_u16(status).unwrap()
    }

    pub async fn collections(&self) -> Vec<String> {
        self.database.list_collection_names().await.unwrap()
    }

    pub async fn grant_indexes(&self) -> Vec<Document> {
        let mut cursor = self
            .database
            .collection::<Document>(GRANTS)
            .list_indexes()
            .await
            .unwrap();
        let mut indexes = Vec::new();
        while cursor.advance().await.unwrap() {
            let model = cursor.deserialize_current().unwrap();
            let mut description = doc! { "keys": model.keys.clone() };
            if let Some(options) = model.options {
                description.insert("unique", options.unique.unwrap_or(false));
                description.insert("sparse", options.sparse.unwrap_or(false));
                description.insert("partial", options.partial_filter_expression.is_some());
                if let Some(expire) = options.expire_after {
                    description.insert("expire_after_secs", expire.as_secs() as i64);
                }
            }
            indexes.push(description);
        }
        indexes
    }

    pub async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
        self.database.drop().await.unwrap();
    }
}
