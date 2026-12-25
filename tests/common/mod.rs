#![allow(dead_code)]

use auth::testing::AppState;
use auth::testing::CORRELATION_HEADER;
use auth::testing::Config;
use auth::testing::Environment;
use auth::testing::PasswordChecker;
use auth::testing::PasswordResetConfig;
use auth::testing::Portal;
use auth::testing::PortalConfig;
use auth::testing::ProjectConfig;
use auth::testing::RateLimitConfig;
use auth::testing::RateLimitRule;
use auth::testing::RegistrationConfig;
use auth::testing::Role;
use auth::testing::Secrets;
use auth::testing::ServerConfig;
use auth::testing::Settings;
use auth::testing::TokenConfig;
use auth::testing::User;
use auth::testing::build_password_reset_mailer;
use auth::testing::create_device;
use auth::testing::hash_password;
use auth::testing::router;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use http_body_util::BodyExt;
use missive::{MailConfig, TlsMode};
use mongodb::Database;
use mongodb::bson::doc;
use mongodb::bson::oid::ObjectId;
use quoted_printable::ParseMode;
use std::collections::HashMap;
use std::num::NonZeroU16;
use std::sync::{Arc, Mutex, OnceLock};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

pub const JWT_SECRET: &str = "un-secret-de-test-suffisamment-long!!!!!";
pub const PASSWORD: &str = "Bon-Mot-De-Passe1";
pub const PROJECT_NAME: &str = "ch-api-authenticator";
pub const PROJECT_VERSION: &str = "1.2.3-test";
pub const COOKIE_PREFIX: &str = "ch";
pub const ACCESS_COOKIE: &str = "ch_token";
pub const REFRESH_COOKIE: &str = "ch_refresh";
pub const DEVICE_COOKIE: &str = "ch_device";
pub const ISSUER: &str = "ch-api-authenticator";
pub const AUDIENCE_SELF: &str = "ch-api-authenticator";
pub const AUDIENCE_ADMIN: &str = "ch-portal-admin";
pub const AUDIENCE_HOME: &str = "ch-portal-home";
pub const AUDIENCE_DRIVE: &str = "ch-api-drive";
pub const AUDIENCE_BUDGY: &str = "ch-api-budgy";
pub const AUDIENCE_MALOE: &str = "ml-api-maloe";
pub const RESET_URL: &str = "http://localhost:3000/reset-password";
pub const RESET_PRODUCT_NAME: &str = "CustHome";
pub const RESET_EMAIL_SUBJECT: &str = "Réinitialisation de votre mot de passe CustHome";
pub const RESET_TTL_MINUTES: u64 = 30;
pub const MAIL_FROM: &str = "Auth <noreply@auth.test>";
const LOOPBACK_HOST: &str = "127.0.0.1";
const ENCODED_WORD_PREFIX: &str = "=?utf-8?b?";
const ENCODED_WORD_SUFFIX: &str = "?=";

pub async fn test_db() -> Database {
    let client = mongodb::Client::with_uri_str("mongodb://localhost:27017")
        .await
        .expect("MongoDB locale requise pour les tests d'intégration");
    client.database(&format!("auth_test_{}", ObjectId::new()))
}

pub fn token_config(cookie_secure: bool) -> TokenConfig {
    TokenConfig {
        cookie_domain: None,
        ttl_minutes: 15,
        cookie_prefix: COOKIE_PREFIX.to_string(),
        cookie_secure,
        refresh_ttl_days: 7,
        issuer: ISSUER.to_string(),
        audience: AUDIENCE_SELF.to_string(),
    }
}

pub fn test_portals() -> Vec<PortalConfig> {
    [
        ("admin", AUDIENCE_ADMIN, false),
        ("home", AUDIENCE_HOME, true),
        ("drive", AUDIENCE_DRIVE, false),
        ("budgy", AUDIENCE_BUDGY, false),
        ("maloe", AUDIENCE_MALOE, false),
    ]
    .into_iter()
    .map(|(name, audience, open)| PortalConfig {
        name: Portal::from(name),
        audience: audience.to_string(),
        open,
        personal_data_path: None,
    })
    .collect()
}

pub fn test_config(
    environment: Environment,
    cookie_secure: bool,
    default_roles: Vec<String>,
) -> Config {
    Config {
        project: ProjectConfig {
            name: PROJECT_NAME.to_string(),
            env_prefix: "CH".to_string(),
        },
        environment,
        server: ServerConfig {
            host: std::net::Ipv4Addr::LOCALHOST.into(),
            port: 0,
            log_level: "INFO".to_string(),
        },
        token: token_config(cookie_secure),
        portals: test_portals(),
        registration: RegistrationConfig { default_roles },
        mail: None,
        password_reset: None,
        email_verification: None,
        oauth: None,
        terms: None,
        account: None,
    }
}

pub fn with_local_mail(config: Config, smtp_port: NonZeroU16) -> Config {
    let mail = MailConfig::new(LOOPBACK_HOST, TlsMode::Plaintext, MAIL_FROM).with_port(smtp_port);
    Config {
        mail: Some(mail),
        password_reset: Some(PasswordResetConfig {
            url: RESET_URL.to_string(),
            product_name: RESET_PRODUCT_NAME.to_string(),
            ttl_minutes: RESET_TTL_MINUTES,
            subject: None,
            body: None,
        }),
        ..config
    }
}

pub fn password_checker() -> PasswordChecker {
    static CHECKER: OnceLock<PasswordChecker> = OnceLock::new();
    CHECKER
        .get_or_init(|| PasswordChecker::generate().unwrap())
        .clone()
}

pub fn test_secrets() -> Secrets {
    Secrets {
        jwt_secret: JWT_SECRET.to_string(),
        internal_api_secret: Some("un-secret-interne-de-test-suffisamment-long!".to_string()),
        mongo_uri: "mongodb://localhost:27017/test".to_string(),
        admin_email: None,
        admin_password: None,
    }
}

pub fn test_rate_limit() -> RateLimitConfig {
    RateLimitConfig {
        login: RateLimitRule {
            max: 5,
            window: std::time::Duration::from_secs(300),
        },
        forgot: RateLimitRule {
            max: 3,
            window: std::time::Duration::from_secs(900),
        },
        forgot_ip: RateLimitRule {
            max: 20,
            window: std::time::Duration::from_secs(86_400),
        },
        refresh: RateLimitRule {
            max: 30,
            window: std::time::Duration::from_secs(60),
        },
        token: RateLimitRule {
            max: 30,
            window: std::time::Duration::from_secs(60),
        },
    }
}

pub async fn test_state(db: &Database) -> AppState {
    test_state_with(db, false, HashMap::new()).await
}

pub async fn test_state_with(
    db: &Database,
    cookie_secure: bool,
    default_roles: HashMap<String, Vec<String>>,
) -> AppState {
    let state = state_for_db(db, cookie_secure, default_roles);
    state.users.ensure_indexes().await.unwrap();
    state.roles.ensure_indexes().await.unwrap();
    state.reset_tokens.ensure_indexes().await.unwrap();
    state
}

pub fn state_for_db(
    db: &Database,
    cookie_secure: bool,
    default_roles: HashMap<String, Vec<String>>,
) -> AppState {
    let config = test_config(
        Environment::Dev,
        cookie_secure,
        default_roles.into_values().flatten().collect(),
    );
    state_for_config(db, config)
}

pub async fn test_state_with_outbox(db: &Database) -> (AppState, Outbox) {
    let (smtp_port, outbox) = spawn_smtp_server().await;
    let config = with_local_mail(test_config(Environment::Dev, false, Vec::new()), smtp_port);
    let state = state_for_config(db, config);
    state.users.ensure_indexes().await.unwrap();
    state.roles.ensure_indexes().await.unwrap();
    state.reset_tokens.ensure_indexes().await.unwrap();
    (state, outbox)
}

pub fn state_for_config(db: &Database, config: Config) -> AppState {
    let password_reset_mailer = build_password_reset_mailer(&config).unwrap();
    AppState::new(
        Settings {
            config,
            secrets: test_secrets(),
            rate_limit: test_rate_limit(),
            version: PROJECT_VERSION.to_string(),
        },
        db.clone(),
        password_reset_mailer,
        password_checker(),
    )
}

#[derive(Clone, Debug)]
pub struct CapturedEmail {
    pub to: String,
    pub subject: String,
    pub body: String,
}

pub type Outbox = Arc<Mutex<Vec<CapturedEmail>>>;

pub async fn spawn_smtp_server() -> (NonZeroU16, Outbox) {
    let listener = TcpListener::bind((LOOPBACK_HOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let outbox: Outbox = Arc::new(Mutex::new(Vec::new()));
    let captured = outbox.clone();
    tokio::spawn(async move {
        while let Ok((connection, _)) = listener.accept().await {
            tokio::spawn(serve_smtp_session(connection, captured.clone()));
        }
    });
    (NonZeroU16::new(port).unwrap(), outbox)
}

async fn serve_smtp_session(connection: TcpStream, outbox: Outbox) {
    let (reader, mut writer) = connection.into_split();
    let mut lines = BufReader::new(reader).lines();
    let mut recipient = String::new();
    reply(&mut writer, "220 auth.test ESMTP").await;
    while let Ok(Some(line)) = lines.next_line().await {
        let command = line.to_ascii_uppercase();
        if command.starts_with("RCPT TO:") {
            recipient = mailbox_address(&line["RCPT TO:".len()..]);
            reply(&mut writer, "250 OK").await;
        } else if command == "DATA" {
            reply(&mut writer, "354 Fin des donnees par <CRLF>.<CRLF>").await;
            let message = read_smtp_data(&mut lines).await;
            let email = parse_captured_email(&recipient, &message);
            outbox.lock().unwrap().push(email);
            reply(&mut writer, "250 OK").await;
        } else if command == "QUIT" {
            reply(&mut writer, "221 Bye").await;
            return;
        } else {
            reply(&mut writer, "250 OK").await;
        }
    }
}

async fn reply(writer: &mut OwnedWriteHalf, response: &str) {
    let _ = writer.write_all(format!("{response}\r\n").as_bytes()).await;
}

fn mailbox_address(argument: &str) -> String {
    argument
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .trim_matches(['<', '>'])
        .to_string()
}

async fn read_smtp_data(lines: &mut Lines<BufReader<OwnedReadHalf>>) -> String {
    let mut message = Vec::new();
    while let Ok(Some(line)) = lines.next_line().await {
        if line == "." {
            break;
        }
        message.push(line.strip_prefix('.').map(str::to_string).unwrap_or(line));
    }
    message.join("\r\n")
}

fn parse_captured_email(recipient: &str, message: &str) -> CapturedEmail {
    let (head, body) = message.split_once("\r\n\r\n").unwrap_or((message, ""));
    let headers = unfold_headers(head);
    CapturedEmail {
        to: recipient.to_string(),
        subject: decode_encoded_words(header_value(&headers, "subject")),
        body: decode_body(header_value(&headers, "content-transfer-encoding"), body),
    }
}

fn unfold_headers(head: &str) -> Vec<(String, String)> {
    head.replace("\r\n ", " ")
        .replace("\r\n\t", " ")
        .split("\r\n")
        .filter_map(parse_header)
        .collect()
}

fn parse_header(line: &str) -> Option<(String, String)> {
    let (name, value) = line.split_once(':')?;
    Some((name.trim().to_ascii_lowercase(), value.trim().to_string()))
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> &'a str {
    headers
        .iter()
        .find(|(header, _)| header == name)
        .map_or("", |(_, value)| value.as_str())
}

fn decode_encoded_words(value: &str) -> String {
    let mut decoded = String::new();
    let mut previous_was_encoded = false;
    for token in value.split(' ').filter(|token| !token.is_empty()) {
        let encoded_word = decode_encoded_word(token);
        let is_encoded = encoded_word.is_some();
        let continues_encoded_text = previous_was_encoded && is_encoded;
        if !decoded.is_empty() && !continues_encoded_text {
            decoded.push(' ');
        }
        decoded.push_str(&encoded_word.unwrap_or_else(|| token.to_string()));
        previous_was_encoded = is_encoded;
    }
    decoded
}

fn decode_encoded_word(token: &str) -> Option<String> {
    let payload = token
        .strip_prefix(ENCODED_WORD_PREFIX)?
        .strip_suffix(ENCODED_WORD_SUFFIX)?;
    String::from_utf8(BASE64.decode(payload).ok()?).ok()
}

fn decode_body(transfer_encoding: &str, body: &str) -> String {
    let bytes = match transfer_encoding.to_ascii_lowercase().as_str() {
        "quoted-printable" => quoted_printable::decode(body, ParseMode::Robust).unwrap(),
        "base64" => BASE64.decode(body.replace("\r\n", "")).unwrap(),
        _ => body.as_bytes().to_vec(),
    };
    String::from_utf8(bytes).unwrap().replace("\r\n", "\n")
}

pub fn broken_db() -> Database {
    let options = mongodb::options::ClientOptions::builder()
        .hosts(vec![mongodb::options::ServerAddress::Tcp {
            host: "localhost".to_string(),
            port: Some(1),
        }])
        .server_selection_timeout(std::time::Duration::from_millis(200))
        .build();
    mongodb::Client::with_options(options)
        .unwrap()
        .database("down")
}

pub async fn seed_user(state: &AppState, email: &str, roles: HashMap<String, Vec<String>>) -> User {
    let flat: Vec<String> = roles.into_values().flatten().collect();
    let mut user = User::new(email, hash_password(PASSWORD).unwrap(), flat);
    let id = state.users.insert(&user).await.unwrap();
    user.id = Some(id);
    user
}

pub async fn seed_whitelist_user(
    state: &AppState,
    email: &str,
    appareils: &[&str],
) -> (User, Vec<String>) {
    let mut user = User::new(email, hash_password(PASSWORD).unwrap(), Vec::new());
    user.whitelist_only = true;

    let mut secrets = Vec::new();
    for label in appareils {
        let (appareil, secret) = create_device((*label).to_string(), None);
        user.devices.push(appareil);
        secrets.push(secret);
    }

    let id = state.users.insert(&user).await.unwrap();
    user.id = Some(id);
    (user, secrets)
}

pub fn cookie_appareil(secret: &str) -> String {
    format!("{DEVICE_COOKIE}={secret}")
}

pub fn secret_appareil_pose(response: &TestResponse) -> Option<String> {
    response.set_cookies.iter().find_map(|cookie| {
        let prefixe = format!("{DEVICE_COOKIE}=");
        let reste = cookie.strip_prefix(&prefixe)?;
        let valeur = reste.split(';').next()?.trim();
        (!valeur.is_empty()).then(|| valeur.to_string())
    })
}

pub async fn seed_admin(state: &AppState, email: &str) -> User {
    let mut user = User::new(
        email,
        hash_password(PASSWORD).unwrap(),
        vec!["admin".to_string()],
    );
    let id = state.users.insert(&user).await.unwrap();
    user.id = Some(id);
    user
}

pub async fn activate_user(db: &Database, email: &str) {
    db.collection::<mongodb::bson::Document>("users")
        .update_one(
            doc! { "email": email.trim().to_lowercase() },
            doc! { "$set": { "status": "active" } },
        )
        .await
        .unwrap();
}

pub async fn seed_role(state: &AppState, name: &str) {
    let role = Role::sub_role(name, Portal::from(Portal::ADMIN));
    state.roles.insert(&role).await.unwrap();
}

pub fn roles(entries: &[(&str, &str)]) -> HashMap<String, Vec<String>> {
    entries
        .iter()
        .map(|(portal, role)| (portal.to_string(), vec![role.to_string()]))
        .collect()
}

pub struct TestResponse {
    pub status: StatusCode,

    pub set_cookie: Option<String>,

    pub set_cookies: Vec<String>,
    pub correlation_id: Option<String>,
    pub body: serde_json::Value,
}

pub async fn post_json(
    app: Router,
    path: &str,
    body: &str,
    headers: &[(&str, &str)],
) -> TestResponse {
    let mut request = Request::post(path).header(header::CONTENT_TYPE, "application/json");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    send(app, request.body(Body::from(body.to_string())).unwrap()).await
}

pub async fn get(app: Router, path: &str, headers: &[(&str, &str)]) -> TestResponse {
    let mut request = Request::get(path);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    send(app, request.body(Body::empty()).unwrap()).await
}

pub fn with_connect_info(mut request: Request<Body>) -> Request<Body> {
    use axum::extract::ConnectInfo;
    use std::net::SocketAddr;
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 54321))));
    request
}

async fn send(app: Router, request: Request<Body>) -> TestResponse {
    let response = app.oneshot(with_connect_info(request)).await.unwrap();
    let status = response.status();
    let set_cookies: Vec<String> = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    let set_cookie = set_cookies.first().cloned();
    let correlation_id = response
        .headers()
        .get(CORRELATION_HEADER)
        .map(|v| v.to_str().unwrap().to_string());
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    TestResponse {
        status,
        set_cookie,
        set_cookies,
        correlation_id,
        body,
    }
}

pub fn refresh_token_from_cookies(cookies: &[String]) -> String {
    let prefixe = format!("{REFRESH_COOKIE}=");
    cookies
        .iter()
        .find_map(|cookie| cookie.strip_prefix(&prefixe))
        .and_then(|rest| rest.split(';').next())
        .map(|value| value.to_string())
        .expect("cookie de refresh présent dans Set-Cookie")
}

pub async fn login_token(state: &AppState, email: &str) -> String {
    login_token_with(state, email, PASSWORD).await
}

pub async fn login_token_with(state: &AppState, email: &str, password: &str) -> String {
    let response = post_json(
        router(state.clone()),
        "/login",
        &format!(r#"{{"email": "{email}", "password": "{password}"}}"#),
        &[],
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "login de préparation");
    response.body["access_token"].as_str().unwrap().to_string()
}
