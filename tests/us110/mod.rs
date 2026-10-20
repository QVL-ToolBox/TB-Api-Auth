#![allow(dead_code)]

use crate::common::{RESET_URL, password_checker};
use auth::testing::{AppState, ConfigError, Settings, build_password_reset_mailer, load_config};
use mongodb::Database;
use mongodb::bson::Document;
use std::num::NonZeroU16;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

pub const ENV_PREFIX: &str = "US110";
pub const MAIL_PASSWORD_VARIABLE: &str = "US110__MAIL__PASSWORD";
pub const JWT_SECRET: &str = "un-secret-de-test-us110-suffisamment-long!!";
pub const UNREACHABLE_MONGO_URI: &str =
    "mongodb://localhost:1/qvl_us110?serverSelectionTimeoutMS=200&connectTimeoutMS=200";

pub const BASE_CONFIG: &str = r#"
[project]
name = "us110"
env_prefix = "US110"

[server]
port = 0

[token]
ttl_minutes = 15
cookie_prefix = "us110"
issuer = "us110-issuer"
audience = "us110-auth"

[[portals]]
name = "admin"
audience = "us110-admin"

[[portals]]
name = "maloe"
audience = "us110-maloe"
"#;

static ENVIRONMENT_LOCK: Mutex<()> = Mutex::new(());
static FILE_COUNTER: AtomicUsize = AtomicUsize::new(0);

pub fn mail_section(port: u16) -> String {
    format!(
        "\n[mail]\nhost = \"127.0.0.1\"\nport = {port}\ntls = \"none\"\nfrom = \"Maloe <no-reply@maloe.test>\"\n"
    )
}

pub fn password_reset_section(product_name_literal: &str) -> String {
    format!(
        "\n[password_reset]\nurl = \"{RESET_URL}\"\nproduct_name = {product_name_literal}\nttl_minutes = 15\n"
    )
}

pub fn config_with_mail(port: u16, product_name_literal: &str) -> String {
    format!(
        "{BASE_CONFIG}{}{}",
        mail_section(port),
        password_reset_section(product_name_literal)
    )
}

pub struct TestEnvironment {
    previous_values: Vec<(String, Option<String>)>,
    _lock: MutexGuard<'static, ()>,
}

impl TestEnvironment {
    pub fn with(overrides: &[(&str, Option<&str>)]) -> Self {
        let lock = ENVIRONMENT_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut variables = vec![
            ("JWT_SECRET", Some(JWT_SECRET)),
            ("MONGO_URI", Some(UNREACHABLE_MONGO_URI)),
            ("INTERNAL_API_SECRET", None),
            ("ADMIN_EMAIL", None),
            ("ADMIN_PASSWORD", None),
            ("PORT", None),
            (MAIL_PASSWORD_VARIABLE, None),
        ];
        variables.extend_from_slice(overrides);
        let previous_values = variables
            .iter()
            .map(|(name, value)| {
                let previous = std::env::var(name).ok();
                set_variable(name, *value);
                (name.to_string(), previous)
            })
            .collect();
        Self {
            previous_values,
            _lock: lock,
        }
    }
}

impl Drop for TestEnvironment {
    fn drop(&mut self) {
        for (name, previous) in self.previous_values.iter().rev() {
            set_variable(name, previous.as_deref());
        }
    }
}

fn set_variable(name: &str, value: Option<&str>) {
    match value {
        Some(value) => unsafe { std::env::set_var(name, value) },
        None => unsafe { std::env::remove_var(name) },
    }
}

pub struct ConfigFile {
    path: PathBuf,
}

impl ConfigFile {
    pub fn write(content: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "qvl_us110_{}_{}.toml",
            std::process::id(),
            FILE_COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::write(&path, content).expect("ecriture du fichier de configuration temporaire");
        Self { path }
    }

    pub fn path(&self) -> &str {
        self.path.to_str().expect("chemin temporaire en UTF-8")
    }

    pub fn load(&self) -> Result<Settings, ConfigError> {
        load_config(self.path())
    }
}

impl Drop for ConfigFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

pub fn load_settings(
    content: &str,
    overrides: &[(&str, Option<&str>)],
) -> Result<Settings, ConfigError> {
    let _environment = TestEnvironment::with(overrides);
    ConfigFile::write(content).load()
}

pub async fn state_from_toml(content: &str, db: &Database) -> AppState {
    let settings = load_settings(content, &[]).expect("configuration valide");
    let mailer = build_password_reset_mailer(&settings.config).expect("mailer constructible");
    let state = AppState::new(settings, db.clone(), mailer, password_checker());
    state.users.ensure_indexes().await.unwrap();
    state.roles.ensure_indexes().await.unwrap();
    state.reset_tokens.ensure_indexes().await.unwrap();
    state
}

pub async fn closed_local_port() -> u16 {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

pub fn port_number(port: NonZeroU16) -> u16 {
    port.get()
}

pub async fn all_documents_except(db: &Database, excluded: &[&str]) -> Vec<(String, Document)> {
    let mut documents = Vec::new();
    for name in db.list_collection_names().await.unwrap() {
        if excluded.contains(&name.as_str()) {
            continue;
        }
        let mut cursor = db
            .collection::<Document>(&name)
            .find(Document::new())
            .await
            .unwrap();
        while cursor.advance().await.unwrap() {
            documents.push((name.clone(), cursor.deserialize_current().unwrap()));
        }
    }
    documents
}
