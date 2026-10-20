#![allow(dead_code)]

use auth::{RunError, run};
use mongodb::Database;
use mongodb::bson::Bson;
use mongodb::bson::oid::ObjectId;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

pub const JWT_SECRET: &str = "un-secret-jwt-de-test-us107-suffisamment-long!!";
pub const ADMIN_EMAIL: &str = "admin@us107.fr";
pub const ADMIN_PASSWORD: &str = "Bon-Mot-De-Passe1";
pub const UNREACHABLE_MONGO_URI: &str =
    "mongodb://localhost:1/qvl_us107?serverSelectionTimeoutMS=200&connectTimeoutMS=200";
pub const CUSTHOME_PORTALS: [(&str, &str); 5] = [
    ("admin", "ch-portal-admin"),
    ("home", "ch-portal-home"),
    ("drive", "ch-api-drive"),
    ("budgy", "ch-api-budgy"),
    ("maloe", "ml-api-maloe"),
];

static ENVIRONMENT_LOCK: Mutex<()> = Mutex::new(());
static FILE_COUNTER: AtomicUsize = AtomicUsize::new(0);

const MANAGED_VARIABLES: [&str; 11] = [
    "JWT_SECRET",
    "MONGO_URI",
    "PORT",
    "ADMIN_EMAIL",
    "ADMIN_PASSWORD",
    "INTERNAL_API_SECRET",
    "JWT_ISSUER",
    "JWT_AUDIENCE_DRIVE",
    "JWT_AUDIENCE_BUDGY",
    "JWT_AUDIENCE_MALOE",
    "JWT_AUDIENCE",
];

pub struct Environment {
    previous: Vec<(String, Option<String>)>,
    _lock: MutexGuard<'static, ()>,
}

impl Environment {
    pub fn with(mongo_uri: &str, extra: &[(&str, &str)]) -> Self {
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
        for (name, value) in extra {
            set_variable(name, Some(value));
        }
        Self {
            previous,
            _lock: lock,
        }
    }

    pub fn unreachable_database() -> Self {
        Self::with(UNREACHABLE_MONGO_URI, &[])
    }
}

impl Drop for Environment {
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

#[derive(Clone)]
pub struct ConfigSpec {
    pub project_name: String,
    pub cookie_prefix: String,
    pub token_audience: String,
    pub portals: Vec<(String, String)>,
    pub default_roles: Vec<String>,
}

impl ConfigSpec {
    pub fn custhome() -> Self {
        Self {
            project_name: "us107-service".to_string(),
            cookie_prefix: "ch".to_string(),
            token_audience: "ch-api-authenticator".to_string(),
            portals: CUSTHOME_PORTALS
                .iter()
                .map(|(name, audience)| (name.to_string(), audience.to_string()))
                .collect(),
            default_roles: Vec::new(),
        }
    }

    pub fn with_portals(mut self, portals: &[(&str, &str)]) -> Self {
        self.portals = portals
            .iter()
            .map(|(name, audience)| (name.to_string(), audience.to_string()))
            .collect();
        self
    }

    pub fn with_portal(mut self, name: &str, audience: &str) -> Self {
        self.portals.push((name.to_string(), audience.to_string()));
        self
    }

    pub fn with_cookie_prefix(mut self, prefix: &str) -> Self {
        self.cookie_prefix = prefix.to_string();
        self
    }

    pub fn with_token_audience(mut self, audience: &str) -> Self {
        self.token_audience = audience.to_string();
        self
    }

    pub fn with_default_roles(mut self, roles: &[&str]) -> Self {
        self.default_roles = roles.iter().map(|role| role.to_string()).collect();
        self
    }

    pub fn to_toml(&self) -> String {
        let portals: String = self
            .portals
            .iter()
            .map(|(name, audience)| {
                format!("\n[[portals]]\nname = \"{name}\"\naudience = \"{audience}\"\n")
            })
            .collect();
        let default_roles = self
            .default_roles
            .iter()
            .map(|role| format!("\"{role}\""))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            r#"
[project]
name = "{name}"
env_prefix = "US107"

[server]
port = 0

[token]
ttl_minutes = 15
cookie_prefix = "{prefix}"
issuer = "us107-issuer"
audience = "{audience}"
{portals}
[registration]
default_roles = [{default_roles}]
"#,
            name = self.project_name,
            prefix = self.cookie_prefix,
            audience = self.token_audience,
        )
    }
}

pub struct ConfigFile {
    path: PathBuf,
}

impl ConfigFile {
    pub fn write(spec: &ConfigSpec) -> Self {
        let path = std::env::temp_dir().join(format!(
            "qvl_us107_{}_{}.toml",
            std::process::id(),
            FILE_COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::write(&path, spec.to_toml()).expect("ecriture de la configuration");
        Self { path }
    }

    pub fn path(&self) -> &str {
        self.path.to_str().expect("chemin UTF-8")
    }
}

impl Drop for ConfigFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

pub fn startup_result(spec: &ConfigSpec) -> Result<(), RunError> {
    let _environment = Environment::unreachable_database();
    let file = ConfigFile::write(spec);
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(run(file.path(), "0.0.0-us107"))
}

pub fn configuration_refusal_message(spec: &ConfigSpec) -> String {
    match startup_result(spec) {
        Err(RunError::Config(error)) => error.to_string(),
        Err(other) => panic!("demarrage non refuse par la configuration, erreur obtenue : {other}"),
        Ok(()) => panic!("demarrage accepte a tort"),
    }
}

pub async fn startup_outcome_on_database(
    spec: &ConfigSpec,
    database_name: &str,
) -> Option<Result<(), RunError>> {
    let port = free_port().to_string();
    let mongo_uri = format!("mongodb://localhost:27017/{database_name}");
    let _environment = Environment::with(&mongo_uri, &[("PORT", port.as_str())]);
    let file = ConfigFile::write(spec);
    tokio::time::timeout(Duration::from_secs(5), run(file.path(), "0.0.0-us107"))
        .await
        .ok()
}

pub fn assert_startup_refused_by_configuration(spec: &ConfigSpec) {
    match startup_result(spec) {
        Err(RunError::Config(_)) => {}
        Err(other) => panic!("demarrage non refuse par la configuration, erreur obtenue : {other}"),
        Ok(()) => panic!("demarrage accepte a tort"),
    }
}

pub fn assert_startup_passes_configuration(spec: &ConfigSpec) {
    if let Err(RunError::Config(error)) = startup_result(spec) {
        panic!("configuration valide refusee : {error}");
    }
}

pub fn unique_database_name() -> String {
    format!("auth_test_us107_{}", ObjectId::new())
}

pub async fn database(name: &str) -> Database {
    mongodb::Client::with_uri_str("mongodb://localhost:27017")
        .await
        .expect("MongoDB locale requise")
        .database(name)
}

pub struct RunningService {
    pub base_url: String,
    pub database: Database,
    _environment: Environment,
    _file: ConfigFile,
    task: tokio::task::JoinHandle<Result<(), RunError>>,
}

impl RunningService {
    pub async fn start(spec: &ConfigSpec, database_name: &str, version: &str) -> Self {
        Self::start_with(spec, database_name, version, &[]).await
    }

    pub async fn start_with(
        spec: &ConfigSpec,
        database_name: &str,
        version: &str,
        extra: &[(&str, &str)],
    ) -> Self {
        let port = free_port().to_string();
        let mongo_uri = format!("mongodb://localhost:27017/{database_name}");
        let mut variables = vec![
            ("PORT", port.as_str()),
            ("ADMIN_EMAIL", ADMIN_EMAIL),
            ("ADMIN_PASSWORD", ADMIN_PASSWORD),
        ];
        variables.extend_from_slice(extra);
        let environment = Environment::with(&mongo_uri, &variables);
        let file = ConfigFile::write(spec);
        let config_path = file.path().to_string();
        let version = version.to_string();
        let task = tokio::spawn(async move { run(&config_path, &version).await });
        let service = Self {
            base_url: format!("http://127.0.0.1:{port}"),
            database: database(database_name).await,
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
                "le service s'est arrete au demarrage"
            );
            if reqwest::get(format!("{}/ping", self.base_url))
                .await
                .is_ok()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("le service ne repond pas sur {}", self.base_url);
    }

    pub async fn admin_token(&self) -> String {
        let body: serde_json::Value = reqwest::Client::new()
            .post(format!("{}/login", self.base_url))
            .json(&serde_json::json!({ "email": ADMIN_EMAIL, "password": ADMIN_PASSWORD }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        body["access_token"]
            .as_str()
            .expect("access_token admin")
            .to_string()
    }

    pub async fn create_role(&self, token: &str, name: &str, portal: &str) -> reqwest::StatusCode {
        reqwest::Client::new()
            .post(format!("{}/roles", self.base_url))
            .bearer_auth(token)
            .json(&serde_json::json!({ "name": name, "portal": portal }))
            .send()
            .await
            .unwrap()
            .status()
    }

    pub async fn get_json(&self, path: &str, token: Option<&str>) -> (u16, serde_json::Value) {
        let mut request = reqwest::Client::new().get(format!("{}{path}", self.base_url));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        (
            status,
            response.json().await.unwrap_or(serde_json::Value::Null),
        )
    }

    pub async fn shutdown(self) {
        self.task.abort();
        let _ = self.task.await;
    }

    pub async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
        self.database.drop().await.unwrap();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

pub fn bson_shape(value: Bson) -> serde_json::Value {
    match value {
        Bson::ObjectId(_) => serde_json::json!("<objectid>"),
        Bson::DateTime(_) => serde_json::json!("<datetime>"),
        Bson::Document(document) => serde_json::Value::Object(
            document
                .into_iter()
                .map(|(key, value)| (key, bson_shape(value)))
                .collect(),
        ),
        Bson::Array(items) => serde_json::Value::Array(items.into_iter().map(bson_shape).collect()),
        Bson::String(text) => serde_json::json!({ "string": text }),
        Bson::Boolean(flag) => serde_json::json!({ "bool": flag }),
        Bson::Int32(number) => serde_json::json!({ "int32": number }),
        Bson::Int64(number) => serde_json::json!({ "int64": number }),
        Bson::Null => serde_json::json!("<null>"),
        other => serde_json::json!({ "other": other.to_string() }),
    }
}
