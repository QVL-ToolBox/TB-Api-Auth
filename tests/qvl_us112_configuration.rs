mod common;

use auth::testing::{AppState, ConfigError, Settings, load_config, router};
use auth::{RunError, run};
use axum::http::StatusCode;
use common::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

const INTERNAL_SECRET: &str = "un-secret-interne-de-test-suffisamment-long!";
const UNREACHABLE_MONGO_URI: &str =
    "mongodb://localhost:1/qvl_us112?serverSelectionTimeoutMS=200&connectTimeoutMS=200";

const BASE_CONFIG: &str = r#"
[project]
name = "us112"
env_prefix = "US112"

[server]
port = 0

[token]
ttl_minutes = 15
cookie_prefix = "us112"
issuer = "us112-issuer"
audience = "us112-auth"

[[portals]]
name = "admin"
audience = "us112-admin"

[[portals]]
name = "drive"
audience = "us112-drive"
"#;

const RELAY_SECTION: &str = r#"
[relay]
host = "localhost"
port = 1883
client_id = "ch-api-authenticator"
topic = "custhome/events/users"
username = "relay"
password = "relay-password"
"#;

static ENVIRONMENT_LOCK: Mutex<()> = Mutex::new(());
static FILE_COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TestEnvironment {
    previous_values: Vec<(String, Option<String>)>,
    _lock: MutexGuard<'static, ()>,
}

impl TestEnvironment {
    fn with(overrides: &[(&str, Option<&str>)]) -> Self {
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

struct ConfigFile {
    path: PathBuf,
}

impl ConfigFile {
    fn write(content: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "qvl_us112_{}_{}.toml",
            std::process::id(),
            FILE_COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::write(&path, content).expect("ecriture du fichier de configuration temporaire");
        Self { path }
    }

    fn path(&self) -> &str {
        self.path.to_str().expect("chemin temporaire en UTF-8")
    }

    fn load(&self) -> Result<Settings, ConfigError> {
        load_config(self.path())
    }
}

impl Drop for ConfigFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn with_relay() -> String {
    format!("{BASE_CONFIG}{RELAY_SECTION}")
}

async fn resolve_status_with_loaded_settings(
    settings: Settings,
    headers: &[(&str, &str)],
) -> StatusCode {
    let db = test_db().await;
    let state = AppState::new(settings, db.clone(), None, password_checker());
    let response = post_json(
        router(state),
        "/internal/users/resolve",
        r#"{"ids": []}"#,
        headers,
    )
    .await;
    db.drop().await.unwrap();
    response.status
}

#[tokio::test]
async fn sans_variable_internal_api_secret_la_route_resolve_repond_404() {
    let settings = {
        let _environment = TestEnvironment::with(&[]);
        ConfigFile::write(BASE_CONFIG)
            .load()
            .expect("la config sans secret interne doit se charger")
    };

    assert!(settings.secrets.internal_api_secret.is_none());
    let status =
        resolve_status_with_loaded_settings(settings, &[("x-internal-secret", INTERNAL_SECRET)])
            .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn avec_variable_internal_api_secret_la_route_resolve_accepte_le_bon_secret() {
    let settings = {
        let _environment = TestEnvironment::with(&[("INTERNAL_API_SECRET", Some(INTERNAL_SECRET))]);
        ConfigFile::write(BASE_CONFIG)
            .load()
            .expect("la config avec secret interne doit se charger")
    };

    let status =
        resolve_status_with_loaded_settings(settings, &[("x-internal-secret", INTERNAL_SECRET)])
            .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn avec_variable_internal_api_secret_la_route_resolve_refuse_un_appel_sans_secret() {
    let settings = {
        let _environment = TestEnvironment::with(&[("INTERNAL_API_SECRET", Some(INTERNAL_SECRET))]);
        ConfigFile::write(BASE_CONFIG)
            .load()
            .expect("la config avec secret interne doit se charger")
    };

    let status = resolve_status_with_loaded_settings(settings, &[]).await;
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN,
        "refus attendu, obtenu {status}"
    );
}

#[test]
fn une_section_relay_residuelle_est_ignoree_sans_erreur() {
    let _environment = TestEnvironment::with(&[]);
    let file = ConfigFile::write(&with_relay());

    let settings = file
        .load()
        .expect("une section [relay] residuelle ne doit pas bloquer le chargement");

    assert_eq!(settings.config.token.issuer, "us112-issuer");
}

#[test]
fn une_section_relay_vide_est_ignoree_sans_erreur() {
    let _environment = TestEnvironment::with(&[]);
    let file = ConfigFile::write(&format!("{BASE_CONFIG}\n[relay]\n"));

    file.load()
        .expect("une section [relay] vide ne doit pas bloquer le chargement");
}

#[test]
fn une_surcharge_d_environnement_de_la_section_relay_est_ignoree_sans_erreur() {
    let _environment = TestEnvironment::with(&[
        ("US112__RELAY__HOST", Some("broker.invalide")),
        ("US112__RELAY__PORT", Some("pas-un-port")),
    ]);
    let file = ConfigFile::write(&with_relay());

    file.load()
        .expect("une surcharge US112__RELAY__* ne doit pas bloquer le chargement");
}

#[test]
fn le_fichier_config_example_ne_contient_plus_de_section_relay() {
    let example = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("config.example.toml"),
    )
    .unwrap();

    assert!(!example.contains("[relay]"));
    assert!(!example.to_lowercase().contains("mqtt"));
}

#[test]
fn run_avec_une_section_relay_residuelle_ne_echoue_pas_sur_la_configuration() {
    let _environment = TestEnvironment::with(&[]);
    let file = ConfigFile::write(&with_relay());

    let result = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(run(file.path(), PROJECT_VERSION));

    match result {
        Err(RunError::Config(error)) => {
            panic!("run refuse une config avec [relay] residuelle : {error}")
        }
        Ok(()) => panic!("run ne doit pas servir avec une MongoDB injoignable"),
        Err(_) => {}
    }
}
