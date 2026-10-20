mod common;

use auth::testing::{ConfigError, Settings, load_config};
use auth::{RunError, run};
use common::{JWT_SECRET, PROJECT_VERSION};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

const UNREACHABLE_MONGO_URI: &str =
    "mongodb://localhost:1/qvl_us108?serverSelectionTimeoutMS=200&connectTimeoutMS=200";

static ENVIRONMENT_LOCK: Mutex<()> = Mutex::new(());
static FILE_COUNTER: AtomicUsize = AtomicUsize::new(0);

struct Environment {
    previous_values: Vec<(&'static str, Option<String>)>,
    _lock: MutexGuard<'static, ()>,
}

impl Environment {
    fn isolated() -> Self {
        let lock = ENVIRONMENT_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let variables: [(&'static str, Option<&str>); 7] = [
            ("JWT_SECRET", Some(JWT_SECRET)),
            ("MONGO_URI", Some(UNREACHABLE_MONGO_URI)),
            ("INTERNAL_API_SECRET", None),
            ("ADMIN_EMAIL", None),
            ("ADMIN_PASSWORD", None),
            ("PORT", None),
            ("MISSIVE_URL", None),
        ];
        let previous_values = variables
            .iter()
            .map(|(name, value)| {
                let previous = std::env::var(name).ok();
                set_variable(name, *value);
                (*name, previous)
            })
            .collect();
        Self {
            previous_values,
            _lock: lock,
        }
    }
}

impl Drop for Environment {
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
    fn with_portals(portals: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "qvl_us108_validate_{}_{}.toml",
            std::process::id(),
            FILE_COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        let content = format!(
            r#"
[project]
name = "us108v"
env_prefix = "US108V"

[server]
port = 0

[token]
ttl_minutes = 15
cookie_prefix = "us108v"
issuer = "us108v-issuer"
audience = "us108v-auth"

{portals}
"#
        );
        std::fs::write(&path, content).unwrap();
        Self { path }
    }

    fn path(&self) -> &str {
        self.path.to_str().unwrap()
    }

    fn load(&self) -> Result<Settings, ConfigError> {
        load_config(self.path())
    }

    fn run(&self) -> Result<(), RunError> {
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(run(self.path(), PROJECT_VERSION))
    }
}

impl Drop for ConfigFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

const OPEN_ADMIN: &str = r#"
[[portals]]
name = "admin"
audience = "us108v-admin"
open = true

[[portals]]
name = "home"
audience = "us108v-home"
open = true
"#;

const OPEN_HOME_WITHOUT_EXPLICIT_FLAGS_ELSEWHERE: &str = r#"
[[portals]]
name = "admin"
audience = "us108v-admin"

[[portals]]
name = "home"
audience = "us108v-home"
open = true

[[portals]]
name = "drive"
audience = "us108v-drive"
"#;

fn open_flags(settings: &Settings) -> Vec<(String, bool)> {
    settings
        .config
        .portals
        .iter()
        .map(|portal| (portal.name.to_string(), portal.open))
        .collect()
}

#[test]
fn la_configuration_est_refusee_quand_admin_est_open() {
    let _environment = Environment::isolated();
    let file = ConfigFile::with_portals(OPEN_ADMIN);

    let result = file.load();

    assert!(
        matches!(result, Err(ConfigError::OpenAdminPortal)),
        "OpenAdminPortal attendu, reçu {:?}",
        result.err().map(|error| error.to_string())
    );
}

#[test]
fn le_demarrage_est_refuse_quand_admin_est_open() {
    let _environment = Environment::isolated();
    let file = ConfigFile::with_portals(OPEN_ADMIN);

    match file.run() {
        Err(RunError::Config(ConfigError::OpenAdminPortal)) => {}
        Err(other) => panic!("OpenAdminPortal attendu, reçu {other}"),
        Ok(()) => panic!("run ne doit pas démarrer"),
    }
}

#[test]
fn le_demarrage_est_refuse_quand_admin_est_open_meme_seul() {
    let _environment = Environment::isolated();
    let file = ConfigFile::with_portals(
        r#"
[[portals]]
name = "admin"
audience = "us108v-admin"
open = true
"#,
    );

    assert!(matches!(file.load(), Err(ConfigError::OpenAdminPortal)));
}

#[test]
fn admin_explicitement_ferme_passe_la_validation() {
    let _environment = Environment::isolated();
    let file = ConfigFile::with_portals(
        r#"
[[portals]]
name = "admin"
audience = "us108v-admin"
open = false
"#,
    );

    assert!(file.load().is_ok());
}

#[test]
fn un_attribut_open_absent_vaut_false() {
    let _environment = Environment::isolated();
    let file = ConfigFile::with_portals(OPEN_HOME_WITHOUT_EXPLICIT_FLAGS_ELSEWHERE);

    let settings = file.load().unwrap_or_else(|error| panic!("{error}"));

    assert_eq!(
        open_flags(&settings),
        vec![
            ("admin".to_string(), false),
            ("home".to_string(), true),
            ("drive".to_string(), false),
        ]
    );
}

#[test]
fn le_demarrage_n_est_pas_refuse_par_la_configuration_avec_home_open() {
    let _environment = Environment::isolated();
    let file = ConfigFile::with_portals(OPEN_HOME_WITHOUT_EXPLICIT_FLAGS_ELSEWHERE);

    match file.run() {
        Err(RunError::Config(error)) => panic!("configuration refusée : {error}"),
        Ok(()) => panic!("run ne doit pas servir avec une MongoDB injoignable"),
        Err(_) => {}
    }
}

#[test]
fn config_example_declare_home_open_et_les_autres_portails_fermes() {
    let _environment = Environment::isolated();
    let example = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("config.example.toml");

    let settings = load_config(example.to_str().unwrap()).unwrap_or_else(|error| panic!("{error}"));

    for (name, open) in open_flags(&settings) {
        assert_eq!(open, name == "home", "portail {name}");
    }
    assert!(open_flags(&settings).iter().any(|(name, _)| name == "home"));
}
