use auth::{AdminSeedError, ConfigError, DatabaseError, RunError, run};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const INTERNAL_PATHS: [&str; 16] = [
    "auth::testing",
    "auth::config",
    "auth::domain",
    "auth::handlers",
    "auth::middleware",
    "auth::repository",
    "auth::routes",
    "auth::services",
    "auth::state",
    "auth::startup",
    "auth::validation",
    "auth::Config",
    "auth::Settings",
    "auth::AppState",
    "auth::router",
    "auth::JwtService",
];

const CONSUMER_MATCHING_WITH_WILDCARD: &str = r#"use auth::{AdminSeedError, ConfigError, DatabaseError, RunError};

fn describe_run(error: &RunError) -> &'static str {
    match error {
        RunError::Config { .. } => "configuration",
        _ => "autre",
    }
}

fn describe_config(error: &ConfigError) -> &'static str {
    match error {
        ConfigError::FileNotFound { .. } => "fichier",
        _ => "autre",
    }
}

fn describe_admin_seed(error: &AdminSeedError) -> &'static str {
    match error {
        AdminSeedError::MissingUserId { .. } => "identifiant",
        _ => "autre",
    }
}

fn describe_database(error: &DatabaseError) -> &'static str {
    match error {
        DatabaseError::MissingDatabaseName { .. } => "base",
        _ => "autre",
    }
}

fn main() {
    let _ = (describe_run, describe_config, describe_admin_seed, describe_database);
}
"#;

const EXHAUSTIVE_MATCHES_WITHOUT_WILDCARD: [(&str, &str); 4] = [
    (
        "RunError",
        "RunError::Config { .. } | RunError::Mail { .. } | RunError::Database { .. } | RunError::Indexes { .. } | RunError::PortalRoles { .. } | RunError::PortalRoleNameTaken { .. } | RunError::AdminSeed { .. } | RunError::Bind { .. } | RunError::Serve { .. }",
    ),
    (
        "ConfigError",
        "ConfigError::FileNotFound { .. } | ConfigError::File { .. } | ConfigError::InvalidEnvPrefix { .. } | ConfigError::EmptyValue { .. } | ConfigError::MissingSecret { .. } | ConfigError::WeakJwtSecret { .. } | ConfigError::WeakInternalApiSecret { .. } | ConfigError::WeakAdminPassword { .. } | ConfigError::InvalidValue { .. } | ConfigError::InvalidCookiePrefix { .. } | ConfigError::InvalidPortalName { .. } | ConfigError::DuplicatePortal { .. } | ConfigError::DuplicateAudience { .. } | ConfigError::PaddedAudience { .. } | ConfigError::MissingAdminPortal { .. } | ConfigError::OpenAdminPortal { .. } | ConfigError::PrivilegedDefaultRole { .. } | ConfigError::IncompleteMailSetup { .. } | ConfigError::SecretInFile { .. }",
    ),
    (
        "AdminSeedError",
        "AdminSeedError::Repository { .. } | AdminSeedError::Database { .. } | AdminSeedError::PasswordHash { .. } | AdminSeedError::MissingUserId { .. }",
    ),
    (
        "DatabaseError",
        "DatabaseError::MissingDatabaseName { .. } | DatabaseError::Mongo { .. }",
    ),
];

struct ConsumerCrate {
    root: PathBuf,
    target_dir: PathBuf,
}

impl ConsumerCrate {
    fn create(name: &str) -> Self {
        let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("qvl_us112_api_publique");
        let root = workspace.join(name);
        std::fs::create_dir_all(root.join("src")).unwrap();
        let auth_path = env!("CARGO_MANIFEST_DIR").replace('\\', "/");
        std::fs::write(
            root.join("Cargo.toml"),
            format!(
                "[package]\nname = \"{name}\"\nversion = \"0.0.0\"\nedition = \"2024\"\npublish = false\n\n[dependencies]\nauth = {{ path = \"{auth_path}\" }}\n\n[workspace]\n"
            ),
        )
        .unwrap();
        std::fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.lock"),
            root.join("Cargo.lock"),
        )
        .unwrap();
        Self {
            root,
            target_dir: workspace.join("target"),
        }
    }

    fn check(&self, main_rs: &str) -> Output {
        std::fs::write(self.root.join("src").join("main.rs"), main_rs).unwrap();
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
        Command::new(cargo)
            .args(["check", "--offline", "--quiet"])
            .env("CARGO_TARGET_DIR", &self.target_dir)
            .current_dir(&self.root)
            .output()
            .expect("execution de cargo check")
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn les_cinq_symboles_publics_sont_accessibles_depuis_la_racine() {
    let _ = run;
    let _: Option<RunError> = None;
    let _: Option<AdminSeedError> = None;
    let _: Option<ConfigError> = None;
    let _: Option<DatabaseError> = None;
}

#[test]
fn un_consommateur_sans_feature_testing_n_accede_qu_a_l_api_publique() {
    let consumer = ConsumerCrate::create("consommateur_api_publique");

    let public_usage = consumer.check(
        "use auth::{AdminSeedError, ConfigError, DatabaseError, RunError, run};\n\nfn main() {\n    let _ = run;\n    let _: Option<(RunError, AdminSeedError, ConfigError, DatabaseError)> = None;\n}\n",
    );
    assert!(
        public_usage.status.success(),
        "l'API publique doit compiler sans feature : {}",
        stderr(&public_usage)
    );

    let exposed: Vec<&str> = INTERNAL_PATHS
        .iter()
        .copied()
        .filter(|path| {
            consumer
                .check(&format!(
                    "#[allow(unused_imports)]\nuse {path};\n\nfn main() {{}}\n"
                ))
                .status
                .success()
        })
        .collect();
    assert!(
        exposed.is_empty(),
        "chemins internes accessibles sans feature testing : {exposed:?}"
    );
}

#[test]
fn un_consommateur_peut_filtrer_les_erreurs_publiques_avec_une_branche_generique() {
    let consumer = ConsumerCrate::create("consommateur_branche_generique");

    let output = consumer.check(CONSUMER_MATCHING_WITH_WILDCARD);

    assert!(
        output.status.success(),
        "un match avec branche generique doit compiler : {}",
        stderr(&output)
    );
}

#[test]
fn les_erreurs_publiques_sont_non_exhaustives_pour_un_consommateur() {
    let consumer = ConsumerCrate::create("consommateur_non_exhaustif");

    let exhaustive_accepted: Vec<&str> = EXHAUSTIVE_MATCHES_WITHOUT_WILDCARD
        .iter()
        .filter(|(error_type, variants)| {
            let output = consumer.check(&format!(
                "use auth::{error_type};

fn classify(error: &{error_type}) -> u8 {{
    match error {{
        {variants} => 0,
    }}
}}

fn main() {{
    let _ = classify;
}}
"
            ));
            output.status.success() || !stderr(&output).contains("E0004")
        })
        .map(|(error_type, _)| *error_type)
        .collect();

    assert!(
        exhaustive_accepted.is_empty(),
        "types acceptant un match exhaustif sans branche generique : {exhaustive_accepted:?}"
    );
}
