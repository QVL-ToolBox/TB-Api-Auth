mod common;
mod us110;

use auth::{RunError, run};
use common::PROJECT_VERSION;
use std::time::Duration;
use us110::{BASE_CONFIG, ConfigFile, TestEnvironment, load_settings};

const MAX: &str = "AUTH_RATE_LIMIT_FORGOT_IP_MAX";
const WINDOW: &str = "AUTH_RATE_LIMIT_FORGOT_IP_WINDOW_SECS";

fn startup(variable: &str, value: &str) -> Result<(), RunError> {
    let _environment = TestEnvironment::with(&[(variable, Some(value))]);
    let file = ConfigFile::write(BASE_CONFIG);
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(run(file.path(), PROJECT_VERSION))
}

#[test]
fn les_defauts_sont_20_demandes_sur_86400_secondes() {
    let settings = load_settings(BASE_CONFIG, &[(MAX, None), (WINDOW, None)]).unwrap();

    assert_eq!(settings.rate_limit.forgot_ip.max, 20);
    assert_eq!(
        settings.rate_limit.forgot_ip.window,
        Duration::from_secs(86_400)
    );
}

#[test]
fn les_variables_reglent_la_limite() {
    let settings = load_settings(BASE_CONFIG, &[(MAX, Some("7")), (WINDOW, Some("120"))]).unwrap();

    assert_eq!(settings.rate_limit.forgot_ip.max, 7);
    assert_eq!(
        settings.rate_limit.forgot_ip.window,
        Duration::from_secs(120)
    );
}

#[test]
fn une_valeur_invalide_refuse_le_demarrage() {
    let mut accepted = Vec::new();
    for variable in [MAX, WINDOW] {
        for value in ["abc", "-1", "1.5", "0"] {
            match startup(variable, value) {
                Err(RunError::Config(_)) => {}
                other => accepted.push(format!("{variable}={value:?} : {other:?}")),
            }
        }
    }

    assert!(accepted.is_empty(), "{accepted:#?}");
}
