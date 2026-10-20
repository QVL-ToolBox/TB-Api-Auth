use auth::testing::{Config, Environment};
use figment::Figment;
use figment::providers::{Format, Toml};

const SECTIONS_OBLIGATOIRES: &str = r#"
    [project]
    name = "test"
    env_prefix = "TEST"

    [server]
    port = 8081

    [[portals]]
    name = "admin"
    audience = "ch-portal-admin"
"#;

fn token_section(cookie_secure: Option<bool>) -> String {
    let cookie_secure = cookie_secure
        .map(|value| format!("cookie_secure = {value}"))
        .unwrap_or_default();
    format!(
        r#"
        [token]
        ttl_minutes = 15
        cookie_prefix = "ch"
        issuer = "ch-api-authenticator"
        audience = "ch-api-authenticator"
        {cookie_secure}
        "#
    )
}

fn charger(
    environment: Option<&str>,
    cookie_secure: Option<bool>,
) -> Result<Config, Box<figment::Error>> {
    let environment = environment
        .map(|value| format!("environment = \"{value}\""))
        .unwrap_or_default();
    let toml = format!(
        "{environment}\n{SECTIONS_OBLIGATOIRES}\n{}",
        token_section(cookie_secure)
    );
    Figment::new()
        .merge(Toml::string(&toml))
        .extract()
        .map_err(Box::new)
}

fn config_with(environment: Environment, cookie_secure: bool) -> Config {
    let environment = match environment {
        Environment::Dev => "dev",
        Environment::Prod => "prod",
    };
    charger(Some(environment), Some(cookie_secure)).expect("config valide")
}

#[test]
fn dev_avec_cookie_secure_false_donne_secure_effectif_false() {
    let config = config_with(Environment::Dev, false);
    assert!(!config.cookie_secure_effective());
}

#[test]
fn dev_avec_cookie_secure_true_donne_secure_effectif_true() {
    let config = config_with(Environment::Dev, true);
    assert!(config.cookie_secure_effective());
}

#[test]
fn prod_avec_cookie_secure_false_force_secure_effectif_true() {
    let config = config_with(Environment::Prod, false);
    assert!(config.cookie_secure_effective());
}

#[test]
fn prod_avec_cookie_secure_true_reste_secure_effectif_true() {
    let config = config_with(Environment::Prod, true);
    assert!(config.cookie_secure_effective());
}

#[test]
fn environnement_par_defaut_est_dev() {
    let config = charger(None, None).expect("config minimale valide");
    assert_eq!(config.environment, Environment::Dev);
    assert!(!config.cookie_secure_effective());
}

#[test]
fn environnement_invalide_fait_echouer_le_chargement() {
    let result = charger(Some("preprod"), None);
    assert!(result.is_err());
}
