mod us107_support;

use auth::testing::load_config;
use auth::{RunError, run};
use us107_support::{ConfigFile, ConfigSpec, Environment};

const ISSUER_LINE: &str = "issuer = \"us107-issuer\"";

fn startup_with(issuer_line: &str, extra_env: &[(&str, &str)]) -> Result<(), RunError> {
    let toml = ConfigSpec::custhome().to_toml();
    assert!(toml.contains(ISSUER_LINE));
    let _environment = Environment::with(us107_support::UNREACHABLE_MONGO_URI, extra_env);
    let path = std::env::temp_dir().join(format!(
        "qvl_us109_{}_{}.toml",
        std::process::id(),
        mongodb::bson::oid::ObjectId::new()
    ));
    std::fs::write(&path, toml.replace(ISSUER_LINE, issuer_line)).unwrap();
    let result = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(run(path.to_str().unwrap(), "0.0.0-us109"));
    let _ = std::fs::remove_file(&path);
    result
}

fn assert_refused_by_configuration(result: Result<(), RunError>) -> String {
    match result {
        Err(RunError::Config(error)) => error.to_string(),
        Err(other) => panic!("demarrage non refuse par la configuration : {other}"),
        Ok(()) => panic!("demarrage accepte a tort"),
    }
}

#[test]
fn demarrage_refuse_si_token_issuer_est_vide() {
    let message = assert_refused_by_configuration(startup_with("issuer = \"\"", &[]));

    assert!(message.contains("issuer"), "message : {message}");
}

#[test]
fn demarrage_refuse_si_token_issuer_est_absent() {
    assert_refused_by_configuration(startup_with("", &[]));
}

#[test]
fn une_surcharge_jwt_issuer_vide_ne_produit_jamais_un_issuer_vide() {
    let _environment =
        Environment::with(us107_support::UNREACHABLE_MONGO_URI, &[("JWT_ISSUER", "")]);
    let file = ConfigFile::write(&ConfigSpec::custhome());

    if let Ok(settings) = load_config(file.path()) {
        assert!(
            !settings.config.token.issuer.trim().is_empty(),
            "issuer effectif vide"
        );
    }
}

#[test]
fn demarrage_refuse_si_token_issuer_ne_contient_que_des_espaces() {
    assert_refused_by_configuration(startup_with("issuer = \"   \"", &[]));
}

#[test]
fn demarrage_avec_un_token_issuer_renseigne_passe_la_configuration() {
    let result = startup_with(ISSUER_LINE, &[]);

    assert!(
        !matches!(result, Err(RunError::Config(_))),
        "configuration valide refusee"
    );
}
