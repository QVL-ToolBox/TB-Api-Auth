mod common;
mod us110;

use auth::testing::ConfigError;
use auth::{RunError, run};
use us110::{
    BASE_CONFIG, ConfigFile, MAIL_PASSWORD_VARIABLE, TestEnvironment, config_with_mail,
    load_settings, mail_section, password_reset_section,
};

const SMTP_PORT: u16 = 1025;
const SMTP_PASSWORD: &str = "mot-de-passe-smtp-ultra-secret";
const SMTP_USER_LINE: &str = "user = \"no-reply@maloe.test\"\n";

fn mail_with_user() -> String {
    format!("{}{SMTP_USER_LINE}", mail_section(SMTP_PORT))
}

fn config_with_product_name(product_name_literal: &str) -> String {
    config_with_mail(SMTP_PORT, product_name_literal)
}

fn expect_error(content: &str) -> ConfigError {
    match load_settings(content, &[]) {
        Ok(_) => panic!("la configuration aurait du etre refusee"),
        Err(error) => error,
    }
}

#[test]
fn sans_mail_ni_password_reset_la_configuration_est_acceptee_sans_mail() {
    let settings = load_settings(BASE_CONFIG, &[]).expect("configuration sans [mail] valide");

    assert!(settings.config.mail.is_none());
    assert!(settings.config.password_reset.is_none());
}

#[test]
fn mail_sans_password_reset_est_refuse_en_configuration_incomplete() {
    let error = expect_error(&format!("{BASE_CONFIG}{}", mail_section(SMTP_PORT)));

    assert!(
        matches!(error, ConfigError::IncompleteMailSetup { .. }),
        "{error:?}"
    );
}

#[test]
fn password_reset_sans_mail_est_refuse_en_configuration_incomplete() {
    let error = expect_error(&format!(
        "{BASE_CONFIG}{}",
        password_reset_section("\"Maloë\"")
    ));

    assert!(
        matches!(error, ConfigError::IncompleteMailSetup { .. }),
        "{error:?}"
    );
}

#[test]
fn un_mot_de_passe_smtp_dans_le_fichier_est_refuse_en_secret_dans_le_fichier() {
    let content = format!(
        "{BASE_CONFIG}{}password = \"{SMTP_PASSWORD}\"\n{}",
        mail_with_user(),
        password_reset_section("\"Maloë\"")
    );

    let error = expect_error(&content);

    assert!(
        matches!(error, ConfigError::SecretInFile { .. }),
        "{error:?}"
    );
}

#[test]
fn le_refus_du_mot_de_passe_dans_le_fichier_cite_la_variable_d_environnement() {
    let content = format!(
        "{BASE_CONFIG}{}password = \"{SMTP_PASSWORD}\"\n{}",
        mail_with_user(),
        password_reset_section("\"Maloë\"")
    );

    let message = expect_error(&content).to_string();

    assert!(
        message.contains(MAIL_PASSWORD_VARIABLE),
        "message : {message}"
    );
}

#[test]
fn le_mot_de_passe_smtp_passe_par_la_variable_d_environnement_est_accepte() {
    let content = format!(
        "{BASE_CONFIG}{}{}",
        mail_with_user(),
        password_reset_section("\"Maloë\"")
    );

    let settings = load_settings(&content, &[(MAIL_PASSWORD_VARIABLE, Some(SMTP_PASSWORD))])
        .expect("mot de passe par variable d'environnement accepte");

    let mail = settings.config.mail.expect("section [mail] chargee");
    assert_eq!(mail.password.as_deref(), Some(SMTP_PASSWORD));
}

#[test]
fn product_name_maloe_avec_accent_est_accepte() {
    let settings =
        load_settings(&config_with_product_name("\"Maloë\""), &[]).expect("Maloë accepte");

    assert_eq!(
        settings.config.password_reset.unwrap().product_name,
        "Maloë"
    );
}

#[test]
fn product_name_vide_est_refuse() {
    expect_error(&config_with_product_name("\"\""));
}

#[test]
fn product_name_compose_d_espaces_est_refuse() {
    expect_error(&config_with_product_name("\"   \""));
}

#[test]
fn product_name_avec_retour_a_la_ligne_est_refuse() {
    expect_error(&config_with_product_name("\"Malo\\në\""));
}

#[test]
fn product_name_avec_retour_chariot_est_refuse() {
    expect_error(&config_with_product_name("\"Maloë\\r\""));
}

#[test]
fn product_name_avec_caractere_de_controle_bell_est_refuse() {
    expect_error(&config_with_product_name("\"Malo\\u0007ë\""));
}

#[test]
fn product_name_avec_tabulation_est_refuse() {
    expect_error(&config_with_product_name("\"Malo\\të\""));
}

#[test]
fn product_name_absent_est_refuse() {
    let content = format!(
        "{BASE_CONFIG}{}\n[password_reset]\nurl = \"http://localhost:3200/reset-password\"\n",
        mail_section(SMTP_PORT)
    );

    expect_error(&content);
}

#[test]
fn une_ancienne_section_missive_est_ignoree() {
    let content = format!("{BASE_CONFIG}\n[missive]\nurl = \"http://localhost:8184\"\n");

    let settings = load_settings(&content, &[]).expect("[missive] ignoree");

    assert!(settings.config.mail.is_none());
}

#[test]
fn une_ancienne_section_missive_a_cote_de_mail_est_ignoree() {
    let content = format!(
        "{}\n[missive]\nurl = \"http://localhost:8184\"\n",
        config_with_product_name("\"Maloë\"")
    );

    load_settings(&content, &[]).expect("[missive] ignoree a cote de [mail]");
}

#[test]
fn une_section_mail_invalide_fait_echouer_run_en_erreur_mail() {
    let content = format!(
        "{BASE_CONFIG}\n[mail]\nhost = \"smtp.example.com\"\nport = 25\ntls = \"none\"\nfrom = \"Maloe <no-reply@maloe.test>\"\n{}",
        password_reset_section("\"Maloë\"")
    );
    let file = ConfigFile::write(&content);

    let result = {
        let _environment = TestEnvironment::with(&[]);
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(run(file.path(), common::PROJECT_VERSION))
    };

    assert!(matches!(result, Err(RunError::Mail { .. })), "{result:?}");
}
