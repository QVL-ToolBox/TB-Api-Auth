mod common;
mod us110;

use auth::testing::{AppState, ConfigError, router};
use auth::{RunError, run};
use axum::http::StatusCode;
use common::{
    CapturedEmail, Outbox, RESET_EMAIL_SUBJECT, RESET_URL, post_json, seed_user, spawn_smtp_server,
    test_db, test_state_with_outbox,
};
use mongodb::Database;
use std::collections::HashMap;
use std::time::Duration;
use us110::{
    ConfigFile, TestEnvironment, config_with_mail, load_settings, port_number, state_from_toml,
};

const SMTP_PORT: u16 = 1025;
const USER_EMAIL: &str = "lea@produit.test";
const PRODUCT_NAME: &str = "Produit Test";
const PRODUCT_NAME_LITERAL: &str = "\"Produit Test\"";
const TTL_MINUTES: &str = "15";
const TOKEN_LENGTH: usize = 64;

fn toml_string(value: &str) -> String {
    serde_json::to_string(value).unwrap()
}

fn subject_line(subject: &str) -> String {
    format!("subject = {}\n", toml_string(subject))
}

fn body_line(body: &str) -> String {
    format!("body = {}\n", toml_string(body))
}

fn config_with_overrides(port: u16, product_name_literal: &str, overrides: &str) -> String {
    format!(
        "{}{overrides}",
        config_with_mail(port, product_name_literal)
    )
}

fn expect_config_error(overrides: &str) -> ConfigError {
    let content = config_with_overrides(SMTP_PORT, PRODUCT_NAME_LITERAL, overrides);
    match load_settings(&content, &[]) {
        Ok(_) => panic!("la configuration aurait du etre refusee : {overrides:?}"),
        Err(error) => error,
    }
}

fn run_result(overrides: &str) -> Result<(), RunError> {
    let file = ConfigFile::write(&config_with_overrides(
        SMTP_PORT,
        PRODUCT_NAME_LITERAL,
        overrides,
    ));
    let _environment = TestEnvironment::with(&[]);
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(run(file.path(), common::PROJECT_VERSION))
}

async fn wait_for_email(outbox: &Outbox) -> CapturedEmail {
    for _ in 0..150 {
        if let Some(email) = outbox.lock().unwrap().first().cloned() {
            return email;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("aucun mail capture par le faux SMTP apres 3 s");
}

fn link_prefix() -> String {
    format!("{RESET_URL}?token=")
}

fn token_in(text: &str) -> String {
    let token: String = text
        .split(&link_prefix())
        .nth(1)
        .unwrap_or_else(|| panic!("lien {}<token> absent de : {text}", link_prefix()))
        .chars()
        .take_while(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
        .collect();
    assert_eq!(token.len(), TOKEN_LENGTH, "token du lien dans : {text}");
    token
}

async fn request_reset(state: &AppState) {
    let response = post_json(
        router(state.clone()),
        "/password/forgot",
        &format!(r#"{{"email": "{USER_EMAIL}"}}"#),
        &[],
    )
    .await;
    assert_eq!(response.status, StatusCode::ACCEPTED);
}

async fn reset_email_for(state: &AppState, outbox: &Outbox) -> CapturedEmail {
    seed_user(state, USER_EMAIL, HashMap::new()).await;
    request_reset(state).await;
    wait_for_email(outbox).await
}

async fn reset_email_with(product_name_literal: &str, overrides: &str) -> CapturedEmail {
    let db = test_db().await;
    let (smtp_port, outbox) = spawn_smtp_server().await;
    let content = config_with_overrides(port_number(smtp_port), product_name_literal, overrides);
    let state = state_from_toml(&content, &db).await;
    let email = reset_email_for(&state, &outbox).await;
    drop_database(db).await;
    email
}

async fn drop_database(db: Database) {
    db.drop().await.unwrap();
}

fn assert_default_body(body: &str) {
    token_in(body);
    assert!(
        !body.contains("{url}")
            && !body.contains("{product_name}")
            && !body.contains("{ttl_minutes}"),
        "placeholder non remplace dans le corps par defaut : {body}"
    );
}

#[tokio::test]
async fn sans_subject_ni_body_le_mail_garde_le_sujet_de_la_0_7_0() {
    let db = test_db().await;
    let (state, outbox) = test_state_with_outbox(&db).await;

    let email = reset_email_for(&state, &outbox).await;

    assert_eq!(email.subject, RESET_EMAIL_SUBJECT);
    assert_default_body(&email.body);
    drop_database(db).await;
}

#[tokio::test]
async fn sans_subject_ni_body_en_toml_le_sujet_par_defaut_utilise_le_product_name() {
    let email = reset_email_with(PRODUCT_NAME_LITERAL, "").await;

    assert_eq!(
        email.subject,
        format!("Réinitialisation de votre mot de passe {PRODUCT_NAME}")
    );
    assert_default_body(&email.body);
}

#[tokio::test]
async fn avec_subject_et_body_le_mail_utilise_les_textes_surcharges() {
    let overrides = format!(
        "{}{}",
        subject_line("Reset your password"),
        body_line("Hello,\n\nOpen this link:\n{url}\n")
    );

    let email = reset_email_with(PRODUCT_NAME_LITERAL, &overrides).await;

    let token = token_in(&email.body);
    assert_eq!(email.subject, "Reset your password");
    assert_eq!(
        email.body.trim_end(),
        format!("Hello,\n\nOpen this link:\n{RESET_URL}?token={token}")
    );
}

#[tokio::test]
async fn avec_seulement_subject_le_corps_reste_celui_par_defaut() {
    let email = reset_email_with(PRODUCT_NAME_LITERAL, &subject_line("Sujet surcharge")).await;

    assert_eq!(email.subject, "Sujet surcharge");
    assert_default_body(&email.body);
}

#[tokio::test]
async fn avec_seulement_body_le_sujet_reste_celui_par_defaut() {
    let email = reset_email_with(PRODUCT_NAME_LITERAL, &body_line("Lien : {url}")).await;

    let token = token_in(&email.body);
    assert_eq!(
        email.subject,
        format!("Réinitialisation de votre mot de passe {PRODUCT_NAME}")
    );
    assert_eq!(
        email.body.trim_end(),
        format!("Lien : {RESET_URL}?token={token}")
    );
}

#[tokio::test]
async fn les_trois_placeholders_sont_remplaces_dans_le_corps() {
    let overrides = body_line("A={product_name}|B={url}|C={ttl_minutes}");

    let email = reset_email_with(PRODUCT_NAME_LITERAL, &overrides).await;

    let token = token_in(&email.body);
    assert_eq!(
        email.body.trim_end(),
        format!("A={PRODUCT_NAME}|B={RESET_URL}?token={token}|C={TTL_MINUTES}")
    );
}

#[tokio::test]
async fn les_trois_placeholders_sont_remplaces_dans_le_sujet() {
    let overrides = format!(
        "{}{}",
        subject_line("A={product_name} B={url} C={ttl_minutes}"),
        body_line("{url}")
    );

    let email = reset_email_with(PRODUCT_NAME_LITERAL, &overrides).await;

    let token = token_in(&email.subject);
    assert_eq!(
        email.subject,
        format!("A={PRODUCT_NAME} B={RESET_URL}?token={token} C={TTL_MINUTES}")
    );
    assert_eq!(token_in(&email.body), token);
}

#[tokio::test]
async fn un_placeholder_repete_est_remplace_a_chaque_occurrence() {
    let overrides = body_line("{product_name} {url} {product_name} {ttl_minutes} {ttl_minutes}");

    let email = reset_email_with(PRODUCT_NAME_LITERAL, &overrides).await;

    let token = token_in(&email.body);
    assert_eq!(
        email.body.trim_end(),
        format!(
            "{PRODUCT_NAME} {RESET_URL}?token={token} {PRODUCT_NAME} {TTL_MINUTES} {TTL_MINUTES}"
        )
    );
}

#[tokio::test]
async fn un_product_name_contenant_url_n_est_pas_reinterprete() {
    let overrides = format!(
        "{}{}",
        subject_line("Compte {product_name}"),
        body_line("{product_name} -> {url}")
    );

    let email = reset_email_with("\"Piege {url} {ttl_minutes}\"", &overrides).await;

    let token = token_in(&email.body);
    assert_eq!(email.subject, "Compte Piege {url} {ttl_minutes}");
    assert_eq!(
        email.body.trim_end(),
        format!("Piege {{url}} {{ttl_minutes}} -> {RESET_URL}?token={token}")
    );
    assert_eq!(email.body.matches(&link_prefix()).count(), 1);
}

#[tokio::test]
async fn un_placeholder_inconnu_reste_tel_quel() {
    let overrides = format!(
        "{}{}",
        subject_line("Bonjour {inconnu} {product_name}"),
        body_line("{inconnu} {url}")
    );

    let email = reset_email_with(PRODUCT_NAME_LITERAL, &overrides).await;

    let token = token_in(&email.body);
    assert_eq!(email.subject, format!("Bonjour {{inconnu}} {PRODUCT_NAME}"));
    assert_eq!(
        email.body.trim_end(),
        format!("{{inconnu}} {RESET_URL}?token={token}")
    );
}

#[test]
fn subject_et_body_valides_passent_la_validation() {
    let overrides = format!(
        "{}{}",
        subject_line("Votre mot de passe {product_name}"),
        body_line("Bonjour,\n\nOuvrez {url}\n(valable {ttl_minutes} minutes)\n")
    );
    let content = config_with_overrides(SMTP_PORT, PRODUCT_NAME_LITERAL, &overrides);

    let settings = load_settings(&content, &[]).expect("subject et body valides");

    let password_reset = settings.config.password_reset.expect("[password_reset]");
    assert_eq!(
        password_reset.subject.as_deref(),
        Some("Votre mot de passe {product_name}")
    );
    assert_eq!(
        password_reset.body.as_deref(),
        Some("Bonjour,\n\nOuvrez {url}\n(valable {ttl_minutes} minutes)\n")
    );
}

#[test]
fn config_example_avec_subject_et_body_decommentes_se_valide() {
    let example =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.toml"))
            .expect("config.example.toml lisible");
    let uncommented = example
        .replace("# subject = ", "subject = ")
        .replace("# body = ", "body = ");
    assert_ne!(
        uncommented, example,
        "subject et body documentes dans l'exemple"
    );

    let settings = load_settings(&uncommented, &[]).expect("exemple decommente valide");

    let password_reset = settings.config.password_reset.expect("[password_reset]");
    assert!(password_reset.subject.is_some());
    assert!(password_reset.body.is_some());
}

#[test]
fn body_sans_url_est_refuse_en_missing_placeholder() {
    let error = expect_config_error(&body_line(
        "Lien valable {ttl_minutes} minutes pour {product_name}",
    ));

    assert!(
        matches!(error, ConfigError::MissingPlaceholder { .. }),
        "{error:?}"
    );
}

#[test]
fn body_avec_un_placeholder_url_mal_ecrit_est_refuse_en_missing_placeholder() {
    let error = expect_config_error(&body_line("Lien : {url"));

    assert!(
        matches!(error, ConfigError::MissingPlaceholder { .. }),
        "{error:?}"
    );
}

#[test]
fn body_sans_url_fait_echouer_le_demarrage() {
    let result = run_result(&body_line("Aucun lien ici"));

    assert!(
        matches!(
            result,
            Err(RunError::Config(ConfigError::MissingPlaceholder { .. }))
        ),
        "{result:?}"
    );
}

#[test]
fn body_vide_est_refuse() {
    expect_config_error(&body_line(""));
}

#[test]
fn subject_vide_est_refuse() {
    expect_config_error(&format!("{}{}", subject_line(""), body_line("{url}")));
}

#[test]
fn subject_vide_fait_echouer_le_demarrage() {
    let result = run_result(&subject_line(""));

    assert!(matches!(result, Err(RunError::Config(_))), "{result:?}");
}

#[test]
fn subject_avec_un_caractere_de_controle_est_refuse() {
    for subject in [
        "Reset\u{7} {product_name}",
        "Reset\n{product_name}",
        "Reset\r\nBcc: pirate@exemple.test",
        "Reset\t{product_name}",
        "Reset\u{0} {product_name}",
    ] {
        let content =
            config_with_overrides(SMTP_PORT, PRODUCT_NAME_LITERAL, &subject_line(subject));
        assert!(
            load_settings(&content, &[]).is_err(),
            "subject {subject:?} accepte"
        );
    }
}

#[test]
fn subject_avec_un_caractere_de_controle_fait_echouer_le_demarrage() {
    let result = run_result(&subject_line("Reset\r\nBcc: pirate@exemple.test"));

    assert!(matches!(result, Err(RunError::Config(_))), "{result:?}");
}
