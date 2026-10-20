mod common;
mod us110;

use auth::testing::{AppState, hash_secure_token, router};
use axum::http::StatusCode;
use common::{
    CapturedEmail, Outbox, RESET_URL, TestResponse, post_json, seed_user, spawn_smtp_server,
    test_db,
};
use std::collections::HashMap;
use std::time::Duration;
use us110::{BASE_CONFIG, all_documents_except, config_with_mail, port_number, state_from_toml};

const KNOWN_EMAIL: &str = "martin@maloe.test";
const UNKNOWN_EMAIL: &str = "fantome@maloe.test";
const USER_COLLECTIONS: [&str; 2] = ["users", "roles"];

async fn forgot(state: &AppState, email: &str) -> TestResponse {
    post_json(
        router(state.clone()),
        "/password/forgot",
        &format!(r#"{{"email": "{email}"}}"#),
        &[],
    )
    .await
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

fn token_from_link(body: &str) -> String {
    let link_prefix = format!("{RESET_URL}?token=");
    body.split(&link_prefix)
        .nth(1)
        .unwrap_or_else(|| panic!("lien {link_prefix}<token> absent du corps : {body}"))
        .split(|character: char| character.is_whitespace() || character == '"' || character == '<')
        .next()
        .unwrap()
        .to_string()
}

async fn state_with_fake_smtp(product_name_literal: &str) -> (mongodb::Database, AppState, Outbox) {
    let db = test_db().await;
    let (smtp_port, outbox) = spawn_smtp_server().await;
    let state = state_from_toml(
        &config_with_mail(port_number(smtp_port), product_name_literal),
        &db,
    )
    .await;
    (db, state, outbox)
}

#[tokio::test]
async fn sans_section_mail_forgot_repond_202_pour_un_compte_existant_sans_creer_de_jeton() {
    let db = test_db().await;
    let state = state_from_toml(BASE_CONFIG, &db).await;
    let user = seed_user(&state, KNOWN_EMAIL, HashMap::new()).await;

    let response = forgot(&state, KNOWN_EMAIL).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    assert_eq!(response.status, StatusCode::ACCEPTED);
    assert_eq!(
        state
            .reset_tokens
            .count_for_user(user.id.unwrap())
            .await
            .unwrap(),
        0
    );
    assert!(
        all_documents_except(&db, &USER_COLLECTIONS)
            .await
            .is_empty(),
        "aucun document de reinitialisation ne doit etre cree sans [mail]"
    );
    db.drop().await.unwrap();
}

#[tokio::test]
async fn sans_section_mail_forgot_repond_202_pour_un_compte_inconnu() {
    let db = test_db().await;
    let state = state_from_toml(BASE_CONFIG, &db).await;

    let response = forgot(&state, UNKNOWN_EMAIL).await;

    assert_eq!(response.status, StatusCode::ACCEPTED);
    assert!(
        all_documents_except(&db, &USER_COLLECTIONS)
            .await
            .is_empty()
    );
    db.drop().await.unwrap();
}

#[tokio::test]
async fn sans_section_mail_la_reponse_est_identique_pour_un_compte_existant_ou_inconnu() {
    let db = test_db().await;
    let state = state_from_toml(BASE_CONFIG, &db).await;
    seed_user(&state, KNOWN_EMAIL, HashMap::new()).await;

    let known = forgot(&state, KNOWN_EMAIL).await;
    let unknown = forgot(&state, UNKNOWN_EMAIL).await;

    assert_eq!(known.status, unknown.status);
    assert_eq!(known.body, unknown.body);
    db.drop().await.unwrap();
}

#[tokio::test]
async fn sans_section_mail_la_reponse_est_la_meme_qu_avec_mail() {
    let db_without_mail = test_db().await;
    let without_mail = state_from_toml(BASE_CONFIG, &db_without_mail).await;
    let (db_with_mail, with_mail, _) = state_with_fake_smtp("\"Maloë\"").await;

    let response_without_mail = forgot(&without_mail, UNKNOWN_EMAIL).await;
    let response_with_mail = forgot(&with_mail, UNKNOWN_EMAIL).await;

    assert_eq!(response_without_mail.status, response_with_mail.status);
    assert_eq!(response_without_mail.body, response_with_mail.body);
    db_without_mail.drop().await.unwrap();
    db_with_mail.drop().await.unwrap();
}

#[tokio::test]
async fn le_sujet_du_mail_contient_le_product_name_maloe_avec_son_accent() {
    let (db, state, outbox) = state_with_fake_smtp("\"Maloë\"").await;
    seed_user(&state, KNOWN_EMAIL, HashMap::new()).await;

    assert_eq!(
        forgot(&state, KNOWN_EMAIL).await.status,
        StatusCode::ACCEPTED
    );
    let email = wait_for_email(&outbox).await;

    assert!(
        email.subject.contains("Maloë"),
        "sujet recu : {}",
        email.subject
    );
    db.drop().await.unwrap();
}

#[tokio::test]
async fn le_sujet_suit_le_product_name_configure() {
    let (db, state, outbox) = state_with_fake_smtp("\"Budgy Pro\"").await;
    seed_user(&state, KNOWN_EMAIL, HashMap::new()).await;

    forgot(&state, KNOWN_EMAIL).await;
    let email = wait_for_email(&outbox).await;

    assert!(
        email.subject.contains("Budgy Pro"),
        "sujet recu : {}",
        email.subject
    );
    db.drop().await.unwrap();
}

#[tokio::test]
async fn le_mail_part_vers_le_faux_smtp_local_a_destination_du_compte() {
    let (db, state, outbox) = state_with_fake_smtp("\"Maloë\"").await;
    seed_user(&state, KNOWN_EMAIL, HashMap::new()).await;

    forgot(&state, "Martin@Maloe.TEST").await;
    let email = wait_for_email(&outbox).await;

    assert_eq!(email.to, KNOWN_EMAIL);
    db.drop().await.unwrap();
}

#[tokio::test]
async fn le_mail_contient_le_lien_avec_le_jeton_et_seul_son_hash_est_stocke() {
    let (db, state, outbox) = state_with_fake_smtp("\"Maloë\"").await;
    let user = seed_user(&state, KNOWN_EMAIL, HashMap::new()).await;

    forgot(&state, KNOWN_EMAIL).await;
    let token = token_from_link(&wait_for_email(&outbox).await.body);
    let stored = all_documents_except(&db, &USER_COLLECTIONS).await;
    let stored_text = format!("{stored:?}");

    assert!(!token.is_empty());
    assert_eq!(
        state
            .reset_tokens
            .count_for_user(user.id.unwrap())
            .await
            .unwrap(),
        1
    );
    assert!(
        stored_text.contains(&hash_secure_token(&token)),
        "hash absent : {stored_text}"
    );
    assert!(
        !stored_text.contains(&token),
        "jeton en clair stocke : {stored_text}"
    );
    db.drop().await.unwrap();
}

#[tokio::test]
async fn avec_mail_un_compte_inconnu_ne_recoit_rien_et_ne_cree_rien() {
    let (db, state, outbox) = state_with_fake_smtp("\"Maloë\"").await;

    assert_eq!(
        forgot(&state, UNKNOWN_EMAIL).await.status,
        StatusCode::ACCEPTED
    );
    tokio::time::sleep(Duration::from_millis(300)).await;

    assert!(outbox.lock().unwrap().is_empty());
    assert!(
        all_documents_except(&db, &USER_COLLECTIONS)
            .await
            .is_empty()
    );
    db.drop().await.unwrap();
}
