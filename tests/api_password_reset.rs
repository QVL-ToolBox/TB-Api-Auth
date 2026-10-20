mod common;

use auth::testing::{generate_secure_token, hash_secure_token, router};
use axum::http::StatusCode;
use common::*;
use std::collections::HashMap;
use std::time::Duration;

const EMAIL_POLL_INTERVAL: Duration = Duration::from_millis(20);
const EMAIL_POLL_ATTEMPTS: u32 = 250;

async fn wait_for_email(outbox: &common::Outbox) -> common::CapturedEmail {
    for _ in 0..EMAIL_POLL_ATTEMPTS {
        if let Some(email) = outbox.lock().unwrap().first().cloned() {
            return email;
        }
        tokio::time::sleep(EMAIL_POLL_INTERVAL).await;
    }
    panic!("aucun email capturé après 5 s");
}

fn reset_token_in(body: &str) -> String {
    body.split("token=")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("lien de réinitialisation attendu dans : {body}"))
        .to_string()
}

#[tokio::test]
async fn reponse_202_identique_email_connu_ou_inconnu() {
    let db = test_db().await;
    let (state, _) = test_state_with_outbox(&db).await;
    seed_user(&state, "martin@test.fr", HashMap::new()).await;

    let connu = post_json(
        router(state.clone()),
        "/password/forgot",
        r#"{"email": "martin@test.fr"}"#,
        &[],
    )
    .await;
    let inconnu = post_json(
        router(state),
        "/password/forgot",
        r#"{"email": "fantome@test.fr"}"#,
        &[],
    )
    .await;

    assert_eq!(connu.status, StatusCode::ACCEPTED);
    assert_eq!(inconnu.status, StatusCode::ACCEPTED);
    assert_eq!(connu.body, inconnu.body);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn email_envoye_avec_le_lien_et_token_hashe_en_base() {
    let db = test_db().await;
    let (state, outbox) = test_state_with_outbox(&db).await;
    let user = seed_user(&state, "martin@test.fr", HashMap::new()).await;

    let response = post_json(
        router(state.clone()),
        "/password/forgot",
        r#"{"email": "Martin@Test.FR"}"#,
        &[],
    )
    .await;
    assert_eq!(response.status, StatusCode::ACCEPTED);

    let email = wait_for_email(&outbox).await;
    assert_eq!(email.to, "martin@test.fr");
    assert_eq!(email.subject, common::RESET_EMAIL_SUBJECT);
    assert!(
        email.body.contains(&format!("{RESET_URL}?token=")),
        "lien attendu dans : {}",
        email.body
    );

    let token = reset_token_in(&email.body);
    assert_eq!(token.len(), 64);

    let stored = state
        .reset_tokens
        .consume(&hash_secure_token(&token))
        .await
        .unwrap()
        .expect("le hash du token du lien doit exister en base");
    assert_eq!(stored.user_id, user.id.unwrap());
    assert!(!stored.used, "le token capturé était encore vierge");

    assert!(
        state.reset_tokens.consume(&token).await.unwrap().is_none(),
        "le token en clair ne doit pas exister en base"
    );

    db.drop().await.unwrap();
}

#[tokio::test]
async fn nouvelle_demande_invalide_la_precedente() {
    let db = test_db().await;
    let (state, outbox) = test_state_with_outbox(&db).await;
    let user = seed_user(&state, "martin@test.fr", HashMap::new()).await;

    let ancien = forgot_and_capture_token(&state, &outbox, "martin@test.fr").await;
    let nouveau = forgot_and_capture_token(&state, &outbox, "martin@test.fr").await;
    assert_ne!(ancien, nouveau, "chaque demande émet un jeton distinct");

    assert_eq!(
        state
            .reset_tokens
            .count_for_user(user.id.unwrap())
            .await
            .unwrap(),
        1,
        "une nouvelle demande remplace la précédente"
    );
    assert!(
        state
            .reset_tokens
            .consume(&hash_secure_token(&ancien))
            .await
            .unwrap()
            .is_none(),
        "le jeton de l'ancienne demande doit être invalidé"
    );
    assert!(
        state
            .reset_tokens
            .consume(&hash_secure_token(&nouveau))
            .await
            .unwrap()
            .is_some(),
        "le jeton de la nouvelle demande doit rester valable"
    );

    db.drop().await.unwrap();
}

#[tokio::test]
async fn email_inconnu_n_envoie_rien() {
    let db = test_db().await;
    let (state, outbox) = test_state_with_outbox(&db).await;

    let response = post_json(
        router(state),
        "/password/forgot",
        r#"{"email": "fantome@test.fr"}"#,
        &[],
    )
    .await;
    assert_eq!(response.status, StatusCode::ACCEPTED);

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        outbox.lock().unwrap().is_empty(),
        "aucun email pour un compte inexistant"
    );

    db.drop().await.unwrap();
}

#[tokio::test]
async fn json_malforme_400() {
    let db = test_db().await;
    let (state, _) = test_state_with_outbox(&db).await;

    for path in ["/password/forgot", "/password/reset"] {
        let response = post_json(router(state.clone()), path, "pas du json", &[]).await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "route : {path}");
    }

    db.drop().await.unwrap();
}

async fn forgot_and_capture_token(
    state: &auth::testing::AppState,
    outbox: &common::Outbox,
    email: &str,
) -> String {
    outbox.lock().unwrap().clear();
    let response = post_json(
        router(state.clone()),
        "/password/forgot",
        &format!(r#"{{"email": "{email}"}}"#),
        &[],
    )
    .await;
    assert_eq!(response.status, StatusCode::ACCEPTED);
    reset_token_in(&wait_for_email(outbox).await.body)
}

#[tokio::test]
async fn parcours_complet_forgot_reset_login() {
    let db = test_db().await;
    let (state, outbox) = test_state_with_outbox(&db).await;
    seed_user(&state, "martin@test.fr", HashMap::new()).await;
    let token = forgot_and_capture_token(&state, &outbox, "martin@test.fr").await;

    let reset = post_json(
        router(state.clone()),
        "/password/reset",
        &format!(r#"{{"token": "{token}", "new_password": "Example-New-Strong-1"}}"#),
        &[],
    )
    .await;
    assert_eq!(reset.status, StatusCode::OK);

    login_token_with(&state, "martin@test.fr", "Example-New-Strong-1").await;
    let ancien = post_json(
        router(state.clone()),
        "/login",
        &format!(r#"{{"email": "martin@test.fr", "password": "{PASSWORD}"}}"#),
        &[],
    )
    .await;
    assert_eq!(ancien.status, StatusCode::UNAUTHORIZED);

    let stored = state
        .users
        .find_by_email("martin@test.fr")
        .await
        .unwrap()
        .unwrap();
    assert!(
        stored
            .password_hash
            .as_deref()
            .is_some_and(|hash| hash.starts_with("$argon2id$"))
    );

    db.drop().await.unwrap();
}

#[tokio::test]
async fn token_a_usage_strictement_unique() {
    let db = test_db().await;
    let (state, outbox) = test_state_with_outbox(&db).await;
    seed_user(&state, "martin@test.fr", HashMap::new()).await;
    let token = forgot_and_capture_token(&state, &outbox, "martin@test.fr").await;

    let body = format!(r#"{{"token": "{token}", "new_password": "Example-New-Strong-1"}}"#);
    let premier = post_json(router(state.clone()), "/password/reset", &body, &[]).await;
    assert_eq!(premier.status, StatusCode::OK);

    let rejeu = post_json(router(state), "/password/reset", &body, &[]).await;
    assert_eq!(rejeu.status, StatusCode::BAD_REQUEST);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn token_inconnu_ou_expire_400_generique() {
    let db = test_db().await;
    let (state, _) = test_state_with_outbox(&db).await;
    let user = seed_user(&state, "martin@test.fr", HashMap::new()).await;

    let inconnu = post_json(
        router(state.clone()),
        "/password/reset",
        r#"{"token": "0000000000000000000000000000000000000000000000000000000000000000", "new_password": "Example-New-Strong-1"}"#,
        &[],
    )
    .await;
    assert_eq!(inconnu.status, StatusCode::BAD_REQUEST);

    let token = generate_secure_token();
    state
        .reset_tokens
        .replace_for_user(user.id.unwrap(), &hash_secure_token(&token), Duration::ZERO)
        .await
        .unwrap();
    let expire = post_json(
        router(state.clone()),
        "/password/reset",
        &format!(r#"{{"token": "{token}", "new_password": "Example-New-Strong-1"}}"#),
        &[],
    )
    .await;
    assert_eq!(expire.status, StatusCode::BAD_REQUEST);

    assert_eq!(inconnu.body, expire.body);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn mot_de_passe_trop_court_ne_brule_pas_le_token() {
    let db = test_db().await;
    let (state, outbox) = test_state_with_outbox(&db).await;
    seed_user(&state, "martin@test.fr", HashMap::new()).await;
    let token = forgot_and_capture_token(&state, &outbox, "martin@test.fr").await;

    let court = post_json(
        router(state.clone()),
        "/password/reset",
        &format!(r#"{{"token": "{token}", "new_password": "court"}}"#),
        &[],
    )
    .await;
    assert_eq!(court.status, StatusCode::BAD_REQUEST);

    let retry = post_json(
        router(state),
        "/password/reset",
        &format!(r#"{{"token": "{token}", "new_password": "Example-New-Strong-1"}}"#),
        &[],
    )
    .await;
    assert_eq!(
        retry.status,
        StatusCode::OK,
        "le token ne doit pas être consommé par un essai invalide"
    );

    db.drop().await.unwrap();
}
