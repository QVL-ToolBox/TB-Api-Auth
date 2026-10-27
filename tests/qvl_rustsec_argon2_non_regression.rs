mod common;

use auth::testing::{AppState, User, hash_secure_token, router};
use axum::http::StatusCode;
use common::*;
use std::time::Duration;

const EMAIL: &str = "martin@test.fr";
const MOT_DE_PASSE_ASCII: &str = "Ancien-Mot-De-Passe-Fige1";
const HASH_ARGON2_0_5_ASCII: &str = "$argon2id$v=19$m=19456,t=2,p=1$qYvpNMKKoAc47SqNFiH7PA$0tPjacIVXj2fZxLKJjXGWT6C8T3yjjyMnKQauGOIfpA";
const MOT_DE_PASSE_ACCENTUE: &str = "Mot-De-Passe-Été-Ça-Français1";
const MOT_DE_PASSE_ACCENTUE_SANS_ACCENTS: &str = "Mot-De-Passe-Ete-Ca-Francais1";
const HASH_ARGON2_0_5_ACCENTUE: &str = "$argon2id$v=19$m=19456,t=2,p=1$EYm4lo3YGtozRqMCt+BZgQ$oehEyynnFg1l4OIfxJz5MLk+RE4YbYwnrHOie46BZ3Y";
const JETON_RESET_EN_CLAIR: &str =
    "3f9c1a7e5b2d4f6081a3c5e7f9b1d3e5a7c9e1f3b5d7f9a1c3e5b7d9f1a3c5e7";
const EMPREINTE_SHA256_JETON_RESET: &str =
    "38e83d67141c0d4a3c30069721c0bf014edba351a620f507b8e7cc6d9fb1e592";
const JETON_RESET_ALTERE: &str = "3f9c1a7e5b2d4f6081a3c5e7f9b1d3e5a7c9e1f3b5d7f9a1c3e5b7d9f1a3c5e8";
const NOUVEAU_MOT_DE_PASSE: &str = "Example-New-Strong-1";
const DUREE_VIE_JETON_RESET: Duration = Duration::from_secs(RESET_TTL_MINUTES * 60);

async fn inserer_compte_avec_hash_fige(state: &AppState, hash_phc: &str) -> User {
    let mut user = User::new(EMAIL, hash_phc.to_string(), Vec::new());
    let id = state.users.insert(&user).await.unwrap();
    user.id = Some(id);
    user
}

async fn connexion(state: &AppState, mot_de_passe: &str) -> TestResponse {
    let corps = serde_json::json!({ "email": EMAIL, "password": mot_de_passe }).to_string();
    post_json(router(state.clone()), "/login", &corps, &[]).await
}

async fn reinitialisation(state: &AppState, jeton: &str) -> TestResponse {
    let corps = serde_json::json!({ "token": jeton, "new_password": NOUVEAU_MOT_DE_PASSE });
    post_json(
        router(state.clone()),
        "/password/reset",
        &corps.to_string(),
        &[],
    )
    .await
}

async fn stocker_empreinte_reset_figee(state: &AppState, user: &User) {
    state
        .reset_tokens
        .replace_for_user(
            user.id.unwrap(),
            EMPREINTE_SHA256_JETON_RESET,
            DUREE_VIE_JETON_RESET,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn hash_argon2_0_5_ascii_bon_mot_de_passe_connecte() {
    let db = test_db().await;
    let state = test_state(&db).await;
    inserer_compte_avec_hash_fige(&state, HASH_ARGON2_0_5_ASCII).await;

    let response = connexion(&state, MOT_DE_PASSE_ASCII).await;

    assert_eq!(response.status, StatusCode::OK);
    assert!(response.body["access_token"].as_str().is_some());

    db.drop().await.unwrap();
}

#[tokio::test]
async fn hash_argon2_0_5_ascii_mauvais_mot_de_passe_refuse() {
    let db = test_db().await;
    let state = test_state(&db).await;
    inserer_compte_avec_hash_fige(&state, HASH_ARGON2_0_5_ASCII).await;

    let response = connexion(&state, "Ancien-Mot-De-Passe-Fige2").await;

    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert!(response.body["access_token"].is_null());

    db.drop().await.unwrap();
}

#[tokio::test]
async fn hash_argon2_0_5_accentue_bon_mot_de_passe_connecte() {
    let db = test_db().await;
    let state = test_state(&db).await;
    inserer_compte_avec_hash_fige(&state, HASH_ARGON2_0_5_ACCENTUE).await;

    let response = connexion(&state, MOT_DE_PASSE_ACCENTUE).await;

    assert_eq!(response.status, StatusCode::OK);
    assert!(response.body["access_token"].as_str().is_some());

    db.drop().await.unwrap();
}

#[tokio::test]
async fn hash_argon2_0_5_accentue_mot_de_passe_sans_accents_refuse() {
    let db = test_db().await;
    let state = test_state(&db).await;
    inserer_compte_avec_hash_fige(&state, HASH_ARGON2_0_5_ACCENTUE).await;

    let response = connexion(&state, MOT_DE_PASSE_ACCENTUE_SANS_ACCENTS).await;

    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert!(response.body["access_token"].is_null());

    db.drop().await.unwrap();
}

#[test]
fn empreinte_jeton_reset_egale_au_sha256_hexadecimal_fige() {
    assert_eq!(
        hash_secure_token(JETON_RESET_EN_CLAIR),
        EMPREINTE_SHA256_JETON_RESET
    );
}

#[tokio::test]
async fn jeton_reset_dont_l_empreinte_est_deja_en_base_reinitialise_le_mot_de_passe() {
    let db = test_db().await;
    let (state, _) = test_state_with_outbox(&db).await;
    let user = inserer_compte_avec_hash_fige(&state, HASH_ARGON2_0_5_ASCII).await;
    stocker_empreinte_reset_figee(&state, &user).await;

    let reset = reinitialisation(&state, JETON_RESET_EN_CLAIR).await;

    assert_eq!(reset.status, StatusCode::OK);
    assert_eq!(
        connexion(&state, NOUVEAU_MOT_DE_PASSE).await.status,
        StatusCode::OK
    );
    assert_eq!(
        connexion(&state, MOT_DE_PASSE_ASCII).await.status,
        StatusCode::UNAUTHORIZED
    );

    db.drop().await.unwrap();
}

#[tokio::test]
async fn jeton_reset_altere_face_a_l_empreinte_en_base_refuse() {
    let db = test_db().await;
    let (state, _) = test_state_with_outbox(&db).await;
    let user = inserer_compte_avec_hash_fige(&state, HASH_ARGON2_0_5_ASCII).await;
    stocker_empreinte_reset_figee(&state, &user).await;

    let reset = reinitialisation(&state, JETON_RESET_ALTERE).await;

    assert_eq!(reset.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        connexion(&state, MOT_DE_PASSE_ASCII).await.status,
        StatusCode::OK
    );

    db.drop().await.unwrap();
}
