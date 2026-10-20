mod common;

use auth::testing::{AppState, Environment, Secrets, Settings, router};
use axum::http::StatusCode;
use common::*;
use mongodb::Database;
use std::collections::HashMap;

const INTERNAL_SECRET: &str = "un-secret-interne-de-test-suffisamment-long!";
const WRONG_SECRET: &str = "un-autre-secret-interne-tout-aussi-long!!!!!";
const RESOLVE_PATH: &str = "/internal/users/resolve";
const SECRET_HEADER: &str = "x-internal-secret";

fn state_with_internal_secret(db: &Database, internal_api_secret: Option<&str>) -> AppState {
    let config = test_config(Environment::Dev, false, Vec::new());
    let secrets = Secrets {
        internal_api_secret: internal_api_secret.map(str::to_string),
        ..test_secrets()
    };
    AppState::new(
        Settings {
            config,
            secrets,
            rate_limit: test_rate_limit(),
            version: PROJECT_VERSION.to_string(),
        },
        db.clone(),
        None,
        password_checker(),
    )
}

async fn resolve(state: &AppState, body: &str, headers: &[(&str, &str)]) -> TestResponse {
    post_json(router(state.clone()), RESOLVE_PATH, body, headers).await
}

fn assert_refused(status: StatusCode) {
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN,
        "refus attendu (401 ou 403), obtenu {status}"
    );
}

#[tokio::test]
async fn sans_secret_interne_configure_la_route_repond_404_sans_en_tete() {
    let db = test_db().await;
    let state = state_with_internal_secret(&db, None);

    let response = resolve(&state, r#"{"ids": []}"#, &[]).await;

    assert_eq!(response.status, StatusCode::NOT_FOUND);
    db.drop().await.unwrap();
}

#[tokio::test]
async fn sans_secret_interne_configure_la_route_repond_404_meme_avec_un_en_tete_secret() {
    let db = test_db().await;
    let state = state_with_internal_secret(&db, None);

    let response = resolve(
        &state,
        r#"{"ids": []}"#,
        &[(SECRET_HEADER, INTERNAL_SECRET)],
    )
    .await;

    assert_eq!(response.status, StatusCode::NOT_FOUND);
    db.drop().await.unwrap();
}

#[tokio::test]
async fn sans_secret_interne_configure_un_utilisateur_existant_n_est_pas_resolu() {
    let db = test_db().await;
    let state = state_with_internal_secret(&db, None);
    let user = seed_user(&state, "us112-absent@test.fr", HashMap::new()).await;
    let id = user.id.unwrap().to_hex();

    let response = resolve(
        &state,
        &format!(r#"{{"ids": ["{id}"]}}"#),
        &[(SECRET_HEADER, INTERNAL_SECRET)],
    )
    .await;

    assert_eq!(response.status, StatusCode::NOT_FOUND);
    assert!(response.body.get(0).is_none());
    db.drop().await.unwrap();
}

#[tokio::test]
async fn sans_secret_interne_configure_les_autres_routes_restent_servies() {
    let db = test_db().await;
    let state = state_with_internal_secret(&db, None);

    let response = get(router(state), "/health", &[]).await;

    assert_eq!(response.status, StatusCode::OK);
    db.drop().await.unwrap();
}

#[tokio::test]
async fn avec_secret_interne_configure_le_bon_secret_resout_l_utilisateur() {
    let db = test_db().await;
    let state = state_with_internal_secret(&db, Some(INTERNAL_SECRET));
    let user = seed_user(&state, "us112-ok@test.fr", HashMap::new()).await;
    let id = user.id.unwrap().to_hex();

    let response = resolve(
        &state,
        &format!(r#"{{"ids": ["{id}"]}}"#),
        &[(SECRET_HEADER, INTERNAL_SECRET)],
    )
    .await;

    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body[0]["email"], "us112-ok@test.fr");
    db.drop().await.unwrap();
}

#[tokio::test]
async fn avec_secret_interne_configure_un_mauvais_secret_est_refuse() {
    let db = test_db().await;
    let state = state_with_internal_secret(&db, Some(INTERNAL_SECRET));

    let response = resolve(&state, r#"{"ids": []}"#, &[(SECRET_HEADER, WRONG_SECRET)]).await;

    assert_refused(response.status);
    db.drop().await.unwrap();
}

#[tokio::test]
async fn avec_secret_interne_configure_l_absence_d_en_tete_est_refusee() {
    let db = test_db().await;
    let state = state_with_internal_secret(&db, Some(INTERNAL_SECRET));

    let response = resolve(&state, r#"{"ids": []}"#, &[]).await;

    assert_refused(response.status);
    db.drop().await.unwrap();
}

#[tokio::test]
async fn avec_secret_interne_configure_un_en_tete_vide_est_refuse() {
    let db = test_db().await;
    let state = state_with_internal_secret(&db, Some(INTERNAL_SECRET));

    let response = resolve(&state, r#"{"ids": []}"#, &[(SECRET_HEADER, "")]).await;

    assert_refused(response.status);
    db.drop().await.unwrap();
}

#[tokio::test]
async fn avec_secret_interne_configure_un_prefixe_du_bon_secret_est_refuse() {
    let db = test_db().await;
    let state = state_with_internal_secret(&db, Some(INTERNAL_SECRET));
    let prefix = &INTERNAL_SECRET[..INTERNAL_SECRET.len() - 1];

    let response = resolve(&state, r#"{"ids": []}"#, &[(SECRET_HEADER, prefix)]).await;

    assert_refused(response.status);
    db.drop().await.unwrap();
}

#[tokio::test]
async fn avec_secret_interne_configure_un_utilisateur_refuse_ne_fuit_pas_dans_la_reponse() {
    let db = test_db().await;
    let state = state_with_internal_secret(&db, Some(INTERNAL_SECRET));
    let user = seed_user(&state, "us112-fuite@test.fr", HashMap::new()).await;
    let id = user.id.unwrap().to_hex();

    let response = resolve(
        &state,
        &format!(r#"{{"ids": ["{id}"]}}"#),
        &[(SECRET_HEADER, WRONG_SECRET)],
    )
    .await;

    assert_refused(response.status);
    assert!(!response.body.to_string().contains("us112-fuite@test.fr"));
    db.drop().await.unwrap();
}
