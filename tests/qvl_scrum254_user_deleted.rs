mod common;

use auth::testing::router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::*;
use std::collections::HashMap;

async fn admin_token(state: &auth::testing::AppState, email: &str) -> String {
    let admin = seed_admin(state, email).await;
    state.jwt.issue(&admin).unwrap()
}

async fn delete_user(state: &auth::testing::AppState, id: &str, token: &str) -> StatusCode {
    use tower::ServiceExt;
    let response = router(state.clone())
        .oneshot(
            Request::delete(format!("/users/{id}"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    response.status()
}

#[tokio::test]
async fn la_suppression_dun_utilisateur_renvoie_no_content() {
    let db = test_db().await;
    let state = test_state(&db).await;
    let admin = admin_token(&state, "root@test.fr").await;
    let user = seed_user(&state, "asupprimer@test.fr", HashMap::new()).await;
    let target = user.id.unwrap().to_hex();

    let status = delete_user(&state, &target, &admin).await;

    assert_eq!(status, StatusCode::NO_CONTENT);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn lutilisateur_supprime_disparait_du_referentiel() {
    let db = test_db().await;
    let state = test_state(&db).await;
    let admin = admin_token(&state, "root@test.fr").await;
    let user = seed_user(&state, "asupprimer@test.fr", HashMap::new()).await;
    let target = user.id.unwrap().to_hex();

    delete_user(&state, &target, &admin).await;

    let toujours_present = state
        .users
        .find_by_email("asupprimer@test.fr")
        .await
        .unwrap();

    assert!(toujours_present.is_none());

    db.drop().await.unwrap();
}

#[tokio::test]
async fn supprimer_deux_fois_renvoie_404() {
    let db = test_db().await;
    let state = test_state(&db).await;
    let admin = admin_token(&state, "root@test.fr").await;
    let user = seed_user(&state, "asupprimer@test.fr", HashMap::new()).await;
    let target = user.id.unwrap().to_hex();

    assert_eq!(
        delete_user(&state, &target, &admin).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        delete_user(&state, &target, &admin).await,
        StatusCode::NOT_FOUND
    );

    db.drop().await.unwrap();
}

#[tokio::test]
async fn supprimer_une_cible_inconnue_renvoie_404() {
    let db = test_db().await;
    let state = test_state(&db).await;
    let admin = admin_token(&state, "root@test.fr").await;

    let status = delete_user(&state, "aaaaaaaaaaaaaaaaaaaaaaaa", &admin).await;

    assert_eq!(status, StatusCode::NOT_FOUND);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn supprimer_avec_un_id_malforme_renvoie_404() {
    let db = test_db().await;
    let state = test_state(&db).await;
    let admin = admin_token(&state, "root@test.fr").await;

    let status = delete_user(&state, "pas-un-id", &admin).await;

    assert_eq!(status, StatusCode::NOT_FOUND);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn un_non_admin_ne_peut_pas_declencher_la_suppression() {
    let db = test_db().await;
    let state = test_state(&db).await;
    let user = seed_user(&state, "simple@test.fr", HashMap::new()).await;
    let token = state.jwt.issue(&user).unwrap();
    let target = user.id.unwrap().to_hex();

    let status = delete_user(&state, &target, &token).await;

    assert_eq!(status, StatusCode::FORBIDDEN);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn une_suppression_anonyme_est_refusee() {
    use tower::ServiceExt;
    let db = test_db().await;
    let state = test_state(&db).await;
    let user = seed_user(&state, "cible@test.fr", HashMap::new()).await;
    let target = user.id.unwrap().to_hex();

    let response = router(state.clone())
        .oneshot(
            Request::delete(format!("/users/{target}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    db.drop().await.unwrap();
}
