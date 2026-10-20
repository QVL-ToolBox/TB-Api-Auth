mod common;
mod qvl_us108_support;

use axum::http::StatusCode;
use common::*;
use mongodb::Database;
use mongodb::bson::oid::ObjectId;
use qvl_us108_support::*;
use std::collections::HashMap;

const MARTIN: &str = "martin@test.fr";

struct Context {
    db: Database,
    state: auth::testing::AppState,
    martin: ObjectId,
}

async fn martin_logged_in() -> (Context, String) {
    let db = test_db().await;
    let state = test_state(&db).await;
    let martin = seed_user(&state, MARTIN, HashMap::new()).await.id.unwrap();
    set_status_in_db(&db, martin, "active").await;
    let (_, refresh_token) = open_session(&state, MARTIN).await;
    (Context { db, state, martin }, refresh_token)
}

async fn martin_with_a_rotated_family() -> (Context, String) {
    let (ctx, first) = martin_logged_in().await;
    let rotated = refresh(&ctx.state, &first).await;
    assert_eq!(rotated.status, StatusCode::OK, "rotation de préparation");
    let current = refresh_token_from_cookies(&rotated.set_cookies);
    (ctx, current)
}

async fn refresh_of_inactive_account_is_refused(status_in_db: &str, expected_error: &str) {
    let (ctx, current) = martin_with_a_rotated_family().await;
    let family_before = family_of(&ctx.db, &current).await;
    assert_eq!(family_before.len(), 2);
    set_status_in_db(&ctx.db, ctx.martin, status_in_db).await;

    let response = refresh(&ctx.state, &current).await;

    assert_eq!(response.status, StatusCode::FORBIDDEN, "{status_in_db}");
    assert_eq!(response.body["error"], expected_error);
    assert!(response.body["access_token"].is_null());
    assert!(
        response.set_cookies.is_empty(),
        "{status_in_db} : aucun Set-Cookie attendu, reçu {:?}",
        response.set_cookies
    );
    let family_after = family_of(&ctx.db, &current).await;
    assert_eq!(family_after.len(), 2, "aucun nouveau token émis");
    assert!(all_revoked(&family_after), "famille : {family_after:?}");
    ctx.db.drop().await.unwrap();
}

async fn same_cookie_stays_unauthorized_after_refusal(status_in_db: &str) {
    let (ctx, current) = martin_with_a_rotated_family().await;
    set_status_in_db(&ctx.db, ctx.martin, status_in_db).await;
    assert_eq!(
        refresh(&ctx.state, &current).await.status,
        StatusCode::FORBIDDEN
    );

    let again = refresh(&ctx.state, &current).await;
    assert_eq!(again.status, StatusCode::UNAUTHORIZED, "{status_in_db}");
    assert!(again.body["access_token"].is_null());

    set_status_in_db(&ctx.db, ctx.martin, "active").await;
    let after_reactivation = refresh(&ctx.state, &current).await;
    assert_eq!(
        after_reactivation.status,
        StatusCode::UNAUTHORIZED,
        "{status_in_db} : la réactivation ne ressuscite pas le cookie"
    );
    assert!(after_reactivation.body["access_token"].is_null());
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn refresh_d_un_compte_desactive_renvoie_403_sans_set_cookie_et_revoque_la_famille() {
    refresh_of_inactive_account_is_refused("disabled", "account_disabled").await;
}

#[tokio::test]
async fn refresh_d_un_compte_en_attente_renvoie_403_sans_set_cookie_et_revoque_la_famille() {
    refresh_of_inactive_account_is_refused("pending_validation", "account_pending").await;
}

#[tokio::test]
async fn apres_un_refus_pour_compte_desactive_le_meme_cookie_renvoie_401_meme_apres_reactivation() {
    same_cookie_stays_unauthorized_after_refusal("disabled").await;
}

#[tokio::test]
async fn apres_un_refus_pour_compte_en_attente_le_meme_cookie_renvoie_401_meme_apres_reactivation()
{
    same_cookie_stays_unauthorized_after_refusal("pending_validation").await;
}

#[tokio::test]
async fn l_ancien_token_de_la_famille_est_aussi_refuse_apres_reactivation() {
    let (ctx, first) = martin_logged_in().await;
    let rotated = refresh(&ctx.state, &first).await;
    let current = refresh_token_from_cookies(&rotated.set_cookies);
    set_status_in_db(&ctx.db, ctx.martin, "disabled").await;
    assert_eq!(
        refresh(&ctx.state, &current).await.status,
        StatusCode::FORBIDDEN
    );
    set_status_in_db(&ctx.db, ctx.martin, "active").await;

    assert_eq!(
        refresh(&ctx.state, &first).await.status,
        StatusCode::UNAUTHORIZED
    );
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn refresh_d_un_compte_actif_renvoie_200_avec_rotation() {
    let (ctx, first) = martin_logged_in().await;

    let response = refresh(&ctx.state, &first).await;

    assert_eq!(response.status, StatusCode::OK);
    assert!(response.body["access_token"].is_string());
    assert!(
        response
            .set_cookies
            .iter()
            .any(|c| c.starts_with(&format!("{ACCESS_COOKIE}=")))
    );
    let rotated = refresh_token_from_cookies(&response.set_cookies);
    assert_ne!(rotated, first);
    assert_eq!(refresh(&ctx.state, &rotated).await.status, StatusCode::OK);
    ctx.db.drop().await.unwrap();
}
