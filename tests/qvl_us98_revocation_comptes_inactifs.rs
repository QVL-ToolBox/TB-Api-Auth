mod common;

use auth::testing::{AppState, router};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::*;
use mongodb::Database;
use mongodb::bson::doc;
use std::collections::HashMap;

const EMAIL: &str = "cible@test.fr";
const ADMIN_EMAIL: &str = "root@test.fr";
const MAUVAIS_MOT_DE_PASSE: &str = "Mauvais-Mot-De-Passe9";

struct Contexte {
    db: Database,
    state: AppState,
    cible_id: String,
}

async fn contexte() -> Contexte {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_admin(&state, ADMIN_EMAIL).await;
    let cible = seed_user(&state, EMAIL, HashMap::new()).await;
    let cible_id = cible.id.unwrap().to_hex();
    Contexte {
        db,
        state,
        cible_id,
    }
}

fn corps_login(mot_de_passe: &str) -> String {
    format!(r#"{{"email": "{EMAIL}", "password": "{mot_de_passe}"}}"#)
}

async fn login(state: &AppState, mot_de_passe: &str) -> TestResponse {
    post_json(
        router(state.clone()),
        "/login",
        &corps_login(mot_de_passe),
        &[],
    )
    .await
}

async fn ouvrir_session(state: &AppState) -> String {
    let response = login(state, PASSWORD).await;
    assert_eq!(response.status, StatusCode::OK, "login de préparation");
    refresh_token_from_cookies(&response.set_cookies)
}

async fn refresh(state: &AppState, refresh_token: &str) -> TestResponse {
    post_json(
        router(state.clone()),
        "/refresh",
        "",
        &[("Cookie", &format!("ch_refresh={refresh_token}"))],
    )
    .await
}

async fn famille_de_deux_tokens(state: &AppState) -> (String, String) {
    let premier = ouvrir_session(state).await;
    let rotation = refresh(state, &premier).await;
    assert_eq!(rotation.status, StatusCode::OK, "rotation de préparation");
    (premier, refresh_token_from_cookies(&rotation.set_cookies))
}

async fn forcer_statut_en_base(db: &Database, statut: &str) {
    db.collection::<mongodb::bson::Document>("users")
        .update_one(
            doc! { "email": EMAIL },
            doc! { "$set": { "status": statut } },
        )
        .await
        .unwrap();
}

async fn changer_statut_par_admin(ctx: &Contexte, statut: &str) -> StatusCode {
    use tower::ServiceExt;
    let admin = login_token(&ctx.state, ADMIN_EMAIL).await;
    router(ctx.state.clone())
        .oneshot(with_connect_info(
            Request::put(format!("/users/{}/status", ctx.cible_id))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {admin}"))
                .body(Body::from(format!(r#"{{"status": "{statut}"}}"#)))
                .unwrap(),
        ))
        .await
        .unwrap()
        .status()
}

async fn verifier_refresh_refuse_par_statut(statut: &str, erreur_attendue: &str) {
    let ctx = contexte().await;
    let (ancien, courant) = famille_de_deux_tokens(&ctx.state).await;
    forcer_statut_en_base(&ctx.db, statut).await;
    assert_eq!(
        login(&ctx.state, PASSWORD).await.body["error"],
        erreur_attendue,
        "le statut forcé en base est bien reconnu"
    );

    let refus = refresh(&ctx.state, &courant).await;

    assert_eq!(refus.status, StatusCode::FORBIDDEN);
    assert_eq!(refus.body["error"], erreur_attendue);
    assert_eq!(
        refresh(&ctx.state, &ancien).await.status,
        StatusCode::UNAUTHORIZED
    );

    forcer_statut_en_base(&ctx.db, "active").await;
    assert_eq!(
        refresh(&ctx.state, &courant).await.status,
        StatusCode::UNAUTHORIZED,
        "la famille doit rester révoquée même après réactivation"
    );

    ctx.db.drop().await.unwrap();
}

async fn verifier_revocation_par_admin(statut: &str) {
    let ctx = contexte().await;
    let session_a = ouvrir_session(&ctx.state).await;
    let (_, session_b) = famille_de_deux_tokens(&ctx.state).await;

    assert_eq!(changer_statut_par_admin(&ctx, statut).await, StatusCode::OK);

    forcer_statut_en_base(&ctx.db, "active").await;
    for token in [&session_a, &session_b] {
        assert_eq!(
            refresh(&ctx.state, token).await.status,
            StatusCode::UNAUTHORIZED,
            "refresh token révoqué au passage en {statut}"
        );
    }

    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn ac1_refresh_d_un_compte_desactive_renvoie_403_et_revoque_la_famille() {
    verifier_refresh_refuse_par_statut("disabled", "account_disabled").await;
}

#[tokio::test]
async fn ac1_refresh_d_un_compte_en_attente_renvoie_403_et_revoque_la_famille() {
    verifier_refresh_refuse_par_statut("pending_validation", "account_pending").await;
}

#[tokio::test]
async fn ac1_un_second_refresh_avec_le_meme_token_apres_refus_echoue() {
    let ctx = contexte().await;
    let (_, courant) = famille_de_deux_tokens(&ctx.state).await;
    forcer_statut_en_base(&ctx.db, "disabled").await;

    assert_eq!(
        refresh(&ctx.state, &courant).await.status,
        StatusCode::FORBIDDEN
    );
    let second = refresh(&ctx.state, &courant).await;

    assert_ne!(second.status, StatusCode::OK);
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn ac1_le_refus_ne_pose_pas_de_nouveau_refresh_token() {
    let ctx = contexte().await;
    let (_, courant) = famille_de_deux_tokens(&ctx.state).await;
    forcer_statut_en_base(&ctx.db, "disabled").await;

    let refus = refresh(&ctx.state, &courant).await;

    assert_eq!(refus.status, StatusCode::FORBIDDEN);
    assert!(refus.body["access_token"].is_null());
    let nouveau_refresh = refus
        .set_cookies
        .iter()
        .filter_map(|c| c.strip_prefix("ch_refresh="))
        .filter_map(|reste| reste.split(';').next())
        .any(|valeur| !valeur.is_empty());
    assert!(
        !nouveau_refresh,
        "aucun refresh token valide ne doit être émis"
    );
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn ac2_desactivation_par_admin_revoque_tous_les_refresh_tokens() {
    verifier_revocation_par_admin("disabled").await;
}

#[tokio::test]
async fn ac2_mise_en_attente_par_admin_revoque_tous_les_refresh_tokens() {
    verifier_revocation_par_admin("pending_validation").await;
}

#[tokio::test]
async fn ac2_desactivation_par_admin_puis_refresh_sans_reactivation_echoue() {
    let ctx = contexte().await;
    let session = ouvrir_session(&ctx.state).await;

    assert_eq!(
        changer_statut_par_admin(&ctx, "disabled").await,
        StatusCode::OK
    );

    assert_ne!(refresh(&ctx.state, &session).await.status, StatusCode::OK);
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn ac2_desactivation_d_un_compte_ne_touche_pas_les_sessions_des_autres() {
    let ctx = contexte().await;
    let admin_refresh = {
        let response = post_json(
            router(ctx.state.clone()),
            "/login",
            &format!(r#"{{"email": "{ADMIN_EMAIL}", "password": "{PASSWORD}"}}"#),
            &[],
        )
        .await;
        refresh_token_from_cookies(&response.set_cookies)
    };
    ouvrir_session(&ctx.state).await;

    assert_eq!(
        changer_statut_par_admin(&ctx, "disabled").await,
        StatusCode::OK
    );

    assert_eq!(
        refresh(&ctx.state, &admin_refresh).await.status,
        StatusCode::OK
    );
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn non_regression_compte_reactive_par_admin_obtient_une_session_normale() {
    let ctx = contexte().await;
    ouvrir_session(&ctx.state).await;
    assert_eq!(
        changer_statut_par_admin(&ctx, "disabled").await,
        StatusCode::OK
    );
    assert_eq!(
        changer_statut_par_admin(&ctx, "active").await,
        StatusCode::OK
    );

    let reconnexion = login(&ctx.state, PASSWORD).await;

    assert_eq!(reconnexion.status, StatusCode::OK);
    assert!(reconnexion.body["access_token"].is_string());
    let nouveau_refresh = refresh_token_from_cookies(&reconnexion.set_cookies);
    assert_eq!(
        refresh(&ctx.state, &nouveau_refresh).await.status,
        StatusCode::OK
    );
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn non_regression_compte_reactive_apres_refus_de_refresh_obtient_une_session_normale() {
    let ctx = contexte().await;
    let (_, courant) = famille_de_deux_tokens(&ctx.state).await;
    forcer_statut_en_base(&ctx.db, "disabled").await;
    assert_eq!(
        refresh(&ctx.state, &courant).await.status,
        StatusCode::FORBIDDEN
    );
    forcer_statut_en_base(&ctx.db, "active").await;

    let nouveau_refresh = ouvrir_session(&ctx.state).await;

    assert_eq!(
        refresh(&ctx.state, &nouveau_refresh).await.status,
        StatusCode::OK
    );
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn non_regression_mauvais_mot_de_passe_sur_compte_desactive_renvoie_401() {
    let ctx = contexte().await;
    forcer_statut_en_base(&ctx.db, "disabled").await;

    let response = login(&ctx.state, MAUVAIS_MOT_DE_PASSE).await;

    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert_ne!(response.body["error"], "account_disabled");
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn non_regression_mauvais_mot_de_passe_sur_compte_desactive_par_admin_renvoie_401() {
    let ctx = contexte().await;
    assert_eq!(
        changer_statut_par_admin(&ctx, "disabled").await,
        StatusCode::OK
    );

    let response = login(&ctx.state, MAUVAIS_MOT_DE_PASSE).await;

    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn non_regression_bon_mot_de_passe_sur_compte_desactive_renvoie_403() {
    let ctx = contexte().await;
    forcer_statut_en_base(&ctx.db, "disabled").await;

    let response = login(&ctx.state, PASSWORD).await;

    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert_eq!(response.body["error"], "account_disabled");
    ctx.db.drop().await.unwrap();
}
