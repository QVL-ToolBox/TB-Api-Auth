mod common;
mod qvl_us108_support;

use axum::http::{Method, StatusCode};
use common::*;
use mongodb::Database;
use qvl_us108_support::*;
use std::collections::HashMap;

struct Context {
    db: Database,
    state: auth::testing::AppState,
    alice: Admin,
}

async fn alice_with_a_second_active_admin() -> Context {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_role(&state, "user").await;
    let alice = admin_with_session(&state, &db, "alice@test.fr").await;
    admin_with_session(&state, &db, "bob@test.fr").await;
    Context { db, state, alice }
}

async fn assert_self_modification_refused_without_side_effect(
    ctx: &Context,
    status: StatusCode,
    body: serde_json::Value,
    before: &Option<mongodb::bson::Document>,
    operation: &str,
) {
    assert_eq!(status, StatusCode::CONFLICT, "{operation} : {body}");
    assert_eq!(body["error"], "self_modification", "{operation}");
    assert_eq!(
        &user_document(&ctx.db, ctx.alice.id()).await,
        before,
        "{operation} : la base ne doit pas changer"
    );
    let tokens = user_refresh_tokens(&ctx.db, ctx.alice.id()).await;
    assert!(
        none_revoked(&tokens),
        "{operation} : les refresh tokens ne doivent pas être révoqués : {tokens:?}"
    );
    assert_eq!(
        refresh(&ctx.state, &ctx.alice.refresh_token).await.status,
        StatusCode::OK,
        "{operation} : la session de l'admin reste utilisable"
    );
}

#[tokio::test]
async fn un_admin_qui_se_desactive_recoit_409_self_modification_sans_effet() {
    let ctx = alice_with_a_second_active_admin().await;
    let before = user_document(&ctx.db, ctx.alice.id()).await;

    let (status, body) =
        put_status(&ctx.state, &ctx.alice.token, &ctx.alice.hex(), "disabled").await;

    assert_self_modification_refused_without_side_effect(
        &ctx,
        status,
        body,
        &before,
        "désactivation",
    )
    .await;
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn un_admin_qui_se_met_en_attente_recoit_409_self_modification_sans_effet() {
    let ctx = alice_with_a_second_active_admin().await;
    let before = user_document(&ctx.db, ctx.alice.id()).await;

    let (status, body) = put_status(
        &ctx.state,
        &ctx.alice.token,
        &ctx.alice.hex(),
        "pending_validation",
    )
    .await;

    assert_self_modification_refused_without_side_effect(
        &ctx,
        status,
        body,
        &before,
        "mise en attente",
    )
    .await;
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn un_admin_qui_se_supprime_recoit_409_self_modification_sans_effet() {
    let ctx = alice_with_a_second_active_admin().await;
    let before = user_document(&ctx.db, ctx.alice.id()).await;
    assert!(before.is_some());

    let (status, body) = delete_user(&ctx.state, &ctx.alice.token, &ctx.alice.hex()).await;

    assert_self_modification_refused_without_side_effect(
        &ctx,
        status,
        body,
        &before,
        "suppression",
    )
    .await;
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn le_seul_admin_ne_peut_ni_se_desactiver_ni_se_mettre_en_attente_ni_se_supprimer() {
    let db = test_db().await;
    let state = test_state(&db).await;
    let root = admin_with_session(&state, &db, "root@test.fr").await;
    let before = user_document(&db, root.id()).await;

    let (disable, _) = put_status(&state, &root.token, &root.hex(), "disabled").await;
    let (suspend, _) = put_status(&state, &root.token, &root.hex(), "pending_validation").await;
    let (delete, _) = delete_user(&state, &root.token, &root.hex()).await;

    assert_eq!(disable, StatusCode::CONFLICT);
    assert_eq!(suspend, StatusCode::CONFLICT);
    assert_eq!(delete, StatusCode::CONFLICT);
    assert_eq!(user_document(&db, root.id()).await, before);
    assert!(none_revoked(&user_refresh_tokens(&db, root.id()).await));
    db.drop().await.unwrap();
}

#[tokio::test]
async fn un_admin_peut_se_repasser_actif_lui_meme() {
    let ctx = alice_with_a_second_active_admin().await;

    let (status, body) = put_status(&ctx.state, &ctx.alice.token, &ctx.alice.hex(), "active").await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(none_revoked(
        &user_refresh_tokens(&ctx.db, ctx.alice.id()).await
    ));
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn desactiver_un_non_admin_reste_possible_et_revoque_ses_sessions() {
    let ctx = alice_with_a_second_active_admin().await;
    let martin = seed_user(&ctx.state, "martin@test.fr", HashMap::new()).await;
    open_session(&ctx.state, "martin@test.fr").await;

    let (status, body) = put_status(
        &ctx.state,
        &ctx.alice.token,
        &martin.id.unwrap().to_hex(),
        "disabled",
    )
    .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "disabled");
    assert!(all_revoked(
        &user_refresh_tokens(&ctx.db, martin.id.unwrap()).await
    ));
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn mettre_en_attente_un_non_admin_reste_possible() {
    let ctx = alice_with_a_second_active_admin().await;
    let martin = seed_user(&ctx.state, "martin@test.fr", HashMap::new()).await;

    let (status, body) = put_status(
        &ctx.state,
        &ctx.alice.token,
        &martin.id.unwrap().to_hex(),
        "pending_validation",
    )
    .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn supprimer_un_non_admin_actif_ou_desactive_reste_possible() {
    let ctx = alice_with_a_second_active_admin().await;
    let martin = seed_user(&ctx.state, "martin@test.fr", HashMap::new()).await;
    let voisin = seed_user(&ctx.state, "voisin@test.fr", HashMap::new()).await;
    set_status_in_db(&ctx.db, martin.id.unwrap(), "disabled").await;

    let (deleted_disabled, _) =
        delete_user(&ctx.state, &ctx.alice.token, &martin.id.unwrap().to_hex()).await;
    let (deleted_active, _) =
        delete_user(&ctx.state, &ctx.alice.token, &voisin.id.unwrap().to_hex()).await;

    assert_eq!(deleted_disabled, StatusCode::NO_CONTENT);
    assert_eq!(deleted_active, StatusCode::NO_CONTENT);
    assert!(user_document(&ctx.db, martin.id.unwrap()).await.is_none());
    assert!(user_document(&ctx.db, voisin.id.unwrap()).await.is_none());
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn le_seul_admin_peut_desactiver_et_supprimer_un_non_admin() {
    let db = test_db().await;
    let state = test_state(&db).await;
    let root = admin_with_session(&state, &db, "root@test.fr").await;
    let martin = seed_user(&state, "martin@test.fr", HashMap::new()).await;
    let target = martin.id.unwrap().to_hex();

    assert_eq!(
        put_status(&state, &root.token, &target, "disabled").await.0,
        StatusCode::OK
    );
    assert_eq!(
        delete_user(&state, &root.token, &target).await.0,
        StatusCode::NO_CONTENT
    );
    db.drop().await.unwrap();
}

#[tokio::test]
async fn cible_inconnue_renvoie_404_sur_toutes_les_routes_d_administration() {
    let ctx = alice_with_a_second_active_admin().await;
    let calls: [(Method, String, Option<&str>); 9] = [
        (Method::GET, format!("/users/{UNKNOWN_ID}"), None),
        (
            Method::PUT,
            format!("/users/{UNKNOWN_ID}"),
            Some(r#"{"name": "Nouveau", "email": "nouveau@test.fr"}"#),
        ),
        (
            Method::PUT,
            format!("/users/{UNKNOWN_ID}/roles"),
            Some(r#"{"roles": []}"#),
        ),
        (
            Method::PUT,
            format!("/users/{UNKNOWN_ID}/status"),
            Some(r#"{"status": "disabled"}"#),
        ),
        (
            Method::PUT,
            format!("/users/{UNKNOWN_ID}/status"),
            Some(r#"{"status": "pending_validation"}"#),
        ),
        (
            Method::PUT,
            format!("/users/{UNKNOWN_ID}/whitelist"),
            Some(r#"{"whitelist_only": false}"#),
        ),
        (
            Method::PUT,
            format!("/users/{UNKNOWN_ID}/password"),
            Some(r#"{"password": "Zorglub-Vortex42!"}"#),
        ),
        (
            Method::DELETE,
            format!("/users/{UNKNOWN_ID}/devices/abcdef0123456789"),
            None,
        ),
        (Method::DELETE, format!("/users/{UNKNOWN_ID}"), None),
    ];

    for (method, path, body) in calls {
        let (status, response) =
            admin_call(&ctx.state, method.clone(), &path, &ctx.alice.token, body).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "{method} {path} : {response}"
        );
    }
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn un_identifiant_mal_forme_renvoie_404_sur_les_routes_de_retrait() {
    let ctx = alice_with_a_second_active_admin().await;

    let (roles, _) = put_roles(&ctx.state, &ctx.alice.token, "pas-un-id", "[]").await;
    let (status, _) = put_status(&ctx.state, &ctx.alice.token, "pas-un-id", "disabled").await;
    let (delete, _) = delete_user(&ctx.state, &ctx.alice.token, "pas-un-id").await;

    assert_eq!(roles, StatusCode::NOT_FOUND);
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(delete, StatusCode::NOT_FOUND);
    ctx.db.drop().await.unwrap();
}
