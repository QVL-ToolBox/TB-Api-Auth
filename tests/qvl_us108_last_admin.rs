mod common;
mod qvl_us108_support;

use axum::http::StatusCode;
use common::*;
use mongodb::Database;
use qvl_us108_support::*;

struct LastAdminSetup {
    db: Database,
    state: auth::testing::AppState,
    last: Admin,
    requester: Admin,
}

async fn last_active_admin_targeted_by_a_stale_admin_token() -> LastAdminSetup {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_role(&state, "user").await;
    let last = admin_with_session(&state, &db, "last@test.fr").await;
    let requester = admin_with_session(&state, &db, "stale@test.fr").await;
    set_status_in_db(&db, requester.id(), "disabled").await;
    LastAdminSetup {
        db,
        state,
        last,
        requester,
    }
}

async fn assert_last_admin_untouched(
    setup: &LastAdminSetup,
    before: &Option<mongodb::bson::Document>,
    status: StatusCode,
    body: serde_json::Value,
    operation: &str,
) {
    assert_eq!(status, StatusCode::CONFLICT, "{operation} : {body}");
    assert_eq!(body["error"], "last_admin", "{operation}");
    assert_eq!(
        &user_document(&setup.db, setup.last.id()).await,
        before,
        "{operation} : la base ne doit pas changer"
    );
    assert!(
        none_revoked(&user_refresh_tokens(&setup.db, setup.last.id()).await),
        "{operation} : les sessions du dernier admin ne doivent pas être révoquées"
    );
    assert_eq!(active_admin_count(&setup.db).await, 1, "{operation}");
}

#[tokio::test]
async fn retirer_le_role_admin_au_dernier_admin_actif_renvoie_409_last_admin_sans_ecriture() {
    let setup = last_active_admin_targeted_by_a_stale_admin_token().await;
    let before = user_document(&setup.db, setup.last.id()).await;

    for roles in ["[]", r#"["user"]"#] {
        let (status, body) = put_roles(
            &setup.state,
            &setup.requester.token,
            &setup.last.hex(),
            roles,
        )
        .await;
        assert_last_admin_untouched(&setup, &before, status, body, &format!("roles {roles}")).await;
    }

    setup.db.drop().await.unwrap();
}

#[tokio::test]
async fn le_dernier_admin_actif_qui_retire_son_propre_role_admin_recoit_409_last_admin() {
    let setup = last_active_admin_targeted_by_a_stale_admin_token().await;
    let before = user_document(&setup.db, setup.last.id()).await;

    let (status, body) = put_roles(
        &setup.state,
        &setup.last.token,
        &setup.last.hex(),
        r#"["user"]"#,
    )
    .await;

    assert_last_admin_untouched(&setup, &before, status, body, "auto-rétrogradation").await;
    setup.db.drop().await.unwrap();
}

#[tokio::test]
async fn desactiver_le_dernier_admin_actif_renvoie_409_last_admin_sans_ecriture() {
    let setup = last_active_admin_targeted_by_a_stale_admin_token().await;
    let before = user_document(&setup.db, setup.last.id()).await;

    let (status, body) = put_status(
        &setup.state,
        &setup.requester.token,
        &setup.last.hex(),
        "disabled",
    )
    .await;

    assert_last_admin_untouched(&setup, &before, status, body, "désactivation").await;
    setup.db.drop().await.unwrap();
}

#[tokio::test]
async fn mettre_en_attente_le_dernier_admin_actif_renvoie_409_last_admin_sans_ecriture() {
    let setup = last_active_admin_targeted_by_a_stale_admin_token().await;
    let before = user_document(&setup.db, setup.last.id()).await;

    let (status, body) = put_status(
        &setup.state,
        &setup.requester.token,
        &setup.last.hex(),
        "pending_validation",
    )
    .await;

    assert_last_admin_untouched(&setup, &before, status, body, "mise en attente").await;
    setup.db.drop().await.unwrap();
}

#[tokio::test]
async fn supprimer_le_dernier_admin_actif_renvoie_409_last_admin_sans_ecriture() {
    let setup = last_active_admin_targeted_by_a_stale_admin_token().await;
    let before = user_document(&setup.db, setup.last.id()).await;

    let (status, body) = delete_user(&setup.state, &setup.requester.token, &setup.last.hex()).await;

    assert_last_admin_untouched(&setup, &before, status, body, "suppression").await;
    setup.db.drop().await.unwrap();
}

#[tokio::test]
async fn un_admin_retrograde_en_base_ne_compte_pas_et_ne_peut_pas_retirer_le_dernier_admin() {
    let setup = last_active_admin_targeted_by_a_stale_admin_token().await;
    set_status_in_db(&setup.db, setup.requester.id(), "active").await;
    set_roles_in_db(&setup.db, setup.requester.id(), &["user"]).await;
    let before = user_document(&setup.db, setup.last.id()).await;

    let (status, body) = delete_user(&setup.state, &setup.requester.token, &setup.last.hex()).await;

    assert_last_admin_untouched(&setup, &before, status, body, "suppression").await;
    setup.db.drop().await.unwrap();
}

#[tokio::test]
async fn un_admin_en_attente_ne_compte_pas_comme_admin_actif() {
    let setup = last_active_admin_targeted_by_a_stale_admin_token().await;
    set_status_in_db(&setup.db, setup.requester.id(), "pending_validation").await;
    let before = user_document(&setup.db, setup.last.id()).await;

    let (status, body) = put_roles(
        &setup.state,
        &setup.requester.token,
        &setup.last.hex(),
        "[]",
    )
    .await;

    assert_last_admin_untouched(&setup, &before, status, body, "retrait du rôle").await;
    setup.db.drop().await.unwrap();
}

#[tokio::test]
async fn retirer_l_admin_a_un_admin_desactive_reste_possible_avec_un_seul_admin_actif() {
    let setup = last_active_admin_targeted_by_a_stale_admin_token().await;

    let (status, body) = put_roles(
        &setup.state,
        &setup.last.token,
        &setup.requester.hex(),
        r#"["user"]"#,
    )
    .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(active_admin_count(&setup.db).await, 1);
    setup.db.drop().await.unwrap();
}

struct TwoAdmins {
    db: Database,
    state: auth::testing::AppState,
    alice: Admin,
    bob: Admin,
}

async fn two_active_admins() -> TwoAdmins {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_role(&state, "user").await;
    let alice = admin_with_session(&state, &db, "alice@test.fr").await;
    let bob = admin_with_session(&state, &db, "bob@test.fr").await;
    TwoAdmins {
        db,
        state,
        alice,
        bob,
    }
}

#[tokio::test]
async fn avec_deux_admins_actifs_l_un_retrograde_l_autre() {
    let ctx = two_active_admins().await;

    let (status, body) =
        put_roles(&ctx.state, &ctx.alice.token, &ctx.bob.hex(), r#"["user"]"#).await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let stored = user_document(&ctx.db, ctx.bob.id()).await.unwrap();
    let roles: Vec<&str> = stored
        .get_array("roles")
        .unwrap()
        .iter()
        .filter_map(|r| r.as_str())
        .collect();
    assert_eq!(roles, vec!["user"]);
    assert_eq!(active_admin_count(&ctx.db).await, 1);
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn avec_deux_admins_actifs_l_un_desactive_l_autre() {
    let ctx = two_active_admins().await;

    let (status, body) = put_status(&ctx.state, &ctx.alice.token, &ctx.bob.hex(), "disabled").await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        user_document(&ctx.db, ctx.bob.id())
            .await
            .unwrap()
            .get_str("status")
            .unwrap(),
        "disabled"
    );
    assert_eq!(active_admin_count(&ctx.db).await, 1);
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn avec_deux_admins_actifs_l_un_met_l_autre_en_attente() {
    let ctx = two_active_admins().await;

    let (status, body) = put_status(
        &ctx.state,
        &ctx.alice.token,
        &ctx.bob.hex(),
        "pending_validation",
    )
    .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(active_admin_count(&ctx.db).await, 1);
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn avec_deux_admins_actifs_l_un_supprime_l_autre() {
    let ctx = two_active_admins().await;

    let (status, body) = delete_user(&ctx.state, &ctx.alice.token, &ctx.bob.hex()).await;

    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(user_document(&ctx.db, ctx.bob.id()).await.is_none());
    assert_eq!(active_admin_count(&ctx.db).await, 1);
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn apres_retrogradation_de_l_un_des_deux_admins_le_restant_est_protege() {
    let ctx = two_active_admins().await;
    let (status, _) = put_roles(&ctx.state, &ctx.alice.token, &ctx.bob.hex(), r#"["user"]"#).await;
    assert_eq!(status, StatusCode::OK);
    let before = user_document(&ctx.db, ctx.alice.id()).await;

    let (status, body) = put_roles(&ctx.state, &ctx.bob.token, &ctx.alice.hex(), "[]").await;

    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "last_admin");
    assert_eq!(user_document(&ctx.db, ctx.alice.id()).await, before);
    ctx.db.drop().await.unwrap();
}
