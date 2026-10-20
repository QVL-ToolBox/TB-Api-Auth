mod common;
mod qvl_us108_support;

use axum::http::StatusCode;
use common::*;
use mongodb::bson::{Bson, doc};
use qvl_us108_support::*;

fn legacy_admin_formats() -> [(&'static str, Bson); 2] {
    [
        ("chaîne", Bson::Document(doc! { "drive": "admin" })),
        ("tableau", Bson::Document(doc! { "drive": ["admin"] })),
    ]
}

#[tokio::test]
async fn retirer_un_admin_plat_passe_quand_un_admin_historique_actif_reste() {
    for (format, legacy_roles) in legacy_admin_formats() {
        let db = test_db().await;
        let state = test_state(&db).await;
        seed_role(&state, "user").await;
        let target = admin_with_token(&state, &db, "plat@test.fr").await;
        let legacy = admin_with_token(&state, &db, "historique@test.fr").await;
        set_raw_roles_in_db(&db, legacy.id(), legacy_roles).await;

        let (status, body) = put_status(&state, &legacy.token, &target.hex(), "disabled").await;

        db.drop().await.unwrap();
        assert_eq!(status, StatusCode::OK, "format {format} : {body}");
    }
}

#[tokio::test]
async fn retirer_le_role_d_un_admin_plat_passe_quand_un_admin_historique_actif_reste() {
    for (format, legacy_roles) in legacy_admin_formats() {
        let db = test_db().await;
        let state = test_state(&db).await;
        seed_role(&state, "user").await;
        let target = admin_with_token(&state, &db, "plat@test.fr").await;
        let legacy = admin_with_token(&state, &db, "historique@test.fr").await;
        set_raw_roles_in_db(&db, legacy.id(), legacy_roles).await;

        let (status, body) = put_roles(&state, &legacy.token, &target.hex(), r#"["user"]"#).await;

        db.drop().await.unwrap();
        assert_eq!(status, StatusCode::OK, "format {format} : {body}");
    }
}

#[tokio::test]
async fn retirer_le_seul_admin_actif_au_format_historique_renvoie_409_last_admin() {
    for (format, legacy_roles) in legacy_admin_formats() {
        let db = test_db().await;
        let state = test_state(&db).await;
        let legacy = admin_with_token(&state, &db, "historique@test.fr").await;
        let stale = admin_with_token(&state, &db, "perime@test.fr").await;
        set_raw_roles_in_db(&db, legacy.id(), legacy_roles).await;
        set_status_in_db(&db, stale.id(), "disabled").await;
        let before = user_document(&db, legacy.id()).await;

        let (disable, disable_body) =
            put_status(&state, &stale.token, &legacy.hex(), "disabled").await;
        let (delete, delete_body) = delete_user(&state, &stale.token, &legacy.hex()).await;
        let after = user_document(&db, legacy.id()).await;

        db.drop().await.unwrap();
        assert_eq!(
            disable,
            StatusCode::CONFLICT,
            "format {format} : {disable_body}"
        );
        assert_eq!(disable_body["error"], "last_admin", "format {format}");
        assert_eq!(
            delete,
            StatusCode::CONFLICT,
            "format {format} : {delete_body}"
        );
        assert_eq!(delete_body["error"], "last_admin", "format {format}");
        assert_eq!(
            after, before,
            "format {format} : la base ne doit pas changer"
        );
    }
}
