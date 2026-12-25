mod common;
mod qvl_us108_support;

use auth::testing::{AppState, PORTAL_HEADER, User, router};
use axum::http::StatusCode;
use common::*;
use mongodb::bson::oid::ObjectId;
use mongodb::bson::{Document, doc};
use qvl_us108_support::*;
use std::collections::HashMap;

async fn validate(state: &AppState, token: &str, path: &str) -> TestResponse {
    get(
        router(state.clone()),
        path,
        &[
            ("Authorization", &format!("Bearer {token}")),
            (PORTAL_HEADER, "portail_admin"),
        ],
    )
    .await
}

#[tokio::test]
async fn validate_suit_l_etat_du_compte_des_l_appel_suivant() {
    let db = test_db().await;
    let state = test_state(&db).await;
    let account = admin_with_token(&state, &db, "compte@test.fr").await;

    for path in ["/validate", "/v1/validate"] {
        for status in ["disabled", "pending_validation"] {
            set_status_in_db(&db, account.id(), "active").await;
            assert_eq!(
                validate(&state, &account.token, path).await.status,
                StatusCode::OK
            );
            set_status_in_db(&db, account.id(), status).await;
            let refused = validate(&state, &account.token, path).await;
            assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{path} {status}");
            assert_eq!(refused.body["error"], "unauthorized", "{path} {status}");
        }
    }
    let cookie = format!("{ACCESS_COOKIE}={}", account.token);
    let by_cookie = get(
        router(state.clone()),
        "/validate",
        &[("Cookie", &cookie), (PORTAL_HEADER, "portail_admin")],
    )
    .await;
    assert_eq!(by_cookie.status, StatusCode::UNAUTHORIZED, "cookie");

    db.collection::<Document>("users")
        .delete_one(doc! { "_id": account.id() })
        .await
        .unwrap();
    for path in ["/validate", "/v1/validate"] {
        assert_eq!(
            validate(&state, &account.token, path).await.status,
            StatusCode::UNAUTHORIZED,
            "{path} supprimé"
        );
    }
    db.drop().await.unwrap();
}

#[tokio::test]
async fn un_compte_actif_recoit_son_identifiant_et_les_roles_de_son_jeton() {
    let db = test_db().await;
    let state = test_state(&db).await;
    let account = admin_with_token(&state, &db, "compte@test.fr").await;

    let before = validate(&state, &account.token, "/validate").await;
    set_roles_in_db(&db, account.id(), &[]).await;
    let after = validate(&state, &account.token, "/validate").await;

    db.drop().await.unwrap();
    for response in [before, after] {
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(
            response.body,
            serde_json::json!({ "user_id": account.hex(), "role": "admin" })
        );
    }
}

#[tokio::test]
async fn base_injoignable_validate_repond_5xx_jamais_401() {
    let state = state_for_db(&broken_db(), false, HashMap::new());
    let mut user = User::new("panne@test.fr", "x".into(), vec!["admin".into()]);
    user.id = Some(ObjectId::new());
    let token = state.jwt.issue(&user).unwrap();

    for path in ["/validate", "/v1/validate"] {
        let response = validate(&state, &token, path).await;
        assert!(
            response.status.is_server_error(),
            "{path} : {}",
            response.status
        );
    }
}
