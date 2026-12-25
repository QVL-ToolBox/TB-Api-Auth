mod common;
mod qvl_us108_support;

use auth::testing::AppState;
use axum::http::{Method, StatusCode};
use common::*;
use mongodb::bson::Document;
use mongodb::bson::doc;
use qvl_us108_support::*;

const NEW_PASSWORD: &str = "Example-New-Strong-1";

async fn assert_refused(state: &AppState, account: &Admin, context: &str) {
    let change =
        format!(r#"{{"current_password": "{PASSWORD}", "new_password": "{NEW_PASSWORD}"}}"#);
    let calls = [
        (Method::GET, "/me", None),
        (Method::PUT, "/me", Some(r#"{"email": "autre@test.fr"}"#)),
        (Method::DELETE, "/me/devices/abcdef0123456789", None),
        (Method::PUT, "/password", Some(change.as_str())),
    ];
    for (method, path, body) in calls {
        for prefix in ["", "/v1"] {
            let target = format!("{prefix}{path}");
            let (status, _) =
                admin_call(state, method.clone(), &target, &account.token, body).await;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "{context} : {method} {target}"
            );
        }
    }
}

#[tokio::test]
async fn un_compte_inactif_perd_tout_de_suite_l_acces_a_son_profil() {
    let db = test_db().await;
    let state = test_state(&db).await;
    let account = admin_with_token(&state, &db, "compte@test.fr").await;

    for status in ["disabled", "pending_validation"] {
        set_status_in_db(&db, account.id(), status).await;
        let before = user_document(&db, account.id()).await.unwrap();
        assert_refused(&state, &account, status).await;
        assert_eq!(
            user_document(&db, account.id()).await.unwrap(),
            before,
            "{status} : le compte ne change pas"
        );
    }

    set_status_in_db(&db, account.id(), "active").await;
    let (status, body) = admin_call(&state, Method::GET, "/me", &account.token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["email"], "compte@test.fr");
    let (status, body) = admin_call(
        &state,
        Method::PUT,
        "/me",
        &account.token,
        Some(r#"{"email": "nouveau@test.fr"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["email"], "nouveau@test.fr");

    db.collection::<Document>("users")
        .delete_one(doc! { "_id": account.id() })
        .await
        .unwrap();
    assert_refused(&state, &account, "supprimé").await;
    db.drop().await.unwrap();
}
