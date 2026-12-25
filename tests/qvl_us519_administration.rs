mod common;
mod qvl_us108_support;

use auth::testing::{AppState, User};
use axum::http::{Method, StatusCode};
use common::*;
use mongodb::Database;
use mongodb::bson::{Document, doc};
use qvl_us108_support::*;
use std::collections::HashMap;

#[derive(Clone, Copy, Debug)]
enum Fate {
    Deleted,
    Disabled,
    Pending,
    Demoted,
}

fn routes(target: &str) -> Vec<(Method, String, Option<&'static str>)> {
    let user = format!("/users/{target}");
    vec![
        (Method::GET, "/users".into(), None),
        (Method::GET, "/users/pending".into(), None),
        (Method::GET, user.clone(), None),
        (
            Method::PUT,
            user.clone(),
            Some(r#"{"name":"X","email":"x@test.fr"}"#),
        ),
        (
            Method::PUT,
            format!("{user}/status"),
            Some(r#"{"status":"disabled"}"#),
        ),
        (
            Method::PUT,
            format!("{user}/password"),
            Some(r#"{"password":"Aaaaaaaaaaa-1"}"#),
        ),
        (
            Method::PUT,
            format!("{user}/roles"),
            Some(r#"{"roles":["admin"]}"#),
        ),
        (
            Method::PUT,
            format!("{user}/whitelist"),
            Some(r#"{"whitelist_only":true}"#),
        ),
        (Method::DELETE, format!("{user}/devices/inconnu"), None),
        (Method::DELETE, user, None),
        (Method::GET, "/roles".into(), None),
        (
            Method::POST,
            "/roles".into(),
            Some(r#"{"name":"nouveau","portal":"admin"}"#),
        ),
        (Method::DELETE, format!("/roles/{UNKNOWN_ID}"), None),
        (Method::GET, "/portals".into(), None),
        (Method::GET, "/analytics/traffic".into(), None),
        (
            Method::PUT,
            "/settings/registration".into(),
            Some(r#"{"enabled":false}"#),
        ),
        (Method::GET, "/v1/users".into(), None),
        (Method::GET, "/v1/analytics/traffic".into(), None),
    ]
}

async fn snapshot(db: &Database) -> Vec<Document> {
    let mut documents = Vec::new();
    for name in ["users", "roles", "settings", "refresh_tokens"] {
        let mut cursor = db
            .collection::<Document>(name)
            .find(Document::new())
            .await
            .unwrap();
        while cursor.advance().await.unwrap() {
            documents.push(cursor.deserialize_current().unwrap());
        }
    }
    documents
}

async fn every_admin_route_answers(fate: Fate, expected: StatusCode) {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_role(&state, "user").await;
    let caller = admin_with_token(&state, &db, "appelant@test.fr").await;
    admin_with_token(&state, &db, "autre@test.fr").await;
    let target = seed_user(&state, "cible@test.fr", HashMap::new()).await;
    let target = target.id.unwrap().to_hex();
    open_session(&state, "cible@test.fr").await;
    let (status, _) = admin_call(&state, Method::GET, "/users", &caller.token, None).await;
    assert_eq!(status, StatusCode::OK, "jeton accepté avant le retrait");
    match fate {
        Fate::Deleted => {
            db.collection::<Document>("users")
                .delete_one(doc! { "_id": caller.id() })
                .await
                .unwrap();
        }
        Fate::Disabled => set_status_in_db(&db, caller.id(), "disabled").await,
        Fate::Pending => set_status_in_db(&db, caller.id(), "pending_validation").await,
        Fate::Demoted => set_roles_in_db(&db, caller.id(), &["user"]).await,
    }
    let before = snapshot(&db).await;

    let mut wrong = Vec::new();
    for (method, path, body) in routes(&target) {
        let (status, _) = admin_call(&state, method.clone(), &path, &caller.token, body).await;
        if status != expected {
            wrong.push(format!("{method} {path} : {status}"));
        }
    }
    let after = snapshot(&db).await;

    db.drop().await.unwrap();
    assert!(wrong.is_empty(), "{fate:?} attendu {expected} : {wrong:#?}");
    assert_eq!(after, before, "{fate:?} : aucune écriture");
}

#[tokio::test]
async fn un_compte_supprime_recoit_401_sur_toute_l_administration() {
    every_admin_route_answers(Fate::Deleted, StatusCode::UNAUTHORIZED).await;
}

#[tokio::test]
async fn un_compte_desactive_recoit_401_sur_toute_l_administration() {
    every_admin_route_answers(Fate::Disabled, StatusCode::UNAUTHORIZED).await;
}

#[tokio::test]
async fn un_compte_en_attente_recoit_401_sur_toute_l_administration() {
    every_admin_route_answers(Fate::Pending, StatusCode::UNAUTHORIZED).await;
}

#[tokio::test]
async fn un_compte_retrograde_recoit_403_sur_toute_l_administration() {
    every_admin_route_answers(Fate::Demoted, StatusCode::FORBIDDEN).await;
}

#[tokio::test]
async fn un_admin_actif_garde_toutes_ses_actions() {
    let db = test_db().await;
    let state = test_state(&db).await;
    let caller = admin_with_token(&state, &db, "appelant@test.fr").await;
    let target = seed_user(&state, "cible@test.fr", HashMap::new()).await;
    let target = target.id.unwrap().to_hex();

    for (method, path, body) in routes(&target) {
        let (status, _) = admin_call(&state, method.clone(), &path, &caller.token, body).await;
        assert!(
            status != StatusCode::UNAUTHORIZED
                && status != StatusCode::FORBIDDEN
                && !status.is_server_error(),
            "{method} {path} : {status}"
        );
    }

    db.drop().await.unwrap();
}

fn unsaved_admin(state: &AppState) -> String {
    let mut user = User::new("panne@test.fr", "x".into(), vec!["admin".into()]);
    user.id = Some(mongodb::bson::oid::ObjectId::new());
    state.jwt.issue(&user).unwrap()
}

#[tokio::test]
async fn base_injoignable_l_administration_repond_5xx_jamais_401() {
    let state = state_for_db(&broken_db(), false, HashMap::new());
    let token = unsaved_admin(&state);

    let mut wrong = Vec::new();
    for (method, path, body) in routes(UNKNOWN_ID) {
        let (status, _) = admin_call(&state, method.clone(), &path, &token, body).await;
        if !status.is_server_error() {
            wrong.push(format!("{method} {path} : {status}"));
        }
    }

    assert!(wrong.is_empty(), "{wrong:#?}");
}
