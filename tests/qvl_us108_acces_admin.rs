mod common;
mod qvl_us108_support;

use auth::testing::AppState;
use axum::http::{Method, StatusCode};
use common::*;
use mongodb::Database;
use qvl_us108_support::*;

struct Context {
    db: Database,
    state: AppState,
    target: String,
    role_id: String,
}

async fn context_with_a_target() -> Context {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_role(&state, "user").await;
    let root = admin_with_session(&state, &db, "root@test.fr").await;
    let target = seed_user(&state, "cible@test.fr", roles(&[("drive", "drive")]))
        .await
        .id
        .unwrap()
        .to_hex();
    let (_, roles_body) = admin_call(&state, Method::GET, "/roles", &root.token, None).await;
    let role_id = roles_body
        .as_array()
        .or_else(|| roles_body["roles"].as_array())
        .and_then(|list| list.first())
        .and_then(|role| role["id"].as_str().or_else(|| role["_id"].as_str()))
        .unwrap_or(UNKNOWN_ID)
        .to_string();
    Context {
        db,
        state,
        target,
        role_id,
    }
}

fn admin_routes(target: &str, role_id: &str) -> Vec<(Method, String, Option<String>)> {
    vec![
        (Method::GET, "/users".to_string(), None),
        (Method::GET, "/users/pending".to_string(), None),
        (Method::GET, format!("/users/{target}"), None),
        (
            Method::PUT,
            format!("/users/{target}"),
            Some(r#"{"name": "Pirate", "email": "pirate@test.fr"}"#.to_string()),
        ),
        (
            Method::PUT,
            format!("/users/{target}/roles"),
            Some(r#"{"roles": ["admin"]}"#.to_string()),
        ),
        (
            Method::PUT,
            format!("/users/{target}/status"),
            Some(r#"{"status": "disabled"}"#.to_string()),
        ),
        (
            Method::PUT,
            format!("/users/{target}/whitelist"),
            Some(r#"{"whitelist_only": false}"#.to_string()),
        ),
        (
            Method::PUT,
            format!("/users/{target}/password"),
            Some(r#"{"password": "Zorglub-Vortex42!"}"#.to_string()),
        ),
        (
            Method::DELETE,
            format!("/users/{target}/devices/abcdef0123456789"),
            None,
        ),
        (Method::DELETE, format!("/users/{target}"), None),
        (Method::GET, "/roles".to_string(), None),
        (
            Method::POST,
            "/roles".to_string(),
            Some(r#"{"name": "pirate"}"#.to_string()),
        ),
        (Method::DELETE, format!("/roles/{role_id}"), None),
    ]
}

async fn assert_forbidden_everywhere(ctx: &Context, token: &str, who: &str) {
    let before = user_document(
        &ctx.db,
        mongodb::bson::oid::ObjectId::parse_str(&ctx.target).unwrap(),
    )
    .await;
    for (method, path, body) in admin_routes(&ctx.target, &ctx.role_id) {
        let (status, response) =
            admin_call(&ctx.state, method.clone(), &path, token, body.as_deref()).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{who} : {method} {path} -> {response}"
        );
    }
    assert_eq!(
        user_document(
            &ctx.db,
            mongodb::bson::oid::ObjectId::parse_str(&ctx.target).unwrap()
        )
        .await,
        before,
        "{who} : la cible ne doit pas être modifiée"
    );
}

#[tokio::test]
async fn un_utilisateur_sans_role_recoit_403_sur_toutes_les_routes_d_administration() {
    let ctx = context_with_a_target().await;
    seed_user(&ctx.state, "simple@test.fr", Default::default()).await;
    let (token, _) = open_session(&ctx.state, "simple@test.fr").await;

    assert_forbidden_everywhere(&ctx, &token, "sans rôle").await;
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn un_utilisateur_avec_des_roles_metier_recoit_403_sur_toutes_les_routes_d_administration() {
    let ctx = context_with_a_target().await;
    let user = seed_user(&ctx.state, "metier@test.fr", roles(&[("drive", "drive")])).await;
    set_roles_in_db(
        &ctx.db,
        user.id.unwrap(),
        &["drive", "budgy", "maloe", "home", "user"],
    )
    .await;
    let (token, _) = open_session(&ctx.state, "metier@test.fr").await;

    assert_forbidden_everywhere(&ctx, &token, "rôles métier").await;
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn un_token_emis_sans_le_role_admin_reste_refuse_apres_promotion_en_base() {
    let ctx = context_with_a_target().await;
    let user = seed_user(&ctx.state, "promu@test.fr", Default::default()).await;
    let (token, _) = open_session(&ctx.state, "promu@test.fr").await;
    set_roles_in_db(&ctx.db, user.id.unwrap(), &["admin"]).await;

    assert_forbidden_everywhere(&ctx, &token, "token sans admin").await;
    ctx.db.drop().await.unwrap();
}

#[tokio::test]
async fn un_role_proche_d_admin_n_ouvre_pas_les_routes_d_administration() {
    let ctx = context_with_a_target().await;
    let user = seed_user(&ctx.state, "presque@test.fr", Default::default()).await;
    set_roles_in_db(
        &ctx.db,
        user.id.unwrap(),
        &["Admin", "ADMIN", " admin", "admins"],
    )
    .await;
    let (token, _) = open_session(&ctx.state, "presque@test.fr").await;

    assert_forbidden_everywhere(&ctx, &token, "rôle proche").await;
    ctx.db.drop().await.unwrap();
}
