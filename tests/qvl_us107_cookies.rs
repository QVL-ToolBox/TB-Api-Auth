mod common;

use auth::testing::{AppState, Environment, router};
use axum::http::StatusCode;
use common::*;
use mongodb::Database;
use std::collections::HashMap;

const PREFIX: &str = "mlo2";
const TOKEN_COOKIE: &str = "mlo2_token";
const REFRESH_NAME: &str = "mlo2_refresh";
const DEVICE_NAME: &str = "mlo2_device";
const LOGIN_BODY: &str = r#"{"email": "martin@test.fr", "password": "Bon-Mot-De-Passe1"}"#;
const WHITELIST_BODY: &str = r#"{"email": "secure@test.fr", "password": "Bon-Mot-De-Passe1"}"#;

async fn prefixed_state(db: &Database) -> AppState {
    let mut config = test_config(Environment::Dev, false, Vec::new());
    config.token.cookie_prefix = PREFIX.to_string();
    let state = state_for_config(db, config);
    state.users.ensure_indexes().await.unwrap();
    state.roles.ensure_indexes().await.unwrap();
    state.reset_tokens.ensure_indexes().await.unwrap();
    state
}

fn cookie_named<'a>(response: &'a TestResponse, name: &str) -> Option<&'a String> {
    let prefix = format!("{name}=");
    response
        .set_cookies
        .iter()
        .find(|cookie| cookie.starts_with(&prefix))
}

fn cookie_value(response: &TestResponse, name: &str) -> String {
    let cookie = cookie_named(response, name)
        .unwrap_or_else(|| panic!("cookie {name} attendu dans {:?}", response.set_cookies));
    cookie[name.len() + 1..]
        .split(';')
        .next()
        .unwrap()
        .trim()
        .to_string()
}

fn assert_no_legacy_cookie(response: &TestResponse) {
    for cookie in &response.set_cookies {
        assert!(
            cookie.starts_with(&format!("{PREFIX}_")),
            "cookie hors prefixe configure : {cookie}"
        );
    }
}

async fn login(state: &AppState) -> TestResponse {
    let response = post_json(router(state.clone()), "/login", LOGIN_BODY, &[]).await;
    assert_eq!(response.status, StatusCode::OK);
    response
}

#[tokio::test]
async fn login_pose_les_trois_cookies_au_prefixe_configure() {
    let db = test_db().await;
    let state = prefixed_state(&db).await;
    seed_user(&state, "martin@test.fr", HashMap::new()).await;

    let response = login(&state).await;

    assert!(!cookie_value(&response, TOKEN_COOKIE).is_empty());
    assert!(!cookie_value(&response, REFRESH_NAME).is_empty());
    assert!(!cookie_value(&response, DEVICE_NAME).is_empty());
    assert_no_legacy_cookie(&response);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn login_le_cookie_token_porte_l_access_token_du_body() {
    let db = test_db().await;
    let state = prefixed_state(&db).await;
    seed_user(&state, "martin@test.fr", HashMap::new()).await;

    let response = login(&state).await;

    assert_eq!(
        cookie_value(&response, TOKEN_COOKIE),
        response.body["access_token"].as_str().unwrap()
    );

    db.drop().await.unwrap();
}

#[tokio::test]
async fn refresh_lit_le_cookie_refresh_prefixe_et_repose_les_cookies_prefixes() {
    let db = test_db().await;
    let state = prefixed_state(&db).await;
    seed_user(&state, "martin@test.fr", HashMap::new()).await;
    let refresh = cookie_value(&login(&state).await, REFRESH_NAME);

    let response = post_json(
        router(state.clone()),
        "/refresh",
        "",
        &[("Cookie", &format!("{REFRESH_NAME}={refresh}"))],
    )
    .await;

    assert_eq!(response.status, StatusCode::OK);
    assert!(!cookie_value(&response, TOKEN_COOKIE).is_empty());
    assert_ne!(cookie_value(&response, REFRESH_NAME), refresh);
    assert_no_legacy_cookie(&response);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn refresh_ignore_un_cookie_refresh_au_nom_historique() {
    let db = test_db().await;
    let state = prefixed_state(&db).await;
    seed_user(&state, "martin@test.fr", HashMap::new()).await;
    let refresh = cookie_value(&login(&state).await, REFRESH_NAME);

    let response = post_json(
        router(state.clone()),
        "/refresh",
        "",
        &[("Cookie", &format!("ch_refresh={refresh}"))],
    )
    .await;

    assert_eq!(response.status, StatusCode::UNAUTHORIZED);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn logout_expire_les_cookies_token_et_refresh_prefixes() {
    let db = test_db().await;
    let state = prefixed_state(&db).await;
    seed_user(&state, "martin@test.fr", HashMap::new()).await;
    let refresh = cookie_value(&login(&state).await, REFRESH_NAME);

    let response = post_json(
        router(state.clone()),
        "/logout",
        "",
        &[("Cookie", &format!("{REFRESH_NAME}={refresh}"))],
    )
    .await;

    assert_eq!(response.status, StatusCode::OK);
    for name in [TOKEN_COOKIE, REFRESH_NAME] {
        let cookie = cookie_named(&response, name)
            .unwrap_or_else(|| panic!("cookie {name} attendu a l'expiration"));
        assert!(cookie.contains("Max-Age=0"), "cookie non expire : {cookie}");
    }
    assert_no_legacy_cookie(&response);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn logout_revoque_le_refresh_lu_dans_le_cookie_prefixe() {
    let db = test_db().await;
    let state = prefixed_state(&db).await;
    seed_user(&state, "martin@test.fr", HashMap::new()).await;
    let refresh = cookie_value(&login(&state).await, REFRESH_NAME);
    let cookie = format!("{REFRESH_NAME}={refresh}");

    post_json(router(state.clone()), "/logout", "", &[("Cookie", &cookie)]).await;
    let after = post_json(
        router(state.clone()),
        "/refresh",
        "",
        &[("Cookie", &cookie)],
    )
    .await;

    assert_eq!(after.status, StatusCode::UNAUTHORIZED);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn device_un_appareil_connu_est_reconnu_via_le_cookie_prefixe() {
    let db = test_db().await;
    let state = prefixed_state(&db).await;
    let (_, secrets) = seed_whitelist_user(&state, "secure@test.fr", &["Chrome"]).await;

    let response = post_json(
        router(state.clone()),
        "/login",
        WHITELIST_BODY,
        &[("Cookie", &format!("{DEVICE_NAME}={}", secrets[0]))],
    )
    .await;

    assert_eq!(response.status, StatusCode::OK);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn device_un_cookie_appareil_au_nom_historique_n_est_pas_reconnu() {
    let db = test_db().await;
    let state = prefixed_state(&db).await;
    let (_, secrets) = seed_whitelist_user(&state, "secure@test.fr", &["Chrome"]).await;

    let response = post_json(
        router(state.clone()),
        "/login",
        WHITELIST_BODY,
        &[("Cookie", &format!("ch_device={}", secrets[0]))],
    )
    .await;

    assert_eq!(response.status, StatusCode::FORBIDDEN);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn device_un_appareil_appris_n_est_pas_reappris_quand_le_cookie_prefixe_revient() {
    let db = test_db().await;
    let state = prefixed_state(&db).await;
    seed_user(&state, "martin@test.fr", HashMap::new()).await;
    let device = cookie_value(&login(&state).await, DEVICE_NAME);

    let second = post_json(
        router(state.clone()),
        "/login",
        LOGIN_BODY,
        &[("Cookie", &format!("{DEVICE_NAME}={device}"))],
    )
    .await;

    assert_eq!(second.status, StatusCode::OK);
    assert!(cookie_named(&second, DEVICE_NAME).is_none());
    let user = state
        .users
        .find_by_email("martin@test.fr")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(user.devices.len(), 1);

    db.drop().await.unwrap();
}
