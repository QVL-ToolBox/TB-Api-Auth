mod common;

use auth::testing::{CLIENT_IP_HEADER, PORTAL_HEADER, router};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::*;
use std::time::Duration;

type State = auth::testing::AppState;

async fn put_json_auth(
    state: &State,
    path: &str,
    token: &str,
    body: &str,
) -> (StatusCode, serde_json::Value) {
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let response = router(state.clone())
        .oneshot(with_connect_info(
            Request::put(path)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(body.to_string()))
                .unwrap(),
        ))
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

async fn validate_status(state: &State, token: &str, portal: &str) -> StatusCode {
    get(
        router(state.clone()),
        "/validate",
        &[
            ("Authorization", &format!("Bearer {token}")),
            (PORTAL_HEADER, portal),
        ],
    )
    .await
    .status
}

#[tokio::test]
async fn cycle_de_vie_complet_d_un_compte() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_admin(&state, "root@custhome.fr").await;
    let admin = login_token(&state, "root@custhome.fr").await;

    let register = post_json(
        router(state.clone()),
        "/register",
        r#"{"name": "Vie", "email": "vie@custhome.fr", "password": "Example-First-Strong-1", "accepted_terms_version": "v1"}"#,
        &[],
    )
    .await;
    assert_eq!(register.status, StatusCode::CREATED);
    let user_id = register.body["user_id"].as_str().unwrap().to_string();

    activate_user(&db, "vie@custhome.fr").await;

    state
        .roles
        .ensure_portal_roles(&state.settings.config.portals)
        .await
        .unwrap();

    let (status, _) = put_json_auth(
        &state,
        &format!("/users/{user_id}/roles"),
        &admin,
        r#"{"roles": ["home"]}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let login = post_json(
        router(state.clone()),
        "/login",
        r#"{"email": "vie@custhome.fr", "password": "Example-First-Strong-1"}"#,
        &[],
    )
    .await;
    assert_eq!(login.status, StatusCode::OK);
    let access = login.body["access_token"].as_str().unwrap().to_string();
    let refresh = refresh_token_from_cookies(&login.set_cookies);
    assert_eq!(
        validate_status(&state, &access, "portail_home").await,
        StatusCode::OK
    );
    assert_eq!(
        validate_status(&state, &access, "portail_admin").await,
        StatusCode::FORBIDDEN
    );

    let me = get(
        router(state.clone()),
        "/me",
        &[("Authorization", &format!("Bearer {access}"))],
    )
    .await;
    assert_eq!(me.body["roles"][0], "home");

    let rotated = post_json(
        router(state.clone()),
        "/refresh",
        "",
        &[("Cookie", &format!("ch_refresh={refresh}"))],
    )
    .await;
    assert_eq!(rotated.status, StatusCode::OK);
    let access2 = rotated.body["access_token"].as_str().unwrap().to_string();
    let refresh2 = refresh_token_from_cookies(&rotated.set_cookies);
    assert_eq!(
        validate_status(&state, &access2, "portail_home").await,
        StatusCode::OK
    );

    let (status, _) = put_json_auth(
        &state,
        "/password",
        &access2,
        r#"{"current_password": "Example-First-Strong-1", "new_password": "Second-Mdp-Solide1"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let dead = post_json(
        router(state.clone()),
        "/refresh",
        "",
        &[("Cookie", &format!("ch_refresh={refresh2}"))],
    )
    .await;
    assert_eq!(dead.status, StatusCode::UNAUTHORIZED);

    let relogin = post_json(
        router(state.clone()),
        "/login",
        r#"{"email": "vie@custhome.fr", "password": "Second-Mdp-Solide1"}"#,
        &[],
    )
    .await;
    assert_eq!(relogin.status, StatusCode::OK);
    let refresh3 = refresh_token_from_cookies(&relogin.set_cookies);

    let logout = post_json(
        router(state.clone()),
        "/logout",
        "",
        &[("Cookie", &format!("ch_refresh={refresh3}"))],
    )
    .await;
    assert_eq!(logout.status, StatusCode::OK);
    let after_logout = post_json(
        router(state),
        "/refresh",
        "",
        &[("Cookie", &format!("ch_refresh={refresh3}"))],
    )
    .await;
    assert_eq!(after_logout.status, StatusCode::UNAUTHORIZED);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn parcours_reset_integral() {
    let db = test_db().await;
    let (state, outbox) = test_state_with_outbox(&db).await;

    post_json(
        router(state.clone()),
        "/register",
        r#"{"name": "Oubli", "email": "oubli@custhome.fr", "password": "Example-Forgot-Soon-1", "accepted_terms_version": "v1"}"#,
        &[],
    )
    .await;
    activate_user(&db, "oubli@custhome.fr").await;

    let login = post_json(
        router(state.clone()),
        "/login",
        r#"{"email": "oubli@custhome.fr", "password": "Example-Forgot-Soon-1"}"#,
        &[],
    )
    .await;
    let old_refresh = refresh_token_from_cookies(&login.set_cookies);

    let forgot = post_json(
        router(state.clone()),
        "/password/forgot",
        r#"{"email": "oubli@custhome.fr"}"#,
        &[],
    )
    .await;
    assert_eq!(forgot.status, StatusCode::ACCEPTED);
    let email = {
        let mut found = None;
        for _ in 0..50 {
            if let Some(e) = outbox.lock().unwrap().first().cloned() {
                found = Some(e);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        found.expect("email de reset capturé")
    };
    let token = email
        .body
        .split("token=")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();

    let reset = post_json(
        router(state.clone()),
        "/password/reset",
        &format!(r#"{{"token": "{token}", "new_password": "Mdp-Tout-Neuf1"}}"#),
        &[],
    )
    .await;
    assert_eq!(reset.status, StatusCode::OK);

    login_token_with(&state, "oubli@custhome.fr", "Mdp-Tout-Neuf1").await;
    let ancien = post_json(
        router(state.clone()),
        "/login",
        r#"{"email": "oubli@custhome.fr", "password": "Example-Forgot-Soon-1"}"#,
        &[],
    )
    .await;
    assert_eq!(ancien.status, StatusCode::UNAUTHORIZED);

    let dead = post_json(
        router(state),
        "/refresh",
        "",
        &[("Cookie", &format!("ch_refresh={old_refresh}"))],
    )
    .await;
    assert_eq!(
        dead.status,
        StatusCode::UNAUTHORIZED,
        "les sessions ouvertes avant le reset doivent tomber"
    );

    db.drop().await.unwrap();
}

#[tokio::test]
async fn whitelist_administree_de_bout_en_bout() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_admin(&state, "root@custhome.fr").await;
    let admin = login_token(&state, "root@custhome.fr").await;

    let register = post_json(
        router(state.clone()),
        "/register",
        r#"{"name": "Fixe", "email": "fixe@custhome.fr", "password": "Mdp-Poste-Fixe1!", "accepted_terms_version": "v1"}"#,
        &[],
    )
    .await;
    let user_id = register.body["user_id"].as_str().unwrap().to_string();
    activate_user(&db, "fixe@custhome.fr").await;
    state
        .roles
        .ensure_portal_roles(&state.settings.config.portals)
        .await
        .unwrap();

    put_json_auth(
        &state,
        &format!("/users/{user_id}/roles"),
        &admin,
        r#"{"roles": ["home"]}"#,
    )
    .await;
    let login_body = r#"{"email": "fixe@custhome.fr", "password": "Mdp-Poste-Fixe1!"}"#;

    let apprentissage = post_json(router(state.clone()), "/login", login_body, &[]).await;
    assert_eq!(apprentissage.status, StatusCode::OK);
    let secret = secret_appareil_pose(&apprentissage).expect("cookie d'appareil posé");

    let (status, _) = put_json_auth(
        &state,
        &format!("/users/{user_id}/whitelist"),
        &admin,
        r#"{"whitelist_only": true}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let hors = post_json(router(state.clone()), "/login", login_body, &[]).await;
    assert_eq!(hors.status, StatusCode::FORBIDDEN);
    assert_eq!(hors.body["error"], "device_not_allowed");

    let login = post_json(
        router(state.clone()),
        "/login",
        login_body,
        &[("cookie", &cookie_appareil(&secret))],
    )
    .await;
    assert_eq!(login.status, StatusCode::OK);
    let access = login.body["access_token"].as_str().unwrap().to_string();
    let refresh = refresh_token_from_cookies(&login.set_cookies);

    let ok = get(
        router(state.clone()),
        "/validate",
        &[
            ("Authorization", &format!("Bearer {access}")),
            (PORTAL_HEADER, "portail_home"),
            (CLIENT_IP_HEADER, "203.0.113.9"),
        ],
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK);

    let refus = post_json(
        router(state.clone()),
        "/refresh",
        "",
        &[("Cookie", &format!("ch_refresh={refresh}"))],
    )
    .await;
    assert_eq!(
        refus.status,
        StatusCode::UNAUTHORIZED,
        "rotation sans cookie d'appareil refusée"
    );

    let accepte = post_json(
        router(state.clone()),
        "/refresh",
        "",
        &[(
            "Cookie",
            &format!("ch_refresh={refresh}; {}", cookie_appareil(&secret)),
        )],
    )
    .await;
    assert_eq!(accepte.status, StatusCode::OK);

    db.drop().await.unwrap();
}
