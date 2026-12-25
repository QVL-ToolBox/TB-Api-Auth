mod common;
mod qvl_us108_support;
mod qvl_us111_support;

use auth::testing::{
    AccountConfig, AppState, Config, Environment, PORTAL_HEADER, Portal, PortalConfig, router,
};
use axum::http::{Method, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use qvl_us108_support::*;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const EMAIL: &str = "partant@test.fr";
const AUDIENCE: &str = "hb-portal-roadeo";

#[derive(Debug)]
struct Seen {
    token: String,
    during_call: StatusCode,
    own_profile: StatusCode,
    administration: StatusCode,
}

fn claims(token: &str) -> Value {
    let payload = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

async fn validate(state: &AppState, token: &str) -> StatusCode {
    get(
        router(state.clone()),
        "/validate",
        &[
            ("Authorization", &format!("Bearer {token}")),
            (PORTAL_HEADER, "portail_roadeo"),
        ],
    )
    .await
    .status
}

fn config(gateway_url: String) -> Config {
    let portal = |name: &str, audience: &str, path: Option<&str>| PortalConfig {
        name: Portal::from(name),
        audience: audience.to_string(),
        open: false,
        personal_data_path: path.map(str::to_string),
    };
    Config {
        portals: vec![
            portal("admin", AUDIENCE_ADMIN, None),
            portal("roadeo", AUDIENCE, Some("/api/roadeo/me")),
        ],
        account: Some(AccountConfig {
            gateway_url: Some(gateway_url),
        }),
        ..test_config(Environment::Dev, false, Vec::new())
    }
}

async fn application(listener: TcpListener, state: AppState, seen: Arc<Mutex<Vec<Seen>>>) {
    while let Ok((mut stream, _)) = listener.accept().await {
        let mut raw = Vec::new();
        let mut chunk = [0u8; 4096];
        while !raw.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut chunk).await.unwrap();
            assert!(read > 0);
            raw.extend_from_slice(&chunk[..read]);
        }
        let text = String::from_utf8_lossy(&raw).to_string();
        let token = text
            .split("Bearer ")
            .nth(1)
            .unwrap()
            .split("\r\n")
            .next()
            .unwrap()
            .to_string();
        let during_call = validate(&state, &token).await;
        let (own_profile, _) = admin_call(&state, Method::GET, "/me", &token, None).await;
        let (administration, _) = admin_call(&state, Method::GET, "/users", &token, None).await;
        seen.lock().unwrap().push(Seen {
            token,
            during_call,
            own_profile,
            administration,
        });
        stream
            .write_all(b"HTTP/1.1 204 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    }
}

async fn admin_deletes_an_account_that_is(status: &str) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let db = test_db().await;
    let state = state_for_config(&db, config(url));
    state.users.ensure_indexes().await.unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    tokio::spawn(application(listener, state.clone(), seen.clone()));
    let admin = admin_with_token(&state, &db, "admin@test.fr").await;
    let id = qvl_us111_support::seed_active_user_with_roles(&state, &db, EMAIL, &["roadeo"]).await;
    let ordinary = login_token(&state, EMAIL).await;
    assert_eq!(validate(&state, &ordinary).await, StatusCode::OK);
    set_status_in_db(&db, id, status).await;
    assert_eq!(validate(&state, &ordinary).await, StatusCode::UNAUTHORIZED);

    let (code, body) = delete_user(&state, &admin.token, &id.to_hex()).await;

    assert_eq!(code, StatusCode::NO_CONTENT, "{status} : {body}");
    assert!(user_document(&db, id).await.is_none());
    let erasure = {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].during_call, StatusCode::OK, "{status}");
        assert_eq!(seen[0].own_profile, StatusCode::UNAUTHORIZED);
        assert_eq!(seen[0].administration, StatusCode::UNAUTHORIZED);
        assert_eq!(claims(&seen[0].token)["erasure"], json!(true));
        seen[0].token.clone()
    };
    assert_eq!(validate(&state, &erasure).await, StatusCode::UNAUTHORIZED);
    assert_eq!(validate(&state, &ordinary).await, StatusCode::UNAUTHORIZED);
    let (code, _) = admin_call(&state, Method::GET, "/users", &erasure, None).await;
    assert!(code.is_client_error(), "{code}");
    db.drop().await.unwrap();
}

#[tokio::test]
async fn un_admin_supprime_un_compte_desactive() {
    admin_deletes_an_account_that_is("disabled").await;
}

#[tokio::test]
async fn un_admin_supprime_un_compte_en_attente() {
    admin_deletes_an_account_that_is("pending_validation").await;
}

#[tokio::test]
async fn aucune_route_publique_ne_delivre_ni_n_accepte_un_jeton_d_effacement_fabrique() {
    let db = test_db().await;
    let state = state_for_config(&db, config("http://127.0.0.1:1".to_string()));
    state.users.ensure_indexes().await.unwrap();
    let id = qvl_us111_support::seed_active_user_with_roles(&state, &db, EMAIL, &["roadeo"]).await;
    let login = post_json(
        router(state.clone()),
        "/login",
        &json!({ "email": EMAIL, "password": PASSWORD, "erasure": true }).to_string(),
        &[],
    )
    .await;
    assert_eq!(login.status, StatusCode::OK);
    let access = login.body["access_token"].as_str().unwrap().to_string();
    let renewed = refresh(&state, &refresh_token_from_cookies(&login.set_cookies)).await;
    assert_eq!(renewed.status, StatusCode::OK);
    for token in [&access, renewed.body["access_token"].as_str().unwrap()] {
        assert!(claims(token).get("erasure").is_none(), "{}", claims(token));
    }
    let refresh_token = refresh_token_from_cookies(&renewed.set_cookies);
    set_status_in_db(&db, id, "disabled").await;

    assert_eq!(validate(&state, &access).await, StatusCode::UNAUTHORIZED);
    assert!(!refresh(&state, &refresh_token).await.status.is_success());
    let relog = post_json(
        router(state.clone()),
        "/login",
        &json!({ "email": EMAIL, "password": PASSWORD }).to_string(),
        &[],
    )
    .await;
    assert_eq!(relog.status, StatusCode::FORBIDDEN);
    let mut forged = claims(&access);
    forged["erasure"] = json!(true);
    let parts: Vec<&str> = access.split('.').collect();
    let payload = URL_SAFE_NO_PAD.encode(forged.to_string());
    let tampered = format!("{}.{payload}.{}", parts[0], parts[2]);
    let unsigned = format!(
        "{}.{payload}.",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#)
    );
    let foreign = jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        &forged,
        &jsonwebtoken::EncodingKey::from_secret(b"un-autre-secret-suffisamment-long!!!!!!!"),
    )
    .unwrap();
    for token in [tampered, unsigned, foreign] {
        assert_eq!(validate(&state, &token).await, StatusCode::UNAUTHORIZED);
    }
    db.drop().await.unwrap();
}
