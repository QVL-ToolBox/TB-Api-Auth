mod common;

use auth::testing::{CLIENT_IP_HEADER, router};
use axum::http::StatusCode;
use common::*;
use mongodb::bson::doc;
use std::collections::HashMap;

const LOGIN_BODY: &str = r#"{"email": "martin@test.fr", "password": "Bon-Mot-De-Passe1"}"#;
const WHITELIST_BODY: &str = r#"{"email": "secure@test.fr", "password": "Bon-Mot-De-Passe1"}"#;

#[tokio::test]
async fn login_valide_200_token_et_cookie() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_user(&state, "martin@test.fr", roles(&[("portail_a", "admin")])).await;

    let response = post_json(
        router(state.clone()),
        "/login",
        r#"{"email": "Martin@Test.FR", "password": "Bon-Mot-De-Passe1"}"#,
        &[],
    )
    .await;

    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body["token_type"], "Bearer");
    assert_eq!(response.body["expires_in"], 15 * 60);

    let claims = state
        .jwt
        .validate(response.body["access_token"].as_str().unwrap())
        .unwrap();
    assert_eq!(claims.roles, vec!["admin".to_string()]);

    let cookie = response.set_cookie.expect("Set-Cookie présent");
    assert!(cookie.starts_with(&format!("{ACCESS_COOKIE}=")));
    assert!(cookie.contains("HttpOnly"));
    assert!(cookie.contains("SameSite=Lax"));
    assert!(cookie.contains("Max-Age=900"));
    assert!(!cookie.contains("Secure"));

    db.drop().await.unwrap();
}

#[tokio::test]
async fn cookie_secure_quand_configure() {
    let db = test_db().await;
    let state = test_state_with(&db, true, HashMap::new()).await;
    seed_user(&state, "martin@test.fr", HashMap::new()).await;

    let response = post_json(router(state), "/login", LOGIN_BODY, &[]).await;
    assert!(response.set_cookie.unwrap().contains("; Secure"));

    db.drop().await.unwrap();
}

#[tokio::test]
async fn reponse_401_strictement_identique_email_inconnu_ou_mdp_faux() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_user(&state, "martin@test.fr", HashMap::new()).await;

    let inconnu = post_json(
        router(state.clone()),
        "/login",
        r#"{"email": "inconnu@test.fr", "password": "peu-importe"}"#,
        &[],
    )
    .await;
    let mauvais_mdp = post_json(
        router(state),
        "/login",
        r#"{"email": "martin@test.fr", "password": "mauvais-mot-de-passe"}"#,
        &[],
    )
    .await;

    assert_eq!(inconnu.status, StatusCode::UNAUTHORIZED);
    assert_eq!(mauvais_mdp.status, StatusCode::UNAUTHORIZED);
    assert_eq!(inconnu.body, mauvais_mdp.body);
    assert_eq!(inconnu.set_cookie, None);
    assert_eq!(mauvais_mdp.set_cookie, None);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn whitelist_appareil_reconnu_200() {
    let db = test_db().await;
    let state = test_state(&db).await;
    let (_, secrets) = seed_whitelist_user(&state, "secure@test.fr", &["Chrome sur Windows"]).await;

    let response = post_json(
        router(state.clone()),
        "/login",
        WHITELIST_BODY,
        &[("cookie", &cookie_appareil(&secrets[0]))],
    )
    .await;

    assert_eq!(response.status, StatusCode::OK);
    state
        .jwt
        .validate(response.body["access_token"].as_str().unwrap())
        .unwrap();

    db.drop().await.unwrap();
}

#[tokio::test]
async fn whitelist_appareil_reconnu_meme_depuis_un_autre_reseau() {
    let db = test_db().await;
    let state = test_state(&db).await;
    let (_, secrets) = seed_whitelist_user(&state, "secure@test.fr", &["Safari sur iPhone"]).await;
    let cookie = cookie_appareil(&secrets[0]);

    for adresse in [
        "2a01:e0a:edb:c3f0::1",
        "2a02:8440:9999:1::42",
        "203.0.113.7",
    ] {
        let response = post_json(
            router(state.clone()),
            "/login",
            WHITELIST_BODY,
            &[("cookie", &cookie), (CLIENT_IP_HEADER, adresse)],
        )
        .await;
        assert_eq!(response.status, StatusCode::OK, "depuis {adresse}");
    }

    db.drop().await.unwrap();
}

#[tokio::test]
async fn whitelist_appareil_inconnu_403_device() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_whitelist_user(&state, "secure@test.fr", &["Chrome sur Windows"]).await;

    let sans_cookie = post_json(router(state.clone()), "/login", WHITELIST_BODY, &[]).await;
    let cookie_etranger = post_json(
        router(state.clone()),
        "/login",
        WHITELIST_BODY,
        &[("cookie", &cookie_appareil("secret-d-un-autre-appareil"))],
    )
    .await;
    let mauvais_mdp = post_json(
        router(state),
        "/login",
        r#"{"email": "secure@test.fr", "password": "mauvais"}"#,
        &[],
    )
    .await;

    assert_eq!(sans_cookie.status, StatusCode::FORBIDDEN);
    assert_eq!(sans_cookie.body["error"], "device_not_allowed");
    assert_eq!(cookie_etranger.status, StatusCode::FORBIDDEN);
    assert_eq!(cookie_etranger.body["error"], "device_not_allowed");
    assert_eq!(mauvais_mdp.status, StatusCode::UNAUTHORIZED);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn un_compte_verrouille_n_apprend_pas_l_appareil_refuse() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_whitelist_user(&state, "secure@test.fr", &["Chrome sur Windows"]).await;

    post_json(router(state.clone()), "/login", WHITELIST_BODY, &[]).await;

    let user = state
        .users
        .find_by_email("secure@test.fr")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        user.devices.len(),
        1,
        "aucun appareil ne doit s'être ajouté"
    );

    db.drop().await.unwrap();
}

#[tokio::test]
async fn login_hors_verrouillage_apprend_l_appareil_et_pose_le_cookie() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_user(&state, "martin@test.fr", HashMap::new()).await;

    let response = post_json(
        router(state.clone()),
        "/login",
        LOGIN_BODY,
        &[
            (CLIENT_IP_HEADER, "203.0.113.7"),
            (
                "user-agent",
                "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0 Safari/537.36",
            ),
        ],
    )
    .await;
    assert_eq!(response.status, StatusCode::OK);

    let secret = secret_appareil_pose(&response).expect("cookie d'appareil posé");
    assert!(!secret.is_empty());

    let user = state
        .users
        .find_by_email("martin@test.fr")
        .await
        .unwrap()
        .unwrap();
    assert!(!user.whitelist_only);
    assert_eq!(user.devices.len(), 1);
    assert_eq!(user.devices[0].label, "Chrome sur Windows");
    assert_eq!(user.devices[0].last_ip.as_deref(), Some("203.0.113.7"));
    assert_ne!(user.devices[0].secret_hash, secret);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn un_appareil_deja_connu_n_est_pas_reappris() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_user(&state, "martin@test.fr", HashMap::new()).await;

    let premiere = post_json(router(state.clone()), "/login", LOGIN_BODY, &[]).await;
    let secret = secret_appareil_pose(&premiere).expect("cookie posé au premier login");

    let seconde = post_json(
        router(state.clone()),
        "/login",
        LOGIN_BODY,
        &[("cookie", &cookie_appareil(&secret))],
    )
    .await;
    assert_eq!(seconde.status, StatusCode::OK);
    assert_eq!(
        secret_appareil_pose(&seconde),
        None,
        "un appareil déjà connu ne doit pas se voir reposer un cookie"
    );

    let user = state
        .users
        .find_by_email("martin@test.fr")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(user.devices.len(), 1);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn deux_navigateurs_font_deux_appareils() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_user(&state, "martin@test.fr", HashMap::new()).await;

    let premier = post_json(router(state.clone()), "/login", LOGIN_BODY, &[]).await;
    let second = post_json(router(state.clone()), "/login", LOGIN_BODY, &[]).await;

    let secret_premier = secret_appareil_pose(&premier).unwrap();
    let secret_second = secret_appareil_pose(&second).unwrap();
    assert_ne!(secret_premier, secret_second);

    let user = state
        .users
        .find_by_email("martin@test.fr")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(user.devices.len(), 2);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn user_sans_whitelist_non_impacte() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_user(&state, "martin@test.fr", HashMap::new()).await;

    let response = post_json(router(state.clone()), "/login", LOGIN_BODY, &[]).await;

    assert_eq!(response.status, StatusCode::OK);
    state
        .jwt
        .validate(response.body["access_token"].as_str().unwrap())
        .unwrap();

    db.drop().await.unwrap();
}

#[tokio::test]
async fn payload_invalide_400() {
    let db = test_db().await;
    let state = test_state(&db).await;

    let response = post_json(router(state), "/login", "pas du json", &[]).await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response.body["error"], "bad_request");

    db.drop().await.unwrap();
}

#[tokio::test]
async fn login_compte_en_attente_refuse_403() {
    let db = test_db().await;
    let state = test_state(&db).await;

    post_json(
        router(state.clone()),
        "/register",
        r#"{"name": "Attente", "email": "attente@test.fr", "password": "Bon-Mot-De-Passe1", "accepted_terms_version": "v1"}"#,
        &[],
    )
    .await;

    let response = post_json(
        router(state),
        "/login",
        r#"{"email": "attente@test.fr", "password": "Bon-Mot-De-Passe1"}"#,
        &[],
    )
    .await;

    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert_eq!(response.body["error"], "account_pending");
    assert_eq!(response.set_cookie, None);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn login_compte_desactive_refuse_403() {
    let db = test_db().await;
    let state = test_state(&db).await;
    let user = seed_user(&state, "off@test.fr", HashMap::new()).await;

    db.collection::<mongodb::bson::Document>("users")
        .update_one(
            doc! { "_id": user.id.unwrap() },
            doc! { "$set": { "status": "disabled" } },
        )
        .await
        .unwrap();

    let response = post_json(
        router(state),
        "/login",
        r#"{"email": "off@test.fr", "password": "Bon-Mot-De-Passe1"}"#,
        &[],
    )
    .await;

    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert_eq!(response.body["error"], "account_disabled");

    db.drop().await.unwrap();
}

#[tokio::test]
async fn login_apres_validation_200() {
    let db = test_db().await;
    let state = test_state(&db).await;

    post_json(
        router(state.clone()),
        "/register",
        r#"{"name": "Valide", "email": "valide@test.fr", "password": "Bon-Mot-De-Passe1", "accepted_terms_version": "v1"}"#,
        &[],
    )
    .await;
    activate_user(&db, "valide@test.fr").await;

    let response = post_json(
        router(state),
        "/login",
        r#"{"email": "valide@test.fr", "password": "Bon-Mot-De-Passe1"}"#,
        &[],
    )
    .await;

    assert_eq!(response.status, StatusCode::OK);
    assert!(response.body["access_token"].is_string());

    db.drop().await.unwrap();
}
