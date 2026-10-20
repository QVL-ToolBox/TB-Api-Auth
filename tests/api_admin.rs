mod common;

use auth::testing::{PORTAL_HEADER, hash_secure_token, router};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::*;
use std::collections::HashMap;

async fn put_json(
    state: &auth::testing::AppState,
    path: &str,
    token: &str,
    body: &str,
) -> (StatusCode, serde_json::Value) {
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let response = router(state.clone())
        .oneshot(
            Request::put(path)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

async fn delete_json(
    state: &auth::testing::AppState,
    path: &str,
    token: &str,
) -> (StatusCode, serde_json::Value) {
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let response = router(state.clone())
        .oneshot(
            Request::delete(path)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

async fn delete_auth(state: &auth::testing::AppState, path: &str, token: &str) -> StatusCode {
    use tower::ServiceExt;
    let response = router(state.clone())
        .oneshot(
            Request::delete(path)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    response.status()
}

#[tokio::test]
async fn acces_refuse_aux_non_admins() {
    let db = test_db().await;
    let state = test_state(&db).await;
    let user = seed_user(&state, "simple@test.fr", HashMap::new()).await;
    let token = login_token(&state, "simple@test.fr").await;
    let target = user.id.unwrap().to_hex();

    let auth = format!("Bearer {token}");
    let list = get(router(state.clone()), "/users", &[("Authorization", &auth)]).await;
    assert_eq!(list.status, StatusCode::FORBIDDEN);

    let (roles_status, _) = put_json(
        &state,
        &format!("/users/{target}/roles"),
        &token,
        r#"{"roles": ["admin"]}"#,
    )
    .await;
    assert_eq!(roles_status, StatusCode::FORBIDDEN);

    let (wl_status, _) = put_json(
        &state,
        &format!("/users/{target}/whitelist"),
        &token,
        r#"{"whitelist_only": false}"#,
    )
    .await;
    assert_eq!(wl_status, StatusCode::FORBIDDEN);

    let anonyme = get(router(state), "/users", &[]).await;
    assert_eq!(anonyme.status, StatusCode::UNAUTHORIZED);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn liste_paginee_sans_hash_avec_filtre_email() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_admin(&state, "root@test.fr").await;
    for i in 1..=3 {
        seed_user(&state, &format!("user{i}@test.fr"), HashMap::new()).await;
    }
    let token = login_token(&state, "root@test.fr").await;
    let auth = format!("Bearer {token}");

    let page1 = get(
        router(state.clone()),
        "/users?page=1&limit=2",
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(page1.status, StatusCode::OK);
    assert_eq!(page1.body["total"], 4);
    assert_eq!(page1.body["users"].as_array().unwrap().len(), 2);
    assert!(
        !page1.body.to_string().contains("password"),
        "jamais de hash dans la liste"
    );

    let page3 = get(
        router(state.clone()),
        "/users?page=3&limit=2",
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(page3.body["users"].as_array().unwrap().len(), 0);

    let filtre = get(
        router(state),
        "/users?email=user2@test.fr",
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(filtre.body["total"], 1);
    assert_eq!(filtre.body["users"][0]["email"], "user2@test.fr");

    db.drop().await.unwrap();
}

#[tokio::test]
async fn attribution_de_roles_visible_au_validate_apres_relogin() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_admin(&state, "root@test.fr").await;
    let user = seed_user(&state, "martin@test.fr", HashMap::new()).await;
    let admin_token = login_token(&state, "root@test.fr").await;
    let target = user.id.unwrap().to_hex();

    seed_role(&state, "user").await;
    seed_role(&state, "admin").await;

    let avant = login_token(&state, "martin@test.fr").await;
    let refus = get(
        router(state.clone()),
        "/validate",
        &[
            ("Authorization", &format!("Bearer {avant}")),
            (PORTAL_HEADER, "portail_admin"),
        ],
    )
    .await;
    assert_eq!(refus.status, StatusCode::FORBIDDEN);

    let (status, body) = put_json(
        &state,
        &format!("/users/{target}/roles"),
        &admin_token,
        r#"{"roles": ["user", "admin"]}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["roles"][0], "user");

    let apres = login_token(&state, "martin@test.fr").await;
    let acces = get(
        router(state.clone()),
        "/validate",
        &[
            ("Authorization", &format!("Bearer {apres}")),
            (PORTAL_HEADER, "portail_admin"),
        ],
    )
    .await;
    assert_eq!(acces.status, StatusCode::OK);
    assert_eq!(acces.body["role"], "user,admin");

    put_json(
        &state,
        &format!("/users/{target}/roles"),
        &admin_token,
        r#"{"roles": []}"#,
    )
    .await;
    let retire = login_token(&state, "martin@test.fr").await;
    let refus2 = get(
        router(state),
        "/validate",
        &[
            ("Authorization", &format!("Bearer {retire}")),
            (PORTAL_HEADER, "portail_admin"),
        ],
    )
    .await;
    assert_eq!(refus2.status, StatusCode::FORBIDDEN);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn roles_invalides_400_et_cible_inconnue_404() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_admin(&state, "root@test.fr").await;
    let user = seed_user(&state, "martin@test.fr", HashMap::new()).await;
    let token = login_token(&state, "root@test.fr").await;
    let target = user.id.unwrap().to_hex();
    seed_role(&state, "user").await;

    for body in [r#"{"roles": [""]}"#, r#"{"roles": ["  "]}"#] {
        let (status, _) = put_json(&state, &format!("/users/{target}/roles"), &token, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "body : {body}");
    }

    for id in ["aaaaaaaaaaaaaaaaaaaaaaaa", "pas-un-id"] {
        let (status, _) = put_json(
            &state,
            &format!("/users/{id}/roles"),
            &token,
            r#"{"roles": ["user"]}"#,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "id : {id}");
    }

    db.drop().await.unwrap();
}

#[tokio::test]
async fn whitelist_activee_par_l_admin_s_applique_au_login() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_admin(&state, "root@test.fr").await;
    let user = seed_user(&state, "martin@test.fr", HashMap::new()).await;
    let admin_token = login_token(&state, "root@test.fr").await;
    let target = user.id.unwrap().to_hex();
    let login_body = r#"{"email": "martin@test.fr", "password": "Bon-Mot-De-Passe1"}"#;

    let apprentissage = post_json(router(state.clone()), "/login", login_body, &[]).await;
    let secret = secret_appareil_pose(&apprentissage).expect("cookie d'appareil posé");

    let (status, body) = put_json(
        &state,
        &format!("/users/{target}/whitelist"),
        &admin_token,
        r#"{"whitelist_only": true}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["whitelist_only"], true);
    assert_eq!(body["devices"].as_array().unwrap().len(), 1);

    let appareil_connu = post_json(
        router(state.clone()),
        "/login",
        login_body,
        &[("cookie", &cookie_appareil(&secret))],
    )
    .await;
    assert_eq!(appareil_connu.status, StatusCode::OK);

    let autre_appareil = post_json(router(state), "/login", login_body, &[]).await;
    assert_eq!(autre_appareil.status, StatusCode::FORBIDDEN);
    assert_eq!(autre_appareil.body["error"], "device_not_allowed");

    db.drop().await.unwrap();
}

#[tokio::test]
async fn verrouiller_sans_appareil_reconnu_refuse_400() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_admin(&state, "root@test.fr").await;
    let user = seed_user(&state, "martin@test.fr", HashMap::new()).await;
    let token = login_token(&state, "root@test.fr").await;
    let target = user.id.unwrap().to_hex();

    let (status, _) = put_json(
        &state,
        &format!("/users/{target}/whitelist"),
        &token,
        r#"{"whitelist_only": true}"#,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn revoquer_un_appareil_lui_ferme_la_porte() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_admin(&state, "root@test.fr").await;
    let user = seed_user(&state, "martin@test.fr", HashMap::new()).await;
    let admin_token = login_token(&state, "root@test.fr").await;
    let target = user.id.unwrap().to_hex();
    let login_body = r#"{"email": "martin@test.fr", "password": "Bon-Mot-De-Passe1"}"#;

    let garde = post_json(router(state.clone()), "/login", login_body, &[]).await;
    let perdu = post_json(router(state.clone()), "/login", login_body, &[]).await;
    let secret_garde = secret_appareil_pose(&garde).unwrap();
    let secret_perdu = secret_appareil_pose(&perdu).unwrap();

    let profil = state
        .users
        .find_by_email("martin@test.fr")
        .await
        .unwrap()
        .unwrap();
    let empreinte_perdue = hash_secure_token(&secret_perdu);
    let id_perdu = profil
        .device_par_empreinte(&empreinte_perdue)
        .unwrap()
        .id
        .clone();

    let (status, _) = put_json(
        &state,
        &format!("/users/{target}/whitelist"),
        &admin_token,
        r#"{"whitelist_only": true}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = delete_json(
        &state,
        &format!("/users/{target}/devices/{id_perdu}"),
        &admin_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["devices"].as_array().unwrap().len(), 1);

    let refuse = post_json(
        router(state.clone()),
        "/login",
        login_body,
        &[("cookie", &cookie_appareil(&secret_perdu))],
    )
    .await;
    assert_eq!(refuse.status, StatusCode::FORBIDDEN);

    let accepte = post_json(
        router(state),
        "/login",
        login_body,
        &[("cookie", &cookie_appareil(&secret_garde))],
    )
    .await;
    assert_eq!(accepte.status, StatusCode::OK);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn revoquer_le_dernier_appareil_d_un_compte_verrouille_refuse_400() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_admin(&state, "root@test.fr").await;
    let user = seed_user(&state, "martin@test.fr", HashMap::new()).await;
    let admin_token = login_token(&state, "root@test.fr").await;
    let target = user.id.unwrap().to_hex();
    let login_body = r#"{"email": "martin@test.fr", "password": "Bon-Mot-De-Passe1"}"#;

    post_json(router(state.clone()), "/login", login_body, &[]).await;
    put_json(
        &state,
        &format!("/users/{target}/whitelist"),
        &admin_token,
        r#"{"whitelist_only": true}"#,
    )
    .await;

    let profil = state
        .users
        .find_by_email("martin@test.fr")
        .await
        .unwrap()
        .unwrap();
    let seul = profil.devices[0].id.clone();

    let (status, _) = delete_json(
        &state,
        &format!("/users/{target}/devices/{seul}"),
        &admin_token,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn portal_admin_non_super_a_acces() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_user(
        &state,
        "padmin@test.fr",
        roles(&[("portail_admin", "admin")]),
    )
    .await;
    let token = login_token(&state, "padmin@test.fr").await;

    let list = get(
        router(state),
        "/users",
        &[("Authorization", &format!("Bearer {token}"))],
    )
    .await;
    assert_eq!(list.status, StatusCode::OK);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn activation_desactivation_via_status_pilote_le_login() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_admin(&state, "root@test.fr").await;
    let admin = login_token(&state, "root@test.fr").await;

    let register = post_json(
        router(state.clone()),
        "/register",
        r#"{"name": "Pending", "email": "pending@test.fr", "password": "Bon-Mot-De-Passe1", "accepted_terms_version": "v1"}"#,
        &[],
    )
    .await;
    let target = register.body["user_id"].as_str().unwrap().to_string();
    let login_body = r#"{"email": "pending@test.fr", "password": "Bon-Mot-De-Passe1"}"#;

    let avant = post_json(router(state.clone()), "/login", login_body, &[]).await;
    assert_eq!(avant.status, StatusCode::FORBIDDEN);
    assert_eq!(avant.body["error"], "account_pending");

    let (status, body) = put_json(
        &state,
        &format!("/users/{target}/status"),
        &admin,
        r#"{"status": "active"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "active");

    let ok = post_json(router(state.clone()), "/login", login_body, &[]).await;
    assert_eq!(ok.status, StatusCode::OK);

    let (status, _) = put_json(
        &state,
        &format!("/users/{target}/status"),
        &admin,
        r#"{"status": "disabled"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let apres = post_json(router(state), "/login", login_body, &[]).await;
    assert_eq!(apres.status, StatusCode::FORBIDDEN);
    assert_eq!(apres.body["error"], "account_disabled");

    db.drop().await.unwrap();
}

#[tokio::test]
async fn liste_des_comptes_en_attente() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_admin(&state, "root@test.fr").await;
    seed_user(&state, "actif@test.fr", HashMap::new()).await;
    let admin = login_token(&state, "root@test.fr").await;

    for email in ["p1@test.fr", "p2@test.fr"] {
        post_json(
            router(state.clone()),
            "/register",
            &format!(r#"{{"name": "Test", "email": "{email}", "password": "Bon-Mot-De-Passe1", "accepted_terms_version": "v1"}}"#),
            &[],
        )
        .await;
    }

    let pending = get(
        router(state),
        "/users/pending",
        &[("Authorization", &format!("Bearer {admin}"))],
    )
    .await;
    assert_eq!(pending.status, StatusCode::OK);
    assert_eq!(pending.body["total"], 2);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn get_un_compte_et_404() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_admin(&state, "root@test.fr").await;
    let user = seed_user(&state, "cible@test.fr", HashMap::new()).await;
    let admin = login_token(&state, "root@test.fr").await;
    let auth = format!("Bearer {admin}");
    let target = user.id.unwrap().to_hex();

    let found = get(
        router(state.clone()),
        &format!("/users/{target}"),
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(found.status, StatusCode::OK);
    assert_eq!(found.body["email"], "cible@test.fr");
    assert_eq!(found.body["status"], "active");

    let inconnu = get(
        router(state),
        "/users/aaaaaaaaaaaaaaaaaaaaaaaa",
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(inconnu.status, StatusCode::NOT_FOUND);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn modification_email_par_admin_et_conflit() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_admin(&state, "root@test.fr").await;
    let user = seed_user(&state, "avant@test.fr", HashMap::new()).await;
    seed_user(&state, "occupe@test.fr", HashMap::new()).await;
    let admin = login_token(&state, "root@test.fr").await;
    let target = user.id.unwrap().to_hex();

    let (status, body) = put_json(
        &state,
        &format!("/users/{target}"),
        &admin,
        r#"{"name": "Apres", "email": "Apres@Test.FR"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["email"], "apres@test.fr");

    let (conflit, _) = put_json(
        &state,
        &format!("/users/{target}"),
        &admin,
        r#"{"name": "Occupe", "email": "occupe@test.fr"}"#,
    )
    .await;
    assert_eq!(conflit, StatusCode::CONFLICT);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn suppression_compte_empeche_le_login() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_admin(&state, "root@test.fr").await;
    let user = seed_user(&state, "asupprimer@test.fr", HashMap::new()).await;
    let admin = login_token(&state, "root@test.fr").await;
    let target = user.id.unwrap().to_hex();

    let suppr = delete_auth(&state, &format!("/users/{target}"), &admin).await;
    assert_eq!(suppr, StatusCode::NO_CONTENT);

    let login = post_json(
        router(state.clone()),
        "/login",
        r#"{"email": "asupprimer@test.fr", "password": "Bon-Mot-De-Passe1"}"#,
        &[],
    )
    .await;
    assert_eq!(login.status, StatusCode::UNAUTHORIZED);

    let encore = delete_auth(&state, &format!("/users/{target}"), &admin).await;
    assert_eq!(encore, StatusCode::NOT_FOUND);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn reinitialisation_mot_de_passe_par_admin() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_admin(&state, "root@test.fr").await;
    let user = seed_user(&state, "user@test.fr", HashMap::new()).await;
    let admin = login_token(&state, "root@test.fr").await;
    let target = user.id.unwrap().to_hex();

    let (court, _) = put_json(
        &state,
        &format!("/users/{target}/password"),
        &admin,
        r#"{"password": "court"}"#,
    )
    .await;
    assert_eq!(court, StatusCode::BAD_REQUEST);

    let (ok, _) = put_json(
        &state,
        &format!("/users/{target}/password"),
        &admin,
        r#"{"password": "Example-New-Password-1"}"#,
    )
    .await;
    assert_eq!(ok, StatusCode::NO_CONTENT);

    let ancien = post_json(
        router(state.clone()),
        "/login",
        r#"{"email": "user@test.fr", "password": "Bon-Mot-De-Passe1"}"#,
        &[],
    )
    .await;
    assert_eq!(ancien.status, StatusCode::UNAUTHORIZED);

    let nouveau = post_json(
        router(state),
        "/login",
        r#"{"email": "user@test.fr", "password": "Example-New-Password-1"}"#,
        &[],
    )
    .await;
    assert_eq!(nouveau.status, StatusCode::OK);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn status_invalide_400_et_cible_inconnue_404() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_admin(&state, "root@test.fr").await;
    let user = seed_user(&state, "cible@test.fr", HashMap::new()).await;
    let admin = login_token(&state, "root@test.fr").await;
    let target = user.id.unwrap().to_hex();

    let (mauvais, _) = put_json(
        &state,
        &format!("/users/{target}/status"),
        &admin,
        r#"{"status": "n_importe_quoi"}"#,
    )
    .await;
    assert_eq!(mauvais, StatusCode::BAD_REQUEST);

    let (inconnu, _) = put_json(
        &state,
        "/users/aaaaaaaaaaaaaaaaaaaaaaaa/status",
        &admin,
        r#"{"status": "active"}"#,
    )
    .await;
    assert_eq!(inconnu, StatusCode::NOT_FOUND);

    db.drop().await.unwrap();
}
