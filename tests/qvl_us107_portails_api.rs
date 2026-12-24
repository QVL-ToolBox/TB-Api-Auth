mod common;

use auth::testing::{AppState, Environment, Portal, PortalConfig, router};
use axum::http::StatusCode;
use common::*;
use mongodb::Database;
use std::collections::{BTreeSet, HashMap};

const COMPTA_AUDIENCE: &str = "qvl-api-compta";
const ADMIN_EMAIL: &str = "admin@test.fr";

fn portals_with_compta_without_budgy() -> Vec<PortalConfig> {
    let mut portals: Vec<PortalConfig> = test_portals()
        .into_iter()
        .filter(|portal| portal.name.to_string() != "budgy")
        .collect();
    portals.push(PortalConfig {
        name: Portal::from("compta"),
        audience: COMPTA_AUDIENCE.to_string(),
        open: false,
        personal_data_path: None,
    });
    portals
}

async fn compta_state(db: &Database) -> AppState {
    let mut config = test_config(Environment::Dev, false, Vec::new());
    config.portals = portals_with_compta_without_budgy();
    let state = state_for_config(db, config);
    state.users.ensure_indexes().await.unwrap();
    state.roles.ensure_indexes().await.unwrap();
    state
}

async fn admin_bearer(state: &AppState) -> String {
    seed_admin(state, ADMIN_EMAIL).await;
    format!("Bearer {}", login_token(state, ADMIN_EMAIL).await)
}

async fn user_bearer(state: &AppState, email: &str, user_roles: &[&str]) -> String {
    let roles_by_portal: HashMap<String, Vec<String>> = HashMap::from([(
        "any".to_string(),
        user_roles.iter().map(|role| role.to_string()).collect(),
    )]);
    seed_user(state, email, roles_by_portal).await;
    format!("Bearer {}", login_token(state, email).await)
}

async fn create_role(state: &AppState, bearer: &str, name: &str, portal: &str) -> TestResponse {
    post_json(
        router(state.clone()),
        "/roles",
        &format!(r#"{{"name": "{name}", "portal": "{portal}"}}"#),
        &[("Authorization", bearer)],
    )
    .await
}

async fn audiences_after_login(state: &AppState, email: &str, user_roles: &[&str]) -> Vec<String> {
    let bearer = user_bearer(state, email, user_roles).await;
    let token = bearer.trim_start_matches("Bearer ");
    let mut aud = state.jwt.validate(token).expect("token valide").aud;
    aud.sort();
    aud
}

fn sorted(values: &[&str]) -> Vec<String> {
    let mut values: Vec<String> = values.iter().map(|value| value.to_string()).collect();
    values.sort();
    values
}

#[tokio::test]
async fn ac3_post_roles_sur_un_portail_inconnu_repond_400() {
    let db = test_db().await;
    let state = compta_state(&db).await;
    let bearer = admin_bearer(&state).await;

    let response = create_role(&state, &bearer, "editeur", "inconnu").await;

    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    db.drop().await.unwrap();
}

#[tokio::test]
async fn ac3_post_roles_sur_un_portail_retire_de_la_configuration_repond_400() {
    let db = test_db().await;
    let state = compta_state(&db).await;
    let bearer = admin_bearer(&state).await;

    let response = create_role(&state, &bearer, "editeur", "budgy").await;

    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    db.drop().await.unwrap();
}

#[tokio::test]
async fn ac3_post_roles_sur_un_portail_a_la_casse_differente_repond_400() {
    let db = test_db().await;
    let state = compta_state(&db).await;
    let bearer = admin_bearer(&state).await;

    let response = create_role(&state, &bearer, "editeur", "Drive").await;

    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    db.drop().await.unwrap();
}

#[tokio::test]
async fn ac3_post_roles_sur_un_portail_vide_repond_400() {
    let db = test_db().await;
    let state = compta_state(&db).await;
    let bearer = admin_bearer(&state).await;

    let response = create_role(&state, &bearer, "editeur", "").await;

    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    db.drop().await.unwrap();
}

#[tokio::test]
async fn ac3_post_roles_sur_un_portail_declare_en_configuration_est_accepte() {
    let db = test_db().await;
    let state = compta_state(&db).await;
    let bearer = admin_bearer(&state).await;

    let response = create_role(&state, &bearer, "comptable", "compta").await;

    assert_eq!(response.status, StatusCode::CREATED);
    db.drop().await.unwrap();
}

#[tokio::test]
async fn ac4_get_portals_admin_repond_200_avec_les_portails_de_la_configuration() {
    let db = test_db().await;
    let state = compta_state(&db).await;
    let bearer = admin_bearer(&state).await;

    let response = get(
        router(state.clone()),
        "/portals",
        &[("Authorization", &bearer)],
    )
    .await;

    assert_eq!(response.status, StatusCode::OK);
    let returned: BTreeSet<(String, String)> = response
        .body
        .as_array()
        .expect("liste JSON")
        .iter()
        .map(|item| {
            (
                item["name"].as_str().expect("name").to_string(),
                item["audience"].as_str().expect("audience").to_string(),
            )
        })
        .collect();
    let expected: BTreeSet<(String, String)> = portals_with_compta_without_budgy()
        .into_iter()
        .map(|portal| (portal.name.to_string(), portal.audience))
        .collect();
    assert_eq!(returned, expected);
    assert_eq!(response.body.as_array().unwrap().len(), expected.len());
    db.drop().await.unwrap();
}

#[tokio::test]
async fn ac4_get_portals_non_admin_avec_role_portail_repond_403() {
    let db = test_db().await;
    let state = compta_state(&db).await;
    let bearer = user_bearer(&state, "home@test.fr", &["home", "drive"]).await;

    let response = get(
        router(state.clone()),
        "/portals",
        &[("Authorization", &bearer)],
    )
    .await;

    assert_eq!(response.status, StatusCode::FORBIDDEN);
    db.drop().await.unwrap();
}

#[tokio::test]
async fn ac4_get_portals_utilisateur_sans_role_repond_403() {
    let db = test_db().await;
    let state = compta_state(&db).await;
    let bearer = user_bearer(&state, "nobody@test.fr", &[]).await;

    let response = get(
        router(state.clone()),
        "/portals",
        &[("Authorization", &bearer)],
    )
    .await;

    assert_eq!(response.status, StatusCode::FORBIDDEN);
    db.drop().await.unwrap();
}

#[tokio::test]
async fn ac4_get_portals_sans_token_repond_401() {
    let db = test_db().await;
    let state = compta_state(&db).await;

    let response = get(router(state.clone()), "/portals", &[]).await;

    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    db.drop().await.unwrap();
}

#[tokio::test]
async fn audience_token_sans_role_ne_contient_que_l_audience_auth() {
    let db = test_db().await;
    let state = compta_state(&db).await;

    let aud = audiences_after_login(&state, "nobody@test.fr", &[]).await;

    assert_eq!(aud, sorted(&[AUDIENCE_SELF]));
    db.drop().await.unwrap();
}

#[tokio::test]
async fn audience_token_admin_contient_auth_admin_et_home_open() {
    let db = test_db().await;
    let state = compta_state(&db).await;

    let aud = audiences_after_login(&state, "a@test.fr", &["admin"]).await;

    assert_eq!(aud, sorted(&[AUDIENCE_SELF, AUDIENCE_ADMIN, AUDIENCE_HOME]));
    db.drop().await.unwrap();
}

#[tokio::test]
async fn audience_token_home_contient_auth_et_home() {
    let db = test_db().await;
    let state = compta_state(&db).await;

    let aud = audiences_after_login(&state, "h@test.fr", &["home"]).await;

    assert_eq!(aud, sorted(&[AUDIENCE_SELF, AUDIENCE_HOME]));
    db.drop().await.unwrap();
}

#[tokio::test]
async fn audience_token_d_un_portail_ajoute_par_configuration_contient_son_audience() {
    let db = test_db().await;
    let state = compta_state(&db).await;

    let aud = audiences_after_login(&state, "c@test.fr", &["compta"]).await;

    assert_eq!(
        aud,
        sorted(&[AUDIENCE_SELF, COMPTA_AUDIENCE, AUDIENCE_HOME])
    );
    db.drop().await.unwrap();
}

#[tokio::test]
async fn audience_token_multi_portails_cumule_toutes_les_audiences() {
    let db = test_db().await;
    let state = compta_state(&db).await;

    let aud = audiences_after_login(
        &state,
        "multi@test.fr",
        &["admin", "home", "drive", "maloe", "compta"],
    )
    .await;

    assert_eq!(
        aud,
        sorted(&[
            AUDIENCE_SELF,
            AUDIENCE_ADMIN,
            AUDIENCE_HOME,
            AUDIENCE_DRIVE,
            AUDIENCE_MALOE,
            COMPTA_AUDIENCE
        ])
    );
    db.drop().await.unwrap();
}

#[tokio::test]
async fn audience_un_role_sub_n_ajoute_aucune_audience() {
    let db = test_db().await;
    let state = compta_state(&db).await;
    let bearer = admin_bearer(&state).await;
    assert_eq!(
        create_role(&state, &bearer, "lecteur", "drive")
            .await
            .status,
        StatusCode::CREATED
    );

    let aud = audiences_after_login(&state, "sub@test.fr", &["lecteur"]).await;

    assert_eq!(aud, sorted(&[AUDIENCE_SELF]));
    db.drop().await.unwrap();
}

#[tokio::test]
async fn audience_un_role_sub_combine_a_un_role_portail_n_ajoute_que_l_audience_du_portail() {
    let db = test_db().await;
    let state = compta_state(&db).await;
    let bearer = admin_bearer(&state).await;
    assert_eq!(
        create_role(&state, &bearer, "lecteur", "drive")
            .await
            .status,
        StatusCode::CREATED
    );

    let aud = audiences_after_login(&state, "mix@test.fr", &["home", "lecteur"]).await;

    assert_eq!(aud, sorted(&[AUDIENCE_SELF, AUDIENCE_HOME]));
    db.drop().await.unwrap();
}

#[tokio::test]
async fn audience_un_role_d_un_portail_retire_de_la_configuration_n_ajoute_aucune_audience() {
    let db = test_db().await;
    let state = compta_state(&db).await;

    let aud = audiences_after_login(&state, "old@test.fr", &["budgy"]).await;

    assert_eq!(aud, sorted(&[AUDIENCE_SELF]));
    db.drop().await.unwrap();
}
