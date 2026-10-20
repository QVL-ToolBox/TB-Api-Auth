mod common;

use auth::testing::{Config, Environment, JwtService, PORTAL_HEADER, Portal, Role, User, router};
use axum::http::StatusCode;
use common::*;
use mongodb::bson::oid::ObjectId;
use std::collections::HashMap;

const SECRET: &str = "un-secret-de-test-suffisamment-long!!!!!";
const ISSUER_ATTENDU: &str = "ch-api-authenticator";
const AUDIENCE_DRIVE: &str = "ch-api-drive";
const AUDIENCE_BUDGY: &str = "ch-api-budgy";
const AUDIENCE_MALOE: &str = "ml-api-maloe";

fn service() -> JwtService {
    JwtService::new(SECRET, &token_config(false), &test_portals())
}

fn config() -> Config {
    test_config(Environment::Dev, false, Vec::new())
}

fn portail_resolu(header: &str) -> Option<String> {
    config()
        .portal_from_header(header)
        .map(|portal| portal.name.to_string())
}

fn portails_connus() -> Vec<String> {
    config().portal_names().map(ToString::to_string).collect()
}

fn audience_du_portail(name: &str) -> Option<String> {
    config().portal(name).map(|portal| portal.audience.clone())
}

fn user_avec_roles(roles: &[&str]) -> User {
    let mut user = User::new(
        "martin@test.fr",
        "$argon2id$hash".to_string(),
        roles.iter().map(|r| r.to_string()).collect(),
    );
    user.id = Some(ObjectId::new());
    user
}

fn aud_des_roles(roles: &[&str]) -> Vec<String> {
    let service = service();
    let token = service
        .issue(&user_avec_roles(roles))
        .expect("emission du token");
    service
        .validate(&token)
        .expect("decodage du token emis")
        .aud
}

fn aud_du_role(role: &str) -> Vec<String> {
    aud_des_roles(&[role])
}

#[test]
fn ac1_la_variante_maloe_fait_partie_des_portails_connus() {
    assert!(portails_connus().contains(&"maloe".to_string()));
}

#[test]
fn ac1_le_portail_maloe_porte_le_role_maloe() {
    assert_eq!(Role::portal_role(&Portal::from("maloe")).name, "maloe");
}

#[test]
fn ac2_la_valeur_de_l_audience_maloe_est_ml_api_maloe() {
    assert_eq!(
        audience_du_portail("maloe").as_deref(),
        Some(AUDIENCE_MALOE)
    );
}

#[test]
fn ac3_ac4_token_du_role_maloe_porte_l_audience_ml_api_maloe() {
    let aud = aud_du_role("maloe");

    assert!(aud.iter().any(|value| value == AUDIENCE_MALOE));
}

#[test]
fn ac4_token_maloe_conserve_l_issuer_authenticator() {
    let service = service();
    let token = service
        .issue(&user_avec_roles(&["maloe"]))
        .expect("emission du token maloe");

    let claims = service.validate(&token).expect("decodage du token emis");

    assert_eq!(claims.iss, ISSUER_ATTENDU);
}

#[test]
fn ac5_token_drive_ne_fuit_pas_l_audience_maloe() {
    assert!(!aud_du_role("drive").iter().any(|v| v == AUDIENCE_MALOE));
}

#[test]
fn ac5_token_budgy_ne_fuit_pas_l_audience_maloe() {
    assert!(!aud_du_role("budgy").iter().any(|v| v == AUDIENCE_MALOE));
}

#[test]
fn ac5_token_admin_ne_fuit_pas_l_audience_maloe() {
    assert!(!aud_du_role("admin").iter().any(|v| v == AUDIENCE_MALOE));
}

#[test]
fn ac5_token_home_ne_fuit_pas_l_audience_maloe() {
    assert!(!aud_du_role("home").iter().any(|v| v == AUDIENCE_MALOE));
}

#[test]
fn ac5_token_sans_aucun_role_nembarque_que_l_audience_auth() {
    assert_eq!(aud_des_roles(&[]), vec![AUDIENCE_SELF.to_string()]);
}

#[test]
fn ac5_token_multi_roles_sans_maloe_ne_fuit_pas_l_audience_maloe() {
    let aud = aud_des_roles(&["drive", "budgy", "admin", "home"]);

    assert!(!aud.iter().any(|value| value == AUDIENCE_MALOE));
}

#[test]
fn ac5_role_inconnu_proche_de_maloe_ne_produit_pas_l_audience_maloe() {
    for role in ["maloë", "Maloe", "malo", "maloe2", "ml-api-maloe"] {
        assert!(
            !aud_du_role(role).iter().any(|v| v == AUDIENCE_MALOE),
            "le role {role} ne doit pas ouvrir l'audience Maloe"
        );
    }
}

#[test]
fn ac7_l_audience_drive_reste_inchangee() {
    let aud = aud_du_role("drive");

    assert!(aud.iter().any(|value| value == AUDIENCE_DRIVE));
    assert!(!aud.iter().any(|value| value == AUDIENCE_BUDGY));
}

#[test]
fn ac7_l_audience_budgy_reste_inchangee() {
    let aud = aud_du_role("budgy");

    assert!(aud.iter().any(|value| value == AUDIENCE_BUDGY));
    assert!(!aud.iter().any(|value| value == AUDIENCE_DRIVE));
}

#[test]
fn ac7_token_maloe_seul_nembarque_ni_drive_ni_budgy() {
    let aud = aud_du_role("maloe");

    assert!(!aud.iter().any(|value| value == AUDIENCE_DRIVE));
    assert!(!aud.iter().any(|value| value == AUDIENCE_BUDGY));
}

#[test]
fn ac7_utilisateur_drive_budgy_et_maloe_cumule_les_trois_audiences() {
    let aud = aud_des_roles(&["drive", "budgy", "maloe"]);

    assert!(aud.iter().any(|value| value == AUDIENCE_DRIVE));
    assert!(aud.iter().any(|value| value == AUDIENCE_BUDGY));
    assert!(aud.iter().any(|value| value == AUDIENCE_MALOE));
}

#[test]
fn ac7_le_header_portail_maloe_resout_le_portail_maloe() {
    assert_eq!(portail_resolu("portail_maloe").as_deref(), Some("maloe"));
}

#[test]
fn ac7_les_headers_portail_existants_resolvent_toujours() {
    for portal in ["admin", "drive", "home", "budgy"] {
        assert_eq!(
            portail_resolu(&format!("portail_{portal}")).as_deref(),
            Some(portal)
        );
    }
}

#[test]
fn ac7_un_header_portail_inconnu_ne_resout_toujours_aucun_portail() {
    assert_eq!(portail_resolu("portail_inconnu"), None);
    assert_eq!(portail_resolu("portail_malo"), None);
    assert_eq!(portail_resolu("maloe"), None);
}

#[tokio::test]
async fn ac7_validate_accepte_le_portail_maloe_pour_un_utilisateur_maloe() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_user(
        &state,
        "maloe@test.fr",
        roles(&[("portail_maloe", "maloe")]),
    )
    .await;
    activate_user(&db, "maloe@test.fr").await;

    let token = login_token(&state, "maloe@test.fr").await;
    let reponse = get(
        router(state.clone()),
        "/validate",
        &[
            ("Authorization", &format!("Bearer {token}")),
            (PORTAL_HEADER, "portail_maloe"),
        ],
    )
    .await;

    assert_eq!(reponse.status, StatusCode::OK);
    assert_eq!(reponse.body["role"], "maloe");

    db.drop().await.unwrap();
}

#[tokio::test]
async fn ac7_validate_traite_le_portail_maloe_comme_les_portails_deja_connus() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_user(
        &state,
        "drive@test.fr",
        roles(&[("portail_drive", "drive")]),
    )
    .await;
    activate_user(&db, "drive@test.fr").await;
    let token = login_token(&state, "drive@test.fr").await;

    let mut statuts = Vec::new();
    for portail in [
        "portail_admin",
        "portail_drive",
        "portail_home",
        "portail_budgy",
        "portail_maloe",
    ] {
        let reponse = get(
            router(state.clone()),
            "/validate",
            &[
                ("Authorization", &format!("Bearer {token}")),
                (PORTAL_HEADER, portail),
            ],
        )
        .await;
        statuts.push(reponse.status);
    }

    assert_eq!(
        statuts,
        vec![
            StatusCode::FORBIDDEN,
            StatusCode::OK,
            StatusCode::OK,
            StatusCode::FORBIDDEN,
            StatusCode::FORBIDDEN,
        ]
    );

    let inconnu = get(
        router(state.clone()),
        "/validate",
        &[
            ("Authorization", &format!("Bearer {token}")),
            (PORTAL_HEADER, "portail_inconnu"),
        ],
    )
    .await;

    assert_eq!(inconnu.status, StatusCode::FORBIDDEN);

    db.drop().await.unwrap();
}

#[tokio::test]
async fn ac7_validate_reste_inchange_pour_les_portails_existants() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_user(
        &state,
        "drive@test.fr",
        roles(&[("portail_drive", "drive")]),
    )
    .await;
    activate_user(&db, "drive@test.fr").await;

    let token = login_token(&state, "drive@test.fr").await;
    let reponse = get(
        router(state.clone()),
        "/validate",
        &[
            ("Authorization", &format!("Bearer {token}")),
            (PORTAL_HEADER, "portail_drive"),
        ],
    )
    .await;

    assert_eq!(reponse.status, StatusCode::OK);
    assert_eq!(reponse.body["role"], "drive");

    db.drop().await.unwrap();
}

#[tokio::test]
async fn ac7_analytics_traffic_expose_les_portails_existants_sans_en_perdre() {
    let db = test_db().await;
    let state = test_state(&db).await;
    seed_admin(&state, "root@test.fr").await;
    activate_user(&db, "root@test.fr").await;

    let token = login_token(&state, "root@test.fr").await;
    let reponse = get(
        router(state.clone()),
        "/analytics/traffic",
        &[("Authorization", &format!("Bearer {token}"))],
    )
    .await;

    assert_eq!(reponse.status, StatusCode::OK);

    let portails: Vec<String> = reponse.body["portals"]
        .as_array()
        .expect("portals est un tableau")
        .iter()
        .map(|entree| entree["portal"].as_str().unwrap_or_default().to_string())
        .collect();

    for existant in ["admin", "drive", "home", "budgy"] {
        assert!(
            portails.contains(&existant.to_string()),
            "le portail {existant} doit rester expose"
        );
    }
    assert!(portails.contains(&"maloe".to_string()));

    db.drop().await.unwrap();
}

#[tokio::test]
async fn ac7_le_role_portail_maloe_est_cree_au_demarrage() {
    let db = test_db().await;
    let state = test_state(&db).await;

    state
        .roles
        .ensure_portal_roles(&state.settings.config.portals)
        .await
        .unwrap();

    let noms: Vec<String> = state
        .roles
        .list()
        .await
        .unwrap()
        .into_iter()
        .map(|role| role.name)
        .collect();

    for portail in portails_connus() {
        assert!(
            noms.contains(&portail),
            "le role portail {portail} doit exister"
        );
    }

    db.drop().await.unwrap();
}

#[test]
fn ac7_chaque_portail_connu_porte_un_role_non_vide_et_distinct() {
    let connus = portails_connus();
    let mut vus: HashMap<String, usize> = HashMap::new();
    for portal in &connus {
        assert!(!portal.is_empty());
        *vus.entry(portal.clone()).or_default() += 1;
    }

    assert_eq!(vus.len(), connus.len());
}
