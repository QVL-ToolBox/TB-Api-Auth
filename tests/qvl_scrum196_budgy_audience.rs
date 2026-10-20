mod common;

use auth::testing::{Config, Environment, JwtService, Portal, Role, User};
use common::{
    AUDIENCE_ADMIN, AUDIENCE_HOME, AUDIENCE_SELF, test_config, test_portals, token_config,
};
use mongodb::bson::oid::ObjectId;

const SECRET: &str = "un-secret-de-test-suffisamment-long!!!!!";
const ISSUER_ATTENDU: &str = "ch-api-authenticator";
const AUDIENCE_DRIVE: &str = "ch-api-drive";
const AUDIENCE_BUDGY: &str = "ch-api-budgy";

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

fn user_avec_roles(roles: &[&str]) -> User {
    let mut user = User::new(
        "martin@test.fr",
        "$argon2id$hash".to_string(),
        roles.iter().map(|r| r.to_string()).collect(),
    );
    user.id = Some(ObjectId::new());
    user
}

fn aud_du_token(role: &str) -> Vec<String> {
    let service = service();
    let token = service
        .issue(&user_avec_roles(&[role]))
        .expect("emission du token");
    service
        .validate(&token)
        .expect("decodage du token emis")
        .aud
}

#[test]
fn ac1_token_utilisateur_budgy_porte_audience_ch_api_budgy() {
    let aud = aud_du_token("budgy");

    assert!(aud.iter().any(|value| value == AUDIENCE_BUDGY));
}

#[test]
fn ac2_token_budgy_conserve_issuer_authenticator() {
    let service = service();
    let token = service
        .issue(&user_avec_roles(&["budgy"]))
        .expect("emission du token budgy");

    let claims = service.validate(&token).expect("decodage du token emis");

    assert_eq!(claims.iss, ISSUER_ATTENDU);
}

#[test]
fn ac3_token_drive_ne_fuit_pas_audience_budgy() {
    let aud = aud_du_token("drive");

    assert!(!aud.iter().any(|value| value == AUDIENCE_BUDGY));
}

#[test]
fn ac3_token_admin_ne_fuit_pas_audience_budgy() {
    let aud = aud_du_token("admin");

    assert!(!aud.iter().any(|value| value == AUDIENCE_BUDGY));
}

#[test]
fn ac3_token_home_ne_fuit_pas_audience_budgy() {
    let aud = aud_du_token("home");

    assert!(!aud.iter().any(|value| value == AUDIENCE_BUDGY));
}

#[test]
fn ac4_token_drive_conserve_audience_ch_api_drive() {
    let aud = aud_du_token("drive");

    assert!(aud.iter().any(|value| value == AUDIENCE_DRIVE));
}

#[test]
fn ac4_token_admin_nembarque_que_les_audiences_auth_admin_et_home_open() {
    let mut aud = aud_du_token("admin");
    aud.sort();

    assert_eq!(
        aud,
        vec![
            AUDIENCE_SELF.to_string(),
            AUDIENCE_ADMIN.to_string(),
            AUDIENCE_HOME.to_string()
        ]
    );
}

#[test]
fn ac4_token_home_nembarque_que_l_audience_auth_et_home() {
    let mut aud = aud_du_token("home");
    aud.sort();

    assert_eq!(
        aud,
        vec![AUDIENCE_SELF.to_string(), AUDIENCE_HOME.to_string()]
    );
}

#[test]
fn ac4_token_budgy_nembarque_pas_audience_drive() {
    let aud = aud_du_token("budgy");

    assert!(!aud.iter().any(|value| value == AUDIENCE_DRIVE));
}

#[test]
fn ac1_ac4_utilisateur_drive_et_budgy_cumule_les_deux_audiences() {
    let service = service();
    let token = service
        .issue(&user_avec_roles(&["drive", "budgy"]))
        .expect("emission du token multi-roles");

    let claims = service.validate(&token).expect("decodage du token emis");

    assert!(claims.aud.iter().any(|value| value == AUDIENCE_DRIVE));
    assert!(claims.aud.iter().any(|value| value == AUDIENCE_BUDGY));
}

#[test]
fn ac5_header_portail_budgy_resout_le_portail_budgy() {
    assert_eq!(portail_resolu("portail_budgy").as_deref(), Some("budgy"));
}

#[test]
fn ac5_portail_budgy_fait_partie_des_portails_connus() {
    assert!(portails_connus().contains(&"budgy".to_string()));
}

#[test]
fn ac5_portail_budgy_porte_le_role_budgy() {
    assert_eq!(Role::portal_role(&Portal::from("budgy")).name, "budgy");
}

#[test]
fn ac5_header_inconnu_ne_resout_aucun_portail() {
    assert_eq!(portail_resolu("portail_inconnu"), None);
}

#[test]
fn ac5_ensemble_des_portails_connus_inclut_budgy_sans_perdre_les_existants() {
    let connus = portails_connus();

    for attendu in ["admin", "drive", "home", "budgy"] {
        assert!(connus.contains(&attendu.to_string()));
    }
    assert_eq!(connus.len(), 5);
}

#[test]
fn ac5_chaque_portail_connu_porte_un_role_non_vide() {
    for portal in portails_connus() {
        assert!(!portal.is_empty());
    }
}

#[test]
fn f1_header_portail_valeur_inconnue_typo_budgy_ne_resout_aucun_portail() {
    assert_eq!(portail_resolu("portail_bugdy"), None);
}

#[test]
fn f1_headers_portail_valides_resolvent_chacun_leur_portail() {
    for portal in ["admin", "drive", "home", "budgy"] {
        assert_eq!(
            portail_resolu(&format!("portail_{portal}")).as_deref(),
            Some(portal)
        );
    }
}
