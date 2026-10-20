mod us107_support;

use auth::testing::{JwtService, User, load_config};
use mongodb::bson::oid::ObjectId;
use us107_support::*;

const SERVICE_VERSION: &str = "4.5.6-depot-mince";

fn spec_with_portals(portals: &[(&str, &str)]) -> ConfigSpec {
    ConfigSpec::custhome().with_portals(portals)
}

#[test]
fn ac1_configuration_custhome_complete_passe_la_validation() {
    assert_startup_passes_configuration(&ConfigSpec::custhome());
}

#[test]
fn ac1_configuration_minimale_avec_seulement_le_portail_admin_passe_la_validation() {
    assert_startup_passes_configuration(&spec_with_portals(&[("admin", "x-admin")]));
}

#[test]
fn ac1_demarrage_refuse_sans_portail_admin() {
    assert_startup_refused_by_configuration(&spec_with_portals(&[
        ("home", "ch-portal-home"),
        ("drive", "ch-api-drive"),
    ]));
}

#[test]
fn ac1_demarrage_refuse_sans_aucun_portail() {
    assert_startup_refused_by_configuration(&spec_with_portals(&[]));
}

#[test]
fn ac1_demarrage_refuse_quand_admin_n_existe_qu_avec_une_casse_differente() {
    assert_startup_refused_by_configuration(&spec_with_portals(&[
        ("Admin", "x-admin"),
        ("home", "x-home"),
    ]));
}

#[test]
fn ac1_demarrage_refuse_avec_un_nom_de_portail_en_double() {
    assert_startup_refused_by_configuration(
        &ConfigSpec::custhome().with_portal("drive", "ch-api-drive-bis"),
    );
}

#[test]
fn ac1_demarrage_refuse_avec_le_portail_admin_declare_deux_fois() {
    assert_startup_refused_by_configuration(
        &ConfigSpec::custhome().with_portal("admin", "ch-portal-admin-bis"),
    );
}

#[test]
fn ac1_demarrage_refuse_avec_une_audience_en_double_entre_deux_portails() {
    assert_startup_refused_by_configuration(
        &ConfigSpec::custhome().with_portal("compta", "ch-api-drive"),
    );
}

#[test]
fn ac1_demarrage_refuse_quand_une_audience_de_portail_egale_token_audience() {
    assert_startup_refused_by_configuration(
        &ConfigSpec::custhome().with_portal("compta", "ch-api-authenticator"),
    );
}

#[test]
fn ac1_demarrage_refuse_quand_token_audience_egale_l_audience_admin() {
    assert_startup_refused_by_configuration(
        &ConfigSpec::custhome().with_token_audience("ch-portal-admin"),
    );
}

#[test]
fn ac1_demarrage_refuse_avec_admin_dans_les_roles_par_defaut() {
    assert_startup_refused_by_configuration(&ConfigSpec::custhome().with_default_roles(&["admin"]));
}

#[test]
fn ac1_demarrage_refuse_avec_admin_parmi_plusieurs_roles_par_defaut() {
    assert_startup_refused_by_configuration(
        &ConfigSpec::custhome().with_default_roles(&["home", "admin"]),
    );
}

#[test]
fn ac1_roles_par_defaut_non_privilegies_passent_la_validation() {
    assert_startup_passes_configuration(
        &ConfigSpec::custhome().with_default_roles(&["home", "drive"]),
    );
}

#[test]
fn ac1_noms_de_portail_aux_caracteres_autorises_passent_la_validation() {
    assert_startup_passes_configuration(
        &ConfigSpec::custhome()
            .with_portal("a-b_1", "x-ab1")
            .with_portal("9", "x-9"),
    );
}

#[test]
fn ac1_demarrage_refuse_pour_un_nom_de_portail_hors_charset() {
    for name in [
        "Drive", "dri ve", "drivé", "drive.v2", "drive/x", "drive:", "DRIVE", "",
    ] {
        let spec = ConfigSpec::custhome().with_portal(name, "x-invalide");
        match startup_result(&spec) {
            Err(auth::RunError::Config(_)) => {}
            Err(other) => panic!("nom {name:?} accepte, erreur obtenue : {other}"),
            Ok(()) => panic!("nom {name:?} accepte"),
        }
    }
}

#[test]
fn ac1_cookie_prefix_aux_caracteres_autorises_passe_la_validation() {
    assert_startup_passes_configuration(&ConfigSpec::custhome().with_cookie_prefix("ml2"));
}

#[test]
fn ac1_demarrage_refuse_pour_un_cookie_prefix_hors_charset() {
    for prefix in ["CH", "c_h", "ch-x", "ch ", "ché", "ch;", ""] {
        let spec = ConfigSpec::custhome().with_cookie_prefix(prefix);
        match startup_result(&spec) {
            Err(auth::RunError::Config(_)) => {}
            Err(other) => panic!("prefixe {prefix:?} accepte, erreur obtenue : {other}"),
            Ok(()) => panic!("prefixe {prefix:?} accepte"),
        }
    }
}

#[tokio::test]
async fn decision_ping_renvoie_le_nom_du_projet_la_version_passee_et_auth_version() {
    let service = RunningService::start(
        &ConfigSpec::custhome(),
        &unique_database_name(),
        SERVICE_VERSION,
    )
    .await;

    let (status, body) = service.get_json("/ping", None).await;

    assert_eq!(status, 200);
    assert_eq!(body["service"], "us107-service");
    assert_eq!(body["version"], SERVICE_VERSION);
    assert_eq!(body["auth_version"], env!("CARGO_PKG_VERSION"));
    service.stop().await;
}

#[tokio::test]
async fn decision_health_renvoie_le_nom_du_projet_la_version_passee_et_auth_version() {
    let service = RunningService::start(
        &ConfigSpec::custhome(),
        &unique_database_name(),
        SERVICE_VERSION,
    )
    .await;

    let (status, body) = service.get_json("/health", None).await;

    assert_eq!(status, 200);
    assert_eq!(body["service"], "us107-service");
    assert_eq!(body["version"], SERVICE_VERSION);
    assert_eq!(body["auth_version"], env!("CARGO_PKG_VERSION"));
    service.stop().await;
}

fn audiences_with_loaded_config(
    spec: &ConfigSpec,
    extra: &[(&str, &str)],
    roles: &[&str],
) -> Vec<String> {
    let _environment = Environment::with(UNREACHABLE_MONGO_URI, extra);
    let file = ConfigFile::write(spec);
    let settings = load_config(file.path()).expect("configuration valide");
    let jwt = JwtService::new(JWT_SECRET, &settings.config.token, &settings.config.portals);
    let mut user = User::new(
        "martin@test.fr",
        "$argon2id$hash".to_string(),
        roles.iter().map(|role| role.to_string()).collect(),
    );
    user.id = Some(ObjectId::new());
    let mut aud = jwt.validate(&jwt.issue(&user).unwrap()).unwrap().aud;
    aud.sort();
    aud
}

#[test]
fn decision_les_surcharges_jwt_audience_n_ont_plus_d_effet() {
    let overrides = [
        ("JWT_AUDIENCE_DRIVE", "pirate-drive"),
        ("JWT_AUDIENCE_BUDGY", "pirate-budgy"),
        ("JWT_AUDIENCE_MALOE", "pirate-maloe"),
    ];

    let aud = audiences_with_loaded_config(
        &ConfigSpec::custhome(),
        &overrides,
        &["drive", "budgy", "maloe"],
    );

    assert_eq!(
        aud,
        vec![
            "ch-api-authenticator".to_string(),
            "ch-api-budgy".to_string(),
            "ch-api-drive".to_string(),
            "ml-api-maloe".to_string(),
        ]
    );
}

#[tokio::test]
async fn decision_les_surcharges_jwt_audience_n_ont_plus_d_effet_sur_get_portals() {
    let service = RunningService::start_with(
        &ConfigSpec::custhome(),
        &unique_database_name(),
        SERVICE_VERSION,
        &[("JWT_AUDIENCE_DRIVE", "pirate-drive")],
    )
    .await;
    let token = service.admin_token().await;

    let (status, body) = service.get_json("/portals", Some(&token)).await;

    assert_eq!(status, 200);
    let drive = body
        .as_array()
        .unwrap()
        .iter()
        .find(|portal| portal["name"] == "drive")
        .expect("portail drive")
        .clone();
    assert_eq!(drive["audience"], "ch-api-drive");
    service.stop().await;
}

#[test]
fn decision_config_example_est_neutre_et_se_valide() {
    let _environment = Environment::with(UNREACHABLE_MONGO_URI, &[]);
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.toml");
    let content = std::fs::read_to_string(path)
        .expect("config.example.toml lisible")
        .to_lowercase();

    for product_marker in ["custhome", "maloe", "maloë", "budgy", "drive", "ch-"] {
        assert!(
            !content.contains(product_marker),
            "config.example.toml contient la mention produit {product_marker:?}"
        );
    }
    load_config(path).expect("config.example.toml valide");
}

#[test]
fn ac1_demarrage_refuse_pour_une_audience_de_portail_entouree_d_espaces() {
    for audience in [
        " qvl-api-compta",
        "qvl-api-compta ",
        " qvl-api-compta ",
        "\tqvl-api-compta",
    ] {
        let spec = ConfigSpec::custhome().with_portal("compta", audience);
        match startup_result(&spec) {
            Err(auth::RunError::Config(_)) => {}
            Err(other) => panic!("audience {audience:?} acceptee, erreur obtenue : {other}"),
            Ok(()) => panic!("audience {audience:?} acceptee"),
        }
    }
}

#[test]
fn ac1_demarrage_refuse_pour_une_audience_existante_entouree_d_espaces() {
    assert_startup_refused_by_configuration(&spec_with_portals(&[
        ("admin", "ch-portal-admin"),
        ("drive", " ch-api-drive "),
    ]));
}

#[test]
fn ac1_demarrage_refuse_pour_un_token_audience_entoure_d_espaces() {
    assert_startup_refused_by_configuration(
        &ConfigSpec::custhome().with_token_audience(" ch-api-authenticator "),
    );
}

#[test]
fn ac1_l_erreur_d_audience_entouree_d_espaces_nomme_le_portail() {
    let message = configuration_refusal_message(
        &ConfigSpec::custhome().with_portal("compta", " qvl-api-compta "),
    );

    assert!(
        message.contains("compta"),
        "portail absent du message : {message}"
    );
}

#[test]
fn ac1_l_erreur_d_audience_en_double_nomme_le_portail() {
    let message = configuration_refusal_message(
        &ConfigSpec::custhome().with_portal("compta", "ch-api-drive"),
    );

    assert!(
        message.contains("compta"),
        "portail absent du message : {message}"
    );
}

#[test]
fn ac1_l_erreur_d_audience_en_double_avec_token_audience_nomme_le_portail() {
    let message = configuration_refusal_message(
        &ConfigSpec::custhome().with_portal("compta", "ch-api-authenticator"),
    );

    assert!(
        message.contains("compta"),
        "portail absent du message : {message}"
    );
}
