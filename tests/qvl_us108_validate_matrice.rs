mod common;

use auth::testing::{AppState, PORTAL_HEADER, Portal, Role, router};
use axum::http::StatusCode;
use common::*;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use mongodb::Database;
use std::collections::HashMap;

const KNOWN_PORTALS: [&str; 5] = [
    "portail_admin",
    "portail_home",
    "portail_drive",
    "portail_budgy",
    "portail_maloe",
];

struct Context {
    db: Database,
    state: AppState,
}

impl Context {
    async fn new() -> Self {
        let db = test_db().await;
        let state = test_state(&db).await;
        Self { db, state }
    }

    async fn without_budgy_portal() -> Self {
        let db = test_db().await;
        let mut config = test_config(auth::testing::Environment::Dev, false, Vec::new());
        config
            .portals
            .retain(|portal| portal.name.to_string() != "budgy");
        let state = state_for_config(&db, config);
        state.users.ensure_indexes().await.unwrap();
        state.roles.ensure_indexes().await.unwrap();
        Self { db, state }
    }

    async fn token_with_roles(&self, email: &str, user_roles: &[&str]) -> String {
        let by_portal: HashMap<String, Vec<String>> = HashMap::from([(
            "any".to_string(),
            user_roles.iter().map(|role| role.to_string()).collect(),
        )]);
        seed_user(&self.state, email, by_portal).await;
        activate_user(&self.db, email).await;
        login_token(&self.state, email).await
    }

    async fn sub_role(&self, name: &str, portal: &str) {
        self.state
            .roles
            .insert(&Role::sub_role(name, Portal::from(portal)))
            .await
            .unwrap();
    }

    async fn validate(&self, token: &str, portal: Option<&str>) -> TestResponse {
        let bearer = format!("Bearer {token}");
        let mut headers = vec![("Authorization", bearer.as_str())];
        if let Some(portal) = portal {
            headers.push((PORTAL_HEADER, portal));
        }
        get(router(self.state.clone()), "/validate", &headers).await
    }

    async fn status_on(&self, token: &str, portal: &str) -> StatusCode {
        self.validate(token, Some(portal)).await.status
    }

    async fn drop(self) {
        self.db.drop().await.unwrap();
    }
}

fn claims_of(token: &str) -> serde_json::Value {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_exp = false;
    validation.validate_aud = false;
    validation.required_spec_claims.clear();
    jsonwebtoken::decode::<serde_json::Value>(
        token,
        &DecodingKey::from_secret(JWT_SECRET.as_bytes()),
        &validation,
    )
    .unwrap()
    .claims
}

fn sign(claims: &serde_json::Value) -> String {
    jsonwebtoken::encode(
        &Header::new(Algorithm::HS256),
        claims,
        &EncodingKey::from_secret(JWT_SECRET.as_bytes()),
    )
    .unwrap()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn audiences_of(token: &str) -> Vec<String> {
    match &claims_of(token)["aud"] {
        serde_json::Value::String(single) => vec![single.clone()],
        serde_json::Value::Array(values) => values
            .iter()
            .filter_map(|value| value.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

async fn assert_forbidden(ctx: &Context, token: &str, portal: &str, label: &str) {
    let response = ctx.validate(token, Some(portal)).await;
    assert_eq!(
        response.status,
        StatusCode::FORBIDDEN,
        "{label} sur {portal:?} : {}",
        response.body
    );
    assert_eq!(
        response.body["error"], "forbidden",
        "{label} sur {portal:?}"
    );
}

async fn assert_admitted(ctx: &Context, token: &str, portal: &str, label: &str) -> TestResponse {
    let response = ctx.validate(token, Some(portal)).await;
    assert_eq!(
        response.status,
        StatusCode::OK,
        "{label} sur {portal} : {}",
        response.body
    );
    assert!(
        !response.body["user_id"]
            .as_str()
            .unwrap_or_default()
            .is_empty(),
        "{label} sur {portal} : user_id vide"
    );
    assert!(response.body["role"].is_string(), "{label} sur {portal}");
    response
}

#[tokio::test]
async fn drive_est_admis_sur_portail_drive_et_refuse_sur_admin_et_budgy() {
    let ctx = Context::new().await;
    let drive = ctx.token_with_roles("drive@test.fr", &["drive"]).await;

    let response = assert_admitted(&ctx, &drive, "portail_drive", "drive").await;
    assert_eq!(response.body["role"], "drive");
    assert_forbidden(&ctx, &drive, "portail_admin", "drive").await;
    assert_forbidden(&ctx, &drive, "portail_budgy", "drive").await;
    assert_forbidden(&ctx, &drive, "portail_maloe", "drive").await;
    ctx.drop().await;
}

#[tokio::test]
async fn admin_est_admis_sur_portail_admin_et_refuse_sur_les_portails_metier() {
    let ctx = Context::new().await;
    let admin = ctx.token_with_roles("admin@test.fr", &["admin"]).await;

    let response = assert_admitted(&ctx, &admin, "portail_admin", "admin").await;
    assert_eq!(response.body["role"], "admin");
    for portal in ["portail_drive", "portail_budgy", "portail_maloe"] {
        assert_forbidden(&ctx, &admin, portal, "admin").await;
    }
    ctx.drop().await;
}

#[tokio::test]
async fn chaque_role_portail_n_ouvre_que_son_portail_et_home() {
    let ctx = Context::new().await;
    for role in ["admin", "drive", "budgy", "maloe", "home"] {
        let token = ctx
            .token_with_roles(&format!("{role}@test.fr"), &[role])
            .await;
        let own = format!("portail_{role}");
        for portal in KNOWN_PORTALS {
            let status = ctx.status_on(&token, portal).await;
            let expected = if portal == own || portal == "portail_home" {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            };
            assert_eq!(status, expected, "{role} sur {portal}");
        }
    }
    ctx.drop().await;
}

#[tokio::test]
async fn tout_utilisateur_avec_un_role_de_portail_configure_est_admis_sur_home_open_admin_compris()
{
    let ctx = Context::new().await;
    for role in ["admin", "drive", "budgy", "maloe", "home"] {
        let token = ctx
            .token_with_roles(&format!("{role}@test.fr"), &[role])
            .await;
        assert_admitted(&ctx, &token, "portail_home", role).await;
    }
    ctx.drop().await;
}

#[tokio::test]
async fn aucun_role_est_refuse_partout_y_compris_sur_home() {
    let ctx = Context::new().await;
    let token = ctx.token_with_roles("vide@test.fr", &[]).await;

    for portal in KNOWN_PORTALS {
        assert_forbidden(&ctx, &token, portal, "aucun rôle").await;
    }
    ctx.drop().await;
}

#[tokio::test]
async fn portail_inconnu_est_refuse_par_403() {
    let ctx = Context::new().await;
    let admin = ctx.token_with_roles("admin@test.fr", &["admin"]).await;

    for portal in [
        "portail_inconnu",
        "portail_a",
        "portail_",
        "drive",
        "admin",
        "home",
        "portail_drive_service",
        "portail_admin,portail_drive",
    ] {
        assert_forbidden(&ctx, &admin, portal, "admin").await;
    }
    ctx.drop().await;
}

#[tokio::test]
async fn x_portal_absent_renvoie_400() {
    let ctx = Context::new().await;
    let admin = ctx.token_with_roles("admin@test.fr", &["admin"]).await;

    let response = ctx.validate(&admin, None).await;

    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response.body["error"], "bad_request");
    ctx.drop().await;
}

#[tokio::test]
async fn x_portal_vide_ou_fait_d_espaces_renvoie_400() {
    let ctx = Context::new().await;
    let admin = ctx.token_with_roles("admin@test.fr", &["admin"]).await;

    for portal in ["", " ", "   ", "	", " 	 "] {
        let response = ctx.validate(&admin, Some(portal)).await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "{portal:?}");
        assert_eq!(response.body["error"], "bad_request", "{portal:?}");
    }
    ctx.drop().await;
}

#[tokio::test]
async fn jeton_invalide_renvoie_401() {
    let ctx = Context::new().await;
    let admin = ctx.token_with_roles("admin@test.fr", &["admin"]).await;
    let forged = format!("{}AAAA", &admin[..admin.len() - 4]);
    let mut foreign_claims = claims_of(&admin);
    foreign_claims["exp"] = serde_json::json!(now() + 600);
    let foreign_signature = jsonwebtoken::encode(
        &Header::new(Algorithm::HS256),
        &foreign_claims,
        &EncodingKey::from_secret(b"un-autre-secret-de-test-suffisamment-long!!"),
    )
    .unwrap();

    for (label, token) in [
        ("signature altérée", forged.as_str()),
        ("autre secret", foreign_signature.as_str()),
        ("pas un JWT", "nimporte.quoi.dutout"),
        ("vide", ""),
    ] {
        let response = ctx.validate(token, Some("portail_admin")).await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{label}");
        assert_eq!(response.body["error"], "unauthorized", "{label}");
    }

    let without_header = get(
        router(ctx.state.clone()),
        "/validate",
        &[(PORTAL_HEADER, "portail_admin")],
    )
    .await;
    assert_eq!(without_header.status, StatusCode::UNAUTHORIZED);
    ctx.drop().await;
}

#[tokio::test]
async fn jeton_expire_renvoie_401() {
    let ctx = Context::new().await;
    let admin = ctx.token_with_roles("admin@test.fr", &["admin"]).await;
    let mut claims = claims_of(&admin);
    claims["iat"] = serde_json::json!(now() - 3600);
    claims["exp"] = serde_json::json!(now() - 600);

    for portal in ["portail_admin", "portail_home"] {
        let response = ctx.validate(&sign(&claims), Some(portal)).await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{portal}");
    }
    ctx.drop().await;
}

#[tokio::test]
async fn ordre_des_reponses_401_puis_400_puis_403() {
    let ctx = Context::new().await;
    let without_role = ctx.token_with_roles("vide@test.fr", &[]).await;

    assert_eq!(
        ctx.validate("nimporte.quoi.dutout", None).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        ctx.validate("nimporte.quoi.dutout", Some("portail_inconnu"))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        ctx.validate(&without_role, None).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_forbidden(&ctx, &without_role, "portail_inconnu", "aucun rôle").await;
    ctx.drop().await;
}

#[tokio::test]
async fn un_jeton_avec_seulement_un_role_sub_est_refuse_sur_les_portails_non_open() {
    let ctx = Context::new().await;
    ctx.sub_role("lecteur", "drive").await;
    let token = ctx.token_with_roles("lecteur@test.fr", &["lecteur"]).await;

    for portal in [
        "portail_admin",
        "portail_drive",
        "portail_budgy",
        "portail_maloe",
    ] {
        assert_forbidden(&ctx, &token, portal, "sub lecteur").await;
    }
    ctx.drop().await;
}

#[tokio::test]
async fn un_jeton_avec_seulement_un_role_sub_est_refuse_sur_home_open() {
    let ctx = Context::new().await;
    ctx.sub_role("lecteur", "drive").await;
    let token = ctx.token_with_roles("lecteur@test.fr", &["lecteur"]).await;

    assert_forbidden(&ctx, &token, "portail_home", "sub lecteur").await;
    ctx.drop().await;
}

#[tokio::test]
async fn un_role_hors_catalogue_des_portails_est_refuse_sur_home_open() {
    let ctx = Context::new().await;
    for role in ["user", "drive_service", "portail_drive"] {
        let token = ctx
            .token_with_roles(&format!("{role}@test.fr"), &[role])
            .await;
        assert_forbidden(&ctx, &token, "portail_home", role).await;
    }
    ctx.drop().await;
}

#[tokio::test]
async fn un_role_orphelin_d_un_portail_retire_est_refuse_partout_y_compris_sur_home() {
    let ctx = Context::without_budgy_portal().await;
    let token = ctx.token_with_roles("orphelin@test.fr", &["budgy"]).await;

    for portal in [
        "portail_home",
        "portail_budgy",
        "portail_admin",
        "portail_drive",
    ] {
        assert_forbidden(&ctx, &token, portal, "orphelin budgy").await;
    }
    assert!(!audiences_of(&token).iter().any(|aud| aud == AUDIENCE_HOME));
    ctx.drop().await;
}

#[tokio::test]
async fn un_role_orphelin_accompagne_d_un_role_configure_ouvre_home() {
    let ctx = Context::without_budgy_portal().await;
    let token = ctx
        .token_with_roles("mixte@test.fr", &["budgy", "drive"])
        .await;

    assert_admitted(&ctx, &token, "portail_home", "orphelin + drive").await;
    assert_admitted(&ctx, &token, "portail_drive", "orphelin + drive").await;
    assert_forbidden(&ctx, &token, "portail_budgy", "orphelin + drive").await;
    assert!(audiences_of(&token).iter().any(|aud| aud == AUDIENCE_HOME));
    ctx.drop().await;
}

#[tokio::test]
async fn un_role_sub_accompagne_d_un_role_portail_ouvre_home() {
    let ctx = Context::new().await;
    ctx.sub_role("lecteur", "drive").await;
    let token = ctx
        .token_with_roles("mixte@test.fr", &["lecteur", "budgy"])
        .await;

    assert_admitted(&ctx, &token, "portail_home", "sub + budgy").await;
    assert_forbidden(&ctx, &token, "portail_drive", "sub + budgy").await;
    ctx.drop().await;
}

#[tokio::test]
async fn variantes_de_casse_de_x_portal_sont_refusees() {
    let ctx = Context::new().await;
    let drive = ctx.token_with_roles("drive@test.fr", &["drive"]).await;

    for portal in [
        "Portail_drive",
        "PORTAIL_DRIVE",
        "portail_Drive",
        "portail_ drive",
        "Portail_home",
        "PORTAIL_HOME",
    ] {
        assert_forbidden(&ctx, &drive, portal, "drive").await;
    }
    ctx.drop().await;
}

#[tokio::test]
async fn variantes_d_espaces_autour_de_x_portal_sont_refusees() {
    let ctx = Context::new().await;
    let drive = ctx.token_with_roles("drive@test.fr", &["drive"]).await;

    let mut admitted = Vec::new();
    for portal in [
        " portail_drive",
        "portail_drive ",
        "portail_drive	",
        "	portail_drive",
        " portail_home",
        "portail_home ",
    ] {
        let status = ctx.status_on(&drive, portal).await;
        if status != StatusCode::FORBIDDEN {
            admitted.push(format!("{portal:?} -> {status}"));
        }
    }
    ctx.drop().await;
    assert!(admitted.is_empty(), "variantes non refusées : {admitted:?}");
}

fn relay_service_token() -> String {
    sign(&serde_json::json!({
        "sub": "svc-drive",
        "roles": ["drive_service"],
        "aud": "ch-relay",
        "iss": ISSUER,
        "iat": now(),
        "exp": now() + 600,
    }))
}

#[tokio::test]
async fn jeton_de_service_drive_service_avec_audience_en_chaine_est_rejete_par_401() {
    let ctx = Context::new().await;
    let service_token = relay_service_token();

    for portal in KNOWN_PORTALS {
        let response = ctx.validate(&service_token, Some(portal)).await;
        assert_eq!(
            response.status,
            StatusCode::UNAUTHORIZED,
            "jeton de service sur {portal}"
        );
        assert_eq!(response.body["error"], "unauthorized", "{portal}");
    }
    ctx.drop().await;
}

fn drive_service_token(aud: serde_json::Value) -> String {
    sign(&serde_json::json!({
        "sub": "svc-drive",
        "roles": ["drive_service"],
        "aud": aud,
        "iss": ISSUER,
        "iat": now(),
        "exp": now() + 600,
    }))
}

#[tokio::test]
async fn jeton_de_service_drive_service_avec_audience_en_tableau_est_refuse_par_403_partout() {
    let ctx = Context::new().await;
    let service_token = drive_service_token(serde_json::json!([AUDIENCE_SELF]));

    for portal in KNOWN_PORTALS {
        assert_forbidden(&ctx, &service_token, portal, "jeton de service").await;
    }
    ctx.drop().await;
}

#[tokio::test]
async fn jeton_de_service_drive_service_avec_seulement_l_audience_ch_relay_est_rejete_par_401() {
    let ctx = Context::new().await;
    let service_token = drive_service_token(serde_json::json!(["ch-relay"]));

    for portal in KNOWN_PORTALS {
        let response = ctx.validate(&service_token, Some(portal)).await;
        assert_eq!(
            response.status,
            StatusCode::UNAUTHORIZED,
            "jeton de service sur {portal}"
        );
        assert_eq!(response.body["error"], "unauthorized", "{portal}");
    }
    ctx.drop().await;
}

#[tokio::test]
async fn utilisateur_au_role_drive_service_est_refuse_partout() {
    let ctx = Context::new().await;
    let token = ctx
        .token_with_roles("service@test.fr", &["drive_service"])
        .await;

    for portal in KNOWN_PORTALS {
        assert_forbidden(&ctx, &token, portal, "drive_service").await;
    }
    ctx.drop().await;
}

#[tokio::test]
async fn multi_roles_chaque_portail_du_role_passe() {
    let ctx = Context::new().await;
    let token = ctx
        .token_with_roles("multi@test.fr", &["drive", "budgy", "maloe"])
        .await;

    for portal in [
        "portail_drive",
        "portail_budgy",
        "portail_maloe",
        "portail_home",
    ] {
        assert_admitted(&ctx, &token, portal, "multi-rôles").await;
    }
    assert_forbidden(&ctx, &token, "portail_admin", "multi-rôles").await;
    ctx.drop().await;
}

#[tokio::test]
async fn multi_roles_avec_admin_ouvre_admin_et_les_portails_de_ses_roles() {
    let ctx = Context::new().await;
    let token = ctx
        .token_with_roles("adminmulti@test.fr", &["admin", "drive"])
        .await;

    for portal in ["portail_admin", "portail_drive", "portail_home"] {
        assert_admitted(&ctx, &token, portal, "admin + drive").await;
    }
    assert_forbidden(&ctx, &token, "portail_budgy", "admin + drive").await;
    ctx.drop().await;
}

#[tokio::test]
async fn aucun_refus_d_autorisation_ne_repond_401() {
    let ctx = Context::new().await;
    ctx.sub_role("lecteur", "drive").await;
    let tokens = [
        (
            "aucun rôle",
            ctx.token_with_roles("vide@test.fr", &[]).await,
        ),
        (
            "drive",
            ctx.token_with_roles("drive@test.fr", &["drive"]).await,
        ),
        (
            "admin",
            ctx.token_with_roles("admin@test.fr", &["admin"]).await,
        ),
        (
            "sub",
            ctx.token_with_roles("lecteur@test.fr", &["lecteur"]).await,
        ),
    ];
    let portals = [
        "portail_admin",
        "portail_home",
        "portail_drive",
        "portail_budgy",
        "portail_maloe",
        "portail_inconnu",
        "PORTAIL_DRIVE",
        " portail_home",
    ];

    for (label, token) in &tokens {
        for portal in portals {
            let status = ctx.status_on(token, portal).await;
            assert_ne!(status, StatusCode::UNAUTHORIZED, "{label} sur {portal:?}");
            assert!(
                status == StatusCode::OK || status == StatusCode::FORBIDDEN,
                "{label} sur {portal:?} : {status}"
            );
        }
    }
    ctx.drop().await;
}

#[tokio::test]
async fn le_jeton_porte_l_audience_home_pour_tout_utilisateur_avec_un_role_de_portail_configure() {
    let ctx = Context::new().await;
    ctx.sub_role("lecteur", "drive").await;
    for (email, user_roles) in [
        ("admin@test.fr", vec!["admin"]),
        ("drive@test.fr", vec!["drive"]),
        ("budgy@test.fr", vec!["budgy"]),
        ("home@test.fr", vec!["home"]),
        ("multi@test.fr", vec!["drive", "maloe"]),
        ("mixte@test.fr", vec!["lecteur", "drive"]),
    ] {
        let token = ctx.token_with_roles(email, &user_roles).await;
        let aud = audiences_of(&token);
        assert!(
            aud.iter().any(|value| value == AUDIENCE_HOME),
            "{user_roles:?} : {aud:?}"
        );
    }
    ctx.drop().await;
}

#[tokio::test]
async fn le_jeton_ne_porte_pas_l_audience_home_sans_role_de_portail_configure() {
    let ctx = Context::new().await;
    ctx.sub_role("lecteur", "drive").await;
    for (email, user_roles) in [
        ("vide@test.fr", vec![]),
        ("lecteur@test.fr", vec!["lecteur"]),
        ("user@test.fr", vec!["user"]),
        ("service@test.fr", vec!["drive_service"]),
    ] {
        let token = ctx.token_with_roles(email, &user_roles).await;
        let aud = audiences_of(&token);
        assert!(
            !aud.iter().any(|value| value == AUDIENCE_HOME),
            "{user_roles:?} : {aud:?}"
        );
    }
    ctx.drop().await;
}

#[tokio::test]
async fn get_portals_expose_l_attribut_open() {
    let ctx = Context::new().await;
    let admin = ctx.token_with_roles("admin@test.fr", &["admin"]).await;

    let response = get(
        router(ctx.state.clone()),
        "/portals",
        &[("Authorization", &format!("Bearer {admin}"))],
    )
    .await;

    assert_eq!(response.status, StatusCode::OK);
    let open_by_name: HashMap<String, serde_json::Value> = response
        .body
        .as_array()
        .expect("liste JSON")
        .iter()
        .map(|portal| {
            (
                portal["name"].as_str().unwrap().to_string(),
                portal["open"].clone(),
            )
        })
        .collect();
    assert_eq!(open_by_name.len(), 5, "{}", response.body);
    for (name, expected) in [
        ("admin", false),
        ("home", true),
        ("drive", false),
        ("budgy", false),
        ("maloe", false),
    ] {
        assert_eq!(
            open_by_name.get(name),
            Some(&serde_json::Value::Bool(expected)),
            "portail {name}"
        );
    }
    ctx.drop().await;
}
