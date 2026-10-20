mod common;

use auth::testing::{AppState, PORTAL_HEADER, router};
use axum::http::StatusCode;
use common::*;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use mongodb::Database;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

struct Scene {
    db: Database,
    state: AppState,
}

impl Scene {
    async fn new() -> Self {
        let db = test_db().await;
        let state = test_state(&db).await;
        Self { db, state }
    }

    async fn token(&self, email: &str, user_roles: &[&str]) -> String {
        let by_portal: HashMap<String, Vec<String>> = HashMap::from([(
            "any".to_string(),
            user_roles.iter().map(|role| role.to_string()).collect(),
        )]);
        seed_user(&self.state, email, by_portal).await;
        activate_user(&self.db, email).await;
        login_token(&self.state, email).await
    }

    async fn validate(&self, token: &str, portal: Option<&str>) -> TestResponse {
        let bearer = format!("Bearer {token}");
        let mut headers = vec![("Authorization", bearer.as_str())];
        if let Some(portal) = portal {
            headers.push((PORTAL_HEADER, portal));
        }
        get(router(self.state.clone()), "/validate", &headers).await
    }

    async fn status(&self, token: &str, portal: &str) -> StatusCode {
        self.validate(token, Some(portal)).await.status
    }

    async fn drop(self) {
        self.db.drop().await.unwrap();
    }
}

fn claims_of(token: &str) -> Value {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_exp = false;
    validation.validate_aud = false;
    validation.required_spec_claims = HashSet::new();
    jsonwebtoken::decode::<Value>(
        token,
        &DecodingKey::from_secret(JWT_SECRET.as_bytes()),
        &validation,
    )
    .unwrap()
    .claims
}

fn resign(token: &str, changes: &[(&str, Value)]) -> String {
    let mut claims = claims_of(token);
    for (name, value) in changes {
        claims[*name] = value.clone();
    }
    jsonwebtoken::encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(JWT_SECRET.as_bytes()),
    )
    .unwrap()
}

fn audiences(token: &str) -> Vec<String> {
    claims_of(token)["aud"]
        .as_array()
        .expect("aud en tableau")
        .iter()
        .map(|value| value.as_str().unwrap().to_string())
        .collect()
}

fn assert_forbidden(response: &TestResponse, label: &str) {
    assert_eq!(
        response.status,
        StatusCode::FORBIDDEN,
        "{label} : {}",
        response.body
    );
    assert_eq!(response.body["error"], "forbidden", "{label}");
}

#[tokio::test]
async fn ordre_complet_401_400_403_inconnu_403_sans_role_403_role_403_audience() {
    let scene = Scene::new().await;
    let drive = scene.token("drive@test.fr", &["drive"]).await;
    let sans_role = scene.token("vide@test.fr", &[]).await;
    let iss_etranger = resign(&drive, &[("iss", json!("ch-relay"))]);
    let sans_audience_portail = resign(&drive, &[("aud", json!([AUDIENCE_SELF]))]);

    for portal in [None, Some("portail_inconnu"), Some("portail_budgy")] {
        assert_eq!(
            scene.validate(&iss_etranger, portal).await.status,
            StatusCode::UNAUTHORIZED,
            "jeton refusé avec {portal:?}"
        );
    }
    assert_eq!(
        scene.validate(&sans_role, None).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        scene.validate(&sans_audience_portail, None).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_forbidden(
        &scene.validate(&sans_role, Some("portail_inconnu")).await,
        "portail inconnu sans rôle",
    );
    assert_forbidden(
        &scene.validate(&drive, Some("portail_inconnu")).await,
        "portail inconnu avec rôle",
    );
    assert_forbidden(
        &scene.validate(&sans_role, Some("portail_drive")).await,
        "aucun rôle",
    );
    assert_forbidden(
        &scene.validate(&drive, Some("portail_budgy")).await,
        "rôle différent du portail",
    );
    assert_forbidden(
        &scene
            .validate(&sans_audience_portail, Some("portail_drive"))
            .await,
        "audience du portail absente",
    );
    assert_eq!(scene.status(&drive, "portail_drive").await, StatusCode::OK);

    scene.drop().await;
}

#[tokio::test]
async fn home_open_admet_tout_utilisateur_avec_un_role_de_portail_et_son_jeton_porte_l_audience_home()
 {
    let scene = Scene::new().await;
    let mut tokens = Vec::new();
    for (email, user_roles) in [
        ("drive@test.fr", vec!["drive"]),
        ("budgy@test.fr", vec!["budgy"]),
        ("maloe@test.fr", vec!["maloe"]),
        ("admin@test.fr", vec!["admin"]),
        ("multi@test.fr", vec!["drive", "budgy"]),
    ] {
        tokens.push((email, scene.token(email, &user_roles).await));
    }

    for (email, token) in &tokens {
        assert!(
            audiences(token).contains(&AUDIENCE_HOME.to_string()),
            "{email} : {:?}",
            audiences(token)
        );
        assert_eq!(
            scene.status(token, "portail_home").await,
            StatusCode::OK,
            "{email}"
        );
    }

    scene.drop().await;
}

#[tokio::test]
async fn home_open_refuse_un_utilisateur_sans_role_de_portail_et_son_jeton_n_a_pas_l_audience_home()
{
    let scene = Scene::new().await;
    let sans_role = scene.token("vide@test.fr", &[]).await;

    assert!(!audiences(&sans_role).contains(&AUDIENCE_HOME.to_string()));
    assert_forbidden(
        &scene.validate(&sans_role, Some("portail_home")).await,
        "home sans rôle",
    );

    scene.drop().await;
}

#[tokio::test]
async fn bon_role_sans_l_audience_du_portail_renvoie_403() {
    let scene = Scene::new().await;
    let drive = scene.token("drive@test.fr", &["drive"]).await;
    let admin = scene.token("admin@test.fr", &["admin"]).await;

    let cases = [
        (
            resign(&drive, &[("aud", json!([AUDIENCE_SELF, AUDIENCE_HOME]))]),
            "portail_drive",
        ),
        (
            resign(&drive, &[("aud", json!([AUDIENCE_SELF, AUDIENCE_DRIVE]))]),
            "portail_home",
        ),
        (
            resign(&admin, &[("aud", json!([AUDIENCE_SELF, AUDIENCE_HOME]))]),
            "portail_admin",
        ),
    ];
    for (token, portal) in &cases {
        assert_forbidden(&scene.validate(token, Some(portal)).await, portal);
    }

    scene.drop().await;
}

#[tokio::test]
async fn audience_du_portail_sans_le_role_renvoie_403() {
    let scene = Scene::new().await;
    let drive = scene.token("drive@test.fr", &["drive"]).await;
    let toutes = json!([
        AUDIENCE_SELF,
        AUDIENCE_ADMIN,
        AUDIENCE_HOME,
        AUDIENCE_DRIVE,
        AUDIENCE_BUDGY,
        AUDIENCE_MALOE
    ]);

    let budgy_avec_toutes = resign(
        &drive,
        &[("roles", json!(["budgy"])), ("aud", toutes.clone())],
    );
    for portal in ["portail_drive", "portail_admin", "portail_maloe"] {
        assert_forbidden(
            &scene.validate(&budgy_avec_toutes, Some(portal)).await,
            portal,
        );
    }
    assert_eq!(
        scene.status(&budgy_avec_toutes, "portail_budgy").await,
        StatusCode::OK
    );

    for roles in [json!([]), json!(["drive_service"])] {
        let token = resign(&drive, &[("roles", roles.clone()), ("aud", toutes.clone())]);
        for portal in [
            "portail_admin",
            "portail_home",
            "portail_drive",
            "portail_budgy",
            "portail_maloe",
        ] {
            assert_forbidden(
                &scene.validate(&token, Some(portal)).await,
                &format!("rôles {roles} sur {portal}"),
            );
        }
    }

    scene.drop().await;
}

#[tokio::test]
async fn x_portal_n_est_jamais_nettoye_des_espaces() {
    let scene = Scene::new().await;
    let drive = scene.token("drive@test.fr", &["drive"]).await;

    for portal in [
        " portail_drive",
        "portail_drive ",
        "portail_drive\t",
        "\tportail_drive",
        " portail_home ",
        "portail_ drive",
    ] {
        let response = scene.validate(&drive, Some(portal)).await;
        assert_ne!(response.status, StatusCode::OK, "{portal:?}");
        assert_ne!(response.status, StatusCode::UNAUTHORIZED, "{portal:?}");
    }
    assert_eq!(scene.status(&drive, "portail_drive").await, StatusCode::OK);

    scene.drop().await;
}

#[tokio::test]
async fn aucun_jeton_emis_ne_porte_de_claim_ip() {
    let scene = Scene::new().await;
    for (email, user_roles) in [
        ("drive@test.fr", vec!["drive"]),
        ("admin@test.fr", vec!["admin"]),
        ("multi@test.fr", vec!["drive", "budgy", "maloe"]),
        ("vide@test.fr", vec![]),
    ] {
        let claims = claims_of(&scene.token(email, &user_roles).await);
        assert!(claims.get("ip").is_none(), "{email} : {claims}");
    }

    scene.drop().await;
}
