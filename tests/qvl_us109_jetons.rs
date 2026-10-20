mod common;

use auth::testing::{AppState, CLIENT_IP_HEADER, Environment, PORTAL_HEADER, router};
use axum::http::StatusCode;
use common::*;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde_json::{Value, json};
use std::collections::HashSet;

const ALG_NONE_HEADER: &str = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0";
const AUDIENCE_RELAY: &str = "ch-relay";
const ISSUER_ETRANGER: &str = "ch-relay";

struct Scene {
    db: mongodb::Database,
    state: AppState,
    drive: String,
    admin: String,
}

impl Scene {
    async fn new() -> Self {
        let db = test_db().await;
        let state = test_state(&db).await;
        seed_user(
            &state,
            "drive@test.fr",
            roles(&[("portail_drive", "drive")]),
        )
        .await;
        seed_admin(&state, "admin@test.fr").await;
        let drive = login_token(&state, "drive@test.fr").await;
        let admin = login_token(&state, "admin@test.fr").await;
        Self {
            db,
            state,
            drive,
            admin,
        }
    }

    async fn validate(&self, token: &str, portal: &str) -> TestResponse {
        self.validate_from(token, portal, None).await
    }

    async fn validate_from(&self, token: &str, portal: &str, ip: Option<&str>) -> TestResponse {
        let bearer = format!("Bearer {token}");
        let mut headers = vec![("Authorization", bearer.as_str()), (PORTAL_HEADER, portal)];
        if let Some(ip) = ip {
            headers.push((CLIENT_IP_HEADER, ip));
        }
        get(router(self.state.clone()), "/validate", &headers).await
    }

    async fn bearer_get(&self, path: &str, token: &str) -> TestResponse {
        get(
            router(self.state.clone()),
            path,
            &[("Authorization", &format!("Bearer {token}"))],
        )
        .await
    }

    async fn statuses(&self, drive_token: &str, admin_token: &str) -> [StatusCode; 3] {
        [
            self.validate(drive_token, "portail_drive").await.status,
            self.bearer_get("/me", drive_token).await.status,
            self.bearer_get("/users", admin_token).await.status,
        ]
    }

    async fn drop(self) {
        self.db.drop().await.unwrap();
    }
}

fn payload(token: &str) -> Value {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_aud = false;
    validation.validate_exp = false;
    validation.required_spec_claims = HashSet::new();
    jsonwebtoken::decode::<Value>(
        token,
        &DecodingKey::from_secret(JWT_SECRET.as_bytes()),
        &validation,
    )
    .expect("payload lisible")
    .claims
}

fn sign(claims: &Value, algorithm: Algorithm, secret: &str) -> String {
    jsonwebtoken::encode(
        &Header::new(algorithm),
        claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .unwrap()
}

fn forge(claims: &Value) -> String {
    sign(claims, Algorithm::HS256, JWT_SECRET)
}

fn reforge(token: &str, mutate: impl Fn(&mut serde_json::Map<String, Value>)) -> String {
    let mut claims = payload(token);
    mutate(claims.as_object_mut().unwrap());
    forge(&claims)
}

fn with_claim(token: &str, name: &str, value: Value) -> String {
    reforge(token, |claims| {
        claims.insert(name.to_string(), value.clone());
    })
}

fn without_claim(token: &str, name: &str) -> String {
    reforge(token, |claims| {
        claims.remove(name);
    })
}

fn segments(token: &str) -> Vec<&str> {
    token.split('.').collect()
}

const ALL_OK: [StatusCode; 3] = [StatusCode::OK, StatusCode::OK, StatusCode::OK];
const ALL_401: [StatusCode; 3] = [
    StatusCode::UNAUTHORIZED,
    StatusCode::UNAUTHORIZED,
    StatusCode::UNAUTHORIZED,
];

#[tokio::test]
async fn temoin_un_jeton_reforge_a_l_identique_est_accepte_partout() {
    let scene = Scene::new().await;
    let drive = reforge(&scene.drive, |_| {});
    let admin = reforge(&scene.admin, |_| {});

    assert_eq!(scene.statuses(&drive, &admin).await, ALL_OK);

    scene.drop().await;
}

#[tokio::test]
async fn ac1_iss_etranger_renvoie_401_sur_validate_me_et_users() {
    let scene = Scene::new().await;
    let drive = with_claim(&scene.drive, "iss", json!(ISSUER_ETRANGER));
    let admin = with_claim(&scene.admin, "iss", json!(ISSUER_ETRANGER));

    assert_eq!(scene.statuses(&drive, &admin).await, ALL_401);

    scene.drop().await;
}

#[tokio::test]
async fn ac1_iss_proche_mais_different_renvoie_401() {
    let scene = Scene::new().await;
    for iss in [
        json!(format!("{ISSUER} ")),
        json!(ISSUER.to_uppercase()),
        json!(""),
        json!([ISSUER]),
        Value::Null,
    ] {
        let drive = with_claim(&scene.drive, "iss", iss.clone());
        let admin = with_claim(&scene.admin, "iss", iss.clone());
        assert_eq!(scene.statuses(&drive, &admin).await, ALL_401, "iss : {iss}");
    }

    scene.drop().await;
}

#[tokio::test]
async fn ac1_iss_absent_renvoie_401_sur_validate_me_et_users() {
    let scene = Scene::new().await;
    let drive = without_claim(&scene.drive, "iss");
    let admin = without_claim(&scene.admin, "iss");

    assert_eq!(scene.statuses(&drive, &admin).await, ALL_401);

    scene.drop().await;
}

#[tokio::test]
async fn ac1_jeton_d_une_autre_instance_auth_avec_le_meme_secret_renvoie_401() {
    let scene = Scene::new().await;
    let mut config = test_config(Environment::Dev, false, Vec::new());
    config.token.issuer = "ml-api-authenticator".to_string();
    config.token.audience = "ml-api-authenticator".to_string();
    let autre = state_for_config(&scene.db, config);
    let jeton_etranger = login_token(&autre, "drive@test.fr").await;
    let admin_etranger = login_token(&autre, "admin@test.fr").await;

    assert_eq!(
        scene.statuses(&jeton_etranger, &admin_etranger).await,
        ALL_401
    );

    scene.drop().await;
}

#[tokio::test]
async fn ac1_audience_etrangere_ch_relay_avec_role_drive_service_renvoie_401() {
    let scene = Scene::new().await;
    let relay = reforge(&scene.drive, |claims| {
        claims.insert("aud".to_string(), json!([AUDIENCE_RELAY]));
        claims.insert("roles".to_string(), json!(["drive_service"]));
    });
    let relay_admin = reforge(&scene.admin, |claims| {
        claims.insert("aud".to_string(), json!([AUDIENCE_RELAY]));
    });

    assert_eq!(scene.statuses(&relay, &relay_admin).await, ALL_401);
    assert_eq!(
        scene.validate(&relay, "portail_admin").await.status,
        StatusCode::UNAUTHORIZED
    );

    scene.drop().await;
}

#[tokio::test]
async fn ac1_audience_du_portail_sans_audience_self_renvoie_401() {
    let scene = Scene::new().await;
    let drive = with_claim(&scene.drive, "aud", json!([AUDIENCE_DRIVE]));
    let admin = with_claim(&scene.admin, "aud", json!([AUDIENCE_ADMIN]));

    assert_eq!(scene.statuses(&drive, &admin).await, ALL_401);

    scene.drop().await;
}

#[tokio::test]
async fn ac1_aud_absent_renvoie_401() {
    let scene = Scene::new().await;
    let drive = without_claim(&scene.drive, "aud");
    let admin = without_claim(&scene.admin, "aud");

    assert_eq!(scene.statuses(&drive, &admin).await, ALL_401);

    scene.drop().await;
}

#[tokio::test]
async fn ac1_aud_tableau_vide_renvoie_401() {
    let scene = Scene::new().await;
    let drive = with_claim(&scene.drive, "aud", json!([]));
    let admin = with_claim(&scene.admin, "aud", json!([]));

    assert_eq!(scene.statuses(&drive, &admin).await, ALL_401);

    scene.drop().await;
}

#[tokio::test]
async fn ac1_aud_sous_forme_de_chaine_renvoie_401_meme_egale_a_l_audience_self() {
    let scene = Scene::new().await;
    let drive = with_claim(&scene.drive, "aud", json!(AUDIENCE_SELF));
    let admin = with_claim(&scene.admin, "aud", json!(AUDIENCE_SELF));

    assert_eq!(scene.statuses(&drive, &admin).await, ALL_401);

    scene.drop().await;
}

#[tokio::test]
async fn ac1_jeton_type_relay_service_token_avec_aud_ch_relay_en_chaine_renvoie_401() {
    let scene = Scene::new().await;
    let relay = reforge(&scene.drive, |claims| {
        claims.insert("aud".to_string(), json!(AUDIENCE_RELAY));
        claims.insert("roles".to_string(), json!(["drive_service"]));
    });
    let relay_admin = with_claim(&scene.admin, "aud", json!(AUDIENCE_RELAY));

    assert_eq!(scene.statuses(&relay, &relay_admin).await, ALL_401);
    for portal in ["portail_admin", "portail_drive"] {
        assert_eq!(
            scene.validate(&relay, portal).await.status,
            StatusCode::UNAUTHORIZED,
            "portail : {portal}"
        );
    }

    scene.drop().await;
}

#[tokio::test]
async fn ac1_aud_null_ou_non_textuel_renvoie_401() {
    let scene = Scene::new().await;
    for aud in [Value::Null, json!(42), json!({ "aud": AUDIENCE_SELF })] {
        let drive = with_claim(&scene.drive, "aud", aud.clone());
        let admin = with_claim(&scene.admin, "aud", aud.clone());
        assert_eq!(scene.statuses(&drive, &admin).await, ALL_401, "aud : {aud}");
    }

    scene.drop().await;
}

#[tokio::test]
async fn ac1_aud_self_seulement_suffit_pour_me_et_users() {
    let scene = Scene::new().await;
    let drive = with_claim(&scene.drive, "aud", json!([AUDIENCE_SELF]));
    let admin = with_claim(&scene.admin, "aud", json!([AUDIENCE_SELF]));

    assert_eq!(scene.bearer_get("/me", &drive).await.status, StatusCode::OK);
    assert_eq!(
        scene.bearer_get("/users", &admin).await.status,
        StatusCode::OK
    );

    scene.drop().await;
}

#[tokio::test]
async fn ac1_jeton_rejete_sur_validate_donne_401_avant_le_400_x_portal_absent() {
    let scene = Scene::new().await;
    let drive = with_claim(&scene.drive, "iss", json!(ISSUER_ETRANGER));

    let response = get(
        router(scene.state.clone()),
        "/validate",
        &[("Authorization", &format!("Bearer {drive}"))],
    )
    .await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);

    scene.drop().await;
}

#[tokio::test]
async fn ac1_exp_absent_ou_depasse_renvoie_401() {
    let scene = Scene::new().await;
    let now = payload(&scene.drive)["iat"].as_u64().unwrap();
    let sans_exp = without_claim(&scene.drive, "exp");
    let expire = reforge(&scene.drive, |claims| {
        claims.insert("iat".to_string(), json!(now - 3600));
        claims.insert("exp".to_string(), json!(now - 600));
    });

    for token in [sans_exp, expire] {
        assert_eq!(
            scene.validate(&token, "portail_drive").await.status,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            scene.bearer_get("/me", &token).await.status,
            StatusCode::UNAUTHORIZED
        );
    }

    scene.drop().await;
}

#[tokio::test]
async fn algorithme_none_renvoie_401() {
    let scene = Scene::new().await;
    for source in [&scene.drive, &scene.admin] {
        let parts = segments(source);
        let sans_signature = format!("{ALG_NONE_HEADER}.{}.", parts[1]);
        let signature_conservee = format!("{ALG_NONE_HEADER}.{}.{}", parts[1], parts[2]);
        for token in [sans_signature, signature_conservee] {
            assert_eq!(
                scene.validate(&token, "portail_drive").await.status,
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                scene.bearer_get("/me", &token).await.status,
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                scene.bearer_get("/users", &token).await.status,
                StatusCode::UNAUTHORIZED
            );
        }
    }

    scene.drop().await;
}

#[tokio::test]
async fn algorithme_hs512_avec_le_bon_secret_renvoie_401() {
    let scene = Scene::new().await;
    let drive = sign(&payload(&scene.drive), Algorithm::HS512, JWT_SECRET);
    let admin = sign(&payload(&scene.admin), Algorithm::HS512, JWT_SECRET);

    assert_eq!(scene.statuses(&drive, &admin).await, ALL_401);

    scene.drop().await;
}

#[tokio::test]
async fn algorithme_hs384_avec_le_bon_secret_renvoie_401() {
    let scene = Scene::new().await;
    let drive = sign(&payload(&scene.drive), Algorithm::HS384, JWT_SECRET);
    let admin = sign(&payload(&scene.admin), Algorithm::HS384, JWT_SECRET);

    assert_eq!(scene.statuses(&drive, &admin).await, ALL_401);

    scene.drop().await;
}

#[tokio::test]
async fn signature_alteree_renvoie_401() {
    let scene = Scene::new().await;
    let alter = |token: &str| {
        let mut chars: Vec<char> = token.chars().collect();
        let last = chars.len() - 2;
        chars[last] = if chars[last] == 'A' { 'B' } else { 'A' };
        chars.into_iter().collect::<String>()
    };

    assert_eq!(
        scene
            .statuses(&alter(&scene.drive), &alter(&scene.admin))
            .await,
        ALL_401
    );

    scene.drop().await;
}

#[tokio::test]
async fn payload_modifie_sous_la_signature_d_origine_renvoie_401() {
    let scene = Scene::new().await;
    let escalade = reforge(&scene.drive, |claims| {
        claims.insert("roles".to_string(), json!(["admin"]));
        claims.insert("aud".to_string(), json!([AUDIENCE_SELF, AUDIENCE_ADMIN]));
    });
    let original = segments(&scene.drive);
    let modifie = segments(&escalade);
    let greffe = format!("{}.{}.{}", original[0], modifie[1], original[2]);

    assert_eq!(
        scene.validate(&greffe, "portail_admin").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        scene.bearer_get("/users", &greffe).await.status,
        StatusCode::UNAUTHORIZED
    );

    scene.drop().await;
}

#[tokio::test]
async fn jeton_signe_avec_un_autre_secret_renvoie_401() {
    let scene = Scene::new().await;
    let autre_secret = "un-autre-secret-de-test-suffisamment-long!!";
    let drive = sign(&payload(&scene.drive), Algorithm::HS256, autre_secret);
    let admin = sign(&payload(&scene.admin), Algorithm::HS256, autre_secret);

    assert_eq!(scene.statuses(&drive, &admin).await, ALL_401);

    scene.drop().await;
}

#[tokio::test]
async fn validate_audience_self_sans_audience_du_portail_renvoie_403() {
    let scene = Scene::new().await;
    let drive = with_claim(&scene.drive, "aud", json!([AUDIENCE_SELF]));

    let response = scene.validate(&drive, "portail_drive").await;

    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert_eq!(response.body["error"], "forbidden");

    scene.drop().await;
}

#[tokio::test]
async fn validate_role_present_mais_audience_d_un_autre_portail_renvoie_403() {
    let scene = Scene::new().await;
    let drive = with_claim(&scene.drive, "aud", json!([AUDIENCE_SELF, AUDIENCE_BUDGY]));

    assert_eq!(
        scene.validate(&drive, "portail_drive").await.status,
        StatusCode::FORBIDDEN
    );

    scene.drop().await;
}

#[tokio::test]
async fn validate_admin_sans_audience_admin_renvoie_403() {
    let scene = Scene::new().await;
    let admin = with_claim(&scene.admin, "aud", json!([AUDIENCE_SELF]));

    assert_eq!(
        scene.validate(&admin, "portail_admin").await.status,
        StatusCode::FORBIDDEN
    );

    scene.drop().await;
}

#[tokio::test]
async fn validate_jeton_drive_presente_sur_portail_budgy_renvoie_403() {
    let scene = Scene::new().await;

    let budgy = scene.validate(&scene.drive, "portail_budgy").await;
    let drive = scene.validate(&scene.drive, "portail_drive").await;

    assert_eq!(budgy.status, StatusCode::FORBIDDEN);
    assert_eq!(budgy.body["error"], "forbidden");
    assert_eq!(drive.status, StatusCode::OK);

    scene.drop().await;
}

#[tokio::test]
async fn validate_jeton_drive_refuse_en_403_sur_admin_et_maloe() {
    let scene = Scene::new().await;

    for portal in ["portail_admin", "portail_maloe"] {
        assert_eq!(
            scene.validate(&scene.drive, portal).await.status,
            StatusCode::FORBIDDEN,
            "portail : {portal}"
        );
    }

    scene.drop().await;
}

#[tokio::test]
async fn validate_utilisateur_multi_roles_porte_toutes_ses_audiences_et_passe_sur_chaque_portail() {
    let scene = Scene::new().await;
    seed_user(
        &scene.state,
        "multi@test.fr",
        roles(&[
            ("portail_drive", "drive"),
            ("portail_budgy", "budgy"),
            ("portail_maloe", "maloe"),
        ]),
    )
    .await;
    let token = login_token(&scene.state, "multi@test.fr").await;

    let aud = payload(&token)["aud"].clone();
    for audience in [
        AUDIENCE_SELF,
        AUDIENCE_DRIVE,
        AUDIENCE_BUDGY,
        AUDIENCE_MALOE,
    ] {
        assert!(
            aud.as_array().unwrap().contains(&json!(audience)),
            "aud {aud} sans {audience}"
        );
    }
    for portal in ["portail_drive", "portail_budgy", "portail_maloe"] {
        assert_eq!(
            scene.validate(&token, portal).await.status,
            StatusCode::OK,
            "portail : {portal}"
        );
    }
    assert_eq!(
        scene.validate(&token, "portail_admin").await.status,
        StatusCode::FORBIDDEN
    );

    scene.drop().await;
}

#[tokio::test]
async fn non_regression_admin_ouvre_portail_admin_et_les_routes_d_administration() {
    let scene = Scene::new().await;

    let validate = scene.validate(&scene.admin, "portail_admin").await;
    assert_eq!(validate.status, StatusCode::OK);
    assert_eq!(validate.body["role"], "admin");

    for path in ["/users", "/portals", "/roles", "/me"] {
        assert_eq!(
            scene.bearer_get(path, &scene.admin).await.status,
            StatusCode::OK,
            "route : {path}"
        );
    }
    let aud = payload(&scene.admin)["aud"].clone();
    assert!(aud.as_array().unwrap().contains(&json!(AUDIENCE_SELF)));
    assert!(aud.as_array().unwrap().contains(&json!(AUDIENCE_ADMIN)));

    scene.drop().await;
}

#[tokio::test]
async fn non_regression_admin_refresh_donne_un_jeton_qui_ouvre_encore_l_administration() {
    let scene = Scene::new().await;
    let login = post_json(
        router(scene.state.clone()),
        "/login",
        &format!(r#"{{"email": "admin@test.fr", "password": "{PASSWORD}"}}"#),
        &[],
    )
    .await;
    let refresh = refresh_token_from_cookies(&login.set_cookies);
    let rotated = post_json(
        router(scene.state.clone()),
        "/refresh",
        "",
        &[("Cookie", &format!("{REFRESH_COOKIE}={refresh}"))],
    )
    .await;
    assert_eq!(rotated.status, StatusCode::OK);
    let token = rotated.body["access_token"].as_str().unwrap().to_string();

    assert_eq!(
        scene.validate(&token, "portail_admin").await.status,
        StatusCode::OK
    );
    assert_eq!(
        scene.bearer_get("/users", &token).await.status,
        StatusCode::OK
    );

    scene.drop().await;
}

#[tokio::test]
async fn non_regression_utilisateur_non_admin_refuse_en_403_sur_les_routes_d_administration() {
    let scene = Scene::new().await;

    assert_eq!(
        scene.bearer_get("/users", &scene.drive).await.status,
        StatusCode::FORBIDDEN
    );

    scene.drop().await;
}

#[tokio::test]
async fn ac2_jetons_emis_au_login_sans_claim_ip() {
    let scene = Scene::new().await;
    let login = post_json(
        router(scene.state.clone()),
        "/login",
        &format!(r#"{{"email": "drive@test.fr", "password": "{PASSWORD}"}}"#),
        &[(CLIENT_IP_HEADER, "203.0.113.7")],
    )
    .await;
    let token = login.body["access_token"].as_str().unwrap();

    for claims in [payload(token), payload(&scene.drive), payload(&scene.admin)] {
        assert!(claims.get("ip").is_none(), "claims : {claims}");
    }

    scene.drop().await;
}

#[tokio::test]
async fn ac2_jeton_emis_au_refresh_sans_claim_ip() {
    let scene = Scene::new().await;
    let login = post_json(
        router(scene.state.clone()),
        "/login",
        &format!(r#"{{"email": "drive@test.fr", "password": "{PASSWORD}"}}"#),
        &[(CLIENT_IP_HEADER, "203.0.113.7")],
    )
    .await;
    let refresh = refresh_token_from_cookies(&login.set_cookies);
    let rotated = post_json(
        router(scene.state.clone()),
        "/refresh",
        "",
        &[
            ("Cookie", &format!("{REFRESH_COOKIE}={refresh}")),
            (CLIENT_IP_HEADER, "203.0.113.7"),
        ],
    )
    .await;
    assert_eq!(rotated.status, StatusCode::OK);

    let claims = payload(rotated.body["access_token"].as_str().unwrap());
    assert!(claims.get("ip").is_none(), "claims : {claims}");

    scene.drop().await;
}

#[tokio::test]
async fn ac2_jeton_emis_dans_le_cookie_sans_claim_ip() {
    let scene = Scene::new().await;
    let login = post_json(
        router(scene.state.clone()),
        "/login",
        &format!(r#"{{"email": "drive@test.fr", "password": "{PASSWORD}"}}"#),
        &[(CLIENT_IP_HEADER, "203.0.113.7")],
    )
    .await;
    let prefix = format!("{ACCESS_COOKIE}=");
    let cookie_token = login
        .set_cookies
        .iter()
        .find_map(|cookie| cookie.strip_prefix(&prefix))
        .and_then(|rest| rest.split(';').next())
        .expect("cookie d'accès");

    let claims = payload(cookie_token);
    assert!(claims.get("ip").is_none(), "claims : {claims}");

    scene.drop().await;
}

#[tokio::test]
async fn ac2_jeton_forge_avec_claim_ip_et_iss_aud_corrects_est_accepte_et_ip_ignore() {
    let scene = Scene::new().await;
    let drive = with_claim(&scene.drive, "ip", json!("10.0.0.1"));
    let admin = with_claim(&scene.admin, "ip", json!("10.0.0.1"));

    for ip in [None, Some("10.0.0.1"), Some("8.8.8.8"), Some("2001:db8::1")] {
        assert_eq!(
            scene
                .validate_from(&drive, "portail_drive", ip)
                .await
                .status,
            StatusCode::OK,
            "depuis {ip:?}"
        );
    }
    assert_eq!(scene.bearer_get("/me", &drive).await.status, StatusCode::OK);
    assert_eq!(
        scene.bearer_get("/users", &admin).await.status,
        StatusCode::OK
    );

    scene.drop().await;
}

#[tokio::test]
async fn ac2_claim_ip_ne_contourne_pas_le_controle_d_audience_du_portail() {
    let scene = Scene::new().await;
    let drive = with_claim(&scene.drive, "ip", json!("10.0.0.1"));

    assert_eq!(
        scene
            .validate_from(&drive, "portail_budgy", Some("10.0.0.1"))
            .await
            .status,
        StatusCode::FORBIDDEN
    );

    scene.drop().await;
}

#[tokio::test]
async fn ac2_changer_d_ip_n_invalide_pas_le_jeton() {
    let scene = Scene::new().await;
    let login = post_json(
        router(scene.state.clone()),
        "/login",
        &format!(r#"{{"email": "drive@test.fr", "password": "{PASSWORD}"}}"#),
        &[(CLIENT_IP_HEADER, "203.0.113.7")],
    )
    .await;
    let token = login.body["access_token"].as_str().unwrap().to_string();

    for ip in [
        Some("203.0.113.7"),
        Some("198.51.100.4"),
        Some("::1"),
        Some("2001:db8::42"),
        None,
    ] {
        let response = scene.validate_from(&token, "portail_drive", ip).await;
        assert_eq!(response.status, StatusCode::OK, "depuis {ip:?}");
    }

    scene.drop().await;
}
