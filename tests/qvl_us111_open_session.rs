mod common;
mod qvl_us108_support;
mod qvl_us111_support;

use auth::testing::{AppState, router};
use axum::http::StatusCode;
use common::*;
use mongodb::Database;
use mongodb::bson::doc;
use mongodb::bson::oid::ObjectId;
use qvl_us108_support::{all_revoked, family_of, none_revoked};
use qvl_us111_support::*;
use serde_json::{Value, json};
use std::collections::BTreeSet;

const MARTIN: &str = "martin@test.fr";
const TIME_CLAIMS: [&str; 3] = ["iat", "exp", "jti"];
const TIME_ATTRIBUTES: [&str; 2] = ["expires=", "max-age="];

struct Scene {
    db: Database,
    state: AppState,
    martin: ObjectId,
}

impl Scene {
    async fn with_roles(roles: &[&str]) -> Self {
        let db = test_db().await;
        let state = prepared_state(&db).await;
        let martin = seed_active_user_with_roles(&state, &db, MARTIN, roles).await;
        Self { db, state, martin }
    }

    async fn new() -> Self {
        Self::with_roles(&[]).await
    }

    async fn login(&self) -> RawResponse {
        login_and_refresh_token(&self.state, MARTIN).await
    }

    async fn refresh(&self, refresh_token: &str) -> RawResponse {
        refresh_raw(&self.state, &refresh_cookie(refresh_token)).await
    }

    async fn rotated(&self, refresh_token: &str) -> RawResponse {
        let response = self.refresh(refresh_token).await;
        assert_eq!(response.status, StatusCode::OK, "rotation de préparation");
        response
    }

    async fn me_roles(&self, access_token: &str) -> BTreeSet<String> {
        let me = get(
            router(self.state.clone()),
            "/me",
            &[("Authorization", &format!("Bearer {access_token}"))],
        )
        .await;
        assert_eq!(me.status, StatusCode::OK, "/me avec le jeton rafraîchi");
        string_set(&me.body["roles"])
    }

    async fn drop(self) {
        self.db.drop().await.unwrap();
    }
}

fn string_set(value: &Value) -> BTreeSet<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn stable_claims(token: &str) -> Value {
    let mut claims = payload(token);
    for claim in TIME_CLAIMS {
        claims.as_object_mut().unwrap().remove(claim);
    }
    claims
}

fn stable_attributes(response: &RawResponse, name: &str) -> Vec<String> {
    cookie_attributes(&response.set_cookies, name)
        .unwrap_or_else(|| panic!("cookie {name} posé"))
        .into_iter()
        .filter(|attribute| !TIME_ATTRIBUTES.iter().any(|t| attribute.starts_with(t)))
        .collect()
}

fn body_keys(response: &RawResponse) -> BTreeSet<String> {
    response
        .json()
        .as_object()
        .map(|object| object.keys().cloned().collect())
        .unwrap_or_default()
}

fn audiences(token: &str) -> BTreeSet<String> {
    string_set(&payload(token)["aud"])
}

#[tokio::test]
async fn ac1_la_session_ouverte_par_refresh_est_identique_a_celle_ouverte_par_login() {
    let scene = Scene::with_roles(&["drive", "budgy"]).await;
    let login = scene.login().await;

    let refreshed = scene.rotated(&refresh_token_of(&login)).await;

    assert_eq!(body_keys(&refreshed), body_keys(&login), "clés du corps");
    assert_eq!(refreshed.content_type, login.content_type);
    assert_eq!(
        stable_claims(&access_token_of(&refreshed)),
        stable_claims(&access_token_of(&login)),
        "claims hors horodatage"
    );
    for cookie in [ACCESS_COOKIE, REFRESH_COOKIE] {
        assert_eq!(
            stable_attributes(&refreshed, cookie),
            stable_attributes(&login, cookie),
            "attributs du cookie {cookie}"
        );
    }
    assert_eq!(
        cookie_value(&refreshed.set_cookies, ACCESS_COOKIE),
        Some(access_token_of(&refreshed)),
        "le cookie d'accès porte le jeton du corps"
    );
    scene.drop().await;
}

#[tokio::test]
async fn ac1_le_refresh_emet_un_access_token_et_un_refresh_token_neuf_dans_la_famille_du_login() {
    let scene = Scene::new().await;
    let login = scene.login().await;
    let first = refresh_token_of(&login);

    let refreshed = scene.rotated(&first).await;
    let second = refresh_token_of(&refreshed);

    assert_ne!(second, first);
    assert!(!access_token_of(&refreshed).is_empty());
    let family = family_of(&scene.db, &second).await;
    assert_eq!(family.len(), 2, "le refresh reste dans la famille du login");
    assert_eq!(family_of(&scene.db, &first).await.len(), 2);
    scene.drop().await;
}

async fn refresh_of_inactive_account(status: &str, expected_error: &str) {
    let scene = Scene::new().await;
    let first = refresh_token_of(&scene.login().await);
    let current = refresh_token_of(&scene.rotated(&first).await);
    set_fields(&scene.db, scene.martin, doc! { "status": status }).await;

    let response = scene.refresh(&current).await;

    assert_eq!(response.status, StatusCode::FORBIDDEN, "{status}");
    assert_eq!(response.json()["error"], expected_error, "{status}");
    assert!(
        response.set_cookies.is_empty(),
        "{:?}",
        response.set_cookies
    );
    let family = family_of(&scene.db, &current).await;
    assert_eq!(family.len(), 2, "{status} : aucun jeton émis");
    assert!(all_revoked(&family), "{status} : {family:?}");
    scene.drop().await;
}

#[tokio::test]
async fn s4_refresh_d_un_compte_desactive_renvoie_403_et_revoque_la_famille() {
    refresh_of_inactive_account("disabled", "account_disabled").await;
}

#[tokio::test]
async fn s4_refresh_d_un_compte_en_attente_renvoie_403_et_revoque_la_famille() {
    refresh_of_inactive_account("pending_validation", "account_pending").await;
}

#[tokio::test]
async fn s5_refresh_d_un_compte_supprime_renvoie_401_et_revoque_la_famille() {
    let scene = Scene::new().await;
    let first = refresh_token_of(&scene.login().await);
    let current = refresh_token_of(&scene.rotated(&first).await);
    delete_user_in_db(&scene.db, scene.martin).await;

    let response = scene.refresh(&current).await;

    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert!(response.json()["access_token"].is_null());
    let family = family_of(&scene.db, &current).await;
    assert_eq!(family.len(), 2, "aucun jeton émis");
    assert!(all_revoked(&family), "{family:?}");
    scene.drop().await;
}

#[tokio::test]
async fn s6_refresh_apres_changement_de_roles_porte_les_roles_et_les_audiences_a_jour() {
    let scene = Scene::with_roles(&["drive"]).await;
    let login = scene.login().await;
    assert!(audiences(&access_token_of(&login)).contains(AUDIENCE_DRIVE));
    set_fields(
        &scene.db,
        scene.martin,
        doc! { "roles": ["budgy", "maloe"] },
    )
    .await;

    let refreshed = scene.rotated(&refresh_token_of(&login)).await;
    let token = access_token_of(&refreshed);

    let aud = audiences(&token);
    assert!(aud.contains(AUDIENCE_SELF), "{aud:?}");
    assert!(aud.contains(AUDIENCE_BUDGY), "{aud:?}");
    assert!(aud.contains(AUDIENCE_MALOE), "{aud:?}");
    assert!(!aud.contains(AUDIENCE_DRIVE), "rôle retiré : {aud:?}");
    assert_eq!(payload(&token)["iss"], json!(ISSUER));
    assert_eq!(
        scene.me_roles(&token).await,
        BTreeSet::from(["budgy".to_string(), "maloe".to_string()])
    );
    scene.drop().await;
}

#[tokio::test]
async fn s6_refresh_apres_retrait_de_tous_les_roles_ne_garde_que_l_audience_self() {
    let scene = Scene::with_roles(&["drive", "admin"]).await;
    let login = scene.login().await;
    set_fields(&scene.db, scene.martin, doc! { "roles": [] }).await;

    let refreshed = scene.rotated(&refresh_token_of(&login)).await;
    let token = access_token_of(&refreshed);

    assert_eq!(
        audiences(&token),
        BTreeSet::from([AUDIENCE_SELF.to_string()])
    );
    assert!(scene.me_roles(&token).await.is_empty());
    scene.drop().await;
}

#[tokio::test]
async fn s7_la_reutilisation_d_un_refresh_token_tourne_revoque_toute_la_famille() {
    let scene = Scene::new().await;
    let first = refresh_token_of(&scene.login().await);
    let second = refresh_token_of(&scene.rotated(&first).await);
    let third = refresh_token_of(&scene.rotated(&second).await);
    assert_eq!(family_of(&scene.db, &third).await.len(), 3);

    let replay = scene.refresh(&first).await;

    assert_eq!(replay.status, StatusCode::UNAUTHORIZED);
    assert!(replay.json()["access_token"].is_null());
    let family = family_of(&scene.db, &third).await;
    assert_eq!(family.len(), 3, "aucun jeton émis par le rejeu");
    assert!(all_revoked(&family), "{family:?}");
    assert_eq!(
        scene.refresh(&third).await.status,
        StatusCode::UNAUTHORIZED,
        "le dernier jeton émis par rotation est révoqué"
    );
    scene.drop().await;
}

#[tokio::test]
async fn s7_la_reutilisation_ne_touche_pas_une_autre_famille_du_meme_compte() {
    let scene = Scene::new().await;
    let stolen = refresh_token_of(&scene.login().await);
    let other_device = refresh_token_of(&scene.login().await);
    scene.rotated(&stolen).await;

    scene.refresh(&stolen).await;

    assert!(none_revoked(&family_of(&scene.db, &other_device).await));
    assert_eq!(scene.refresh(&other_device).await.status, StatusCode::OK);
    scene.drop().await;
}

#[tokio::test]
async fn s8_le_refresh_ne_pose_jamais_de_cookie_appareil() {
    let scene = Scene::new().await;
    let login = scene.login().await;
    let device = cookie_value(&login.set_cookies, DEVICE_COOKIE);
    let first = refresh_token_of(&login);

    let without_device = scene.refresh(&first).await;
    assert_eq!(without_device.status, StatusCode::OK);
    assert!(
        !has_cookie(&without_device.set_cookies, DEVICE_COOKIE),
        "{:?}",
        without_device.set_cookies
    );

    let second = refresh_token_of(&without_device);
    let cookie = match &device {
        Some(secret) => format!("{}; {}", refresh_cookie(&second), cookie_appareil(secret)),
        None => refresh_cookie(&second),
    };
    let with_device = refresh_raw(&scene.state, &cookie).await;
    assert_eq!(with_device.status, StatusCode::OK);
    assert!(
        !has_cookie(&with_device.set_cookies, DEVICE_COOKIE),
        "{:?}",
        with_device.set_cookies
    );
    scene.drop().await;
}

#[tokio::test]
async fn s8_le_refresh_d_un_compte_en_liste_blanche_ne_pose_pas_de_cookie_appareil() {
    let db = test_db().await;
    let state = prepared_state(&db).await;
    let (user, secrets) = seed_whitelist_user(&state, MARTIN, &["poste"]).await;
    set_fields(&db, user.id.unwrap(), doc! { "status": "active" }).await;
    let device = cookie_appareil(&secrets[0]);
    let login = login_raw_with_cookie(&state, MARTIN, PASSWORD, Some(&device)).await;
    assert_eq!(login.status, StatusCode::OK, "login de préparation");

    let cookie = format!("{}; {device}", refresh_cookie(&refresh_token_of(&login)));
    let refreshed = refresh_raw(&state, &cookie).await;

    assert_eq!(refreshed.status, StatusCode::OK);
    assert!(
        !has_cookie(&refreshed.set_cookies, DEVICE_COOKIE),
        "{:?}",
        refreshed.set_cookies
    );
    db.drop().await.unwrap();
}

#[tokio::test]
async fn ac2_un_compte_passe_sans_mot_de_passe_ne_peut_plus_se_connecter() {
    let scene = Scene::new().await;
    scene.login().await;
    store_hash(&scene.db, scene.martin, &StoredHash::Null).await;
    let reference = reference_wrong_password_response(&scene.state, &scene.db).await;

    let response = login_raw(&scene.state, MARTIN, PASSWORD).await;

    assert_same_as_wrong_password(&reference, &response, "compte passé à None");
    scene.drop().await;
}
