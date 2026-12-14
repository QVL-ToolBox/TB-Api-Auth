mod common;
mod qvl_us111_support;

use auth::testing::{AppState, Environment};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::*;
use mongodb::Database;
use mongodb::bson::doc;
use mongodb::bson::oid::ObjectId;
use qvl_us111_support::{
    RawResponse, login_body, prepared_state_for, seed_active_user, send_raw, set_fields,
};
use std::collections::BTreeSet;

const ROUTE_PREFIXES: [&str; 2] = ["", "/v1"];
const MARTIN: &str = "martin@test.fr";
const COOKIE_DOMAIN: &str = "auth.example.test";
const ACCESS_MAX_AGE: u64 = 15 * 60;
const REFRESH_MAX_AGE: u64 = 7 * 24 * 3600;
const DEVICE_MAX_AGE: u64 = 2 * 365 * 24 * 3600;
const SESSION_BODY_KEYS: [&str; 3] = ["access_token", "expires_in", "token_type"];
const FOREIGN_DEVICE_SECRET: &str = "secret-d-un-appareil-etranger";

#[derive(Clone, Copy)]
struct Profile {
    label: &'static str,
    cookie_prefix: &'static str,
    prod: bool,
    cookie_secure: bool,
    domain: Option<&'static str>,
}

const PROFILES: [Profile; 4] = [
    Profile {
        label: "dev sans Secure ni Domain",
        cookie_prefix: "ch",
        prod: false,
        cookie_secure: false,
        domain: None,
    },
    Profile {
        label: "dev avec Secure sans Domain",
        cookie_prefix: "web299",
        prod: false,
        cookie_secure: true,
        domain: None,
    },
    Profile {
        label: "dev avec Domain sans Secure",
        cookie_prefix: "pc7",
        prod: false,
        cookie_secure: false,
        domain: Some(COOKIE_DOMAIN),
    },
    Profile {
        label: "prod avec Domain et Secure force",
        cookie_prefix: "ml",
        prod: true,
        cookie_secure: false,
        domain: Some(COOKIE_DOMAIN),
    },
];

const WEB_DEFAULT: Profile = PROFILES[0];

impl Profile {
    fn access(&self) -> String {
        format!("{}_token", self.cookie_prefix)
    }

    fn refresh(&self) -> String {
        format!("{}_refresh", self.cookie_prefix)
    }

    fn device(&self) -> String {
        format!("{}_device", self.cookie_prefix)
    }

    fn shared_attributes(&self) -> BTreeSet<String> {
        let mut attributes: BTreeSet<String> = ["HttpOnly", "SameSite=Lax", "Path=/"]
            .map(String::from)
            .into();
        if self.prod || self.cookie_secure {
            attributes.insert("Secure".to_string());
        }
        if let Some(domain) = self.domain {
            attributes.insert(format!("Domain={domain}"));
        }
        attributes
    }

    fn emitted(&self, max_age: u64) -> BTreeSet<String> {
        let mut attributes = self.shared_attributes();
        attributes.insert(format!("Max-Age={max_age}"));
        attributes
    }

    fn cleared(&self) -> BTreeSet<String> {
        self.emitted(0)
    }

    fn config(&self) -> auth::testing::Config {
        let environment = if self.prod {
            Environment::Prod
        } else {
            Environment::Dev
        };
        let mut config = test_config(environment, self.cookie_secure, Vec::new());
        config.token.cookie_prefix = self.cookie_prefix.to_string();
        config.token.cookie_domain = self.domain.map(String::from);
        config
    }
}

struct Scene {
    db: Database,
    state: AppState,
    profile: Profile,
    route_prefix: &'static str,
    user: ObjectId,
}

impl Scene {
    async fn new(profile: Profile, route_prefix: &'static str) -> Self {
        let db = test_db().await;
        let state = prepared_state_for(&db, profile.config()).await;
        let user = seed_active_user(&state, &db, MARTIN).await;
        Self {
            db,
            state,
            profile,
            route_prefix,
            user,
        }
    }

    async fn whitelisted(route_prefix: &'static str) -> (Self, String) {
        let db = test_db().await;
        let state = prepared_state_for(&db, WEB_DEFAULT.config()).await;
        let (user, secrets) = seed_whitelist_user(&state, MARTIN, &["poste connu"]).await;
        let user = user.id.unwrap();
        set_fields(&db, user, doc! { "status": "active" }).await;
        let scene = Self {
            db,
            state,
            profile: WEB_DEFAULT,
            route_prefix,
            user,
        };
        (scene, secrets[0].clone())
    }

    fn case(&self) -> String {
        format!("{} sur '{}/…'", self.profile.label, self.route_prefix)
    }

    async fn post(&self, route: &str, cookies: &[String], body: String) -> RawResponse {
        let mut request = Request::post(format!("{}{route}", self.route_prefix))
            .header(header::CONTENT_TYPE, "application/json");
        if !cookies.is_empty() {
            request = request.header(header::COOKIE, cookies.join("; "));
        }
        send_raw(&self.state, request.body(Body::from(body)).unwrap()).await
    }

    async fn login(&self, cookies: &[String]) -> RawResponse {
        self.post("/login", cookies, login_body(MARTIN, PASSWORD))
            .await
    }

    async fn opened(&self, cookies: &[String]) -> RawResponse {
        let response = self.login(cookies).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "login de préparation, {}",
            self.case()
        );
        response
    }

    async fn refresh(&self, cookies: &[String]) -> RawResponse {
        self.post("/refresh", cookies, String::new()).await
    }

    async fn logout(&self, cookies: &[String]) -> RawResponse {
        self.post("/logout", cookies, String::new()).await
    }

    fn refresh_cookie(&self, value: &str) -> String {
        format!("{}={value}", self.profile.refresh())
    }

    fn device_cookie(&self, value: &str) -> String {
        format!("{}={value}", self.profile.device())
    }

    fn refresh_value(&self, response: &RawResponse) -> String {
        cookie_parts(response, &self.profile.refresh()).0
    }

    fn device_value(&self, response: &RawResponse) -> String {
        cookie_parts(response, &self.profile.device()).0
    }

    fn assert_cookie(
        &self,
        response: &RawResponse,
        name: &str,
        expected: BTreeSet<String>,
        empty_value: bool,
    ) {
        let (value, attributes) = cookie_parts(response, name);
        assert_eq!(attributes, expected, "attributs de {name}, {}", self.case());
        assert_eq!(
            value.is_empty(),
            empty_value,
            "valeur de {name}, {}",
            self.case()
        );
    }

    fn assert_cookie_names(&self, response: &RawResponse, expected: &[String]) {
        let emitted: Vec<String> = response
            .set_cookies
            .iter()
            .map(|cookie| cookie_name(cookie))
            .collect();
        assert_eq!(emitted, expected, "Set-Cookie émis, {}", self.case());
    }

    fn assert_session_cookies(&self, response: &RawResponse) {
        let profile = self.profile;
        self.assert_cookie(
            response,
            &profile.access(),
            profile.emitted(ACCESS_MAX_AGE),
            false,
        );
        self.assert_cookie(
            response,
            &profile.refresh(),
            profile.emitted(REFRESH_MAX_AGE),
            false,
        );
        assert_eq!(
            cookie_parts(response, &profile.access()).0,
            access_token(response),
            "le cookie d'accès porte le jeton du corps, {}",
            self.case()
        );
    }

    fn assert_refused(&self, response: &RawResponse, status: StatusCode, error: &str, step: &str) {
        assert_eq!(response.status, status, "{step}, {}", self.case());
        assert_eq!(response.json()["error"], error, "{step}, {}", self.case());
        assert!(
            response.set_cookies.is_empty(),
            "{step} : aucun cookie attendu, {} : {:?}",
            self.case(),
            response.set_cookies
        );
    }

    async fn teardown(self) {
        self.db.drop().await.unwrap();
    }
}

fn cookie_name(set_cookie: &str) -> String {
    set_cookie
        .split(';')
        .next()
        .and_then(|pair| pair.split_once('='))
        .map(|(name, _)| name.trim().to_string())
        .unwrap_or_default()
}

fn cookie_parts(response: &RawResponse, name: &str) -> (String, BTreeSet<String>) {
    let prefix = format!("{name}=");
    let matching: Vec<&String> = response
        .set_cookies
        .iter()
        .filter(|cookie| cookie.starts_with(&prefix))
        .collect();
    assert_eq!(
        matching.len(),
        1,
        "un seul Set-Cookie {name} : {:?}",
        response.set_cookies
    );
    let mut parts = matching[0].split(';');
    let value = parts.next().unwrap()[prefix.len()..].trim().to_string();
    let attributes = parts
        .map(|attribute| attribute.trim().to_string())
        .collect();
    (value, attributes)
}

fn access_token(response: &RawResponse) -> String {
    response.json()["access_token"]
        .as_str()
        .expect("access_token dans le corps")
        .to_string()
}

fn body_keys(response: &RawResponse) -> BTreeSet<String> {
    response
        .json()
        .as_object()
        .map(|object| object.keys().cloned().collect())
        .unwrap_or_default()
}

fn session_body_keys() -> BTreeSet<String> {
    SESSION_BODY_KEYS.map(String::from).into()
}

async fn for_each_profile_and_route<F, Fut>(scenario: F)
where
    F: Fn(Scene) -> Fut,
    Fut: std::future::Future<Output = Scene>,
{
    for profile in PROFILES {
        for route_prefix in ROUTE_PREFIXES {
            scenario(Scene::new(profile, route_prefix).await)
                .await
                .teardown()
                .await;
        }
    }
}

async fn for_each_route<F, Fut>(scenario: F)
where
    F: Fn(&'static str) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    for route_prefix in ROUTE_PREFIXES {
        scenario(route_prefix).await;
    }
}

#[tokio::test]
async fn ac1_un_premier_login_depuis_un_appareil_inconnu_pose_exactement_les_trois_cookies() {
    for_each_profile_and_route(|scene| async move {
        let response = scene.opened(&[]).await;

        let profile = scene.profile;
        scene.assert_cookie_names(
            &response,
            &[profile.access(), profile.refresh(), profile.device()],
        );
        scene.assert_session_cookies(&response);
        scene.assert_cookie(
            &response,
            &profile.device(),
            profile.emitted(DEVICE_MAX_AGE),
            false,
        );
        scene
    })
    .await;
}

#[tokio::test]
async fn ac1_un_login_depuis_un_appareil_connu_ne_pose_que_les_cookies_de_session() {
    for_each_profile_and_route(|scene| async move {
        let device = scene.device_value(&scene.opened(&[]).await);

        let response = scene.opened(&[scene.device_cookie(&device)]).await;

        let profile = scene.profile;
        scene.assert_cookie_names(&response, &[profile.access(), profile.refresh()]);
        scene.assert_session_cookies(&response);
        scene
    })
    .await;
}

#[tokio::test]
async fn ac2_le_refresh_repose_les_cookies_de_session_avec_les_memes_attributs_qu_au_login() {
    for_each_profile_and_route(|scene| async move {
        let login = scene.opened(&[]).await;
        let previous = scene.refresh_value(&login);

        let response = scene.refresh(&[scene.refresh_cookie(&previous)]).await;

        assert_eq!(response.status, StatusCode::OK, "{}", scene.case());
        let profile = scene.profile;
        scene.assert_cookie_names(&response, &[profile.access(), profile.refresh()]);
        scene.assert_session_cookies(&response);
        assert_ne!(
            scene.refresh_value(&response),
            previous,
            "rotation, {}",
            scene.case()
        );
        scene
    })
    .await;
}

#[tokio::test]
async fn ac2_le_corps_du_refresh_est_celui_du_login() {
    for_each_profile_and_route(|scene| async move {
        let login = scene.opened(&[]).await;

        let response = scene
            .refresh(&[scene.refresh_cookie(&scene.refresh_value(&login))])
            .await;

        assert_eq!(response.status, StatusCode::OK, "{}", scene.case());
        for body in [&login, &response] {
            assert_eq!(body_keys(body), session_body_keys(), "{}", scene.case());
            assert_eq!(body.json()["token_type"], "Bearer", "{}", scene.case());
            assert_eq!(
                body.json()["expires_in"],
                ACCESS_MAX_AGE,
                "{}",
                scene.case()
            );
        }
        assert_eq!(
            response.content_type,
            login.content_type,
            "{}",
            scene.case()
        );
        scene
    })
    .await;
}

#[tokio::test]
async fn ac2_un_refresh_tourne_ne_fonctionne_plus_et_son_rejeu_revoque_toute_la_famille() {
    for_each_route(|route_prefix| async move {
        let scene = Scene::new(WEB_DEFAULT, route_prefix).await;
        let first = scene.refresh_value(&scene.opened(&[]).await);
        let rotated = scene.refresh(&[scene.refresh_cookie(&first)]).await;
        let second = scene.refresh_value(&rotated);

        let replay = scene.refresh(&[scene.refresh_cookie(&first)]).await;
        let after_replay = scene.refresh(&[scene.refresh_cookie(&second)]).await;

        scene.assert_refused(&replay, StatusCode::UNAUTHORIZED, "unauthorized", "rejeu");
        scene.assert_refused(
            &after_replay,
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "jeton de la même famille après rejeu",
        );
        scene.teardown().await;
    })
    .await;
}

#[tokio::test]
async fn ac2_le_rejeu_ne_revoque_pas_une_autre_session_du_meme_compte() {
    for_each_route(|route_prefix| async move {
        let scene = Scene::new(WEB_DEFAULT, route_prefix).await;
        let stolen = scene.refresh_value(&scene.opened(&[]).await);
        let other = scene.refresh_value(&scene.opened(&[]).await);
        let rotation = scene.refresh(&[scene.refresh_cookie(&stolen)]).await;
        let replay = scene.refresh(&[scene.refresh_cookie(&stolen)]).await;

        let response = scene.refresh(&[scene.refresh_cookie(&other)]).await;

        assert_eq!(
            rotation.status,
            StatusCode::OK,
            "rotation, {}",
            scene.case()
        );
        scene.assert_refused(&replay, StatusCode::UNAUTHORIZED, "unauthorized", "rejeu");
        assert_eq!(response.status, StatusCode::OK, "{}", scene.case());
        scene.teardown().await;
    })
    .await;
}

#[tokio::test]
async fn ac3_le_logout_efface_les_cookies_de_session_avec_les_attributs_exacts() {
    for_each_profile_and_route(|scene| async move {
        let login = scene.opened(&[]).await;

        let response = scene
            .logout(&[scene.refresh_cookie(&scene.refresh_value(&login))])
            .await;

        assert_eq!(response.status, StatusCode::OK, "{}", scene.case());
        let profile = scene.profile;
        scene.assert_cookie_names(&response, &[profile.access(), profile.refresh()]);
        scene.assert_cookie(&response, &profile.access(), profile.cleared(), true);
        scene.assert_cookie(&response, &profile.refresh(), profile.cleared(), true);
        scene
    })
    .await;
}

#[tokio::test]
async fn ac3_le_refresh_d_une_session_fermee_est_refuse() {
    for_each_route(|route_prefix| async move {
        let scene = Scene::new(WEB_DEFAULT, route_prefix).await;
        let refresh = scene.refresh_cookie(&scene.refresh_value(&scene.opened(&[]).await));
        scene.logout(std::slice::from_ref(&refresh)).await;

        let response = scene.refresh(&[refresh]).await;

        scene.assert_refused(
            &response,
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "après logout",
        );
        scene.teardown().await;
    })
    .await;
}

#[tokio::test]
async fn ac4_liste_blanche_le_login_refuse_un_appareil_inconnu_et_accepte_l_appareil_connu() {
    for_each_route(|route_prefix| async move {
        let (scene, secret) = Scene::whitelisted(route_prefix).await;

        let without_device = scene.login(&[]).await;
        let foreign_device = scene
            .login(&[scene.device_cookie(FOREIGN_DEVICE_SECRET)])
            .await;
        let known_device = scene.login(&[scene.device_cookie(&secret)]).await;

        let forbidden = StatusCode::FORBIDDEN;
        scene.assert_refused(
            &without_device,
            forbidden,
            "device_not_allowed",
            "sans appareil",
        );
        scene.assert_refused(
            &foreign_device,
            forbidden,
            "device_not_allowed",
            "appareil inconnu",
        );
        assert_eq!(
            known_device.status,
            StatusCode::OK,
            "appareil connu, {}",
            scene.case()
        );
        let profile = scene.profile;
        scene.assert_cookie_names(&known_device, &[profile.access(), profile.refresh()]);
        scene.assert_session_cookies(&known_device);
        scene.teardown().await;
    })
    .await;
}

#[tokio::test]
async fn ac4_liste_blanche_le_refresh_refuse_un_appareil_inconnu_et_accepte_l_appareil_connu() {
    for_each_route(|route_prefix| async move {
        let (scene, secret) = Scene::whitelisted(route_prefix).await;
        let known = scene.device_cookie(&secret);
        let mut sessions = Vec::new();
        for _ in 0..3 {
            let login = scene.opened(std::slice::from_ref(&known)).await;
            sessions.push(scene.refresh_cookie(&scene.refresh_value(&login)));
        }

        let without_device = scene.refresh(&[sessions[0].clone()]).await;
        let foreign_device = scene
            .refresh(&[
                sessions[1].clone(),
                scene.device_cookie(FOREIGN_DEVICE_SECRET),
            ])
            .await;
        let known_device = scene.refresh(&[sessions[2].clone(), known.clone()]).await;

        let unauthorized = StatusCode::UNAUTHORIZED;
        scene.assert_refused(
            &without_device,
            unauthorized,
            "unauthorized",
            "sans appareil",
        );
        scene.assert_refused(
            &foreign_device,
            unauthorized,
            "unauthorized",
            "appareil inconnu",
        );
        assert_eq!(
            known_device.status,
            StatusCode::OK,
            "appareil connu, {}",
            scene.case()
        );
        scene.assert_session_cookies(&known_device);
        scene.teardown().await;
    })
    .await;
}

#[tokio::test]
async fn ac4_un_compte_desactive_ou_en_attente_est_refuse_au_login_et_au_refresh() {
    for (status, error) in [
        ("disabled", "account_disabled"),
        ("pending_validation", "account_pending"),
    ] {
        for_each_route(|route_prefix| async move {
            let scene = Scene::new(WEB_DEFAULT, route_prefix).await;
            let refresh = scene.refresh_cookie(&scene.refresh_value(&scene.opened(&[]).await));
            set_fields(&scene.db, scene.user, doc! { "status": status }).await;

            let login = scene.login(&[]).await;
            let refreshed = scene.refresh(&[refresh]).await;

            scene.assert_refused(
                &login,
                StatusCode::FORBIDDEN,
                error,
                &format!("login {status}"),
            );
            scene.assert_refused(
                &refreshed,
                StatusCode::FORBIDDEN,
                error,
                &format!("refresh {status}"),
            );
            scene.teardown().await;
        })
        .await;
    }
}

#[tokio::test]
async fn ac5_les_corps_de_login_et_de_refresh_ne_revelent_ni_refresh_ni_secret_d_appareil() {
    for_each_profile_and_route(|scene| async move {
        let login = scene.opened(&[]).await;
        let device = scene.device_value(&login);
        let first = scene.refresh_value(&login);
        let refreshed = scene
            .refresh(&[scene.refresh_cookie(&first), scene.device_cookie(&device)])
            .await;
        let second = scene.refresh_value(&refreshed);

        for (step, response) in [("login", &login), ("refresh", &refreshed)] {
            let body = String::from_utf8_lossy(&response.body).to_string();
            assert_eq!(
                body_keys(response),
                session_body_keys(),
                "{step}, {}",
                scene.case()
            );
            for secret in [&first, &second, &device] {
                assert!(
                    !body.contains(secret.as_str()),
                    "{step} révèle un secret, {}",
                    scene.case()
                );
            }
        }
        scene
    })
    .await;
}

#[tokio::test]
async fn ac6_une_session_ouverte_sous_un_prefixe_se_poursuit_et_se_ferme_sous_l_autre() {
    for (opening, continuing) in [("", "/v1"), ("/v1", "")] {
        let opener = Scene::new(WEB_DEFAULT, opening).await;
        let continuer = Scene {
            db: opener.db.clone(),
            state: opener.state.clone(),
            profile: opener.profile,
            route_prefix: continuing,
            user: opener.user,
        };
        let first = opener.refresh_value(&opener.opened(&[]).await);

        let refreshed = continuer.refresh(&[continuer.refresh_cookie(&first)]).await;
        assert_eq!(refreshed.status, StatusCode::OK, "{}", continuer.case());
        let second = continuer.refresh_cookie(&continuer.refresh_value(&refreshed));
        let closed = opener.logout(std::slice::from_ref(&second)).await;
        let after = continuer.refresh(&[second]).await;

        assert_eq!(closed.status, StatusCode::OK, "{}", opener.case());
        continuer.assert_refused(
            &after,
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "après logout",
        );
        opener.teardown().await;
    }
}
