mod common;
mod qvl_us111_support;
mod qvl_us300_support;
mod qvl_us301_support;

use auth::testing::{
    AccountConfig, AppState, Config, ConfigError, Environment, PORTAL_HEADER, Portal, PortalConfig,
    Settings, TermsConfig, build_password_reset_mailer, hash_secure_token, load_config, router,
};
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use http_body_util::BodyExt;
use mongodb::Database;
use mongodb::bson::oid::ObjectId;
use mongodb::bson::{DateTime, Document, doc};
use qvl_us300_support::*;
use qvl_us301_support::*;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::fmt::MakeWriter;

const EMAIL: &str = "partant-439@test.fr";
const OTHER: &str = "restant-439@test.fr";
const WRONG: &str = "Mauvais-Mot-De-Passe439";
const ROADEO_PATH: &str = "/api/roadeo/me";
const BUDGY_PATH: &str = "/api/budgy/v1/me";
const ROADEO_AUDIENCE: &str = "hb-portal-roadeo";
const BUDGY_AUDIENCE: &str = "ch-api-budgy";
const EXPORT: &str = "/me/export";
const DELETE: &str = "/me/delete";

#[derive(Clone)]
enum Answer {
    Status(u16),
    Delayed(u16, Duration),
    Redirect(u16, &'static str),
    Close,
    Hang,
}

#[derive(Clone, Debug)]
struct Call {
    method: String,
    path: String,
    headers: HashMap<String, String>,
}

impl Call {
    fn token(&self) -> String {
        self.headers
            .get("authorization")
            .and_then(|value| value.strip_prefix("Bearer "))
            .expect("jeton porteur")
            .to_string()
    }

    fn claims(&self) -> Value {
        claims(&self.token())
    }
}

fn claims(token: &str) -> Value {
    let payload = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

#[derive(Clone)]
struct Gateway {
    url: String,
    calls: Arc<Mutex<Vec<Call>>>,
    answers: Arc<Mutex<HashMap<String, Answer>>>,
}

impl Gateway {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway = Self {
            url: format!("http://{}", listener.local_addr().unwrap()),
            calls: Arc::default(),
            answers: Arc::default(),
        };
        let server = gateway.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(server.clone().serve(stream));
            }
        });
        gateway
    }

    async fn serve(self, mut stream: TcpStream) {
        let mut raw = Vec::new();
        let mut chunk = [0u8; 4096];
        while !raw.windows(4).any(|window| window == b"\r\n\r\n") {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(read) => raw.extend_from_slice(&chunk[..read]),
            }
        }
        let text = String::from_utf8_lossy(&raw).to_string();
        let mut lines = text.split("\r\n");
        let mut first = lines.next().unwrap().split(' ');
        let method = first.next().unwrap().to_string();
        let path = first.next().unwrap().to_string();
        let headers = lines
            .take_while(|line| !line.is_empty())
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_string()))
            .collect();
        self.calls.lock().unwrap().push(Call {
            method,
            path: path.clone(),
            headers,
        });
        let answer = self
            .answers
            .lock()
            .unwrap()
            .get(&path)
            .cloned()
            .unwrap_or(Answer::Status(204));
        let (status, location) = match answer {
            Answer::Status(status) => (status, None),
            Answer::Delayed(status, delay) => {
                tokio::time::sleep(delay).await;
                (status, None)
            }
            Answer::Redirect(status, location) => (status, Some(location)),
            Answer::Close => return,
            Answer::Hang => {
                tokio::time::sleep(Duration::from_secs(60)).await;
                return;
            }
        };
        let location = location
            .map(|location| format!("Location: {location}\r\n"))
            .unwrap_or_default();
        let response = format!(
            "HTTP/1.1 {status} Reponse\r\n{location}Content-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let _ = stream.write_all(response.as_bytes()).await;
    }

    fn answer(&self, path: &str, answer: Answer) {
        self.answers
            .lock()
            .unwrap()
            .insert(path.to_string(), answer);
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    fn paths(&self) -> Vec<String> {
        let mut paths: Vec<String> = self.calls().into_iter().map(|call| call.path).collect();
        paths.sort();
        paths
    }
}

fn portal(name: &str, audience: &str, path: Option<&str>) -> PortalConfig {
    PortalConfig {
        name: Portal::from(name),
        audience: audience.to_string(),
        open: false,
        personal_data_path: path.map(str::to_string),
    }
}

fn config(gateway_url: &str) -> Config {
    Config {
        portals: vec![
            portal("admin", AUDIENCE_ADMIN, None),
            portal("roadeo", ROADEO_AUDIENCE, Some(ROADEO_PATH)),
            portal("budgy", BUDGY_AUDIENCE, Some(BUDGY_PATH)),
            portal("drive", AUDIENCE_DRIVE, None),
        ],
        account: Some(AccountConfig {
            gateway_url: Some(gateway_url.to_string()),
        }),
        ..test_config(Environment::Dev, false, Vec::new())
    }
}

struct World {
    db: Database,
    state: AppState,
    gateway: Gateway,
}

async fn world() -> World {
    let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry());
    let gateway = Gateway::start().await;
    let db = test_db().await;
    let state = state_for_config(&db, config(&gateway.url));
    state.users.ensure_indexes().await.unwrap();
    state.roles.ensure_indexes().await.unwrap();
    World { db, state, gateway }
}

#[derive(Clone)]
struct Account {
    id: ObjectId,
    access: String,
    refresh: String,
}

impl Account {
    fn cookie(&self) -> String {
        session_cookie(&self.access, &self.refresh)
    }
}

struct Response {
    status: StatusCode,
    headers: HeaderMap,
    text: String,
}

impl Response {
    fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or(Value::Null)
    }

    fn cookies(&self) -> Vec<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|value| value.to_str().unwrap().to_string())
            .collect()
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|value| value.to_str().unwrap())
    }
}

async fn send(
    state: &AppState,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Response {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = router(state.clone())
        .oneshot(with_connect_info(
            request.body(Body::from(body.to_string())).unwrap(),
        ))
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    Response {
        status,
        headers,
        text: String::from_utf8_lossy(&bytes).to_string(),
    }
}

async fn personal(state: &AppState, path: &str, account: &Account, password: &str) -> Response {
    send(
        state,
        Method::POST,
        path,
        &[("Cookie", &account.cookie())],
        &json!({ "password": password }).to_string(),
    )
    .await
}

async fn login(state: &AppState, email: &str) -> Response {
    send(
        state,
        Method::POST,
        "/login",
        &[],
        &json!({ "email": email, "password": PASSWORD }).to_string(),
    )
    .await
}

async fn refresh(state: &AppState, token: &str) -> Response {
    send(
        state,
        Method::POST,
        "/refresh",
        &[("Cookie", &format!("{REFRESH_COOKIE}={token}"))],
        "",
    )
    .await
}

async fn account_with(world: &World, email: &str, roles: &[&str]) -> Account {
    let id =
        qvl_us111_support::seed_active_user_with_roles(&world.state, &world.db, email, roles).await;
    let response = login(&world.state, email).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text);
    Account {
        id,
        access: response.json()["access_token"]
            .as_str()
            .unwrap()
            .to_string(),
        refresh: refresh_token_from_cookies(&response.cookies()),
    }
}

async fn account(world: &World, email: &str) -> Account {
    account_with(world, email, &[]).await
}

async fn exists(db: &Database, id: ObjectId) -> bool {
    db.collection::<Document>("users")
        .find_one(doc! { "_id": id })
        .await
        .unwrap()
        .is_some()
}

async fn events(db: &Database, id: ObjectId) -> u64 {
    db.collection::<Document>("login_events")
        .count_documents(doc! { "user_id": id })
        .await
        .unwrap()
}

async fn add_event(db: &Database, id: ObjectId, portal: &str, at: DateTime) {
    db.collection::<Document>("login_events")
        .insert_one(doc! { "user_id": id, "portals": [portal], "created_at": at })
        .await
        .unwrap();
}

async fn active_admins(db: &Database) -> u64 {
    db.collection::<Document>("users")
        .count_documents(doc! { "roles": "admin", "status": "active" })
        .await
        .unwrap()
}

fn assert_error(response: &Response, status: StatusCode, error: &str, case: &str) {
    assert_eq!(response.status, status, "{case} : {}", response.text);
    assert_eq!(response.json()["error"], error, "{case}");
}

fn strings(value: &Value) -> BTreeSet<String> {
    value
        .as_array()
        .unwrap_or_else(|| panic!("tableau attendu : {value}"))
        .iter()
        .map(|entry| entry.as_str().unwrap().to_string())
        .collect()
}

fn set(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|value| value.to_string()).collect()
}

async fn assert_untouched(world: &World, account: &Account, expected_events: u64, case: &str) {
    assert!(exists(&world.db, account.id).await, "{case} : compte");
    assert_eq!(
        events(&world.db, account.id).await,
        expected_events,
        "{case} : connexions"
    );
}

#[tokio::test]
async fn le_dernier_admin_recoit_409_sans_aucun_appel_aux_applications() {
    let world = world().await;
    let admin = account_with(&world, EMAIL, &["admin"]).await;
    let disabled =
        qvl_us111_support::seed_active_user_with_roles(&world.state, &world.db, OTHER, &["admin"])
            .await;
    qvl_us111_support::set_fields(&world.db, disabled, doc! { "status": "disabled" }).await;
    let before = events(&world.db, admin.id).await;

    let response = personal(&world.state, DELETE, &admin, PASSWORD).await;

    assert_error(
        &response,
        StatusCode::CONFLICT,
        "last_admin",
        "dernier admin",
    );
    assert!(response.cookies().is_empty());
    assert!(
        world.gateway.calls().is_empty(),
        "{:?}",
        world.gateway.paths()
    );
    assert_untouched(&world, &admin, before, "dernier admin").await;
    assert_eq!(
        refresh(&world.state, &admin.refresh).await.status,
        StatusCode::OK
    );
    world.db.drop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deux_admins_qui_se_suppriment_ensemble_en_laissent_un_sans_toucher_ses_donnees() {
    for round in 0..5 {
        let world = world().await;
        let slow = Answer::Delayed(204, Duration::from_millis(300));
        world.gateway.answer(ROADEO_PATH, slow.clone());
        world.gateway.answer(BUDGY_PATH, slow);
        let first = account_with(&world, EMAIL, &["admin"]).await;
        let second = account_with(&world, OTHER, &["admin"]).await;

        let (one, two) = tokio::join!(
            tokio::spawn({
                let (state, first) = (world.state.clone(), first.clone());
                async move { personal(&state, DELETE, &first, PASSWORD).await }
            }),
            tokio::spawn({
                let (state, second) = (world.state.clone(), second.clone());
                async move { personal(&state, DELETE, &second, PASSWORD).await }
            })
        );
        let (one, two) = (one.unwrap(), two.unwrap());

        let mut statuses = [one.status.as_u16(), two.status.as_u16()];
        statuses.sort();
        assert_eq!(statuses, [200, 409], "tour {round}");
        assert_eq!(active_admins(&world.db).await, 1, "tour {round}");
        let gone = if one.status == StatusCode::OK {
            first.id
        } else {
            second.id
        };
        let subjects: BTreeSet<String> = world
            .gateway
            .calls()
            .iter()
            .map(|call| call.claims()["sub"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(subjects, set(&[&gone.to_hex()]), "tour {round}");
        assert_eq!(world.gateway.calls().len(), 2, "tour {round}");
        world.db.drop().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn un_admin_qui_part_pendant_qu_il_supprime_l_autre_laisse_toujours_un_admin() {
    for round in 0..5 {
        let world = world().await;
        let slow = Answer::Delayed(204, Duration::from_millis(300));
        world.gateway.answer(ROADEO_PATH, slow);
        let first = account_with(&world, EMAIL, &["admin"]).await;
        let second = account_with(&world, OTHER, &["admin"]).await;

        let (one, two) = tokio::join!(
            tokio::spawn({
                let (state, first) = (world.state.clone(), first.clone());
                async move { personal(&state, DELETE, &first, PASSWORD).await }
            }),
            tokio::spawn({
                let state = world.state.clone();
                let bearer = format!("Bearer {}", second.access);
                let uri = format!("/users/{}", first.id.to_hex());
                async move {
                    send(
                        &state,
                        Method::DELETE,
                        &uri,
                        &[("Authorization", &bearer)],
                        "",
                    )
                    .await
                }
            })
        );

        assert!(active_admins(&world.db).await >= 1, "tour {round}");
        assert!(
            exists(&world.db, second.id).await,
            "tour {round} : {} {}",
            one.unwrap().status,
            two.unwrap().status
        );
        world.db.drop().await.unwrap();
    }
}

async fn failure_keeps_the_account_then_retry_succeeds(failing: &str, answer: Answer, case: &str) {
    let world = world().await;
    let leaving = account(&world, EMAIL).await;
    add_event(&world.db, leaving.id, "roadeo", DateTime::now()).await;
    let before = events(&world.db, leaving.id).await;
    world.gateway.answer(failing, answer);

    let refused = personal(&world.state, DELETE, &leaving, PASSWORD).await;

    assert_error(
        &refused,
        StatusCode::BAD_GATEWAY,
        "erasure_incomplete",
        case,
    );
    assert!(
        refused.cookies().is_empty(),
        "{case} : {:?}",
        refused.cookies()
    );
    assert_untouched(&world, &leaving, before, case).await;
    assert!(
        !world.gateway.paths().contains(&"/ailleurs".to_string()),
        "{case} : redirection suivie"
    );
    let renewed = refresh(&world.state, &leaving.refresh).await;
    assert_eq!(renewed.status, StatusCode::OK, "{case} : session conservée");

    world.gateway.answer(failing, Answer::Status(204));
    let accepted = personal(&world.state, DELETE, &leaving, PASSWORD).await;

    assert_eq!(
        accepted.status,
        StatusCode::OK,
        "{case} : {}",
        accepted.text
    );
    assert!(!exists(&world.db, leaving.id).await, "{case}");
    assert_eq!(events(&world.db, leaving.id).await, 0, "{case}");
    world.db.drop().await.unwrap();
}

#[tokio::test]
async fn une_application_en_erreur_bloque_la_suppression() {
    for status in [500, 503, 401, 403] {
        failure_keeps_the_account_then_retry_succeeds(
            BUDGY_PATH,
            Answer::Status(status),
            &status.to_string(),
        )
        .await;
    }
}

#[tokio::test]
async fn une_application_qui_repond_404_n_est_pas_comptee_comme_effacee() {
    failure_keeps_the_account_then_retry_succeeds(ROADEO_PATH, Answer::Status(404), "404").await;
}

#[tokio::test]
async fn une_redirection_n_est_ni_suivie_ni_comptee_comme_effacee() {
    for status in [301, 302, 303, 307, 308] {
        failure_keeps_the_account_then_retry_succeeds(
            BUDGY_PATH,
            Answer::Redirect(status, "/ailleurs"),
            &status.to_string(),
        )
        .await;
    }
}

#[tokio::test]
async fn une_application_qui_coupe_la_connexion_bloque_la_suppression() {
    failure_keeps_the_account_then_retry_succeeds(ROADEO_PATH, Answer::Close, "coupure").await;
}

#[tokio::test]
async fn une_application_qui_depasse_dix_secondes_bloque_la_suppression() {
    let started = std::time::Instant::now();

    failure_keeps_the_account_then_retry_succeeds(BUDGY_PATH, Answer::Hang, "délai").await;

    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_secs(9) && elapsed < Duration::from_secs(25),
        "{elapsed:?}"
    );
}

#[tokio::test]
async fn une_gateway_injoignable_bloque_la_suppression() {
    let db = test_db().await;
    let state = state_for_config(&db, config("http://127.0.0.1:1"));
    let world = World {
        db,
        state,
        gateway: Gateway::start().await,
    };
    let leaving = account(&world, EMAIL).await;
    let before = events(&world.db, leaving.id).await;

    let response = personal(&world.state, DELETE, &leaving, PASSWORD).await;

    assert_error(
        &response,
        StatusCode::BAD_GATEWAY,
        "erasure_incomplete",
        "injoignable",
    );
    assert_untouched(&world, &leaving, before, "injoignable").await;
    world.db.drop().await.unwrap();
}

#[tokio::test]
async fn tout_statut_2xx_vaut_confirmation() {
    for status in [200, 202, 204] {
        let world = world().await;
        world.gateway.answer(ROADEO_PATH, Answer::Status(status));
        world.gateway.answer(BUDGY_PATH, Answer::Status(status));
        let leaving = account(&world, EMAIL).await;

        let response = personal(&world.state, DELETE, &leaving, PASSWORD).await;

        assert_eq!(
            response.status,
            StatusCode::OK,
            "{status} : {}",
            response.text
        );
        world.db.drop().await.unwrap();
    }
}

#[tokio::test]
async fn chaque_application_recoit_un_jeton_court_limite_a_son_role_et_son_audience() {
    let world = world().await;
    let leaving = account_with(&world, EMAIL, &["admin", "drive"]).await;
    account_with(&world, OTHER, &["admin"]).await;

    let response = personal(&world.state, DELETE, &leaving, PASSWORD).await;

    assert_eq!(response.status, StatusCode::OK, "{}", response.text);
    assert_eq!(world.gateway.paths(), [BUDGY_PATH, ROADEO_PATH]);
    for call in world.gateway.calls() {
        let (name, audience) = if call.path == ROADEO_PATH {
            ("roadeo", ROADEO_AUDIENCE)
        } else {
            ("budgy", BUDGY_AUDIENCE)
        };
        let claims = call.claims();
        assert_eq!(call.method, "DELETE", "{name}");
        assert_eq!(claims["sub"], leaving.id.to_hex(), "{name}");
        assert_eq!(claims["roles"], json!([name]), "{name}");
        assert_eq!(
            claims["aud"].as_array().unwrap().len(),
            2,
            "{name} : {claims}"
        );
        assert_eq!(
            strings(&claims["aud"]),
            set(&[AUDIENCE_SELF, audience]),
            "{name}"
        );
        assert_eq!(
            claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
            60,
            "{name}"
        );
        assert_eq!(claims["iss"], ISSUER, "{name}");
        assert!(!call.headers.contains_key("cookie"), "{name}");
        assert!(!response.text.contains(&call.token()), "{name}");
        let validated = send(
            &world.state,
            Method::GET,
            "/validate",
            &[
                ("Authorization", &format!("Bearer {}", call.token())),
                (PORTAL_HEADER, &format!("portail_{name}")),
            ],
            "",
        )
        .await;
        assert_eq!(
            validated.status,
            StatusCode::UNAUTHORIZED,
            "{name} : {}",
            validated.text
        );
    }
    world.db.drop().await.unwrap();
}

#[tokio::test]
async fn un_mot_de_passe_faux_repond_403_invalid_password_sur_les_deux_routes() {
    let world = world().await;
    let leaving = account(&world, EMAIL).await;
    let before = events(&world.db, leaving.id).await;

    for path in [EXPORT, DELETE, "/v1/me/export", "/v1/me/delete"] {
        let response = personal(&world.state, path, &leaving, WRONG).await;
        assert_error(&response, StatusCode::FORBIDDEN, "invalid_password", path);
        assert!(response.cookies().is_empty(), "{path}");
        assert!(!response.text.contains(EMAIL), "{path}");
    }

    assert!(world.gateway.calls().is_empty());
    assert_untouched(&world, &leaving, before, "mot de passe faux").await;
    world.db.drop().await.unwrap();
}

#[tokio::test]
async fn un_compte_sans_mot_de_passe_repond_403_invalid_password() {
    let world = world().await;
    let leaving = account(&world, EMAIL).await;
    world
        .db
        .collection::<Document>("users")
        .update_one(
            doc! { "_id": leaving.id },
            doc! { "$unset": { "password_hash": "" } },
        )
        .await
        .unwrap();

    for path in [EXPORT, DELETE] {
        let response = personal(&world.state, path, &leaving, PASSWORD).await;
        assert_error(&response, StatusCode::FORBIDDEN, "invalid_password", path);
    }

    assert!(exists(&world.db, leaving.id).await);
    world.db.drop().await.unwrap();
}

#[tokio::test]
async fn sans_session_valide_les_deux_routes_repondent_401() {
    let world = world().await;
    let leaving = account(&world, EMAIL).await;
    let mut expired = claims(&leaving.access);
    expired["iat"] = json!(1_700_000_000);
    expired["exp"] = json!(1_700_000_900);
    let expired = jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        &expired,
        &jsonwebtoken::EncodingKey::from_secret(JWT_SECRET.as_bytes()),
    )
    .unwrap();
    let body = json!({ "password": PASSWORD }).to_string();

    for cookie in [
        String::new(),
        format!("{ACCESS_COOKIE}=n-importe-quoi"),
        format!("{ACCESS_COOKIE}={expired}"),
    ] {
        for path in [EXPORT, DELETE] {
            let response = send(
                &world.state,
                Method::POST,
                path,
                &[("Cookie", &cookie)],
                &body,
            )
            .await;
            assert_error(&response, StatusCode::UNAUTHORIZED, "unauthorized", path);
        }
    }

    assert!(exists(&world.db, leaving.id).await);
    assert!(world.gateway.calls().is_empty());
    world.db.drop().await.unwrap();
}

#[tokio::test]
async fn un_compte_non_actif_est_refuse_sans_rien_toucher() {
    let world = world().await;
    let leaving = account(&world, EMAIL).await;
    let before = events(&world.db, leaving.id).await;

    for (status, error) in [
        ("pending_validation", "account_pending"),
        ("disabled", "account_disabled"),
    ] {
        qvl_us111_support::set_fields(&world.db, leaving.id, doc! { "status": status }).await;
        for path in [EXPORT, DELETE] {
            let response = personal(&world.state, path, &leaving, PASSWORD).await;
            assert_error(&response, StatusCode::FORBIDDEN, error, path);
        }
    }

    assert!(world.gateway.calls().is_empty());
    assert_untouched(&world, &leaving, before, "non actif").await;
    world.db.drop().await.unwrap();
}

#[tokio::test]
async fn le_quota_est_commun_aux_deux_routes_et_distinct_par_utilisateur() {
    let world = world().await;
    let leaving = account(&world, EMAIL).await;
    let other = account(&world, OTHER).await;

    for path in [EXPORT, DELETE, EXPORT, DELETE, EXPORT] {
        let response = personal(&world.state, path, &leaving, WRONG).await;
        assert_eq!(response.status, StatusCode::FORBIDDEN, "{path}");
    }
    for path in [EXPORT, DELETE] {
        let response = personal(&world.state, path, &leaving, PASSWORD).await;
        assert_error(
            &response,
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_requests",
            path,
        );
        let retry: u64 = response
            .header("retry-after")
            .expect("Retry-After")
            .parse()
            .unwrap();
        assert!((1..=300).contains(&retry), "{path} : {retry}");
    }

    assert!(exists(&world.db, leaving.id).await);
    assert!(world.gateway.calls().is_empty());
    assert_eq!(
        personal(&world.state, EXPORT, &other, PASSWORD)
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(login(&world.state, EMAIL).await.status, StatusCode::OK);
    world.db.drop().await.unwrap();
}

#[tokio::test]
async fn un_quota_de_connexion_epuise_ne_bloque_pas_les_donnees_personnelles() {
    let world = world().await;
    let leaving = account(&world, EMAIL).await;

    let mut last = StatusCode::OK;
    for _ in 0..6 {
        last = login(&world.state, EMAIL).await.status;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);

    let response = personal(&world.state, EXPORT, &leaving, PASSWORD).await;

    assert_eq!(response.status, StatusCode::OK, "{}", response.text);
    world.db.drop().await.unwrap();
}

fn keys_and_strings(value: &Value, found: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                found.push(key.clone());
                keys_and_strings(value, found);
            }
        }
        Value::Array(values) => values
            .iter()
            .for_each(|value| keys_and_strings(value, found)),
        Value::String(text) => found.push(text.clone()),
        _ => {}
    }
}

#[tokio::test]
async fn l_export_contient_les_donnees_du_compte_sans_secret_ni_donnee_d_autrui() {
    let world = world().await;
    let (seeded, device_secrets) = seed_whitelist_user(&world.state, EMAIL, &["Poste 439"]).await;
    let id = seeded.id.unwrap();
    qvl_us111_support::set_fields(
        &world.db,
        id,
        doc! { "status": "active", "name": "Partant", "roles": ["drive"] },
    )
    .await;
    let logged = send(
        &world.state,
        Method::POST,
        "/login",
        &[("Cookie", &cookie_appareil(&device_secrets[0]))],
        &json!({ "email": EMAIL, "password": PASSWORD }).to_string(),
    )
    .await;
    assert_eq!(logged.status, StatusCode::OK, "{}", logged.text);
    let leaving = Account {
        id,
        access: logged.json()["access_token"].as_str().unwrap().to_string(),
        refresh: refresh_token_from_cookies(&logged.cookies()),
    };
    let other = account(&world, OTHER).await;
    add_event(&world.db, other.id, "portail-d-autrui", DateTime::now()).await;
    add_event(
        &world.db,
        id,
        "portail-ancien",
        DateTime::from_millis(1_600_000_000_000),
    )
    .await;
    let own_events = events(&world.db, id).await;
    let stored = world
        .db
        .collection::<Document>("users")
        .find_one(doc! { "_id": id })
        .await
        .unwrap()
        .unwrap();

    let response = personal(&world.state, EXPORT, &leaving, PASSWORD).await;

    assert_eq!(response.status, StatusCode::OK, "{}", response.text);
    assert_eq!(
        response.header("content-disposition"),
        Some(r#"attachment; filename="account-export.json""#)
    );
    assert_eq!(response.header("cache-control"), Some("no-store"));
    let export = response.json();
    assert_eq!(export["service"], PROJECT_NAME);
    assert!(export["exported_at"].as_str().unwrap().contains('T'));
    let profile = &export["profile"];
    assert_eq!(profile["user_id"], id.to_hex());
    assert_eq!(profile["name"], "Partant");
    assert_eq!(profile["email"], EMAIL);
    assert_eq!(profile["roles"], json!(["drive"]));
    assert_eq!(profile["status"], "active");
    assert_eq!(profile["whitelist_only"], true);
    assert!(profile["created_at"].as_str().unwrap().contains('T'));
    assert!(profile["updated_at"].as_str().unwrap().contains('T'));
    assert_eq!(export["terms_acceptances"], json!([]));
    let device = &export["devices"][0];
    assert_eq!(export["devices"].as_array().unwrap().len(), 1);
    assert_eq!(device["label"], "Poste 439");
    for field in ["id", "first_seen", "last_seen"] {
        assert!(device[field].is_string(), "{field} : {device}");
    }
    assert!(device.get("last_ip").is_some(), "{device}");
    let logins = export["logins"].as_array().unwrap();
    assert_eq!(logins.len() as u64, own_events);
    assert!(logins.iter().all(|entry| entry["at"].is_string()));
    assert!(response.text.contains("portail-ancien"));
    assert!(!response.text.contains("portail-d-autrui"));
    assert!(!response.text.contains(OTHER));
    assert!(!response.text.contains(&other.id.to_hex()));
    let services = strings(&export["other_services"]);
    assert!(
        services.contains("roadeo") && services.contains("budgy"),
        "{services:?}"
    );
    assert!(!services.contains("admin"), "{services:?}");

    let mut found = Vec::new();
    keys_and_strings(&export, &mut found);
    let secret_hash = stored.get_array("devices").unwrap()[0]
        .as_document()
        .unwrap()
        .get_str("secret_hash")
        .unwrap()
        .to_string();
    let forbidden = [
        "password_hash".to_string(),
        "secret_hash".to_string(),
        "token_hash".to_string(),
        stored.get_str("password_hash").unwrap().to_string(),
        secret_hash,
        device_secrets[0].clone(),
        leaving.access.clone(),
        leaving.refresh.clone(),
        hash_secure_token(&leaving.refresh),
    ];
    for secret in forbidden {
        assert!(
            found.iter().all(|value| !value.contains(&secret)),
            "secret exporté : {secret}"
        );
    }
    assert!(exists(&world.db, id).await);
    assert!(world.gateway.calls().is_empty());
    world.db.drop().await.unwrap();
}

#[tokio::test]
async fn l_export_reprend_la_derniere_acceptation_d_un_ancien_compte() {
    let world = world().await;
    let leaving = account(&world, EMAIL).await;
    qvl_us111_support::set_fields(
        &world.db,
        leaving.id,
        doc! { "terms_version": "v1", "terms_accepted_at": DateTime::from_millis(1_700_000_000_000) },
    )
    .await;

    let export = personal(&world.state, EXPORT, &leaving, PASSWORD)
        .await
        .json();

    let acceptances = export["terms_acceptances"].as_array().unwrap();
    assert_eq!(acceptances.len(), 1, "{export}");
    assert_eq!(acceptances[0]["version"], "v1");
    assert!(
        acceptances[0]["accepted_at"]
            .as_str()
            .unwrap()
            .starts_with("2023-11-14T22:13:20"),
        "{export}"
    );
    world.db.drop().await.unwrap();
}

#[tokio::test]
async fn l_export_rend_tout_l_historique_des_cgu() {
    let world = world().await;
    let leaving = account(&world, EMAIL).await;
    qvl_us111_support::set_fields(
        &world.db,
        leaving.id,
        doc! { "terms_version": "v1", "terms_accepted_at": DateTime::from_millis(1_700_000_000_000) },
    )
    .await;
    let with_terms = state_for_config(
        &world.db,
        Config {
            terms: Some(TermsConfig {
                version: "v2".to_string(),
            }),
            ..config(&world.gateway.url)
        },
    );
    let accepted = send(
        &with_terms,
        Method::POST,
        "/login",
        &[],
        &json!({ "email": EMAIL, "password": PASSWORD, "accepted_terms_version": "v2" })
            .to_string(),
    )
    .await;
    assert_eq!(accepted.status, StatusCode::OK, "{}", accepted.text);

    let export = personal(&with_terms, EXPORT, &leaving, PASSWORD)
        .await
        .json();

    let versions: Vec<&str> = export["terms_acceptances"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["version"].as_str().unwrap())
        .collect();
    assert_eq!(versions, ["v1", "v2"]);
    world.db.drop().await.unwrap();
}

#[tokio::test]
async fn l_export_n_est_pas_tronque_pour_un_long_historique_de_connexions() {
    let world = world().await;
    let leaving = account(&world, EMAIL).await;
    for index in 0..1200 {
        add_event(
            &world.db,
            leaving.id,
            "roadeo",
            DateTime::from_millis(1_600_000_000_000 + index * 1000),
        )
        .await;
    }
    let expected = events(&world.db, leaving.id).await;

    let export = personal(&world.state, EXPORT, &leaving, PASSWORD)
        .await
        .json();

    assert_eq!(export["logins"].as_array().unwrap().len() as u64, expected);
    world.db.drop().await.unwrap();
}

#[tokio::test]
async fn la_suppression_efface_ce_seul_utilisateur_expire_les_cookies_et_coupe_la_session() {
    let world = world().await;
    let leaving = account(&world, EMAIL).await;
    let other = account(&world, OTHER).await;
    add_event(&world.db, leaving.id, "roadeo", DateTime::now()).await;
    add_event(&world.db, other.id, "roadeo", DateTime::now()).await;
    let others = events(&world.db, other.id).await;

    let response = personal(&world.state, DELETE, &leaving, PASSWORD).await;

    assert_eq!(response.status, StatusCode::OK, "{}", response.text);
    let body = response.json();
    assert_eq!(strings(&body["erased_services"]), set(&["roadeo", "budgy"]));
    assert_eq!(strings(&body["uncovered_services"]), set(&["drive"]));
    let cookies = response.cookies();
    for name in [ACCESS_COOKIE, REFRESH_COOKIE, DEVICE_COOKIE] {
        assert!(
            cookies.iter().any(|cookie| {
                cookie.starts_with(&format!("{name}=;")) && cookie.contains("Max-Age=0")
            }),
            "{name} : {cookies:?}"
        );
    }
    assert!(!exists(&world.db, leaving.id).await);
    assert_eq!(events(&world.db, leaving.id).await, 0);
    assert_untouched(&world, &other, others, "autre compte").await;
    assert_eq!(
        refresh(&world.state, &leaving.refresh).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        login(&world.state, EMAIL).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        refresh(&world.state, &other.refresh).await.status,
        StatusCode::OK
    );
    let again = personal(&world.state, DELETE, &leaving, PASSWORD).await;
    assert_error(
        &again,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
        "second envoi",
    );
    world.db.drop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn un_double_clic_simultane_rend_200_puis_401() {
    for round in 0..5 {
        let world = world().await;
        world.gateway.answer(
            ROADEO_PATH,
            Answer::Delayed(204, Duration::from_millis(300)),
        );
        let leaving = account(&world, EMAIL).await;
        let send_once = || {
            let (state, leaving) = (world.state.clone(), leaving.clone());
            tokio::spawn(async move { personal(&state, DELETE, &leaving, PASSWORD).await })
        };

        let (one, two) = tokio::join!(send_once(), send_once());

        let mut statuses = [one.unwrap().status.as_u16(), two.unwrap().status.as_u16()];
        statuses.sort();
        assert_eq!(statuses, [200, 401], "tour {round}");
        world.db.drop().await.unwrap();
    }
}

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl Logs {
    fn buffer(&self) -> MutexGuard<'_, Vec<u8>> {
        self.0.lock().unwrap()
    }

    fn raw(&self) -> String {
        String::from_utf8_lossy(&self.buffer()).to_string()
    }
}

impl io::Write for Logs {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.buffer().extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Logs {
    type Writer = Logs;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[tokio::test]
async fn les_journaux_identifient_l_action_sans_donnee_personnelle_ni_secret() {
    let world = world().await;
    let leaving = account(&world, EMAIL).await;
    qvl_us111_support::set_fields(&world.db, leaving.id, doc! { "name": "Nom-Secret-439" }).await;
    add_event(
        &world.db,
        leaving.id,
        "portail-exporte-439",
        DateTime::now(),
    )
    .await;
    let logs = Logs::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::TRACE)
        .with_env_filter("auth=trace,tower_http=trace")
        .with_writer(logs.clone())
        .finish();

    async {
        personal(&world.state, EXPORT, &leaving, WRONG).await;
        let export = personal(&world.state, EXPORT, &leaving, PASSWORD).await;
        assert_eq!(export.status, StatusCode::OK);
        world.gateway.answer(BUDGY_PATH, Answer::Status(500));
        let refused = personal(&world.state, DELETE, &leaving, PASSWORD).await;
        assert_eq!(refused.status, StatusCode::BAD_GATEWAY);
        world.gateway.answer(BUDGY_PATH, Answer::Status(204));
        let done = personal(&world.state, DELETE, &leaving, PASSWORD).await;
        assert_eq!(done.status, StatusCode::OK);
    }
    .with_subscriber(subscriber)
    .await;

    let raw = logs.raw();
    assert!(raw.contains(&leaving.id.to_hex()), "{raw}");
    assert!(raw.contains("drive"), "{raw}");
    assert!(raw.contains(r#""level":"WARN""#), "{raw}");
    let mut forbidden = vec![
        EMAIL.to_string(),
        PASSWORD.to_string(),
        WRONG.to_string(),
        leaving.access.clone(),
        leaving.refresh.clone(),
        "Nom-Secret-439".to_string(),
        "portail-exporte-439".to_string(),
    ];
    forbidden.extend(world.gateway.calls().iter().map(Call::token));
    for secret in forbidden {
        assert!(!raw.contains(&secret), "journalisé : {secret}\n{raw}");
    }
    world.db.drop().await.unwrap();
}

async fn admin_delete(world: &World, admin: &Account, id: &str) -> Response {
    send(
        &world.state,
        Method::DELETE,
        &format!("/users/{id}"),
        &[("Authorization", &format!("Bearer {}", admin.access))],
        "",
    )
    .await
}

#[tokio::test]
async fn la_suppression_par_un_admin_suit_le_meme_deroule() {
    let world = world().await;
    let admin = account_with(&world, OTHER, &["admin"]).await;
    let target = account(&world, EMAIL).await;
    let before = events(&world.db, target.id).await;
    let id = target.id.to_hex();
    world.gateway.answer(ROADEO_PATH, Answer::Status(404));

    let refused = admin_delete(&world, &admin, &id).await;

    assert_error(
        &refused,
        StatusCode::BAD_GATEWAY,
        "erasure_incomplete",
        "admin",
    );
    assert_untouched(&world, &target, before, "admin 502").await;

    world.gateway.answer(ROADEO_PATH, Answer::Status(204));
    let done = admin_delete(&world, &admin, &id).await;

    assert_eq!(done.status, StatusCode::NO_CONTENT, "{}", done.text);
    assert!(!exists(&world.db, target.id).await);
    assert_eq!(events(&world.db, target.id).await, 0);
    assert!(
        world
            .gateway
            .calls()
            .iter()
            .all(|call| call.claims()["sub"] == id)
    );
    assert_eq!(
        refresh(&world.state, &target.refresh).await.status,
        StatusCode::UNAUTHORIZED
    );
    let calls = world.gateway.calls().len();
    for unknown in [id, ObjectId::new().to_hex()] {
        let missing = admin_delete(&world, &admin, &unknown).await;
        assert_eq!(missing.status, StatusCode::NOT_FOUND, "{}", missing.text);
    }
    assert_eq!(world.gateway.calls().len(), calls);
    world.db.drop().await.unwrap();
}

#[tokio::test]
async fn sans_section_account_tout_fonctionne_et_les_applications_sont_non_couvertes() {
    let gateway = Gateway::start().await;
    let db = test_db().await;
    let state = state_for_config(&db, test_config(Environment::Dev, false, Vec::new()));
    let world = World { db, state, gateway };
    let leaving = account(&world, EMAIL).await;

    let export = personal(&world.state, EXPORT, &leaving, PASSWORD).await;
    let deleted = personal(&world.state, DELETE, &leaving, PASSWORD).await;

    assert_eq!(export.status, StatusCode::OK, "{}", export.text);
    assert_eq!(deleted.status, StatusCode::OK, "{}", deleted.text);
    let body = deleted.json();
    assert_eq!(body["erased_services"], json!([]));
    assert_eq!(
        strings(&body["uncovered_services"]),
        set(&["home", "drive", "budgy", "maloe"])
    );
    assert!(!exists(&world.db, leaving.id).await);
    world.db.drop().await.unwrap();
}

#[tokio::test]
async fn logout_expire_toujours_la_session_sans_supprimer_le_compte() {
    let world = world().await;
    let leaving = account(&world, EMAIL).await;

    let response = send(
        &world.state,
        Method::POST,
        "/logout",
        &[("Cookie", &leaving.cookie())],
        "",
    )
    .await;

    assert!(response.status.is_success(), "{}", response.text);
    let cookies = response.cookies();
    for name in [ACCESS_COOKIE, REFRESH_COOKIE] {
        assert!(
            cookies
                .iter()
                .any(|cookie| cookie.starts_with(&format!("{name}=;"))),
            "{cookies:?}"
        );
    }
    assert_eq!(
        refresh(&world.state, &leaving.refresh).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert!(exists(&world.db, leaving.id).await);
    assert!(world.gateway.calls().is_empty());
    world.db.drop().await.unwrap();
}

#[tokio::test]
async fn avec_oauth_la_suppression_revoque_aussi_les_sessions_natives() {
    let gateway = Gateway::start().await;
    let mut fixture = Fixture::with_oauth().await;
    let config = Config {
        oauth: Some(oauth_config()),
        ..config(&gateway.url)
    };
    let password_reset_mailer = build_password_reset_mailer(&config).unwrap();
    fixture.state = AppState::new(
        Settings {
            config,
            secrets: test_secrets(),
            rate_limit: qvl_us300_support::rate_limit(100_000),
            version: PROJECT_VERSION.to_string(),
        },
        fixture.db.clone(),
        password_reset_mailer,
        password_checker(),
    );
    let (id, session, tokens) = fixture.native_user(EMAIL).await;
    let tokens = fixture.rotated(&tokens).await;
    let code = fixture.authorized_code(&session).await;
    let leaving = Account {
        id,
        access: session.access.clone(),
        refresh: session.refresh.clone(),
    };

    let response = personal(&fixture.state, DELETE, &leaving, PASSWORD).await;

    assert_eq!(response.status, StatusCode::OK, "{}", response.text);
    let renewed = fixture
        .refresh_native(&tokens.refresh, tokens.secret())
        .await;
    assert_oauth_error(
        &renewed,
        StatusCode::BAD_REQUEST,
        INVALID_GRANT_BODY,
        "refresh",
    );
    let exchanged = fixture.exchange(&code, None).await;
    assert_oauth_error(
        &exchanged,
        StatusCode::BAD_REQUEST,
        INVALID_GRANT_BODY,
        "code",
    );
    assert_eq!(fixture.live_native_tokens_of(id).await, 0);
    fixture.finish().await;
}

fn load(
    account: &str,
    path: Option<&str>,
    admin_path: Option<&str>,
) -> Result<Settings, ConfigError> {
    static LOCK: Mutex<()> = Mutex::new(());
    let _lock = LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    unsafe {
        std::env::set_var("JWT_SECRET", JWT_SECRET);
        std::env::set_var("MONGO_URI", "mongodb://localhost:27017/qvl_us439");
    }
    let line = |path: Option<&str>| {
        path.map(|path| format!("personal_data_path = '{path}'\n"))
            .unwrap_or_default()
    };
    let content = format!(
        r#"
[project]
name = "us439"
env_prefix = "US439"

[server]
port = 0

[token]
ttl_minutes = 15
cookie_prefix = "us439"
issuer = "us439-issuer"
audience = "us439-auth"

{account}

[[portals]]
name = "admin"
audience = "us439-admin"
{}
[[portals]]
name = "billing"
audience = "us439-billing"
{}"#,
        line(admin_path),
        line(path)
    );
    let file = std::env::temp_dir().join(format!("qvl_us439_{}.toml", ObjectId::new()));
    std::fs::write(&file, content).unwrap();
    let loaded = load_config(file.to_str().unwrap());
    let _ = std::fs::remove_file(&file);
    loaded
}

fn gateway_section(url: &str) -> String {
    format!("[account]\ngateway_url = '{url}'")
}

fn accepted(results: Vec<(&str, Result<Settings, ConfigError>)>) -> Vec<String> {
    results
        .into_iter()
        .filter(|(_, result)| result.is_ok())
        .map(|(value, _)| value.to_string())
        .collect()
}

#[test]
fn une_configuration_de_compte_valide_se_charge() {
    for url in [
        "http://gateway:8320",
        "https://gateway.example.test",
        "http://127.0.0.1:8000",
    ] {
        let loaded = load(&gateway_section(url), Some("/api/billing/me"), None);
        assert!(loaded.is_ok(), "{url} : {:?}", loaded.err());
    }
    assert!(load("", None, None).is_ok());
    assert!(load("[account]", None, None).is_ok());
    assert!(load(&gateway_section("http://gateway:8320"), None, None).is_ok());
}

#[test]
fn les_chemins_invalides_refusent_le_demarrage() {
    let section = gateway_section("http://gateway:8320");
    let results = [
        "",
        "api/billing/me",
        "//autre.test/me",
        "http://autre.test/me",
        "/api/me?x=1",
        "/api/me#x",
        "/api/../me",
        "/..",
        "/api/%2e%2e/me",
        "/api\\me",
        "/api me",
    ]
    .into_iter()
    .map(|path| (path, load(&section, Some(path), None)))
    .collect();

    assert_eq!(accepted(results), Vec::<String>::new());
}

#[test]
fn les_adresses_de_gateway_invalides_refusent_le_demarrage() {
    let results = [
        "",
        "gateway:8320",
        "ftp://gateway",
        "http://",
        "http://gateway/api",
        "http://gateway:8320?x=1",
        "http://gateway:8320#x",
    ]
    .into_iter()
    .map(|url| {
        (
            url,
            load(&gateway_section(url), Some("/api/billing/me"), None),
        )
    })
    .collect();

    assert_eq!(accepted(results), Vec::<String>::new());
}

#[test]
fn un_chemin_sans_gateway_url_refuse_le_demarrage() {
    for account in ["", "[account]"] {
        assert!(
            load(account, Some("/api/billing/me"), None).is_err(),
            "{account}"
        );
    }
}

#[test]
fn un_chemin_sur_le_portail_admin_refuse_le_demarrage() {
    let section = gateway_section("http://gateway:8320");

    assert!(load(&section, None, Some("/api/admin/me")).is_err());
}

#[test]
fn la_variable_prefixee_pose_la_gateway_url() {
    unsafe {
        std::env::set_var("US439__ACCOUNT__GATEWAY_URL", "http://gateway-env:1234");
    }

    let loaded = load("", Some("/api/billing/me"), None);

    unsafe {
        std::env::remove_var("US439__ACCOUNT__GATEWAY_URL");
    }
    let settings = loaded.expect("la variable suffit");
    assert_eq!(
        settings.config.account.unwrap().gateway_url.as_deref(),
        Some("http://gateway-env:1234")
    );
}

async fn until(mut done: impl AsyncFnMut() -> bool, case: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(12);
    while !done().await {
        assert!(
            std::time::Instant::now() < deadline,
            "attente dépassée : {case}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn slow_applications(world: &World, delay: Duration) {
    world
        .gateway
        .answer(ROADEO_PATH, Answer::Delayed(204, delay));
    world
        .gateway
        .answer(BUDGY_PATH, Answer::Delayed(204, delay));
}

async fn both_applications_called(world: &World) {
    until(
        async || world.gateway.calls().len() == 2,
        "appels aux applications",
    )
    .await;
}

fn spawn_self_delete(world: &World, leaving: &Account) -> tokio::task::JoinHandle<Response> {
    let (state, leaving) = (world.state.clone(), leaving.clone());
    tokio::spawn(async move { personal(&state, DELETE, &leaving, PASSWORD).await })
}

fn spawn_admin_delete(
    world: &World,
    admin: &Account,
    target: ObjectId,
) -> tokio::task::JoinHandle<Response> {
    let state = world.state.clone();
    let bearer = format!("Bearer {}", admin.access);
    let uri = format!("/users/{}", target.to_hex());
    tokio::spawn(async move {
        send(
            &state,
            Method::DELETE,
            &uri,
            &[("Authorization", &bearer)],
            "",
        )
        .await
    })
}

#[tokio::test]
async fn une_requete_abandonnee_pendant_l_attente_supprime_quand_meme_le_compte() {
    for by_admin in [false, true] {
        let world = world().await;
        slow_applications(&world, Duration::from_millis(1500));
        let admin = account_with(&world, OTHER, &["admin"]).await;
        let leaving = account(&world, EMAIL).await;
        add_event(&world.db, leaving.id, "roadeo", DateTime::now()).await;
        let request = if by_admin {
            spawn_admin_delete(&world, &admin, leaving.id)
        } else {
            spawn_self_delete(&world, &leaving)
        };
        both_applications_called(&world).await;

        request.abort();
        assert!(
            request.await.is_err(),
            "requête abandonnée avant la réponse"
        );

        until(
            async || {
                !exists(&world.db, leaving.id).await && events(&world.db, leaving.id).await == 0
            },
            if by_admin { "admin" } else { "libre-service" },
        )
        .await;
        world.db.drop().await.unwrap();
    }
}

#[tokio::test]
async fn une_suppression_lente_d_un_non_admin_ne_bloque_pas_la_desactivation_d_un_compte() {
    let world = world().await;
    slow_applications(&world, Duration::from_secs(6));
    let admin = account_with(&world, "admin-439@test.fr", &["admin"]).await;
    let other = account(&world, OTHER).await;
    let leaving = account(&world, EMAIL).await;
    let deletion = spawn_self_delete(&world, &leaving);
    both_applications_called(&world).await;
    let started = std::time::Instant::now();

    let disabled = send(
        &world.state,
        Method::PUT,
        &format!("/users/{}/status", other.id.to_hex()),
        &[("Authorization", &format!("Bearer {}", admin.access))],
        r#"{"status": "disabled"}"#,
    )
    .await;

    assert_eq!(disabled.status, StatusCode::OK, "{}", disabled.text);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    assert!(!deletion.is_finished());
    assert_eq!(deletion.await.unwrap().status, StatusCode::OK);
    world.db.drop().await.unwrap();
}

#[tokio::test]
async fn un_compte_devenu_seul_admin_actif_pendant_l_attente_est_conserve_avec_409() {
    for by_admin in [false, true] {
        let world = world().await;
        slow_applications(&world, Duration::from_millis(1500));
        let admin = account_with(&world, OTHER, &["admin"]).await;
        let leaving = account(&world, EMAIL).await;
        let before = events(&world.db, leaving.id).await;
        let request = if by_admin {
            spawn_admin_delete(&world, &admin, leaving.id)
        } else {
            spawn_self_delete(&world, &leaving)
        };
        both_applications_called(&world).await;

        qvl_us111_support::set_fields(&world.db, leaving.id, doc! { "roles": ["admin"] }).await;
        qvl_us111_support::set_fields(&world.db, admin.id, doc! { "status": "disabled" }).await;
        let response = request.await.unwrap();

        let case = if by_admin { "admin" } else { "libre-service" };
        assert_error(&response, StatusCode::CONFLICT, "last_admin", case);
        assert_untouched(&world, &leaving, before, case).await;
        assert_eq!(active_admins(&world.db).await, 1, "{case}");
        world.db.drop().await.unwrap();
    }
}

#[tokio::test]
async fn le_message_d_effacement_incomplet_previent_et_invite_a_recommencer() {
    let world = world().await;
    let admin = account_with(&world, OTHER, &["admin"]).await;
    let leaving = account(&world, EMAIL).await;
    world.gateway.answer(BUDGY_PATH, Answer::Status(500));

    let by_self = personal(&world.state, DELETE, &leaving, PASSWORD).await;
    let by_admin = admin_delete(&world, &admin, &leaving.id.to_hex()).await;

    for (case, response) in [("libre-service", by_self), ("admin", by_admin)] {
        assert_error(
            &response,
            StatusCode::BAD_GATEWAY,
            "erasure_incomplete",
            case,
        );
        let message = response.json()["message"]
            .as_str()
            .unwrap_or_default()
            .to_lowercase();
        assert!(
            message.contains("déjà") && message.contains("effac"),
            "{case} : {message}"
        );
        assert!(
            ["recommenc", "réessa", "relanc"]
                .iter()
                .any(|word| message.contains(word)),
            "{case} : {message}"
        );
    }
    world.db.drop().await.unwrap();
}

#[tokio::test]
async fn la_suppression_reussit_aussi_par_la_route_v1() {
    let world = world().await;
    let leaving = account(&world, EMAIL).await;

    let response = personal(&world.state, "/v1/me/delete", &leaving, PASSWORD).await;

    assert_eq!(response.status, StatusCode::OK, "{}", response.text);
    let body = response.json();
    assert_eq!(strings(&body["erased_services"]), set(&["roadeo", "budgy"]));
    assert_eq!(strings(&body["uncovered_services"]), set(&["drive"]));
    let cookies = response.cookies();
    for name in [ACCESS_COOKIE, REFRESH_COOKIE, DEVICE_COOKIE] {
        assert!(
            cookies.iter().any(|cookie| {
                cookie.starts_with(&format!("{name}=;")) && cookie.contains("Max-Age=0")
            }),
            "{name} : {cookies:?}"
        );
    }
    assert!(!exists(&world.db, leaving.id).await);
    assert_eq!(events(&world.db, leaving.id).await, 0);
    world.db.drop().await.unwrap();
}

struct Server {
    child: std::process::Child,
    workdir: std::path::PathBuf,
}

impl Server {
    fn start(database: &str) -> Self {
        let workdir = std::env::temp_dir().join(format!("qvl_us439_{}", ObjectId::new()));
        std::fs::create_dir_all(&workdir).unwrap();
        std::fs::write(
            workdir.join("config.toml"),
            r#"
[project]
name = "us439"
env_prefix = "US439"

[server]
port = 0

[token]
ttl_minutes = 15
cookie_prefix = "us439"
issuer = "us439-issuer"
audience = "us439-auth"

[[portals]]
name = "admin"
audience = "us439-admin"
"#,
        )
        .unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let binary = std::env::current_exe()
            .unwrap()
            .ancestors()
            .map(|directory| {
                directory
                    .join("examples")
                    .join(format!("minimal{}", std::env::consts::EXE_SUFFIX))
            })
            .find(|candidate| candidate.is_file())
            .expect("exemple minimal");
        let child = std::process::Command::new(binary)
            .current_dir(&workdir)
            .env("PORT", port.to_string())
            .env("JWT_SECRET", JWT_SECRET)
            .env("MONGO_URI", format!("mongodb://localhost:27017/{database}"))
            .env_remove("ADMIN_EMAIL")
            .env_remove("ADMIN_PASSWORD")
            .env_remove("INTERNAL_API_SECRET")
            .env_remove("US439__ACCOUNT__GATEWAY_URL")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut server = Self { child, workdir };
        let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while std::net::TcpStream::connect_timeout(&address, Duration::from_millis(200)).is_err() {
            assert!(
                server.child.try_wait().unwrap().is_none(),
                "arrêt au démarrage"
            );
            assert!(
                std::time::Instant::now() < deadline,
                "le service n'écoute pas"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        server
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.workdir);
    }
}

async fn login_event_indexes(db: &Database) -> Vec<Document> {
    db.run_command(doc! { "listIndexes": "login_events" })
        .await
        .unwrap()
        .get_document("cursor")
        .unwrap()
        .get_array("firstBatch")
        .unwrap()
        .iter()
        .map(|index| index.as_document().unwrap().clone())
        .collect()
}

#[tokio::test]
async fn le_demarrage_pose_les_index_des_connexions_et_reste_relancable() {
    for legacy_index in [false, true] {
        let db = test_db().await;
        add_event(
            &db,
            ObjectId::new(),
            "roadeo",
            DateTime::from_millis(1_500_000_000_000),
        )
        .await;
        if legacy_index {
            db.run_command(doc! {
                "createIndexes": "login_events",
                "indexes": [{ "key": { "created_at": 1 }, "name": "created_at_1" }],
            })
            .await
            .unwrap();
        }

        for launch in 0..2 {
            drop(Server::start(db.name()));
            let indexes = login_event_indexes(&db).await;
            let keys: Vec<Vec<(String, i64)>> = indexes
                .iter()
                .map(|index| {
                    index
                        .get_document("key")
                        .unwrap()
                        .iter()
                        .map(|(field, order)| {
                            let order = order
                                .as_i32()
                                .map(i64::from)
                                .or_else(|| order.as_i64())
                                .unwrap();
                            (field.clone(), order)
                        })
                        .collect()
                })
                .collect();
            let case = format!("ancien index {legacy_index}, lancement {launch} : {indexes:?}");
            assert!(
                keys.contains(&vec![
                    ("user_id".to_string(), 1),
                    ("created_at".to_string(), -1)
                ]),
                "{case}"
            );
            assert!(
                keys.contains(&vec![("created_at".to_string(), 1)]),
                "{case}"
            );
            assert!(
                indexes
                    .iter()
                    .all(|index| !index.contains_key("expireAfterSeconds")),
                "{case}"
            );
        }
        assert_eq!(
            db.collection::<Document>("login_events")
                .count_documents(doc! {})
                .await
                .unwrap(),
            1
        );
        db.drop().await.unwrap();
    }
}
