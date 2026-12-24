mod common;
mod qvl_us111_support;
mod qvl_us300_support;
mod qvl_us301_support;

use auth::testing::{
    AccountConfig, AppState, Config, Environment, Portal, PortalConfig, Settings,
    build_password_reset_mailer, router,
};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::*;
use http_body_util::BodyExt;
use mongodb::Database;
use mongodb::bson::oid::ObjectId;
use mongodb::bson::{Bson, DateTime, Document, doc};
use qvl_us300_support::{
    ANDROID_CLIENT, ANDROID_URI, Fixture, GRANTS, REFRESH_TOKENS, android_params, authorize_uri,
    documents, oauth_config, rate_limit,
};
use qvl_us301_support::{
    JSON_CONTENT_TYPE, NEW_PASSWORD, NativeTokens, assert_invalid_grant, fixture_with_mail,
    reset_token_by_mail,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

const EMAIL: &str = "partant-audit@test.fr";
const OTHER: &str = "restant-audit@test.fr";
const WRONG: &str = "Mauvais-Mot-De-Passe-Audit1";
const APP_PATH: &str = "/api/roadeo/me";
const ADMIN_EMAIL: &str = "gardien-audit@test.fr";
const RESET_TOKENS: &str = "password_reset_tokens";
const REVOKED_FAMILIES: &str = "revoked_families";
const SESSION_COLLECTIONS: [&str; 3] = [REFRESH_TOKENS, RESET_TOKENS, GRANTS];
const MONGO_ADDRESS: &str = "127.0.0.1:27017";
const OP_MSG: i32 = 2013;
const BURST: usize = 8;
const BURST_ROUNDS: usize = 3;

async fn application(status: Arc<AtomicU16>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let status = status.clone();
            tokio::spawn(async move {
                let mut chunk = [0u8; 4096];
                let _ = stream.read(&mut chunk).await;
                let response = format!(
                    "HTTP/1.1 {} Reponse\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    status.load(Ordering::SeqCst)
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    url
}

struct World {
    db: Database,
    state: AppState,
    status: Arc<AtomicU16>,
}

async fn world() -> World {
    let status = Arc::new(AtomicU16::new(204));
    let url = application(status.clone()).await;
    let db = test_db().await;
    let config = Config {
        portals: vec![
            PortalConfig {
                name: Portal::from("admin"),
                audience: AUDIENCE_ADMIN.to_string(),
                open: false,
                personal_data_path: None,
            },
            PortalConfig {
                name: Portal::from("roadeo"),
                audience: "hb-portal-roadeo".to_string(),
                open: false,
                personal_data_path: Some(APP_PATH.to_string()),
            },
        ],
        account: Some(AccountConfig {
            gateway_url: Some(url),
        }),
        ..test_config(Environment::Dev, false, Vec::new())
    };
    let state = state_for_config(&db, config);
    state.users.ensure_indexes().await.unwrap();
    state.roles.ensure_indexes().await.unwrap();
    World { db, state, status }
}

struct Session {
    access: String,
    refresh: String,
}

impl Session {
    fn cookie(&self) -> String {
        format!(
            "{ACCESS_COOKIE}={}; {REFRESH_COOKIE}={}",
            self.access, self.refresh
        )
    }
}

async fn send(
    state: &AppState,
    method: Method,
    uri: &str,
    cookie: &str,
    body: &str,
) -> (StatusCode, Value, Vec<String>) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header("Cookie", cookie)
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = router(state.clone())
        .oneshot(with_connect_info(request))
        .await
        .unwrap();
    let status = response.status();
    let cookies = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap().to_string())
        .collect();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json, cookies)
}

async fn delete_me(state: &AppState, path: &str, session: &Session, password: &str) -> StatusCode {
    send(
        state,
        Method::POST,
        path,
        &session.cookie(),
        &json!({ "password": password }).to_string(),
    )
    .await
    .0
}

async fn sign_in(state: &AppState, email: &str, cookie: &str) -> Session {
    let (status, body, cookies) = send(
        state,
        Method::POST,
        "/login",
        cookie,
        &json!({ "email": email, "password": PASSWORD }).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    Session {
        access: body["access_token"].as_str().unwrap().to_string(),
        refresh: refresh_token_from_cookies(&cookies),
    }
}

async fn member_with_two_devices(world: &World, email: &str) -> (ObjectId, Vec<Session>) {
    let (user, secrets) = seed_whitelist_user(&world.state, email, &["Poste", "Mobile"]).await;
    let id = user.id.unwrap();
    qvl_us111_support::set_fields(&world.db, id, doc! { "status": "active" }).await;
    let mut sessions = Vec::new();
    for secret in &secrets {
        sessions.push(sign_in(&world.state, email, &cookie_appareil(secret)).await);
    }
    (id, sessions)
}

async fn snapshot(db: &Database) -> BTreeMap<String, Vec<String>> {
    let mut all = BTreeMap::new();
    for name in db.list_collection_names().await.unwrap() {
        let mut cursor = db
            .collection::<Document>(&name)
            .find(doc! {})
            .await
            .unwrap();
        let mut documents = Vec::new();
        while cursor.advance().await.unwrap() {
            documents.push(format!("{:?}", cursor.deserialize_current().unwrap()));
        }
        documents.sort();
        all.insert(name, documents);
    }
    all
}

fn mentions(snapshot: &BTreeMap<String, Vec<String>>, collection: &str, needle: &str) -> usize {
    snapshot.get(collection).map_or(0, |documents| {
        documents
            .iter()
            .filter(|document| document.contains(needle))
            .count()
    })
}

#[tokio::test]
async fn un_mauvais_mot_de_passe_ou_un_corps_invalide_ne_modifie_aucun_document() {
    let world = world().await;
    let (_, sessions) = member_with_two_devices(&world, EMAIL).await;
    let before = snapshot(&world.db).await;

    for (body, expected) in [
        (
            json!({ "password": WRONG }).to_string(),
            StatusCode::FORBIDDEN,
        ),
        (
            json!({ "password": "" }).to_string(),
            StatusCode::BAD_REQUEST,
        ),
        ("{}".to_string(), StatusCode::BAD_REQUEST),
        ("pas du json".to_string(), StatusCode::BAD_REQUEST),
    ] {
        let (status, response, cookies) = send(
            &world.state,
            Method::POST,
            "/me/delete",
            &sessions[0].cookie(),
            &body,
        )
        .await;
        assert_eq!(status, expected, "{body} : {response}");
        assert!(cookies.is_empty(), "{body} : {cookies:?}");
    }

    assert_eq!(snapshot(&world.db).await, before);
    world.db.drop().await.unwrap();
}

#[tokio::test]
async fn la_suppression_efface_compte_appareils_connexions_et_documents_de_session() {
    let world = world().await;
    let (id, sessions) = member_with_two_devices(&world, EMAIL).await;
    let (other_id, _others) = member_with_two_devices(&world, OTHER).await;
    let needle = id.to_hex();
    let other = other_id.to_hex();
    let before = snapshot(&world.db).await;
    for collection in ["users", REFRESH_TOKENS, "login_events"] {
        assert!(mentions(&before, collection, &needle) > 0, "{collection}");
    }

    let status = delete_me(&world.state, "/me/delete", &sessions[0], PASSWORD).await;

    assert_eq!(status, StatusCode::OK);
    let after = snapshot(&world.db).await;
    for collection in ["users", REFRESH_TOKENS, "login_events"] {
        assert_eq!(mentions(&after, collection, &needle), 0, "{collection}");
        assert_eq!(
            mentions(&after, collection, &other),
            mentions(&before, collection, &other),
            "{collection}"
        );
    }
    assert!(
        after
            .values()
            .flatten()
            .all(|document| !document.contains(EMAIL)),
        "{after:?}"
    );
    world.db.drop().await.unwrap();
}

#[tokio::test]
async fn un_echec_d_application_conserve_tous_les_documents_et_la_relance_efface_tout() {
    let world = world().await;
    let (id, sessions) = member_with_two_devices(&world, EMAIL).await;
    world.status.store(500, Ordering::SeqCst);
    let before = snapshot(&world.db).await;

    let refused = delete_me(&world.state, "/me/delete", &sessions[0], PASSWORD).await;

    assert_eq!(refused, StatusCode::BAD_GATEWAY);
    assert_eq!(snapshot(&world.db).await, before);

    world.status.store(204, Ordering::SeqCst);
    let accepted = delete_me(&world.state, "/me/delete", &sessions[1], PASSWORD).await;

    assert_eq!(accepted, StatusCode::OK);
    let after = snapshot(&world.db).await;
    for collection in ["users", REFRESH_TOKENS, "login_events"] {
        assert_eq!(
            mentions(&after, collection, &id.to_hex()),
            0,
            "{collection}"
        );
    }
    world.db.drop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn une_rafale_d_essais_simultanes_ne_depasse_pas_cinq_verifications() {
    let world = world().await;
    let (id, sessions) = member_with_two_devices(&world, EMAIL).await;

    let attempts: Vec<_> = (0..30)
        .map(|index| {
            let state = world.state.clone();
            let session = Session {
                access: sessions[index % 2].access.clone(),
                refresh: sessions[index % 2].refresh.clone(),
            };
            let path = if index % 3 == 0 {
                "/v1/me/delete"
            } else {
                "/me/delete"
            };
            tokio::spawn(async move { delete_me(&state, path, &session, WRONG).await })
        })
        .collect();
    let mut statuses = BTreeMap::new();
    for attempt in attempts {
        *statuses.entry(attempt.await.unwrap().as_u16()).or_insert(0) += 1;
    }

    assert_eq!(statuses, BTreeMap::from([(403, 5), (429, 25)]));
    for session in &sessions {
        for path in ["/me/delete", "/v1/me/delete"] {
            assert_eq!(
                delete_me(&world.state, path, session, PASSWORD).await,
                StatusCode::TOO_MANY_REQUESTS
            );
        }
    }
    assert!(
        snapshot(&world.db).await["users"]
            .iter()
            .any(|document| document.contains(&id.to_hex()))
    );
    world.db.drop().await.unwrap();
}

struct Footprint {
    id: ObjectId,
    web: qvl_us300_support::Session,
    native: NativeTokens,
    pending_request: String,
    confirmed_code: String,
    reset_token: String,
}

async fn footprint(fixture: &Fixture, outbox: &Outbox, email: &str) -> Footprint {
    let (id, web) = fixture.signed_in(email).await;
    let consumed_code = fixture.authorized_code(&web).await;
    let exchanged = fixture.exchange(&consumed_code, None).await;
    assert_eq!(exchanged.status, StatusCode::OK, "{}", exchanged.text());
    let native = NativeTokens::from_reply(&exchanged);
    let confirmed_code = fixture.authorized_code(&web).await;
    let pending_request = fixture
        .open_request(&web, ANDROID_CLIENT, ANDROID_URI)
        .await;
    let reset_token = reset_token_by_mail(fixture, outbox, email).await;
    Footprint {
        id,
        web,
        native,
        pending_request,
        confirmed_code,
        reset_token,
    }
}

async fn documents_of(db: &Database, collection: &str, id: ObjectId) -> Vec<String> {
    let mut found: Vec<String> = documents(db, collection)
        .await
        .iter()
        .filter(|document| document.get_object_id("user_id").ok() == Some(id))
        .map(|document| format!("{document:?}"))
        .collect();
    found.sort();
    found
}

async fn session_documents(db: &Database, id: ObjectId) -> BTreeMap<&'static str, Vec<String>> {
    let mut all = BTreeMap::new();
    for collection in SESSION_COLLECTIONS {
        all.insert(collection, documents_of(db, collection, id).await);
    }
    all
}

async fn assert_no_session_document(db: &Database, id: ObjectId, case: &str) {
    for (collection, found) in session_documents(db, id).await {
        assert!(found.is_empty(), "{case} : {collection} : {found:?}");
    }
}

async fn assert_every_collection_populated(db: &Database, id: ObjectId) {
    for (collection, found) in session_documents(db, id).await {
        assert!(!found.is_empty(), "préparation : {collection} vide");
    }
    let mut statuses: Vec<String> = documents(db, GRANTS)
        .await
        .iter()
        .filter(|grant| grant.get_object_id("user_id").ok() == Some(id))
        .map(|grant| grant.get_str("status").unwrap().to_string())
        .collect();
    statuses.sort();
    statuses.dedup();
    assert_eq!(statuses.len(), 3, "préparation : {statuses:?}");
}

async fn user_exists(db: &Database, id: ObjectId) -> bool {
    db.collection::<Document>("users")
        .find_one(doc! { "_id": id })
        .await
        .unwrap()
        .is_some()
}

fn reset_body(reset_token: &str) -> String {
    json!({ "token": reset_token, "new_password": NEW_PASSWORD }).to_string()
}

async fn assert_no_usable_token(fixture: &Fixture, footprint: &Footprint) {
    let web = fixture.web_refresh(&footprint.web.refresh).await;
    assert_eq!(web.status, StatusCode::UNAUTHORIZED, "{}", web.text());
    let native = fixture
        .refresh_native(&footprint.native.refresh, footprint.native.secret())
        .await;
    assert_invalid_grant(&native, "jeton natif après suppression");
    let code = fixture.exchange(&footprint.confirmed_code, None).await;
    assert_invalid_grant(&code, "code après suppression");
    let reset = fixture
        .post_body(
            "/password/reset",
            Some(JSON_CONTENT_TYPE),
            &reset_body(&footprint.reset_token),
            &[],
        )
        .await;
    assert_eq!(reset.status, StatusCode::BAD_REQUEST, "{}", reset.text());
    let confirmation = fixture
        .confirm(&footprint.web, &footprint.pending_request, "allow")
        .await;
    assert!(
        confirmation
            .header("location")
            .is_none_or(|location| !location.contains("code=")),
        "{:?}",
        confirmation.header("location")
    );
}

async fn delete_by_self(fixture: &Fixture, session: &qvl_us300_support::Session) -> StatusCode {
    send(
        &fixture.state,
        Method::POST,
        "/me/delete",
        &session.cookie(),
        &json!({ "password": PASSWORD }).to_string(),
    )
    .await
    .0
}

async fn delete_by_admin(fixture: &Fixture, admin: &str, id: ObjectId) -> StatusCode {
    fixture
        .bearer(Method::DELETE, &format!("/users/{id}"), admin, None)
        .await
        .status
}

#[tokio::test]
async fn la_suppression_par_soi_meme_efface_reinitialisation_et_autorisations_du_seul_compte() {
    let (fixture, outbox) = fixture_with_mail().await;
    let leaving = footprint(&fixture, &outbox, EMAIL).await;
    let staying = footprint(&fixture, &outbox, OTHER).await;
    assert_every_collection_populated(&fixture.db, leaving.id).await;
    assert_every_collection_populated(&fixture.db, staying.id).await;
    let kept = session_documents(&fixture.db, staying.id).await;

    let status = delete_by_self(&fixture, &leaving.web).await;

    assert_eq!(status, StatusCode::OK);
    assert!(!user_exists(&fixture.db, leaving.id).await);
    assert_no_session_document(&fixture.db, leaving.id, "/me/delete").await;
    assert_eq!(session_documents(&fixture.db, staying.id).await, kept);
    assert_no_usable_token(&fixture, &leaving).await;
    assert_no_session_document(&fixture.db, leaving.id, "après réutilisation").await;
    fixture.finish().await;
}

#[tokio::test]
async fn la_suppression_par_un_admin_efface_reinitialisation_et_autorisations_du_seul_compte() {
    let (fixture, outbox) = fixture_with_mail().await;
    let leaving = footprint(&fixture, &outbox, EMAIL).await;
    let staying = footprint(&fixture, &outbox, OTHER).await;
    let admin = fixture.admin_token(ADMIN_EMAIL).await;
    assert_every_collection_populated(&fixture.db, leaving.id).await;
    assert_every_collection_populated(&fixture.db, staying.id).await;
    let kept = session_documents(&fixture.db, staying.id).await;

    let status = delete_by_admin(&fixture, &admin, leaving.id).await;

    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(!user_exists(&fixture.db, leaving.id).await);
    assert_no_session_document(&fixture.db, leaving.id, "DELETE /users/{id}").await;
    assert_eq!(session_documents(&fixture.db, staying.id).await, kept);
    assert_no_usable_token(&fixture, &leaving).await;
    assert_no_session_document(&fixture.db, leaving.id, "après réutilisation").await;
    fixture.finish().await;
}

struct Interception {
    collection: &'static str,
    state: AppState,
    admin: String,
    victim: ObjectId,
}

#[derive(Clone, Default)]
struct Trap {
    armed: Arc<Mutex<Option<Interception>>>,
    deletion: Arc<Mutex<Option<StatusCode>>>,
}

impl Trap {
    fn take_if_inserting(&self, message: &[u8]) -> Option<Interception> {
        let opcode = i32::from_le_bytes(message.get(12..16)?.try_into().ok()?);
        if opcode != OP_MSG || message.get(20) != Some(&0) {
            return None;
        }
        let command = Document::from_reader(&mut message.get(21..)?).ok()?;
        let mut armed = self.armed.lock().unwrap();
        let target = armed.as_ref()?.collection;
        if command.get_str("insert").ok() != Some(target) {
            return None;
        }
        armed.take()
    }

    fn deletion(&self) -> Option<StatusCode> {
        *self.deletion.lock().unwrap()
    }
}

async fn delete_account(state: AppState, admin: String, victim: ObjectId) -> StatusCode {
    let request = Request::delete(format!("/users/{victim}"))
        .header(header::AUTHORIZATION, format!("Bearer {admin}"))
        .body(Body::empty())
        .unwrap();
    router(state)
        .oneshot(with_connect_info(request))
        .await
        .unwrap()
        .status()
}

async fn relay(client: TcpStream, trap: Trap) {
    let server = TcpStream::connect(MONGO_ADDRESS).await.unwrap();
    let (mut from_client, mut to_client) = client.into_split();
    let (mut from_server, mut to_server) = server.into_split();
    tokio::spawn(async move {
        let _ = tokio::io::copy(&mut from_server, &mut to_client).await;
    });
    loop {
        let mut length = [0u8; 4];
        if from_client.read_exact(&mut length).await.is_err() {
            return;
        }
        let mut message = vec![0u8; i32::from_le_bytes(length) as usize];
        message[..4].copy_from_slice(&length);
        if from_client.read_exact(&mut message[4..]).await.is_err() {
            return;
        }
        if let Some(interception) = trap.take_if_inserting(&message) {
            let status = tokio::spawn(delete_account(
                interception.state,
                interception.admin,
                interception.victim,
            ))
            .await
            .unwrap();
            *trap.deletion.lock().unwrap() = Some(status);
        }
        if to_server.write_all(&message).await.is_err() {
            return;
        }
    }
}

async fn trapped_database(name: &str) -> (Database, Trap) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!(
        "mongodb://{}/?directConnection=true",
        listener.local_addr().unwrap()
    );
    let trap = Trap::default();
    let shared = trap.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(relay(stream, shared.clone()));
        }
    });
    let client = mongodb::Client::with_uri_str(&uri).await.unwrap();
    (client.database(name), trap)
}

fn emission_state(db: &Database, smtp_port: std::num::NonZeroU16) -> AppState {
    let config = with_local_mail(
        Config {
            oauth: Some(oauth_config()),
            ..test_config(Environment::Dev, false, Vec::new())
        },
        smtp_port,
    );
    let password_reset_mailer = build_password_reset_mailer(&config).unwrap();
    AppState::new(
        Settings {
            config,
            secrets: test_secrets(),
            rate_limit: rate_limit(100_000),
            version: PROJECT_VERSION.to_string(),
        },
        db.clone(),
        password_reset_mailer,
        password_checker(),
    )
}

struct Emission {
    setup: Fixture,
    emitter: Fixture,
    trap: Trap,
    outbox: Outbox,
    admin: String,
}

impl Emission {
    async fn new() -> Self {
        let (smtp_port, outbox) = spawn_smtp_server().await;
        let db = test_db().await;
        let state = emission_state(&db, smtp_port);
        state.users.ensure_indexes().await.unwrap();
        state.roles.ensure_indexes().await.unwrap();
        state.reset_tokens.ensure_indexes().await.unwrap();
        let (trapped, trap) = trapped_database(db.name()).await;
        let emitter = Fixture {
            state: emission_state(&trapped, smtp_port),
            db: trapped,
        };
        let setup = Fixture { db, state };
        let admin = setup.admin_token(ADMIN_EMAIL).await;
        Self {
            setup,
            emitter,
            trap,
            outbox,
            admin,
        }
    }

    fn delete_before_next_insert(&self, collection: &'static str, victim: ObjectId) {
        *self.trap.armed.lock().unwrap() = Some(Interception {
            collection,
            state: self.setup.state.clone(),
            admin: self.admin.clone(),
            victim,
        });
    }

    async fn assert_deleted_without_trace(&self, victim: ObjectId) {
        assert_eq!(
            self.trap.deletion(),
            Some(StatusCode::NO_CONTENT),
            "la suppression doit avoir eu lieu pendant l'émission"
        );
        assert!(!user_exists(&self.setup.db, victim).await);
        assert_no_session_document(&self.setup.db, victim, "émission").await;
    }
}

fn assert_no_cookie_issued(reply: &qvl_us300_support::Reply) {
    for cookie in reply.set_cookies() {
        let value = cookie
            .split(';')
            .next()
            .and_then(|pair| pair.split_once('='))
            .map(|(_, value)| value);
        assert_eq!(value, Some(""), "cookie émis : {cookie}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn une_connexion_dont_le_compte_disparait_rend_401_sans_cookie_ni_document() {
    let emission = Emission::new().await;
    let id = emission.setup.user(EMAIL).await;
    emission.delete_before_next_insert(REFRESH_TOKENS, id);

    let reply = emission
        .emitter
        .post_body(
            "/login",
            Some(JSON_CONTENT_TYPE),
            &json!({ "email": EMAIL, "password": PASSWORD }).to_string(),
            &[],
        )
        .await;

    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{}", reply.text());
    assert!(reply.json()["access_token"].is_null(), "{}", reply.text());
    assert_no_cookie_issued(&reply);
    emission.assert_deleted_without_trace(id).await;
    emission.setup.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn un_rafraichissement_web_dont_le_compte_disparait_rend_401_sans_cookie_ni_document() {
    let emission = Emission::new().await;
    let (id, session) = emission.setup.signed_in(EMAIL).await;
    emission.delete_before_next_insert(REFRESH_TOKENS, id);

    let reply = emission.emitter.web_refresh(&session.refresh).await;

    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{}", reply.text());
    assert!(reply.json()["access_token"].is_null(), "{}", reply.text());
    assert_no_cookie_issued(&reply);
    emission.assert_deleted_without_trace(id).await;
    emission.setup.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn un_rafraichissement_natif_dont_le_compte_disparait_rend_invalid_grant_sans_document() {
    let emission = Emission::new().await;
    let (id, _, tokens) = emission.setup.native_user(EMAIL).await;
    emission.delete_before_next_insert(REFRESH_TOKENS, id);

    let reply = emission
        .emitter
        .refresh_native(&tokens.refresh, tokens.secret())
        .await;

    assert_invalid_grant(&reply, "rafraîchissement natif");
    emission.assert_deleted_without_trace(id).await;
    emission.setup.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn un_echange_de_code_dont_le_compte_disparait_rend_invalid_grant_sans_document() {
    let emission = Emission::new().await;
    let (id, session) = emission.setup.signed_in(EMAIL).await;
    let code = emission.setup.authorized_code(&session).await;
    emission.delete_before_next_insert(REFRESH_TOKENS, id);

    let reply = emission.emitter.exchange(&code, None).await;

    assert_invalid_grant(&reply, "échange de code");
    emission.assert_deleted_without_trace(id).await;
    emission.setup.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn une_demande_d_autorisation_dont_le_compte_disparait_rend_400_sans_document() {
    let emission = Emission::new().await;
    let (id, session) = emission.setup.signed_in(EMAIL).await;
    emission.delete_before_next_insert(GRANTS, id);

    let reply = emission
        .emitter
        .get(&authorize_uri(&android_params()), Some(&session.cookie()))
        .await;

    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.text());
    assert!(reply.text().contains("invalid_request"), "{}", reply.text());
    assert_no_cookie_issued(&reply);
    emission.assert_deleted_without_trace(id).await;
    emission.setup.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn un_mot_de_passe_oublie_dont_le_compte_disparait_rend_202_sans_mail_ni_document() {
    let emission = Emission::new().await;
    let id = emission.setup.user(EMAIL).await;
    emission.setup.user(OTHER).await;
    emission.delete_before_next_insert(RESET_TOKENS, id);

    let reply = emission
        .emitter
        .post_body(
            "/password/forgot",
            Some(JSON_CONTENT_TYPE),
            &json!({ "email": EMAIL }).to_string(),
            &[],
        )
        .await;

    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.text());
    assert_no_cookie_issued(&reply);
    for _ in 0..250 {
        if emission.trap.deletion().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        emission.outbox.lock().unwrap().is_empty(),
        "{:?}",
        emission.outbox.lock().unwrap()
    );
    emission.assert_deleted_without_trace(id).await;
    reset_token_by_mail(&emission.emitter, &emission.outbox, OTHER).await;
    emission.setup.finish().await;
}

async fn break_erasure(db: &Database, collection: &str) -> String {
    let backup = format!("{collection}_sauvegarde");
    db.client()
        .database("admin")
        .run_command(doc! {
            "renameCollection": format!("{}.{collection}", db.name()),
            "to": format!("{}.{backup}", db.name()),
        })
        .await
        .unwrap();
    db.run_command(doc! { "create": collection, "viewOn": &backup, "pipeline": [] })
        .await
        .unwrap();
    backup
}

async fn repair_erasure(db: &Database, collection: &str, backup: &str) {
    db.collection::<Document>(collection).drop().await.unwrap();
    db.client()
        .database("admin")
        .run_command(doc! {
            "renameCollection": format!("{}.{backup}", db.name()),
            "to": format!("{}.{collection}", db.name()),
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn une_panne_d_effacement_rend_500_conserve_le_compte_et_la_relance_efface_tout() {
    for collection in SESSION_COLLECTIONS {
        let (fixture, outbox) = fixture_with_mail().await;
        let leaving = footprint(&fixture, &outbox, EMAIL).await;
        let backup = break_erasure(&fixture.db, collection).await;

        let refused = delete_by_self(&fixture, &leaving.web).await;

        assert_eq!(refused, StatusCode::INTERNAL_SERVER_ERROR, "{collection}");
        assert!(
            user_exists(&fixture.db, leaving.id).await,
            "{collection} : compte perdu"
        );

        repair_erasure(&fixture.db, collection, &backup).await;
        let session = fixture.login(EMAIL).await;
        let accepted = delete_by_self(&fixture, &session).await;

        assert_eq!(accepted, StatusCode::OK, "{collection}");
        assert!(!user_exists(&fixture.db, leaving.id).await, "{collection}");
        assert_no_session_document(&fixture.db, leaving.id, collection).await;
        fixture.finish().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn des_connexions_et_rafraichissements_en_rafale_pendant_une_suppression_ne_laissent_rien() {
    let fixture = Arc::new(Fixture::with_oauth().await);
    for round in 0..BURST_ROUNDS {
        let email = format!("rafale{round}-audit@test.fr");
        let (id, session) = fixture.signed_in(&email).await;
        let mut web_tokens = Vec::new();
        let mut native_tokens = Vec::new();
        for _ in 0..BURST {
            web_tokens.push(fixture.login(&email).await.refresh);
            native_tokens.push(fixture.native_login(&session, None).await);
        }

        let mut attempts = Vec::new();
        for (web, native) in web_tokens.into_iter().zip(native_tokens) {
            let shared = fixture.clone();
            attempts.push(tokio::spawn(async move {
                let reply = shared.web_refresh(&web).await;
                (reply.status, reply.cookie(REFRESH_COOKIE), None)
            }));
            let shared = fixture.clone();
            attempts.push(tokio::spawn(async move {
                let reply = shared
                    .refresh_native(&native.refresh, native.secret())
                    .await;
                let issued = reply.json()["refresh_token"]
                    .as_str()
                    .map(|token| (token.to_string(), native.secret().to_string()));
                (reply.status, None, issued)
            }));
            let shared = fixture.clone();
            let email = email.clone();
            attempts.push(tokio::spawn(async move {
                let reply = shared
                    .post_body(
                        "/login",
                        Some(JSON_CONTENT_TYPE),
                        &json!({ "email": email, "password": PASSWORD }).to_string(),
                        &[],
                    )
                    .await;
                (reply.status, reply.cookie(REFRESH_COOKIE), None)
            }));
        }
        tokio::time::sleep(Duration::from_millis(5 + 20 * round as u64)).await;

        let status = delete_by_self(&fixture, &session).await;

        let mut replies = Vec::new();
        for attempt in attempts {
            replies.push(attempt.await.unwrap());
        }
        assert_eq!(status, StatusCode::OK, "tour {round}");
        assert_no_session_document(&fixture.db, id, &format!("tour {round}")).await;
        for (status, web, native) in replies {
            assert!(!status.is_server_error(), "tour {round} : {status}");
            if let Some(token) = web {
                let reply = fixture.web_refresh(&token).await;
                assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "tour {round}");
            }
            if let Some((token, secret)) = native {
                let reply = fixture.refresh_native(&token, &secret).await;
                assert_invalid_grant(&reply, &format!("tour {round}"));
            }
        }
        assert_no_session_document(&fixture.db, id, &format!("tour {round}, fin")).await;
    }
    fixture.db.drop().await.unwrap();
}

#[tokio::test]
async fn la_suppression_conserve_les_marqueurs_de_familles_revoquees() {
    let fixture = Fixture::with_oauth().await;
    let (id, session, tokens) = fixture.native_user(EMAIL).await;
    let revoked = fixture
        .revoke(&qvl_us301_support::revoke_body(
            ANDROID_CLIENT,
            &tokens.refresh,
        ))
        .await;
    assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.text());
    let markers = documents(&fixture.db, REVOKED_FAMILIES).await;
    assert!(!markers.is_empty(), "préparation : aucun marqueur");

    let status = delete_by_self(&fixture, &session).await;

    assert_eq!(status, StatusCode::OK);
    assert_no_session_document(&fixture.db, id, "marqueurs").await;
    let kept = documents(&fixture.db, REVOKED_FAMILIES).await;
    assert!(
        markers.iter().all(|marker| kept.contains(marker)),
        "{kept:?}"
    );
    fixture.finish().await;
}

#[tokio::test]
async fn sans_section_oauth_la_suppression_efface_aussi_les_trois_collections() {
    let fixture = Fixture::without_oauth().await;
    let (id, session) = fixture.signed_in(EMAIL).await;
    for (collection, hash_field) in [(GRANTS, "request_hash"), (RESET_TOKENS, "token_hash")] {
        let mut document = doc! {
            "user_id": id,
            "expires_at": DateTime::from_millis(DateTime::now().timestamp_millis() + 600_000),
        };
        document.insert(hash_field, Bson::String(ObjectId::new().to_hex()));
        fixture
            .db
            .collection::<Document>(collection)
            .insert_one(document)
            .await
            .unwrap();
    }
    for (collection, found) in session_documents(&fixture.db, id).await {
        assert!(!found.is_empty(), "préparation : {collection} vide");
    }

    let status = delete_by_self(&fixture, &session).await;

    assert_eq!(status, StatusCode::OK);
    assert!(!user_exists(&fixture.db, id).await);
    assert_no_session_document(&fixture.db, id, "sans oauth").await;
    fixture.finish().await;
}
