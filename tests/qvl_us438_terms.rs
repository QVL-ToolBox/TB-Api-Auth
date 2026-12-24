mod common;
mod qvl_us111_support;
mod qvl_us300_support;
mod qvl_us301_support;

use auth::testing::{
    AppState, Config, ConfigError, Environment, Settings, TermsConfig, build_password_reset_mailer,
    load_config, router,
};
use axum::http::StatusCode;
use common::*;
use mongodb::Database;
use mongodb::bson::oid::ObjectId;
use mongodb::bson::{Bson, DateTime, Document, doc};
use qvl_us111_support::{seed_active_user, set_fields, state_without_login_quota_for};
use qvl_us300_support::*;
use qvl_us301_support::*;
use serde_json::{Value, json};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

const VERSION: &str = "v2";
const EMAIL: &str = "cgu@test.fr";

fn config_with_terms(version: Option<&str>) -> Config {
    Config {
        terms: version.map(|version| TermsConfig {
            version: version.to_string(),
        }),
        ..test_config(Environment::Dev, false, Vec::new())
    }
}

fn state(db: &Database, version: Option<&str>) -> AppState {
    state_without_login_quota_for(db, config_with_terms(version))
}

async fn prepared(version: Option<&str>) -> (Database, AppState, ObjectId) {
    let db = test_db().await;
    let state = state(&db, version);
    state.users.ensure_indexes().await.unwrap();
    state.roles.ensure_indexes().await.unwrap();
    let id = seed_active_user(&state, &db, EMAIL).await;
    (db, state, id)
}

async fn login(state: &AppState, email: &str, password: &str, accepted: Value) -> TestResponse {
    let mut body = json!({ "email": email, "password": password });
    if !accepted.is_null() {
        body["accepted_terms_version"] = accepted;
    }
    post_json(router(state.clone()), "/login", &body.to_string(), &[]).await
}

async fn refresh(state: &AppState, token: &str) -> TestResponse {
    post_json(
        router(state.clone()),
        "/refresh",
        "",
        &[("Cookie", &format!("{REFRESH_COOKIE}={token}"))],
    )
    .await
}

async fn register(state: &AppState, email: &str, accepted: &str) -> TestResponse {
    let body = json!({
        "name": "Nouveau",
        "email": email,
        "password": PASSWORD,
        "accepted_terms_version": accepted,
    });
    post_json(router(state.clone()), "/register", &body.to_string(), &[]).await
}

async fn document(db: &Database, id: ObjectId) -> Document {
    db.collection::<Document>("users")
        .find_one(doc! { "_id": id })
        .await
        .unwrap()
        .unwrap()
}

async fn document_by_email(db: &Database, email: &str) -> Document {
    db.collection::<Document>("users")
        .find_one(doc! { "email": email })
        .await
        .unwrap()
        .unwrap()
}

fn history(user: &Document) -> Vec<(String, DateTime)> {
    user.get_array("terms_acceptances")
        .map(|entries| {
            entries
                .iter()
                .map(|entry| {
                    let entry = entry.as_document().unwrap();
                    (
                        entry.get_str("version").unwrap().to_string(),
                        *entry.get_datetime("accepted_at").unwrap(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn versions(user: &Document) -> Vec<String> {
    history(user)
        .into_iter()
        .map(|(version, _)| version)
        .collect()
}

fn past_acceptance() -> DateTime {
    DateTime::from_millis(1_700_000_000_000)
}

async fn accepted_before(db: &Database, id: ObjectId, version: &str) {
    set_fields(
        db,
        id,
        doc! {
            "terms_version": version,
            "terms_accepted_at": past_acceptance(),
            "terms_acceptances": [{ "version": version, "accepted_at": past_acceptance() }],
        },
    )
    .await;
}

async fn refresh_family_count(db: &Database) -> u64 {
    db.collection::<Document>("refresh_tokens")
        .count_documents(doc! {})
        .await
        .unwrap()
}

fn assert_refused(response: &TestResponse, status: StatusCode, error: &str, case: &str) {
    assert_eq!(response.status, status, "{case} : {}", response.body);
    assert_eq!(response.body["error"], error, "{case}");
    assert!(response.body["access_token"].is_null(), "{case}");
    assert!(
        response.set_cookies.is_empty(),
        "{case} : aucun Set-Cookie attendu, reçu {:?}",
        response.set_cookies
    );
}

#[tokio::test]
async fn sans_section_terms_l_inscription_exige_toujours_v1() {
    let (db, state, _) = prepared(None).await;

    assert_refused(
        &register(&state, "v2@test.fr", "v2").await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "terms_version_mismatch",
        "v2 sans section",
    );
    let accepted = register(&state, "v1@test.fr", "v1").await;

    assert_eq!(accepted.status, StatusCode::CREATED, "{}", accepted.body);
    let stored = document_by_email(&db, "v1@test.fr").await;
    assert_eq!(stored.get_str("terms_version").unwrap(), "v1");
    assert!(stored.get_datetime("terms_accepted_at").is_ok());
    db.drop().await.unwrap();
}

#[tokio::test]
async fn sans_section_terms_la_connexion_et_le_rafraichissement_ignorent_les_cgu() {
    let (db, state, id) = prepared(None).await;

    for accepted in [Value::Null, json!("v1"), json!("n-importe-quoi"), json!("")] {
        let response = login(&state, EMAIL, PASSWORD, accepted.clone()).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{accepted} : {}",
            response.body
        );
        let token = refresh_token_from_cookies(&response.set_cookies);
        let refreshed = refresh(&state, &token).await;
        assert_eq!(refreshed.status, StatusCode::OK, "{accepted}");
    }

    let stored = document(&db, id).await;
    assert!(!stored.contains_key("terms_acceptances"));
    assert!(!stored.contains_key("terms_version"));
    db.drop().await.unwrap();
}

#[tokio::test]
async fn avec_terms_l_inscription_exige_la_version_configuree_et_l_historise() {
    let (db, state, _) = prepared(Some(VERSION)).await;

    assert_refused(
        &register(&state, "ancien@test.fr", "v1").await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "terms_version_mismatch",
        "inscription v1",
    );
    let created = register(&state, "neuf@test.fr", VERSION).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let stored = document_by_email(&db, "neuf@test.fr").await;
    assert_eq!(stored.get_str("terms_version").unwrap(), VERSION);
    assert_eq!(versions(&stored), [VERSION]);
    activate_user(&db, "neuf@test.fr").await;
    let logged = login(&state, "neuf@test.fr", PASSWORD, Value::Null).await;
    assert_eq!(logged.status, StatusCode::OK, "{}", logged.body);
    db.drop().await.unwrap();
}

#[tokio::test]
async fn mot_de_passe_faux_ou_compte_inconnu_repond_401_sans_indice_sur_les_cgu() {
    let (db, with_terms, id) = prepared(Some(VERSION)).await;
    let without_terms = state(&db, None);
    let reference = login(&without_terms, EMAIL, "Mauvais-Mot-De-Passe1", Value::Null).await;
    assert_eq!(reference.status, StatusCode::UNAUTHORIZED);

    for email in [EMAIL, "inconnu@test.fr"] {
        for accepted in [Value::Null, json!(VERSION), json!("v1")] {
            let response = login(&with_terms, email, "Mauvais-Mot-De-Passe1", accepted).await;

            assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{email}");
            assert_eq!(response.body, reference.body, "{email}");
            assert!(response.set_cookies.is_empty(), "{email}");
            assert!(!response.body.to_string().contains("terms"), "{email}");
        }
    }

    assert!(history(&document(&db, id).await).is_empty());
    db.drop().await.unwrap();
}

#[tokio::test]
async fn compte_en_attente_ou_desactive_garde_son_403_sans_acceptation_enregistree() {
    let (db, state, id) = prepared(Some(VERSION)).await;

    for (status, error) in [
        ("pending_validation", "account_pending"),
        ("disabled", "account_disabled"),
    ] {
        set_fields(&db, id, doc! { "status": status }).await;
        for accepted in [Value::Null, json!(VERSION), json!("v1")] {
            let response = login(&state, EMAIL, PASSWORD, accepted.clone()).await;
            assert_refused(
                &response,
                StatusCode::FORBIDDEN,
                error,
                &format!("{status} {accepted}"),
            );
        }
        let stored = document(&db, id).await;
        assert!(history(&stored).is_empty(), "{status}");
        assert!(!stored.contains_key("terms_version"), "{status}");
        assert!(!stored.contains_key("terms_accepted_at"), "{status}");
    }
    db.drop().await.unwrap();
}

#[tokio::test]
async fn version_perimee_ou_jamais_acceptee_repond_403_terms_update_required_sans_session() {
    let (db, state, id) = prepared(Some(VERSION)).await;

    for (case, previous) in [("jamais acceptée", None), ("périmée", Some("v1"))] {
        if let Some(previous) = previous {
            accepted_before(&db, id, previous).await;
        }
        let before = history(&document(&db, id).await);
        for path in ["/login", "/v1/login"] {
            let body = json!({ "email": EMAIL, "password": PASSWORD }).to_string();
            let response = post_json(router(state.clone()), path, &body, &[]).await;
            assert_refused(
                &response,
                StatusCode::FORBIDDEN,
                "terms_update_required",
                &format!("{case} {path}"),
            );
        }
        assert_eq!(history(&document(&db, id).await), before, "{case}");
    }

    assert_eq!(refresh_family_count(&db).await, 0);
    db.drop().await.unwrap();
}

#[tokio::test]
async fn bonne_version_historise_l_acceptation_datee_puis_ouvre_la_session() {
    let (db, state, id) = prepared(Some(VERSION)).await;
    accepted_before(&db, id, "v1").await;
    let start = DateTime::now().timestamp_millis();

    let response = login(&state, EMAIL, PASSWORD, json!(VERSION)).await;

    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    assert!(response.body["access_token"].is_string());
    let stored = document(&db, id).await;
    let entries = history(&stored);
    assert_eq!(versions(&stored), ["v1", VERSION]);
    assert_eq!(entries[0].1, past_acceptance());
    let accepted_at = entries[1].1.timestamp_millis();
    assert!(
        accepted_at >= start - 1_000 && accepted_at <= DateTime::now().timestamp_millis() + 1_000
    );
    assert_eq!(stored.get_str("terms_version").unwrap(), VERSION);
    assert_eq!(
        *stored.get_datetime("terms_accepted_at").unwrap(),
        entries[1].1
    );

    let next = login(&state, EMAIL, PASSWORD, Value::Null).await;
    assert_eq!(next.status, StatusCode::OK);
    let token = refresh_token_from_cookies(&next.set_cookies);
    assert_eq!(refresh(&state, &token).await.status, StatusCode::OK);
    let resent = login(&state, EMAIL, PASSWORD, json!(VERSION)).await;
    assert_eq!(resent.status, StatusCode::OK);
    let other = login(&state, EMAIL, PASSWORD, json!("v1")).await;
    assert_eq!(
        other.status,
        StatusCode::OK,
        "version à jour : {}",
        other.body
    );
    assert_eq!(versions(&document(&db, id).await), ["v1", VERSION]);
    db.drop().await.unwrap();
}

#[tokio::test]
async fn une_version_suivante_redemande_l_acceptation_et_complete_l_historique() {
    let (db, v2, id) = prepared(Some(VERSION)).await;
    assert_eq!(
        login(&v2, EMAIL, PASSWORD, json!(VERSION)).await.status,
        StatusCode::OK
    );
    let v3 = state(&db, Some("v3"));

    assert_refused(
        &login(&v3, EMAIL, PASSWORD, Value::Null).await,
        StatusCode::FORBIDDEN,
        "terms_update_required",
        "v3 sans champ",
    );
    assert_refused(
        &login(&v3, EMAIL, PASSWORD, json!(VERSION)).await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "terms_version_mismatch",
        "v3 avec l'ancienne",
    );
    assert_eq!(
        login(&v3, EMAIL, PASSWORD, json!("v3")).await.status,
        StatusCode::OK
    );
    assert_eq!(versions(&document(&db, id).await), [VERSION, "v3"]);
    db.drop().await.unwrap();
}

#[tokio::test]
async fn toute_autre_valeur_repond_422_sans_session_ni_acceptation() {
    let (db, state, id) = prepared(Some(VERSION)).await;

    for value in ["v1", "v3", "V2", "v", "v22"] {
        let response = login(&state, EMAIL, PASSWORD, json!(value)).await;
        assert_refused(
            &response,
            StatusCode::UNPROCESSABLE_ENTITY,
            "terms_version_mismatch",
            &format!("{value:?}"),
        );
    }
    for value in [json!(""), json!(2), json!(true), json!(["v2"])] {
        let response = login(&state, EMAIL, PASSWORD, value.clone()).await;
        assert!(
            response.status.is_client_error(),
            "{value} : {}",
            response.status
        );
        assert!(response.set_cookies.is_empty(), "{value}");
    }

    assert!(history(&document(&db, id).await).is_empty());
    assert_eq!(refresh_family_count(&db).await, 0);
    db.drop().await.unwrap();
}

#[tokio::test]
async fn une_version_entouree_d_espaces_n_est_pas_la_version_exigee() {
    let (db, state, _) = prepared(Some(VERSION)).await;
    let mut outcomes = Vec::new();

    for (index, value) in [" v2", "v2 ", "\tv2", "v2\n"].into_iter().enumerate() {
        let email = format!("espace{index}@test.fr");
        let id = seed_active_user(&state, &db, &email).await;
        let response = login(&state, &email, PASSWORD, json!(value)).await;
        let recorded = versions(&document(&db, id).await);
        if response.status != StatusCode::UNPROCESSABLE_ENTITY || !recorded.is_empty() {
            outcomes.push(format!(
                "{value:?} : {} avec historique {recorded:?}",
                response.status
            ));
        }
    }

    assert!(outcomes.is_empty(), "{outcomes:#?}");
    db.drop().await.unwrap();
}

#[tokio::test]
async fn un_appareil_refuse_n_ouvre_aucune_session_malgre_l_acceptation() {
    let (db, state, _) = prepared(Some(VERSION)).await;
    let (user, _) = seed_whitelist_user(&state, "liste@test.fr", &["poste"]).await;
    let id = user.id.unwrap();
    set_fields(&db, id, doc! { "status": "active" }).await;

    let response = login(&state, "liste@test.fr", PASSWORD, json!(VERSION)).await;

    assert_refused(
        &response,
        StatusCode::FORBIDDEN,
        "device_not_allowed",
        "appareil inconnu",
    );
    assert_eq!(refresh_family_count(&db).await, 0);
    let stored = document(&db, id).await;
    assert!(history(&stored).is_empty());
    assert!(!stored.contains_key("terms_version"));
    assert!(!stored.contains_key("terms_accepted_at"));
    db.drop().await.unwrap();
}

#[tokio::test]
async fn un_appareil_connu_d_un_compte_restreint_accepte_et_ouvre_la_session() {
    let (db, state, _) = prepared(Some(VERSION)).await;
    let (user, secrets) = seed_whitelist_user(&state, "liste@test.fr", &["poste"]).await;
    let id = user.id.unwrap();
    set_fields(&db, id, doc! { "status": "active" }).await;
    let body = json!({
        "email": "liste@test.fr",
        "password": PASSWORD,
        "accepted_terms_version": VERSION,
    });

    let response = post_json(
        router(state.clone()),
        "/login",
        &body.to_string(),
        &[("Cookie", &cookie_appareil(&secrets[0]))],
    )
    .await;

    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    let stored = document(&db, id).await;
    assert_eq!(versions(&stored), [VERSION]);
    assert_eq!(stored.get_str("terms_version").unwrap(), VERSION);
    db.drop().await.unwrap();
}

#[tokio::test]
async fn oauth_authorize_avec_des_cgu_perimees_renvoie_a_la_connexion_sans_demande() {
    let mut fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(EMAIL).await;
    oauth_fixture_then_terms(&mut fixture).await;
    let uri = authorize_uri(&android_params());

    let refused = fixture.get(&uri, Some(&session.cookie())).await;

    assert_login_redirect(&refused, &query_string(&android_params()), "CGU périmées");
    assert!(fixture.grants().await.is_empty());

    let accepted = login(&fixture.state, EMAIL, PASSWORD, json!(VERSION)).await;
    assert_eq!(accepted.status, StatusCode::OK, "{}", accepted.body);
    let cookie = session_cookie(
        accepted.body["access_token"].as_str().unwrap(),
        &refresh_token_from_cookies(&accepted.set_cookies),
    );
    let page = fixture.get(&uri, Some(&cookie)).await;

    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    assert!(!page.request_id().is_empty());
    assert_eq!(fixture.grants().await.len(), 1);
    fixture.finish().await;
}

#[tokio::test]
async fn oauth_authorize_d_un_compte_desactive_reste_access_denied_malgre_des_cgu_perimees() {
    let mut fixture = Fixture::with_oauth().await;
    let (id, session) = fixture.signed_in(EMAIL).await;
    fixture
        .set_user_fields(id, doc! { "status": "disabled" })
        .await;
    oauth_fixture_then_terms(&mut fixture).await;

    let reply = fixture
        .get(&authorize_uri(&android_params()), Some(&session.cookie()))
        .await;

    assert_eq!(reply.status, StatusCode::FOUND, "{}", reply.text());
    assert_eq!(
        reply.redirect_param(ANDROID_URI, "error").as_deref(),
        Some("access_denied")
    );
    assert!(fixture.grants().await.is_empty());
    fixture.finish().await;
}

#[tokio::test]
async fn une_version_commencant_par_un_dollar_est_enregistree_telle_quelle() {
    let db = test_db().await;
    let mut outcomes = Vec::new();

    for (index, version) in ["$v2", "$name", "$email", "$$ROOT"].into_iter().enumerate() {
        let state = state(&db, Some(version));
        let email = format!("dollar{index}@test.fr");
        let id = seed_active_user(&state, &db, &email).await;
        accepted_before(&db, id, "v1").await;

        let accepted = login(&state, &email, PASSWORD, json!(version)).await;

        let stored = document(&db, id).await;
        let terms_version = stored.get_str("terms_version").ok().map(str::to_string);
        let recorded: Vec<Option<String>> = stored
            .get_array("terms_acceptances")
            .unwrap()
            .iter()
            .map(|entry| {
                entry
                    .as_document()
                    .and_then(|entry| entry.get_str("version").ok())
                    .map(str::to_string)
            })
            .collect();
        let next = login(&state, &email, PASSWORD, Value::Null).await;
        let expected = [Some("v1".to_string()), Some(version.to_string())];
        if accepted.status != StatusCode::OK
            || next.status != StatusCode::OK
            || terms_version.as_deref() != Some(version)
            || recorded != expected
        {
            outcomes.push(format!(
                "{version} : {} puis {}, terms_version {terms_version:?}, historique {recorded:?}",
                accepted.status, next.status
            ));
        }
    }

    assert!(outcomes.is_empty(), "{outcomes:#?}");
    db.drop().await.unwrap();
}

#[tokio::test]
async fn le_refresh_avec_des_cgu_perimees_revoque_la_famille_et_repond_401() {
    let (db, without_terms, id) = prepared(None).await;
    let opened = login(&without_terms, EMAIL, PASSWORD, Value::Null).await;
    let first = refresh_token_from_cookies(&opened.set_cookies);
    let rotated = refresh(&without_terms, &first).await;
    let current = refresh_token_from_cookies(&rotated.set_cookies);
    let with_terms = state(&db, Some(VERSION));

    let response = refresh(&with_terms, &current).await;

    assert_eq!(
        response.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        response.body
    );
    assert!(response.body["access_token"].is_null());
    assert!(
        response
            .set_cookies
            .iter()
            .all(|cookie| cookie.contains("Max-Age=0")),
        "{:?}",
        response.set_cookies
    );
    let alive = db
        .collection::<Document>("refresh_tokens")
        .count_documents(doc! { "user_id": id, "revoked": { "$ne": true } })
        .await
        .unwrap();
    assert_eq!(alive, 0);
    assert_eq!(
        refresh(&without_terms, &current).await.status,
        StatusCode::UNAUTHORIZED
    );

    let accepted = login(&with_terms, EMAIL, PASSWORD, json!(VERSION)).await;
    assert_eq!(accepted.status, StatusCode::OK);
    let fresh = refresh_token_from_cookies(&accepted.set_cookies);
    assert_eq!(refresh(&with_terms, &fresh).await.status, StatusCode::OK);
    db.drop().await.unwrap();
}

async fn oauth_fixture_then_terms(fixture: &mut Fixture) {
    let config = Config {
        oauth: Some(oauth_config()),
        ..config_with_terms(Some(VERSION))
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
}

#[tokio::test]
async fn oauth_refresh_token_avec_des_cgu_perimees_repond_invalid_grant_et_revoque() {
    let mut fixture = Fixture::with_oauth().await;
    let (id, _, tokens) = fixture.native_user(EMAIL).await;
    oauth_fixture_then_terms(&mut fixture).await;

    let reply = fixture
        .refresh_native(&tokens.refresh, tokens.secret())
        .await;

    assert_oauth_error(
        &reply,
        StatusCode::BAD_REQUEST,
        INVALID_GRANT_BODY,
        "refresh",
    );
    assert_eq!(fixture.live_native_tokens_of(id).await, 0);
    fixture.finish().await;
}

#[tokio::test]
async fn oauth_echange_de_code_avec_des_cgu_perimees_repond_invalid_grant() {
    let mut fixture = Fixture::with_oauth().await;
    let (id, session) = fixture.signed_in(EMAIL).await;
    let code = fixture.authorized_code(&session).await;
    oauth_fixture_then_terms(&mut fixture).await;

    let reply = fixture.exchange(&code, None).await;

    assert_oauth_error(&reply, StatusCode::BAD_REQUEST, INVALID_GRANT_BODY, "code");
    assert_eq!(fixture.live_native_tokens_of(id).await, 0);
    fixture.finish().await;
}

#[tokio::test]
async fn oauth_avec_des_cgu_a_jour_continue_de_rafraichir() {
    let mut fixture = Fixture::with_oauth().await;
    let (id, _, tokens) = fixture.native_user(EMAIL).await;
    accepted_before(&fixture.db, id, VERSION).await;
    oauth_fixture_then_terms(&mut fixture).await;

    let reply = fixture
        .refresh_native(&tokens.refresh, tokens.secret())
        .await;

    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    fixture.finish().await;
}

#[tokio::test]
async fn les_essais_d_acceptation_comptent_dans_le_quota_de_connexion() {
    let db = test_db().await;
    let state = state_for_config(&db, config_with_terms(Some(VERSION)));
    state.users.ensure_indexes().await.unwrap();
    let id = seed_active_user(&state, &db, EMAIL).await;

    let required = login(&state, EMAIL, PASSWORD, Value::Null).await;
    assert_eq!(required.status, StatusCode::FORBIDDEN);
    for _ in 0..4 {
        let mismatch = login(&state, EMAIL, PASSWORD, json!("v1")).await;
        assert_eq!(mismatch.status, StatusCode::UNPROCESSABLE_ENTITY);
    }
    let blocked = login(&state, EMAIL, PASSWORD, json!(VERSION)).await;

    assert_eq!(blocked.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(blocked.set_cookies.is_empty());
    assert!(history(&document(&db, id).await).is_empty());
    db.drop().await.unwrap();
}

#[tokio::test]
async fn un_double_envoi_successif_ne_duplique_pas_l_historique() {
    let (db, state, id) = prepared(Some(VERSION)).await;

    for _ in 0..3 {
        let response = login(&state, EMAIL, PASSWORD, json!(VERSION)).await;
        assert_eq!(response.status, StatusCode::OK);
    }

    assert_eq!(versions(&document(&db, id).await), [VERSION]);
    db.drop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn des_envois_simultanes_ne_dupliquent_pas_l_historique() {
    let (db, state, _) = prepared(Some(VERSION)).await;

    for round in 0..5 {
        let email = format!("double{round}@test.fr");
        let id = seed_active_user(&state, &db, &email).await;
        let sends: Vec<_> = (0..4)
            .map(|_| {
                let state = state.clone();
                let email = email.clone();
                tokio::spawn(
                    async move { login(&state, &email, PASSWORD, json!(VERSION)).await.status },
                )
            })
            .collect();
        for send in sends {
            assert_eq!(send.await.unwrap(), StatusCode::OK);
        }
        assert_eq!(
            versions(&document(&db, id).await),
            [VERSION],
            "tour {round}"
        );
    }
    db.drop().await.unwrap();
}

#[tokio::test]
async fn un_ancien_document_sans_historique_reste_lisible_et_utilisable() {
    let (db, state, id) = prepared(Some(VERSION)).await;
    set_fields(
        &db,
        id,
        doc! { "terms_version": VERSION, "terms_accepted_at": past_acceptance() },
    )
    .await;

    let current = login(&state, EMAIL, PASSWORD, Value::Null).await;
    assert_eq!(current.status, StatusCode::OK, "{}", current.body);

    set_fields(&db, id, doc! { "terms_version": "v1" }).await;
    assert_refused(
        &login(&state, EMAIL, PASSWORD, Value::Null).await,
        StatusCode::FORBIDDEN,
        "terms_update_required",
        "ancien document en v1",
    );
    let accepted = login(&state, EMAIL, PASSWORD, json!(VERSION)).await;
    assert_eq!(accepted.status, StatusCode::OK);
    let stored = document(&db, id).await;
    assert_eq!(versions(&stored), ["v1", VERSION]);
    assert_eq!(history(&stored)[0].1, past_acceptance());
    db.drop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn des_envois_simultanes_sur_un_ancien_compte_conservent_l_acceptation_d_origine() {
    let (db, state, _) = prepared(Some(VERSION)).await;

    for round in 0..5 {
        let email = format!("ancien{round}@test.fr");
        let id = seed_active_user(&state, &db, &email).await;
        set_fields(
            &db,
            id,
            doc! { "terms_version": "v1", "terms_accepted_at": past_acceptance() },
        )
        .await;
        let sends: Vec<_> = (0..4)
            .map(|_| {
                let state = state.clone();
                let email = email.clone();
                tokio::spawn(
                    async move { login(&state, &email, PASSWORD, json!(VERSION)).await.status },
                )
            })
            .collect();
        for send in sends {
            assert_eq!(send.await.unwrap(), StatusCode::OK);
        }
        let stored = document(&db, id).await;
        assert_eq!(versions(&stored), ["v1", VERSION], "tour {round}");
        assert_eq!(history(&stored)[0].1, past_acceptance(), "tour {round}");
    }
    db.drop().await.unwrap();
}

struct Server {
    child: Child,
    workdir: PathBuf,
}

impl Server {
    fn start(database: &str, extra_config: &str) -> Self {
        let workdir = std::env::temp_dir().join(format!("qvl_us438_{}", ObjectId::new()));
        std::fs::create_dir_all(&workdir).unwrap();
        std::fs::write(
            workdir.join("config.toml"),
            format!("{}{extra_config}", minimal_config()),
        )
        .unwrap();
        let port = TcpListener::bind("127.0.0.1:0")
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
        let child = Command::new(binary)
            .current_dir(&workdir)
            .env("PORT", port.to_string())
            .env("JWT_SECRET", JWT_SECRET)
            .env("MONGO_URI", format!("mongodb://localhost:27017/{database}"))
            .env_remove("ADMIN_EMAIL")
            .env_remove("ADMIN_PASSWORD")
            .env_remove("INTERNAL_API_SECRET")
            .env_remove("US438__TERMS__VERSION")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut server = Self { child, workdir };
        let address = SocketAddr::from(([127, 0, 0, 1], port));
        let deadline = Instant::now() + Duration::from_secs(30);
        while TcpStream::connect_timeout(&address, Duration::from_millis(200)).is_err() {
            assert!(
                server.child.try_wait().unwrap().is_none(),
                "arrêt au démarrage"
            );
            assert!(Instant::now() < deadline, "le service n'écoute pas");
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

fn minimal_config() -> &'static str {
    r#"
[project]
name = "us438"
env_prefix = "US438"

[server]
port = 0

[token]
ttl_minutes = 15
cookie_prefix = "us438"
issuer = "us438-issuer"
audience = "us438-auth"

[[portals]]
name = "admin"
audience = "us438-admin"
"#
}

fn legacy_user(email: &str, terms: Document) -> Document {
    let mut user = doc! {
        "_id": ObjectId::new(),
        "name": "Ancien",
        "email": email,
        "password_hash": auth::testing::hash_password(PASSWORD).unwrap(),
        "roles": Bson::Array(Vec::new()),
        "status": "active",
        "created_at": past_acceptance(),
        "updated_at": past_acceptance(),
    };
    user.extend(terms);
    user
}

#[tokio::test]
async fn le_demarrage_reprend_les_anciens_comptes_sans_effet_double_a_la_relance() {
    let db = test_db().await;
    let users = db.collection::<Document>("users");
    let later = DateTime::from_millis(1_750_000_000_000);
    users
        .insert_many([
            legacy_user(
                "v1@test.fr",
                doc! { "terms_version": "v1", "terms_accepted_at": past_acceptance() },
            ),
            legacy_user("jamais@test.fr", doc! {}),
            legacy_user("sans-date@test.fr", doc! { "terms_version": "v1" }),
            legacy_user(
                "historique@test.fr",
                doc! {
                    "terms_version": "v2",
                    "terms_accepted_at": later,
                    "terms_acceptances": [
                        { "version": "v1", "accepted_at": past_acceptance() },
                        { "version": "v2", "accepted_at": later },
                    ],
                },
            ),
        ])
        .await
        .unwrap();

    let mut snapshots = Vec::new();
    for _ in 0..2 {
        let server = Server::start(db.name(), "\n[terms]\nversion = \"v2\"\n");
        drop(server);
        let mut snapshot = Vec::new();
        for email in [
            "v1@test.fr",
            "jamais@test.fr",
            "sans-date@test.fr",
            "historique@test.fr",
        ] {
            snapshot.push(history(&document_by_email(&db, email).await));
        }
        snapshots.push(snapshot);
    }

    assert_eq!(snapshots[0][0], [("v1".to_string(), past_acceptance())]);
    assert!(snapshots[0][1].is_empty());
    assert!(snapshots[0][2].is_empty());
    assert_eq!(
        snapshots[0][3],
        [
            ("v1".to_string(), past_acceptance()),
            ("v2".to_string(), later)
        ]
    );
    assert_eq!(snapshots[1], snapshots[0]);

    let state = state(&db, Some(VERSION));
    let accepted = login(&state, "v1@test.fr", PASSWORD, json!(VERSION)).await;
    assert_eq!(accepted.status, StatusCode::OK, "{}", accepted.body);
    let never = login(&state, "jamais@test.fr", PASSWORD, Value::Null).await;
    assert_eq!(never.status, StatusCode::FORBIDDEN);
    assert_eq!(
        versions(&document_by_email(&db, "v1@test.fr").await),
        ["v1", "v2"]
    );
    db.drop().await.unwrap();
}

static ENVIRONMENT: Mutex<()> = Mutex::new(());

struct Variables {
    previous: Vec<(&'static str, Option<String>)>,
    _lock: MutexGuard<'static, ()>,
}

impl Variables {
    fn with(terms: Option<&str>) -> Self {
        let lock = ENVIRONMENT
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let previous = [
            ("JWT_SECRET", Some(JWT_SECRET)),
            ("MONGO_URI", Some("mongodb://localhost:27017/qvl_us438")),
            ("ADMIN_EMAIL", None),
            ("ADMIN_PASSWORD", None),
            ("INTERNAL_API_SECRET", None),
            ("PORT", None),
            ("US438__TERMS__VERSION", terms),
        ]
        .into_iter()
        .map(|(name, value)| {
            let previous = std::env::var(name).ok();
            set_variable(name, value);
            (name, previous)
        })
        .collect();
        Self {
            previous,
            _lock: lock,
        }
    }
}

impl Drop for Variables {
    fn drop(&mut self) {
        for (name, previous) in self.previous.iter().rev() {
            set_variable(name, previous.as_deref());
        }
    }
}

fn set_variable(name: &str, value: Option<&str>) {
    match value {
        Some(value) => unsafe { std::env::set_var(name, value) },
        None => unsafe { std::env::remove_var(name) },
    }
}

fn load(terms_section: &str, variable: Option<&str>) -> Result<Option<String>, ConfigError> {
    let _variables = Variables::with(variable);
    let path = std::env::temp_dir().join(format!("qvl_us438_{}.toml", ObjectId::new()));
    std::fs::write(&path, format!("{}{terms_section}", minimal_config())).unwrap();
    let loaded = load_config(path.to_str().unwrap());
    let _ = std::fs::remove_file(&path);
    loaded.map(|settings| settings.config.terms.map(|terms| terms.version))
}

fn section(version: &str) -> String {
    format!("\n[terms]\nversion = \"{version}\"\n")
}

fn refused_field(result: Result<Option<String>, ConfigError>) -> Option<String> {
    match result {
        Err(ConfigError::InvalidValue(field, ..)) => Some(field.to_string()),
        _ => None,
    }
}

#[test]
fn sans_section_la_configuration_se_charge_sans_version() {
    assert_eq!(load("", None).unwrap(), None);
}

#[test]
fn les_versions_valides_sont_lues_telles_quelles() {
    for version in [
        "v2",
        "2026-12-23",
        "CGU été 2026",
        &"a".repeat(64),
        &"é".repeat(64),
    ] {
        assert_eq!(
            load(&section(version), None).unwrap().as_deref(),
            Some(version),
            "{version}"
        );
    }
}

#[test]
fn les_versions_invalides_refusent_le_demarrage_sur_terms_version() {
    for version in [
        "",
        " ",
        " v2",
        "v2 ",
        "\\tv2",
        "v2\\n",
        "v\\u00072",
        "v\\n2",
        &"a".repeat(65),
    ] {
        assert_eq!(
            refused_field(load(&section(version), None)).as_deref(),
            Some("terms.version"),
            "{version:?}"
        );
    }
}

#[test]
fn une_section_terms_sans_version_est_refusee() {
    assert!(load("\n[terms]\n", None).is_err());
}

#[test]
fn la_variable_d_environnement_surcharge_la_version() {
    assert_eq!(
        load(&section("v2"), Some("v3")).unwrap().as_deref(),
        Some("v3")
    );
    assert_eq!(load("", Some("v3")).unwrap().as_deref(), Some("v3"));
}

#[test]
fn une_version_numerique_sans_guillemets_dans_la_variable_empeche_le_demarrage() {
    let started: Vec<&str> = ["2", "2026", "007", "1.0", "true"]
        .into_iter()
        .filter(|value| load(&section("v2"), Some(value)).is_ok())
        .collect();

    assert!(started.is_empty(), "{started:#?}");
}

#[test]
fn une_version_numerique_entre_guillemets_dans_la_variable_est_lue_sans_les_guillemets() {
    assert_eq!(
        load(&section("v2"), Some("\"2\"")).unwrap().as_deref(),
        Some("2")
    );
}
