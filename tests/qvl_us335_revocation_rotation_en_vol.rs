mod common;
mod qvl_us111_support;
mod qvl_us300_support;
mod qvl_us301_support;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::*;
use mongodb::bson::oid::ObjectId;
use mongodb::bson::{DateTime, Document, doc};
use qvl_us300_support::*;
use qvl_us301_support::*;
use serde_json::json;

const ALICE: &str = "alice@us335.fr";
const REVOKED_FAMILIES: &str = "revoked_families";
const FAILING_SOURCE: &str = "us335_source_en_panne";
const MARKER_TTL_SECS: i64 = 180 * 24 * 3600;
const CONCURRENT_ROUNDS: usize = 5;

async fn family_of(fixture: &Fixture, refresh_token: &str) -> ObjectId {
    fixture
        .refresh_document(refresh_token)
        .await
        .get_object_id("family_id")
        .unwrap()
}

async fn active_in_family(fixture: &Fixture, family_id: ObjectId) -> usize {
    fixture
        .refresh_tokens()
        .await
        .iter()
        .filter(|token| token.get_object_id("family_id").ok() == Some(family_id))
        .filter(|token| !token.get_bool("revoked").unwrap_or(false))
        .count()
}

async fn mark_family_revoked(fixture: &Fixture, family_id: ObjectId) {
    fixture
        .db
        .collection::<Document>(REVOKED_FAMILIES)
        .insert_one(doc! { "family_id": family_id, "revoked_at": DateTime::now() })
        .await
        .unwrap();
}

async fn mark_sessions_revoked_now(fixture: &Fixture, user_id: ObjectId) {
    fixture
        .set_user_fields(user_id, doc! { "sessions_revoked_at": DateTime::now() })
        .await;
}

async fn make_marker_reads_fail(fixture: &Fixture) {
    fixture
        .db
        .collection::<Document>(FAILING_SOURCE)
        .insert_one(doc! { "panne": true })
        .await
        .unwrap();
    fixture
        .db
        .run_command(doc! {
            "create": REVOKED_FAMILIES,
            "viewOn": FAILING_SOURCE,
            "pipeline": [ { "$match": { "$expr": { "$divide": [1, 0] } } } ],
        })
        .await
        .unwrap();
}

async fn web_logout(fixture: &Fixture, refresh_token: &str) -> Reply {
    fixture
        .send(
            Request::post("/v1/logout")
                .header(header::COOKIE, format!("{REFRESH_COOKIE}={refresh_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
}

fn issued_web_refresh(reply: &Reply) -> Option<String> {
    reply.cookie(REFRESH_COOKIE)
}

fn issued_native_refresh(reply: &Reply) -> Option<String> {
    reply.json()["refresh_token"].as_str().map(str::to_string)
}

fn assert_no_web_session_issued(reply: &Reply, case: &str) {
    assert_eq!(
        reply.status,
        StatusCode::UNAUTHORIZED,
        "{case} : {}",
        reply.text()
    );
    assert!(
        issued_web_refresh(reply).is_none(),
        "{case} : {:?}",
        reply.set_cookies()
    );
    assert!(
        reply.cookie(ACCESS_COOKIE).is_none(),
        "{case} : {:?}",
        reply.set_cookies()
    );
}

fn assert_at_most_one_success(first: &Reply, second: &Reply, case: &str) {
    let successes = [first.status, second.status]
        .iter()
        .filter(|status| **status == StatusCode::OK)
        .count();
    assert!(
        successes <= 1,
        "{case} : {} / {}",
        first.status,
        second.status
    );
    for reply in [first, second] {
        assert!(
            reply.status == StatusCode::OK || reply.status.is_client_error(),
            "{case} : statut inattendu {} ({})",
            reply.status,
            reply.text()
        );
    }
}

#[tokio::test]
async fn une_famille_native_revoquee_pendant_la_rotation_ne_laisse_aucun_jeton_vivant() {
    let fixture = Fixture::with_oauth().await;
    let (_, _, tokens) = fixture.native_user(ALICE).await;
    let family_id = family_of(&fixture, &tokens.refresh).await;
    mark_family_revoked(&fixture, family_id).await;

    let reply = fixture
        .refresh_native(&tokens.refresh, tokens.secret())
        .await;

    assert_invalid_grant(&reply, "famille marquée révoquée");
    assert_eq!(active_in_family(&fixture, family_id).await, 0);
    fixture.finish().await;
}

#[tokio::test]
async fn une_famille_web_revoquee_pendant_la_rotation_rend_401_sans_cookie_ni_jeton_vivant() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let family_id = family_of(&fixture, &session.refresh).await;
    mark_family_revoked(&fixture, family_id).await;

    let reply = fixture.web_refresh(&session.refresh).await;

    assert_no_web_session_issued(&reply, "famille web marquée révoquée");
    assert_eq!(active_in_family(&fixture, family_id).await, 0);
    fixture.finish().await;
}

#[tokio::test]
async fn une_revocation_globale_pendant_la_rotation_native_ne_laisse_aucun_jeton_vivant() {
    let fixture = Fixture::with_oauth().await;
    let (id, _, tokens) = fixture.native_user(ALICE).await;
    mark_sessions_revoked_now(&fixture, id).await;

    let reply = fixture
        .refresh_native(&tokens.refresh, tokens.secret())
        .await;

    assert_invalid_grant(&reply, "révocation globale");
    assert_eq!(fixture.live_native_tokens_of(id).await, 0);
    fixture.finish().await;
}

#[tokio::test]
async fn une_revocation_globale_pendant_la_rotation_web_rend_401_sans_cookie_ni_jeton_vivant() {
    let fixture = Fixture::with_oauth().await;
    let (id, session) = fixture.signed_in(ALICE).await;
    mark_sessions_revoked_now(&fixture, id).await;

    let reply = fixture.web_refresh(&session.refresh).await;

    assert_no_web_session_issued(&reply, "révocation globale web");
    assert_eq!(fixture.live_refresh_tokens_of(id).await, 0);
    fixture.finish().await;
}

#[tokio::test]
async fn une_connexion_faite_apres_une_revocation_globale_fonctionne_et_se_rafraichit() {
    let fixture = Fixture::with_oauth().await;
    let (_, session, _) = fixture.native_user(ALICE).await;
    let change = fixture
        .bearer(
            Method::PUT,
            "/password",
            &session.access,
            Some(
                &json!({ "current_password": PASSWORD, "new_password": NEW_PASSWORD }).to_string(),
            ),
        )
        .await;
    assert!(change.status.is_success(), "{}", change.text());

    let login = fixture
        .post_body(
            "/login",
            Some(JSON_CONTENT_TYPE),
            &json!({ "email": ALICE, "password": NEW_PASSWORD }).to_string(),
            &[],
        )
        .await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.text());
    let web = Session {
        access: login.json()["access_token"].as_str().unwrap().to_string(),
        refresh: login.cookie(REFRESH_COOKIE).unwrap(),
    };
    let native = fixture.native_login(&web, None).await;
    let first_web = fixture.web_refresh(&web.refresh).await;
    let second_web = fixture
        .web_refresh(&issued_web_refresh(&first_web).unwrap_or_default())
        .await;
    let first_native = fixture.rotated(&native).await;
    let second_native = fixture
        .refresh_native(&first_native.refresh, native.secret())
        .await;

    assert_eq!(first_web.status, StatusCode::OK, "{}", first_web.text());
    assert_eq!(second_web.status, StatusCode::OK, "{}", second_web.text());
    assert_issued(&second_native, "second rafraîchissement natif");
    fixture.finish().await;
}

#[tokio::test]
async fn deux_rafraichissements_natifs_concurrents_ne_laissent_aucun_jeton_vivant() {
    let fixture = Fixture::with_oauth().await;
    for round in 0..CONCURRENT_ROUNDS {
        let (_, _, tokens) = fixture.native_user(&format!("natif{round}@us335.fr")).await;
        let family_id = family_of(&fixture, &tokens.refresh).await;

        let (first, second) = tokio::join!(
            fixture.refresh_native(&tokens.refresh, tokens.secret()),
            fixture.refresh_native(&tokens.refresh, tokens.secret())
        );

        assert_at_most_one_success(&first, &second, &format!("tour {round}"));
        for issued in [&first, &second]
            .into_iter()
            .filter_map(issued_native_refresh)
        {
            assert_invalid_grant(
                &fixture.refresh_native(&issued, tokens.secret()).await,
                &format!("tour {round} : jeton rendu ensuite refusé"),
            );
        }
        assert_eq!(
            active_in_family(&fixture, family_id).await,
            0,
            "tour {round}"
        );
    }
    fixture.finish().await;
}

#[tokio::test]
async fn deux_rafraichissements_web_concurrents_ne_laissent_aucun_jeton_vivant() {
    let fixture = Fixture::with_oauth().await;
    for round in 0..CONCURRENT_ROUNDS {
        let (_, session) = fixture.signed_in(&format!("web{round}@us335.fr")).await;
        let family_id = family_of(&fixture, &session.refresh).await;

        let (first, second) = tokio::join!(
            fixture.web_refresh(&session.refresh),
            fixture.web_refresh(&session.refresh)
        );

        assert_at_most_one_success(&first, &second, &format!("tour {round}"));
        for issued in [&first, &second].into_iter().filter_map(issued_web_refresh) {
            assert_no_web_session_issued(
                &fixture.web_refresh(&issued).await,
                &format!("tour {round} : cookie rendu ensuite refusé"),
            );
        }
        assert_eq!(
            active_in_family(&fixture, family_id).await,
            0,
            "tour {round}"
        );
    }
    fixture.finish().await;
}

#[tokio::test]
async fn une_deconnexion_concurrente_d_un_rafraichissement_web_ne_laisse_aucune_session() {
    let fixture = Fixture::with_oauth().await;
    for round in 0..CONCURRENT_ROUNDS {
        let (_, session) = fixture.signed_in(&format!("logout{round}@us335.fr")).await;
        let family_id = family_of(&fixture, &session.refresh).await;

        let (refresh, logout) = tokio::join!(
            fixture.web_refresh(&session.refresh),
            web_logout(&fixture, &session.refresh)
        );

        assert_eq!(
            logout.status,
            StatusCode::OK,
            "tour {round} : {}",
            logout.text()
        );
        assert!(
            refresh.status == StatusCode::OK || refresh.status == StatusCode::UNAUTHORIZED,
            "tour {round} : {}",
            refresh.text()
        );
        if refresh.status == StatusCode::UNAUTHORIZED {
            assert_no_web_session_issued(&refresh, &format!("tour {round}"));
        }
        if let Some(issued) = issued_web_refresh(&refresh) {
            assert_no_web_session_issued(
                &fixture.web_refresh(&issued).await,
                &format!("tour {round} : cookie rendu ensuite refusé"),
            );
        }
        assert_eq!(
            active_in_family(&fixture, family_id).await,
            0,
            "tour {round}"
        );
    }
    fixture.finish().await;
}

#[tokio::test]
async fn une_lecture_de_marqueur_en_echec_rend_500_sans_jeton_natif() {
    let fixture = Fixture::with_oauth().await;
    let (_, _, tokens) = fixture.native_user(ALICE).await;
    make_marker_reads_fail(&fixture).await;

    let reply = fixture
        .refresh_native(&tokens.refresh, tokens.secret())
        .await;

    assert_eq!(
        reply.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        reply.text()
    );
    assert!(issued_native_refresh(&reply).is_none(), "{}", reply.text());
    assert!(reply.json()["access_token"].is_null(), "{}", reply.text());
    assert_token_headers(&reply, "500 natif");
    fixture.finish().await;
}

#[tokio::test]
async fn une_lecture_de_marqueur_en_echec_rend_500_sans_cookie_web() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    make_marker_reads_fail(&fixture).await;

    let reply = fixture.web_refresh(&session.refresh).await;

    assert_eq!(
        reply.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        reply.text()
    );
    assert!(
        issued_web_refresh(&reply).is_none(),
        "{:?}",
        reply.set_cookies()
    );
    assert!(
        reply.cookie(ACCESS_COOKIE).is_none(),
        "{:?}",
        reply.set_cookies()
    );
    assert!(reply.json()["access_token"].is_null(), "{}", reply.text());
    fixture.finish().await;
}

async fn family_marker(fixture: &Fixture, family_id: ObjectId) -> Option<Document> {
    fixture
        .db
        .collection::<Document>(REVOKED_FAMILIES)
        .find_one(doc! { "family_id": family_id })
        .await
        .unwrap()
}

async fn assert_family_marked_since(
    fixture: &Fixture,
    family_id: ObjectId,
    since: DateTime,
    case: &str,
) {
    let marker = family_marker(fixture, family_id)
        .await
        .unwrap_or_else(|| panic!("{case} : aucun marqueur pour la famille {family_id}"));
    let revoked_at = marker
        .get_datetime("revoked_at")
        .unwrap_or_else(|_| panic!("{case} : revoked_at absent ou non daté : {marker:?}"));
    assert!(
        *revoked_at >= since,
        "{case} : revoked_at {revoked_at} antérieur à {since}"
    );
}

async fn assert_sessions_marked_since(
    fixture: &Fixture,
    id: ObjectId,
    since: DateTime,
    case: &str,
) {
    let user = fixture
        .user_document(id)
        .await
        .expect("utilisateur présent");
    let revoked_at = user
        .get_datetime("sessions_revoked_at")
        .unwrap_or_else(|_| panic!("{case} : sessions_revoked_at absent : {user:?}"));
    assert!(
        *revoked_at >= since,
        "{case} : sessions_revoked_at {revoked_at} antérieur aux jetons émis à {since}"
    );
}

async fn admin_call(fixture: &Fixture, method: Method, path: String, body: serde_json::Value) {
    let admin = fixture.admin_token(ADMIN).await;
    let reply = fixture
        .bearer(method, &path, &admin, Some(&body.to_string()))
        .await;
    assert!(reply.status.is_success(), "{path} : {}", reply.text());
}

fn assert_no_native_tokens_in(reply: &Reply, case: &str) {
    let body = reply.json();
    assert!(body["access_token"].is_null(), "{case} : {}", reply.text());
    assert!(body["refresh_token"].is_null(), "{case} : {}", reply.text());
    assert!(body["device_secret"].is_null(), "{case} : {}", reply.text());
}

const ADMIN: &str = "admin@us335.fr";

#[tokio::test]
async fn la_deconnexion_web_ecrit_le_marqueur_de_sa_famille() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let family_id = family_of(&fixture, &session.refresh).await;
    let since = DateTime::now();

    let reply = web_logout(&fixture, &session.refresh).await;

    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    assert_family_marked_since(&fixture, family_id, since, "déconnexion web").await;
    fixture.finish().await;
}

#[tokio::test]
async fn la_revocation_native_ecrit_le_marqueur_de_sa_famille() {
    let fixture = Fixture::with_oauth().await;
    let (_, _, tokens) = fixture.native_user(ALICE).await;
    let family_id = family_of(&fixture, &tokens.refresh).await;
    let since = DateTime::now();

    let reply = fixture
        .revoke(&revoke_body(ANDROID_CLIENT, &tokens.refresh))
        .await;

    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    assert_family_marked_since(&fixture, family_id, since, "révocation native").await;
    fixture.finish().await;
}

#[tokio::test]
async fn une_reutilisation_native_detectee_ecrit_le_marqueur_de_sa_famille() {
    let fixture = Fixture::with_oauth().await;
    let (_, _, tokens) = fixture.native_user(ALICE).await;
    let family_id = family_of(&fixture, &tokens.refresh).await;
    fixture.rotated(&tokens).await;
    let since = DateTime::now();

    let reply = fixture
        .refresh_native(&tokens.refresh, tokens.secret())
        .await;

    assert_invalid_grant(&reply, "réutilisation native");
    assert_family_marked_since(&fixture, family_id, since, "réutilisation native").await;
    fixture.finish().await;
}

#[tokio::test]
async fn une_reutilisation_web_detectee_ecrit_le_marqueur_de_sa_famille() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let family_id = family_of(&fixture, &session.refresh).await;
    let rotation = fixture.web_refresh(&session.refresh).await;
    assert_eq!(rotation.status, StatusCode::OK, "{}", rotation.text());
    let since = DateTime::now();

    let reply = fixture.web_refresh(&session.refresh).await;

    assert_no_web_session_issued(&reply, "réutilisation web");
    assert_family_marked_since(&fixture, family_id, since, "réutilisation web").await;
    fixture.finish().await;
}

#[tokio::test]
async fn un_rafraichissement_d_un_compte_desactive_ecrit_le_marqueur_de_sa_famille() {
    let fixture = Fixture::with_oauth().await;
    let (id, _, tokens) = fixture.native_user(ALICE).await;
    let family_id = family_of(&fixture, &tokens.refresh).await;
    fixture
        .set_user_fields(id, doc! { "status": "disabled" })
        .await;
    let since = DateTime::now();

    let reply = fixture
        .refresh_native(&tokens.refresh, tokens.secret())
        .await;

    assert_invalid_grant(&reply, "compte désactivé");
    assert_family_marked_since(&fixture, family_id, since, "compte désactivé").await;
    fixture.finish().await;
}

#[tokio::test]
async fn changer_son_mot_de_passe_date_la_revocation_globale_apres_les_jetons() {
    let fixture = Fixture::with_oauth().await;
    let (id, session, _) = fixture.native_user(ALICE).await;
    let since = DateTime::now();

    let reply = fixture
        .bearer(
            Method::PUT,
            "/password",
            &session.access,
            Some(
                &json!({ "current_password": PASSWORD, "new_password": NEW_PASSWORD }).to_string(),
            ),
        )
        .await;

    assert!(reply.status.is_success(), "{}", reply.text());
    assert_sessions_marked_since(&fixture, id, since, "changement de mot de passe").await;
    fixture.finish().await;
}

#[tokio::test]
async fn reinitialiser_son_mot_de_passe_par_lien_date_la_revocation_globale_apres_les_jetons() {
    let (fixture, outbox) = fixture_with_mail().await;
    let (id, _, _) = fixture.native_user(ALICE).await;
    let token = reset_token_by_mail(&fixture, &outbox, ALICE).await;
    let since = DateTime::now();

    let reply = fixture
        .post_body(
            "/password/reset",
            Some(JSON_CONTENT_TYPE),
            &json!({ "token": token, "new_password": NEW_PASSWORD }).to_string(),
            &[],
        )
        .await;

    assert!(reply.status.is_success(), "{}", reply.text());
    assert_sessions_marked_since(&fixture, id, since, "réinitialisation par lien").await;
    fixture.finish().await;
}

#[tokio::test]
async fn la_reinitialisation_par_un_administrateur_date_la_revocation_globale_apres_les_jetons() {
    let fixture = Fixture::with_oauth().await;
    let (id, _, _) = fixture.native_user(ALICE).await;
    let since = DateTime::now();

    admin_call(
        &fixture,
        Method::PUT,
        format!("/users/{}/password", id.to_hex()),
        json!({ "password": NEW_PASSWORD }),
    )
    .await;

    assert_sessions_marked_since(&fixture, id, since, "réinitialisation administrateur").await;
    fixture.finish().await;
}

#[tokio::test]
async fn la_desactivation_du_compte_date_la_revocation_globale_apres_les_jetons() {
    let fixture = Fixture::with_oauth().await;
    let (id, _, _) = fixture.native_user(ALICE).await;
    let since = DateTime::now();

    admin_call(
        &fixture,
        Method::PUT,
        format!("/users/{}/status", id.to_hex()),
        json!({ "status": "disabled" }),
    )
    .await;

    assert_sessions_marked_since(&fixture, id, since, "désactivation").await;
    fixture.finish().await;
}

#[tokio::test]
async fn un_echange_de_code_pendant_une_revocation_globale_n_emet_rien_et_retire_l_appareil_cree() {
    let fixture = Fixture::with_oauth().await;
    let (id, session) = fixture.signed_in(ALICE).await;
    let code = fixture.authorized_code(&session).await;
    let devices_before = fixture.device_labels(id).await;
    mark_sessions_revoked_now(&fixture, id).await;

    let reply = fixture.exchange(&code, None).await;

    assert_invalid_grant(&reply, "échange pendant une révocation globale");
    assert_token_headers(&reply, "échange pendant une révocation globale");
    assert_eq!(fixture.live_native_tokens_of(id).await, 0);
    assert_eq!(fixture.device_labels(id).await, devices_before);
    fixture.finish().await;
}

#[tokio::test]
async fn un_echange_pendant_une_revocation_globale_garde_l_appareil_connu_de_la_liste_blanche() {
    let fixture = Fixture::with_oauth().await;
    let (id, secrets) = fixture.whitelist_user(ALICE, &["Téléphone"]).await;
    let session = fixture.login_with_device(ALICE, &secrets[0]).await;
    let code = fixture.authorized_code(&session).await;
    let devices_before = fixture.device_labels(id).await;
    mark_sessions_revoked_now(&fixture, id).await;

    let reply = fixture.exchange(&code, Some(&secrets[0])).await;

    assert_invalid_grant(
        &reply,
        "échange liste blanche pendant une révocation globale",
    );
    assert_eq!(fixture.live_native_tokens_of(id).await, 0);
    assert_eq!(fixture.device_labels(id).await, devices_before);
    fixture.finish().await;
}

#[tokio::test]
async fn une_autorisation_creee_apres_une_revocation_globale_s_echange_et_se_rafraichit() {
    let fixture = Fixture::with_oauth().await;
    let (id, session) = fixture.signed_in(ALICE).await;
    fixture
        .set_user_fields(id, doc! { "sessions_revoked_at": past_date(3600) })
        .await;
    let devices_before = fixture.device_count(id).await;
    let code = fixture.authorized_code(&session).await;

    let tokens = assert_issued(
        &fixture.exchange(&code, None).await,
        "autorisation postérieure à la révocation",
    );
    let rotated = fixture.rotated(&tokens).await;

    assert_eq!(fixture.device_count(id).await, devices_before + 1);
    assert_issued(
        &fixture
            .refresh_native(&rotated.refresh, tokens.secret())
            .await,
        "second rafraîchissement",
    );
    fixture.finish().await;
}

#[tokio::test]
async fn une_lecture_de_marqueur_en_echec_pendant_un_echange_rend_500_et_retire_l_appareil_cree() {
    let fixture = Fixture::with_oauth().await;
    let (id, session) = fixture.signed_in(ALICE).await;
    let code = fixture.authorized_code(&session).await;
    let devices_before = fixture.device_labels(id).await;
    make_marker_reads_fail(&fixture).await;

    let reply = fixture.exchange(&code, None).await;

    assert_eq!(
        reply.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        reply.text()
    );
    assert_no_native_tokens_in(&reply, "500 à l'échange");
    assert_token_headers(&reply, "500 à l'échange");
    assert_eq!(fixture.device_labels(id).await, devices_before);
    fixture.finish().await;
}

#[tokio::test]
async fn une_date_de_revocation_globale_illisible_apres_consommation_rend_500_sans_jeton_natif() {
    let fixture = Fixture::with_oauth().await;
    let (id, _, tokens) = fixture.native_user(ALICE).await;
    fixture
        .set_user_fields(id, doc! { "sessions_revoked_at": "illisible" })
        .await;

    let reply = fixture
        .refresh_native(&tokens.refresh, tokens.secret())
        .await;

    assert_eq!(
        reply.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        reply.text()
    );
    assert_no_native_tokens_in(&reply, "date illisible");
    assert_token_headers(&reply, "date illisible");
    assert_eq!(
        fixture
            .refresh_document(&tokens.refresh)
            .await
            .get_bool("revoked"),
        Ok(true),
        "le jeton présenté est consommé avant la relecture"
    );
    fixture.finish().await;
}

#[tokio::test]
async fn une_date_de_revocation_globale_illisible_apres_consommation_rend_500_sans_cookie_web() {
    let fixture = Fixture::with_oauth().await;
    let (id, session) = fixture.signed_in(ALICE).await;
    fixture
        .set_user_fields(id, doc! { "sessions_revoked_at": "illisible" })
        .await;

    let reply = fixture.web_refresh(&session.refresh).await;

    assert_eq!(
        reply.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        reply.text()
    );
    assert!(
        issued_web_refresh(&reply).is_none(),
        "{:?}",
        reply.set_cookies()
    );
    assert!(
        reply.cookie(ACCESS_COOKIE).is_none(),
        "{:?}",
        reply.set_cookies()
    );
    assert!(reply.json()["access_token"].is_null(), "{}", reply.text());
    assert_eq!(
        fixture
            .refresh_document(&session.refresh)
            .await
            .get_bool("revoked"),
        Ok(true),
        "le cookie présenté est consommé avant la relecture"
    );
    fixture.finish().await;
}

#[tokio::test]
async fn au_demarrage_les_index_de_revoked_families_sont_crees() {
    let service = RunningService::start(BASE_TOML).await;

    let mut cursor = service
        .database
        .collection::<Document>(REVOKED_FAMILIES)
        .list_indexes()
        .await
        .unwrap();
    let mut indexes = Vec::new();
    while cursor.advance().await.unwrap() {
        indexes.push(cursor.deserialize_current().unwrap());
    }

    service.stop().await;
    let on = |field: &str| {
        indexes
            .iter()
            .find(|index| index.keys.len() == 1 && index.keys.contains_key(field))
            .unwrap_or_else(|| panic!("index sur {field} absent : {indexes:?}"))
            .options
            .clone()
            .unwrap_or_default()
    };
    assert_eq!(on("family_id").unique, Some(true), "{indexes:?}");
    assert_eq!(
        on("revoked_at")
            .expire_after
            .map(|ttl| ttl.as_secs() as i64),
        Some(MARKER_TTL_SECS),
        "{indexes:?}"
    );
}
