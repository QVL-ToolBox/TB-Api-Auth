mod common;
mod qvl_us111_support;
mod qvl_us300_support;
mod qvl_us301_support;

use auth::testing::{PORTAL_HEADER, generate_secure_token};
use axum::http::{Method, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use common::*;
use mongodb::bson::{Bson, doc};
use qvl_us300_support::*;
use qvl_us301_support::*;
use serde_json::{Value, json};

const ALICE: &str = "alice@us301.fr";
const BOB: &str = "bob@us301.fr";
const ADMIN: &str = "admin@us301.fr";
const NATIVE_FIELDS: [&str; 3] = ["client_id", "device_id", "family_expires_at"];
const DAY_MILLIS: i64 = 24 * 3600 * 1000;
const UNKNOWN_DEVICE_ID: &str = "0000000000000000";

async fn me(fixture: &Fixture, access: &str) -> Reply {
    fixture.bearer(Method::GET, "/v1/me", access, None).await
}

async fn delete_my_device(fixture: &Fixture, access: &str, device_id: &str) -> Reply {
    fixture
        .bearer(
            Method::DELETE,
            &format!("/v1/me/devices/{device_id}"),
            access,
            None,
        )
        .await
}

fn device_ids(reply: &Reply) -> Vec<String> {
    reply.json()["devices"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|device| device["id"].as_str().map(str::to_string))
        .collect()
}

fn millis(document: &mongodb::bson::Document, field: &str) -> i64 {
    document
        .get_datetime(field)
        .unwrap_or_else(|_| panic!("{field} absent ou non daté : {document:?}"))
        .timestamp_millis()
}

fn now_millis() -> i64 {
    mongodb::bson::DateTime::now().timestamp_millis()
}

fn assert_close(actual: i64, expected: i64, case: &str) {
    assert!(
        (actual - expected).abs() < 120_000,
        "{case} : {actual} attendu proche de {expected}"
    );
}

async fn assert_refresh_still_usable(fixture: &Fixture, tokens: &NativeTokens, case: &str) {
    let reply = fixture
        .refresh_native(&tokens.refresh, tokens.secret())
        .await;
    assert_issued(&reply, &format!("{case} : jeton intact"));
}

#[tokio::test]
async fn le_parcours_natif_complet_fonctionne_sans_aucun_cookie() {
    let fixture = Fixture::with_oauth().await;
    let id = qvl_us111_support::seed_active_user_with_roles(
        &fixture.state,
        &fixture.db,
        ALICE,
        &["admin"],
    )
    .await;
    let session = fixture.login(ALICE).await;
    let code = fixture.authorized_code(&session).await;

    let exchanged = fixture.exchange(&code, None).await;
    let tokens = assert_issued(&exchanged, "échange");
    assert!(is_hex(tokens.secret(), 64), "{}", exchanged.text());

    let profile = me(&fixture, &tokens.access).await;
    assert_eq!(profile.status, StatusCode::OK, "{}", profile.text());
    assert_eq!(profile.json()["user_id"], id.to_hex());
    let validated = fixture
        .get_with(
            "/v1/validate",
            None,
            &[
                ("authorization", tokens.bearer().as_str()),
                (PORTAL_HEADER, "portail_home"),
            ],
        )
        .await;
    assert_eq!(validated.status, StatusCode::OK, "{}", validated.text());

    let refreshed = fixture
        .refresh_native(&tokens.refresh, tokens.secret())
        .await;
    let rotated = assert_issued(&refreshed, "rafraîchissement");
    assert!(
        !refreshed
            .json()
            .as_object()
            .unwrap()
            .contains_key("device_secret"),
        "{}",
        refreshed.text()
    );
    assert_eq!(rotated.device_id, tokens.device_id);
    assert_ne!(rotated.refresh, tokens.refresh);
    assert_eq!(me(&fixture, &rotated.access).await.status, StatusCode::OK);

    let revoked = fixture
        .revoke(&revoke_body(ANDROID_CLIENT, &rotated.refresh))
        .await;
    assert_eq!(revoked.status, StatusCode::OK);
    assert_eq!(revoked.text(), REVOKED_BODY);
    assert_token_headers(&revoked, "révocation");

    let after = fixture
        .refresh_native(&rotated.refresh, tokens.secret())
        .await;
    assert_invalid_grant(&after, "rafraîchissement après révocation");
    fixture.finish().await;
}

#[tokio::test]
async fn le_vecteur_pkce_de_la_rfc_7636_est_accepte_et_un_verificateur_faux_consomme_le_code() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let code = fixture.authorized_code(&session).await;
    let wrong = with_field(
        exchange_body(&code, None),
        "code_verifier",
        json!("A".repeat(43)),
    );

    let refused = fixture.token(&wrong).await;
    let retried = fixture.exchange(&code, None).await;

    assert_invalid_grant(&refused, "vérificateur faux");
    assert_invalid_grant(&retried, "code consommé par l'échec");
    assert!(
        fixture.refresh_tokens().await.len() == 1,
        "aucune famille native créée"
    );
    assert_eq!(
        fixture
            .grant_of_code(&code)
            .await
            .get_str("status")
            .unwrap(),
        "consumed"
    );
    fixture.finish().await;
}

#[tokio::test]
async fn un_verificateur_absent_ou_hors_format_donne_invalid_request_sans_consommer_le_code() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let code = fixture.authorized_code(&session).await;
    let cases = [
        (
            "absent",
            without_field(exchange_body(&code, None), "code_verifier"),
        ),
        (
            "42 caractères",
            with_field(
                exchange_body(&code, None),
                "code_verifier",
                json!(&VERIFIER[..42]),
            ),
        ),
        (
            "129 caractères",
            with_field(
                exchange_body(&code, None),
                "code_verifier",
                json!("a".repeat(129)),
            ),
        ),
        (
            "caractère interdit",
            with_field(
                exchange_body(&code, None),
                "code_verifier",
                json!(format!("{}+", &VERIFIER[..42])),
            ),
        ),
    ];

    for (case, body) in cases {
        assert_invalid_request_body(&fixture.token(&body).await, case);
    }
    assert_issued(
        &fixture.exchange(&code, None).await,
        "code toujours échangeable",
    );
    fixture.finish().await;
}

#[tokio::test]
async fn un_client_ou_une_redirect_uri_differents_de_la_demande_donnent_invalid_grant_et_consomment_le_code()
 {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let cases = [
        ("autre client", "client_id", json!(MULTI_CLIENT)),
        (
            "autre redirect_uri",
            "redirect_uri",
            json!(MULTI_PRIVATE_URI),
        ),
        (
            "redirect_uri voisine",
            "redirect_uri",
            json!(format!("{ANDROID_URI}/")),
        ),
    ];

    for (case, key, value) in cases {
        let code = fixture.authorized_code(&session).await;
        let refused = fixture
            .token(&with_field(exchange_body(&code, None), key, value))
            .await;
        assert_invalid_grant(&refused, case);
        assert_invalid_grant(
            &fixture.exchange(&code, None).await,
            &format!("{case} : code consommé"),
        );
    }
    fixture.finish().await;
}

#[tokio::test]
async fn un_code_inconnu_donne_invalid_grant() {
    let fixture = Fixture::with_oauth().await;

    let reply = fixture.exchange(&generate_secure_token(), None).await;

    assert_invalid_grant(&reply, "code inconnu");
    fixture.finish().await;
}

#[tokio::test]
async fn un_code_expire_encore_present_en_base_donne_invalid_grant_sans_jeton() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let code = fixture.authorized_code(&session).await;
    fixture
        .set_grant_fields_by_code(&code, doc! { "expires_at": past_date(1) })
        .await;
    let tokens_before = fixture.refresh_tokens().await.len();

    let reply = fixture.exchange(&code, None).await;

    assert_invalid_grant(&reply, "code expiré");
    assert_eq!(
        fixture
            .grant_of_code(&code)
            .await
            .get_str("status")
            .unwrap(),
        "confirmed"
    );
    assert_eq!(fixture.refresh_tokens().await.len(), tokens_before);
    fixture.finish().await;
}

#[tokio::test]
async fn le_rejeu_d_un_code_deja_echange_revoque_la_famille_emise() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let code = fixture.authorized_code(&session).await;
    let tokens = assert_issued(&fixture.exchange(&code, None).await, "premier échange");

    let replay = fixture
        .exchange(&code, tokens.device_secret.as_deref())
        .await;

    assert_invalid_grant(&replay, "rejeu");
    assert_eq!(
        fixture.grant_of_code(&code).await.get_bool("replayed"),
        Ok(true)
    );
    assert_invalid_grant(
        &fixture
            .refresh_native(&tokens.refresh, tokens.secret())
            .await,
        "famille du code rejoué",
    );
    fixture.finish().await;
}

#[tokio::test]
async fn deux_echanges_concurrents_du_meme_code_ne_laissent_jamais_deux_sessions_ni_de_jeton_vivant_apres_rejeu()
 {
    let fixture = Fixture::with_oauth().await;
    let (id, session) = fixture.signed_in(ALICE).await;
    let code = fixture.authorized_code(&session).await;

    let (first, second) =
        tokio::join!(fixture.exchange(&code, None), fixture.exchange(&code, None));

    let statuses = [first.status, second.status];
    assert!(
        statuses.contains(&StatusCode::BAD_REQUEST),
        "au moins un refus : {statuses:?}"
    );
    assert!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::OK)
            .count()
            <= 1,
        "au plus un succès : {statuses:?}"
    );
    assert_eq!(fixture.live_native_tokens_of(id).await, 0);
    fixture.finish().await;
}

#[tokio::test]
async fn tous_les_refus_d_autorisation_rendent_le_meme_corps_octet_pour_octet() {
    let fixture = Fixture::with_oauth().await;
    let (id, session) = fixture.signed_in(ALICE).await;
    let mut replies = Vec::new();

    replies.push(fixture.exchange(&generate_secure_token(), None).await);
    let code = fixture.authorized_code(&session).await;
    replies.push(
        fixture
            .token(&with_field(
                exchange_body(&code, None),
                "code_verifier",
                json!("B".repeat(43)),
            ))
            .await,
    );
    replies.push(fixture.exchange(&code, None).await);
    let code = fixture.authorized_code(&session).await;
    replies.push(
        fixture
            .token(&with_field(
                exchange_body(&code, None),
                "client_id",
                json!(MULTI_CLIENT),
            ))
            .await,
    );
    let code = fixture.authorized_code(&session).await;
    replies.push(
        fixture
            .token(&with_field(
                exchange_body(&code, None),
                "redirect_uri",
                json!(MULTI_PRIVATE_URI),
            ))
            .await,
    );
    let tokens = fixture.native_login(&session, None).await;
    replies.push(
        fixture
            .refresh_native(&tokens.refresh, &generate_secure_token())
            .await,
    );
    replies.push(
        fixture
            .refresh_native(&generate_secure_token(), tokens.secret())
            .await,
    );
    fixture
        .revoke(&revoke_body(ANDROID_CLIENT, &tokens.refresh))
        .await;
    replies.push(
        fixture
            .refresh_native(&tokens.refresh, tokens.secret())
            .await,
    );
    let code = fixture.authorized_code(&session).await;
    fixture
        .set_user_fields(id, doc! { "status": "disabled" })
        .await;
    replies.push(fixture.exchange(&code, None).await);

    for (index, reply) in replies.iter().enumerate() {
        assert_invalid_grant(reply, &format!("cause {index}"));
        assert_eq!(reply.body, replies[0].body, "cause {index} : octets");
    }
    fixture.finish().await;
}

#[tokio::test]
async fn un_client_secret_ou_un_en_tete_authorization_donnent_invalid_client_sans_consommer_le_code()
 {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let code = fixture.authorized_code(&session).await;
    let basic = format!(
        "Basic {}",
        BASE64.encode(format!("{ANDROID_CLIENT}:secret"))
    );
    let bearer = format!("Bearer {}", session.access);

    let with_secret = fixture
        .token(&with_field(
            exchange_body(&code, None),
            "client_secret",
            json!("secret"),
        ))
        .await;
    let with_basic = fixture
        .token_with(
            &exchange_body(&code, None),
            &[("authorization", basic.as_str())],
        )
        .await;
    let with_bearer = fixture
        .token_with(
            &exchange_body(&code, None),
            &[("authorization", bearer.as_str())],
        )
        .await;

    assert_invalid_client(&with_secret, "client_secret");
    assert_invalid_client(&with_basic, "Authorization Basic");
    assert_invalid_client(&with_bearer, "Authorization Bearer");
    assert_issued(&fixture.exchange(&code, None).await, "code intact");
    fixture.finish().await;
}

#[tokio::test]
async fn un_client_id_inconnu_a_l_echange_donne_invalid_client() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let code = fixture.authorized_code(&session).await;

    let reply = fixture
        .token(&with_field(
            exchange_body(&code, None),
            "client_id",
            json!("inconnu"),
        ))
        .await;

    assert_invalid_client(&reply, "client inconnu");
    fixture.finish().await;
}

#[tokio::test]
async fn un_content_type_absent_ou_autre_donne_invalid_request_jamais_415() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let code = fixture.authorized_code(&session).await;
    let body = exchange_body(&code, None).to_string();

    for content_type in [
        None,
        Some("text/plain"),
        Some(FORM_CONTENT_TYPE),
        Some("multipart/form-data"),
    ] {
        let reply = fixture
            .post_body(TOKEN_ROUTE, content_type, &body, &[])
            .await;
        assert_invalid_request_body(&reply, &format!("Content-Type {content_type:?}"));
    }
    assert_issued(&fixture.exchange(&code, None).await, "code intact");
    fixture.finish().await;
}

#[tokio::test]
async fn un_corps_json_invalide_inconnu_repete_null_ou_mal_type_donne_invalid_request_jamais_422() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let code = fixture.authorized_code(&session).await;
    let valid = exchange_body(&code, None).to_string();
    let repeated = valid.replacen("{", &format!("{{\"code\":\"{code}\","), 1);
    let bodies = [
        ("JSON tronqué", "{\"grant_type\":".to_string()),
        ("corps vide", String::new()),
        ("tableau", "[]".to_string()),
        (
            "champ inconnu",
            with_field(exchange_body(&code, None), "scope", json!("tout")).to_string(),
        ),
        ("champ répété", repeated),
        (
            "code null",
            with_field(exchange_body(&code, None), "code", Value::Null).to_string(),
        ),
        (
            "device_secret null",
            with_field(exchange_body(&code, None), "device_secret", Value::Null).to_string(),
        ),
        (
            "nombre au lieu d'une chaîne",
            with_field(exchange_body(&code, None), "client_id", json!(42)).to_string(),
        ),
    ];

    for (case, body) in bodies {
        let reply = fixture
            .post_body(TOKEN_ROUTE, Some(JSON_CONTENT_TYPE), &body, &[])
            .await;
        assert_invalid_request_body(&reply, case);
    }
    assert_issued(&fixture.exchange(&code, None).await, "code intact");
    fixture.finish().await;
}

#[tokio::test]
async fn un_grant_type_inconnu_donne_unsupported_grant_type() {
    let fixture = Fixture::with_oauth().await;

    for grant_type in ["password", "client_credentials", "AUTHORIZATION_CODE"] {
        let reply = fixture
            .token(&json!({ "grant_type": grant_type, "client_id": ANDROID_CLIENT }))
            .await;
        assert_oauth_error(
            &reply,
            StatusCode::BAD_REQUEST,
            UNSUPPORTED_GRANT_BODY,
            grant_type,
        );
    }
    fixture.finish().await;
}

#[tokio::test]
async fn des_cookies_web_seuls_sans_code_donnent_invalid_request() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let cookie = session.cookie();

    let reply = fixture
        .token_with(
            &json!({ "grant_type": "authorization_code", "client_id": ANDROID_CLIENT, "redirect_uri": ANDROID_URI, "code_verifier": VERIFIER }),
            &[("cookie", cookie.as_str())],
        )
        .await;

    assert_invalid_request_body(&reply, "cookies sans code");
    fixture.finish().await;
}

#[tokio::test]
async fn un_compte_desactive_en_attente_ou_supprime_avant_l_echange_donne_invalid_grant_sans_appareil()
 {
    let fixture = Fixture::with_oauth().await;
    let cases = [
        ("désactivé", Some(doc! { "status": "disabled" })),
        ("en attente", Some(doc! { "status": "pending_validation" })),
        ("supprimé", None),
    ];

    for (index, (case, fields)) in cases.into_iter().enumerate() {
        let (id, session) = fixture.signed_in(&format!("compte{index}@us301.fr")).await;
        let code = fixture.authorized_code(&session).await;
        match fields {
            Some(fields) => fixture.set_user_fields(id, fields).await,
            None => qvl_us111_support::delete_user_in_db(&fixture.db, id).await,
        }
        let devices_before = fixture.device_count(id).await;

        let reply = fixture.exchange(&code, None).await;

        assert_invalid_grant(&reply, case);
        assert_eq!(fixture.device_count(id).await, devices_before, "{case}");
        assert_eq!(
            fixture.live_native_tokens_of(id).await,
            0,
            "{case} : aucune famille native"
        );
    }
    fixture.finish().await;
}

#[tokio::test]
async fn un_compte_ordinaire_recoit_un_appareil_au_nom_du_client_et_son_secret_une_seule_fois() {
    let fixture = Fixture::with_oauth().await;
    let (id, session) = fixture.signed_in(ALICE).await;
    let devices_before = fixture.device_count(id).await;

    let first = fixture.native_login(&session, None).await;
    let second_reply = fixture
        .exchange(
            &fixture.authorized_code(&session).await,
            first.device_secret.as_deref(),
        )
        .await;

    assert!(is_hex(first.secret(), 64));
    assert_eq!(fixture.device_count(id).await, devices_before + 1);
    assert!(
        fixture
            .device_labels(id)
            .await
            .contains(&ANDROID_NAME.to_string()),
        "{:?}",
        fixture.device_labels(id).await
    );
    let second = assert_issued(&second_reply, "second échange avec le secret");
    assert!(second.device_secret.is_none(), "{}", second_reply.text());
    assert_eq!(second.device_id, first.device_id);
    assert_eq!(fixture.device_count(id).await, devices_before + 1);
    assert!(device_ids(&me(&fixture, &first.access).await).contains(&first.device_id));
    fixture.finish().await;
}

#[tokio::test]
async fn un_compte_en_liste_blanche_sans_secret_connu_recoit_403_sans_appareil_et_le_code_est_consomme()
 {
    let fixture = Fixture::with_oauth().await;
    let (id, secrets) = fixture.whitelist_user(ALICE, &["Pixel"]).await;
    let (_, other_secrets) = fixture.whitelist_user(BOB, &["Autre"]).await;
    let session = fixture.login_with_device(ALICE, &secrets[0]).await;

    for (case, device_secret) in [
        ("sans secret", None),
        ("secret inconnu", Some(generate_secure_token())),
        ("secret d'un autre compte", Some(other_secrets[0].clone())),
    ] {
        let code = fixture.authorized_code(&session).await;
        let reply = fixture.exchange(&code, device_secret.as_deref()).await;
        assert_eq!(
            reply.status,
            StatusCode::FORBIDDEN,
            "{case} : {}",
            reply.text()
        );
        assert_eq!(reply.json()["error"], "device_not_allowed", "{case}");
        assert_token_headers(&reply, case);
        assert_eq!(
            fixture.device_count(id).await,
            1,
            "{case} : aucun appareil créé"
        );
        assert_invalid_grant(
            &fixture.exchange(&code, Some(&secrets[0])).await,
            &format!("{case} : code consommé"),
        );
    }
    assert_eq!(
        fixture.live_refresh_tokens_of(id).await,
        1,
        "seule la session web"
    );
    fixture.finish().await;
}

#[tokio::test]
async fn un_compte_en_liste_blanche_avec_le_secret_d_un_appareil_connu_obtient_ses_jetons_sans_nouveau_secret()
 {
    let fixture = Fixture::with_oauth().await;
    let (id, secrets) = fixture.whitelist_user(ALICE, &["Pixel"]).await;
    let session = fixture.login_with_device(ALICE, &secrets[0]).await;
    let known_device = device_ids(&me(&fixture, &session.access).await);

    let reply = fixture
        .exchange(&fixture.authorized_code(&session).await, Some(&secrets[0]))
        .await;

    let tokens = assert_issued(&reply, "liste blanche avec secret");
    assert!(tokens.device_secret.is_none(), "{}", reply.text());
    assert_eq!(vec![tokens.device_id.clone()], known_device);
    assert_eq!(fixture.device_count(id).await, 1);
    let tokens = NativeTokens {
        device_secret: Some(secrets[0].clone()),
        ..tokens
    };
    assert_refresh_still_usable(&fixture, &tokens, "liste blanche").await;
    fixture.finish().await;
}

#[tokio::test]
async fn le_cookie_d_appareil_du_navigateur_n_est_jamais_pris_en_compte() {
    let fixture = Fixture::with_oauth().await;
    let (id, secrets) = fixture.whitelist_user(ALICE, &["Pixel"]).await;
    let session = fixture.login_with_device(ALICE, &secrets[0]).await;
    let browser_cookie = format!("{}; {}", session.cookie(), cookie_appareil(&secrets[0]));
    let page = fixture
        .get(&authorize_uri(&android_params()), Some(&browser_cookie))
        .await;
    assert_eq!(page.status, StatusCode::OK);
    let allowed = fixture
        .post_form(
            AUTHORIZE_ROUTE,
            Some(&browser_cookie),
            &form(&[
                ("request_id", page.request_id().as_str()),
                ("decision", "allow"),
            ]),
            &[],
        )
        .await;
    let code = allowed.redirect_param(ANDROID_URI, "code").unwrap();

    let reply = fixture
        .token_with(
            &exchange_body(&code, None),
            &[("cookie", browser_cookie.as_str())],
        )
        .await;

    assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.text());
    assert_eq!(reply.json()["error"], "device_not_allowed");
    assert_token_headers(&reply, "cookie d'appareil");
    assert_eq!(fixture.device_count(id).await, 1);
    fixture.finish().await;
}

#[tokio::test]
async fn la_rotation_refuse_l_ancien_jeton_et_sa_reutilisation_revoque_la_famille() {
    let fixture = Fixture::with_oauth().await;
    let (_, _, first) = fixture.native_user(ALICE).await;
    let second = fixture.rotated(&first).await;

    let reuse = fixture.refresh_native(&first.refresh, first.secret()).await;
    let latest = fixture
        .refresh_native(&second.refresh, first.secret())
        .await;

    assert_invalid_grant(&reuse, "ancien jeton");
    assert_invalid_grant(&latest, "dernier jeton après réutilisation");
    fixture.finish().await;
}

#[tokio::test]
async fn deux_rafraichissements_concurrents_donnent_au_plus_un_succes_et_revoquent_toute_la_famille()
 {
    let fixture = Fixture::with_oauth().await;
    let (id, _, tokens) = fixture.native_user(ALICE).await;

    let (first, second) = tokio::join!(
        fixture.refresh_native(&tokens.refresh, tokens.secret()),
        fixture.refresh_native(&tokens.refresh, tokens.secret())
    );

    let statuses = [first.status, second.status];
    assert!(
        statuses.contains(&StatusCode::BAD_REQUEST),
        "au moins un refus : {statuses:?}"
    );
    assert!(
        statuses
            .iter()
            .all(|status| *status == StatusCode::OK || *status == StatusCode::BAD_REQUEST),
        "{statuses:?}"
    );
    for reply in [&first, &second] {
        if reply.status == StatusCode::BAD_REQUEST {
            assert_invalid_grant(reply, "perdant");
        }
        if let Some(issued) = reply.json()["refresh_token"].as_str() {
            assert_invalid_grant(
                &fixture.refresh_native(issued, tokens.secret()).await,
                "jeton rendu par une des deux requêtes",
            );
        }
    }
    assert_eq!(
        fixture.live_native_tokens_of(id).await,
        0,
        "famille entièrement révoquée"
    );
    fixture.finish().await;
}

#[tokio::test]
async fn un_rafraichissement_avec_un_client_ou_un_appareil_errone_est_refuse_sans_consommer_le_jeton()
 {
    let fixture = Fixture::with_oauth().await;
    let (_, _, tokens) = fixture.native_user(ALICE).await;
    let (_, bob_session) = fixture.signed_in(BOB).await;
    let bob = fixture.native_login(&bob_session, None).await;
    let alice_session = fixture.login(ALICE).await;
    let alice_second_device = fixture.native_login(&alice_session, None).await;
    let body = refresh_body(&tokens.refresh, tokens.secret());
    let cases = [
        (
            "autre client",
            with_field(body.clone(), "client_id", json!(MULTI_CLIENT)),
        ),
        (
            "device_secret absent",
            without_field(body.clone(), "device_secret"),
        ),
        (
            "secret d'un autre utilisateur",
            with_field(body.clone(), "device_secret", json!(bob.secret())),
        ),
        (
            "secret d'un autre appareil du même compte",
            with_field(
                body.clone(),
                "device_secret",
                json!(alice_second_device.secret()),
            ),
        ),
        (
            "secret inconnu",
            with_field(
                body.clone(),
                "device_secret",
                json!(generate_secure_token()),
            ),
        ),
    ];

    for (case, refused) in cases {
        assert_invalid_grant(&fixture.token(&refused).await, case);
    }
    for (case, refused) in [
        ("client_id absent", without_field(body.clone(), "client_id")),
        (
            "client_id inconnu",
            with_field(body.clone(), "client_id", json!("inconnu")),
        ),
    ] {
        let reply = fixture.token(&refused).await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "{case} : {}",
            reply.text()
        );
        assert_token_headers(&reply, case);
    }
    assert_refresh_still_usable(&fixture, &tokens, "après les refus").await;
    fixture.finish().await;
}

#[tokio::test]
async fn le_jeton_tourne_herite_du_client_de_l_appareil_et_de_l_echeance_de_la_famille() {
    let fixture = Fixture::with_oauth().await;
    let (_, _, first) = fixture.native_user(ALICE).await;
    let issued_at = now_millis();
    let original = fixture.refresh_document(&first.refresh).await;

    let second = fixture.rotated(&first).await;
    let rotated = fixture.refresh_document(&second.refresh).await;

    assert_eq!(original.get_str("client_id"), Ok(ANDROID_CLIENT));
    assert_eq!(original.get_str("device_id"), Ok(first.device_id.as_str()));
    assert_close(
        millis(&original, "family_expires_at"),
        issued_at + 90 * DAY_MILLIS,
        "famille 90 j",
    );
    assert_close(
        millis(&original, "expires_at"),
        issued_at + 30 * DAY_MILLIS,
        "inactivité 30 j",
    );
    for field in ["client_id", "device_id", "family_expires_at", "family_id"] {
        assert_eq!(rotated.get(field), original.get(field), "{field} hérité");
    }
    fixture.finish().await;
}

#[tokio::test]
async fn l_expiration_d_un_jeton_natif_ne_depasse_jamais_l_echeance_de_la_famille() {
    let fixture = Fixture::with_oauth().await;
    let (_, _, first) = fixture.native_user(ALICE).await;
    let family_end = mongodb::bson::DateTime::from_millis(now_millis() + 3_600_000);
    fixture
        .set_refresh_fields(&first.refresh, doc! { "family_expires_at": family_end })
        .await;

    let second = fixture.rotated(&first).await;

    let rotated = fixture.refresh_document(&second.refresh).await;
    assert_eq!(
        millis(&rotated, "expires_at"),
        family_end.timestamp_millis()
    );
    assert_eq!(
        millis(&rotated, "family_expires_at"),
        family_end.timestamp_millis()
    );
    fixture.finish().await;
}

const ROTATIONS_NEAR_FAMILY_END: usize = 25;

fn assert_bounded_by_family(
    document: &mongodb::bson::Document,
    family_end: mongodb::bson::DateTime,
    case: &str,
) {
    assert_eq!(
        document.get_datetime("family_expires_at"),
        Ok(&family_end),
        "{case} : échéance de la famille modifiée"
    );
    assert!(
        millis(document, "expires_at") <= family_end.timestamp_millis(),
        "{case} : expires_at {} après l'échéance {}",
        millis(document, "expires_at"),
        family_end.timestamp_millis()
    );
}

#[tokio::test]
async fn l_emission_initiale_n_expire_jamais_apres_l_echeance_de_la_famille() {
    let fixture = fixture_with_lifetimes(30, 30).await;
    let (_, session) = fixture.signed_in(ALICE).await;

    for index in 0..ROTATIONS_NEAR_FAMILY_END {
        let issued_at = now_millis();
        let tokens = fixture.native_login(&session, None).await;
        let document = fixture.refresh_document(&tokens.refresh).await;
        let family_end = *document.get_datetime("family_expires_at").unwrap();
        assert_close(
            family_end.timestamp_millis(),
            issued_at + 30 * DAY_MILLIS,
            &format!("émission {index}"),
        );
        assert_bounded_by_family(&document, family_end, &format!("émission {index}"));
    }
    fixture.finish().await;
}

#[tokio::test]
async fn des_rotations_successives_ne_depassent_ni_ne_deplacent_jamais_l_echeance_de_la_famille() {
    let fixture = fixture_with_lifetimes(30, 30).await;
    let (_, _, mut tokens) = fixture.native_user(ALICE).await;
    let family_end = *fixture
        .refresh_document(&tokens.refresh)
        .await
        .get_datetime("family_expires_at")
        .unwrap();

    for index in 0..ROTATIONS_NEAR_FAMILY_END {
        tokens = fixture.rotated(&tokens).await;
        let document = fixture.refresh_document(&tokens.refresh).await;
        assert_bounded_by_family(&document, family_end, &format!("rotation {index}"));
    }
    fixture.finish().await;
}

#[tokio::test]
async fn des_rotations_avec_une_echeance_proche_restent_bornees_a_la_milliseconde() {
    let fixture = Fixture::with_oauth().await;
    let (_, _, mut tokens) = fixture.native_user(ALICE).await;
    let family_end = mongodb::bson::DateTime::from_millis(now_millis() + 3_600_000 + 1);
    fixture
        .set_refresh_fields(&tokens.refresh, doc! { "family_expires_at": family_end })
        .await;

    for index in 0..ROTATIONS_NEAR_FAMILY_END {
        tokens = fixture.rotated(&tokens).await;
        let document = fixture.refresh_document(&tokens.refresh).await;
        assert_bounded_by_family(&document, family_end, &format!("rotation {index}"));
        assert_eq!(
            millis(&document, "expires_at"),
            family_end.timestamp_millis(),
            "rotation {index} : expiration à l'échéance"
        );
    }
    fixture.finish().await;
}

#[tokio::test]
async fn une_famille_echue_donne_invalid_grant() {
    let fixture = Fixture::with_oauth().await;
    let (_, _, tokens) = fixture.native_user(ALICE).await;
    fixture
        .set_refresh_fields(
            &tokens.refresh,
            doc! { "family_expires_at": past_date(1), "expires_at": past_date(1) },
        )
        .await;

    let reply = fixture
        .refresh_native(&tokens.refresh, tokens.secret())
        .await;

    assert_invalid_grant(&reply, "famille échue");
    fixture.finish().await;
}

#[tokio::test]
async fn une_famille_dont_seule_l_echeance_absolue_est_depassee_est_refusee_sans_consommer_le_jeton()
 {
    let fixture = Fixture::with_oauth().await;
    let (id, _, tokens) = fixture.native_user(ALICE).await;
    fixture
        .set_refresh_fields(&tokens.refresh, doc! { "family_expires_at": past_date(1) })
        .await;
    let documents_before = fixture.refresh_tokens().await;

    let reply = fixture
        .refresh_native(&tokens.refresh, tokens.secret())
        .await;

    assert_invalid_grant(&reply, "échéance absolue dépassée");
    assert_eq!(fixture.refresh_tokens().await, documents_before);
    assert_eq!(fixture.live_native_tokens_of(id).await, 1, "jeton intact");
    fixture.finish().await;
}

#[tokio::test]
async fn un_document_natif_incomplet_est_refuse_sans_emission() {
    let fixture = Fixture::with_oauth().await;
    for (index, field) in ["family_expires_at", "device_id"].into_iter().enumerate() {
        let (_, _, tokens) = fixture
            .native_user(&format!("incomplet{index}@us301.fr"))
            .await;
        fixture
            .db
            .collection::<mongodb::bson::Document>(REFRESH_TOKENS)
            .update_one(
                doc! { "token_hash": auth::testing::hash_secure_token(&tokens.refresh) },
                doc! { "$unset": { field: "" } },
            )
            .await
            .unwrap();
        let documents_before = fixture.refresh_tokens().await.len();

        let reply = fixture
            .refresh_native(&tokens.refresh, tokens.secret())
            .await;

        assert_invalid_grant(&reply, &format!("sans {field}"));
        assert_eq!(
            fixture.refresh_tokens().await.len(),
            documents_before,
            "sans {field}"
        );
    }
    fixture.finish().await;
}

#[tokio::test]
async fn un_jeton_natif_presente_en_cookie_sur_refresh_donne_401_sans_consommation() {
    let fixture = Fixture::with_oauth().await;
    let (_, _, tokens) = fixture.native_user(ALICE).await;

    for route in ["/v1/refresh", "/refresh"] {
        let reply = fixture
            .post_form(
                route,
                Some(&format!("{REFRESH_COOKIE}={}", tokens.refresh)),
                "",
                &[],
            )
            .await;
        assert_eq!(
            reply.status,
            StatusCode::UNAUTHORIZED,
            "{route} : {}",
            reply.text()
        );
        assert_eq!(reply.json()["error"], "unauthorized", "{route}");
    }
    assert_eq!(
        fixture
            .refresh_document(&tokens.refresh)
            .await
            .get_bool("revoked"),
        Ok(false)
    );
    assert_refresh_still_usable(&fixture, &tokens, "après /refresh").await;
    fixture.finish().await;
}

#[tokio::test]
async fn un_jeton_web_presente_au_point_de_jeton_donne_invalid_grant_sans_consommation() {
    let fixture = Fixture::with_oauth().await;
    let (_, session, tokens) = fixture.native_user(ALICE).await;

    let reply = fixture
        .refresh_native(&session.refresh, tokens.secret())
        .await;

    assert_invalid_grant(&reply, "jeton web");
    let web = fixture.web_refresh(&session.refresh).await;
    assert_eq!(web.status, StatusCode::OK, "{}", web.text());
    fixture.finish().await;
}

#[tokio::test]
async fn une_session_native_ne_vaut_pas_session_web_pour_l_autorisation() {
    let fixture = Fixture::with_oauth().await;
    let (_, session, tokens) = fixture.native_user(ALICE).await;
    let request_id = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;
    let native_cookie = session_cookie(&tokens.access, &tokens.refresh);

    let page = fixture
        .get(&authorize_uri(&android_params()), Some(&native_cookie))
        .await;
    let confirmation = fixture
        .post_form(
            AUTHORIZE_ROUTE,
            Some(&native_cookie),
            &form(&[("request_id", request_id.as_str()), ("decision", "allow")]),
            &[],
        )
        .await;

    assert_login_redirect(
        &page,
        &query_string(&android_params()),
        "session native au GET",
    );
    assert_invalid_request(&confirmation, "session native au POST");
    assert_eq!(fixture.grant_status(&request_id).await, "pending");
    fixture.finish().await;
}

#[tokio::test]
async fn les_jetons_web_n_ont_aucun_champ_natif_et_restent_utilisables() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let rotated = fixture.web_refresh(&session.refresh).await;
    assert_eq!(rotated.status, StatusCode::OK);
    let web = Session {
        access: rotated.json()["access_token"].as_str().unwrap().to_string(),
        refresh: rotated.cookie(REFRESH_COOKIE).unwrap(),
    };

    for token in fixture.refresh_tokens().await {
        for field in NATIVE_FIELDS {
            assert!(
                !token.contains_key(field),
                "{field} présent sur un jeton web : {token:?}"
            );
        }
    }
    fixture
        .open_request(&web, ANDROID_CLIENT, ANDROID_URI)
        .await;
    fixture.finish().await;
}

#[tokio::test]
async fn un_ancien_document_de_jeton_sans_champs_natifs_reste_lisible() {
    let fixture = Fixture::with_oauth().await;
    let (id, session) = fixture.signed_in(ALICE).await;
    let legacy = fixture.refresh_document(&session.refresh).await;
    let mut stripped = legacy.clone();
    for field in NATIVE_FIELDS {
        stripped.remove(field);
    }
    fixture
        .db
        .collection::<mongodb::bson::Document>(REFRESH_TOKENS)
        .replace_one(
            doc! { "_id": legacy.get_object_id("_id").unwrap() },
            stripped,
        )
        .await
        .unwrap();

    let reply = fixture.web_refresh(&session.refresh).await;

    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    assert_eq!(fixture.live_refresh_tokens_of(id).await, 1);
    fixture.finish().await;
}

#[tokio::test]
async fn revoke_avec_un_client_inconnu_donne_invalid_client_sans_effet() {
    let fixture = Fixture::with_oauth().await;
    let (_, _, tokens) = fixture.native_user(ALICE).await;

    let reply = fixture
        .revoke(&revoke_body("inconnu", &tokens.refresh))
        .await;

    assert_invalid_client(&reply, "client inconnu");
    assert_refresh_still_usable(&fixture, &tokens, "après revoke refusé").await;
    fixture.finish().await;
}

#[tokio::test]
async fn revoke_rend_toujours_200_et_ne_touche_qu_aux_familles_du_client() {
    let fixture = Fixture::with_oauth().await;
    let (_, session, tokens) = fixture.native_user(ALICE).await;
    let revoked = fixture
        .native_login(&session, tokens.device_secret.as_deref())
        .await;
    fixture
        .revoke(&revoke_body(ANDROID_CLIENT, &revoked.refresh))
        .await;
    let cases = [
        (
            "jeton inconnu",
            revoke_body(ANDROID_CLIENT, &generate_secure_token()),
        ),
        (
            "déjà révoqué",
            revoke_body(ANDROID_CLIENT, &revoked.refresh),
        ),
        ("autre client", revoke_body(MULTI_CLIENT, &tokens.refresh)),
        ("jeton web", revoke_body(ANDROID_CLIENT, &session.refresh)),
        ("jeton d'accès", revoke_body(ANDROID_CLIENT, &tokens.access)),
    ];

    for (case, body) in cases {
        let reply = fixture.revoke(&body).await;
        assert_eq!(reply.status, StatusCode::OK, "{case} : {}", reply.text());
        assert_eq!(reply.text(), REVOKED_BODY, "{case}");
        assert_token_headers(&reply, case);
    }
    assert_refresh_still_usable(&fixture, &tokens, "autre client").await;
    assert_eq!(
        fixture.web_refresh(&session.refresh).await.status,
        StatusCode::OK
    );
    fixture.finish().await;
}

#[tokio::test]
async fn revoke_garde_l_appareil_et_laisse_vivre_le_jeton_d_acces() {
    let fixture = Fixture::with_oauth().await;
    let (id, _, tokens) = fixture.native_user(ALICE).await;
    let devices_before = fixture.device_count(id).await;

    fixture
        .revoke(&revoke_body(ANDROID_CLIENT, &tokens.refresh))
        .await;

    assert_eq!(fixture.device_count(id).await, devices_before);
    assert_eq!(me(&fixture, &tokens.access).await.status, StatusCode::OK);
    assert_invalid_grant(
        &fixture
            .refresh_native(&tokens.refresh, tokens.secret())
            .await,
        "après revoke",
    );
    fixture.finish().await;
}

#[tokio::test]
async fn supprimer_son_appareil_revoque_ses_familles_natives_et_pas_les_autres() {
    let fixture = Fixture::with_oauth().await;
    let (_, session, phone) = fixture.native_user(ALICE).await;
    let tablet = fixture.native_login(&session, None).await;
    assert_ne!(phone.device_id, tablet.device_id);

    let reply = delete_my_device(&fixture, &tablet.access, &phone.device_id).await;

    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    assert_eq!(reply.json()["email"], ALICE);
    let remaining = device_ids(&reply);
    assert!(!remaining.contains(&phone.device_id), "{remaining:?}");
    assert!(remaining.contains(&tablet.device_id), "{remaining:?}");
    assert_invalid_grant(
        &fixture.refresh_native(&phone.refresh, phone.secret()).await,
        "appareil supprimé",
    );
    assert_refresh_still_usable(&fixture, &tablet, "autre appareil").await;
    assert_eq!(
        fixture.web_refresh(&session.refresh).await.status,
        StatusCode::OK
    );
    fixture.finish().await;
}

#[tokio::test]
async fn supprimer_l_appareil_d_un_autre_ou_un_appareil_inconnu_donne_404_sans_effet() {
    let fixture = Fixture::with_oauth().await;
    let (alice_id, _, alice) = fixture.native_user(ALICE).await;
    let (_, _, bob) = fixture.native_user(BOB).await;
    let alice_devices = fixture.device_count(alice_id).await;

    for (case, device_id) in [
        ("appareil d'autrui", alice.device_id.as_str()),
        ("appareil inconnu", UNKNOWN_DEVICE_ID),
    ] {
        let reply = delete_my_device(&fixture, &bob.access, device_id).await;
        assert_eq!(
            reply.status,
            StatusCode::NOT_FOUND,
            "{case} : {}",
            reply.text()
        );
        assert_eq!(reply.json()["error"], "not_found", "{case}");
    }
    assert_eq!(fixture.device_count(alice_id).await, alice_devices);
    assert_refresh_still_usable(&fixture, &alice, "appareil d'autrui").await;
    fixture.finish().await;
}

#[tokio::test]
async fn le_dernier_appareil_d_un_compte_en_liste_blanche_ne_peut_pas_etre_supprime() {
    let fixture = Fixture::with_oauth().await;
    let (id, secrets) = fixture.whitelist_user(ALICE, &["Pixel"]).await;
    let session = fixture.login_with_device(ALICE, &secrets[0]).await;
    let device = device_ids(&me(&fixture, &session.access).await)[0].clone();

    let reply = delete_my_device(&fixture, &session.access, &device).await;

    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.text());
    assert_eq!(fixture.device_count(id).await, 1);
    fixture.finish().await;
}

#[tokio::test]
async fn la_suppression_d_un_appareil_par_l_administrateur_revoque_ses_familles_natives() {
    let fixture = Fixture::with_oauth().await;
    let (id, session, phone) = fixture.native_user(ALICE).await;
    let tablet = fixture.native_login(&session, None).await;
    let admin = fixture.admin_token(ADMIN).await;

    let reply = fixture
        .bearer(
            Method::DELETE,
            &format!("/users/{}/devices/{}", id.to_hex(), phone.device_id),
            &admin,
            None,
        )
        .await;

    assert!(reply.status.is_success(), "{}", reply.text());
    assert_invalid_grant(
        &fixture.refresh_native(&phone.refresh, phone.secret()).await,
        "appareil retiré par l'administrateur",
    );
    assert_refresh_still_usable(&fixture, &tablet, "autre appareil").await;
    fixture.finish().await;
}

#[tokio::test]
async fn get_me_en_bearer_natif_ne_laisse_fuir_aucun_secret_d_appareil() {
    let fixture = Fixture::with_oauth().await;
    let (_, _, tokens) = fixture.native_user(ALICE).await;

    let reply = me(&fixture, &tokens.access).await;

    assert_eq!(reply.status, StatusCode::OK);
    let text = reply.text();
    assert!(!text.contains("secret_hash"), "{text}");
    assert!(!text.contains("device_secret"), "{text}");
    assert!(!text.contains(tokens.secret()), "{text}");
    let longest_hex_run = text
        .split(|c: char| !c.is_ascii_hexdigit())
        .map(str::len)
        .max()
        .unwrap_or(0);
    assert!(longest_hex_run < 64, "{text}");
    assert!(device_ids(&reply).contains(&tokens.device_id));
    fixture.finish().await;
}

struct Exposure {
    id: mongodb::bson::oid::ObjectId,
    session: Session,
    tokens: NativeTokens,
    pending_code: String,
}

async fn exposed_user(fixture: &Fixture, email: &str) -> Exposure {
    let (id, session, tokens) = fixture.native_user(email).await;
    let pending_code = fixture.authorized_code(&session).await;
    Exposure {
        id,
        session,
        tokens,
        pending_code,
    }
}

async fn assert_every_session_cut(fixture: &Fixture, exposure: &Exposure, case: &str) {
    assert_eq!(
        fixture.live_refresh_tokens_of(exposure.id).await,
        0,
        "{case} : jetons vivants"
    );
    assert_eq!(
        fixture.open_grants_of(exposure.id).await,
        0,
        "{case} : demandes ouvertes"
    );
    let web = fixture.web_refresh(&exposure.session.refresh).await;
    assert_eq!(web.status, StatusCode::UNAUTHORIZED, "{case} : refresh web");
    assert_invalid_grant(
        &fixture
            .refresh_native(&exposure.tokens.refresh, exposure.tokens.secret())
            .await,
        &format!("{case} : refresh natif"),
    );
    assert_invalid_grant(
        &fixture
            .exchange(
                &exposure.pending_code,
                exposure.tokens.device_secret.as_deref(),
            )
            .await,
        &format!("{case} : code confirmé non échangé"),
    );
}

#[tokio::test]
async fn changer_son_mot_de_passe_coupe_les_sessions_web_et_natives_et_les_codes_en_attente() {
    let fixture = Fixture::with_oauth().await;
    let exposure = exposed_user(&fixture, ALICE).await;

    let reply = fixture
        .bearer(
            Method::PUT,
            "/password",
            &exposure.session.access,
            Some(
                &json!({ "current_password": PASSWORD, "new_password": NEW_PASSWORD }).to_string(),
            ),
        )
        .await;

    assert!(reply.status.is_success(), "{}", reply.text());
    assert_every_session_cut(&fixture, &exposure, "changement de mot de passe").await;
    fixture.finish().await;
}

#[tokio::test]
async fn reinitialiser_son_mot_de_passe_par_lien_coupe_toutes_les_sessions() {
    let (fixture, outbox) = fixture_with_mail().await;
    let exposure = exposed_user(&fixture, ALICE).await;
    let token = reset_token_by_mail(&fixture, &outbox, ALICE).await;

    let reply = fixture
        .post_body(
            "/password/reset",
            Some(JSON_CONTENT_TYPE),
            &json!({ "token": token, "new_password": NEW_PASSWORD }).to_string(),
            &[],
        )
        .await;

    assert!(reply.status.is_success(), "{}", reply.text());
    assert_every_session_cut(&fixture, &exposure, "réinitialisation par lien").await;
    fixture.finish().await;
}

#[tokio::test]
async fn la_reinitialisation_du_mot_de_passe_par_un_administrateur_coupe_toutes_les_sessions() {
    let fixture = Fixture::with_oauth().await;
    let exposure = exposed_user(&fixture, ALICE).await;
    let admin = fixture.admin_token(ADMIN).await;

    let reply = fixture
        .bearer(
            Method::PUT,
            &format!("/users/{}/password", exposure.id.to_hex()),
            &admin,
            Some(&json!({ "password": NEW_PASSWORD }).to_string()),
        )
        .await;

    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.text());
    assert_every_session_cut(&fixture, &exposure, "réinitialisation par l'administrateur").await;
    fixture.finish().await;
}

#[tokio::test]
async fn la_desactivation_du_compte_coupe_toutes_les_sessions() {
    let fixture = Fixture::with_oauth().await;
    let exposure = exposed_user(&fixture, ALICE).await;
    let admin = fixture.admin_token(ADMIN).await;

    let reply = fixture
        .bearer(
            Method::PUT,
            &format!("/users/{}/status", exposure.id.to_hex()),
            &admin,
            Some(&json!({ "status": "disabled" }).to_string()),
        )
        .await;

    assert!(reply.status.is_success(), "{}", reply.text());
    assert_every_session_cut(&fixture, &exposure, "désactivation").await;
    fixture.finish().await;
}

#[tokio::test]
async fn la_suppression_du_compte_coupe_toutes_les_sessions() {
    let fixture = Fixture::with_oauth().await;
    let exposure = exposed_user(&fixture, ALICE).await;
    let admin = fixture.admin_token(ADMIN).await;

    let reply = fixture
        .bearer(
            Method::DELETE,
            &format!("/users/{}", exposure.id.to_hex()),
            &admin,
            None,
        )
        .await;

    assert!(reply.status.is_success(), "{}", reply.text());
    assert_every_session_cut(&fixture, &exposure, "suppression du compte").await;
    fixture.finish().await;
}

#[tokio::test]
async fn le_quota_du_point_de_jeton_par_ip_et_client_donne_429_sans_consommer_le_code() {
    let fixture = Fixture::with_confirmation_quota(3).await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let code = fixture.authorized_code(&session).await;
    for _ in 0..3 {
        assert_invalid_grant(
            &fixture.exchange(&generate_secure_token(), None).await,
            "sous le quota",
        );
    }

    let limited = fixture.exchange(&code, None).await;
    let other_client = fixture
        .token(&with_field(
            exchange_body(&generate_secure_token(), None),
            "client_id",
            json!(MULTI_CLIENT),
        ))
        .await;

    assert_eq!(
        limited.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        limited.text()
    );
    assert_eq!(limited.json()["error"], "too_many_requests");
    assert!(limited.header("retry-after").is_some());
    assert_token_headers(&limited, "429");
    assert_eq!(
        fixture
            .grant_of_code(&code)
            .await
            .get_str("status")
            .unwrap(),
        "confirmed"
    );
    assert_ne!(
        other_client.status,
        StatusCode::TOO_MANY_REQUESTS,
        "quota par client_id"
    );
    fixture.finish().await;
}

#[tokio::test]
async fn toutes_les_reponses_de_token_et_revoke_portent_no_store_sans_set_cookie() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let cookie = session.cookie();
    let code = fixture.authorized_code(&session).await;
    let with_cookie: &[(&str, &str)] = &[("cookie", cookie.as_str())];

    let exchanged = fixture
        .token_with(&exchange_body(&code, None), with_cookie)
        .await;
    let tokens = NativeTokens::from_reply(&exchanged);
    let replies = [
        ("échange 200", exchanged),
        (
            "refresh 200",
            fixture
                .token_with(&refresh_body(&tokens.refresh, tokens.secret()), with_cookie)
                .await,
        ),
        (
            "invalid_grant",
            fixture
                .token_with(&exchange_body(&generate_secure_token(), None), with_cookie)
                .await,
        ),
        (
            "invalid_request",
            fixture.post_body(TOKEN_ROUTE, None, "x", with_cookie).await,
        ),
        (
            "invalid_client",
            fixture
                .token_with(
                    &json!({ "grant_type": "refresh_token", "client_id": "inconnu" }),
                    with_cookie,
                )
                .await,
        ),
        (
            "revoke 200",
            fixture
                .post_body(
                    REVOKE_ROUTE,
                    Some(JSON_CONTENT_TYPE),
                    &revoke_body(ANDROID_CLIENT, &generate_secure_token()).to_string(),
                    with_cookie,
                )
                .await,
        ),
        (
            "revoke 400",
            fixture
                .post_body(
                    REVOKE_ROUTE,
                    Some(JSON_CONTENT_TYPE),
                    &revoke_body("inconnu", &generate_secure_token()).to_string(),
                    with_cookie,
                )
                .await,
        ),
        (
            "revoke corps invalide",
            fixture
                .post_body(REVOKE_ROUTE, None, "x", with_cookie)
                .await,
        ),
        (
            "méthode non prévue",
            fixture.request(Method::GET, TOKEN_ROUTE, &cookie).await,
        ),
    ];

    for (case, reply) in &replies {
        assert_token_headers(reply, case);
    }
    assert_eq!(replies[0].1.status, StatusCode::OK);
    assert_eq!(replies[1].1.status, StatusCode::OK);
    fixture.finish().await;
}

#[tokio::test]
async fn les_routes_token_et_revoke_ne_sont_montees_que_sous_v1_et_avec_oauth() {
    let with = Fixture::with_oauth().await;
    let without = Fixture::without_oauth().await;
    let reference = without.get("/v1/route-inconnue-us301", None).await;
    let body = revoke_body(ANDROID_CLIENT, &generate_secure_token()).to_string();

    let replies = [
        (
            "token hors v1",
            with.post_body(ROOT_TOKEN_ROUTE, Some(JSON_CONTENT_TYPE), &body, &[])
                .await,
        ),
        (
            "revoke hors v1",
            with.post_body(ROOT_REVOKE_ROUTE, Some(JSON_CONTENT_TYPE), &body, &[])
                .await,
        ),
        (
            "token sans oauth",
            without
                .post_body(TOKEN_ROUTE, Some(JSON_CONTENT_TYPE), &body, &[])
                .await,
        ),
        (
            "revoke sans oauth",
            without
                .post_body(REVOKE_ROUTE, Some(JSON_CONTENT_TYPE), &body, &[])
                .await,
        ),
    ];

    for (case, reply) in replies {
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{case}");
        assert_eq!(
            reply.body, reference.body,
            "{case} : corps de route inconnue"
        );
    }
    with.finish().await;
    without.finish().await;
}

#[tokio::test]
async fn la_suppression_de_son_appareil_existe_sans_section_oauth() {
    let fixture = Fixture::without_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;

    let reply = delete_my_device(&fixture, &session.access, UNKNOWN_DEVICE_ID).await;

    assert_eq!(reply.status, StatusCode::NOT_FOUND, "{}", reply.text());
    assert_eq!(reply.json()["error"], "not_found");
    fixture.finish().await;
}

fn lifetimes_toml(lines: &str) -> String {
    oauth_toml(&format!(
        "{lines}\n{}",
        client_toml(ANDROID_CLIENT, &[ANDROID_URI])
    ))
}

#[test]
fn les_durees_natives_dans_les_bornes_sont_acceptees() {
    for lines in [
        "",
        "refresh_idle_days = 1\nfamily_max_days = 1",
        "refresh_idle_days = 90\nfamily_max_days = 180",
        "refresh_idle_days = 30\nfamily_max_days = 30",
    ] {
        assert_accepted_at_startup(&lifetimes_toml(lines), lines);
    }
}

#[test]
fn les_durees_natives_hors_bornes_ou_incoherentes_sont_refusees_au_demarrage() {
    for lines in [
        "refresh_idle_days = 0",
        "refresh_idle_days = 91\nfamily_max_days = 180",
        "family_max_days = 0",
        "refresh_idle_days = 1\nfamily_max_days = 181",
        "refresh_idle_days = 30\nfamily_max_days = 29",
        "refresh_idle_days = -1",
    ] {
        assert_refused_at_startup(&lifetimes_toml(lines), lines);
    }
}

#[test]
fn une_cle_inconnue_dans_la_section_oauth_est_refusee_au_demarrage() {
    for lines in [
        "refresh_idle_day = 3",
        "secret = \"x\"",
        "login_ur = \"https://x.example.com/login\"",
    ] {
        assert_refused_at_startup(&lifetimes_toml(lines), lines);
    }
}

#[test]
fn une_login_url_avec_le_port_par_defaut_est_refusee_au_demarrage() {
    for login_url in [
        "https://auth.example.com:443/login",
        "http://auth.example.com:80/login",
    ] {
        let toml =
            oauth_toml(&client_toml(ANDROID_CLIENT, &[ANDROID_URI])).replace(LOGIN_URL, login_url);
        assert_refused_at_startup(&toml, login_url);
    }
    let toml = oauth_toml(&client_toml(ANDROID_CLIENT, &[ANDROID_URI]))
        .replace(LOGIN_URL, "https://auth.example.com:8443/login");
    assert_accepted_at_startup(&toml, "port explicite non défaut");
}

async fn full_native_journey(fixture: &Fixture) -> Vec<String> {
    let (_, session) = fixture.signed_in(ALICE).await;
    let page = fixture
        .get(&authorize_uri(&android_params()), Some(&session.cookie()))
        .await;
    let request_id = page.request_id();
    fixture
        .post_form(
            AUTHORIZE_ROUTE,
            Some(&session.cookie()),
            &form(&[("request_id", request_id.as_str()), ("decision", "allow")]),
            &[("origin", "https://evil.example")],
        )
        .await;
    let code = fixture.code_for(&session, &request_id).await;
    fixture
        .token(&with_field(
            exchange_body(&code, None),
            "code_verifier",
            json!("C".repeat(43)),
        ))
        .await;
    let denied_id = fixture
        .open_request(&session, MULTI_CLIENT, MULTI_PRIVATE_URI)
        .await;
    fixture.confirm(&session, &denied_id, "deny").await;
    let first = fixture.native_login(&session, None).await;
    let second = fixture.rotated(&first).await;
    fixture.refresh_native(&first.refresh, first.secret()).await;
    let third = fixture
        .native_login(&session, first.device_secret.as_deref())
        .await;
    fixture
        .refresh_native(&third.refresh, &generate_secure_token())
        .await;
    fixture
        .exchange(&code, first.device_secret.as_deref())
        .await;
    fixture
        .revoke(&revoke_body(ANDROID_CLIENT, &third.refresh))
        .await;
    delete_my_device(fixture, &third.access, &first.device_id).await;
    vec![
        session.access,
        session.refresh,
        request_id,
        denied_id,
        code,
        VERIFIER.to_string(),
        CHALLENGE.to_string(),
        STATE.to_string(),
        first.access.clone(),
        first.refresh.clone(),
        first.secret().to_string(),
        second.access,
        second.refresh,
        third.access,
        third.refresh,
    ]
}

#[tokio::test]
async fn aucun_secret_du_parcours_natif_n_apparait_dans_les_journaux_meme_en_trace() {
    let fixture = Fixture::with_oauth().await;
    let (raw, secrets) = traced(full_native_journey(&fixture)).await;

    assert_no_secret_in(&raw, &secrets);
    fixture.finish().await;
}

#[tokio::test]
async fn un_document_de_jeton_natif_porte_des_champs_dates_et_pas_null() {
    let fixture = Fixture::with_oauth().await;
    let (_, _, tokens) = fixture.native_user(ALICE).await;

    let document = fixture.refresh_document(&tokens.refresh).await;

    for field in NATIVE_FIELDS {
        assert!(
            !matches!(document.get(field), None | Some(Bson::Null)),
            "{field} : {document:?}"
        );
    }
    fixture.finish().await;
}

const BODY_LIMIT: usize = 8 * 1024;

fn padded(body: &Value, total: usize) -> String {
    let compact = body.to_string();
    format!("{compact}{}", " ".repeat(total - compact.len()))
}

#[tokio::test]
async fn un_corps_de_plus_de_8_kio_sur_le_point_de_jeton_donne_invalid_request_et_pas_413() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let code = fixture.authorized_code(&session).await;
    let body = exchange_body(&code, None);

    let oversized = fixture
        .post_body(
            TOKEN_ROUTE,
            Some(JSON_CONTENT_TYPE),
            &padded(&body, BODY_LIMIT + 1),
            &[],
        )
        .await;
    let at_limit = fixture
        .post_body(
            TOKEN_ROUTE,
            Some(JSON_CONTENT_TYPE),
            &padded(&body, BODY_LIMIT),
            &[],
        )
        .await;

    assert_invalid_request_body(&oversized, "corps de 8 Kio + 1");
    assert_issued(&at_limit, "corps de 8 Kio exactement");
    fixture.finish().await;
}

#[tokio::test]
async fn un_corps_de_plus_de_8_kio_sur_revoke_donne_invalid_request_sans_revoquer() {
    let fixture = Fixture::with_oauth().await;
    let (_, _, tokens) = fixture.native_user(ALICE).await;

    let reply = fixture
        .post_body(
            REVOKE_ROUTE,
            Some(JSON_CONTENT_TYPE),
            &padded(
                &revoke_body(ANDROID_CLIENT, &tokens.refresh),
                BODY_LIMIT + 1,
            ),
            &[],
        )
        .await;

    assert_invalid_request_body(&reply, "revoke de 8 Kio + 1");
    assert_refresh_still_usable(&fixture, &tokens, "après revoke trop gros").await;
    fixture.finish().await;
}

#[tokio::test]
async fn un_corps_de_plus_de_8_kio_sur_la_confirmation_donne_invalid_request_sans_code() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let request_id = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;
    let body = format!(
        "{}&padding={}",
        form(&[("request_id", request_id.as_str()), ("decision", "allow")]),
        "a".repeat(BODY_LIMIT)
    );

    let reply = fixture
        .post_form(AUTHORIZE_ROUTE, Some(&session.cookie()), &body, &[])
        .await;

    assert_invalid_request(&reply, "confirmation de plus de 8 Kio");
    assert_eq!(fixture.grant_status(&request_id).await, "pending");
    fixture.finish().await;
}

#[tokio::test]
async fn des_client_id_inconnus_tous_differents_partagent_un_seul_seau_par_ip() {
    let fixture = Fixture::with_confirmation_quota(3).await;
    let request = |client_id: String| {
        with_field(
            exchange_body(&generate_secure_token(), None),
            "client_id",
            json!(client_id),
        )
    };

    for index in 0..3 {
        let reply = fixture.token(&request(format!("inconnu-{index}"))).await;
        assert_invalid_client(&reply, &format!("client inconnu {index}"));
    }
    let limited = fixture.token(&request("inconnu-final".to_string())).await;

    assert_eq!(
        limited.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        limited.text()
    );
    assert_eq!(limited.json()["error"], "too_many_requests");
    assert!(limited.header("retry-after").is_some());
    assert_token_headers(&limited, "429 client inconnu");
    fixture.finish().await;
}

#[tokio::test]
async fn deux_clients_declares_gardent_des_seaux_de_quota_separes() {
    let fixture = Fixture::with_confirmation_quota(3).await;
    let request = |client_id: &str| {
        with_field(
            exchange_body(&generate_secure_token(), None),
            "client_id",
            json!(client_id),
        )
    };
    for _ in 0..3 {
        assert_invalid_grant(
            &fixture.token(&request(ANDROID_CLIENT)).await,
            "sous le quota",
        );
    }

    let android = fixture.token(&request(ANDROID_CLIENT)).await;
    let multi = fixture.token(&request(MULTI_CLIENT)).await;

    assert_eq!(android.status, StatusCode::TOO_MANY_REQUESTS);
    assert_invalid_grant(&multi, "autre client déclaré");
    fixture.finish().await;
}

#[tokio::test]
async fn revoke_passe_par_le_quota_du_point_de_jeton() {
    let fixture = Fixture::with_confirmation_quota(3).await;
    let body = revoke_body(ANDROID_CLIENT, &generate_secure_token());
    for _ in 0..3 {
        let reply = fixture.revoke(&body).await;
        assert_eq!(reply.status, StatusCode::OK, "sous le quota");
    }

    let limited = fixture.revoke(&body).await;
    let token_after = fixture.exchange(&generate_secure_token(), None).await;

    assert_eq!(
        limited.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        limited.text()
    );
    assert_eq!(limited.json()["error"], "too_many_requests");
    assert!(limited.header("retry-after").is_some());
    assert_token_headers(&limited, "429 revoke");
    assert_eq!(
        token_after.status,
        StatusCode::TOO_MANY_REQUESTS,
        "même limiteur"
    );
    fixture.finish().await;
}

async fn whitelist_user_with_two_devices(
    fixture: &Fixture,
) -> (mongodb::bson::oid::ObjectId, Session, Vec<String>) {
    let (id, secrets) = fixture.whitelist_user(ALICE, &["Pixel", "Tablette"]).await;
    let session = fixture.login_with_device(ALICE, &secrets[0]).await;
    let devices = device_ids(&me(fixture, &session.access).await);
    assert_eq!(devices.len(), 2);
    (id, session, devices)
}

fn assert_one_ok_one_bad_request(first: &Reply, second: &Reply, case: &str) {
    let mut statuses = vec![first.status, second.status];
    statuses.sort();
    assert_eq!(
        statuses,
        vec![StatusCode::OK, StatusCode::BAD_REQUEST],
        "{case} : {} / {}",
        first.text(),
        second.text()
    );
}

#[tokio::test]
async fn deux_suppressions_concurrentes_par_l_utilisateur_en_liste_blanche_laissent_un_appareil() {
    let fixture = Fixture::with_oauth().await;
    let (id, session, devices) = whitelist_user_with_two_devices(&fixture).await;

    let (first, second) = tokio::join!(
        delete_my_device(&fixture, &session.access, &devices[0]),
        delete_my_device(&fixture, &session.access, &devices[1])
    );

    assert_one_ok_one_bad_request(&first, &second, "utilisateur");
    assert_eq!(fixture.device_count(id).await, 1);
    fixture.finish().await;
}

#[tokio::test]
async fn deux_suppressions_concurrentes_par_l_administrateur_en_liste_blanche_laissent_un_appareil()
{
    let fixture = Fixture::with_oauth().await;
    let (id, _, devices) = whitelist_user_with_two_devices(&fixture).await;
    let admin = fixture.admin_token(ADMIN).await;
    let paths: Vec<String> = devices
        .iter()
        .map(|device_id| format!("/users/{}/devices/{device_id}", id.to_hex()))
        .collect();

    let (first, second) = tokio::join!(
        fixture.bearer(Method::DELETE, &paths[0], &admin, None),
        fixture.bearer(Method::DELETE, &paths[1], &admin, None)
    );

    assert!(
        [first.status, second.status]
            .iter()
            .any(|status| status.is_success()),
        "{} / {}",
        first.text(),
        second.text()
    );
    assert!(
        [first.status, second.status].contains(&StatusCode::BAD_REQUEST),
        "{} / {}",
        first.text(),
        second.text()
    );
    assert_eq!(fixture.device_count(id).await, 1);
    fixture.finish().await;
}

#[tokio::test]
async fn un_appareil_cree_par_un_echange_dont_le_rejeu_est_detecte_est_retire() {
    let fixture = Fixture::with_oauth().await;
    let (id, session) = fixture.signed_in(ALICE).await;
    let code = fixture.authorized_code(&session).await;
    fixture
        .set_grant_fields_by_code(&code, doc! { "replayed": true })
        .await;
    let devices_before = fixture.device_count(id).await;

    let reply = fixture.exchange(&code, None).await;

    assert_invalid_grant(&reply, "rejeu détecté pendant l'échange");
    assert_eq!(
        fixture.device_count(id).await,
        devices_before,
        "appareil orphelin"
    );
    assert_eq!(fixture.live_native_tokens_of(id).await, 0);
    fixture.finish().await;
}

#[tokio::test]
async fn un_appareil_preexistant_est_conserve_quand_le_rejeu_est_detecte_pendant_l_echange() {
    let fixture = Fixture::with_oauth().await;
    let (id, session, tokens) = fixture.native_user(ALICE).await;
    let code = fixture.authorized_code(&session).await;
    fixture
        .set_grant_fields_by_code(&code, doc! { "replayed": true })
        .await;
    let devices_before = fixture.device_count(id).await;

    let reply = fixture
        .exchange(&code, tokens.device_secret.as_deref())
        .await;

    assert_invalid_grant(&reply, "rejeu détecté avec un appareil connu");
    assert_eq!(fixture.device_count(id).await, devices_before);
    assert!(device_ids(&me(&fixture, &tokens.access).await).contains(&tokens.device_id));
    assert_refresh_still_usable(&fixture, &tokens, "famille de l'appareil préexistant").await;
    fixture.finish().await;
}

const DEVICE_REMOVED_LOG: &str = "Appareil retiré";

#[tokio::test]
async fn le_journal_appareil_retire_n_apparait_qu_apres_un_retrait_reussi() {
    let fixture = Fixture::with_oauth().await;
    let (_, secrets) = fixture.whitelist_user(ALICE, &["Pixel"]).await;
    let session = fixture.login_with_device(ALICE, &secrets[0]).await;
    let last_device = device_ids(&me(&fixture, &session.access).await)[0].clone();
    let (_, _, bob) = fixture.native_user(BOB).await;

    let (refused, statuses) = traced(async {
        let not_found = delete_my_device(&fixture, &bob.access, &last_device).await;
        let last = delete_my_device(&fixture, &session.access, &last_device).await;
        vec![not_found.status, last.status]
    })
    .await;
    let (removed, status) = traced(async {
        delete_my_device(&fixture, &bob.access, &bob.device_id)
            .await
            .status
    })
    .await;

    assert_eq!(
        statuses,
        vec![StatusCode::NOT_FOUND, StatusCode::BAD_REQUEST]
    );
    assert!(!refused.contains(DEVICE_REMOVED_LOG), "{refused}");
    assert_eq!(status, StatusCode::OK);
    assert!(removed.contains(DEVICE_REMOVED_LOG), "{removed}");
    fixture.finish().await;
}

fn broken_fixture() -> Fixture {
    let db = broken_db();
    let state = state_with(&db, Some(oauth_config()), 100_000);
    Fixture { db, state }
}

#[tokio::test]
async fn une_panne_de_base_au_rafraichissement_natif_donne_500_et_non_invalid_grant() {
    let fixture = broken_fixture();

    let reply = fixture
        .refresh_native(&generate_secure_token(), &generate_secure_token())
        .await;

    assert_eq!(
        reply.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        reply.text()
    );
    assert_token_headers(&reply, "500 natif");
}

#[tokio::test]
async fn une_panne_de_base_au_rafraichissement_web_donne_500() {
    let fixture = broken_fixture();

    let reply = fixture.web_refresh(&generate_secure_token()).await;

    assert_eq!(
        reply.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        reply.text()
    );
}
