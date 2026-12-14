mod common;
mod qvl_us111_support;
mod qvl_us300_support;

use auth::testing::{generate_secure_token, hash_secure_token};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::*;
use mongodb::bson::doc;
use qvl_us300_support::*;

const ENCODED_STATE: &str = "a%2Bb%26c%3D%E2%9C%93";
const DECODED_STATE: &str = "a+b&c=\u{2713}";
const ALICE: &str = "alice@us300.fr";
const BOB: &str = "bob@us300.fr";

fn assert_error_redirect(reply: &Reply, redirect_uri: &str, error: &str, case: &str) {
    assert_eq!(reply.status, StatusCode::FOUND, "{case} : statut");
    assert_eq!(
        reply.redirect_params(redirect_uri),
        vec![
            ("error".to_string(), error.to_string()),
            ("state".to_string(), STATE.to_string())
        ],
        "{case} : paramètres de retour"
    );
    assert_authorize_headers(reply, case);
}

fn assert_error_redirect_without_state(reply: &Reply, redirect_uri: &str, case: &str) {
    assert_eq!(reply.status, StatusCode::FOUND, "{case} : statut");
    assert_eq!(
        reply.redirect_params(redirect_uri),
        vec![("error".to_string(), "invalid_request".to_string())],
        "{case} : paramètres de retour"
    );
    assert_authorize_headers(reply, case);
}

fn is_hex_token(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())
}

async fn assert_no_grant(fixture: &Fixture, case: &str) {
    assert!(
        fixture.grants().await.is_empty(),
        "{case} : aucun document oauth_grants attendu"
    );
}

async fn unknown_route_reply(fixture: &Fixture) -> Reply {
    fixture.get("/v1/route-inconnue-us300", None).await
}

#[tokio::test]
async fn sans_section_oauth_get_et_post_authorize_repondent_404_comme_une_route_inconnue() {
    let fixture = Fixture::without_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let reference = unknown_route_reply(&fixture).await;

    let get = fixture
        .get(&authorize_uri(&android_params()), Some(&session.cookie()))
        .await;
    let post = fixture
        .post_form(
            AUTHORIZE_ROUTE,
            Some(&session.cookie()),
            &form(&[("request_id", "x"), ("decision", "allow")]),
            &[],
        )
        .await;

    for (reply, case) in [(get, "GET"), (post, "POST")] {
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{case}");
        assert_eq!(
            reply.body, reference.body,
            "{case} : corps de route inconnue"
        );
    }
    assert_no_grant(&fixture, "sans [oauth]").await;
    fixture.finish().await;
}

#[tokio::test]
async fn avec_section_oauth_l_authorize_n_est_pas_monte_hors_v1() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let reference = unknown_route_reply(&fixture).await;

    let get = fixture
        .get(
            &format!("{ROOT_AUTHORIZE_ROUTE}?{}", query_string(&android_params())),
            Some(&session.cookie()),
        )
        .await;
    let post = fixture
        .post_form(
            ROOT_AUTHORIZE_ROUTE,
            Some(&session.cookie()),
            &form(&[("request_id", "x"), ("decision", "allow")]),
            &[],
        )
        .await;

    for (reply, case) in [(get, "GET racine"), (post, "POST racine")] {
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{case}");
        assert_eq!(
            reply.body, reference.body,
            "{case} : corps de route inconnue"
        );
    }
    assert_no_grant(&fixture, "racine").await;
    fixture.finish().await;
}

#[tokio::test]
async fn au_demarrage_sans_section_oauth_aucune_collection_oauth_grants_n_est_creee() {
    let service = RunningService::start(BASE_TOML).await;

    let status = service.status_of(AUTHORIZE_ROUTE).await;
    let collections = service.collections().await;

    service.stop().await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(
        !collections.contains(&GRANTS.to_string()),
        "collections : {collections:?}"
    );
}

#[tokio::test]
async fn au_demarrage_avec_section_oauth_les_index_ttl_et_uniques_de_oauth_grants_sont_crees() {
    let toml = oauth_toml(&client_toml(ANDROID_CLIENT, &[ANDROID_URI]));
    let service = RunningService::start(&toml).await;

    let indexes = service.grant_indexes().await;

    service.stop().await;
    let on = |field: &str| {
        indexes
            .iter()
            .find(|index| {
                index
                    .get_document("keys")
                    .map(|keys| keys.contains_key(field) && keys.len() == 1)
                    .unwrap_or(false)
            })
            .unwrap_or_else(|| panic!("index sur {field} absent : {indexes:?}"))
            .clone()
    };
    assert!(
        on("request_hash").get_bool("unique").unwrap(),
        "{indexes:?}"
    );
    let code_index = on("code_hash");
    assert!(code_index.get_bool("unique").unwrap(), "{indexes:?}");
    assert!(
        code_index.get_bool("sparse").unwrap() || code_index.get_bool("partial").unwrap(),
        "index code_hash creux attendu : {indexes:?}"
    );
    assert!(
        on("expires_at").contains_key("expire_after_secs"),
        "index TTL sur expires_at attendu : {indexes:?}"
    );
}

#[test]
fn une_configuration_oauth_valide_passe_la_validation_de_demarrage() {
    let clients = format!(
        "{}{}{}",
        client_toml(ANDROID_CLIENT, &[ANDROID_URI]),
        client_toml(
            "a.b",
            &[
                "https://app.example.com/oauth/callback",
                "com.example.other:/cb"
            ]
        ),
        client_toml(&"z".repeat(64), &["https://app.example.com:8443/cb"]),
    );
    assert_accepted_at_startup(&oauth_toml(&clients), "configuration valide");
}

#[test]
fn le_demarrage_refuse_les_redirect_uris_interdites() {
    let refused = [
        "http://127.0.0.1:8080/cb",
        "http://[::1]/cb",
        "http://localhost:8080/cb",
        "http://app.example.com/cb",
        "com.example.app:/cb;script-src",
        "com.example.app:/cb,x",
        "com.example.app:/cb'x",
        "com.example.app:/cb\"x",
        "com.example.app:/cb x",
        "com.example.app:/cb*",
        "com.example.app:/cb#frag",
        "com.example.app:/cb?x=1",
        "com.example.app:/cb%2F",
        "com.example.app:/cb\\x",
        "https://user@app.example.com/cb",
        "https:///cb",
        "myapp:/cb",
        "javascript:alert(1)",
        "data:text/html,x",
        "file:///etc/passwd",
        "vbscript:x",
        "about:blank",
        "blob:https://app.example.com/x",
        "intent://cb",
        "",
    ];
    for uri in refused {
        assert_refused_at_startup(
            &oauth_toml(&client_toml(ANDROID_CLIENT, &[uri])),
            &format!("redirect_uri {uri:?}"),
        );
    }
}

#[test]
fn le_demarrage_refuse_un_client_id_hors_format() {
    let long = "a".repeat(65);
    for client_id in [
        "",
        "ab",
        "Example-android",
        "ex ample",
        "exemple/android",
        long.as_str(),
    ] {
        assert_refused_at_startup(
            &oauth_toml(&client_toml(client_id, &[ANDROID_URI])),
            &format!("client_id {client_id:?}"),
        );
    }
}

#[test]
fn le_demarrage_refuse_deux_clients_de_meme_client_id() {
    let clients = format!(
        "{}{}",
        client_toml(ANDROID_CLIENT, &[ANDROID_URI]),
        client_toml(ANDROID_CLIENT, &["com.example.other:/cb"])
    );
    assert_refused_at_startup(&oauth_toml(&clients), "client_id en double");
}

#[test]
fn le_demarrage_refuse_un_client_portant_un_secret() {
    let client = format!(
        "{}secret = \"un-secret-embarque\"\n",
        client_toml(ANDROID_CLIENT, &[ANDROID_URI])
    );
    assert_refused_at_startup(&oauth_toml(&client), "champ secret");
}

#[test]
fn le_demarrage_refuse_un_client_sans_redirect_uri() {
    assert_refused_at_startup(
        &oauth_toml(&client_toml(ANDROID_CLIENT, &[])),
        "redirect_uris vide",
    );
}

#[test]
fn le_demarrage_refuse_une_section_oauth_sans_client() {
    assert_refused_at_startup(&oauth_toml(""), "aucun client");
}

#[tokio::test]
async fn un_client_inconnu_ou_absent_donne_400_sans_location_avec_ou_sans_session() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let cases = [
        (
            "client inconnu",
            with_param(android_params(), "client_id", "inconnu"),
        ),
        (
            "client absent",
            without_param(android_params(), "client_id"),
        ),
    ];

    for (case, params) in cases {
        for cookie in [None, Some(session.cookie())] {
            let reply = fixture
                .get(&authorize_uri(&params), cookie.as_deref())
                .await;
            assert_invalid_request(&reply, &format!("{case}, session {}", cookie.is_some()));
        }
    }
    assert_no_grant(&fixture, "client invalide").await;
    fixture.finish().await;
}

#[tokio::test]
async fn une_redirect_uri_non_declaree_octet_pour_octet_donne_400_sans_location() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let android_variants = [
        format!("{ANDROID_URI}/"),
        ANDROID_URI.to_uppercase(),
        format!("{ANDROID_URI}?x=1"),
        format!("{ANDROID_URI}#x"),
        format!("{ANDROID_URI}/../callback"),
        MULTI_PRIVATE_URI.to_string(),
    ];
    let multi_variants = [
        "https://app.example.com/oauth/callback".to_string(),
        "HTTPS://app.example.com:8443/oauth/callback".to_string(),
        "https://app.example.com:8443/oauth/callback/".to_string(),
        "https://app.example.com:8443@evil.example/oauth/callback".to_string(),
        "https://app.example.com.evil.example:8443/oauth/callback".to_string(),
    ];
    let mut cases: Vec<Vec<(String, String)>> = android_variants
        .iter()
        .map(|uri| with_param(android_params(), "redirect_uri", uri))
        .collect();
    cases.extend(
        multi_variants
            .iter()
            .map(|uri| valid_params(MULTI_CLIENT, uri)),
    );
    cases.push(without_param(android_params(), "redirect_uri"));

    for params in cases {
        for cookie in [None, Some(session.cookie())] {
            let reply = fixture
                .get(&authorize_uri(&params), cookie.as_deref())
                .await;
            assert_invalid_request(&reply, &format!("{params:?}, session {}", cookie.is_some()));
        }
    }
    assert_no_grant(&fixture, "redirect_uri invalide").await;
    fixture.finish().await;
}

#[tokio::test]
async fn un_parametre_repete_donne_400_sans_location() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;

    for (key, value) in android_params() {
        let mut params = android_params();
        params.push((key.clone(), value));
        let reply = fixture
            .get(&authorize_uri(&params), Some(&session.cookie()))
            .await;
        assert_invalid_request(&reply, &format!("{key} répété"));
    }
    assert_no_grant(&fixture, "paramètre répété").await;
    fixture.finish().await;
}

#[tokio::test]
async fn un_response_type_autre_que_code_redirige_avec_unsupported_response_type() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;

    for response_type in ["token", "CODE", ""] {
        for cookie in [None, Some(session.cookie())] {
            let params = with_param(android_params(), "response_type", response_type);
            let reply = fixture
                .get(&authorize_uri(&params), cookie.as_deref())
                .await;
            assert_error_redirect(
                &reply,
                ANDROID_URI,
                "unsupported_response_type",
                &format!("response_type {response_type:?}"),
            );
        }
    }
    assert_no_grant(&fixture, "response_type").await;
    fixture.finish().await;
}

#[tokio::test]
async fn une_methode_de_defi_autre_que_s256_redirige_avec_invalid_request() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let mut cases: Vec<(String, Vec<(String, String)>)> = ["plain", "s256", "S512", ""]
        .into_iter()
        .map(|method| {
            (
                format!("méthode {method:?}"),
                with_param(android_params(), "code_challenge_method", method),
            )
        })
        .collect();
    cases.push((
        "méthode absente".to_string(),
        without_param(android_params(), "code_challenge_method"),
    ));

    for (case, params) in cases {
        let reply = fixture
            .get(&authorize_uri(&params), Some(&session.cookie()))
            .await;
        assert_error_redirect(&reply, ANDROID_URI, "invalid_request", &case);
    }
    assert_no_grant(&fixture, "méthode de défi").await;
    fixture.finish().await;
}

#[tokio::test]
async fn un_defi_absent_ou_mal_forme_redirige_avec_invalid_request() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let short = &CHALLENGE[..42];
    let long = format!("{CHALLENGE}A");
    let plus = format!("{}+", &CHALLENGE[..42]);
    let padded = format!("{}=", &CHALLENGE[..42]);
    let slash = format!("{}/", &CHALLENGE[..42]);
    let mut cases: Vec<(String, Vec<(String, String)>)> = [
        short,
        long.as_str(),
        plus.as_str(),
        padded.as_str(),
        slash.as_str(),
        "",
    ]
    .into_iter()
    .map(|challenge| {
        (
            format!("défi {challenge:?}"),
            with_param(android_params(), "code_challenge", challenge),
        )
    })
    .collect();
    cases.push((
        "défi absent".to_string(),
        without_param(android_params(), "code_challenge"),
    ));

    for (case, params) in cases {
        let reply = fixture
            .get(&authorize_uri(&params), Some(&session.cookie()))
            .await;
        assert_error_redirect(&reply, ANDROID_URI, "invalid_request", &case);
    }
    assert_no_grant(&fixture, "défi").await;
    fixture.finish().await;
}

#[tokio::test]
async fn un_state_absent_vide_ou_trop_long_redirige_sans_state() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let too_long = "s".repeat(513);
    let cases = [
        ("state absent", without_param(android_params(), "state")),
        ("state vide", with_param(android_params(), "state", "")),
        (
            "state de 513",
            with_param(android_params(), "state", &too_long),
        ),
    ];

    for (case, params) in cases {
        let reply = fixture
            .get(&authorize_uri(&params), Some(&session.cookie()))
            .await;
        assert_error_redirect_without_state(&reply, ANDROID_URI, case);
    }
    assert_no_grant(&fixture, "state invalide").await;
    fixture.finish().await;
}

#[tokio::test]
async fn un_state_de_512_caracteres_est_accepte() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let params = with_param(android_params(), "state", &"s".repeat(512));

    let reply = fixture
        .get(&authorize_uri(&params), Some(&session.cookie()))
        .await;

    assert_eq!(reply.status, StatusCode::OK);
    fixture.finish().await;
}

#[tokio::test]
async fn le_state_est_renvoye_encode_tel_que_recu_dans_une_redirection_d_erreur() {
    let fixture = Fixture::with_oauth().await;
    let query = format!(
        "{}&state={ENCODED_STATE}",
        query_string(&without_param(
            with_param(android_params(), "response_type", "token"),
            "state"
        ))
    );

    let reply = fixture
        .get(&format!("{AUTHORIZE_ROUTE}?{query}"), None)
        .await;

    assert_eq!(reply.status, StatusCode::FOUND);
    assert_eq!(
        reply.location(),
        format!("{ANDROID_URI}?error=unsupported_response_type&state={ENCODED_STATE}")
    );
    assert_eq!(
        reply.redirect_param(ANDROID_URI, "state").as_deref(),
        Some(DECODED_STATE)
    );
    fixture.finish().await;
}

#[tokio::test]
async fn le_state_est_renvoye_encode_tel_que_recu_apres_autorisation() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let query = format!(
        "{}&state={ENCODED_STATE}",
        query_string(&without_param(android_params(), "state"))
    );
    let page = fixture
        .get(
            &format!("{AUTHORIZE_ROUTE}?{query}"),
            Some(&session.cookie()),
        )
        .await;
    assert_eq!(page.status, StatusCode::OK);

    let reply = fixture.confirm(&session, &page.request_id(), "allow").await;

    assert_eq!(reply.status, StatusCode::FOUND);
    let code = reply.redirect_param(ANDROID_URI, "code").unwrap();
    assert_eq!(
        reply.location(),
        format!("{ANDROID_URI}?code={code}&state={ENCODED_STATE}")
    );
    fixture.finish().await;
}

#[tokio::test]
async fn sans_aucun_cookie_l_authorize_redirige_vers_login_url_sans_rien_creer() {
    let fixture = Fixture::with_oauth().await;
    let query = query_string(&android_params());

    let reply = fixture.get(&authorize_uri(&android_params()), None).await;

    assert_login_redirect(&reply, &query, "sans cookie");
    assert_no_grant(&fixture, "sans cookie").await;
    fixture.finish().await;
}

async fn assert_session_refused(
    fixture: &Fixture,
    cookie: Option<&str>,
    extra: &[(&str, &str)],
    case: &str,
) {
    let refresh_before = fixture.refresh_tokens().await;
    let query = query_string(&android_params());

    let reply = fixture
        .get_with(&authorize_uri(&android_params()), cookie, extra)
        .await;

    assert_login_redirect(&reply, &query, case);
    assert_no_grant(fixture, case).await;
    assert_eq!(
        fixture.refresh_tokens().await,
        refresh_before,
        "{case} : refresh_tokens modifiés"
    );
}

#[tokio::test]
async fn un_jeton_d_acces_seul_en_cookie_n_ouvre_pas_de_session() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;

    assert_session_refused(
        &fixture,
        Some(&format!("{ACCESS_COOKIE}={}", session.access)),
        &[],
        "JWT seul",
    )
    .await;
    fixture.finish().await;
}

#[tokio::test]
async fn un_cookie_de_refresh_seul_n_ouvre_pas_de_session() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;

    assert_session_refused(
        &fixture,
        Some(&format!("{REFRESH_COOKIE}={}", session.refresh)),
        &[],
        "refresh seul",
    )
    .await;
    fixture.finish().await;
}

#[tokio::test]
async fn le_jeton_d_acces_de_a_avec_le_refresh_de_b_n_ouvre_pas_de_session() {
    let fixture = Fixture::with_oauth().await;
    let (_, alice) = fixture.signed_in(ALICE).await;
    let (_, bob) = fixture.signed_in(BOB).await;

    assert_session_refused(
        &fixture,
        Some(&session_cookie(&alice.access, &bob.refresh)),
        &[],
        "JWT de A + refresh de B",
    )
    .await;
    fixture.finish().await;
}

#[tokio::test]
async fn un_refresh_revoque_par_deconnexion_n_ouvre_pas_de_session() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let logout = fixture
        .send(
            Request::post("/logout")
                .header(header::COOKIE, session.cookie())
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(logout.status, StatusCode::OK, "déconnexion de préparation");

    assert_session_refused(&fixture, Some(&session.cookie()), &[], "refresh révoqué").await;
    fixture.finish().await;
}

#[tokio::test]
async fn un_refresh_expire_n_ouvre_pas_de_session() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    fixture.expire_refresh_tokens().await;

    assert_session_refused(&fixture, Some(&session.cookie()), &[], "refresh expiré").await;
    fixture.finish().await;
}

#[tokio::test]
async fn un_refresh_inconnu_n_ouvre_pas_de_session() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;

    assert_session_refused(
        &fixture,
        Some(&session_cookie(&session.access, &generate_secure_token())),
        &[],
        "refresh inconnu",
    )
    .await;
    fixture.finish().await;
}

#[tokio::test]
async fn l_en_tete_authorization_sans_cookie_est_ignore() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let bearer = format!("Bearer {}", session.access);

    assert_session_refused(
        &fixture,
        None,
        &[("authorization", bearer.as_str())],
        "Authorization sans cookie",
    )
    .await;
    fixture.finish().await;
}

#[tokio::test]
async fn la_redirection_vers_login_ignore_les_en_tetes_d_hote() {
    let fixture = Fixture::with_oauth().await;

    assert_session_refused(
        &fixture,
        None,
        &[
            ("host", "evil.example"),
            ("x-forwarded-host", "evil.example"),
            ("forwarded", "host=evil.example"),
        ],
        "hôte forgé",
    )
    .await;
    fixture.finish().await;
}

#[tokio::test]
async fn une_session_valide_affiche_la_page_sans_tourner_ni_reposer_le_refresh() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let refresh_before = fixture.refresh_tokens().await;

    let reply = fixture
        .get(&authorize_uri(&android_params()), Some(&session.cookie()))
        .await;

    assert_eq!(reply.status, StatusCode::OK);
    assert!(reply.set_cookies().is_empty(), "{:?}", reply.set_cookies());
    assert_eq!(fixture.refresh_tokens().await, refresh_before);
    assert!(!refresh_before.is_empty());
    assert!(
        refresh_before
            .iter()
            .all(|token| !token.get_bool("revoked").unwrap_or(false)),
        "{refresh_before:?}"
    );
    fixture.finish().await;
}

#[tokio::test]
async fn un_compte_non_actif_est_redirige_avec_access_denied_sans_demande() {
    let fixture = Fixture::with_oauth().await;
    let (id, session) = fixture.signed_in(ALICE).await;
    fixture
        .set_user_fields(id, doc! { "status": "disabled" })
        .await;

    let reply = fixture
        .get(&authorize_uri(&android_params()), Some(&session.cookie()))
        .await;

    assert_error_redirect(&reply, ANDROID_URI, "access_denied", "compte désactivé");
    assert_no_grant(&fixture, "compte désactivé").await;
    fixture.finish().await;
}

#[tokio::test]
async fn la_page_de_confirmation_porte_les_en_tetes_de_securite_attendus() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;

    let reply = fixture
        .get(&authorize_uri(&android_params()), Some(&session.cookie()))
        .await;

    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        reply.header("content-type").as_deref(),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(reply.header("x-frame-options").as_deref(), Some("DENY"));
    assert_eq!(
        reply.header("x-content-type-options").as_deref(),
        Some("nosniff")
    );
    assert_authorize_headers(&reply, "page");
    let mut directives = reply.csp_directives();
    directives.sort();
    assert_eq!(
        directives,
        vec![
            "base-uri 'none'".to_string(),
            "default-src 'none'".to_string(),
            "form-action 'self' com.example.app:".to_string(),
            "frame-ancestors 'none'".to_string(),
        ]
    );
    fixture.finish().await;
}

#[tokio::test]
async fn la_cible_form_action_suit_la_redirect_uri_de_la_demande() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let cases = [
        (
            MULTI_PRIVATE_URI,
            "form-action 'self' com.example.multi:",
            "https://app.example.com",
        ),
        (
            MULTI_HTTPS_URI,
            "form-action 'self' https://app.example.com:8443",
            "com.example.multi",
        ),
    ];

    for (uri, expected, other) in cases {
        let reply = fixture
            .get(
                &authorize_uri(&valid_params(MULTI_CLIENT, uri)),
                Some(&session.cookie()),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{uri}");
        let directives = reply.csp_directives();
        assert!(
            directives.contains(&expected.to_string()),
            "{uri} : {directives:?}"
        );
        assert!(
            !reply
                .header("content-security-policy")
                .unwrap()
                .contains(other),
            "{uri} : {directives:?}"
        );
    }
    fixture.finish().await;
}

#[tokio::test]
async fn la_page_affiche_le_client_et_l_e_mail_sans_script_ni_style_avec_le_formulaire_attendu() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;

    let reply = fixture
        .get(&authorize_uri(&android_params()), Some(&session.cookie()))
        .await;

    let html = reply.text();
    let lowered = html.to_lowercase();
    assert!(html.contains(ANDROID_NAME), "{html}");
    assert!(html.contains(ALICE), "{html}");
    assert!(!lowered.contains("<script"), "{html}");
    assert!(!lowered.contains("<style"), "{html}");
    assert!(!lowered.contains("<link"), "{html}");
    assert!(!lowered.contains("style="), "{html}");
    assert!(lowered.contains("method=\"post\""), "{html}");
    assert!(
        html.contains(&format!("action=\"{AUTHORIZE_PATH}\"")),
        "{html}"
    );
    assert!(html.contains("value=\"allow\""), "{html}");
    assert!(html.contains("value=\"deny\""), "{html}");
    assert!(is_hex_token(&reply.request_id()), "{html}");
    fixture.finish().await;
}

#[tokio::test]
async fn le_nom_du_client_et_l_e_mail_sont_echappes() {
    let fixture = Fixture::with_oauth().await;
    let (id, session) = fixture.signed_in(ALICE).await;
    let hostile_email = "o'neil\"<i>x</i>@us300.fr";
    fixture
        .set_user_fields(id, doc! { "email": hostile_email })
        .await;

    let reply = fixture
        .get(
            &authorize_uri(&valid_params(MULTI_CLIENT, MULTI_PRIVATE_URI)),
            Some(&session.cookie()),
        )
        .await;

    assert_eq!(reply.status, StatusCode::OK);
    let html = reply.text();
    for raw in ["<b>", "\"Multi\"", "l'appli", "<i>", "o'neil", "neil\""] {
        assert!(!html.contains(raw), "{raw:?} non échappé : {html}");
    }
    assert!(html.contains("&lt;b&gt;"), "{html}");
    assert!(html.contains("&lt;i&gt;"), "{html}");
    fixture.finish().await;
}

#[tokio::test]
async fn la_page_n_emet_aucun_code() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;

    let reply = fixture
        .get(&authorize_uri(&android_params()), Some(&session.cookie()))
        .await;

    assert!(reply.header("location").is_none());
    let grant = fixture.grant_of(&reply.request_id()).await;
    assert_eq!(grant.get_str("status").unwrap(), "pending");
    assert!(!grant.contains_key("code_hash"), "{grant:?}");
    fixture.finish().await;
}

#[tokio::test]
async fn autoriser_redirige_vers_la_redirect_uri_avec_code_et_state_seulement() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let request_id = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;

    let reply = fixture.confirm(&session, &request_id, "allow").await;

    assert_eq!(reply.status, StatusCode::FOUND);
    assert_eq!(reply.redirect_keys(ANDROID_URI), vec!["code", "state"]);
    let code = reply.redirect_param(ANDROID_URI, "code").unwrap();
    assert!(is_hex_token(&code), "{code}");
    assert_eq!(
        reply.redirect_param(ANDROID_URI, "state").as_deref(),
        Some(STATE)
    );
    assert_authorize_headers(&reply, "allow");
    let grant = fixture.grant_of(&request_id).await;
    assert_eq!(grant.get_str("status").unwrap(), "confirmed");
    assert_eq!(
        grant.get_str("code_hash").unwrap(),
        hash_secure_token(&code)
    );
    fixture.finish().await;
}

#[tokio::test]
async fn refuser_redirige_avec_access_denied_et_state_sans_code() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let request_id = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;

    let reply = fixture.confirm(&session, &request_id, "deny").await;

    assert_error_redirect(&reply, ANDROID_URI, "access_denied", "deny");
    let grant = fixture.grant_of(&request_id).await;
    assert_eq!(grant.get_str("status").unwrap(), "consumed");
    assert!(!grant.contains_key("code_hash"), "{grant:?}");
    fixture.finish().await;
}

#[tokio::test]
async fn une_origine_differente_de_login_url_donne_403_sans_changement() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let request_id = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;
    let body = form(&[("request_id", request_id.as_str()), ("decision", "allow")]);

    for origin in [
        "https://evil.example",
        "https://autre.example.com",
        "null",
        "http://auth.example.com",
        "https://auth.example.com:444",
    ] {
        let reply = fixture
            .post_form(
                AUTHORIZE_ROUTE,
                Some(&session.cookie()),
                &body,
                &[("origin", origin)],
            )
            .await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "Origin {origin}");
        assert_eq!(reply.json()["error"], "forbidden", "Origin {origin}");
        assert!(reply.header("location").is_none(), "Origin {origin}");
        assert_authorize_headers(&reply, origin);
        assert_eq!(
            fixture.grant_status(&request_id).await,
            "pending",
            "Origin {origin}"
        );
    }
    fixture.finish().await;
}

#[tokio::test]
async fn l_origine_publique_de_login_url_est_acceptee() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let request_id = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;

    let reply = fixture
        .post_form(
            AUTHORIZE_ROUTE,
            Some(&session.cookie()),
            &form(&[("request_id", request_id.as_str()), ("decision", "allow")]),
            &[("origin", PUBLIC_ORIGIN)],
        )
        .await;

    assert_eq!(reply.status, StatusCode::FOUND);
    assert_eq!(reply.redirect_keys(ANDROID_URI), vec!["code", "state"]);
    fixture.finish().await;
}

#[tokio::test]
async fn un_content_type_absent_ou_autre_donne_400() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let request_id = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;
    let body = form(&[("request_id", request_id.as_str()), ("decision", "allow")]);

    for content_type in [
        None,
        Some("application/json"),
        Some("text/plain"),
        Some("multipart/form-data"),
    ] {
        let reply = fixture
            .post_raw(AUTHORIZE_ROUTE, content_type, &session.cookie(), &body)
            .await;
        assert_invalid_request(&reply, &format!("Content-Type {content_type:?}"));
    }
    assert_eq!(fixture.grant_status(&request_id).await, "pending");
    fixture.finish().await;
}

#[tokio::test]
async fn une_decision_invalide_ou_un_champ_manquant_ou_inconnu_donne_400() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let request_id = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;
    let id = request_id.as_str();
    let bodies = [
        form(&[("request_id", id), ("decision", "ALLOW")]),
        form(&[("request_id", id), ("decision", "")]),
        form(&[("request_id", id), ("decision", "yes")]),
        form(&[("request_id", id)]),
        form(&[("decision", "allow")]),
        form(&[
            ("request_id", id),
            ("decision", "allow"),
            ("decision", "deny"),
        ]),
        form(&[
            ("request_id", id),
            ("decision", "allow"),
            ("client_id", MULTI_CLIENT),
        ]),
        form(&[("request_id", id), ("decision", "allow"), ("inconnu", "1")]),
    ];

    for body in bodies {
        let reply = fixture
            .post_form(AUTHORIZE_ROUTE, Some(&session.cookie()), &body, &[])
            .await;
        assert_invalid_request(&reply, &body);
    }
    assert_eq!(fixture.grant_status(&request_id).await, "pending");
    fixture.finish().await;
}

#[tokio::test]
async fn une_demande_inconnue_donne_400() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;

    let reply = fixture
        .confirm(&session, &generate_secure_token(), "allow")
        .await;

    assert_invalid_request(&reply, "demande inconnue");
    fixture.finish().await;
}

#[tokio::test]
async fn une_demande_expiree_donne_400_sans_code() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let request_id = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;
    fixture.expire_grant(&request_id).await;

    for decision in ["allow", "deny"] {
        let reply = fixture.confirm(&session, &request_id, decision).await;
        assert_invalid_request(&reply, &format!("expirée, {decision}"));
    }
    let grant = fixture.grant_of(&request_id).await;
    assert_eq!(grant.get_str("status").unwrap(), "pending");
    assert!(!grant.contains_key("code_hash"), "{grant:?}");
    fixture.finish().await;
}

#[tokio::test]
async fn une_demande_deja_utilisee_donne_400() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let confirmed = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;
    let denied = fixture
        .open_request(&session, MULTI_CLIENT, MULTI_PRIVATE_URI)
        .await;
    assert_eq!(
        fixture.confirm(&session, &confirmed, "allow").await.status,
        StatusCode::FOUND
    );
    assert_eq!(
        fixture.confirm(&session, &denied, "deny").await.status,
        StatusCode::FOUND
    );

    for (request_id, decision) in [(&confirmed, "allow"), (&denied, "deny"), (&denied, "allow")] {
        let reply = fixture.confirm(&session, request_id, decision).await;
        assert_invalid_request(&reply, &format!("réutilisée, {decision}"));
    }
    assert_eq!(fixture.grant_status(&confirmed).await, "confirmed");
    assert_eq!(fixture.grant_status(&denied).await, "consumed");
    fixture.finish().await;
}

#[tokio::test]
async fn refuser_une_demande_deja_confirmee_donne_400_et_laisse_le_code_valable() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let request_id = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;
    let allowed = fixture.confirm(&session, &request_id, "allow").await;
    let code = allowed.redirect_param(ANDROID_URI, "code").unwrap();

    let reply = fixture.confirm(&session, &request_id, "deny").await;

    assert_invalid_request(&reply, "deny après allow");
    let grant = fixture.grant_of(&request_id).await;
    assert_eq!(grant.get_str("status").unwrap(), "confirmed");
    assert_eq!(
        grant.get_str("code_hash").unwrap(),
        hash_secure_token(&code)
    );
    fixture.finish().await;
}

#[tokio::test]
async fn la_demande_d_un_autre_utilisateur_donne_400() {
    let fixture = Fixture::with_oauth().await;
    let (_, alice) = fixture.signed_in(ALICE).await;
    let (_, bob) = fixture.signed_in(BOB).await;
    let request_id = fixture
        .open_request(&alice, ANDROID_CLIENT, ANDROID_URI)
        .await;

    for decision in ["allow", "deny"] {
        let reply = fixture.confirm(&bob, &request_id, decision).await;
        assert_invalid_request(&reply, &format!("autre utilisateur, {decision}"));
    }
    assert_eq!(fixture.grant_status(&request_id).await, "pending");
    fixture.finish().await;
}

#[tokio::test]
async fn une_confirmation_sans_session_web_valide_donne_400() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let request_id = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;
    let body = form(&[("request_id", request_id.as_str()), ("decision", "allow")]);
    let access_only = format!("{ACCESS_COOKIE}={}", session.access);
    let bearer = format!("Bearer {}", session.access);

    let cases = [
        ("sans cookie", None, vec![]),
        ("JWT seul", Some(access_only.as_str()), vec![]),
        (
            "Authorization seul",
            None,
            vec![("authorization", bearer.as_str())],
        ),
    ];
    for (case, cookie, extra) in cases {
        let reply = fixture
            .post_form(AUTHORIZE_ROUTE, cookie, &body, &extra)
            .await;
        assert_invalid_request(&reply, case);
    }
    assert_eq!(fixture.grant_status(&request_id).await, "pending");
    fixture.finish().await;
}

#[tokio::test]
async fn le_quota_de_confirmation_par_ip_depasse_donne_429_sans_ecriture() {
    let fixture = Fixture::with_confirmation_quota(2).await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let request_id = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;
    for _ in 0..2 {
        fixture
            .confirm(&session, &generate_secure_token(), "allow")
            .await;
    }

    let reply = fixture.confirm(&session, &request_id, "allow").await;

    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(reply.json()["error"], "too_many_requests");
    assert!(reply.header("location").is_none());
    assert_authorize_headers(&reply, "429");
    let grant = fixture.grant_of(&request_id).await;
    assert_eq!(grant.get_str("status").unwrap(), "pending");
    assert!(!grant.contains_key("code_hash"), "{grant:?}");
    fixture.finish().await;
}

#[tokio::test]
async fn un_get_portant_request_id_et_decision_ne_confirme_rien() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let request_id = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;
    let pair = |decision: &str| {
        vec![
            ("request_id".to_string(), request_id.clone()),
            ("decision".to_string(), decision.to_string()),
        ]
    };

    let bare = fixture
        .get(&authorize_uri(&pair("allow")), Some(&session.cookie()))
        .await;
    let mut other_client = valid_params(MULTI_CLIENT, MULTI_PRIVATE_URI);
    other_client.extend(pair("allow"));
    let as_new_authorize = fixture
        .get(&authorize_uri(&other_client), Some(&session.cookie()))
        .await;

    assert_invalid_request(&bare, "GET request_id seul");
    assert_eq!(as_new_authorize.status, StatusCode::OK);
    assert!(as_new_authorize.header("location").is_none());
    let grant = fixture.grant_of(&request_id).await;
    assert_eq!(grant.get_str("status").unwrap(), "pending");
    assert!(!grant.contains_key("code_hash"), "{grant:?}");
    fixture.finish().await;
}

#[tokio::test]
async fn une_nouvelle_demande_du_meme_client_remplace_l_ancienne_sans_toucher_un_autre_client() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let first = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;
    let other = fixture
        .open_request(&session, MULTI_CLIENT, MULTI_PRIVATE_URI)
        .await;
    let second = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;

    let replaced = fixture.confirm(&session, &first, "allow").await;
    let current = fixture.confirm(&session, &second, "allow").await;
    let untouched = fixture.confirm(&session, &other, "allow").await;

    assert_invalid_request(&replaced, "ancienne demande");
    assert_eq!(current.status, StatusCode::FOUND);
    assert_eq!(current.redirect_keys(ANDROID_URI), vec!["code", "state"]);
    assert_eq!(untouched.status, StatusCode::FOUND);
    assert_eq!(
        untouched.redirect_keys(MULTI_PRIVATE_URI),
        vec!["code", "state"]
    );
    fixture.finish().await;
}

#[tokio::test]
async fn ni_request_id_ni_code_ne_sont_stockes_en_clair() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let request_id = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;
    let pending_id = fixture
        .open_request(&session, MULTI_CLIENT, MULTI_PRIVATE_URI)
        .await;
    let allowed = fixture.confirm(&session, &request_id, "allow").await;
    let code = allowed.redirect_param(ANDROID_URI, "code").unwrap();

    let stored = format!("{:?}", fixture.grants().await);

    for secret in [&request_id, &pending_id, &code] {
        assert!(
            !stored.contains(secret.as_str()),
            "{secret} en clair : {stored}"
        );
    }
    assert!(stored.contains(&hash_secure_token(&request_id)), "{stored}");
    fixture.finish().await;
}

#[tokio::test]
async fn les_methodes_non_prevues_donnent_405_avec_les_en_tetes_communs() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;

    for method in [Method::PUT, Method::DELETE, Method::PATCH] {
        let reply = fixture
            .request(method.clone(), AUTHORIZE_ROUTE, &session.cookie())
            .await;
        assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
        assert_authorize_headers(&reply, method.as_str());
    }
    fixture.finish().await;
}

#[tokio::test]
async fn toutes_les_reponses_de_l_authorize_portent_no_store_et_no_referrer() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let cookie = session.cookie();
    let page = fixture
        .get(&authorize_uri(&android_params()), Some(&cookie))
        .await;
    let request_id = page.request_id();
    let denied_id = fixture
        .open_request(&session, MULTI_CLIENT, MULTI_PRIVATE_URI)
        .await;

    let replies = [
        ("200 page", page),
        (
            "302 login",
            fixture.get(&authorize_uri(&android_params()), None).await,
        ),
        (
            "302 erreur",
            fixture
                .get(
                    &authorize_uri(&with_param(android_params(), "response_type", "token")),
                    None,
                )
                .await,
        ),
        (
            "400 GET",
            fixture
                .get(
                    &authorize_uri(&without_param(android_params(), "client_id")),
                    None,
                )
                .await,
        ),
        (
            "400 POST",
            fixture
                .confirm(&session, &generate_secure_token(), "allow")
                .await,
        ),
        (
            "403",
            fixture
                .post_form(
                    AUTHORIZE_ROUTE,
                    Some(&cookie),
                    &form(&[("request_id", request_id.as_str()), ("decision", "allow")]),
                    &[("origin", "https://evil.example")],
                )
                .await,
        ),
        (
            "405",
            fixture.request(Method::PUT, AUTHORIZE_ROUTE, &cookie).await,
        ),
        (
            "302 allow",
            fixture.confirm(&session, &request_id, "allow").await,
        ),
        (
            "302 deny",
            fixture.confirm(&session, &denied_id, "deny").await,
        ),
    ];

    for (case, reply) in &replies {
        assert_authorize_headers(reply, case);
    }
    fixture.finish().await;
}

async fn web_flow_shape(fixture: &Fixture, prefix: &str) -> Vec<String> {
    let email = format!("web{}@us300.fr", prefix.replace('/', ""));
    fixture.user(&email).await;
    let login = fixture
        .send(
            Request::post(format!("{prefix}/login"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "email": email, "password": PASSWORD }).to_string(),
                ))
                .unwrap(),
        )
        .await;
    let refresh_value = login.cookie(REFRESH_COOKIE).expect("refresh posé");
    let refresh = fixture
        .send(
            Request::post(format!("{prefix}/refresh"))
                .header(header::COOKIE, format!("{REFRESH_COOKIE}={refresh_value}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    let rotated = refresh.cookie(REFRESH_COOKIE).expect("refresh tourné");
    let logout = fixture
        .send(
            Request::post(format!("{prefix}/logout"))
                .header(header::COOKIE, format!("{REFRESH_COOKIE}={rotated}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    let replay = fixture
        .send(
            Request::post(format!("{prefix}/refresh"))
                .header(header::COOKIE, format!("{REFRESH_COOKIE}={rotated}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    [login, refresh, logout, replay]
        .iter()
        .map(|reply| {
            let cookies: Vec<String> = reply
                .set_cookies()
                .iter()
                .map(|cookie| {
                    let (name, rest) = cookie.split_once('=').unwrap();
                    let (value, attributes) = rest.split_once(';').unwrap_or((rest, ""));
                    format!("{name}|vide={}|{attributes}", value.is_empty())
                })
                .collect();
            let keys: Vec<String> = reply
                .json()
                .as_object()
                .map(|object| object.keys().cloned().collect())
                .unwrap_or_default();
            format!("{}|{cookies:?}|{keys:?}", reply.status)
        })
        .collect()
}

#[tokio::test]
async fn login_refresh_et_logout_sont_identiques_avec_et_sans_section_oauth() {
    let without = Fixture::without_oauth().await;
    let with = Fixture::with_oauth().await;

    for prefix in ["", "/v1"] {
        let reference = web_flow_shape(&without, prefix).await;
        let observed = web_flow_shape(&with, prefix).await;
        assert_eq!(observed, reference, "préfixe {prefix:?}");
        assert!(reference[0].starts_with("200"), "{reference:?}");
    }
    without.finish().await;
    with.finish().await;
}
