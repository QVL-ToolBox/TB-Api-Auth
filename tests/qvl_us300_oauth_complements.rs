mod common;
mod qvl_us111_support;
mod qvl_us300_support;
mod qvl_us301_support;

use auth::testing::generate_secure_token;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use mongodb::bson::doc;
use qvl_us300_support::*;
use qvl_us301_support::*;

const ALICE: &str = "alice@us300c.fr";
const BOB: &str = "bob@us300c.fr";

async fn assert_confirmation_refused(
    fixture: &Fixture,
    cookie: &str,
    request_id: &str,
    case: &str,
) {
    let reply = fixture
        .post_form(
            AUTHORIZE_ROUTE,
            Some(cookie),
            &form(&[("request_id", request_id), ("decision", "allow")]),
            &[],
        )
        .await;
    assert_invalid_request(&reply, case);
    assert_eq!(fixture.grant_status(request_id).await, "pending", "{case}");
}

#[tokio::test]
async fn la_confirmation_refuse_le_jeton_d_acces_de_a_avec_le_refresh_de_b() {
    let fixture = Fixture::with_oauth().await;
    let (_, alice) = fixture.signed_in(ALICE).await;
    let (_, bob) = fixture.signed_in(BOB).await;
    let request_id = fixture
        .open_request(&alice, ANDROID_CLIENT, ANDROID_URI)
        .await;

    assert_confirmation_refused(
        &fixture,
        &session_cookie(&alice.access, &bob.refresh),
        &request_id,
        "JWT de A + refresh de B",
    )
    .await;
    fixture.finish().await;
}

#[tokio::test]
async fn la_confirmation_refuse_un_refresh_revoque() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let request_id = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;
    let logout = fixture
        .send(
            Request::post("/logout")
                .header(header::COOKIE, session.cookie())
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(logout.status, StatusCode::OK);

    assert_confirmation_refused(&fixture, &session.cookie(), &request_id, "refresh révoqué").await;
    fixture.finish().await;
}

#[tokio::test]
async fn la_confirmation_refuse_un_refresh_expire() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let request_id = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;
    fixture.expire_refresh_tokens().await;

    assert_confirmation_refused(&fixture, &session.cookie(), &request_id, "refresh expiré").await;
    fixture.finish().await;
}

#[tokio::test]
async fn la_confirmation_refuse_un_refresh_inconnu() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let request_id = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;

    assert_confirmation_refused(
        &fixture,
        &session_cookie(&session.access, &generate_secure_token()),
        &request_id,
        "refresh inconnu",
    )
    .await;
    fixture.finish().await;
}

#[tokio::test]
async fn un_refresh_portant_un_client_id_n_est_pas_une_session_web() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let request_id = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;
    fixture
        .set_refresh_fields(&session.refresh, doc! { "client_id": ANDROID_CLIENT })
        .await;

    let page = fixture
        .get(&authorize_uri(&android_params()), Some(&session.cookie()))
        .await;

    assert_login_redirect(
        &page,
        &query_string(&android_params()),
        "GET famille native",
    );
    assert_confirmation_refused(
        &fixture,
        &session.cookie(),
        &request_id,
        "POST famille native",
    )
    .await;
    fixture.finish().await;
}

#[tokio::test]
async fn un_compte_desactive_entre_la_page_et_la_confirmation_recoit_access_denied_sans_code() {
    let fixture = Fixture::with_oauth().await;
    let (id, session) = fixture.signed_in(ALICE).await;
    let request_id = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;
    fixture
        .set_user_fields(id, doc! { "status": "disabled" })
        .await;

    let reply = fixture.confirm(&session, &request_id, "allow").await;

    assert_eq!(reply.status, StatusCode::FOUND, "{}", reply.text());
    assert_eq!(
        reply.redirect_params(ANDROID_URI),
        vec![
            ("error".to_string(), "access_denied".to_string()),
            ("state".to_string(), STATE.to_string())
        ]
    );
    assert_authorize_headers(&reply, "compte désactivé au POST");
    assert!(
        !fixture
            .grant_of(&request_id)
            .await
            .contains_key("code_hash")
    );
    fixture.finish().await;
}

#[tokio::test]
async fn deux_autorisations_concurrentes_de_la_meme_demande_donnent_un_seul_code() {
    let fixture = Fixture::with_oauth().await;
    let (_, session) = fixture.signed_in(ALICE).await;
    let request_id = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;

    let (first, second) = tokio::join!(
        fixture.confirm(&session, &request_id, "allow"),
        fixture.confirm(&session, &request_id, "allow")
    );

    let mut statuses = vec![first.status, second.status];
    statuses.sort();
    assert_eq!(statuses, vec![StatusCode::FOUND, StatusCode::BAD_REQUEST]);
    fixture.finish().await;
}

async fn authorize_journey_with_errors() -> Vec<String> {
    let fixture = Fixture::with_confirmation_quota(4).await;
    let (_, session) = fixture.signed_in(ALICE).await;
    fixture.get(&authorize_uri(&android_params()), None).await;
    fixture
        .get(
            &authorize_uri(&without_param(android_params(), "client_id")),
            Some(&session.cookie()),
        )
        .await;
    let request_id = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;
    fixture
        .post_form(
            AUTHORIZE_ROUTE,
            Some(&session.cookie()),
            &form(&[("request_id", request_id.as_str()), ("decision", "allow")]),
            &[("origin", "https://evil.example")],
        )
        .await;
    fixture
        .confirm(&session, &generate_secure_token(), "allow")
        .await;
    let code = fixture.code_for(&session, &request_id).await;
    let denied_id = fixture
        .open_request(&session, MULTI_CLIENT, MULTI_PRIVATE_URI)
        .await;
    fixture.confirm(&session, &denied_id, "deny").await;
    let limited_id = fixture
        .open_request(&session, MULTI_CLIENT, MULTI_PRIVATE_URI)
        .await;
    let limited = fixture.confirm(&session, &limited_id, "allow").await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    fixture.exchange(&code, None).await;
    fixture.finish().await;
    vec![
        session.access,
        session.refresh,
        request_id,
        denied_id,
        limited_id,
        code,
        CHALLENGE.to_string(),
        STATE.to_string(),
        VERIFIER.to_string(),
    ]
}

#[tokio::test]
async fn ni_l_autorisation_ni_la_confirmation_ni_l_echange_ne_journalisent_de_secret() {
    let (raw, secrets) = traced(authorize_journey_with_errors()).await;

    assert_no_secret_in(&raw, &secrets);
}

fn oauth_section(login_url: &str, authorize_path: &str, client: &str) -> String {
    format!(
        "{BASE_TOML}\n[oauth]\nlogin_url = {}\nauthorize_path = {}\n{client}",
        toml_string(login_url),
        toml_string(authorize_path)
    )
}

fn android_client() -> String {
    client_toml(ANDROID_CLIENT, &[ANDROID_URI])
}

fn named_client(raw_name: &str) -> String {
    format!(
        "\n[[oauth.clients]]\nclient_id = \"{ANDROID_CLIENT}\"\nname = {raw_name}\nredirect_uris = [\"{ANDROID_URI}\"]\n"
    )
}

fn in_production(toml: &str) -> String {
    format!("environment = \"prod\"\n{toml}")
}

#[test]
fn le_demarrage_refuse_les_login_url_invalides() {
    for login_url in [
        "https://auth.example.com/login?x=1",
        "https://auth.example.com/login#x",
        "https://user@auth.example.com/login",
        "https://Auth.Example.com/login",
        "https://[::1]/login",
        "https:///login",
        "/login",
        "ftp://auth.example.com/login",
    ] {
        assert_refused_at_startup(
            &oauth_section(login_url, AUTHORIZE_PATH, &android_client()),
            login_url,
        );
    }
}

#[test]
fn le_demarrage_refuse_une_login_url_en_http_hors_dev_et_l_accepte_en_dev() {
    let http = "http://auth.example.com/login";

    assert_refused_at_startup(
        &in_production(&oauth_section(http, AUTHORIZE_PATH, &android_client())),
        "http en prod",
    );
    assert_accepted_at_startup(
        &in_production(&oauth_section(LOGIN_URL, AUTHORIZE_PATH, &android_client())),
        "https en prod",
    );
    assert_accepted_at_startup(
        &oauth_section(http, AUTHORIZE_PATH, &android_client()),
        "http en dev",
    );
}

#[test]
fn le_demarrage_refuse_les_authorize_path_invalides() {
    for path in [
        "api/auth/v1/oauth/authorize",
        "//evil.example/authorize",
        "/api/authorize?x=1",
        "/api/authorize#x",
        "/api/%2e%2e/authorize",
        "/api\\authorize",
        "/api/oauth authorize",
        "",
    ] {
        assert_refused_at_startup(&oauth_section(LOGIN_URL, path, &android_client()), path);
    }
}

#[test]
fn le_demarrage_refuse_les_noms_de_client_invalides() {
    let too_long = format!("\"{}\"", "n".repeat(65));
    for raw_name in [
        "\"\"",
        "\"   \"",
        too_long.as_str(),
        "\"Nom\\u0007\"",
        "\"Nom\\nsuite\"",
    ] {
        assert_refused_at_startup(
            &oauth_section(LOGIN_URL, AUTHORIZE_PATH, &named_client(raw_name)),
            raw_name,
        );
    }
    let longest = format!("\"{}\"", "n".repeat(64));
    assert_accepted_at_startup(
        &oauth_section(LOGIN_URL, AUTHORIZE_PATH, &named_client(&longest)),
        "nom de 64 caractères",
    );
}
