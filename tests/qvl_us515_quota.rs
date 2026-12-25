mod common;
mod qvl_us108_support;
mod qvl_us515_support;
mod us110;

use auth::run;
use auth::testing::{
    AppState, CLIENT_IP_HEADER, DEFAULT_TERMS_VERSION, EmailQuotaConfig, RateLimitRule,
    build_email_verification_mailer, build_password_reset_mailer, router,
};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::*;
use http_body_util::BodyExt;
use mongodb::bson::Document;
use mongodb::bson::oid::ObjectId;
use qvl_us515_support::*;
use serde_json::{Value, json};
use std::time::Duration;
use tower::ServiceExt;
use us110::{ConfigFile, TestEnvironment};

const REGISTER: &str = "/register";
const RESEND: &str = "/verify-email/resend";
const IP_A: &str = "203.0.113.5";
const IP_B: &str = "203.0.113.6";
const IP_C: &str = "203.0.113.7";
const WINDOW_SECS: u64 = 86_400;
const IP_MAX_VARIABLE: &str = "AUTH_RATE_LIMIT_EMAIL_IP_MAX";
const IP_WINDOW_VARIABLE: &str = "AUTH_RATE_LIMIT_EMAIL_IP_WINDOW_SECS";
const GLOBAL_MAX_VARIABLE: &str = "AUTH_RATE_LIMIT_EMAIL_GLOBAL_MAX";
const GLOBAL_WINDOW_VARIABLE: &str = "AUTH_RATE_LIMIT_EMAIL_GLOBAL_WINDOW_SECS";
const VARIABLES: [&str; 4] = [
    IP_MAX_VARIABLE,
    IP_WINDOW_VARIABLE,
    GLOBAL_MAX_VARIABLE,
    GLOBAL_WINDOW_VARIABLE,
];

#[derive(Debug)]
struct Answer {
    status: StatusCode,
    retry_after: Option<String>,
    body: String,
}

fn rule(max: u32) -> RateLimitRule {
    RateLimitRule {
        max,
        window: Duration::from_secs(WINDOW_SECS),
    }
}

fn register_body(email: &str, password: &str) -> Value {
    json!({
        "name": "Nouvelle",
        "email": email,
        "password": password,
        "accepted_terms_version": DEFAULT_TERMS_VERSION,
    })
}

async fn call(state: &AppState, path: &str, ip: &str, body: Value) -> Answer {
    let request = Request::post(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header(CLIENT_IP_HEADER, ip)
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = router(state.clone())
        .oneshot(with_connect_info(request))
        .await
        .unwrap();
    let status = response.status();
    let retry_after = response
        .headers()
        .get(header::RETRY_AFTER)
        .map(|value| value.to_str().unwrap().to_string());
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    Answer {
        status,
        retry_after,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

async fn register_from(state: &AppState, ip: &str, email: &str) -> Answer {
    call(state, REGISTER, ip, register_body(email, PASSWORD)).await
}

async fn resend_from(state: &AppState, ip: &str, email: &str) -> Answer {
    call(state, RESEND, ip, json!({ "email": email })).await
}

async fn limited(per_ip: u32, global: u32) -> (Ctx, AppState) {
    let ctx = Ctx::new().await;
    let state = ctx.state.clone().with_email_quota(&EmailQuotaConfig {
        per_ip: rule(per_ip),
        global: rule(global),
    });
    (ctx, state)
}

async fn accounts(ctx: &Ctx) -> u64 {
    ctx.db
        .collection::<Document>("users")
        .count_documents(Document::new())
        .await
        .unwrap()
}

async fn mails(ctx: &Ctx) -> usize {
    tokio::time::sleep(Duration::from_millis(500)).await;
    ctx.outbox.lock().unwrap().len()
}

fn assert_limited(answer: &Answer, case: &str) {
    assert_eq!(
        answer.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{case} : {answer:?}"
    );
    let seconds: u64 = answer
        .retry_after
        .as_deref()
        .unwrap_or_else(|| panic!("{case} : Retry-After absent"))
        .parse()
        .unwrap();
    assert!((1..=WINDOW_SECS).contains(&seconds), "{case} : {seconds}");
}

#[tokio::test]
async fn au_dela_de_la_limite_par_ip_aucun_compte_n_est_cree_ni_mail_envoye() {
    let (ctx, state) = limited(3, 100).await;
    for index in 0..3 {
        let answer = register_from(&state, IP_A, &format!("ip{index}@maloe.test")).await;
        assert_eq!(answer.status, StatusCode::CREATED);
    }

    let answer = register_from(&state, IP_A, "trop@maloe.test").await;

    assert_limited(&answer, "4e inscription");
    println!("429 observé : {answer:?}");
    assert_eq!(accounts(&ctx).await, 3);
    assert_eq!(mails(&ctx).await, 3);
    assert_eq!(
        register_from(&state, IP_B, "autre@maloe.test").await.status,
        StatusCode::CREATED
    );
    ctx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn des_inscriptions_simultanees_ne_depassent_pas_la_limite() {
    let (ctx, state) = limited(5, 100).await;
    let tasks: Vec<_> = (0..20)
        .map(|index| {
            let state = state.clone();
            tokio::spawn(async move {
                register_from(&state, IP_A, &format!("rafale{index}@maloe.test"))
                    .await
                    .status
            })
        })
        .collect();
    let mut created = 0;
    for task in tasks {
        if task.await.unwrap() == StatusCode::CREATED {
            created += 1;
        }
    }

    assert_eq!(created, 5);
    assert_eq!(accounts(&ctx).await, 5);
    ctx.finish().await;
}

#[tokio::test]
async fn le_quota_est_partage_entre_inscription_et_renvoi_y_compris_versionnes() {
    let (ctx, state) = limited(2, 100).await;
    assert_eq!(
        register_from(&state, IP_A, EMAIL).await.status,
        StatusCode::CREATED
    );
    assert_eq!(
        resend_from(&state, IP_A, EMAIL).await.status,
        StatusCode::ACCEPTED
    );
    let sent = mails(&ctx).await;

    assert_limited(&resend_from(&state, IP_A, EMAIL).await, "renvoi");
    assert_limited(
        &register_from(&state, IP_A, "b@maloe.test").await,
        "inscription",
    );
    assert_limited(
        &call(
            &state,
            "/v1/register",
            IP_A,
            register_body("c@maloe.test", PASSWORD),
        )
        .await,
        "v1 register",
    );
    assert_limited(
        &call(
            &state,
            "/v1/verify-email/resend",
            IP_A,
            json!({ "email": EMAIL }),
        )
        .await,
        "v1 resend",
    );

    assert_eq!(mails(&ctx).await, sent);
    assert_eq!(accounts(&ctx).await, 1);
    ctx.finish().await;
}

#[tokio::test]
async fn la_limite_globale_bloque_toutes_les_ip() {
    let (ctx, state) = limited(10, 3).await;
    assert_eq!(
        register_from(&state, IP_A, EMAIL).await.status,
        StatusCode::CREATED
    );
    assert_eq!(
        resend_from(&state, IP_B, EMAIL).await.status,
        StatusCode::ACCEPTED
    );
    assert_eq!(
        register_from(&state, IP_C, "c@maloe.test").await.status,
        StatusCode::CREATED
    );
    let sent = mails(&ctx).await;

    assert_limited(
        &register_from(&state, "203.0.113.8", "d@maloe.test").await,
        "register",
    );
    assert_limited(&resend_from(&state, "203.0.113.9", EMAIL).await, "resend");

    assert_eq!(accounts(&ctx).await, 2);
    assert_eq!(mails(&ctx).await, sent);
    ctx.finish().await;
}

#[tokio::test]
async fn une_ip_bloquee_ne_consomme_pas_la_limite_globale() {
    let (ctx, state) = limited(2, 4).await;
    for index in 0..2 {
        resend_from(&state, IP_A, &format!("a{index}@maloe.test")).await;
    }
    for index in 0..10 {
        assert_limited(
            &resend_from(&state, IP_A, &format!("bloque{index}@maloe.test")).await,
            "bloquée",
        );
    }

    for index in 0..2 {
        let answer = resend_from(&state, IP_B, &format!("b{index}@maloe.test")).await;
        assert_eq!(answer.status, StatusCode::ACCEPTED, "{answer:?}");
    }
    assert_limited(&resend_from(&state, IP_C, "c@maloe.test").await, "global");
    ctx.finish().await;
}

#[tokio::test]
async fn une_requete_invalide_ne_consomme_rien() {
    let (ctx, state) = limited(1, 1).await;
    for _ in 0..3 {
        for (path, body) in [
            (REGISTER, register_body("pas-un-email", PASSWORD)),
            (REGISTER, register_body(EMAIL, "faible")),
            (RESEND, json!({ "email": "pas-un-email" })),
            (RESEND, json!({})),
        ] {
            let answer = call(&state, path, IP_A, body.clone()).await;
            assert!(
                answer.status.is_client_error() && answer.status != StatusCode::TOO_MANY_REQUESTS,
                "{path} {body} : {answer:?}"
            );
        }
    }

    let answer = register_from(&state, IP_A, EMAIL).await;

    assert_eq!(answer.status, StatusCode::CREATED, "{answer:?}");
    ctx.finish().await;
}

#[tokio::test]
async fn le_429_du_renvoi_est_identique_que_le_compte_existe_ou_non() {
    let (ctx, state) = limited(1, 100).await;
    assert_eq!(
        register_from(&state, IP_A, EMAIL).await.status,
        StatusCode::CREATED
    );

    let known = resend_from(&state, IP_A, EMAIL).await;
    let unknown = resend_from(&state, IP_A, "inconnu@maloe.test").await;

    assert_limited(&known, "connu");
    assert_limited(&unknown, "inconnu");
    assert_eq!(known.body, unknown.body);
    let gap = known.retry_after.unwrap().parse::<i64>().unwrap()
        - unknown.retry_after.unwrap().parse::<i64>().unwrap();
    assert!(gap.abs() <= 1, "{gap}");
    ctx.finish().await;
}

#[tokio::test]
async fn les_adresses_ipv6_et_ipv4_mappees_sont_regroupees_comme_prevu() {
    let (ctx, state) = limited(1, 100).await;
    for (index, (first, same, other)) in [
        (
            "2001:db8:1:2::1",
            "2001:db8:1:2:ffff:ffff:ffff:9",
            "2001:db8:1:3::1",
        ),
        ("198.51.100.1", "::ffff:198.51.100.1", "::ffff:198.51.100.2"),
        ("::ffff:192.0.2.1", "192.0.2.1", "192.0.2.2"),
    ]
    .into_iter()
    .enumerate()
    {
        let email = |suffix: &str| format!("{suffix}{index}@maloe.test");
        let accepted = resend_from(&state, first, &email("x")).await;
        assert_eq!(accepted.status, StatusCode::ACCEPTED, "{first}");
        assert_limited(&resend_from(&state, same, &email("y")).await, same);
        let separate = resend_from(&state, other, &email("z")).await;
        assert_eq!(separate.status, StatusCode::ACCEPTED, "{other}");
    }
    ctx.finish().await;
}

#[tokio::test]
async fn sans_section_l_inscription_n_a_aucune_limite() {
    let ctx = Ctx::new().await;
    let former = ctx
        .without_section()
        .await
        .with_email_quota(&EmailQuotaConfig {
            per_ip: rule(1),
            global: rule(1),
        });
    let settings = settings_for(&full_config(ctx.port, ""));
    let reset = build_password_reset_mailer(&settings.config).unwrap();
    let verification = build_email_verification_mailer(&settings.config).unwrap();
    let defaults = AppState::new(settings, ctx.db.clone(), reset, password_checker())
        .with_email_verification_mailer(verification);

    for (label, state) in [("petit quota", former), ("défauts", defaults)] {
        for index in 0..15 {
            let email = format!("{}{index}@maloe.test", label.len());
            let answer = register_from(&state, IP_A, &email).await;
            assert_eq!(
                answer.status,
                StatusCode::CREATED,
                "{label} {index} : {answer:?}"
            );
        }
    }
    ctx.finish().await;
}

struct Service {
    base: String,
    database: mongodb::Database,
    server: tokio::task::JoinHandle<Result<(), auth::RunError>>,
    _environment: TestEnvironment,
    _file: ConfigFile,
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

impl Service {
    async fn launch(section: &str, variables: &[(&str, &str)]) -> Self {
        let name = format!("auth_test_us515_{}", ObjectId::new());
        let uri = format!("mongodb://localhost:27017/{name}");
        let port = free_port().to_string();
        let (smtp, _) = spawn_smtp_server().await;
        let mut overrides: Vec<(&str, Option<&str>)> =
            vec![("MONGO_URI", Some(&uri)), ("PORT", Some(&port))];
        for variable in VARIABLES {
            let value = variables
                .iter()
                .find(|(candidate, _)| *candidate == variable)
                .map(|(_, value)| *value);
            overrides.push((variable, value));
        }
        let environment = TestEnvironment::with(&overrides);
        let file = ConfigFile::write(&full_config(smtp.get(), section));
        let path = file.path().to_string();
        Self {
            base: format!("http://127.0.0.1:{port}"),
            database: mongodb::Client::with_uri_str("mongodb://localhost:27017")
                .await
                .unwrap()
                .database(&name),
            server: tokio::spawn(async move { run(&path, PROJECT_VERSION).await }),
            _environment: environment,
            _file: file,
        }
    }

    async fn ready(&self) {
        for _ in 0..200 {
            assert!(!self.server.is_finished(), "le service s'est arrêté");
            if reqwest::get(format!("{}/ping", self.base)).await.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("service injoignable");
    }

    async fn post(&self, path: &str, ip: &str, body: Value) -> (u16, Option<u64>) {
        let response = reqwest::Client::new()
            .post(format!("{}{path}", self.base))
            .header(CLIENT_IP_HEADER, ip)
            .json(&body)
            .send()
            .await
            .unwrap();
        let retry = response
            .headers()
            .get("retry-after")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse().ok());
        (response.status().as_u16(), retry)
    }

    async fn register(&self, ip: &str, email: &str) -> (u16, Option<u64>) {
        self.post(REGISTER, ip, register_body(email, PASSWORD))
            .await
    }

    async fn stop(self) {
        self.server.abort();
        let _ = self.server.await;
        self.database.drop().await.unwrap();
    }
}

#[tokio::test]
async fn les_valeurs_par_defaut_sont_10_par_ip_et_100_au_total_sur_24_heures() {
    let service = Service::launch(&verification_section(""), &[]).await;
    service.ready().await;
    for ip in 0..10 {
        let address = format!("198.51.100.{ip}");
        for index in 0..10 {
            let email = format!("d{ip}-{index}@maloe.test");
            let status = if index % 2 == 0 {
                service.register(&address, &email).await.0
            } else {
                service
                    .post(RESEND, &address, json!({ "email": email }))
                    .await
                    .0
            };
            assert!(status == 201 || status == 202, "{ip}/{index} : {status}");
        }
        if ip == 0 {
            let (status, retry) = service.register(&address, "onzieme@maloe.test").await;
            assert_eq!(status, 429);
            let retry = retry.expect("Retry-After");
            println!("Retry-After par IP par défaut : {retry}");
            assert!((8_000..=WINDOW_SECS).contains(&retry), "{retry}");
        }
    }

    let (status, retry) = service.register("192.0.2.200", "cent-un@maloe.test").await;
    service.stop().await;

    assert_eq!(status, 429);
    let retry = retry.expect("Retry-After");
    println!("Retry-After global par défaut : {retry}");
    assert!((1..=WINDOW_SECS).contains(&retry));
}

#[tokio::test]
async fn les_variables_d_environnement_reglent_les_deux_limites() {
    for (variables, ips, window) in [
        (
            [(IP_MAX_VARIABLE, "2"), (IP_WINDOW_VARIABLE, "50")],
            [IP_A, IP_A, IP_A],
            50,
        ),
        (
            [(GLOBAL_MAX_VARIABLE, "2"), (GLOBAL_WINDOW_VARIABLE, "70")],
            [IP_A, IP_B, IP_C],
            70,
        ),
    ] {
        let service = Service::launch(&verification_section(""), &variables).await;
        service.ready().await;
        let mut answers = Vec::new();
        for (index, ip) in ips.into_iter().enumerate() {
            answers.push(service.register(ip, &format!("e{index}@maloe.test")).await);
        }
        service.stop().await;

        assert_eq!(answers[0].0, 201, "{variables:?}");
        assert_eq!(answers[1].0, 201, "{variables:?}");
        assert_eq!(answers[2].0, 429, "{variables:?}");
        let retry = answers[2].1.expect("Retry-After");
        assert!((1..=window).contains(&retry), "{variables:?} : {retry}");
    }
}

async fn startup_outcome(section: &str, variable: &str, value: &str) -> String {
    let service = Service::launch(section, &[(variable, value)]).await;
    for _ in 0..100 {
        if service.server.is_finished() {
            break;
        }
        if reqwest::get(format!("{}/ping", service.base)).await.is_ok() {
            service.stop().await;
            return "démarré".to_string();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let Service {
        server, database, ..
    } = service;
    let outcome = server.await.unwrap();
    database.drop().await.unwrap();
    format!("refusé : {}", outcome.expect_err("arrêt sans erreur"))
}

#[tokio::test]
async fn une_variable_d_environnement_invalide_refuse_le_demarrage() {
    let mut accepted = Vec::new();
    for variable in VARIABLES {
        for value in ["abc", "-1", "1.5"] {
            let outcome = startup_outcome(&verification_section(""), variable, value).await;
            println!("OBSERVATION {variable}={value} : {outcome}");
            if !outcome.starts_with("refusé") {
                accepted.push(format!("{variable}={value}"));
            }
        }
        for value in ["0", ""] {
            let outcome = startup_outcome(&verification_section(""), variable, value).await;
            println!("OBSERVATION {variable}={value:?} : {outcome}");
        }
    }
    let outcome = startup_outcome("", IP_MAX_VARIABLE, "abc").await;
    println!("OBSERVATION sans section, {IP_MAX_VARIABLE}=abc : {outcome}");

    assert!(accepted.is_empty(), "démarrage accepté : {accepted:?}");
}
