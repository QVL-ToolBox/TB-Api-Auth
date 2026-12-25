mod common;
mod qvl_us108_support;
mod qvl_us515_support;
mod us110;

use auth::testing::{
    AppState, CLIENT_IP_HEADER, EmailQuotaConfig, RateLimitRule, build_email_verification_mailer,
    build_password_reset_mailer, router,
};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::*;
use http_body_util::BodyExt;
use qvl_us515_support::*;
use serde_json::{Value, json};
use std::time::Duration;
use tower::ServiceExt;

const FORGOT: &str = "/password/forgot";
const IP_A: &str = "203.0.113.5";
const IP_B: &str = "203.0.113.6";
const KNOWN: &str = "connu@test.fr";

#[derive(Debug)]
struct Answer {
    status: StatusCode,
    headers: Vec<String>,
    retry_after: Option<u64>,
    body: String,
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
        .map(|value| value.to_str().unwrap().parse().unwrap());
    let mut headers: Vec<String> = response
        .headers()
        .keys()
        .map(|name| name.to_string())
        .collect();
    headers.sort();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    Answer {
        status,
        headers,
        retry_after,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

async fn forgot(state: &AppState, ip: &str, email: &str) -> Answer {
    call(state, FORGOT, ip, json!({ "email": email })).await
}

async fn accept(state: &AppState, ip: &str, prefix: &str, count: usize) {
    for index in 0..count {
        let answer = forgot(state, ip, &format!("{prefix}{index}@test.fr")).await;
        assert_eq!(
            answer.status,
            StatusCode::ACCEPTED,
            "{prefix} {index} : {answer:?}"
        );
    }
}

fn assert_limited(answer: &Answer, case: &str) {
    assert_eq!(
        answer.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{case} : {answer:?}"
    );
    let seconds = answer.retry_after.expect("Retry-After");
    assert!((1..=86_400).contains(&seconds), "{case} : {seconds}");
}

#[tokio::test]
async fn la_vingt_et_unieme_demande_d_une_ip_est_refusee_quel_que_soit_l_email() {
    let db = test_db().await;
    let (state, outbox) = test_state_with_outbox(&db).await;
    seed_user(&state, KNOWN, Default::default()).await;
    accept(&state, IP_A, "a", 20).await;

    let known = forgot(&state, IP_A, KNOWN).await;
    let unknown = forgot(&state, IP_A, "inconnu@test.fr").await;
    let versioned = call(
        &state,
        "/v1/password/forgot",
        IP_A,
        json!({ "email": KNOWN }),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    assert_limited(&known, "connu");
    assert_limited(&unknown, "inconnu");
    assert_limited(&versioned, "v1");
    assert_eq!(known.body, unknown.body);
    assert_eq!(known.headers, unknown.headers);
    assert!(
        known
            .retry_after
            .unwrap()
            .abs_diff(unknown.retry_after.unwrap())
            <= 1
    );
    assert!(outbox.lock().unwrap().is_empty());
    assert_eq!(
        forgot(&state, IP_B, KNOWN).await.status,
        StatusCode::ACCEPTED
    );
    db.drop().await.unwrap();
}

#[tokio::test]
async fn les_ipv6_sont_comptees_par_reseau_64() {
    let db = test_db().await;
    let state = test_state(&db).await;
    for index in 0..20 {
        let ip = format!("2001:db8:1:2::{}", index + 1);
        accept(&state, &ip, &format!("v{index}-"), 1).await;
    }

    let same = forgot(&state, "2001:db8:1:2:ffff:ffff:ffff:ffff", KNOWN).await;
    let other = forgot(&state, "2001:db8:1:3::1", KNOWN).await;

    assert_limited(&same, "même /64");
    assert_eq!(other.status, StatusCode::ACCEPTED, "{other:?}");
    db.drop().await.unwrap();
}

#[tokio::test]
async fn les_compteurs_de_mot_de_passe_oublie_et_d_activation_sont_separes() {
    let ctx = Ctx::new().await;
    let mut settings = settings_for(&full_config(ctx.port, &verification_section("")));
    settings.rate_limit.forgot_ip = RateLimitRule {
        max: 2,
        window: Duration::from_secs(900),
    };
    let reset = build_password_reset_mailer(&settings.config).unwrap();
    let verification = build_email_verification_mailer(&settings.config).unwrap();
    let state = AppState::new(settings, ctx.db.clone(), reset, password_checker())
        .with_email_verification_mailer(verification)
        .with_email_quota(&EmailQuotaConfig {
            per_ip: generous(2),
            global: generous(100),
        });
    let resend = |ip: &'static str, email: &'static str| {
        call(
            &state,
            "/verify-email/resend",
            ip,
            json!({ "email": email }),
        )
    };

    accept(&state, IP_A, "a", 2).await;
    assert_limited(&forgot(&state, IP_A, KNOWN).await, "forgot épuisé");
    for email in ["r1@test.fr", "r2@test.fr"] {
        assert_eq!(resend(IP_A, email).await.status, StatusCode::ACCEPTED);
    }
    assert_limited(&resend(IP_A, "r3@test.fr").await, "activation épuisée");

    for email in ["s1@test.fr", "s2@test.fr"] {
        assert_eq!(resend(IP_B, email).await.status, StatusCode::ACCEPTED);
    }
    assert_limited(&resend(IP_B, "s3@test.fr").await, "activation épuisée");
    accept(&state, IP_B, "b", 2).await;
    ctx.finish().await;
}

#[tokio::test]
async fn un_refus_par_ip_et_email_ne_consomme_pas_la_limite_par_ip() {
    let db = test_db().await;
    let mut settings = us110::load_settings(us110::BASE_CONFIG, &[]).unwrap();
    settings.rate_limit = test_rate_limit();
    settings.rate_limit.forgot_ip.max = 5;
    let reset = build_password_reset_mailer(&settings.config).unwrap();
    let state = AppState::new(settings, db.clone(), reset, password_checker());
    for _ in 0..3 {
        assert_eq!(
            forgot(&state, IP_A, KNOWN).await.status,
            StatusCode::ACCEPTED
        );
    }
    for _ in 0..10 {
        assert_limited(&forgot(&state, IP_A, KNOWN).await, "IP et email");
    }

    accept(&state, IP_A, "autre", 2).await;
    assert_limited(&forgot(&state, IP_A, "sixieme@test.fr").await, "IP");
    db.drop().await.unwrap();
}
