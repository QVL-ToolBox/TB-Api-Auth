mod common;
mod qvl_us108_support;
mod qvl_us515_support;
mod us110;

use axum::http::StatusCode;
use qvl_us515_support::*;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use us110::closed_local_port;

const SUBJECT_MARKER: &str = "SUJET-CONFIDENTIEL-515";
const BODY_MARKER: &str = "CORPS-CONFIDENTIEL-515";

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl Write for Logs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn les_journaux_ne_contiennent_ni_token_ni_email_ni_contenu_de_mail() {
    let logs = Logs::default();
    let writer = logs.clone();
    tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || writer.clone())
        .init();
    let section = verification_section(&format!(
        "subject = \"{SUBJECT_MARKER}\"\nbody = \"{BODY_MARKER} {{url}}\"\n"
    ));
    let ctx = Ctx::with_section(&section).await;
    let (_, first) = ctx.registered(EMAIL).await;
    ctx.login(EMAIL).await;
    ctx.resend(EMAIL).await;
    let second = ctx.wait_links(EMAIL, 2).await.pop().unwrap();
    ctx.resend("inconnu@maloe.test").await;
    ctx.resend("mal-forme-515").await;
    ctx.verify(&first).await;
    assert_eq!(ctx.verify(&second).await.status, StatusCode::OK);
    ctx.verify(&second).await;

    let closed = closed_local_port().await;
    let broken = build_state(&ctx.db, settings_for(&full_config(closed, &section))).await;
    let created = register_on(&broken, "panne@maloe.test").await;
    send_json(
        &broken,
        "/verify-email/resend",
        serde_json::json!({ "email": "panne@maloe.test" }),
    )
    .await;
    tokio::time::sleep(Duration::from_secs(8)).await;

    let text = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
    ctx.finish().await;
    println!("inscription SMTP fermé : {}", created.status);
    println!("journaux ({} octets) :\n{text}", text.len());
    assert!(
        text.contains("\"level\":\"ERROR\""),
        "échec d'envoi non journalisé"
    );
    for secret in [
        first.as_str(),
        second.as_str(),
        "token=",
        EMAIL,
        "panne@maloe.test",
        "inconnu@maloe.test",
        "mal-forme-515",
        SUBJECT_MARKER,
        BODY_MARKER,
    ] {
        assert!(!text.contains(secret), "{secret} journalisé");
    }
}
