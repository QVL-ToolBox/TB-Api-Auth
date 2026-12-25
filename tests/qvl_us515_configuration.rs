mod common;
mod qvl_us108_support;
mod qvl_us515_support;
mod us110;

use auth::{RunError, run};
use axum::http::StatusCode;
use common::*;
use mongodb::bson::oid::ObjectId;
use mongodb::bson::{Document, doc};
use qvl_us515_support::*;
use std::time::Duration;
use us110::{BASE_CONFIG, ConfigFile, TestEnvironment, mail_section, password_reset_section};

fn startup(content: &str) -> Result<(), RunError> {
    let _environment = TestEnvironment::with(&[]);
    let file = ConfigFile::write(content);
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(run(file.path(), PROJECT_VERSION))
}

fn with_section(section: &str) -> String {
    format!(
        "{BASE_CONFIG}{}{}\n[email_verification]\n{section}",
        mail_section(2525),
        password_reset_section("\"Maloe\"")
    )
}

fn assert_refused(content: &str, case: &str) {
    match startup(content) {
        Err(RunError::Config(error)) => println!("{case} : {error}"),
        other => panic!("{case} : refus de configuration attendu, obtenu {other:?}"),
    }
}

#[test]
fn la_section_sans_mail_est_refusee() {
    assert_refused(
        &format!("{BASE_CONFIG}{}", verification_section("")),
        "sans [mail]",
    );
}

#[test]
fn url_nom_de_produit_vides_et_corps_sans_lien_sont_refuses() {
    for (case, section) in [
        ("url vide", "url = \"\"\nproduct_name = \"Maloe\"\n"),
        ("url blanche", "url = \"   \"\nproduct_name = \"Maloe\"\n"),
        ("url absente", "product_name = \"Maloe\"\n"),
        (
            "product_name vide",
            "url = \"http://localhost/v\"\nproduct_name = \"\"\n",
        ),
        ("product_name absent", "url = \"http://localhost/v\"\n"),
        (
            "body sans {url}",
            "url = \"http://localhost/v\"\nproduct_name = \"Maloe\"\nbody = \"Bonjour\"\n",
        ),
    ] {
        assert_refused(&with_section(section), case);
    }
}

#[test]
fn une_section_valide_passe_la_configuration() {
    let result = startup(&with_section(
        "url = \"http://localhost/v\"\nproduct_name = \"Maloe\"\nbody = \"Ouvrez {url}\"\nsubject = \"Bienvenue\"\n",
    ));

    assert!(
        matches!(result, Err(ref error) if !matches!(error, RunError::Config(_))),
        "{result:?}"
    );
}

#[tokio::test]
async fn le_sujet_le_corps_et_les_valeurs_par_defaut_apparaissent_dans_le_mail() {
    let custom = verification_section(
        "subject = \"Bienvenue chez {product_name}\"\nbody = \"Valable {ttl_minutes} min : {url}\"\n",
    );
    for (section, subject, fragment) in [
        (
            verification_section(""),
            "Activez votre compte Maloe",
            VERIFY_URL,
        ),
        (custom, "Bienvenue chez Maloe", "Valable 1440 min : "),
    ] {
        let ctx = Ctx::with_section(&section).await;
        ctx.registered(EMAIL).await;

        let mail = ctx.outbox.lock().unwrap()[0].clone();

        assert_eq!(mail.subject, subject);
        assert!(mail.body.contains(fragment), "{}", mail.body);
        ctx.finish().await;
    }
}

#[tokio::test]
async fn admin_email_pose_sur_un_compte_a_verifier_ne_donne_pas_un_admin_actif_par_le_lien() {
    let database = format!("auth_test_us515_{}", ObjectId::new());
    let db = mongodb::Client::with_uri_str("mongodb://localhost:27017")
        .await
        .unwrap()
        .database(&database);
    let (port, outbox) = spawn_smtp_server().await;
    let content = full_config(port.get(), &verification_section(""));
    let state = build_state(&db, settings_for(&content)).await;
    assert_eq!(register_on(&state, EMAIL).await.status, StatusCode::CREATED);
    let token = wait_links(&outbox, VERIFY_URL, EMAIL, 1).await.remove(0);
    let listening = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
        .to_string();
    let uri = format!("mongodb://localhost:27017/{database}");
    let environment = TestEnvironment::with(&[
        ("MONGO_URI", Some(&uri)),
        ("PORT", Some(&listening)),
        ("ADMIN_EMAIL", Some(EMAIL)),
        ("ADMIN_PASSWORD", Some("Zq8!vT3#mLw9pR")),
    ]);
    let file = ConfigFile::write(&content);
    let path = file.path().to_string();
    let server = tokio::spawn(async move { run(&path, PROJECT_VERSION).await });
    let mut ready = false;
    for _ in 0..200 {
        assert!(
            !server.is_finished(),
            "le service s'est arrêté au démarrage"
        );
        if reqwest::get(format!("http://127.0.0.1:{listening}/ping"))
            .await
            .is_ok()
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "service injoignable");

    let response = send_json(
        &state,
        "/verify-email",
        serde_json::json!({ "token": token }),
    )
    .await;
    let user = db
        .collection::<Document>("users")
        .find_one(doc! { "email": EMAIL })
        .await
        .unwrap()
        .unwrap();
    server.abort();
    drop(environment);
    db.drop().await.unwrap();

    assert!(
        user.get_array("roles").unwrap().contains(&"admin".into()),
        "{user:?}"
    );
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_ne!(user.get_str("status").unwrap(), "active");
}
