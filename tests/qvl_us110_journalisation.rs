mod common;
mod us110;

use auth::run;
use auth::testing::{AppState, build_password_reset_mailer, router};
use axum::http::StatusCode;
use common::{PROJECT_VERSION, password_checker, post_json, seed_user, test_db};
use serde_json::Value;
use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use us110::{
    BASE_CONFIG, ConfigFile, MAIL_PASSWORD_VARIABLE, TestEnvironment, closed_local_port,
    load_settings, mail_section, password_reset_section,
};

const KNOWN_EMAIL: &str = "martin@maloe.test";
const UNKNOWN_EMAIL: &str = "fantome@maloe.test";
const SMTP_USER: &str = "no-reply@maloe.test";
const SMTP_PASSWORD: &str = "mot-de-passe-smtp-ultra-secret";
const LOG_WAIT: Duration = Duration::from_secs(20);

type LogBuffer = Arc<Mutex<Vec<u8>>>;

struct BufferWriter(LogBuffer);

impl Write for BufferWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn captured_logs() -> &'static LogBuffer {
    static BUFFER: OnceLock<LogBuffer> = OnceLock::new();
    BUFFER.get_or_init(|| {
        let buffer: LogBuffer = Arc::new(Mutex::new(Vec::new()));
        let writer_buffer = buffer.clone();
        tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || BufferWriter(writer_buffer.clone()))
            .init();
        buffer
    })
}

struct LogCursor {
    start: usize,
}

impl LogCursor {
    fn now() -> Self {
        Self {
            start: captured_logs().lock().unwrap().len(),
        }
    }

    fn text(&self) -> String {
        let bytes = captured_logs().lock().unwrap();
        String::from_utf8_lossy(&bytes[self.start..]).into_owned()
    }

    fn entries(&self) -> Vec<Value> {
        self.text()
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()
    }

    fn entries_at_level(&self, level: &str) -> Vec<Value> {
        self.entries()
            .into_iter()
            .filter(|entry| entry["level"] == level)
            .collect()
    }

    fn wait_for_level(&self, level: &str) -> Vec<Value> {
        let deadline = Instant::now() + LOG_WAIT;
        while Instant::now() < deadline {
            let entries = self.entries_at_level(level);
            if !entries.is_empty() {
                return entries;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!(
            "aucun log {level} apres {LOG_WAIT:?} ; logs : {}",
            self.text()
        );
    }
}

fn mongo_uri_for(database: &str) -> String {
    format!("mongodb://localhost:27017/{database}")
}

fn drop_database(runtime: &tokio::runtime::Runtime, database: &str) {
    runtime.block_on(async {
        mongodb::Client::with_uri_str("mongodb://localhost:27017")
            .await
            .unwrap()
            .database(database)
            .drop()
            .await
            .unwrap();
    });
}

fn warnings_while_starting(content: &str) -> Vec<Value> {
    let cursor = LogCursor::now();
    let database = format!(
        "qvl_us110_demarrage_{}",
        mongodb::bson::oid::ObjectId::new()
    );
    let uri = mongo_uri_for(&database);
    let file = ConfigFile::write(content);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let warnings = {
        let _environment = TestEnvironment::with(&[("MONGO_URI", Some(&uri))]);
        let server = runtime.spawn(run(file.path().to_string().leak(), PROJECT_VERSION));
        let warnings = cursor.wait_for_level("WARN");
        server.abort();
        warnings
    };
    drop_database(&runtime, &database);
    runtime.shutdown_timeout(Duration::from_secs(2));
    warnings
}

#[test]
fn sans_section_mail_un_warn_est_emis_au_demarrage() {
    captured_logs();

    let warnings = warnings_while_starting(BASE_CONFIG);

    assert!(!warnings.is_empty());
    println!("WARN observes au demarrage : {warnings:?}");
}

fn unreachable_smtp_config(port: u16) -> String {
    format!(
        "{BASE_CONFIG}{}user = \"{SMTP_USER}\"\ntimeout_secs = 5\n{}",
        mail_section(port),
        password_reset_section("\"Maloë\"")
    )
}

async fn state_with_unreachable_smtp(db: &mongodb::Database, port: u16) -> AppState {
    let settings = load_settings(
        &unreachable_smtp_config(port),
        &[(MAIL_PASSWORD_VARIABLE, Some(SMTP_PASSWORD))],
    )
    .expect("configuration valide");
    let mailer = build_password_reset_mailer(&settings.config).expect("mailer constructible");
    let state = AppState::new(settings, db.clone(), mailer, password_checker());
    state.users.ensure_indexes().await.unwrap();
    state.reset_tokens.ensure_indexes().await.unwrap();
    state
}

async fn expected_mail_error_display(port: u16) -> String {
    let config = missive::MailConfig::new(
        "127.0.0.1",
        missive::TlsMode::Plaintext,
        "Maloe <no-reply@maloe.test>",
    )
    .with_port(std::num::NonZeroU16::new(port).unwrap())
    .with_credentials(SMTP_USER, SMTP_PASSWORD);
    let mailer = missive::Mailer::new(&config, missive::Environment::Dev).unwrap();
    mailer
        .send(KNOWN_EMAIL, "sujet", missive::Body::Text("corps"))
        .await
        .expect_err("le SMTP ferme doit faire echouer l'envoi")
        .to_string()
}

#[test]
fn smtp_injoignable_repond_202_sans_detail_et_ne_logue_que_le_display_de_mail_error() {
    captured_logs();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let port = runtime.block_on(closed_local_port());
    let db = runtime.block_on(test_db());
    let state = runtime.block_on(state_with_unreachable_smtp(&db, port));
    runtime.block_on(seed_user(&state, KNOWN_EMAIL, HashMap::new()));
    let expected_error = runtime.block_on(expected_mail_error_display(port));
    let cursor = LogCursor::now();

    let known = runtime.block_on(post_json(
        router(state.clone()),
        "/password/forgot",
        &format!(r#"{{"email": "{KNOWN_EMAIL}"}}"#),
        &[],
    ));
    let errors = cursor.wait_for_level("ERROR");
    let unknown = runtime.block_on(post_json(
        router(state),
        "/password/forgot",
        &format!(r#"{{"email": "{UNKNOWN_EMAIL}"}}"#),
        &[],
    ));
    let logs = cursor.text();
    runtime.block_on(async { db.drop().await }).unwrap();

    assert_eq!(known.status, StatusCode::ACCEPTED);
    assert_eq!(known.body, unknown.body);
    assert!(
        !known.body.to_string().contains("127.0.0.1"),
        "corps : {}",
        known.body
    );
    assert!(
        !known.body.to_string().contains(&port.to_string()),
        "corps : {}",
        known.body
    );
    assert!(
        !logs.contains(SMTP_PASSWORD),
        "mot de passe dans les logs : {logs}"
    );
    assert!(
        !logs.contains(KNOWN_EMAIL),
        "adresse complete dans les logs : {logs}"
    );
    assert!(
        !logs.contains("token="),
        "lien de reinitialisation dans les logs : {logs}"
    );
    let logged_errors: Vec<&Value> = errors
        .iter()
        .map(|entry| &entry["fields"]["error"])
        .collect();
    assert!(
        logged_errors
            .iter()
            .all(|error| *error == &Value::String(expected_error.clone())),
        "attendu le seul Display de MailError ({expected_error}) ; logs ERROR : {errors:?}"
    );
}
