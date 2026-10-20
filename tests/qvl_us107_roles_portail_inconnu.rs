mod us107_support;

use mongodb::bson::{DateTime, Document, doc, oid::ObjectId};
use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock};
use us107_support::*;

const SERVICE_VERSION: &str = "4.5.6-depot-mince";

#[derive(Clone)]
struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

impl Write for CapturedLogs {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn captured_logs() -> &'static CapturedLogs {
    static LOGS: OnceLock<CapturedLogs> = OnceLock::new();
    LOGS.get_or_init(|| {
        let logs = CapturedLogs(Arc::new(Mutex::new(Vec::new())));
        let writer = logs.clone();
        tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || writer.clone())
            .init();
        logs
    })
}

fn log_offset() -> usize {
    captured_logs().0.lock().unwrap().len()
}

fn warn_lines_since(offset: usize) -> Vec<String> {
    let bytes = captured_logs().0.lock().unwrap()[offset..].to_vec();
    String::from_utf8_lossy(&bytes)
        .lines()
        .filter(|line| line.contains("\"level\":\"WARN\""))
        .map(str::to_string)
        .collect()
}

fn unknown_portal_warn_lines_since(offset: usize) -> Vec<String> {
    warn_lines_since(offset)
        .into_iter()
        .filter(|line| {
            let entry: serde_json::Value = serde_json::from_str(line).unwrap_or_default();
            let message = entry["fields"]["message"]
                .as_str()
                .unwrap_or_default()
                .to_lowercase();
            ["portail", "portal", "rôle", "role"]
                .iter()
                .any(|subject| message.contains(subject))
        })
        .collect()
}

fn legacy_role(name: &str, portal: &str, kind: &str) -> Document {
    doc! {
        "_id": ObjectId::new(),
        "name": name,
        "portal": portal,
        "kind": kind,
        "created_at": DateTime::from_millis(1_700_000_000_000),
    }
}

#[tokio::test]
async fn decision_roles_d_un_portail_inconnu_conserves_avec_warn_et_roles_manquants_crees() {
    captured_logs();
    let database_name = unique_database_name();
    let roles = database(&database_name)
        .await
        .collection::<Document>("roles");
    let legacy_portal = legacy_role("legacy", "legacy", "portal");
    let legacy_sub = legacy_role("archiviste", "legacy", "sub");
    roles
        .insert_many([legacy_portal.clone(), legacy_sub.clone()])
        .await
        .unwrap();
    let offset = log_offset();

    let service = RunningService::start(
        &ConfigSpec::custhome().with_portal("compta", "qvl-api-compta"),
        &database_name,
        SERVICE_VERSION,
    )
    .await;

    let warnings = unknown_portal_warn_lines_since(offset);
    assert!(
        !warnings.is_empty(),
        "aucun WARN emis au demarrage pour le portail inconnu"
    );
    for kept in [&legacy_portal, &legacy_sub] {
        let stored = roles
            .find_one(doc! { "_id": kept.get_object_id("_id").unwrap() })
            .await
            .unwrap();
        assert_eq!(
            stored.as_ref(),
            Some(kept),
            "role historique modifie ou supprime"
        );
    }
    for portal in ["admin", "home", "drive", "budgy", "maloe", "compta"] {
        let created = roles
            .find_one(doc! { "name": portal, "portal": portal, "kind": "portal" })
            .await
            .unwrap();
        assert!(created.is_some(), "role portail {portal} non cree");
    }
    service.stop().await;
}

#[tokio::test]
async fn decision_le_warn_du_portail_inconnu_n_apparait_pas_sans_portail_inconnu() {
    captured_logs();
    let offset = log_offset();

    let service = RunningService::start(
        &ConfigSpec::custhome(),
        &unique_database_name(),
        SERVICE_VERSION,
    )
    .await;

    let unknown_portal_warnings = unknown_portal_warn_lines_since(offset);
    assert!(
        unknown_portal_warnings.is_empty(),
        "WARN de portail ou de role inconnu inattendu : {unknown_portal_warnings:?}"
    );
    service.stop().await;
}

fn spec_with_compta() -> ConfigSpec {
    ConfigSpec::custhome().with_portal("compta", "qvl-api-compta")
}

#[tokio::test]
async fn demarrage_refuse_quand_un_role_sub_en_base_porte_le_nom_d_un_portail_ajoute() {
    captured_logs();
    let database_name = unique_database_name();
    let db = database(&database_name).await;
    db.collection::<Document>("roles")
        .insert_one(legacy_role("compta", "drive", "sub"))
        .await
        .unwrap();

    let outcome = startup_outcome_on_database(&spec_with_compta(), &database_name).await;

    db.drop().await.unwrap();
    match outcome {
        Some(Err(auth::RunError::PortalRoleNameTaken { .. })) => {}
        Some(Err(other)) => panic!("erreur inattendue : {other}"),
        Some(Ok(())) => panic!("run termine sans erreur"),
        None => panic!("demarrage accepte malgre le role sub compta"),
    }
}

#[tokio::test]
async fn demarrage_refuse_laisse_le_role_sub_homonyme_intact() {
    captured_logs();
    let database_name = unique_database_name();
    let db = database(&database_name).await;
    let roles = db.collection::<Document>("roles");
    let sub = legacy_role("compta", "drive", "sub");
    roles.insert_one(sub.clone()).await.unwrap();

    startup_outcome_on_database(&spec_with_compta(), &database_name).await;

    let stored: Vec<Document> = {
        let mut cursor = roles.find(doc! { "name": "compta" }).await.unwrap();
        let mut found = Vec::new();
        while cursor.advance().await.unwrap() {
            found.push(cursor.deserialize_current().unwrap());
        }
        found
    };
    db.drop().await.unwrap();
    assert_eq!(stored, vec![sub]);
}

#[tokio::test]
async fn demarrage_accepte_quand_le_role_portail_du_meme_portail_existe_deja() {
    captured_logs();
    let database_name = unique_database_name();
    let db = database(&database_name).await;
    db.collection::<Document>("roles")
        .insert_one(legacy_role("compta", "compta", "portal"))
        .await
        .unwrap();

    let service = RunningService::start(&spec_with_compta(), &database_name, SERVICE_VERSION).await;

    let (status, _) = service.get_json("/ping", None).await;
    assert_eq!(status, 200);
    service.stop().await;
}

#[tokio::test]
async fn redemarrage_sur_la_meme_base_est_idempotent() {
    captured_logs();
    let database_name = unique_database_name();
    let first = RunningService::start(&spec_with_compta(), &database_name, SERVICE_VERSION).await;
    first.shutdown().await;

    let second = RunningService::start(&spec_with_compta(), &database_name, SERVICE_VERSION).await;

    let roles = second.database.collection::<Document>("roles");
    for portal in ["admin", "home", "drive", "budgy", "maloe", "compta"] {
        let count = roles
            .count_documents(doc! { "name": portal })
            .await
            .unwrap();
        assert_eq!(count, 1, "role {portal} present {count} fois");
    }
    second.stop().await;
}
