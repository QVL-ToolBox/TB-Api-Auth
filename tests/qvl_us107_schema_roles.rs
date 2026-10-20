mod us107_support;

use mongodb::bson::{Bson, DateTime, Document, doc, oid::ObjectId};
use us107_support::*;

const VERSION: &str = "1.0.0-us107";

const ROLES_SHAPE_BEFORE_US107: &str = r#"[
  {"_id": "<objectid>", "name": {"string": "admin"}, "portal": {"string": "admin"}, "kind": {"string": "portal"}, "created_at": "<datetime>"},
  {"_id": "<objectid>", "name": {"string": "budgy"}, "portal": {"string": "budgy"}, "kind": {"string": "portal"}, "created_at": "<datetime>"},
  {"_id": "<objectid>", "name": {"string": "drive"}, "portal": {"string": "drive"}, "kind": {"string": "portal"}, "created_at": "<datetime>"},
  {"_id": "<objectid>", "name": {"string": "editor"}, "portal": {"string": "admin"}, "kind": {"string": "sub"}, "created_at": "<datetime>"},
  {"_id": "<objectid>", "name": {"string": "home"}, "portal": {"string": "home"}, "kind": {"string": "portal"}, "created_at": "<datetime>"},
  {"_id": "<objectid>", "name": {"string": "lecteur"}, "portal": {"string": "drive"}, "kind": {"string": "sub"}, "created_at": "<datetime>"},
  {"_id": "<objectid>", "name": {"string": "maloe"}, "portal": {"string": "maloe"}, "kind": {"string": "portal"}, "created_at": "<datetime>"}
]"#;

const FIELD_ORDER_BEFORE_US107: [&str; 5] = ["_id", "name", "portal", "kind", "created_at"];

async fn stored_roles(service: &RunningService) -> Vec<Document> {
    let mut cursor = service
        .database
        .collection::<Document>("roles")
        .find(doc! {})
        .sort(doc! { "name": 1 })
        .await
        .unwrap();
    let mut roles = Vec::new();
    while cursor.advance().await.unwrap() {
        roles.push(cursor.deserialize_current().unwrap());
    }
    roles
}

async fn service_with_two_sub_roles() -> RunningService {
    let service =
        RunningService::start(&ConfigSpec::custhome(), &unique_database_name(), VERSION).await;
    let token = service.admin_token().await;
    assert_eq!(
        service
            .create_role(&token, "editor", "admin")
            .await
            .as_u16(),
        201
    );
    assert_eq!(
        service
            .create_role(&token, "lecteur", "drive")
            .await
            .as_u16(),
        201
    );
    service
}

fn historical_role(name: &str, portal: &str, kind: &str) -> Document {
    doc! {
        "_id": ObjectId::new(),
        "name": name,
        "portal": portal,
        "kind": kind,
        "created_at": DateTime::from_millis(1_650_000_000_000),
    }
}

#[tokio::test]
async fn ac5_les_roles_crees_ont_la_meme_forme_bson_qu_avant_us107() {
    let service = service_with_two_sub_roles().await;

    let shape: serde_json::Value = stored_roles(&service)
        .await
        .into_iter()
        .map(|role| bson_shape(Bson::Document(role)))
        .collect();

    let expected: serde_json::Value = serde_json::from_str(ROLES_SHAPE_BEFORE_US107).unwrap();
    assert_eq!(shape, expected);
    service.stop().await;
}

#[tokio::test]
async fn ac5_les_champs_des_roles_crees_gardent_l_ordre_d_avant_us107() {
    let service = service_with_two_sub_roles().await;

    for role in stored_roles(&service).await {
        let keys: Vec<&str> = role.keys().map(String::as_str).collect();
        assert_eq!(keys, FIELD_ORDER_BEFORE_US107, "ordre des champs : {role}");
    }
    service.stop().await;
}

#[tokio::test]
async fn ac5_un_role_deja_en_base_garde_exactement_sa_forme_apres_demarrage_et_lecture() {
    let database_name = unique_database_name();
    let roles = database(&database_name)
        .await
        .collection::<Document>("roles");
    let existing = [
        historical_role("drive", "drive", "portal"),
        historical_role("lecteur", "drive", "sub"),
        historical_role("superviseur", "admin", "sub"),
    ];
    roles.insert_many(existing.clone()).await.unwrap();

    let service = RunningService::start(&ConfigSpec::custhome(), &database_name, VERSION).await;
    let token = service.admin_token().await;
    let (status, _) = service.get_json("/roles", Some(&token)).await;

    assert_eq!(status, 200);
    for role in &existing {
        let stored = roles
            .find_one(doc! { "_id": role.get_object_id("_id").unwrap() })
            .await
            .unwrap();
        assert_eq!(stored.as_ref(), Some(role));
    }
    service.stop().await;
}

#[tokio::test]
async fn ac5_un_role_deja_en_base_est_relu_par_l_api_avec_son_portail_et_son_type() {
    let database_name = unique_database_name();
    let roles = database(&database_name)
        .await
        .collection::<Document>("roles");
    roles
        .insert_one(historical_role("lecteur", "drive", "sub"))
        .await
        .unwrap();

    let service = RunningService::start(&ConfigSpec::custhome(), &database_name, VERSION).await;
    let token = service.admin_token().await;
    let (status, body) = service.get_json("/roles", Some(&token)).await;

    assert_eq!(status, 200);
    let listed = body
        .as_array()
        .expect("liste des roles")
        .iter()
        .find(|role| role["name"] == "lecteur")
        .unwrap_or_else(|| panic!("role historique absent de GET /roles : {body}"))
        .clone();
    assert_eq!(listed["portal"], "drive");
    assert_eq!(listed["kind"], "sub");
    service.stop().await;
}
