mod common;
mod qvl_us111_support;

use auth::testing::AppState;
use axum::http::StatusCode;
use common::*;
use mongodb::Database;
use mongodb::bson::doc;
use mongodb::bson::oid::ObjectId;
use qvl_us111_support::*;

const SANS_MDP: &str = "sans-mot-de-passe@test.fr";
const TEMOIN: &str = "temoin@test.fr";

struct Scene {
    db: Database,
    state: AppState,
    reference: RawResponse,
}

impl Scene {
    async fn new() -> Self {
        let db = test_db().await;
        let state = prepared_state(&db).await;
        let reference = reference_wrong_password_response(&state, &db).await;
        Self {
            db,
            state,
            reference,
        }
    }

    async fn account_with_hash(&self, email: &str, stored: &StoredHash) -> ObjectId {
        let id = seed_active_user(&self.state, &self.db, email).await;
        store_hash(&self.db, id, stored).await;
        id
    }

    async fn assert_login_refused(&self, email: &str, password: &str, case: &str) {
        let response = login_raw(&self.state, email, password).await;
        assert_same_as_wrong_password(&self.reference, &response, case);
    }

    async fn assert_server_still_serves_valid_login(&self) {
        seed_active_user(&self.state, &self.db, TEMOIN).await;
        let response = login_raw(&self.state, TEMOIN, PASSWORD).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "login valide après la série"
        );
    }

    async fn drop(self) {
        self.db.drop().await.unwrap();
    }
}

fn candidate_passwords() -> Vec<&'static str> {
    vec![PASSWORD, WRONG_PASSWORD]
}

#[tokio::test]
async fn ac2_compte_cree_avec_password_hash_none_renvoie_le_meme_401_que_le_mauvais_mot_de_passe() {
    let scene = Scene::new().await;
    let id = seed_user_without_password(&scene.state, SANS_MDP).await;
    set_fields(&scene.db, id, doc! { "status": "active" }).await;

    for password in candidate_passwords() {
        scene
            .assert_login_refused(SANS_MDP, password, &format!("None, mdp {password:?}"))
            .await;
    }

    scene.assert_server_still_serves_valid_login().await;
    scene.drop().await;
}

#[tokio::test]
async fn s2_password_hash_absent_null_vide_ou_illisible_renvoie_le_meme_401_jamais_500() {
    let scene = Scene::new().await;

    for (index, stored) in every_unusable_hash().iter().enumerate() {
        let email = format!("hash-{index}@test.fr");
        scene.account_with_hash(&email, stored).await;
        for password in candidate_passwords() {
            scene
                .assert_login_refused(
                    &email,
                    password,
                    &format!("hash {}, mdp {password:?}", stored.label()),
                )
                .await;
        }
    }

    scene.assert_server_still_serves_valid_login().await;
    scene.drop().await;
}

#[tokio::test]
async fn s2_un_hash_illisible_n_est_jamais_ouvert_par_sa_propre_valeur_comme_mot_de_passe() {
    let scene = Scene::new().await;

    for (index, stored) in every_unusable_hash().iter().enumerate() {
        if let StoredHash::Value(value) = stored
            && !value.is_empty()
        {
            let email = format!("hash-soi-{index}@test.fr");
            scene.account_with_hash(&email, stored).await;
            scene
                .assert_login_refused(&email, value, &format!("hash {}", stored.label()))
                .await;
        }
    }

    scene.drop().await;
}

#[tokio::test]
async fn s3_compte_sans_mot_de_passe_renvoie_401_quel_que_soit_son_statut() {
    let scene = Scene::new().await;
    let statuses = ["active", "pending_validation", "disabled"];

    for (index, status) in statuses.iter().enumerate() {
        for (variant, stored) in [StoredHash::Absent, StoredHash::Null, StoredHash::Value("")]
            .iter()
            .enumerate()
        {
            let email = format!("statut-{index}-{variant}@test.fr");
            let id = scene.account_with_hash(&email, stored).await;
            set_fields(&scene.db, id, doc! { "status": *status }).await;
            for password in candidate_passwords() {
                scene
                    .assert_login_refused(
                        &email,
                        password,
                        &format!("statut {status}, hash {}, mdp {password:?}", stored.label()),
                    )
                    .await;
            }
        }
    }

    scene.drop().await;
}

#[tokio::test]
async fn s3_compte_sans_mot_de_passe_en_liste_blanche_renvoie_401_avec_ou_sans_appareil_connu() {
    let scene = Scene::new().await;
    let (user, secrets) = seed_whitelist_user(&scene.state, SANS_MDP, &["poste"]).await;
    let id = user.id.unwrap();
    set_fields(&scene.db, id, doc! { "status": "active" }).await;
    store_hash(&scene.db, id, &StoredHash::Null).await;
    let known_device = cookie_appareil(&secrets[0]);

    for password in candidate_passwords() {
        for cookie in [None, Some(known_device.as_str()), Some("ch_device=inconnu")] {
            let response = login_raw_with_cookie(&scene.state, SANS_MDP, password, cookie).await;
            assert_same_as_wrong_password(
                &scene.reference,
                &response,
                &format!("liste blanche, mdp {password:?}, cookie {cookie:?}"),
            );
        }
    }

    scene.drop().await;
}

#[tokio::test]
async fn temoin_un_compte_actif_avec_mot_de_passe_reste_ouvert_par_le_bon_mot_de_passe() {
    let scene = Scene::new().await;
    seed_active_user(&scene.state, &scene.db, SANS_MDP).await;

    let response = login_raw(&scene.state, SANS_MDP, PASSWORD).await;

    assert_eq!(response.status, StatusCode::OK);
    assert!(response.json()["access_token"].is_string());
    scene.drop().await;
}

#[tokio::test]
async fn temoin_un_compte_desactive_avec_mot_de_passe_garde_son_403_au_bon_mot_de_passe() {
    let scene = Scene::new().await;
    let id = seed_active_user(&scene.state, &scene.db, SANS_MDP).await;
    set_fields(&scene.db, id, doc! { "status": "disabled" }).await;

    let wrong = login_raw(&scene.state, SANS_MDP, WRONG_PASSWORD).await;
    let right = login_raw(&scene.state, SANS_MDP, PASSWORD).await;

    assert_same_as_wrong_password(&scene.reference, &wrong, "désactivé, mauvais mdp");
    assert_eq!(right.status, StatusCode::FORBIDDEN);
    scene.drop().await;
}

#[tokio::test]
async fn s2_email_inconnu_renvoie_le_meme_401_que_le_mauvais_mot_de_passe() {
    let scene = Scene::new().await;

    scene
        .assert_login_refused("inconnu@test.fr", PASSWORD, "email inconnu")
        .await;

    scene.drop().await;
}

#[tokio::test]
async fn s1_la_toute_premiere_requete_d_un_etat_neuf_sur_compte_sans_mot_de_passe_ne_panique_pas() {
    let db = test_db().await;
    let state = prepared_state(&db).await;
    let id = seed_user_without_password(&state, SANS_MDP).await;
    set_fields(&db, id, doc! { "status": "active" }).await;

    let first = login_raw(&state, SANS_MDP, PASSWORD).await;
    let unknown = login_raw(&state, "inconnu@test.fr", PASSWORD).await;

    assert_eq!(first.status, StatusCode::UNAUTHORIZED);
    assert_eq!(unknown.status, StatusCode::UNAUTHORIZED);
    assert_eq!(first.body, unknown.body);
    db.drop().await.unwrap();
}
