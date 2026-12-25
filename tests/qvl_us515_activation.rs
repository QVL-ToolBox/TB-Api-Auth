mod common;
mod qvl_us108_support;
mod qvl_us111_support;
mod qvl_us300_support;
mod qvl_us301_support;
mod qvl_us515_support;
mod us110;

use auth::testing::{Settings, router};
use axum::http::{Method, StatusCode};
use common::*;
use mongodb::bson::{DateTime, Document, doc};
use qvl_us108_support::*;
use qvl_us300_support::{ANDROID_CLIENT, ANDROID_URI, Fixture, Session, oauth_config};
use qvl_us515_support::*;
use std::time::Duration;

fn assert_error(response: &TestResponse, status: StatusCode, error: &str, case: &str) {
    assert_eq!(response.status, status, "{case} : {}", response.body);
    assert_eq!(response.body["error"], error, "{case}");
}

#[tokio::test]
async fn sans_section_l_inscription_et_la_connexion_restent_inchangees() {
    let ctx = Ctx::with_section("").await;

    let response = ctx.register(EMAIL).await;
    tokio::time::sleep(Duration::from_millis(400)).await;

    assert_eq!(response.status, StatusCode::CREATED);
    assert_eq!(response.body["email_verification_required"], false);
    assert!(ctx.outbox.lock().unwrap().is_empty());
    assert_error(
        &ctx.login(EMAIL).await,
        StatusCode::FORBIDDEN,
        "account_pending",
        "connexion",
    );
    let id = ctx.id_of(EMAIL).await;
    assert!(!ctx.document(id).await.contains_key("email_verification"));
    for path in [
        "/verify-email",
        "/verify-email/resend",
        "/v1/verify-email",
        "/v1/verify-email/resend",
    ] {
        let response = ctx
            .post(path, serde_json::json!({ "token": "x", "email": EMAIL }))
            .await;
        assert_eq!(response.status, StatusCode::NOT_FOUND, "{path}");
    }
    let admin = ctx.admin().await;
    ctx.set_status(&admin, id, "active").await;
    assert_eq!(ctx.login(EMAIL).await.status, StatusCode::OK);
    ctx.finish().await;
}

#[tokio::test]
async fn l_inscription_envoie_un_lien_et_le_lien_ouvre_la_connexion_sans_changer_les_roles() {
    let ctx = Ctx::new().await;

    let response = ctx.register(EMAIL).await;
    assert_eq!(response.status, StatusCode::CREATED);
    assert_eq!(response.body["email_verification_required"], true);
    assert!(response.body["user_id"].is_string());
    let token = ctx.wait_links(EMAIL, 1).await.remove(0);
    let id = ctx.id_of(EMAIL).await;
    let roles_before = ctx.document(id).await.get_array("roles").unwrap().clone();
    assert_eq!(roles_before, vec![DEFAULT_ROLE.into()]);
    assert_error(
        &ctx.login(EMAIL).await,
        StatusCode::FORBIDDEN,
        "email_not_verified",
        "avant",
    );

    let verified = ctx.verify(&token).await;

    assert_eq!(verified.status, StatusCode::OK, "{}", verified.body);
    assert_eq!(ctx.status_of(id).await, "active");
    assert_eq!(
        ctx.document(id).await.get_array("roles").unwrap(),
        &roles_before
    );
    assert_eq!(ctx.login(EMAIL).await.status, StatusCode::OK);
    ctx.finish().await;
}

#[tokio::test]
async fn les_routes_versionnees_activent_aussi_le_compte() {
    let ctx = Ctx::new().await;
    let (id, _) = ctx.registered(EMAIL).await;

    let resent = ctx
        .post(
            "/v1/verify-email/resend",
            serde_json::json!({ "email": EMAIL }),
        )
        .await;
    assert_eq!(resent.status, StatusCode::ACCEPTED);
    let token = ctx.wait_links(EMAIL, 2).await.pop().unwrap();
    let verified = ctx
        .post("/v1/verify-email", serde_json::json!({ "token": token }))
        .await;

    assert_eq!(verified.status, StatusCode::OK);
    assert_eq!(ctx.status_of(id).await, "active");
    ctx.finish().await;
}

#[tokio::test]
async fn la_duree_de_vie_par_defaut_est_de_1440_minutes_et_suit_la_configuration() {
    for (extra, minutes) in [("", 1440_i64), ("ttl_minutes = 5\n", 5)] {
        let ctx = Ctx::with_section(&verification_section(extra)).await;
        let before = DateTime::now().timestamp_millis();
        let (id, _) = ctx.registered(EMAIL).await;
        let after = DateTime::now().timestamp_millis();

        let expires = ctx
            .document(id)
            .await
            .get_document("email_verification")
            .unwrap()
            .get_datetime("expires_at")
            .unwrap()
            .timestamp_millis();

        assert!(expires >= before + minutes * 60_000 - 1000, "{minutes} min");
        assert!(expires <= after + minutes * 60_000 + 1000, "{minutes} min");
        ctx.finish().await;
    }
}

#[tokio::test]
async fn un_token_faux_expire_deja_utilise_ou_remplace_est_refuse() {
    let ctx = Ctx::new().await;
    let (id, first) = ctx.registered(EMAIL).await;

    ctx.assert_refused("", "vide").await;
    ctx.assert_refused("faux", "faux").await;
    ctx.assert_refused(&"a".repeat(64), "faux de bonne forme")
        .await;
    ctx.assert_refused(&format!("{first}x"), "altéré").await;

    ctx.db
        .collection::<Document>("users")
        .update_one(
            doc! { "_id": id },
            doc! { "$set": { "email_verification.expires_at": DateTime::from_millis(DateTime::now().timestamp_millis() - 1000) } },
        )
        .await
        .unwrap();
    ctx.assert_refused(&first, "expiré").await;
    assert_error(
        &ctx.login(EMAIL).await,
        StatusCode::FORBIDDEN,
        "email_not_verified",
        "expiré",
    );

    assert_eq!(ctx.resend(EMAIL).await.status, StatusCode::ACCEPTED);
    let second = ctx.wait_links(EMAIL, 2).await.pop().unwrap();
    assert_eq!(ctx.resend(EMAIL).await.status, StatusCode::ACCEPTED);
    let third = ctx.wait_links(EMAIL, 3).await.pop().unwrap();
    ctx.assert_refused(&second, "remplacé par un renvoi").await;
    assert_eq!(ctx.verify(&third).await.status, StatusCode::OK);
    ctx.assert_refused(&third, "déjà utilisé").await;
    assert_eq!(ctx.status_of(id).await, "active");
    ctx.finish().await;
}

#[tokio::test]
async fn les_tokens_de_reinitialisation_et_d_activation_ne_sont_pas_interchangeables() {
    let ctx = Ctx::new().await;
    let (id, activation) = ctx.registered(EMAIL).await;
    let forgot = ctx
        .post("/password/forgot", serde_json::json!({ "email": EMAIL }))
        .await;
    assert_eq!(forgot.status, StatusCode::ACCEPTED);
    let reset = wait_links(&ctx.outbox, RESET_URL, EMAIL, 1).await.remove(0);

    ctx.assert_refused(&reset, "token de reset").await;
    let crossed = ctx
        .post(
            "/password/reset",
            serde_json::json!({ "token": activation, "new_password": "Example-New-Strong-1" }),
        )
        .await;
    assert_eq!(crossed.status, StatusCode::BAD_REQUEST, "{}", crossed.body);

    let applied = ctx
        .post(
            "/password/reset",
            serde_json::json!({ "token": reset, "new_password": "Example-New-Strong-1" }),
        )
        .await;
    assert_eq!(applied.status, StatusCode::OK, "{}", applied.body);
    assert_eq!(ctx.status_of(id).await, "pending_validation");
    assert_error(
        &ctx.login_with(EMAIL, "Example-New-Strong-1").await,
        StatusCode::FORBIDDEN,
        "email_not_verified",
        "après reset",
    );
    ctx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn deux_activations_simultanees_ne_reussissent_qu_une_fois() {
    let ctx = Ctx::new().await;
    for round in 0..30 {
        let email = format!("double{round}@maloe.test");
        let (_, token) = ctx.registered(&email).await;
        let tasks: Vec<_> = (0..2)
            .map(|_| {
                let state = ctx.state.clone();
                let body = serde_json::json!({ "token": token });
                tokio::spawn(async move { send_json(&state, "/verify-email", body).await.status })
            })
            .collect();
        let mut statuses = Vec::new();
        for task in tasks {
            statuses.push(task.await.unwrap().as_u16());
        }
        statuses.sort();
        assert_eq!(statuses, vec![200, 400], "tour {round}");
    }
    ctx.finish().await;
}

#[tokio::test]
async fn le_renvoi_est_neutre_et_n_envoie_qu_au_compte_a_verifier() {
    let ctx = Ctx::new().await;
    let admin = ctx.admin().await;
    let manual_state = ctx.without_section().await;
    assert_eq!(
        register_on(&manual_state, "manuel@maloe.test").await.status,
        StatusCode::CREATED
    );
    let (active, token) = ctx.registered("actif@maloe.test").await;
    assert_eq!(ctx.verify(&token).await.status, StatusCode::OK);
    assert_eq!(ctx.status_of(active).await, "active");
    let (disabled, _) = ctx.registered("coupe@maloe.test").await;
    ctx.set_status(&admin, disabled, "disabled").await;
    ctx.registered(EMAIL).await;
    let before = ctx.outbox.lock().unwrap().len();

    let mut answers = Vec::new();
    for email in [
        "inconnu@maloe.test",
        "actif@maloe.test",
        "coupe@maloe.test",
        "manuel@maloe.test",
        EMAIL,
    ] {
        let response = ctx.resend(email).await;
        answers.push((response.status, response.body.to_string()));
    }
    ctx.wait_links(EMAIL, 2).await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    println!("réponse du renvoi : {:?}", answers[0]);
    assert!(
        answers.iter().all(|answer| answer == &answers[0]),
        "{answers:?}"
    );
    assert_eq!(answers[0].0, StatusCode::ACCEPTED);
    let outbox = ctx.outbox.lock().unwrap().clone();
    assert_eq!(outbox.len(), before + 1, "{outbox:?}");
    assert_eq!(outbox.last().unwrap().to, EMAIL);
    ctx.finish().await;
}

#[tokio::test]
async fn le_renvoi_au_dela_du_quota_repond_429_pour_un_compte_connu_comme_inconnu() {
    let ctx = Ctx::new().await;
    ctx.registered(EMAIL).await;
    let mut settings: Settings = settings_for(&full_config(ctx.port, &verification_section("")));
    settings.rate_limit.forgot = generous(3);
    let state = build_state(&ctx.db, settings).await;

    let mut seen = Vec::new();
    for email in [EMAIL, "inconnu@maloe.test"] {
        let mut statuses = Vec::new();
        for _ in 0..4 {
            let response = send_json(
                &state,
                "/verify-email/resend",
                serde_json::json!({ "email": email }),
            )
            .await;
            statuses.push(response.status.as_u16());
        }
        seen.push(statuses);
    }

    assert_eq!(seen[0], vec![202, 202, 202, 429]);
    assert_eq!(seen[1], vec![202, 202, 202, 429]);
    ctx.finish().await;
}

#[tokio::test]
async fn le_renvoi_refuse_un_email_mal_forme() {
    let ctx = Ctx::new().await;

    for body in [
        r#"{"email": "pas-un-email"}"#,
        r#"{"email": ""}"#,
        r#"{"email": "a@"}"#,
        r#"{}"#,
        "pas du json",
    ] {
        let response =
            post_json(router(ctx.state.clone()), "/verify-email/resend", body, &[]).await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "{body}");
    }
    ctx.finish().await;
}

#[tokio::test]
async fn un_statut_pose_par_un_admin_annule_le_lien_et_le_renvoi() {
    for (statuses, error) in [
        (vec!["pending_validation"], "account_pending"),
        (vec!["disabled"], "account_disabled"),
        (vec!["disabled", "pending_validation"], "account_pending"),
    ] {
        let ctx = Ctx::new().await;
        let admin = ctx.admin().await;
        let (id, token) = ctx.registered(EMAIL).await;
        for status in &statuses {
            ctx.set_status(&admin, id, status).await;
        }

        ctx.assert_refused(&token, error).await;
        ctx.assert_resend_silent(EMAIL, error).await;
        assert_error(
            &ctx.login(EMAIL).await,
            StatusCode::FORBIDDEN,
            error,
            "connexion",
        );

        ctx.set_status(&admin, id, "active").await;
        assert_eq!(
            ctx.login(EMAIL).await.status,
            StatusCode::OK,
            "activation manuelle"
        );
        ctx.assert_refused(&token, "après activation manuelle")
            .await;
        ctx.finish().await;
    }
}

#[tokio::test]
async fn un_admin_peut_activer_directement_un_compte_a_verifier() {
    let ctx = Ctx::new().await;
    let admin = ctx.admin().await;
    let (id, token) = ctx.registered(EMAIL).await;

    ctx.set_status(&admin, id, "active").await;

    assert_eq!(ctx.login(EMAIL).await.status, StatusCode::OK);
    ctx.assert_refused(&token, "lien après activation").await;
    ctx.set_status(&admin, id, "disabled").await;
    ctx.assert_refused(&token, "lien après désactivation").await;
    assert_eq!(ctx.status_of(id).await, "disabled");
    ctx.finish().await;
}

#[tokio::test]
async fn un_email_change_par_un_admin_invalide_l_ancien_lien() {
    let ctx = Ctx::new().await;
    let admin = ctx.admin().await;
    let (id, old) = ctx.registered(EMAIL).await;

    ctx.set_email(&admin, id, "autre@maloe.test").await;

    ctx.assert_refused(&old, "ancien lien").await;
    ctx.assert_resend_silent(EMAIL, "ancienne adresse").await;
    assert_eq!(
        ctx.resend("autre@maloe.test").await.status,
        StatusCode::ACCEPTED
    );
    let new = ctx.wait_links("autre@maloe.test", 1).await.remove(0);
    ctx.assert_refused(&old, "ancien lien après renvoi").await;
    assert_eq!(ctx.verify(&new).await.status, StatusCode::OK);
    assert_eq!(ctx.login("autre@maloe.test").await.status, StatusCode::OK);
    ctx.finish().await;
}

#[tokio::test]
async fn un_compte_a_verifier_ne_peut_pas_changer_son_email_par_me() {
    let ctx = Ctx::new().await;
    let (id, old) = ctx.registered(EMAIL).await;
    let user = ctx.state.users.find_by_email(EMAIL).await.unwrap().unwrap();
    let access = ctx.state.jwt.issue(&user).unwrap();

    let (status, body) = admin_call(
        &ctx.state,
        Method::PUT,
        "/me",
        &access,
        Some(r#"{"email": "autre@maloe.test"}"#),
    )
    .await;

    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(ctx.status_of(id).await, "pending_validation");
    assert_eq!(ctx.verify(&old).await.status, StatusCode::OK);
    assert_eq!(ctx.login(EMAIL).await.status, StatusCode::OK);
    ctx.finish().await;
}

#[tokio::test]
async fn un_mauvais_mot_de_passe_recoit_401_comme_pour_un_compte_inconnu() {
    let ctx = Ctx::new().await;
    ctx.registered(EMAIL).await;

    let wrong = ctx.login_with(EMAIL, "Mauvais-Mot-De-Passe9").await;
    let unknown = ctx
        .login_with("inconnu@maloe.test", "Mauvais-Mot-De-Passe9")
        .await;

    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.status, unknown.status);
    assert_eq!(wrong.body, unknown.body);
    ctx.finish().await;
}

#[tokio::test]
async fn un_compte_supprime_ne_peut_plus_etre_active() {
    let ctx = Ctx::new().await;
    let admin = ctx.admin().await;
    let (id, token) = ctx.registered(EMAIL).await;

    let (status, _) = delete_user(&ctx.state, &admin.token, &id.to_hex()).await;

    assert_eq!(status, StatusCode::NO_CONTENT);
    ctx.assert_refused(&token, "compte supprimé").await;
    ctx.assert_resend_silent(EMAIL, "compte supprimé").await;
    assert!(user_document(&ctx.db, id).await.is_none());
    ctx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn une_suppression_pendant_un_renvoi_ne_laisse_ni_compte_ni_lien_valable() {
    let ctx = Ctx::new().await;
    let admin = ctx.admin().await;
    for round in 0..30 {
        let email = format!("efface{round}@maloe.test");
        let (id, _) = ctx.registered(&email).await;
        let state = ctx.state.clone();
        let body = serde_json::json!({ "email": email });
        let resend =
            tokio::spawn(async move { send_json(&state, "/verify-email/resend", body).await });
        let (status, _) = delete_user(&ctx.state, &admin.token, &id.to_hex()).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(resend.await.unwrap().status, StatusCode::ACCEPTED);
        tokio::time::sleep(Duration::from_millis(150)).await;

        for token in ctx.links_to(&email) {
            ctx.assert_refused(&token, &email).await;
        }
        assert!(user_document(&ctx.db, id).await.is_none(), "tour {round}");
    }
    ctx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn une_desactivation_simultanee_au_renvoi_ou_a_l_activation_l_emporte() {
    let ctx = Ctx::new().await;
    let admin = ctx.admin().await;
    for round in 0..30 {
        let email = format!("course{round}@maloe.test");
        let (id, first) = ctx.registered(&email).await;
        let (resend_state, verify_state) = (ctx.state.clone(), ctx.state.clone());
        let resend_body = serde_json::json!({ "email": email });
        let verify_body = serde_json::json!({ "token": first });
        let resend = tokio::spawn(async move {
            send_json(&resend_state, "/verify-email/resend", resend_body).await
        });
        let verify =
            tokio::spawn(
                async move { send_json(&verify_state, "/verify-email", verify_body).await },
            );
        ctx.set_status(&admin, id, "disabled").await;
        resend.await.unwrap();
        verify.await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;

        for token in ctx.links_to(&email) {
            ctx.assert_refused(&token, &email).await;
        }
        assert_eq!(ctx.status_of(id).await, "disabled", "tour {round}");
    }
    ctx.finish().await;
}

#[tokio::test]
async fn refresh_et_oauth_sont_refuses_tant_que_le_compte_n_est_pas_actif() {
    let ctx = Ctx::new().await;
    let mut settings = settings_for(&full_config(ctx.port, &verification_section("")));
    settings.config.oauth = Some(oauth_config());
    let fixture = Fixture {
        db: ctx.db.clone(),
        state: build_state(&ctx.db, settings).await,
    };
    let admin = ctx.admin().await;
    let (id, _) = ctx.registered(EMAIL).await;
    let pending = ctx
        .document(id)
        .await
        .get_document("email_verification")
        .unwrap()
        .clone();
    ctx.set_status(&admin, id, "active").await;
    let session: Session = fixture.login(EMAIL).await;
    let native = fixture.native_login(&session, None).await;
    let code = fixture.authorized_code(&session).await;
    let request_id = fixture
        .open_request(&session, ANDROID_CLIENT, ANDROID_URI)
        .await;
    ctx.db
        .collection::<Document>("users")
        .update_one(
            doc! { "_id": id },
            doc! { "$set": { "status": "pending_validation", "email_verification": pending } },
        )
        .await
        .unwrap();

    let confirm = fixture.confirm(&session, &request_id, "allow").await;
    let exchange = fixture.exchange(&code, None).await;
    let native_refresh = fixture
        .refresh_native(&native.refresh, native.secret())
        .await;
    let web = refresh(&fixture.state, &session.refresh).await;

    assert_eq!(
        confirm.redirect_param(ANDROID_URI, "error").as_deref(),
        Some("access_denied")
    );
    assert_eq!(exchange.status, StatusCode::BAD_REQUEST);
    assert_eq!(exchange.json()["error"], "invalid_grant");
    assert_eq!(native_refresh.status, StatusCode::BAD_REQUEST);
    assert_eq!(native_refresh.json()["error"], "invalid_grant");
    println!("refresh web : {} {}", web.status, web.body);
    assert!(
        web.status == StatusCode::UNAUTHORIZED || web.status == StatusCode::FORBIDDEN,
        "{}",
        web.status
    );
    assert!(web.set_cookies.iter().all(|cookie| !cookie.contains("eyJ")));
    ctx.finish().await;
}

#[tokio::test]
async fn un_ancien_document_sans_le_champ_reste_en_activation_manuelle() {
    let ctx = Ctx::new().await;
    let admin = ctx.admin().await;
    let former = ctx.without_section().await;
    assert_eq!(
        register_on(&former, EMAIL).await.status,
        StatusCode::CREATED
    );
    let id = ctx.id_of(EMAIL).await;
    assert!(!ctx.document(id).await.contains_key("email_verification"));

    assert_error(
        &ctx.login(EMAIL).await,
        StatusCode::FORBIDDEN,
        "account_pending",
        "ancien",
    );
    ctx.assert_resend_silent(EMAIL, "ancien").await;
    let (status, body) = admin_call(
        &ctx.state,
        Method::GET,
        &format!("/users/{}", id.to_hex()),
        &admin.token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    ctx.set_status(&admin, id, "active").await;
    assert_eq!(ctx.login(EMAIL).await.status, StatusCode::OK);
    ctx.finish().await;
}

#[tokio::test]
async fn section_retiree_le_compte_a_verifier_revient_en_activation_manuelle() {
    let ctx = Ctx::new().await;
    ctx.registered(EMAIL).await;
    let former = ctx.without_section().await;

    let response = send_json(
        &former,
        "/login",
        serde_json::json!({ "email": EMAIL, "password": PASSWORD }),
    )
    .await;

    assert_error(
        &response,
        StatusCode::FORBIDDEN,
        "account_pending",
        "section retirée",
    );
    ctx.finish().await;
}
