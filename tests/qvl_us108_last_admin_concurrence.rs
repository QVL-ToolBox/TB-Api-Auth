mod common;
mod qvl_us108_support;

use auth::testing::AppState;
use axum::http::StatusCode;
use common::*;
use qvl_us108_support::*;

const ATTEMPTS: usize = 3;

#[derive(Clone, Copy, Debug)]
enum Withdrawal {
    Demote,
    Disable,
    Suspend,
    Delete,
}

impl Withdrawal {
    async fn apply(self, state: &AppState, token: &str, target: &str) -> StatusCode {
        match self {
            Withdrawal::Demote => put_roles(state, token, target, r#"["user"]"#).await.0,
            Withdrawal::Disable => put_status(state, token, target, "disabled").await.0,
            Withdrawal::Suspend => {
                put_status(state, token, target, "pending_validation")
                    .await
                    .0
            }
            Withdrawal::Delete => delete_user(state, token, target).await.0,
        }
    }
}

async fn crossed_withdrawals_keep_one_active_admin(first: Withdrawal, second: Withdrawal) {
    for attempt in 0..ATTEMPTS {
        let db = test_db().await;
        let state = test_state(&db).await;
        seed_role(&state, "user").await;
        let alice = admin_with_token(&state, &db, "alice@test.fr").await;
        let bob = admin_with_token(&state, &db, "bob@test.fr").await;

        let alice_task = {
            let state = state.clone();
            let token = alice.token.clone();
            let target = bob.hex();
            tokio::spawn(async move { first.apply(&state, &token, &target).await })
        };
        let bob_task = {
            let state = state.clone();
            let token = bob.token.clone();
            let target = alice.hex();
            tokio::spawn(async move { second.apply(&state, &token, &target).await })
        };
        let (alice_result, bob_result) = tokio::join!(alice_task, bob_task);
        let statuses = [alice_result.unwrap(), bob_result.unwrap()];

        let remaining = active_admin_count(&db).await;
        db.drop().await.unwrap();
        assert!(
            remaining >= 1,
            "essai {attempt} ({first:?} / {second:?}) : {remaining} admin actif, statuts {statuses:?}"
        );
        assert!(
            statuses.iter().any(|s| matches!(
                *s,
                StatusCode::CONFLICT | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            )),
            "essai {attempt} ({first:?} / {second:?}) : un des retraits doit être refusé, statuts {statuses:?}"
        );
        assert!(
            statuses.iter().any(|s| s.is_success()),
            "essai {attempt} ({first:?} / {second:?}) : un des retraits doit aboutir, statuts {statuses:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retrogradations_croisees_simultanees_laissent_un_admin_actif() {
    crossed_withdrawals_keep_one_active_admin(Withdrawal::Demote, Withdrawal::Demote).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn desactivations_croisees_simultanees_laissent_un_admin_actif() {
    crossed_withdrawals_keep_one_active_admin(Withdrawal::Disable, Withdrawal::Disable).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mises_en_attente_croisees_simultanees_laissent_un_admin_actif() {
    crossed_withdrawals_keep_one_active_admin(Withdrawal::Suspend, Withdrawal::Suspend).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn suppressions_croisees_simultanees_laissent_un_admin_actif() {
    crossed_withdrawals_keep_one_active_admin(Withdrawal::Delete, Withdrawal::Delete).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retraits_croises_de_natures_differentes_laissent_un_admin_actif() {
    crossed_withdrawals_keep_one_active_admin(Withdrawal::Demote, Withdrawal::Disable).await;
    crossed_withdrawals_keep_one_active_admin(Withdrawal::Delete, Withdrawal::Suspend).await;
    crossed_withdrawals_keep_one_active_admin(Withdrawal::Disable, Withdrawal::Delete).await;
}
