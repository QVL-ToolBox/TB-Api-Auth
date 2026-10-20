mod common;
mod qvl_us111_support;

use axum::http::StatusCode;
use common::*;
use mongodb::bson::doc;
use qvl_us111_support::*;
use std::sync::Arc;
use std::time::Instant;
use tokio::task::JoinSet;

const CONCURRENCY_FACTOR: usize = 4;

#[derive(Clone, Copy)]
enum Attempt {
    WrongPassword,
    UnknownEmail,
    NoPassword,
}

impl Attempt {
    fn of(index: usize) -> Self {
        match index % 3 {
            0 => Attempt::WrongPassword,
            1 => Attempt::UnknownEmail,
            _ => Attempt::NoPassword,
        }
    }

    fn email(self, index: usize) -> String {
        match self {
            Attempt::WrongPassword => format!("reel-{index}@test.fr"),
            Attempt::UnknownEmail => format!("inconnu-{index}@test.fr"),
            Attempt::NoPassword => format!("sans-mdp-{index}@test.fr"),
        }
    }

    fn password(self) -> &'static str {
        match self {
            Attempt::WrongPassword => WRONG_PASSWORD,
            _ => PASSWORD,
        }
    }
}

fn concurrent_logins() -> usize {
    CONCURRENCY_FACTOR * std::thread::available_parallelism().unwrap().get()
}

#[tokio::test(flavor = "multi_thread")]
async fn sec_111_01_logins_concurrents_au_dela_du_parallelisme_repondent_tous_le_meme_401() {
    let db = test_db().await;
    let state = Arc::new(prepared_state(&db).await);
    let reference = Arc::new(reference_wrong_password_response(&state, &db).await);
    let total = concurrent_logins();
    for index in 0..total {
        let attempt = Attempt::of(index);
        match attempt {
            Attempt::WrongPassword => {
                seed_active_user(&state, &db, &attempt.email(index)).await;
            }
            Attempt::NoPassword => {
                let id = seed_user_without_password(&state, &attempt.email(index)).await;
                set_fields(&db, id, doc! { "status": "active" }).await;
            }
            Attempt::UnknownEmail => {}
        }
    }

    let start = Instant::now();
    let mut storm = JoinSet::new();
    for index in 0..total {
        let state = Arc::clone(&state);
        let reference = Arc::clone(&reference);
        storm.spawn(async move {
            let attempt = Attempt::of(index);
            let email = attempt.email(index);
            let response = login_raw(&state, &email, attempt.password()).await;
            assert_same_as_wrong_password(&reference, &response, &email);
        });
    }
    let mut completed = 0;
    while let Some(outcome) = storm.join_next().await {
        outcome.expect("aucun panic pendant la rafale");
        completed += 1;
    }
    println!(
        "{total} logins concurrents en {:.0} ms",
        start.elapsed().as_secs_f64() * 1000.0
    );

    assert_eq!(completed, total);
    seed_active_user(&state, &db, "apres-rafale@test.fr").await;
    assert_eq!(
        login_raw(&state, "apres-rafale@test.fr", PASSWORD)
            .await
            .status,
        StatusCode::OK,
        "le service répond toujours après la rafale"
    );
    db.drop().await.unwrap();
}
