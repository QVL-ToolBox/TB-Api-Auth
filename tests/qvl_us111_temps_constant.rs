mod common;
mod qvl_us111_support;

use auth::testing::AppState;
use axum::http::StatusCode;
use common::*;
use qvl_us111_support::*;
use std::time::{Duration, Instant};

const WARMUP: usize = 3;
const SAMPLES: usize = 15;
const SENSITIVITY_FACTOR: f64 = 5.0;
const LOWER_RATIO: f64 = 0.5;
const UPPER_RATIO: f64 = 2.0;
const FIRST_REQUEST_MAX_RATIO: f64 = 2.0;

const MAUVAIS_MDP: &str = "reel@test.fr";
const INCONNU: &str = "inconnu@test.fr";
const SANS_MDP: &str = "sans-mot-de-passe@test.fr";
const HASH_VIDE: &str = "hash-vide@test.fr";
const TEMOIN_VALIDE: &str = "temoin@test.fr";
const EMAIL_INVALIDE: &str = "pas-un-email";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Case {
    WrongPassword,
    UnknownEmail,
    NoPassword,
    EmptyHash,
    Rejected400,
}

impl Case {
    fn login(self) -> (&'static str, &'static str) {
        match self {
            Case::WrongPassword => (MAUVAIS_MDP, WRONG_PASSWORD),
            Case::UnknownEmail => (INCONNU, PASSWORD),
            Case::NoPassword => (SANS_MDP, PASSWORD),
            Case::EmptyHash => (HASH_VIDE, PASSWORD),
            Case::Rejected400 => (EMAIL_INVALIDE, PASSWORD),
        }
    }

    fn expected_status(self) -> StatusCode {
        match self {
            Case::Rejected400 => StatusCode::BAD_REQUEST,
            _ => StatusCode::UNAUTHORIZED,
        }
    }
}

const ORDER: [Case; 5] = [
    Case::WrongPassword,
    Case::UnknownEmail,
    Case::NoPassword,
    Case::EmptyHash,
    Case::Rejected400,
];

const WARMUP_ORDER: [Case; 5] = [
    Case::UnknownEmail,
    Case::NoPassword,
    Case::EmptyHash,
    Case::WrongPassword,
    Case::Rejected400,
];

struct Measures {
    first_request: Duration,
    samples: Vec<(Case, Duration)>,
}

impl Measures {
    fn median(&self, case: Case) -> f64 {
        let mut values: Vec<f64> = self
            .samples
            .iter()
            .filter(|(sampled, _)| *sampled == case)
            .map(|(_, duration)| duration.as_secs_f64() * 1000.0)
            .collect();
        values.sort_by(|a, b| a.partial_cmp(b).unwrap());
        values[values.len() / 2]
    }
}

async fn timed(state: &AppState, case: Case) -> (Duration, RawResponse) {
    let (email, password) = case.login();
    let start = Instant::now();
    let response = login_raw(state, email, password).await;
    (start.elapsed(), response)
}

fn assert_functional(case: Case, reference: &RawResponse, response: &RawResponse) {
    assert_eq!(response.status, case.expected_status(), "{case:?}");
    if case != Case::Rejected400 {
        assert_same_as_wrong_password(reference, response, &format!("{case:?}"));
    }
}

async fn measure(state: &AppState, reference: &RawResponse) -> Measures {
    let mut first_request = None;
    for _ in 0..WARMUP {
        for case in WARMUP_ORDER {
            let (elapsed, response) = timed(state, case).await;
            assert_functional(case, reference, &response);
            first_request.get_or_insert(elapsed);
        }
    }
    let mut samples = Vec::new();
    for _ in 0..SAMPLES {
        for case in ORDER {
            let (elapsed, response) = timed(state, case).await;
            assert_functional(case, reference, &response);
            samples.push((case, elapsed));
        }
    }
    Measures {
        first_request: first_request.unwrap(),
        samples,
    }
}

#[tokio::test]
async fn timing_login_temps_comparable_pour_inconnu_compte_sans_mot_de_passe_et_hash_vide() {
    let db = test_db().await;
    let state = prepared_state(&db).await;
    seed_active_user(&state, &db, MAUVAIS_MDP).await;
    let sans_mdp = seed_active_user(&state, &db, SANS_MDP).await;
    store_hash(&db, sans_mdp, &StoredHash::Null).await;
    let hash_vide = seed_active_user(&state, &db, HASH_VIDE).await;
    store_hash(&db, hash_vide, &StoredHash::Value("")).await;
    let reference = {
        let (email, password) = Case::WrongPassword.login();
        let state_for_reference = prepared_state(&db).await;
        login_raw(&state_for_reference, email, password).await
    };
    assert_eq!(reference.status, StatusCode::UNAUTHORIZED);

    let measures = measure(&state, &reference).await;

    let a = measures.median(Case::WrongPassword);
    let t = measures.median(Case::Rejected400);
    let first = measures.first_request.as_secs_f64() * 1000.0;
    let others = [
        ("b inconnu", measures.median(Case::UnknownEmail)),
        ("c None", measures.median(Case::NoPassword)),
        ("d hash vide", measures.median(Case::EmptyHash)),
    ];
    println!(
        "médianes ms : a={a:.2} b={:.2} c={:.2} d={:.2} t={t:.2} premiere={first:.2}",
        others[0].1, others[1].1, others[2].1
    );
    for (label, median) in others {
        println!("ratio {label}/a = {:.3}", median / a);
    }

    assert!(
        a >= SENSITIVITY_FACTOR * t,
        "sensibilité : médiane(a)={a:.2} < 5 × médiane(t)={t:.2}"
    );
    for (label, median) in others {
        assert!(
            median >= LOWER_RATIO * a && median <= UPPER_RATIO * a,
            "{label} : médiane {median:.2} hors [0,5 × {a:.2} ; 2 × {a:.2}]"
        );
    }
    let unknown = measures.median(Case::UnknownEmail);
    assert!(
        first <= FIRST_REQUEST_MAX_RATIO * unknown,
        "première requête {first:.2} > 2 × médiane(b)={unknown:.2}"
    );

    seed_active_user(&state, &db, TEMOIN_VALIDE).await;
    assert_eq!(
        login_raw(&state, TEMOIN_VALIDE, PASSWORD).await.status,
        StatusCode::OK,
        "aucun panic : un login valide passe après la série"
    );
    db.drop().await.unwrap();
}
