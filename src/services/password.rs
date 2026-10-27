use crate::services::secure_token;
use argon2::password_hash::{self, PasswordHasher, PasswordVerifier, phc::PasswordHash};
use argon2::{Algorithm, Argon2, Params, Version};
use std::num::NonZeroUsize;
use std::sync::Arc;
use tokio::sync::Semaphore;

const MEMORY_COST_KIB: u32 = 19_456;
const TIME_COST: u32 = 2;
const PARALLELISM: u32 = 1;

pub fn hash(password: &str) -> Result<String, password_hash::Error> {
    Ok(phc_hash(password)?.to_string())
}

fn phc_hash(password: &str) -> Result<PasswordHash, password_hash::Error> {
    argon2id()?.hash_password(password.as_bytes())
}

fn argon2id() -> Result<Argon2<'static>, argon2::Error> {
    let params = Params::new(MEMORY_COST_KIB, TIME_COST, PARALLELISM, None)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

#[derive(Clone)]
pub struct PasswordChecker {
    dummy_hash: Arc<PasswordHash>,
    verification_slots: Arc<Semaphore>,
}

impl PasswordChecker {
    pub fn generate() -> Result<Self, password_hash::Error> {
        let dummy_hash = phc_hash(&secure_token::generate())?;
        Ok(Self {
            dummy_hash: Arc::new(dummy_hash),
            verification_slots: Arc::new(Semaphore::new(concurrent_verification_limit())),
        })
    }

    pub fn verify(&self, candidate: &str, stored_hash: Option<&str>) -> bool {
        let real_hash = stored_hash.and_then(|stored| PasswordHash::new(stored).ok());
        let matched = Argon2::default()
            .verify_password(
                candidate.as_bytes(),
                real_hash.as_ref().unwrap_or(&self.dummy_hash),
            )
            .is_ok();
        matched && real_hash.is_some()
    }

    pub async fn verify_on_blocking_pool(
        &self,
        candidate: String,
        stored_hash: Option<String>,
    ) -> bool {
        let Ok(slot) = Arc::clone(&self.verification_slots).acquire_owned().await else {
            return false;
        };
        let checker = self.clone();
        tokio::task::spawn_blocking(move || {
            let matched = checker.verify(&candidate, stored_hash.as_deref());
            drop(slot);
            matched
        })
        .await
        .unwrap_or(false)
    }
}

fn concurrent_verification_limit() -> usize {
    std::thread::available_parallelism().map_or(1, NonZeroUsize::get)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_produit_de_l_argon2id_avec_sel_aleatoire() {
        let h1 = hash("mon-mot-de-passe").unwrap();
        let h2 = hash("mon-mot-de-passe").unwrap();
        assert!(h1.starts_with("$argon2id$"));
        assert_ne!(
            h1, h2,
            "deux hashes du même mot de passe doivent différer (sel)"
        );
    }

    #[test]
    fn verify_accepte_le_bon_mot_de_passe() {
        let checker = PasswordChecker::generate().unwrap();
        let h = hash("Corr3ct-H0rse!").unwrap();
        assert!(checker.verify("Corr3ct-H0rse!", Some(&h)));
    }

    #[test]
    fn verify_rejette_mauvais_mot_de_passe_et_hash_corrompu() {
        let checker = PasswordChecker::generate().unwrap();
        let h = hash("Corr3ct-H0rse!").unwrap();
        assert!(!checker.verify("mauvais", Some(&h)));
        assert!(!checker.verify("Corr3ct-H0rse!", Some("pas-un-hash")));
    }
}
