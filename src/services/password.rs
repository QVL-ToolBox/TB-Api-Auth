use argon2::Argon2;
use argon2::password_hash::rand_core::{OsRng, RngCore};
use argon2::password_hash::{
    PasswordHash, PasswordHashString, PasswordHasher, PasswordVerifier, SaltString,
};
use std::num::NonZeroUsize;
use std::sync::Arc;
use tokio::sync::Semaphore;

const DUMMY_SECRET_BYTES: usize = 32;

pub fn hash(password: &str) -> Result<String, argon2::password_hash::Error> {
    let salt = SaltString::generate(&mut OsRng);
    Ok(Argon2::default()
        .hash_password(password.as_bytes(), &salt)?
        .to_string())
}

#[derive(Clone)]
pub struct PasswordChecker {
    dummy_hash: Arc<PasswordHashString>,
    verification_slots: Arc<Semaphore>,
}

impl PasswordChecker {
    pub fn generate() -> Result<Self, argon2::password_hash::Error> {
        let mut secret = [0u8; DUMMY_SECRET_BYTES];
        OsRng.fill_bytes(&mut secret);
        let dummy_hash = PasswordHashString::new(&hash(&hex::encode(secret))?)?;
        Ok(Self {
            dummy_hash: Arc::new(dummy_hash),
            verification_slots: Arc::new(Semaphore::new(concurrent_verification_limit())),
        })
    }

    pub fn verify(&self, candidate: &str, stored_hash: Option<&str>) -> bool {
        let real_hash = stored_hash.and_then(|stored| PasswordHash::new(stored).ok());
        let dummy_hash = self.dummy_hash.password_hash();
        let matched = Argon2::default()
            .verify_password(
                candidate.as_bytes(),
                real_hash.as_ref().unwrap_or(&dummy_hash),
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
