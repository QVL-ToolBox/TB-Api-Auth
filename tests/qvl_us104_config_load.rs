use auth::testing::{ConfigError, Settings, load_config};
use auth::{RunError, run};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

const CHEMIN_INEXISTANT: &str = "chemin/inexistant.toml";
const ISSUER_VALIDE: &str = "test-issuer";
const VERSION: &str = "1.2.3-test";

static VERROU_ENVIRONNEMENT: Mutex<()> = Mutex::new(());
static COMPTEUR_FICHIERS: AtomicUsize = AtomicUsize::new(0);

struct EnvironnementDeTest {
    valeurs_precedentes: Vec<(String, Option<String>)>,
    _verrou: MutexGuard<'static, ()>,
}

impl EnvironnementDeTest {
    fn avec(variables: &[(&str, Option<&str>)]) -> Self {
        let verrou = VERROU_ENVIRONNEMENT
            .lock()
            .unwrap_or_else(|empoisonne| empoisonne.into_inner());
        let valeurs_precedentes = variables
            .iter()
            .map(|(nom, valeur)| {
                let precedente = std::env::var(nom).ok();
                definir(nom, *valeur);
                (nom.to_string(), precedente)
            })
            .collect();
        Self {
            valeurs_precedentes,
            _verrou: verrou,
        }
    }

    fn secrets_valides_et(supplementaires: &[(&str, Option<&str>)]) -> Self {
        let mut variables = vec![
            (
                "JWT_SECRET",
                Some("un-secret-jwt-de-test-suffisamment-long!!"),
            ),
            (
                "INTERNAL_API_SECRET",
                Some("un-secret-interne-de-test-suffisamment-long!"),
            ),
            ("MONGO_URI", Some("mongodb://localhost:27017/qvl_us104")),
            ("PORT", None),
            ("TEST__SERVER__PORT", None),
            ("TEST__SERVER__LOG_LEVEL", None),
        ];
        variables.extend_from_slice(supplementaires);
        Self::avec(&variables)
    }
}

impl Drop for EnvironnementDeTest {
    fn drop(&mut self) {
        for (nom, precedente) in self.valeurs_precedentes.iter().rev() {
            definir(nom, precedente.as_deref());
        }
    }
}

fn definir(nom: &str, valeur: Option<&str>) {
    match valeur {
        Some(valeur) => unsafe { std::env::set_var(nom, valeur) },
        None => unsafe { std::env::remove_var(nom) },
    }
}

struct FichierConfig {
    chemin: PathBuf,
}

impl FichierConfig {
    fn ecrire(issuer: &str) -> Self {
        let horodatage = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duree| duree.as_nanos())
            .unwrap_or_default();
        let chemin = std::env::temp_dir().join(format!(
            "qvl_us104_{}_{}_{}.toml",
            std::process::id(),
            horodatage,
            COMPTEUR_FICHIERS.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::write(&chemin, contenu_config(issuer))
            .expect("ecriture du fichier de configuration temporaire");
        Self { chemin }
    }

    fn charger(&self) -> Result<Settings, ConfigError> {
        load_config(self.chemin.to_str().expect("chemin temporaire en UTF-8"))
    }
}

impl Drop for FichierConfig {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.chemin);
    }
}

fn contenu_config(issuer: &str) -> String {
    format!(
        r#"
[project]
name = "test"
env_prefix = "TEST"

[server]
port = 8081

[token]
ttl_minutes = 15
cookie_prefix = "test"
issuer = "{issuer}"
audience = "test-auth"

[[portals]]
name = "admin"
audience = "test-admin"

[[portals]]
name = "drive"
audience = "test-drive"
"#
    )
}

#[test]
fn une_config_valide_se_charge_avec_les_valeurs_du_fichier() {
    let _environnement = EnvironnementDeTest::secrets_valides_et(&[]);
    let fichier = FichierConfig::ecrire(ISSUER_VALIDE);

    let settings = fichier.charger().expect("la config valide doit se charger");

    assert_eq!(settings.config.server.port, 8081);
    assert_eq!(settings.config.token.issuer, ISSUER_VALIDE);
}

#[test]
fn le_niveau_de_log_est_surcharge_par_la_variable_prefixee() {
    let _environnement =
        EnvironnementDeTest::secrets_valides_et(&[("TEST__SERVER__LOG_LEVEL", Some("DEBUG"))]);
    let fichier = FichierConfig::ecrire(ISSUER_VALIDE);

    let settings = fichier.charger().expect("la config doit se charger");

    assert_eq!(settings.config.server.log_level, "DEBUG");
}

#[test]
fn la_variable_port_prime_sur_la_variable_prefixee() {
    let _environnement = EnvironnementDeTest::secrets_valides_et(&[
        ("TEST__SERVER__PORT", Some("9001")),
        ("PORT", Some("9002")),
    ]);
    let fichier = FichierConfig::ecrire(ISSUER_VALIDE);

    let settings = fichier.charger().expect("la config doit se charger");

    assert_eq!(settings.config.server.port, 9002);
}

#[test]
fn la_variable_prefixee_surcharge_le_port_en_absence_de_port() {
    let _environnement =
        EnvironnementDeTest::secrets_valides_et(&[("TEST__SERVER__PORT", Some("9001"))]);
    let fichier = FichierConfig::ecrire(ISSUER_VALIDE);

    let settings = fichier.charger().expect("la config doit se charger");

    assert_eq!(settings.config.server.port, 9001);
}

#[test]
fn un_issuer_blanc_est_refuse() {
    let _environnement = EnvironnementDeTest::secrets_valides_et(&[]);
    let fichier = FichierConfig::ecrire("  ");

    match fichier.charger() {
        Err(ConfigError::EmptyValue(champ)) => assert_eq!(champ, "token.issuer"),
        autre => panic!("issuer blanc accepte a tort : {:?}", autre.map(|_| ())),
    }
}

#[test]
fn un_fichier_de_config_absent_est_signale_avec_son_chemin() {
    match load_config(CHEMIN_INEXISTANT) {
        Err(ConfigError::FileNotFound(chemin)) => assert_eq!(chemin, CHEMIN_INEXISTANT),
        autre => panic!("fichier absent non signale : {:?}", autre.map(|_| ())),
    }
}

#[tokio::test]
async fn run_renvoie_une_erreur_de_config_si_le_fichier_est_absent() {
    let resultat = run(CHEMIN_INEXISTANT, VERSION).await;

    assert!(
        matches!(
            resultat,
            Err(RunError::Config(ConfigError::FileNotFound(_)))
        ),
        "erreur attendue FileNotFound, obtenu : {resultat:?}"
    );
}
