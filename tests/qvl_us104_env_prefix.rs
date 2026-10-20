use auth::testing::{ConfigError, ProjectConfig};

fn prefixe_effectif(env_prefix: &str) -> Result<String, ConfigError> {
    ProjectConfig {
        name: "test".to_string(),
        env_prefix: env_prefix.to_string(),
    }
    .env_variable_prefix()
}

#[test]
fn un_prefixe_valide_donne_le_prefixe_suivi_du_separateur() {
    for (env_prefix, attendu) in [("CH", "CH__"), ("CH_AUTH", "CH_AUTH__"), ("ML2", "ML2__")] {
        assert_eq!(
            prefixe_effectif(env_prefix).ok().as_deref(),
            Some(attendu),
            "prefixe {env_prefix}"
        );
    }
}

#[test]
fn un_prefixe_invalide_est_refuse_avec_la_valeur_fautive() {
    for env_prefix in ["CH__X", "ch", "CH_", "1CH", "C-H", "_CH", ""] {
        match prefixe_effectif(env_prefix) {
            Err(ConfigError::InvalidEnvPrefix(valeur)) => assert_eq!(valeur, env_prefix),
            autre => panic!("prefixe {env_prefix:?} accepte a tort : {autre:?}"),
        }
    }
}
