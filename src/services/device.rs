use crate::domain::device::Device;
use crate::services::{cookie, secure_token};
use axum::http::HeaderMap;

pub const DEVICE_COOKIE_MAX_AGE: u64 = 2 * 365 * 24 * 3600;

const LONGUEUR_ID_PUBLIC: usize = 16;

const LIBELLE_APPAREIL_INCONNU: &str = "Appareil inconnu";

const LIBELLE_NAVIGATEUR_GENERIQUE: &str = "Navigateur";

const NAVIGATEURS_PAR_PRIORITE: [(&str, &str); 5] = [
    ("Edg/", "Edge"),
    ("OPR/", "Opera"),
    ("Firefox/", "Firefox"),
    ("Chrome/", "Chrome"),
    ("Safari/", "Safari"),
];

const SYSTEMES_PAR_PRIORITE: [(&str, &str); 6] = [
    ("iPhone", "iPhone"),
    ("iPad", "iPad"),
    ("Android", "Android"),
    ("Windows", "Windows"),
    ("Mac OS X", "Mac"),
    ("Linux", "Linux"),
];

pub fn secret_presente(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    cookie::value(headers, cookie_name)
}

pub fn creer(label: String, last_ip: Option<String>) -> (Device, String) {
    let secret = secure_token::generate();
    let id = secure_token::generate()[..LONGUEUR_ID_PUBLIC].to_string();
    let device = Device::new(id, secure_token::hash(&secret), label, last_ip);
    (device, secret)
}

pub fn build_cookie(cookie_name: &str, secret: &str, secure: bool, domain: Option<&str>) -> String {
    cookie::build(cookie_name, secret, DEVICE_COOKIE_MAX_AGE, secure, domain)
}

pub fn label_depuis_user_agent(user_agent: Option<&str>) -> String {
    let Some(agent) = user_agent.map(str::trim).filter(|a| !a.is_empty()) else {
        return LIBELLE_APPAREIL_INCONNU.to_string();
    };

    let navigateur =
        premier_marqueur(agent, &NAVIGATEURS_PAR_PRIORITE).unwrap_or(LIBELLE_NAVIGATEUR_GENERIQUE);
    match premier_marqueur(agent, &SYSTEMES_PAR_PRIORITE) {
        Some(systeme) => format!("{navigateur} sur {systeme}"),
        None => navigateur.to_string(),
    }
}

fn premier_marqueur(agent: &str, marqueurs: &[(&str, &'static str)]) -> Option<&'static str> {
    marqueurs
        .iter()
        .find(|(marqueur, _)| agent.contains(marqueur))
        .map(|(_, nom)| *nom)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderValue, header};

    const DEVICE_COOKIE: &str = "ch_device";

    #[test]
    fn le_secret_se_lit_dans_le_cookie_dedie() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("ch_token=abc; ch_device=secret-appareil"),
        );
        assert_eq!(
            secret_presente(&headers, DEVICE_COOKIE).as_deref(),
            Some("secret-appareil")
        );
        assert_eq!(secret_presente(&HeaderMap::new(), DEVICE_COOKIE), None);
    }

    #[test]
    fn creer_ne_conserve_que_l_empreinte_du_secret() {
        let (device, secret) = creer("Chrome sur Windows".to_string(), None);
        assert_ne!(device.secret_hash, secret);
        assert_eq!(device.secret_hash, secure_token::hash(&secret));
        assert_eq!(device.id.len(), LONGUEUR_ID_PUBLIC);
    }

    #[test]
    fn deux_appareils_ont_des_identifiants_et_secrets_distincts() {
        let (a, secret_a) = creer(String::new(), None);
        let (b, secret_b) = creer(String::new(), None);
        assert_ne!(a.id, b.id);
        assert_ne!(a.secret_hash, b.secret_hash);
        assert_ne!(secret_a, secret_b);
    }

    #[test]
    fn le_cookie_dure_deux_ans() {
        let cookie = build_cookie(DEVICE_COOKIE, "s3cr3t", true, Some(".qvl-project.com"));
        assert!(cookie.starts_with("ch_device=s3cr3t;"));
        assert!(cookie.contains(&format!("Max-Age={DEVICE_COOKIE_MAX_AGE}")));
        assert!(cookie.contains("Domain=.qvl-project.com"));
        assert!(cookie.contains("HttpOnly"));
    }

    #[test]
    fn libelles_lisibles() {
        let cas = [
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
                "Chrome sur Windows",
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0 Safari/537.36 Edg/120.0",
                "Edge sur Windows",
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile/15E148 Safari/604.1",
                "Safari sur iPhone",
            ),
            (
                "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/120.0 Mobile Safari/537.36",
                "Chrome sur Android",
            ),
            (
                "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
                "Firefox sur Linux",
            ),
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/17.0 Safari/605.1.15",
                "Safari sur Mac",
            ),
        ];
        for (agent, attendu) in cas {
            assert_eq!(label_depuis_user_agent(Some(agent)), attendu, "{agent}");
        }
    }

    #[test]
    fn un_user_agent_absent_ou_exotique_donne_un_libelle_generique() {
        assert_eq!(label_depuis_user_agent(None), "Appareil inconnu");
        assert_eq!(label_depuis_user_agent(Some("   ")), "Appareil inconnu");
        assert_eq!(label_depuis_user_agent(Some("curl/8.5.0")), "Navigateur");
    }
}
