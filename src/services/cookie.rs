use axum::http::{HeaderMap, header};

pub fn value(headers: &HeaderMap, name: &str) -> Option<String> {
    let cookies = headers.get(header::COOKIE)?.to_str().ok()?;
    cookies.split(';').find_map(|pair| {
        let (cookie_name, value) = pair.trim().split_once('=')?;
        let value = value.trim();
        (cookie_name == name && !value.is_empty()).then(|| value.to_string())
    })
}

pub fn build(name: &str, value: &str, max_age: u64, secure: bool, domain: Option<&str>) -> String {
    let mut cookie = format!("{name}={value}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}");
    if let Some(domain) = domain.filter(|d| !d.is_empty()) {
        cookie.push_str(&format!("; Domain={domain}"));
    }
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(valeur: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, HeaderValue::from_str(valeur).unwrap());
        headers
    }

    #[test]
    fn valeur_lue_parmi_les_autres_cookies() {
        let headers = headers("ch_token=abc; ch_device=secret; autre=x");
        assert_eq!(value(&headers, "ch_device").as_deref(), Some("secret"));
        assert_eq!(value(&headers, "ch_token").as_deref(), Some("abc"));
    }

    #[test]
    fn cookie_vide_ou_absent_traite_comme_absent() {
        assert_eq!(value(&HeaderMap::new(), "ch_device"), None);
        assert_eq!(
            value(&headers("ch_device=; ch_token=abc"), "ch_device"),
            None
        );
        assert_eq!(value(&headers("ch_token=abc"), "ch_device"), None);
    }

    #[test]
    fn attributs_du_cookie_construit() {
        let cookie = build("ch_device", "s3cr3t", 900, true, Some(".qvl-project.com"));
        assert!(cookie.starts_with("ch_device=s3cr3t;"));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Lax"));
        assert!(cookie.contains("Max-Age=900"));
        assert!(cookie.contains("Domain=.qvl-project.com"));
        assert!(cookie.contains("; Secure"));
    }

    #[test]
    fn sans_domaine_ni_secure_en_local() {
        let cookie = build("ch_device", "s3cr3t", 900, false, None);
        assert!(!cookie.contains("Domain="));
        assert!(!cookie.contains("Secure"));

        let vide = build("ch_device", "s3cr3t", 900, false, Some(""));
        assert!(!vide.contains("Domain="));
    }
}
