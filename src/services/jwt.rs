use crate::config::{PortalConfig, TokenConfig, portal_admits};
use crate::domain::user::{User, deserialize_roles};
use jsonwebtoken::errors::Error as JwtError;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use mongodb::bson::oid::ObjectId;
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const JWT_ALGORITHM: Algorithm = Algorithm::HS256;
const REQUIRED_SPEC_CLAIMS: [&str; 3] = ["exp", "iss", "aud"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Claims {
    pub sub: String,

    #[serde(default, deserialize_with = "deserialize_roles")]
    pub roles: Vec<String>,

    pub iss: String,
    pub aud: Vec<String>,

    pub iat: u64,
    pub exp: u64,

    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub erasure: bool,
}

impl Claims {
    pub fn new(
        sub: impl Into<String>,
        roles: Vec<String>,
        iss: impl Into<String>,
        aud: Vec<String>,
        iat: u64,
        exp: u64,
    ) -> Self {
        Self {
            sub: sub.into(),
            roles,
            iss: iss.into(),
            aud,
            iat,
            exp,
            erasure: false,
        }
    }

    pub fn has_audience(&self, audience: &str) -> bool {
        self.aud.iter().any(|granted| granted == audience)
    }
}

pub struct JwtService {
    encoding: EncodingKey,
    decoding: DecodingKey,
    validation: Validation,
    ttl: Duration,
    issuer: String,
    self_audience: String,
    portals: Vec<PortalConfig>,
}

impl JwtService {
    pub fn new(secret: &str, token: &TokenConfig, portals: &[PortalConfig]) -> Self {
        Self {
            encoding: EncodingKey::from_secret(secret.as_bytes()),
            decoding: DecodingKey::from_secret(secret.as_bytes()),
            validation: strict_validation(&token.issuer, &token.audience),
            ttl: Duration::from_secs(token.ttl_minutes * 60),
            issuer: token.issuer.clone(),
            self_audience: token.audience.clone(),
            portals: portals.to_vec(),
        }
    }

    pub fn ttl_seconds(&self) -> u64 {
        self.ttl.as_secs()
    }

    pub fn issue(&self, user: &User) -> Result<String, JwtError> {
        let sub = user
            .id
            .map(|id| id.to_hex())
            .expect("utilisateur persisté : id renseigné");
        let now = unix_now();
        let aud = self.audiences_for(&user.roles);
        let claims = Claims::new(
            sub,
            user.roles.clone(),
            &self.issuer,
            aud,
            now,
            now + self.ttl.as_secs(),
        );
        self.encode(&claims)
    }

    pub fn issue_for_erasure(
        &self,
        user_id: ObjectId,
        portal: &PortalConfig,
        ttl: Duration,
    ) -> Result<String, JwtError> {
        let now = unix_now();
        let claims = Claims::new(
            user_id.to_hex(),
            vec![portal.name.to_string()],
            &self.issuer,
            vec![self.self_audience.clone(), portal.audience.clone()],
            now,
            now + ttl.as_secs(),
        );
        self.encode(&Claims {
            erasure: true,
            ..claims
        })
    }

    pub fn validate(&self, token: &str) -> Result<Claims, JwtError> {
        Ok(jsonwebtoken::decode::<Claims>(token, &self.decoding, &self.validation)?.claims)
    }

    fn audiences_for(&self, roles: &[String]) -> Vec<String> {
        let admitted_audiences = self
            .portals
            .iter()
            .filter(|portal| portal_admits(&self.portals, portal, roles))
            .map(|portal| &portal.audience);
        let mut audiences = vec![self.self_audience.clone()];
        for audience in admitted_audiences {
            if !audiences.contains(audience) {
                audiences.push(audience.clone());
            }
        }
        audiences
    }

    fn encode(&self, claims: &Claims) -> Result<String, JwtError> {
        jsonwebtoken::encode(&Header::new(JWT_ALGORITHM), claims, &self.encoding)
    }
}

fn strict_validation(issuer: &str, self_audience: &str) -> Validation {
    let mut validation = Validation::new(JWT_ALGORITHM);
    validation.set_required_spec_claims(&REQUIRED_SPEC_CLAIMS);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[self_audience]);
    validation
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("horloge systeme anterieure a 1970")
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::errors::ErrorKind as JwtErrorKind;
    use jsonwebtoken::{EncodingKey, Header};

    const SECRET: &str = "un-secret-de-test-suffisamment-long!!!!!";

    const SELF_AUDIENCE: &str = "ch-api-authenticator";
    const ADMIN_AUDIENCE: &str = "ch-portal-admin";

    fn token_config(ttl_minutes: u64) -> TokenConfig {
        TokenConfig {
            cookie_domain: None,
            ttl_minutes,
            cookie_prefix: "ch".to_string(),
            cookie_secure: false,
            refresh_ttl_days: 7,
            issuer: "ch-api-authenticator".to_string(),
            audience: SELF_AUDIENCE.to_string(),
        }
    }

    fn portals() -> Vec<PortalConfig> {
        [
            ("admin", ADMIN_AUDIENCE),
            ("drive", "ch-api-drive"),
            ("budgy", "ch-api-budgy"),
        ]
        .into_iter()
        .map(|(name, audience)| PortalConfig {
            name: name.into(),
            audience: audience.to_string(),
            open: false,
            personal_data_path: None,
        })
        .collect()
    }

    fn service(secret: &str, ttl_minutes: u64) -> JwtService {
        JwtService::new(secret, &token_config(ttl_minutes), &portals())
    }

    fn user_with_roles() -> User {
        let mut user = User::new(
            "martin@test.fr",
            "$argon2id$hash".to_string(),
            vec!["admin".to_string()],
        );
        user.id = Some(ObjectId::new());
        user
    }

    fn user_with_role(role: &str) -> User {
        let mut user = User::new(
            "martin@test.fr",
            "$argon2id$hash".to_string(),
            vec![role.to_string()],
        );
        user.id = Some(ObjectId::new());
        user
    }

    #[test]
    fn roundtrip_emission_validation() {
        let service = service(SECRET, 15);
        let user = user_with_roles();

        let token = service.issue(&user).unwrap();
        let claims = service.validate(&token).unwrap();

        assert_eq!(claims.sub, user.id.unwrap().to_hex());
        assert_eq!(claims.roles, vec!["admin".to_string()]);
        assert_eq!(claims.exp - claims.iat, 15 * 60);
    }

    #[test]
    fn issuer_embarque_a_l_emission() {
        let service = service(SECRET, 15);
        let token = service.issue(&user_with_roles()).unwrap();
        let claims = service.validate(&token).unwrap();
        assert_eq!(claims.iss, "ch-api-authenticator");
    }

    #[test]
    fn role_drive_produit_audience_drive() {
        let service = service(SECRET, 15);
        let token = service.issue(&user_with_role("drive")).unwrap();
        let claims = service.validate(&token).unwrap();
        assert_eq!(
            claims.aud,
            vec![SELF_AUDIENCE.to_string(), "ch-api-drive".to_string()]
        );
    }

    #[test]
    fn role_admin_produit_audience_admin_et_audience_self() {
        let service = service(SECRET, 15);
        let token = service.issue(&user_with_role("admin")).unwrap();
        let claims = service.validate(&token).unwrap();
        assert_eq!(
            claims.aud,
            vec![SELF_AUDIENCE.to_string(), ADMIN_AUDIENCE.to_string()]
        );
    }

    #[test]
    fn token_expire_rejete() {
        let service = service(SECRET, 15);

        let now = unix_now();
        let claims = Claims::new(
            "x",
            Vec::new(),
            "ch-api-authenticator",
            vec![SELF_AUDIENCE.to_string()],
            now - 3600,
            now - 600,
        );
        let token = jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(SECRET.as_bytes()),
        )
        .unwrap();

        let err = service.validate(&token).unwrap_err();
        assert_eq!(err.kind(), &JwtErrorKind::ExpiredSignature);
    }

    #[test]
    fn mauvais_secret_rejete() {
        let attendu = service(SECRET, 15);
        let autre = service("un-autre-secret-tout-aussi-long-mais-faux", 15);

        let token = autre.issue(&user_with_roles()).unwrap();
        let err = attendu.validate(&token).unwrap_err();
        assert_eq!(err.kind(), &JwtErrorKind::InvalidSignature);
    }

    #[test]
    fn token_falsifie_rejete() {
        let service = service(SECRET, 15);
        let token = service.issue(&user_with_roles()).unwrap();
        let falsifie = format!("{}AAAA", &token[..token.len() - 4]);
        assert!(service.validate(&falsifie).is_err());
    }
}
