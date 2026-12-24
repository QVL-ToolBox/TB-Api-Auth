use super::oauth::{is_plain_absolute_path, is_valid_authority};
use super::{ConfigError, PortalConfig};
use serde::Deserialize;

const GATEWAY_SCHEMES: [&str; 2] = ["http", "https"];
const PARENT_SEGMENT: &str = "..";

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AccountConfig {
    #[serde(default)]
    pub gateway_url: Option<String>,
}

pub fn validate(
    account: Option<&AccountConfig>,
    portals: &[PortalConfig],
) -> Result<(), ConfigError> {
    let gateway_url = account.and_then(|account| account.gateway_url.as_deref());
    if let Some(url) = gateway_url
        && !is_valid_gateway_url(url)
    {
        return Err(ConfigError::InvalidValue(
            "account.gateway_url",
            url.to_string(),
        ));
    }
    portals
        .iter()
        .try_for_each(|portal| validate_personal_data_path(portal, gateway_url.is_some()))
}

fn validate_personal_data_path(
    portal: &PortalConfig,
    has_gateway_url: bool,
) -> Result<(), ConfigError> {
    let Some(path) = portal.personal_data_path.as_deref() else {
        return Ok(());
    };
    if portal.name.is_admin() {
        return Err(ConfigError::AdminPersonalDataPath);
    }
    if !is_valid_personal_data_path(path) {
        return Err(ConfigError::InvalidPersonalDataPath {
            portal: portal.name.to_string(),
            path: path.to_string(),
        });
    }
    if !has_gateway_url {
        return Err(ConfigError::MissingGatewayUrl(portal.name.to_string()));
    }
    Ok(())
}

fn is_valid_gateway_url(url: &str) -> bool {
    url.split_once("://").is_some_and(|(scheme, authority)| {
        GATEWAY_SCHEMES.contains(&scheme) && is_valid_authority(authority)
    })
}

fn is_valid_personal_data_path(path: &str) -> bool {
    is_plain_absolute_path(path) && !path.contains(PARENT_SEGMENT)
}
