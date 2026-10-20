use crate::config::PortalConfig;
use crate::domain::role::Portal;
use crate::middleware::auth::PortalAdmin;
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use serde::Serialize;

#[derive(Serialize)]
pub struct PortalResponse {
    pub name: Portal,
    pub audience: String,
    pub open: bool,
}

fn portal_response(portal: &PortalConfig) -> PortalResponse {
    PortalResponse {
        name: portal.name.clone(),
        audience: portal.audience.clone(),
        open: portal.open,
    }
}

pub async fn list_portals(
    State(state): State<AppState>,
    PortalAdmin(_admin): PortalAdmin,
) -> Json<Vec<PortalResponse>> {
    Json(
        state
            .settings
            .config
            .portals
            .iter()
            .map(portal_response)
            .collect(),
    )
}
