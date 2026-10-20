use crate::AUTH_VERSION;
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use serde_json::{Value, json};

pub async fn ping(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "service": state.settings.config.project.name,
        "version": state.settings.version,
        "auth_version": AUTH_VERSION,
        "status": "pong",
    }))
}
