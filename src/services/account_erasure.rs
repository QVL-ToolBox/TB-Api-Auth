use crate::config::PortalConfig;
use crate::error::AppError;
use crate::services::admin_guard::{find_target, is_active_admin, withdraw_admin_access};
use crate::services::revocation::{delete_session_documents, erase_sessions};
use crate::state::AppState;
use mongodb::bson::oid::ObjectId;
use reqwest::redirect::Policy;
use reqwest::{Client, RequestBuilder, StatusCode};
use serde::Serialize;
use std::time::Duration;
use tracing::Instrument;
use tracing::instrument::WithSubscriber;

const SERVICE_TIMEOUT: Duration = Duration::from_secs(10);
const SERVICE_TOKEN_TTL: Duration = Duration::from_secs(60);

#[derive(Serialize)]
pub struct ErasureReport {
    pub erased_services: Vec<String>,
    pub uncovered_services: Vec<String>,
}

struct ServiceErasure {
    service: String,
    user_id: ObjectId,
    request: RequestBuilder,
}

pub async fn erase_account(state: &AppState, user_id: ObjectId) -> Result<ErasureReport, AppError> {
    let erasure = run_erasure(state.clone(), user_id)
        .in_current_span()
        .with_current_subscriber();
    tokio::spawn(erasure).await.unwrap_or_else(|e| {
        tracing::error!(error = %e, user_id = %user_id, "Suppression du compte interrompue");
        Err(AppError::Internal)
    })
}

async fn run_erasure(state: AppState, user_id: ObjectId) -> Result<ErasureReport, AppError> {
    erase_everywhere(&state, user_id).await.inspect_err(|e| {
        tracing::warn!(error = %e, user_id = %user_id, "Suppression du compte non aboutie");
    })?;
    delete_session_documents(&state, user_id).await.ok();
    delete_login_events(&state, user_id).await.ok();

    let config = &state.settings.config;
    let report = ErasureReport {
        erased_services: config.covered_services(),
        uncovered_services: config.uncovered_services(),
    };
    log_erasure(user_id, &report);
    Ok(report)
}

async fn erase_everywhere(state: &AppState, user_id: ObjectId) -> Result<(), AppError> {
    let target = find_target(state, user_id).await?;
    if is_active_admin(&target) {
        return withdraw_admin_access(state, user_id, || {
            erase_services_then_account(state, user_id)
        })
        .await;
    }
    erase_from_services(state, user_id).await?;
    withdraw_admin_access(state, user_id, || erase_local_data(state, user_id)).await
}

async fn erase_services_then_account(state: &AppState, user_id: ObjectId) -> Result<(), AppError> {
    erase_from_services(state, user_id).await?;
    erase_local_data(state, user_id).await
}

async fn erase_local_data(state: &AppState, user_id: ObjectId) -> Result<(), AppError> {
    erase_sessions(state, user_id).await?;
    delete_login_events(state, user_id).await?;
    delete_account(state, user_id).await
}

async fn erase_from_services(state: &AppState, user_id: ObjectId) -> Result<(), AppError> {
    let calls: Vec<_> = service_erasures(state, user_id)?
        .into_iter()
        .map(|erasure| {
            tokio::spawn(
                erasure
                    .confirm()
                    .in_current_span()
                    .with_current_subscriber(),
            )
        })
        .collect();

    let mut all_confirmed = true;
    for call in calls {
        all_confirmed &= call.await.unwrap_or(false);
    }
    if all_confirmed {
        Ok(())
    } else {
        Err(AppError::ErasureIncomplete)
    }
}

fn service_erasures(state: &AppState, user_id: ObjectId) -> Result<Vec<ServiceErasure>, AppError> {
    let config = &state.settings.config;
    if config.covered_services().is_empty() {
        return Ok(Vec::new());
    }
    let client = service_client()?;
    config
        .portals
        .iter()
        .filter(|portal| portal.personal_data_path.is_some())
        .map(|portal| service_erasure(state, &client, portal, user_id))
        .collect()
}

fn service_erasure(
    state: &AppState,
    client: &Client,
    portal: &PortalConfig,
    user_id: ObjectId,
) -> Result<ServiceErasure, AppError> {
    let url = state
        .settings
        .config
        .personal_data_url(portal)
        .ok_or(AppError::Internal)?;
    let token = state
        .jwt
        .issue_for_erasure(user_id, portal, SERVICE_TOKEN_TTL)
        .map_err(|e| {
            tracing::error!(error = %e, "Émission du jeton d'effacement en échec");
            AppError::Internal
        })?;
    Ok(ServiceErasure {
        service: portal.name.to_string(),
        user_id,
        request: client.delete(url).bearer_auth(token),
    })
}

fn service_client() -> Result<Client, AppError> {
    Client::builder()
        .timeout(SERVICE_TIMEOUT)
        .redirect(Policy::none())
        .no_proxy()
        .build()
        .map_err(|e| {
            tracing::error!(error = %e, "Préparation du client HTTP d'effacement en échec");
            AppError::Internal
        })
}

impl ServiceErasure {
    async fn confirm(self) -> bool {
        let Self {
            service,
            user_id,
            request,
        } = self;
        match request.send().await {
            Ok(response) => is_confirmation(response.status(), &service, user_id),
            Err(e) => {
                tracing::error!(
                    error = %e,
                    user_id = %user_id,
                    service = %service,
                    "Effacement non confirmé : application injoignable"
                );
                false
            }
        }
    }
}

fn is_confirmation(status: StatusCode, service: &str, user_id: ObjectId) -> bool {
    if !status.is_success() {
        tracing::error!(
            user_id = %user_id,
            service = %service,
            status = status.as_u16(),
            "Effacement non confirmé : réponse inattendue de l'application"
        );
    }
    status.is_success()
}

async fn delete_login_events(state: &AppState, user_id: ObjectId) -> Result<(), AppError> {
    state
        .login_events
        .delete_for_user(user_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Suppression de l'historique des connexions en échec");
            AppError::Internal
        })?;
    Ok(())
}

async fn delete_account(state: &AppState, user_id: ObjectId) -> Result<(), AppError> {
    let deleted = state.users.delete(user_id).await.map_err(|e| {
        tracing::error!(error = %e, "Suppression du compte en échec");
        AppError::Internal
    })?;
    if deleted {
        Ok(())
    } else {
        Err(AppError::NotFound("utilisateur inconnu"))
    }
}

fn log_erasure(user_id: ObjectId, report: &ErasureReport) {
    if report.uncovered_services.is_empty() {
        tracing::info!(
            user_id = %user_id,
            erased_services = ?report.erased_services,
            "Compte supprimé"
        );
    } else {
        tracing::warn!(
            user_id = %user_id,
            erased_services = ?report.erased_services,
            uncovered_services = ?report.uncovered_services,
            "Compte supprimé, des applications ne couvrent pas l'effacement"
        );
    }
}
