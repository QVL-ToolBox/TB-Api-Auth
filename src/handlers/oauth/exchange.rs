use super::error::{OAuthError, storage_failure};
use super::pkce;
use super::token::{TokenRequest, grant_failure, native_client, token_response};
use crate::config::oauth::{OAuthClientConfig, OAuthConfig};
use crate::domain::user::User;
use crate::handlers::session::{NativeAuthorization, Origin, forget_enrolled_device, open_session};
use crate::repository::oauth_grants::OAuthGrant;
use crate::services::secure_token;
use crate::state::AppState;
use axum::response::Response;
use mongodb::bson::oid::ObjectId;
use std::net::IpAddr;

struct CodeExchange<'a> {
    client: &'a OAuthClientConfig,
    redirect_uri: &'a str,
    code_hash: String,
    code_verifier: &'a str,
    device_secret: Option<&'a str>,
}

impl<'a> CodeExchange<'a> {
    fn parse(oauth: &'a OAuthConfig, request: &'a TokenRequest) -> Result<Self, OAuthError> {
        let (Some(client_id), Some(redirect_uri), Some(code), Some(code_verifier)) = (
            request.client_id.as_deref(),
            request.redirect_uri.as_deref(),
            request.code.as_deref(),
            request.code_verifier.as_deref(),
        ) else {
            return Err(OAuthError::InvalidRequest);
        };
        let client = oauth.client(client_id).ok_or(OAuthError::InvalidClient)?;
        if !pkce::is_valid_verifier(code_verifier) {
            return Err(OAuthError::InvalidRequest);
        }
        Ok(Self {
            client,
            redirect_uri,
            code_hash: secure_token::hash(code),
            code_verifier,
            device_secret: request.device_secret.as_deref(),
        })
    }

    fn is_bound_to(&self, grant: &OAuthGrant) -> bool {
        grant.client_id == self.client.client_id
            && grant.redirect_uri == self.redirect_uri
            && pkce::verifies(self.code_verifier, &grant.code_challenge)
    }

    fn authorization(&self, family_id: ObjectId) -> NativeAuthorization<'_> {
        NativeAuthorization {
            family_id,
            client_id: &self.client.client_id,
            device_label: &self.client.name,
        }
    }
}

pub async fn exchange_code(
    state: &AppState,
    oauth: &OAuthConfig,
    request: &TokenRequest,
    client_ip: IpAddr,
) -> Result<Response, OAuthError> {
    let exchange = CodeExchange::parse(oauth, request)?;
    let family_id = ObjectId::new();
    let grant = consume_code(state, &exchange.code_hash, family_id).await?;
    if !exchange.is_bound_to(&grant) {
        tracing::info!(
            user_id = %grant.user_id,
            client_id = %grant.client_id,
            "Échange de code refusé : client, URI de retour ou vérificateur PKCE différent"
        );
        return Err(OAuthError::InvalidGrant);
    }
    let user = grant_owner(state, &grant).await?;
    let issued = open_session(
        state,
        &user,
        Origin::Authorization(exchange.authorization(family_id)),
        native_client(client_ip, exchange.device_secret),
    )
    .await
    .map_err(grant_failure)?;
    if let Err(error) = ensure_not_replayed(state, &exchange.code_hash, family_id).await {
        if let Some(device_id) = issued.enrolled_device_id() {
            forget_enrolled_device(state, grant.user_id, device_id).await;
        }
        return Err(error);
    }
    tracing::info!(
        user_id = %grant.user_id,
        client_id = %grant.client_id,
        family_id = %family_id,
        device_id = ?issued.native_device_id,
        "Code d'autorisation échangé : session native ouverte"
    );
    token_response(issued)
}

async fn consume_code(
    state: &AppState,
    code_hash: &str,
    family_id: ObjectId,
) -> Result<OAuthGrant, OAuthError> {
    let consumed = state
        .oauth_grants
        .consume_code(code_hash, family_id)
        .await
        .map_err(storage_failure)?;
    match consumed {
        Some(grant) => Ok(grant),
        None => {
            revoke_replayed_family(state, code_hash).await?;
            Err(OAuthError::InvalidGrant)
        }
    }
}

async fn revoke_replayed_family(state: &AppState, code_hash: &str) -> Result<(), OAuthError> {
    let replayed = state
        .oauth_grants
        .mark_replayed(code_hash)
        .await
        .map_err(storage_failure)?;
    if let Some(grant) = replayed
        && let Some(family_id) = grant.family_id
    {
        revoke_family(state, family_id).await;
        tracing::warn!(
            user_id = %grant.user_id,
            client_id = %grant.client_id,
            family_id = %family_id,
            "Code d'autorisation rejoué : famille émise révoquée"
        );
    }
    Ok(())
}

async fn grant_owner(state: &AppState, grant: &OAuthGrant) -> Result<User, OAuthError> {
    state
        .users
        .find_by_id(grant.user_id)
        .await
        .map_err(storage_failure)?
        .ok_or(OAuthError::InvalidGrant)
}

async fn ensure_not_replayed(
    state: &AppState,
    code_hash: &str,
    family_id: ObjectId,
) -> Result<(), OAuthError> {
    match state.oauth_grants.find_by_code_hash(code_hash).await {
        Ok(Some(grant)) if !grant.replayed => Ok(()),
        Ok(_) => {
            revoke_family(state, family_id).await;
            tracing::warn!(
                family_id = %family_id,
                "Code d'autorisation rejoué pendant l'échange : famille révoquée"
            );
            Err(OAuthError::InvalidGrant)
        }
        Err(error) => {
            revoke_family(state, family_id).await;
            Err(storage_failure(error))
        }
    }
}

async fn revoke_family(state: &AppState, family_id: ObjectId) {
    if let Err(error) = state.refresh_tokens.revoke_family(family_id).await {
        tracing::error!(
            error = %error,
            family_id = %family_id,
            "Révocation de la famille native en échec"
        );
    }
}
