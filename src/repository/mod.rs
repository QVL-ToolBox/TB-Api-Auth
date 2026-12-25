pub mod login_events;
pub mod oauth_grants;
pub mod refresh_tokens;
pub mod reset_tokens;
pub mod roles;
pub mod settings;
pub mod users;

use mongodb::bson::{DateTime, doc};
use mongodb::options::ClientOptions;
use mongodb::{Client, Database};
use std::time::Duration;

const SERVER_SELECTION_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DatabaseError {
    #[error("MONGO_URI ne nomme aucune base (attendu : mongodb://<hôte>:<port>/<base>)")]
    MissingDatabaseName,
    #[error("{0}")]
    Mongo(#[from] mongodb::error::Error),
}

pub async fn connect(uri: &str) -> Result<Database, DatabaseError> {
    let mut options = ClientOptions::parse(uri).await?;
    options.server_selection_timeout = Some(SERVER_SELECTION_TIMEOUT);
    let client = Client::with_options(options)?;
    let db = client
        .default_database()
        .ok_or(DatabaseError::MissingDatabaseName)?;
    db.run_command(doc! { "ping": 1 }).await?;
    Ok(db)
}

pub fn later_than(instant: DateTime, delay: Duration) -> DateTime {
    DateTime::from_millis(instant.timestamp_millis() + delay.as_millis() as i64)
}
