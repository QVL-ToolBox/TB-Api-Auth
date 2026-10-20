mod config;
mod domain;
mod error;
mod handlers;
mod middleware;
mod repository;
mod routes;
mod services;
mod startup;
mod state;
mod validation;

#[cfg(feature = "testing")]
pub mod testing;

pub(crate) const AUTH_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use config::ConfigError;
pub use missive::MailError;
pub use repository::DatabaseError;
pub use startup::{AdminSeedError, RunError, run};
