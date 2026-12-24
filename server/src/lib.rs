//! Server that stores encrypted vaults. It never sees plaintext or keys.

mod accounts;
mod app;
pub mod backup;
mod db;
mod emergency;
mod error;
mod http;
mod limits;
mod logins;
mod organizations;
mod pairings;
mod provisioning;
mod push;
mod storage;
mod vaults;

pub use app::{App, Config};
pub use db::Database;
pub use error::Error;
pub use http::{router, serve};
