//! Validation of states received from an untrusted server.
//!
//! Implements `spec/state-model.md`. Organization vaults and the item list are
//! not covered yet.

mod account;
pub mod cbor;
mod error;
mod manifest;
mod members;
mod signed;
mod vault;

pub use account::{AccountChain, AccountState, Device};
pub use error::Error;
pub use manifest::Manifest;
pub use members::{Genesis, Member, MemberList, Role};
pub use signed::{Hash, Id, Kind, Signed, fingerprint, hash};
pub use vault::{Outcome, Vault};
