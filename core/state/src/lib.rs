//! Validation of states received from an untrusted server.
//!
//! Implements `spec/state-model.md` and sections 2 to 5 of
//! `spec/organizations.md`. The item list is not covered.

mod account;
pub mod cbor;
mod error;
mod manifest;
mod members;
mod organization;
mod signed;
mod vault;

pub use account::{AccountChain, AccountState, Device};
pub use error::Error;
pub use manifest::Manifest;
pub use members::{Genesis, Member, MemberList, Role};
pub use organization::{
    OrgGenesis, OrgMember, OrgRole, OrgSso, OrgState, Organization, root_approval, verify_approval,
};
pub use signed::{Hash, Id, Kind, Signed, fingerprint, hash};
pub use vault::{Outcome, Vault};
