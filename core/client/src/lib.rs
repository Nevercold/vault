//! Everything a client needs besides a user interface: accounts, encrypted
//! local storage, offline edits, sync and sharing.
//!
//! All calls block. Apps run them on a background thread.

mod account;
mod attachments;
mod client;
mod emergency;
mod error;
mod generate;
mod identity;
mod key_server;
mod kit;
mod matching;
mod organizations;
mod pairing;
mod passkey;
mod rules;
mod sharing;
mod store;
mod sync;
mod transport;
mod vault;

pub use attachments::MAX_ATTACHMENT;
pub use client::{Client, ItemWriter, VaultInfo};
pub use emergency::{EmergencyContact, EmergencyOffer, EmergencySettings};
pub use error::Error;
pub use generate::{Characters, generate_passphrase, generate_password};
pub use key_server::{KeyLogin, ManagedSetup};
pub use kit::{Kit, PasswordKind, check_password};
pub use matching::{UrlRule, url_matches};
pub use organizations::{
    LOGIN_REDIRECT, OpenInvitation, OrgLogin, OrgPerson, OrgRequest, OrgVaultInfo,
    OrganizationInfo, OrganizationPreview, PendingOrganization, is_record,
};
pub use pairing::{DeviceOffer, DeviceRequest};
pub use passkey::{NewLogin, Target};
pub use rules::{Suggestions, suggest_passwords};
pub use sharing::{Contact, Person};
pub use sync::{Invitation, Report, Watcher};
pub use transport::{Http, Transport, push_handle, server_info};
pub use vault_crypto::{QuickKey, RecoveryKey, SecretKey};
pub use vault_model::{Assertion, Attachment, Item, Passkey};
pub use vault_protocol::{ErrorCode, Info, RegistrationMode};
pub use vault_state::cbor::Value;
pub use vault_state::{Hash, Id, OrgRole, OrgSso, Role};
