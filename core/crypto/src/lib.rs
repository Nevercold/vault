//! Login, key hierarchy and encryption. Implements `spec/keys.md`.

mod aead;
mod attachment;
mod device;
mod emergency;
mod error;
mod identity;
mod kem;
mod key_server;
mod keys;
pub mod opaque;
mod organization;
mod pairing;
mod passkey;
mod password;
mod share;
mod text;

pub use aead::{ItemRef, SealedItem, WrapKind, blob_hash, open_list, seal_list};
pub use attachment::BlockRef;
pub use device::DeviceKey;
pub use emergency::EmergencyAccess;
pub use error::Error;
pub use identity::{Identity, KeyBundle};
pub use key_server::{KeyServerAnswer, KeyServerRequest, StorageKey, key_server_nonce};
pub use keys::{
    AccountKey, AttachmentKey, Kek, QuickKey, RecoveryKey, SecretKey, VaultKey, random,
};
pub use organization::{JoinRequest, OrgKeys, OrgRecovery, login_nonce};
pub use pairing::{PairingCode, PairingReceiver, PairingSender};
pub use passkey::PasskeyKey;
pub use password::{Level, PasswordInput};
pub use share::Share;
pub use text::word_list;
