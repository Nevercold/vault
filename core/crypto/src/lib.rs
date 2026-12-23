//! Login, key hierarchy and encryption. Implements `spec/keys.md`.

mod aead;
mod error;
mod identity;
mod keys;
pub mod opaque;
mod password;
mod share;

pub use aead::{ItemRef, SealedItem, WrapKind, blob_hash, open_list, seal_list};
pub use error::Error;
pub use identity::{Identity, KeyBundle};
pub use keys::{AccountKey, Kek, RecoveryKey, SecretKey, VaultKey};
pub use password::{Level, PasswordInput};
pub use share::Share;
