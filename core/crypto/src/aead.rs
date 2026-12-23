use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use sha2::{Digest, Sha256};
use vault_state::cbor::{Value, record};
use vault_state::{Hash, Id};
use zeroize::Zeroizing;

use crate::keys::{ItemKey, random};
use crate::{AccountKey, Error, Kek, VaultKey};

const NONCE_LEN: usize = 24;

pub(crate) fn seal(key: &[u8; 32], context: &Value, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let nonce: [u8; NONCE_LEN] = random()?;
    let payload = Payload {
        msg: plaintext,
        aad: &context.encode(),
    };
    let ciphertext = XChaCha20Poly1305::new(&(*key).into())
        .encrypt(&XNonce::from(nonce), payload)
        .map_err(|_| Error::Encrypt)?;
    Ok([nonce.as_slice(), &ciphertext].concat())
}

pub(crate) fn open(
    key: &[u8; 32],
    context: &Value,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let (nonce, ciphertext) = sealed
        .split_first_chunk::<NONCE_LEN>()
        .ok_or(Error::Decrypt)?;
    let payload = Payload {
        msg: ciphertext,
        aad: &context.encode(),
    };
    XChaCha20Poly1305::new(&(*key).into())
        .decrypt(&XNonce::from(*nonce), payload)
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)
}

pub(crate) fn to_key(bytes: &[u8]) -> Result<[u8; 32], Error> {
    bytes.try_into().map_err(|_| Error::Decrypt)
}

/// Which key protects a copy of the `account_key`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrapKind {
    Opaque,
    Recovery,
    Local,
    Quick,
}

fn account_key_context(user_id: &Id, kind: WrapKind) -> Value {
    let kind = match kind {
        WrapKind::Opaque => "opaque",
        WrapKind::Recovery => "recovery",
        WrapKind::Local => "local",
        WrapKind::Quick => "quick",
    };
    Value::Array(vec![
        Value::Text("vault/v1/account-key".into()),
        Value::Bytes(user_id.to_vec()),
        Value::Text(kind.into()),
    ])
}

impl AccountKey {
    pub fn wrap(&self, kek: &Kek, user_id: &Id, kind: WrapKind) -> Result<Vec<u8>, Error> {
        seal(&kek.0, &account_key_context(user_id, kind), self.expose())
    }

    pub fn unwrap(wrapped: &[u8], kek: &Kek, user_id: &Id, kind: WrapKind) -> Result<Self, Error> {
        let key = open(&kek.0, &account_key_context(user_id, kind), wrapped)?;
        to_key(&key).map(Self::from_bytes)
    }
}

fn local_context(user_id: &Id) -> Value {
    Value::Array(vec![
        Value::Text("vault/v1/local-state".into()),
        Value::Bytes(user_id.to_vec()),
    ])
}

impl AccountKey {
    /// Encrypts data that stays on the device.
    pub fn seal_local(&self, user_id: &Id, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        seal(self.expose(), &local_context(user_id), plaintext)
    }

    pub fn open_local(&self, user_id: &Id, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        open(self.expose(), &local_context(user_id), sealed)
    }

    /// Encrypts an item for the process that manages the local state.
    pub fn seal_pending(&self, user_id: &Id, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        seal(self.expose(), &pending_context(user_id), plaintext)
    }

    pub fn open_pending(&self, user_id: &Id, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        open(self.expose(), &pending_context(user_id), sealed)
    }
}

fn pending_context(user_id: &Id) -> Value {
    Value::Array(vec![
        Value::Text("vault/v1/pending-item".into()),
        Value::Bytes(user_id.to_vec()),
    ])
}

fn vault_key_context(vault_id: &Hash, key_epoch: u64) -> Value {
    Value::Array(vec![
        Value::Text("vault/v1/vault-key".into()),
        Value::Bytes(vault_id.to_vec()),
        Value::Uint(key_epoch),
    ])
}

impl VaultKey {
    /// Wraps the key for the user's own devices.
    pub fn wrap(
        &self,
        key: &AccountKey,
        vault_id: &Hash,
        key_epoch: u64,
    ) -> Result<Vec<u8>, Error> {
        seal(
            key.expose(),
            &vault_key_context(vault_id, key_epoch),
            self.expose(),
        )
    }

    pub fn unwrap(
        wrapped: &[u8],
        key: &AccountKey,
        vault_id: &Hash,
        key_epoch: u64,
    ) -> Result<Self, Error> {
        let context = vault_key_context(vault_id, key_epoch);
        let bytes = open(key.expose(), &context, wrapped)?;
        to_key(&bytes).map(Self::from_bytes)
    }
}

/// Position of an item revision. Ciphertexts are bound to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ItemRef {
    pub vault_id: Hash,
    pub item_id: Id,
    pub revision: u64,
}

impl ItemRef {
    fn context(&self, purpose: &str) -> Value {
        Value::Array(vec![
            Value::Text(purpose.into()),
            Value::Bytes(self.vault_id.to_vec()),
            Value::Bytes(self.item_id.to_vec()),
            Value::Uint(self.revision),
        ])
    }
}

/// An encrypted item revision with its own key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedItem {
    pub wrapped_key: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl SealedItem {
    /// The blob stored on the server.
    pub fn encode(&self) -> Vec<u8> {
        record([
            Value::Bytes(self.wrapped_key.clone()),
            Value::Bytes(self.ciphertext.clone()),
        ])
        .encode()
    }

    pub fn decode(blob: &[u8]) -> Result<Self, Error> {
        let [wrapped_key, ciphertext] = Value::decode(blob)?.fields()?;
        Ok(SealedItem {
            wrapped_key: wrapped_key.bytes()?,
            ciphertext: ciphertext.bytes()?,
        })
    }

    /// Encrypts with a new item key. `plaintext` must already be padded.
    pub fn seal(vault_key: &VaultKey, item: &ItemRef, plaintext: &[u8]) -> Result<Self, Error> {
        let key = ItemKey::generate()?;
        Ok(SealedItem {
            wrapped_key: seal(
                vault_key.expose(),
                &item.context("vault/v1/item-key"),
                key.expose(),
            )?,
            ciphertext: seal(key.expose(), &item.context("vault/v1/item"), plaintext)?,
        })
    }

    pub fn open(&self, vault_key: &VaultKey, item: &ItemRef) -> Result<Zeroizing<Vec<u8>>, Error> {
        let key = open(
            vault_key.expose(),
            &item.context("vault/v1/item-key"),
            &self.wrapped_key,
        )?;
        let key = ItemKey::from_bytes(to_key(&key)?);
        open(
            key.expose(),
            &item.context("vault/v1/item"),
            &self.ciphertext,
        )
    }
}

/// Identifies a blob or an encrypted item list.
pub fn blob_hash(blob: &[u8]) -> Hash {
    Sha256::digest(blob).into()
}

fn list_context(vault_id: &Hash, seq: u64) -> Value {
    Value::Array(vec![
        Value::Text("vault/v1/item-list".into()),
        Value::Bytes(vault_id.to_vec()),
        Value::Uint(seq),
    ])
}

/// Encrypts an item list. `plaintext` must already be padded.
pub fn seal_list(
    key: &VaultKey,
    vault_id: &Hash,
    seq: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    seal(key.expose(), &list_context(vault_id, seq), plaintext)
}

pub fn open_list(
    key: &VaultKey,
    vault_id: &Hash,
    seq: u64,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    open(key.expose(), &list_context(vault_id, seq), sealed)
}
