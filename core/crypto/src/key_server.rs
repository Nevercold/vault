//! Exchange with the key server of an organization. Implements section 11 of
//! `spec/keys.md`.

use sha2::{Digest, Sha256};
use vault_state::Hash;
use vault_state::cbor::Value;
use zeroize::Zeroizing;

use crate::kem::{self, DecryptionKey, Sealed};
use crate::keys::random;
use crate::{Error, aead};

const INFO: &str = "vault/v1/key-server";

fn context(name: &str, value: &[u8]) -> Value {
    Value::Array(vec![Value::Text(name.into()), Value::Bytes(value.to_vec())])
}

/// Goes into the token of the identity provider. Nobody but the person who
/// logged in can read the answer to it. In hexadecimal digits.
pub fn key_server_nonce(public_key: &[u8]) -> String {
    let hash: Hash = Sha256::digest(context(INFO, public_key).encode()).into();
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The side of the client. Used for one request.
pub struct KeyServerRequest(DecryptionKey);

impl KeyServerRequest {
    pub fn generate() -> Result<Self, Error> {
        Ok(KeyServerRequest(DecryptionKey::generate()?))
    }

    pub fn public_key(&self) -> Result<Vec<u8>, Error> {
        self.0.public_key()
    }

    pub fn open(&self, answer: &KeyServerAnswer) -> Result<Zeroizing<Vec<u8>>, Error> {
        let sealed = Sealed {
            encapsulated: answer.encapsulated.clone(),
            ciphertext: answer.ciphertext.clone(),
        };
        self.0.open(&sealed, INFO.as_bytes(), &[])
    }
}

/// Encrypted for the key in a request.
#[derive(Debug, Clone)]
pub struct KeyServerAnswer {
    pub encapsulated: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl KeyServerAnswer {
    pub fn seal(public_key: &[u8], answer: &[u8]) -> Result<Self, Error> {
        let sealed = kem::seal(public_key, INFO.as_bytes(), answer, &[])?;
        Ok(KeyServerAnswer {
            encapsulated: sealed.encapsulated,
            ciphertext: sealed.ciphertext,
        })
    }
}

/// Encrypts what a key server or a relay has to remember.
pub struct StorageKey(Zeroizing<[u8; 32]>);

impl StorageKey {
    pub fn generate() -> Result<Self, Error> {
        Ok(Self::from_bytes(random()?))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        StorageKey(Zeroizing::new(bytes))
    }

    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    /// `purpose` and `subject` are needed again to open it.
    pub fn seal(&self, purpose: &str, subject: &str, contents: &[u8]) -> Result<Vec<u8>, Error> {
        aead::seal(&self.0, &context(purpose, subject.as_bytes()), contents)
    }

    pub fn open(
        &self,
        purpose: &str,
        subject: &str,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        aead::open(&self.0, &context(purpose, subject.as_bytes()), sealed)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn answers_are_only_for_the_one_who_asked() {
        let request = KeyServerRequest::generate().unwrap();
        let answer = KeyServerAnswer::seal(&request.public_key().unwrap(), b"keys").unwrap();
        assert_eq!(request.open(&answer).unwrap().as_slice(), b"keys");
        let other = KeyServerRequest::generate().unwrap();
        assert!(other.open(&answer).is_err());
    }

    #[test]
    fn stored_accounts_cannot_be_swapped() {
        let key = StorageKey::generate().unwrap();
        let sealed = key.seal("account", "ada", b"keys").unwrap();
        let opened = key.open("account", "ada", &sealed).unwrap();
        assert_eq!(opened.as_slice(), b"keys");
        assert!(key.open("account", "bob", &sealed).is_err());
        assert!(key.open("other", "ada", &sealed).is_err());
    }
}
