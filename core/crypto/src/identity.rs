use std::fmt;

use ed25519_dalek::SigningKey;
use vault_state::cbor::{Value, record};
use vault_state::{Hash, Id, Kind, Signed, fingerprint};
use zeroize::Zeroizing;

use crate::aead::{open, seal};
use crate::kem::{DecryptionKey, SUITE, is_public_key};
use crate::keys::random;
use crate::{AccountKey, Error};

/// A user's private keys.
pub struct Identity {
    signing: SigningKey,
    pub(crate) decryption: DecryptionKey,
}

fn context(user_id: &Id, number: u64) -> Value {
    Value::Array(vec![
        Value::Text("vault/v1/identity".into()),
        Value::Bytes(user_id.to_vec()),
        Value::Uint(number),
    ])
}

impl Identity {
    pub fn generate() -> Result<Identity, Error> {
        let seed = Zeroizing::new(random()?);
        Ok(Identity {
            signing: SigningKey::from_bytes(&seed),
            decryption: DecryptionKey::generate()?,
        })
    }

    pub fn fingerprint(&self) -> Hash {
        fingerprint(&self.signing.verifying_key().to_bytes())
    }

    pub fn sign(&self, kind: Kind, payload: Vec<u8>) -> Signed {
        Signed::sign(kind, payload, &self.signing)
    }

    /// Encrypts the private keys. `number` is the number of the key bundle.
    pub fn seal(&self, key: &AccountKey, user_id: &Id, number: u64) -> Result<Vec<u8>, Error> {
        let plaintext = Zeroizing::new(
            record([
                Value::Uint(1),
                Value::Bytes(self.signing.to_bytes().to_vec()),
                Value::Bytes(self.decryption.expose().to_vec()),
            ])
            .encode(),
        );
        seal(key.expose(), &context(user_id, number), &plaintext)
    }

    pub fn open(
        sealed: &[u8],
        key: &AccountKey,
        user_id: &Id,
        number: u64,
    ) -> Result<Identity, Error> {
        let plaintext = open(key.expose(), &context(user_id, number), sealed)?;
        let [version, signing, decryption] = Value::decode(&plaintext)?.fields()?;
        if version.uint()? != 1 {
            return Err(vault_state::Error::Version.into());
        }
        let seed = Zeroizing::new(signing.fixed()?);
        Ok(Identity {
            signing: SigningKey::from_bytes(&seed),
            decryption: DecryptionKey::from_bytes(decryption.fixed()?),
        })
    }

    pub fn key_bundle(&self, user_id: &Id, number: u64) -> Result<Signed, Error> {
        let suite = record([
            Value::Uint(SUITE),
            Value::Bytes(self.decryption.public_key()?),
        ]);
        let payload = record([
            Value::Uint(1),
            Value::Bytes(user_id.to_vec()),
            Value::Uint(number),
            Value::Array(vec![suite]),
        ]);
        Ok(self.sign(Kind::KeyBundle, payload.encode()))
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Identity(..)")
    }
}

/// Verified public keys of a user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyBundle {
    pub(crate) user_id: Id,
    pub(crate) fingerprint: Hash,
    number: u64,
    pub(crate) public_key: Vec<u8>,
}

impl KeyBundle {
    /// `pinned` is the fingerprint the client verified for this user, and
    /// `min_number` the highest bundle number it has seen for it.
    pub fn verify(
        signed: &Signed,
        user_id: &Id,
        pinned: &Hash,
        min_number: u64,
    ) -> Result<KeyBundle, Error> {
        let (payload, signer) = signed.verify(Kind::KeyBundle)?;
        if signer != *pinned {
            return Err(vault_state::Error::NotPermitted.into());
        }
        let [version, subject, number, suites] = Value::decode(payload)?.fields()?;
        if version.uint()? != 1 {
            return Err(vault_state::Error::Version.into());
        }
        if subject.fixed::<16>()? != *user_id {
            return Err(vault_state::Error::WrongSubject.into());
        }
        let number = number.uint()?;
        if number == 0 || number < min_number {
            return Err(Error::StaleKeyBundle);
        }

        let mut previous = None;
        let mut known = None;
        for entry in suites.array()? {
            let [suite, public_key] = entry.fields()?;
            let suite = suite.uint()?;
            if previous >= Some(suite) {
                return Err(vault_state::Error::Encoding.into());
            }
            previous = Some(suite);
            if suite == SUITE {
                known = Some(public_key.bytes()?).filter(|key| is_public_key(key));
            }
        }
        Ok(KeyBundle {
            user_id: *user_id,
            fingerprint: signer,
            number,
            public_key: known.ok_or(Error::UnsupportedSuite)?,
        })
    }

    pub fn number(&self) -> u64 {
        self.number
    }
}
