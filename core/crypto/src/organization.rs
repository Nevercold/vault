//! Keys of an organization. Implements sections 1, 6 and 7 of
//! `spec/organizations.md`.

use std::fmt;

use ed25519_dalek::SigningKey;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use vault_state::cbor::{Value, record};
use vault_state::{Hash, Id, Kind, Signed, fingerprint};
use zeroize::Zeroizing;

use crate::kem::{self, DecryptionKey, SUITE, Sealed};
use crate::keys::random;
use crate::{Error, Identity, VaultKey};

const INFO: &[u8] = b"vault/v1/org-recovery";

/// The private root and recovery keys. Only owners have them.
pub struct OrgKeys {
    root: SigningKey,
    recovery: DecryptionKey,
}

impl OrgKeys {
    pub fn generate() -> Result<Self, Error> {
        let seed = Zeroizing::new(random()?);
        Ok(OrgKeys {
            root: SigningKey::from_bytes(&seed),
            recovery: DecryptionKey::generate()?,
        })
    }

    /// The root key followed by the recovery key.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let root = Zeroizing::new(self.root.to_bytes());
        Zeroizing::new([root.as_slice(), self.recovery.expose()].concat())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let (root, recovery) = bytes.split_first_chunk().ok_or(Error::Decrypt)?;
        let recovery = recovery.try_into().map_err(|_| Error::Decrypt)?;
        Ok(OrgKeys {
            root: SigningKey::from_bytes(root),
            recovery: DecryptionKey::from_bytes(recovery),
        })
    }

    /// Fingerprint of the root key.
    pub fn root(&self) -> Hash {
        fingerprint(&self.root.verifying_key().to_bytes())
    }

    pub fn recovery_key(&self) -> Result<Vec<u8>, Error> {
        self.recovery.public_key()
    }

    pub fn sign(&self, kind: Kind, payload: Vec<u8>) -> Signed {
        Signed::sign(kind, payload, &self.root)
    }
}

impl fmt::Debug for OrgKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OrgKeys(..)")
    }
}

/// A `vault_key` for the recovery key of an organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgRecovery {
    pub org_id: Hash,
    pub vault_id: Hash,
    pub key_epoch: u64,
}

impl OrgRecovery {
    fn context(&self) -> [Value; 4] {
        [
            Value::Bytes(self.org_id.to_vec()),
            Value::Bytes(self.vault_id.to_vec()),
            Value::Uint(self.key_epoch),
            Value::Uint(SUITE),
        ]
    }

    pub fn seal(
        &self,
        sender: &Identity,
        recovery_key: &[u8],
        key: &VaultKey,
    ) -> Result<Signed, Error> {
        let associated_data = Value::Array(self.context().to_vec()).encode();
        let sealed = kem::seal(recovery_key, INFO, key.expose(), &associated_data)?;
        let [org_id, vault_id, key_epoch, suite] = self.context();
        let payload = record([
            Value::Uint(1),
            org_id,
            vault_id,
            key_epoch,
            suite,
            Value::Bytes(sealed.encapsulated),
            Value::Bytes(sealed.ciphertext),
        ]);
        Ok(sender.sign(Kind::OrgRecovery, payload.encode()))
    }

    fn decode(signed: &Signed) -> Result<(Self, Hash, Sealed), Error> {
        let (payload, signer) = signed.verify(Kind::OrgRecovery)?;
        let [
            version,
            org_id,
            vault_id,
            key_epoch,
            suite,
            encapsulated,
            ciphertext,
        ] = Value::decode(payload)?.fields()?;
        if version.uint()? != 1 {
            return Err(vault_state::Error::Version.into());
        }
        if suite.uint()? != SUITE {
            return Err(Error::UnsupportedSuite);
        }
        let recovery = OrgRecovery {
            org_id: org_id.fixed()?,
            vault_id: vault_id.fixed()?,
            key_epoch: key_epoch.uint()?,
        };
        let sealed = Sealed {
            encapsulated: encapsulated.bytes()?,
            ciphertext: ciphertext.bytes()?,
        };
        Ok((recovery, signer, sealed))
    }

    /// Returns what it is for, without the key.
    pub fn read(signed: &Signed) -> Result<Self, Error> {
        Ok(Self::decode(signed)?.0)
    }

    /// Also returns the fingerprint of the signer. The caller has to check that
    /// they are or were a member of the vault, and to use the key to decrypt
    /// the item list that the manifest names. A wrong key fails there.
    pub fn open(signed: &Signed, keys: &OrgKeys) -> Result<(Self, Hash, VaultKey), Error> {
        let (recovery, signer, sealed) = Self::decode(signed)?;
        let associated_data = Value::Array(recovery.context().to_vec()).encode();
        let key = keys.recovery.open(&sealed, INFO, &associated_data)?;
        let key = key.as_slice().try_into().map_err(|_| Error::Decrypt)?;
        Ok((recovery, signer, VaultKey::from_bytes(key)))
    }
}

/// Goes into the token of an identity provider, so that the token proves whom
/// the keys of an account belong to. In hexadecimal digits.
pub fn login_nonce(org_id: &Hash, user_id: &Id, fingerprint: &Hash) -> String {
    let subject = Value::Array(vec![
        Value::Text("vault/v1/org-login".into()),
        Value::Bytes(org_id.to_vec()),
        Value::Bytes(user_id.to_vec()),
        Value::Bytes(fingerprint.to_vec()),
    ]);
    use sha2::Digest;
    let hash: Hash = Sha256::digest(subject.encode()).into();
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// What an invited person sends to prove that they have the link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JoinRequest {
    pub org_id: Hash,
    pub invitation_id: Id,
    pub user_id: Id,
    pub fingerprint: Hash,
}

impl JoinRequest {
    fn mac(&self, secret: &[u8; 32]) -> Result<Hmac<Sha256>, Error> {
        let request = Value::Array(vec![
            Value::Text("vault/v1/org-join".into()),
            Value::Bytes(self.org_id.to_vec()),
            Value::Bytes(self.invitation_id.to_vec()),
            Value::Bytes(self.user_id.to_vec()),
            Value::Bytes(self.fingerprint.to_vec()),
        ]);
        let mut mac = Hmac::<Sha256>::new_from_slice(secret).map_err(|_| Error::Protocol)?;
        mac.update(&request.encode());
        Ok(mac)
    }

    pub fn code(&self, secret: &[u8; 32]) -> Result<Hash, Error> {
        Ok(self.mac(secret)?.finalize().into_bytes().into())
    }

    pub fn verify(&self, secret: &[u8; 32], code: &Hash) -> Result<(), Error> {
        self.mac(secret)?
            .verify_slice(code)
            .map_err(|_| Error::Protocol)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn owners_can_recover_vault_keys() {
        let keys = OrgKeys::generate().unwrap();
        let admin = Identity::generate().unwrap();
        let vault_key = VaultKey::generate().unwrap();
        let recovery = OrgRecovery {
            org_id: [1; 32],
            vault_id: [2; 32],
            key_epoch: 3,
        };
        let public_key = keys.recovery_key().unwrap();
        let signed = recovery.seal(&admin, &public_key, &vault_key).unwrap();
        assert_eq!(OrgRecovery::read(&signed).unwrap(), recovery);

        let stored = OrgKeys::from_bytes(&keys.to_bytes()).unwrap();
        assert_eq!(stored.root(), keys.root());
        let (opened, signer, key) = OrgRecovery::open(&signed, &stored).unwrap();
        assert_eq!(opened, recovery);
        assert_eq!(signer, admin.fingerprint());
        assert_eq!(key.expose(), vault_key.expose());
        let other = OrgKeys::generate().unwrap();
        assert!(OrgRecovery::open(&signed, &other).is_err());
        assert!(OrgKeys::from_bytes(&[0; 63]).is_err());
    }

    #[test]
    fn join_codes_cover_the_whole_request() {
        let request = JoinRequest {
            org_id: [1; 32],
            invitation_id: [2; 16],
            user_id: [3; 16],
            fingerprint: [4; 32],
        };
        let code = request.code(&[9; 32]).unwrap();
        assert!(request.verify(&[9; 32], &code).is_ok());
        assert!(request.verify(&[8; 32], &code).is_err());
        let changed = [
            JoinRequest {
                org_id: [5; 32],
                ..request
            },
            JoinRequest {
                invitation_id: [5; 16],
                ..request
            },
            JoinRequest {
                user_id: [5; 16],
                ..request
            },
            JoinRequest {
                fingerprint: [5; 32],
                ..request
            },
        ];
        for request in changed {
            assert!(request.verify(&[9; 32], &code).is_err());
        }
    }
}
