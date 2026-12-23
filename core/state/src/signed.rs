use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::Error;
use crate::cbor::{Value, record};

pub type Hash = [u8; 32];
pub type Id = [u8; 16];

/// Purpose of a signed object. Each one has its own signature domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    VaultGenesis,
    MemberList,
    Manifest,
    AccountState,
    KeyBundle,
    Share,
    ServerChallenge,
    EmergencyAccess,
    OrgGenesis,
    OrgState,
    OrgRootApproval,
    OrgRecovery,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::VaultGenesis => "vault-genesis",
            Kind::MemberList => "member-list",
            Kind::Manifest => "manifest",
            Kind::AccountState => "account-state",
            Kind::KeyBundle => "key-bundle",
            Kind::Share => "share",
            Kind::ServerChallenge => "server-challenge",
            Kind::EmergencyAccess => "emergency-access",
            Kind::OrgGenesis => "org-genesis",
            Kind::OrgState => "org-state",
            Kind::OrgRootApproval => "org-root-approval",
            Kind::OrgRecovery => "org-recovery",
        }
    }
}

/// Hash that identifies an object. It does not cover the signature.
pub fn hash(kind: Kind, payload: &[u8]) -> Hash {
    Sha256::new()
        .chain_update(b"vault/v1/hash/")
        .chain_update(kind.name())
        .chain_update([0])
        .chain_update(payload)
        .finalize()
        .into()
}

pub fn fingerprint(public_key: &[u8; 32]) -> Hash {
    Sha256::digest(public_key).into()
}

fn message(kind: Kind, payload: &[u8]) -> Vec<u8> {
    [b"vault/v1/", kind.name().as_bytes(), &[0], payload].concat()
}

/// A decoded envelope. Its contents are untrusted until [`Signed::verify`]
/// returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    kind: String,
    payload: Vec<u8>,
    public_key: [u8; 32],
    signature: [u8; 64],
}

impl Signed {
    pub fn sign(kind: Kind, payload: Vec<u8>, key: &SigningKey) -> Signed {
        Signed {
            kind: kind.name().to_owned(),
            signature: key.sign(&message(kind, &payload)).to_bytes(),
            public_key: key.verifying_key().to_bytes(),
            payload,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        record([
            Value::Text(self.kind.clone()),
            Value::Bytes(self.payload.clone()),
            Value::Bytes(self.public_key.to_vec()),
            Value::Bytes(self.signature.to_vec()),
        ])
        .encode()
    }

    pub fn decode(input: &[u8]) -> Result<Signed, Error> {
        let [kind, payload, public_key, signature] = Value::decode(input)?.fields()?;
        let Value::Text(kind) = kind else {
            return Err(Error::Encoding);
        };
        Ok(Signed {
            kind,
            payload: payload.bytes()?,
            public_key: public_key.fixed()?,
            signature: signature.fixed()?,
        })
    }

    /// Checks type and signature. Returns the payload and the fingerprint of
    /// the signer. Whether that signer is allowed to sign is up to the caller.
    pub fn verify(&self, expected: Kind) -> Result<(&[u8], Hash), Error> {
        if self.kind != expected.name() {
            return Err(Error::WrongType);
        }
        if !is_canonical(&self.public_key) {
            return Err(Error::Signature);
        }
        VerifyingKey::from_bytes(&self.public_key)
            .and_then(|key| {
                key.verify_strict(
                    &message(expected, &self.payload),
                    &Signature::from_bytes(&self.signature),
                )
            })
            .map_err(|_| Error::Signature)?;
        Ok((&self.payload, fingerprint(&self.public_key)))
    }
}

/// Whether the encoded y coordinate is below the field prime 2^255 - 19.
fn is_canonical(public_key: &[u8; 32]) -> bool {
    let [first, middle @ .., last] = public_key;
    !(*first >= 0xed && middle.iter().all(|b| *b == 0xff) && last & 0x7f == 0x7f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_canonical_keys_are_detected() {
        let mut key = [0xff; 32];
        key[31] = 0x7f;
        key[0] = 0xed;
        assert!(!is_canonical(&key));
        key[31] = 0xff;
        assert!(!is_canonical(&key));
        key[0] = 0xec;
        assert!(is_canonical(&key));
    }
}
