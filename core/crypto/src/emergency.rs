use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, single_shot_open, single_shot_seal,
};
use vault_state::cbor::{Value, record};
use vault_state::{Hash, Id, Kind, Signed};
use zeroize::Zeroizing;

use crate::identity::SUITE_X25519;
use crate::{Error, Identity, KeyBundle, VaultKey};

const INFO: &[u8] = b"vault/v1/emergency-access";

/// Lets a contact read some vaults after a waiting period, which the server
/// enforces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmergencyAccess {
    pub owner: Id,
    pub contact: Id,
    /// Identity of the contact.
    pub fingerprint: Hash,
    pub days: u64,
    /// Vaults with the epochs of their keys.
    pub vaults: Vec<(Hash, u64)>,
}

struct Sealed {
    encapsulated: Vec<u8>,
    ciphertext: Vec<u8>,
}

impl EmergencyAccess {
    fn context(&self) -> [Value; 6] {
        let vaults = self
            .vaults
            .iter()
            .map(|(id, epoch)| record([Value::Bytes(id.to_vec()), Value::Uint(*epoch)]));
        [
            Value::Bytes(self.owner.to_vec()),
            Value::Bytes(self.contact.to_vec()),
            Value::Bytes(self.fingerprint.to_vec()),
            Value::Uint(self.days),
            Value::Array(vaults.collect()),
            Value::Uint(SUITE_X25519),
        ]
    }

    /// Encrypts the keys of the vaults, in the same order.
    pub fn seal(
        &self,
        sender: &Identity,
        recipient: &KeyBundle,
        keys: &[&VaultKey],
    ) -> Result<Signed, Error> {
        if recipient.fingerprint != self.fingerprint
            || recipient.user_id != self.contact
            || keys.len() != self.vaults.len()
        {
            return Err(Error::Encrypt);
        }
        let context = self.context();
        let keys = keys.iter().map(|k| Value::Bytes(k.expose().to_vec()));
        let keys = Zeroizing::new(Value::Array(keys.collect()).encode());
        let public_key = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&recipient.x25519)
            .map_err(|_| Error::Encrypt)?;
        let (encapsulated, ciphertext) =
            single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
                &OpModeS::Base,
                &public_key,
                INFO,
                &keys,
                &Value::Array(context.to_vec()).encode(),
            )
            .map_err(|_| Error::Encrypt)?;
        let [owner, contact, fingerprint, days, vaults, suite] = context;
        let payload = record([
            Value::Uint(1),
            owner,
            contact,
            fingerprint,
            days,
            vaults,
            suite,
            Value::Bytes(encapsulated.to_bytes().to_vec()),
            Value::Bytes(ciphertext),
        ]);
        Ok(sender.sign(Kind::EmergencyAccess, payload.encode()))
    }

    fn decode(signed: &Signed) -> Result<(Self, Hash, Sealed), Error> {
        let (payload, signer) = signed.verify(Kind::EmergencyAccess)?;
        let [
            version,
            owner,
            contact,
            fingerprint,
            days,
            vaults,
            suite,
            encapsulated,
            ciphertext,
        ] = Value::decode(payload)?.fields()?;
        if version.uint()? != 1 {
            return Err(vault_state::Error::Version.into());
        }
        if suite.uint()? != SUITE_X25519 {
            return Err(Error::UnsupportedSuite);
        }
        let vaults = vaults.array()?.into_iter().map(|vault| {
            let [id, epoch] = vault.fields()?;
            Ok((id.fixed()?, epoch.uint()?))
        });
        let access = EmergencyAccess {
            owner: owner.fixed()?,
            contact: contact.fixed()?,
            fingerprint: fingerprint.fixed()?,
            days: days.uint()?,
            vaults: vaults.collect::<Result<_, vault_state::Error>>()?,
        };
        let sealed = Sealed {
            encapsulated: encapsulated.bytes()?,
            ciphertext: ciphertext.bytes()?,
        };
        Ok((access, signer, sealed))
    }

    /// Checks the signature. Returns the contents without the keys, and the
    /// fingerprint of the signer. The caller decides whether to trust it.
    pub fn read(signed: &Signed) -> Result<(Self, Hash), Error> {
        let (access, signer, _) = Self::decode(signed)?;
        Ok((access, signer))
    }

    /// Decrypts the keys, in the order of the vaults. `owner` is the verified
    /// fingerprint of the owner.
    pub fn open(
        signed: &Signed,
        owner: &Hash,
        recipient: &Identity,
    ) -> Result<(Self, Vec<VaultKey>), Error> {
        let (access, signer, sealed) = Self::decode(signed)?;
        if signer != *owner {
            return Err(vault_state::Error::NotPermitted.into());
        }
        if access.fingerprint != recipient.fingerprint() {
            return Err(vault_state::Error::WrongSubject.into());
        }
        let encapsulated = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&sealed.encapsulated)
            .map_err(|_| Error::Decrypt)?;
        let keys = single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &OpModeR::Base,
            &recipient.decryption_key()?,
            &encapsulated,
            INFO,
            &sealed.ciphertext,
            &Value::Array(access.context().to_vec()).encode(),
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)?;
        let keys = Value::decode(&keys)?
            .array()?
            .into_iter()
            .map(|key| Ok(VaultKey::from_bytes(key.fixed()?)))
            .collect::<Result<Vec<_>, Error>>()?;
        if keys.len() != access.vaults.len() {
            return Err(Error::Decrypt);
        }
        Ok((access, keys))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn only_the_contact_can_open_the_keys() {
        let (owner, contact, other) = (
            Identity::generate().unwrap(),
            Identity::generate().unwrap(),
            Identity::generate().unwrap(),
        );
        let access = EmergencyAccess {
            owner: [1; 16],
            contact: [2; 16],
            fingerprint: contact.fingerprint(),
            days: 7,
            vaults: vec![([3; 32], 1), ([4; 32], 5)],
        };
        let bundle = contact.key_bundle(&access.contact, 1).unwrap();
        let bundle =
            KeyBundle::verify(&bundle, &access.contact, &contact.fingerprint(), 1).unwrap();
        let keys = [VaultKey::generate().unwrap(), VaultKey::generate().unwrap()];
        assert!(access.seal(&owner, &bundle, &[&keys[0]]).is_err());
        let signed = access.seal(&owner, &bundle, &[&keys[0], &keys[1]]).unwrap();

        assert_eq!(
            EmergencyAccess::read(&signed).unwrap(),
            (access.clone(), owner.fingerprint())
        );
        let (opened, opened_keys) =
            EmergencyAccess::open(&signed, &owner.fingerprint(), &contact).unwrap();
        assert_eq!(opened, access);
        assert_eq!(opened_keys[1].expose(), keys[1].expose());
        assert!(EmergencyAccess::open(&signed, &other.fingerprint(), &contact).is_err());
        assert!(EmergencyAccess::open(&signed, &owner.fingerprint(), &other).is_err());
    }
}
