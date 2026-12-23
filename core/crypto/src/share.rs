use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, single_shot_open, single_shot_seal,
};
use vault_state::cbor::{Value, record};
use vault_state::{Hash, Id, Kind, MemberList, Role, Signed};
use zeroize::Zeroizing;

use crate::aead::to_key;
use crate::identity::SUITE_X25519;
use crate::{Error, Identity, KeyBundle, VaultKey};

const INFO: &[u8] = b"vault/v1/share";

/// A `vault_key` received from another member.
#[derive(Debug)]
pub struct Share {
    pub key_epoch: u64,
    pub role: Role,
    pub vault_key: VaultKey,
}

fn context(
    vault_id: &Hash,
    key_epoch: u64,
    user_id: &Id,
    fingerprint: &Hash,
    role: Role,
) -> [Value; 6] {
    [
        Value::Bytes(vault_id.to_vec()),
        Value::Uint(key_epoch),
        Value::Bytes(user_id.to_vec()),
        Value::Bytes(fingerprint.to_vec()),
        Value::Uint(role as u64),
        Value::Uint(SUITE_X25519),
    ]
}

impl Share {
    /// Wraps a `vault_key` for a user whose keys have been verified.
    pub fn create(
        sender: &Identity,
        recipient: &KeyBundle,
        vault_id: &Hash,
        key_epoch: u64,
        role: Role,
        vault_key: &VaultKey,
    ) -> Result<Signed, Error> {
        let context = context(
            vault_id,
            key_epoch,
            &recipient.user_id,
            &recipient.fingerprint,
            role,
        );
        let public_key = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&recipient.x25519)
            .map_err(|_| Error::Encrypt)?;
        let (encapsulated, ciphertext) =
            single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
                &OpModeS::Base,
                &public_key,
                INFO,
                vault_key.expose(),
                &Value::Array(context.to_vec()).encode(),
            )
            .map_err(|_| Error::Encrypt)?;

        let [vault_id, key_epoch, user_id, fingerprint, role, suite] = context;
        let payload = record([
            Value::Uint(1),
            vault_id,
            key_epoch,
            user_id,
            fingerprint,
            role,
            suite,
            Value::Bytes(encapsulated.to_bytes().to_vec()),
            Value::Bytes(ciphertext),
        ]);
        Ok(sender.sign(Kind::Share, payload.encode()))
    }

    /// Opens a share addressed to `recipient`. `members` must be the verified
    /// member list of the vault. The caller compares `key_epoch` with the
    /// current manifest.
    pub fn open(
        signed: &Signed,
        recipient: &Identity,
        user_id: &Id,
        members: &MemberList,
    ) -> Result<Share, Error> {
        use vault_state::Error as Invalid;

        let (payload, signer) = signed.verify(Kind::Share)?;
        let [
            version,
            vault_id,
            key_epoch,
            to_user,
            to_key_print,
            role,
            suite,
            encapsulated,
            ciphertext,
        ] = Value::decode(payload)?.fields()?;
        if version.uint()? != 1 {
            return Err(Invalid::Version.into());
        }
        let vault_id = vault_id.fixed()?;
        let key_epoch = key_epoch.uint()?;
        let role = Role::from_uint(role.uint()?)?;
        let own = recipient.fingerprint();
        if vault_id != members.vault_id
            || to_user.fixed::<16>()? != *user_id
            || to_key_print.fixed::<32>()? != own
        {
            return Err(Invalid::WrongSubject.into());
        }
        let own_entry = members
            .members
            .iter()
            .any(|m| m.user_id == *user_id && m.fingerprint == own && m.role == role);
        if members.role_of(&signer) < Some(Role::Manage) || !own_entry {
            return Err(Invalid::NotPermitted.into());
        }
        if suite.uint()? != SUITE_X25519 {
            return Err(Error::UnsupportedSuite);
        }

        let encapsulated =
            <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&encapsulated.bytes()?)
                .map_err(|_| Error::Decrypt)?;
        let context = context(&vault_id, key_epoch, user_id, &own, role);
        let vault_key = single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &OpModeR::Base,
            &recipient.decryption_key()?,
            &encapsulated,
            INFO,
            &ciphertext.bytes()?,
            &Value::Array(context.to_vec()).encode(),
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)?;
        Ok(Share {
            key_epoch,
            role,
            vault_key: VaultKey::from_bytes(to_key(&vault_key)?),
        })
    }
}
