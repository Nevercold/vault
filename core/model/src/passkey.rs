use std::fmt;

use sha2::{Digest, Sha256};
use vault_crypto::PasskeyKey;
use vault_state::cbor::{Value, record};
use zeroize::Zeroizing;

use crate::Error;

const PREFIX: &str = "passkey.";

/// Algorithm identifier of ECDSA with P-256 and SHA-256 in COSE.
pub const ES256: i64 = -7;

const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;
/// The passkey can be, and is, on several devices.
const SYNCED: u8 = 0x08 | 0x10;
const HAS_CREDENTIAL: u8 = 0x40;

/// A discoverable WebAuthn credential.
///
/// The methods that answer requests report the user as verified, so apps must
/// unlock the account for each request.
#[derive(Clone, PartialEq, Eq)]
pub struct Passkey {
    pub credential_id: Vec<u8>,
    /// Domain of the website.
    pub rp_id: String,
    pub user_name: String,
    pub display_name: String,
    /// Identifies the user on the website.
    pub user_handle: Vec<u8>,
    /// Private key in PKCS #8.
    pub key: Zeroizing<Vec<u8>>,
    /// Milliseconds since 1970, or 0 if unknown.
    pub created_at: u64,
}

/// Answer to a login request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assertion {
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
}

impl Passkey {
    pub fn create(
        rp_id: &str,
        user_name: &str,
        user_handle: &[u8],
        now: u64,
    ) -> Result<Passkey, Error> {
        let credential_id: [u8; 32] = vault_crypto::random()?;
        Ok(Passkey {
            credential_id: credential_id.to_vec(),
            rp_id: rp_id.to_owned(),
            user_name: user_name.to_owned(),
            display_name: String::new(),
            user_handle: user_handle.to_vec(),
            key: PasskeyKey::generate()?.to_pkcs8()?,
            created_at: now,
        })
    }

    /// Name of the field in an item.
    pub fn field_name(&self) -> String {
        let id: String = self
            .credential_id
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("{PREFIX}{id}")
    }

    pub fn to_value(&self) -> Value {
        record([
            Value::Text(self.rp_id.clone()),
            Value::Text(self.user_name.clone()),
            Value::Text(self.display_name.clone()),
            Value::Bytes(self.user_handle.clone()),
            Value::Bytes(self.key.to_vec()),
            Value::Uint(self.created_at),
        ])
    }

    /// Reads a field. Returns `None` if it is not a passkey, or one of an
    /// unknown format.
    pub fn from_field(name: &str, value: &Value) -> Option<Passkey> {
        let credential_id = from_hex(name.strip_prefix(PREFIX)?)?;
        let [
            Value::Text(rp_id),
            Value::Text(user_name),
            Value::Text(display_name),
            Value::Bytes(user_handle),
            Value::Bytes(key),
            Value::Uint(created_at),
        ] = value.clone().fields().ok()?
        else {
            return None;
        };
        Some(Passkey {
            credential_id,
            rp_id,
            user_name,
            display_name,
            user_handle,
            key: Zeroizing::new(key),
            created_at,
        })
    }

    fn authenticator_data(&self, flags: u8) -> Vec<u8> {
        let mut data = Sha256::digest(self.rp_id.as_bytes()).to_vec();
        data.push(USER_PRESENT | USER_VERIFIED | SYNCED | flags);
        // Synced passkeys do not count signatures.
        data.extend([0; 4]);
        data
    }

    /// The attestation object for a new passkey. It proves nothing about the
    /// program that created it.
    pub fn attestation(&self) -> Result<Vec<u8>, Error> {
        let public_key = PasskeyKey::from_pkcs8(&self.key)?.public_key();
        let (Some(x), Some(y)) = (public_key.get(1..33), public_key.get(33..65)) else {
            return Err(vault_crypto::Error::PasskeyKey.into());
        };
        let id_length = u16::try_from(self.credential_id.len()).map_err(|_| Error::TooLarge)?;

        let mut data = self.authenticator_data(HAS_CREDENTIAL);
        // No AAGUID, so websites do not learn which program this is.
        data.extend([0; 16]);
        data.extend(id_length.to_be_bytes());
        data.extend(&self.credential_id);
        // COSE key: {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
        data.extend([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 32]);
        data.extend(x);
        data.extend([0x22, 0x58, 32]);
        data.extend(y);

        // {"fmt": "none", "attStmt": {}, "authData": data}
        let mut object = vec![0xa3];
        object.extend(Value::Text("fmt".into()).encode());
        object.extend(Value::Text("none".into()).encode());
        object.extend(Value::Text("attStmt".into()).encode());
        object.push(0xa0);
        object.extend(Value::Text("authData".into()).encode());
        object.extend(Value::Bytes(data).encode());
        Ok(object)
    }

    pub fn sign(&self, client_data_hash: &[u8]) -> Result<Assertion, Error> {
        let authenticator_data = self.authenticator_data(0);
        let message = [authenticator_data.as_slice(), client_data_hash].concat();
        Ok(Assertion {
            signature: PasskeyKey::from_pkcs8(&self.key)?.sign(&message),
            authenticator_data,
        })
    }
}

impl fmt::Debug for Passkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Passkey({})", self.rp_id)
    }
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.is_ascii() || !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}
