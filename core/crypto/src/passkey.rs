use std::fmt;

use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use zeroize::Zeroizing;

use crate::Error;
use crate::keys::random;

/// Private key of a passkey: ECDSA with P-256 and SHA-256.
pub struct PasskeyKey(SigningKey);

impl PasskeyKey {
    pub fn generate() -> Result<PasskeyKey, Error> {
        loop {
            let bytes: Zeroizing<[u8; 32]> = Zeroizing::new(random()?);
            // Fails only for zero and numbers above the order of the group.
            if let Ok(key) = SigningKey::from_slice(bytes.as_slice()) {
                return Ok(PasskeyKey(key));
            }
        }
    }

    pub fn from_pkcs8(der: &[u8]) -> Result<PasskeyKey, Error> {
        SigningKey::from_pkcs8_der(der)
            .map(PasskeyKey)
            .map_err(|_| Error::PasskeyKey)
    }

    pub fn to_pkcs8(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let der = self.0.to_pkcs8_der().map_err(|_| Error::PasskeyKey)?;
        Ok(Zeroizing::new(der.as_bytes().to_vec()))
    }

    /// The uncompressed point: 4, x and y.
    pub fn public_key(&self) -> Vec<u8> {
        self.0
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec()
    }

    /// Returns the signature in DER.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature: Signature = self.0.sign(message);
        signature.to_der().as_bytes().to_vec()
    }
}

impl fmt::Debug for PasskeyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PasskeyKey(..)")
    }
}
