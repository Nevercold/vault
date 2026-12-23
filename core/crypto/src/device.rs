use std::fmt;

use hpke::kem::DhP256HkdfSha256;
use hpke::{Deserializable, Kem, Serializable};
use zeroize::Zeroizing;

use crate::Error;
use crate::keys::random;

type P256 = DhP256HkdfSha256;

/// Key pair of a device that has no hardware key store.
pub struct DeviceKey(<P256 as Kem>::PrivateKey);

impl DeviceKey {
    pub fn generate() -> Result<Self, Error> {
        let ikm = Zeroizing::new(random::<32>()?);
        let (private_key, _) = P256::derive_keypair(ikm.as_slice());
        Ok(DeviceKey(private_key))
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.to_bytes().to_vec())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        <P256 as Kem>::PrivateKey::from_bytes(bytes)
            .map(DeviceKey)
            .map_err(|_| Error::Decrypt)
    }

    pub(crate) fn private_key(&self) -> &<P256 as Kem>::PrivateKey {
        &self.0
    }

    /// Uncompressed point, as it appears in the account state.
    pub fn public_key(&self) -> Vec<u8> {
        P256::sk_to_pk(&self.0).to_bytes().to_vec()
    }
}

impl fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceKey(..)")
    }
}
