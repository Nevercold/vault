//! Encryption for a public key: HPKE base mode with X-Wing, which combines
//! X25519 and ML-KEM-768. It stays secure as long as one of them does, so what
//! is recorded today cannot be read with a quantum computer later.

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, single_shot_open, single_shot_seal,
};
use zeroize::Zeroizing;

use crate::Error;
use crate::keys::random;

/// Number of this combination of algorithms in signed objects.
pub(crate) const SUITE: u64 = 2;

/// The private key is a seed of 32 bytes.
pub(crate) struct DecryptionKey(Zeroizing<[u8; 32]>);

/// What travels to the recipient.
pub(crate) struct Sealed {
    pub encapsulated: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl DecryptionKey {
    pub fn generate() -> Result<Self, Error> {
        Ok(Self::from_bytes(random()?))
    }

    pub fn from_bytes(seed: [u8; 32]) -> Self {
        DecryptionKey(Zeroizing::new(seed))
    }

    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    fn private_key(&self) -> Result<<XWing as Kem>::PrivateKey, Error> {
        Deserializable::from_bytes(self.0.as_slice()).map_err(|_| Error::Decrypt)
    }

    pub fn public_key(&self) -> Result<Vec<u8>, Error> {
        Ok(XWing::sk_to_pk(&self.private_key()?).to_bytes().to_vec())
    }

    pub fn open(
        &self,
        sealed: &Sealed,
        info: &[u8],
        associated_data: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let encapsulated = <XWing as Kem>::EncappedKey::from_bytes(&sealed.encapsulated)
            .map_err(|_| Error::Decrypt)?;
        single_shot_open::<ChaCha20Poly1305, HkdfSha256, XWing>(
            &OpModeR::Base,
            &self.private_key()?,
            &encapsulated,
            info,
            &sealed.ciphertext,
            associated_data,
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)
    }
}

pub(crate) fn is_public_key(bytes: &[u8]) -> bool {
    <XWing as Kem>::PublicKey::from_bytes(bytes).is_ok()
}

pub(crate) fn seal(
    public_key: &[u8],
    info: &[u8],
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<Sealed, Error> {
    let public_key =
        <XWing as Kem>::PublicKey::from_bytes(public_key).map_err(|_| Error::Encrypt)?;
    let (encapsulated, ciphertext) = single_shot_seal::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeS::Base,
        &public_key,
        info,
        plaintext,
        associated_data,
    )
    .map_err(|_| Error::Encrypt)?;
    Ok(Sealed {
        encapsulated: encapsulated.to_bytes().to_vec(),
        ciphertext,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn only_the_recipient_can_open_it() {
        let key = DecryptionKey::generate().unwrap();
        let public_key = key.public_key().unwrap();
        // 1184 bytes of ML-KEM-768 and 32 of X25519.
        assert_eq!(public_key.len(), 1216);
        assert!(is_public_key(&public_key));
        assert!(!is_public_key(&[1; 32]));

        let sealed = seal(&public_key, b"info", b"secret", b"data").unwrap();
        assert_eq!(sealed.encapsulated.len(), 1120);
        let opened = key.open(&sealed, b"info", b"data").unwrap();
        assert_eq!(opened.as_slice(), b"secret");
        assert!(key.open(&sealed, b"other", b"data").is_err());
        assert!(key.open(&sealed, b"info", b"other").is_err());
        let other = DecryptionKey::generate().unwrap();
        assert!(other.open(&sealed, b"info", b"data").is_err());
    }

    #[test]
    fn public_keys_match_the_x_wing_test_vector() {
        // First vector in appendix C of draft-connolly-cfrg-xwing-kem.
        let seed = [
            0x7f, 0x9c, 0x2b, 0xa4, 0xe8, 0x8f, 0x82, 0x7d, 0x61, 0x60, 0x45, 0x50, 0x76, 0x05,
            0x85, 0x3e, 0xd7, 0x3b, 0x80, 0x93, 0xf6, 0xef, 0xbc, 0x88, 0xeb, 0x1a, 0x6e, 0xac,
            0xfa, 0x66, 0xef, 0x26,
        ];
        let start = [
            0xe2, 0x23, 0x6b, 0x35, 0xa8, 0xc2, 0x4b, 0x39, 0xb1, 0x0a, 0xa1, 0x32, 0x3a, 0x96,
            0xa9, 0x19, 0xa2, 0xce, 0xd8, 0x84, 0x00, 0x63, 0x3a, 0x7b, 0x07, 0x13, 0x17, 0x13,
            0xfc, 0x14, 0xb2, 0xb5,
        ];
        let end = [
            0x85, 0x9e, 0xdb, 0x06, 0xef, 0xf3, 0x89, 0xb2, 0x7d, 0xce, 0x59, 0x84, 0x45, 0x70,
            0x21, 0x62, 0x23, 0x59, 0x3d, 0x4b, 0xa3, 0x2d, 0x9a, 0xba, 0xc8, 0xcd, 0x04, 0x90,
            0x40, 0xef, 0x65, 0x34,
        ];
        let public_key = DecryptionKey::from_bytes(seed).public_key().unwrap();
        assert!(public_key.starts_with(&start));
        assert!(public_key.ends_with(&end));
    }

    #[test]
    fn both_parts_of_the_key_are_needed() {
        let key = DecryptionKey::generate().unwrap();
        let sealed = seal(&key.public_key().unwrap(), b"", b"secret", b"").unwrap();
        // The first bytes belong to ML-KEM, the last ones to X25519.
        for index in [0, 1119] {
            let mut encapsulated = sealed.encapsulated.clone();
            *encapsulated.get_mut(index).unwrap() ^= 1;
            let changed = Sealed {
                encapsulated,
                ciphertext: sealed.ciphertext.clone(),
            };
            assert!(key.open(&changed, b"", b"").is_err());
        }
    }
}
