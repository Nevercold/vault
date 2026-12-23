use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{Error, Kek, SecretKey};

/// Parameters for Argon2id. They are part of the client and never come from
/// the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    One = 1,
    Two = 2,
}

impl Level {
    pub const CURRENT: Level = Level::Two;

    pub fn from_number(number: u64) -> Result<Level, Error> {
        match number {
            1 => Ok(Level::One),
            2 => Ok(Level::Two),
            _ => Err(Error::UnknownLevel),
        }
    }

    pub(crate) fn stretch(
        self,
        input: &[u8],
        salt: &[u8; 16],
        out: &mut [u8],
    ) -> Result<(), Error> {
        let mebibytes = match self {
            Level::One => 64,
            Level::Two => 256,
        };
        let params =
            Params::new(mebibytes * 1024, 3, 4, Some(out.len())).map_err(|_| Error::Stretching)?;
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(input, salt, out)
            .map_err(|_| Error::Stretching)
    }
}

/// Master password combined with the Secret Key.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PasswordInput([u8; 32]);

impl PasswordInput {
    pub fn new(secret_key: &SecretKey, master_password: &str) -> Result<Self, Error> {
        // Reserve enough space up front so that no copy is left behind by a
        // reallocation. NFC grows UTF-8 text by a factor of at most three.
        let mut normalized = Zeroizing::new(String::with_capacity(master_password.len() * 3));
        normalized.extend(master_password.nfc());
        let mut mac =
            Hmac::<Sha256>::new_from_slice(secret_key.expose()).map_err(|_| Error::Stretching)?;
        mac.update(normalized.as_bytes());
        Ok(Self(mac.finalize().into_bytes().into()))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Key for unlocking without the server.
    pub fn local_kek(&self, level: Level, local_salt: &[u8; 16]) -> Result<Kek, Error> {
        let mut stretched = Zeroizing::new([0; 32]);
        level.stretch(&self.0, local_salt, stretched.as_mut_slice())?;
        Kek::derive(stretched.as_slice(), "vault/v1/kek/local")
    }
}

impl fmt::Debug for PasswordInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PasswordInput(..)")
    }
}
