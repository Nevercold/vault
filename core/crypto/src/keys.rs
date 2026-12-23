use std::fmt;

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::Error;

/// Random bytes from the operating system.
pub fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Random)?;
    Ok(bytes)
}

macro_rules! secret {
    ($(#[$doc:meta])* $name:ident, $len:literal) => {
        $(#[$doc])*
        #[derive(Clone, Zeroize, ZeroizeOnDrop)]
        pub struct $name([u8; $len]);

        impl $name {
            pub fn generate() -> Result<Self, Error> {
                random().map(Self)
            }

            pub fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// The raw key. Callers must not log or persist it.
            pub fn expose(&self) -> &[u8; $len] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    };
}

secret!(
    /// Second factor of the password input. Never leaves the user's devices.
    SecretKey,
    16
);
secret!(RecoveryKey, 32);
secret!(AccountKey, 32);
secret!(VaultKey, 32);
secret!(ItemKey, 32);
secret!(AttachmentKey, 32);
secret!(
    /// Unlocks the account on one device. Apps keep it in the system's key
    /// store, behind biometrics.
    QuickKey,
    32
);

impl QuickKey {
    pub fn kek(&self) -> Result<Kek, Error> {
        Kek::derive(&self.0, "vault/v1/kek/quick")
    }
}

/// Key encryption key for one kind of `account_key` wrap.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Kek(pub(crate) [u8; 32]);

impl Kek {
    pub(crate) fn derive(ikm: &[u8], info: &str) -> Result<Kek, Error> {
        let mut key = [0; 32];
        Hkdf::<Sha256>::new(None, ikm)
            .expand(info.as_bytes(), &mut key)
            .map_err(|_| Error::Stretching)?;
        Ok(Kek(key))
    }
}

impl fmt::Debug for Kek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Kek(..)")
    }
}
