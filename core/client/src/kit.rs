use serde::{Deserialize, Serialize};
use vault_crypto::{RecoveryKey, SecretKey};
use zeroize::Zeroizing;

use crate::Error;

const MIN_PASSWORD: usize = 12;

/// The keys a user has to keep. Callers show them and let the user save them
/// before they pass them on, so that nobody is locked out by a crash.
#[derive(Debug, Clone)]
pub struct Kit {
    pub secret_key: SecretKey,
    pub recovery_key: RecoveryKey,
}

impl Kit {
    pub fn generate() -> Result<Kit, Error> {
        Ok(Kit {
            secret_key: SecretKey::generate()?,
            recovery_key: RecoveryKey::generate()?,
        })
    }
}

/// What the user's password opens.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordKind {
    /// The account, together with the Secret Key.
    #[default]
    Master,
    /// Only the copy on this device. The password of the account is random, and
    /// other devices get it when they are set up with this one.
    Device,
}

/// New passwords for an account.
pub(crate) struct Passwords<'a> {
    pub kind: PasswordKind,
    /// Protects the copy on this device.
    pub local: &'a str,
    /// The password of the account, if the user does not know it.
    pub account: Option<Zeroizing<String>>,
}

impl<'a> Passwords<'a> {
    pub fn new(kind: PasswordKind, password: &'a str, email: &str) -> Result<Self, Error> {
        check_password(password, email)?;
        let account = match kind {
            PasswordKind::Master => None,
            PasswordKind::Device => Some(random_password()?),
        };
        Ok(Passwords {
            kind,
            local: password,
            account,
        })
    }

    /// The one that the server knows a record of.
    pub fn for_login(&self) -> &str {
        self.account.as_deref().map_or(self.local, String::as_str)
    }
}

/// 256 bits as text.
pub(crate) fn random_password() -> Result<Zeroizing<String>, Error> {
    let bytes: Zeroizing<[u8; 32]> = Zeroizing::new(vault_crypto::random()?);
    Ok(Zeroizing::new(
        vault_protocol::Hash::from(*bytes).to_string(),
    ))
}

/// Rejects master passwords that are short or easy to guess.
pub fn check_password(password: &str, email: &str) -> Result<(), Error> {
    let long_enough = password.chars().count() >= MIN_PASSWORD;
    if long_enough && zxcvbn::zxcvbn(password, &[email]).score() >= zxcvbn::Score::Three {
        Ok(())
    } else {
        Err(Error::WeakPassword)
    }
}
