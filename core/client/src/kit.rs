use vault_crypto::{RecoveryKey, SecretKey};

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

/// Rejects master passwords that are short or easy to guess.
pub fn check_password(password: &str, email: &str) -> Result<(), Error> {
    let long_enough = password.chars().count() >= MIN_PASSWORD;
    if long_enough && zxcvbn::zxcvbn(password, &[email]).score() >= zxcvbn::Score::Three {
        Ok(())
    } else {
        Err(Error::WeakPassword)
    }
}
