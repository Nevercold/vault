#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("decryption failed")]
    Decrypt,
    #[error("encryption failed")]
    Encrypt,
    #[error("no random numbers available")]
    Random,
    #[error("unknown stretching level")]
    UnknownLevel,
    #[error("key stretching failed")]
    Stretching,
    #[error("wrong credentials")]
    InvalidLogin,
    #[error("malformed or forged protocol message")]
    Protocol,
    #[error("no supported cipher suite")]
    UnsupportedSuite,
    #[error("key bundle is older than one seen before")]
    StaleKeyBundle,
    #[error("mistyped or incomplete key")]
    KeyText,
    #[error("unsupported or damaged passkey")]
    PasskeyKey,
    #[error(transparent)]
    State(#[from] vault_state::Error),
}
