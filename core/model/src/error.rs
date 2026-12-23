#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid item")]
    InvalidItem,
    #[error("invalid item list")]
    InvalidList,
    #[error("invalid padding")]
    Padding,
    #[error("content is too large")]
    TooLarge,
    #[error("clock is out of range")]
    Clock,
    #[error("passkeys cannot be changed")]
    PasskeyExists,
    #[error("content does not match its hash")]
    HashMismatch,
    #[error("invalid settings for one-time codes")]
    InvalidTotp,
    #[error(transparent)]
    State(#[from] vault_state::Error),
    #[error(transparent)]
    Crypto(#[from] vault_crypto::Error),
}
