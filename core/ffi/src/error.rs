use vault_client::{Error, ErrorCode};

/// Errors that apps handle differently. The message is for logs, apps show
/// their own localized text.
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum VaultError {
    #[error("{0}")]
    Offline(String),
    /// Something else than the API, or an older version of it.
    #[error("the server sent an unexpected response")]
    UnexpectedResponse,
    #[error("the server address has to start with https://")]
    InsecureServer,
    #[error("wrong password")]
    WrongPassword,
    #[error("the password is too easy to guess")]
    WeakPassword,
    #[error("invalid Secret Key or recovery key")]
    InvalidKey,
    /// The session has ended. [`crate::Session::reconnect`] starts a new one.
    #[error("signed out")]
    SignedOut,
    #[error("this device was removed from the account")]
    DeviceRemoved,
    /// The account has to be removed from this device and set up again.
    #[error("the identity of this account was replaced")]
    IdentityReplaced,
    /// Another device replaced the password of the account, which only the
    /// devices know. The account has to be removed here and set up again.
    #[error("the keys of this account were replaced")]
    KeysReplaced,
    /// The organization has to get the new keys, see
    /// [`crate::Session::start_key_login`].
    #[error("a login for the key server is required")]
    KeyServerLogin,
    /// People need an account before they can join this organization.
    #[error("this organization has no key server")]
    NoKeyServer,
    #[error("the email address is already in use")]
    EmailTaken,
    #[error("the server does not accept new accounts without an invitation")]
    RegistrationClosed,
    #[error("too many requests")]
    TooManyRequests,
    #[error("the storage of this account is full")]
    StorageFull,
    #[error("not found")]
    NotFound,
    /// The keys of an account have a format this version does not know.
    #[error("unknown format of the keys")]
    OtherVersion,
    #[error("this is not a complete invitation link")]
    InvalidLink,
    #[error("the invitation is for an account on another server")]
    OtherServer,
    /// The user has to log in at the identity provider of the organization.
    #[error("a login is required")]
    LoginRequired,
    /// Members with new keys need an invitation from
    /// [`crate::Session::invite_again`], which nobody else can use.
    #[error("this invitation was not made for this person")]
    OtherInvitation,
    #[error("this person has not logged in at the identity provider")]
    MissingLogin,
    #[error("the server does not work with this identity provider")]
    UnknownProvider,
    #[error("{0}")]
    LoginFailed(String),
    #[error("not permitted")]
    NotPermitted,
    /// Owners of an organization cannot delete their account.
    #[error("owners of an organization cannot delete their account")]
    OwnsOrganization,
    #[error("the identity of this person has not been verified")]
    UnverifiedContact,
    #[error("the identity of this person has changed")]
    ChangedIdentity,
    /// The server shows a history that contradicts what this device knows.
    #[error("{0}")]
    Tampered(String),
    #[error("{0}")]
    UnreadableFile(String),
    #[error("the file is encrypted")]
    EncryptedFile,
    #[error("the file or item is too large")]
    TooLarge,
    #[error("{0}")]
    Other(String),
}

impl From<Error> for VaultError {
    fn from(error: Error) -> Self {
        match error {
            Error::Network(message) => VaultError::Offline(message),
            Error::Response => VaultError::UnexpectedResponse,
            Error::InsecureServer => VaultError::InsecureServer,
            Error::WrongPassword => VaultError::WrongPassword,
            Error::WeakPassword => VaultError::WeakPassword,
            Error::NotFound => VaultError::NotFound,
            Error::InvalidLink => VaultError::InvalidLink,
            Error::OtherServer => VaultError::OtherServer,
            Error::OtherInvitation => VaultError::OtherInvitation,
            Error::MissingLogin => VaultError::MissingLogin,
            Error::Sso(error) => VaultError::LoginFailed(error.to_string()),
            Error::NotPermitted | Error::HomeVault => VaultError::NotPermitted,
            Error::OwnsOrganization => VaultError::OwnsOrganization,
            Error::UnverifiedContact => VaultError::UnverifiedContact,
            Error::ChangedIdentity => VaultError::ChangedIdentity,
            Error::DeviceRemoved => VaultError::DeviceRemoved,
            Error::IdentityReplaced => VaultError::IdentityReplaced,
            Error::KeysReplaced => VaultError::KeysReplaced,
            Error::KeyServerLogin => VaultError::KeyServerLogin,
            Error::NoKeyServer => VaultError::NoKeyServer,
            Error::Model(vault_model::Error::TooLarge) => VaultError::TooLarge,
            Error::AccountFork
            | Error::VaultFork(_)
            | Error::State(_)
            | Error::Crypto(vault_crypto::Error::Protocol) => {
                VaultError::Tampered(error.to_string())
            }
            Error::Crypto(vault_crypto::Error::KeyText) => VaultError::InvalidKey,
            Error::Crypto(vault_crypto::Error::UnsupportedSuite) => VaultError::OtherVersion,
            Error::Refused(code) => match code {
                ErrorCode::Unauthorized
                | ErrorCode::FreshLoginRequired
                | ErrorCode::ReconcileRequired => VaultError::SignedOut,
                ErrorCode::Taken => VaultError::EmailTaken,
                ErrorCode::RegistrationClosed => VaultError::RegistrationClosed,
                ErrorCode::TooManyRequests => VaultError::TooManyRequests,
                ErrorCode::LoginRequired => VaultError::LoginRequired,
                ErrorCode::UnknownProvider => VaultError::UnknownProvider,
                ErrorCode::StorageFull => VaultError::StorageFull,
                ErrorCode::NotFound => VaultError::NotFound,
                ErrorCode::Forbidden => VaultError::NotPermitted,
                _ => VaultError::Other(error.to_string()),
            },
            other => VaultError::Other(other.to_string()),
        }
    }
}

impl From<vault_exchange::Error> for VaultError {
    fn from(error: vault_exchange::Error) -> Self {
        match error {
            vault_exchange::Error::Encrypted => VaultError::EncryptedFile,
            vault_exchange::Error::WrongPassword => VaultError::WrongPassword,
            other => VaultError::UnreadableFile(other.to_string()),
        }
    }
}
