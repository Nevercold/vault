use vault_protocol::ErrorCode;
use vault_state::Hash;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the server cannot be reached: {0}")]
    Network(String),
    #[error("the server address has to start with https://")]
    InsecureServer,
    #[error("the server sent an unexpected response")]
    Response,
    #[error("the server refused the request: {0:?}")]
    Refused(ErrorCode),
    #[error("storage: {0}")]
    Storage(#[from] std::io::Error),
    #[error("the local data is damaged")]
    DamagedStorage,
    #[error("the local data is in use by another process")]
    InUse,
    #[error("there is already an account on this device")]
    AccountExists,
    #[error("there is no account on this device")]
    NoAccount,
    #[error("wrong password")]
    WrongPassword,
    #[error("the password is too easy to guess")]
    WeakPassword,
    #[error("this item or vault does not exist")]
    NotFound,
    #[error("your role in this vault does not allow this")]
    NotPermitted,
    /// Another owner has to change their role, or they have to delete the
    /// organization.
    #[error("owners of an organization cannot delete their account")]
    OwnsOrganization,
    #[error("the home vault cannot be shared or deleted")]
    HomeVault,
    #[error("this is not a complete invitation link")]
    InvalidLink,
    #[error("the invitation is for an account on another server")]
    OtherServer,
    #[error("this invitation was not made for this person")]
    OtherInvitation,
    #[error("this person has not logged in at the identity provider")]
    MissingLogin,
    #[error("the identity of this person has not been verified")]
    UnverifiedContact,
    #[error("the identity of this person has changed")]
    ChangedIdentity,
    /// Another device replaced the user's identity. This one has to be set up
    /// again.
    #[error("the identity of this account was replaced")]
    IdentityReplaced,
    /// Another device replaced the password of the account, which this device
    /// cannot ask the user for. It has to be set up again.
    #[error("the keys of this account were replaced")]
    KeysReplaced,
    /// The organization has the keys of this account, and has to get the new
    /// ones. See [`crate::Client::start_key_login`].
    #[error("a login for the key server is required")]
    KeyServerLogin,
    #[error("this organization has no key server")]
    NoKeyServer,
    /// Another device removed this one from the account.
    #[error("this device was removed from the account")]
    DeviceRemoved,
    #[error("the server has a different history of this account")]
    AccountFork,
    /// The server has a history of the vault that cannot be merged, because
    /// its author may not write or this device may not.
    #[error("the server has a different history of a vault")]
    VaultFork(Hash),
    #[error("the server keeps changing, try again")]
    Busy,
    #[error(transparent)]
    Crypto(vault_crypto::Error),
    #[error(transparent)]
    Sso(#[from] vault_sso::Error),
    #[error(transparent)]
    State(#[from] vault_state::Error),
    #[error(transparent)]
    Model(#[from] vault_model::Error),
}

impl From<vault_crypto::Error> for Error {
    fn from(error: vault_crypto::Error) -> Self {
        match error {
            vault_crypto::Error::InvalidLogin => Error::WrongPassword,
            other => Error::Crypto(other),
        }
    }
}

impl From<ErrorCode> for Error {
    fn from(code: ErrorCode) -> Self {
        Error::Refused(code)
    }
}
