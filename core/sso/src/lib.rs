//! Logins at an identity provider with OpenID Connect. Implements section 8 of
//! `spec/organizations.md`.
//!
//! Only the authorization code flow with PKCE is supported. The token names the
//! keys of the user in its nonce, so it can be shown to others as a proof of
//! who they belong to.

mod cache;
mod provider;
mod token;

pub use cache::Verifier;
pub use provider::{Login, Provider};
pub use token::{Claims, Expected, Keys, verify};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("the identity provider cannot be reached: {0}")]
    Network(String),
    #[error("the address of the identity provider has to start with https://")]
    Insecure,
    #[error("the identity provider sent an unexpected response")]
    Response,
    #[error("the identity provider refused the login: {0}")]
    Refused(String),
    #[error("the answer belongs to another login")]
    WrongLogin,
    #[error("the token is not valid: {0}")]
    InvalidToken(&'static str),
    /// The provider may have a new key.
    #[error("the token was signed with an unknown key")]
    UnknownKey,
}

/// Unencrypted connections are only allowed within the same machine.
fn check_address(address: &str) -> Result<url::Url, Error> {
    let url = url::Url::parse(address).map_err(|_| Error::Insecure)?;
    let is_local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    let is_plain = url.username().is_empty() && url.password().is_none();
    if is_plain && (url.scheme() == "https" || url.scheme() == "http" && is_local) {
        Ok(url)
    } else {
        Err(Error::Insecure)
    }
}

fn encode(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::prelude::BASE64_URL_SAFE_NO_PAD.encode(bytes)
}

fn decode(text: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::prelude::BASE64_URL_SAFE_NO_PAD.decode(text).ok()
}
