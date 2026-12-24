//! Accounts whose keys an organization keeps.

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::{Result, Session};

/// Sets up this device with a login at the identity provider of an
/// organization that has a key server.
#[derive(uniffi::Object)]
pub struct ManagedSetup(Mutex<vault_client::ManagedSetup>);

impl ManagedSetup {
    fn setup(&self) -> MutexGuard<'_, vault_client::ManagedSetup> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[uniffi::export]
impl ManagedSetup {
    /// `link` is any invitation of the organization. Fails with
    /// [`crate::VaultError::NoKeyServer`] if people need an account first.
    #[uniffi::constructor]
    pub fn new(link: &str) -> Result<Arc<ManagedSetup>> {
        let setup = vault_client::ManagedSetup::start(link)?;
        Ok(Arc::new(ManagedSetup(Mutex::new(setup))))
    }

    /// Name of the organization.
    pub fn organization(&self) -> String {
        self.setup().organization().to_owned()
    }

    /// Address of the server for the account. Like the following ones, the user
    /// should see it before the login.
    pub fn server(&self) -> String {
        self.setup().server().to_owned()
    }

    /// Address of the identity provider.
    pub fn issuer(&self) -> String {
        self.setup().issuer().to_owned()
    }

    pub fn key_server(&self) -> String {
        self.setup().key_server().to_owned()
    }

    /// The app opens this address in a browser.
    pub fn url(&self) -> String {
        self.setup().url().to_owned()
    }

    /// Takes the address that the browser was sent to.
    pub fn finish(&self, callback: &str) -> Result<()> {
        Ok(self.setup().finish(callback)?)
    }

    /// Whether the person already has an account. New ones still have to join
    /// the organization with the link.
    pub fn has_account(&self) -> bool {
        self.setup().has_account()
    }

    /// Address of the account, or a proposal for a new one.
    pub fn email(&self) -> Option<String> {
        self.setup().email().map(str::to_owned)
    }

    /// `password` is only for this device. `email` and `invite` are for a new
    /// account.
    pub fn open(
        &self,
        directory: &str,
        email: &str,
        password: &str,
        invite: Option<String>,
    ) -> Result<Arc<Session>> {
        let mut setup = self.setup();
        let client = setup.open(Path::new(directory), email, password, invite.as_deref())?;
        Ok(Session::new(client))
    }
}

/// A login that is open in the browser.
#[derive(uniffi::Object)]
pub struct KeyLogin(vault_client::KeyLogin);

#[uniffi::export]
impl KeyLogin {
    pub fn url(&self) -> String {
        self.0.url().to_owned()
    }
}

#[uniffi::export]
impl Session {
    /// Managed accounts need this before all changes of their keys, which
    /// otherwise fail with [`crate::VaultError::KeyServerLogin`].
    pub fn start_key_login(&self) -> Result<Arc<KeyLogin>> {
        Ok(Arc::new(KeyLogin(self.client().start_key_login()?)))
    }

    pub fn finish_key_login(&self, login: &KeyLogin, callback: &str) -> Result<()> {
        self.update(|client| client.finish_key_login(&login.0, callback))
    }
}
