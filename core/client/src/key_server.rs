//! Accounts whose keys an organization keeps on its key server. Implements
//! section 11 of `spec/keys.md`.
//!
//! They work like accounts with a separate password on each device. The key
//! server also has the password of the account and the Secret Key, so a login
//! at the identity provider is enough for a new device. The organization can
//! open these accounts.

use std::path::Path;

use vault_crypto::opaque::Credential;
use vault_crypto::{KeyServerAnswer, KeyServerRequest, PasswordInput, SecretKey, key_server_nonce};
use vault_protocol as api;
use vault_protocol::ErrorCode;
use vault_sso::{Expected, Login, Provider, Verifier};
use vault_state::cbor::Value;
use vault_state::{Hash, Id, OrgState, Organization, Signed};

use crate::client::now;
use crate::kit::{Kit, PasswordKind, Passwords};
use crate::organizations::{LOGIN_REDIRECT, Link};
use crate::transport::{Http, Transport, call};
use crate::vault::{bytes, decode_all};
use crate::{Client, Error, check_password};

/// Item in the home vault.
pub(crate) const RECORD_TYPE: &str = "key-server";
/// Logins are used right away.
const MAX_LOGIN_AGE: u64 = 10 * 60;

/// Where an organization keeps the keys, from its signed state.
#[derive(Debug, Clone, PartialEq, Eq)]
struct KeyServer {
    org_id: Hash,
    address: String,
    issuer: String,
    client_id: String,
}

impl KeyServer {
    fn of(state: &OrgState) -> Option<KeyServer> {
        let sso = state.sso.as_ref()?;
        Some(KeyServer {
            org_id: state.org_id,
            address: sso.key_server.clone()?,
            issuer: sso.issuer.clone(),
            client_id: sso.client_id.clone(),
        })
    }
}

/// A login that is open in the browser.
pub struct KeyLogin {
    server: KeyServer,
    request: KeyServerRequest,
    nonce: String,
    login: Login,
}

/// The answer of the key server.
struct KeyAccess {
    server: KeyServer,
    ticket: api::Hash,
    account: Option<api::ManagedAccount>,
    email: Option<String>,
}

/// Lets a client store new keys for some minutes.
pub(crate) struct KeyTicket {
    server: KeyServer,
    ticket: api::Hash,
}

impl KeyLogin {
    fn start(server: KeyServer) -> Result<KeyLogin, Error> {
        let request = KeyServerRequest::generate()?;
        let nonce = key_server_nonce(&request.public_key()?);
        let provider = Provider::discover(&server.issuer)?;
        let login = provider.log_in(&server.client_id, LOGIN_REDIRECT, &nonce)?;
        Ok(KeyLogin {
            server,
            request,
            nonce,
            login,
        })
    }

    /// To be opened in a browser that then opens [`LOGIN_REDIRECT`].
    pub fn url(&self) -> &str {
        self.login.url()
    }

    fn finish(&self, callback: &str) -> Result<KeyAccess, Error> {
        let id_token = self.login.finish(callback)?;
        let expected = Expected {
            issuer: &self.server.issuer,
            client_id: &self.server.client_id,
            nonce: &self.nonce,
            now: now() / 1000,
            max_age: MAX_LOGIN_AGE,
        };
        let claims = Verifier::default().verify(&id_token, &expected)?;
        let request = api::OpenKeys {
            id_token,
            public_key: self.request.public_key()?.into(),
        };
        let sealed = call(&Http::new(&self.server.address)?, None, &request)?;
        let answer = self.request.open(&KeyServerAnswer {
            encapsulated: sealed.encapsulated.0,
            ciphertext: sealed.ciphertext.0,
        })?;
        let answer: api::OpenedKeys =
            serde_json::from_slice(&answer).map_err(|_| Error::Response)?;
        Ok(KeyAccess {
            server: self.server.clone(),
            ticket: answer.ticket,
            account: answer.account,
            email: claims.email,
        })
    }
}

fn store(server: &KeyServer, ticket: api::Hash, account: api::ManagedAccount) -> Result<(), Error> {
    let request = api::StoreKeys { ticket, account };
    match call(&Http::new(&server.address)?, None, &request) {
        Ok(_) => Ok(()),
        Err(Error::Refused(ErrorCode::Unauthorized)) => Err(Error::KeyServerLogin),
        Err(error) => Err(error),
    }
}

/// Checks that there is a key server at an address.
pub(crate) fn check_address(address: &str) -> Result<(), Error> {
    match Http::new(address)?.send("/healthz", None, None)? {
        (200, _) => Ok(()),
        _ => Err(Error::Response),
    }
}

/// Sets up a device of a person whose organization has a key server. Works for
/// the first device and for later ones.
pub struct ManagedSetup {
    link: Link,
    organization: String,
    login: KeyLogin,
    access: Option<KeyAccess>,
}

impl ManagedSetup {
    /// `link` is any invitation of the organization. It can be a used one if
    /// the account already exists.
    pub fn start(link: &str) -> Result<ManagedSetup, Error> {
        let link = Link::parse(link)?;
        let request = api::PreviewOrganization {
            org_id: link.org_id.into(),
        };
        let remote = match call(&Http::new(&link.server)?, None, &request) {
            Err(Error::Refused(ErrorCode::NotFound)) => return Err(Error::NoKeyServer),
            result => result?,
        };
        let organization = Organization::open(
            &link.org_id,
            &Signed::decode(&remote.genesis.0)?,
            &decode_all(&remote.states)?,
            &decode_all(&remote.approvals)?,
            Some(&link.state),
        )?;
        let state = organization.current();
        let server = KeyServer::of(state).ok_or(Error::NoKeyServer)?;
        Ok(ManagedSetup {
            organization: state.name.clone(),
            login: KeyLogin::start(server)?,
            link,
            access: None,
        })
    }

    pub fn organization(&self) -> &str {
        &self.organization
    }

    /// Where the account is or will be.
    pub fn server(&self) -> &str {
        &self.link.server
    }

    /// Address of the identity provider.
    pub fn issuer(&self) -> &str {
        &self.login.server.issuer
    }

    /// Address of the key server.
    pub fn key_server(&self) -> &str {
        &self.login.server.address
    }

    pub fn url(&self) -> &str {
        self.login.url()
    }

    pub fn finish(&mut self, callback: &str) -> Result<(), Error> {
        let access = self.login.finish(callback)?;
        let elsewhere = |account: &api::ManagedAccount| account.server != self.link.server;
        if access.account.as_ref().is_some_and(elsewhere) {
            return Err(Error::OtherServer);
        }
        self.access = Some(access);
        Ok(())
    }

    /// Whether the person already has an account.
    pub fn has_account(&self) -> bool {
        self.access.as_ref().is_some_and(|a| a.account.is_some())
    }

    /// Address of the account, or a proposal for a new one.
    pub fn email(&self) -> Option<&str> {
        let access = self.access.as_ref()?;
        let account = access.account.as_ref().map(|account| &account.email);
        account.or(access.email.as_ref()).map(String::as_str)
    }

    /// Creates the account if there is none. `password` is only for this
    /// device. `email` and `invite` are for a new account. Can be repeated.
    pub fn open(
        &mut self,
        directory: &Path,
        email: &str,
        password: &str,
        invite: Option<&str>,
    ) -> Result<Client, Error> {
        let access = self.access.as_mut().ok_or(Error::KeyServerLogin)?;
        let email = access
            .account
            .as_ref()
            .map_or(email, |a| &a.email)
            .to_owned();
        check_password(password, &email)?;
        let account = match &access.account {
            Some(account) => account.clone(),
            None => {
                // First to the key server. If this gets interrupted, the next
                // attempt takes the same keys.
                let account = api::ManagedAccount {
                    server: self.link.server.clone(),
                    email: email.clone(),
                    logins: vec![new_login(&Kit::generate()?)?],
                };
                store(&access.server, access.ticket, account.clone())?;
                account
            }
        };
        for login in &account.logins {
            match sign_in(directory, &account, login, password) {
                Err(Error::WrongPassword) => {}
                result => return result,
            }
        }
        let login = account.logins.first().ok_or(Error::Response)?;
        // The account has existed, so a server that refuses these keys must
        // not get a new one.
        if account.logins.iter().any(|login| login.state.is_some()) {
            return Err(Error::KeysReplaced);
        }
        // The organization can recover the account, so nobody needs the
        // recovery key.
        let kit = Kit {
            secret_key: SecretKey::from_bytes(login.secret_key.0),
            ..Kit::generate()?
        };
        let passwords = Passwords {
            kind: PasswordKind::Device,
            local: password,
            account: Some(login.password.clone().into()),
        };
        let invitation = api::OrgInvitationId {
            org_id: self.link.org_id.into(),
            invitation_id: self.link.invitation_id.into(),
        };
        let mut client = Client::create(
            directory,
            &account.server,
            &account.email,
            &passwords,
            &kit,
            invite,
            Some(invitation),
        )?;
        client.remember_key_server(&access.server)?;
        // Later devices then notice if the server shows them an old state. If
        // this fails, the next change of the keys makes up for it.
        let account = api::ManagedAccount {
            logins: client.current_login().into_iter().collect(),
            ..account
        };
        let _ = store(&access.server, access.ticket, account.clone());
        access.account = Some(account);
        Ok(client)
    }
}

fn new_login(kit: &Kit) -> Result<api::ManagedLogin, Error> {
    Ok(api::ManagedLogin {
        password: crate::kit::random_password()?.to_string(),
        secret_key: (*kit.secret_key.expose()).into(),
        state: None,
    })
}

fn sign_in(
    directory: &Path,
    account: &api::ManagedAccount,
    login: &api::ManagedLogin,
    password: &str,
) -> Result<Client, Error> {
    let secret_key = SecretKey::from_bytes(login.secret_key.0);
    let input = PasswordInput::new(&secret_key, &login.password)?;
    let mut client = Client::add_device(
        directory,
        &account.server,
        &account.email,
        Credential::Password(input),
        |client| {
            let state = login.state.as_ref();
            state.map_or(Ok(()), |state| client.require_state(&state.0))
        },
    )?;
    client.sync()?;
    client.state.account_password = Some(login.password.clone());
    client.profile.password_kind = PasswordKind::Device;
    client.protect(password, &secret_key)?;
    Ok(client)
}

impl Client {
    fn key_server_record(&self) -> Option<(Id, KeyServer)> {
        self.records(RECORD_TYPE).find_map(|(id, item)| {
            let text = |name| item.text(name).map(str::to_owned);
            let server = KeyServer {
                org_id: bytes(item, "organization")?,
                address: text("address")?,
                issuer: text("issuer")?,
                client_id: text("client-id")?,
            };
            Some((*id, server))
        })
    }

    /// Where the keys of this account are. The organization can move them.
    fn key_server(&self) -> Option<KeyServer> {
        if self.password_kind() != PasswordKind::Device {
            return None;
        }
        let (_, stored) = self.key_server_record()?;
        let organization = self.organizations.get(&stored.org_id);
        let current = organization.and_then(|org| KeyServer::of(org.state.current()));
        Some(current.unwrap_or(stored))
    }

    /// Whether an organization has the keys of this account.
    pub fn is_managed(&self) -> bool {
        self.key_server().is_some()
    }

    fn remember_key_server(&mut self, server: &KeyServer) -> Result<(), Error> {
        let home = self.home().ok_or(Error::NotFound)?;
        self.create_item(&home, |item| {
            item.set_text("type", RECORD_TYPE)?;
            item.set("organization", Value::Bytes(server.org_id.to_vec()))?;
            item.set_text("address", &server.address)?;
            item.set_text("issuer", &server.issuer)?;
            item.set_text("client-id", &server.client_id)
        })?;
        Ok(())
    }

    pub(crate) fn forget_key_server(&mut self) -> Result<(), Error> {
        let home = self.home().ok_or(Error::NotFound)?;
        match self.key_server_record() {
            Some((id, _)) => self.delete_item(&home, &id),
            None => Ok(()),
        }
    }

    /// Necessary before all changes of the keys of a managed account and before
    /// deleting it, which otherwise fail with [`Error::KeyServerLogin`].
    pub fn start_key_login(&self) -> Result<KeyLogin, Error> {
        KeyLogin::start(self.key_server().ok_or(Error::NoKeyServer)?)
    }

    pub fn finish_key_login(&mut self, login: &KeyLogin, callback: &str) -> Result<(), Error> {
        let access = login.finish(callback)?;
        // Someone else may have logged in.
        let is_own = |account: &api::ManagedAccount| account.email == self.email();
        if !access.account.as_ref().is_some_and(is_own) {
            return Err(Error::ChangedIdentity);
        }
        self.key_ticket = Some(KeyTicket {
            server: access.server,
            ticket: access.ticket,
        });
        Ok(())
    }

    /// Fails early if [`Self::store_new_keys`] would.
    pub(crate) fn require_key_login(&self) -> Result<(), Error> {
        if self.is_managed() && self.key_ticket.is_none() {
            return Err(Error::KeyServerLogin);
        }
        Ok(())
    }

    /// Without this, the person could not create another account later. The
    /// keys are worthless, so it does not matter much if it fails.
    pub(crate) fn delete_stored_keys(&mut self) {
        if let Some(KeyTicket { server, ticket }) = self.key_ticket.take()
            && let Ok(http) = Http::new(&server.address)
        {
            let _ = call(&http, None, &api::DeleteKeys { ticket });
        }
    }

    fn current_login(&self) -> Option<api::ManagedLogin> {
        Some(api::ManagedLogin {
            password: self.state.account_password.clone()?,
            secret_key: self.profile.secret_key,
            state: Some(self.chain.current().hash().into()),
        })
    }

    /// Gives new credentials to the key server before they are used, together
    /// with the current ones. One of them always works. `state` is the account
    /// state that comes with them.
    pub(crate) fn store_new_keys(
        &mut self,
        passwords: &Passwords,
        kit: &Kit,
        state: Hash,
    ) -> Result<(), Error> {
        let (Some(server), Some(new)) = (self.key_server(), &passwords.account) else {
            return Ok(());
        };
        let new = api::ManagedLogin {
            password: new.to_string(),
            secret_key: (*kit.secret_key.expose()).into(),
            state: Some(state.into()),
        };
        let current = self.current_login().ok_or(Error::KeysReplaced)?;
        self.store_logins(&server, vec![new, current])
    }

    /// Removes the replaced credentials from the key server. Otherwise the
    /// main server could refuse the new ones and show a new device the account
    /// as it was before. They stay until the next change if this fails.
    pub(crate) fn forget_old_keys(&mut self) {
        if let (Some(server), Some(login)) = (self.key_server(), self.current_login()) {
            let _ = self.store_logins(&server, vec![login]);
        }
    }

    fn store_logins(
        &mut self,
        server: &KeyServer,
        logins: Vec<api::ManagedLogin>,
    ) -> Result<(), Error> {
        let account = api::ManagedAccount {
            server: self.server().trim_end_matches('/').to_owned(),
            email: self.email().to_owned(),
            logins,
        };
        let ticket = self.key_ticket.as_ref().filter(|t| t.server == *server);
        let result = match ticket {
            Some(ticket) => store(server, ticket.ticket, account),
            None => Err(Error::KeyServerLogin),
        };
        if matches!(result, Err(Error::KeyServerLogin)) {
            self.key_ticket = None;
        }
        result
    }
}
