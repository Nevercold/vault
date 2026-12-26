use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use vault_crypto::opaque::{Credential, Login, Registration, session_token};
use vault_crypto::{
    AccountKey, DeviceKey, Identity, Kek, KeyBundle, Level, PasswordInput, QuickKey, RecoveryKey,
    SecretKey, WrapKind, blob_hash,
};
use vault_model::ClockSource;
use vault_protocol as api;
use vault_protocol::ErrorCode;
use vault_state::cbor::{Value, record};
use vault_state::{AccountChain, AccountState, Device, Hash, Id, Kind, OrgRole, Role, Signed};
use zeroize::Zeroizing;

use crate::client::now;
use crate::kit::{Kit, PasswordKind, Passwords};
use crate::store::{NextLogin, Profile, State, Store};
use crate::transport::{Http, Transport, call, server_info};
use crate::vault::{Change, Keys, LocalVault, own_grant};
use crate::{Client, Error, check_password};

const HOME: &str = "Personal";

/// Decrypts the private keys and verifies the account against them.
pub(crate) fn open(
    account: &api::Account,
    account_key: &AccountKey,
) -> Result<(Identity, AccountChain), Error> {
    let user_id = account.user_id.0;
    let bundle = Signed::decode(&account.credentials.key_bundle.0)?;
    let (_, signer) = bundle.verify(Kind::KeyBundle)?;
    let number = KeyBundle::verify(&bundle, &user_id, &signer, 1)?.number();
    let identity = Identity::open(
        &account.credentials.identity.0,
        account_key,
        &user_id,
        number,
    )?;
    // The server could have attached a bundle with other keys.
    if identity.key_bundle(&user_id, number)? != bundle {
        return Err(Error::ChangedIdentity);
    }
    let states = decode_states(&account.states)?;
    let chain = AccountChain::open(&user_id, &identity.fingerprint(), &states)?;
    // The server could leave out the newest states.
    let newest = chain.current();
    if newest.opaque_record != Some(blob_hash(&account.credentials.opaque_record.0))
        || newest.recovery_record != blob_hash(&account.credentials.recovery_record.0)
    {
        return Err(Error::AccountFork);
    }
    Ok((identity, chain))
}

fn decode_states(states: &[api::Bytes]) -> Result<Vec<Signed>, Error> {
    states.iter().map(|s| Ok(Signed::decode(&s.0)?)).collect()
}

fn state_payloads(states: &[api::Bytes]) -> Result<Vec<Vec<u8>>, Error> {
    decode_states(states)?
        .iter()
        .map(|s| Ok(s.verify(Kind::AccountState)?.0.to_vec()))
        .collect()
}

struct LoggedIn {
    user_id: Id,
    token: api::Hash,
    kek: Kek,
}

fn log_in(
    transport: &dyn Transport,
    email: &str,
    credential: Credential,
    device_id: Id,
    min_level: Level,
) -> Result<LoggedIn, Error> {
    let slot = match credential {
        Credential::Password(_) => api::Slot::Password,
        Credential::Recovery(_) => api::Slot::Recovery,
    };
    let (login, request) = Login::start(credential)?;
    let started = call(
        transport,
        None,
        &api::LoginStart {
            email: email.to_owned(),
            slot,
            request: request.into(),
        },
    )?;
    let level = Level::from_number(started.level)?;
    if level < min_level {
        return Err(vault_crypto::Error::UnknownLevel.into());
    }
    let result = login.finish(&started.response.0, level)?;
    call(
        transport,
        None,
        &api::LoginFinish {
            login_id: started.login_id,
            finalization: result.finalization.into(),
            device_id: device_id.into(),
        },
    )?;
    Ok(LoggedIn {
        user_id: started.user_id.0,
        token: session_token(&result.session_key)?.into(),
        kek: result.kek,
    })
}

/// Both OPAQUE registrations, between their two steps.
pub(crate) struct NewCredentials {
    password: Registration,
    recovery: Registration,
}

impl NewCredentials {
    pub fn start(password: &str, kit: &Kit) -> Result<(Self, api::Bytes, api::Bytes), Error> {
        let input = PasswordInput::new(&kit.secret_key, password)?;
        let (password, password_request) = Registration::start(Credential::Password(input))?;
        let recovery = Credential::Recovery(kit.recovery_key.clone());
        let (recovery, recovery_request) = Registration::start(recovery)?;
        Ok((
            NewCredentials { password, recovery },
            password_request.into(),
            recovery_request.into(),
        ))
    }

    pub fn finish(
        self,
        started: &api::RegisterStarted,
        keys: &Keys,
    ) -> Result<api::Credentials, Error> {
        let level = Level::CURRENT;
        let (opaque_record, password_kek) =
            self.password.finish(&started.password_response.0, level)?;
        let (recovery_record, recovery_kek) =
            self.recovery.finish(&started.recovery_response.0, level)?;
        let wrap = |kek, kind| keys.account_key.wrap(kek, keys.user_id, kind);
        Ok(api::Credentials {
            level: level as u64,
            opaque_record: opaque_record.into(),
            password_wrap: wrap(&password_kek, WrapKind::Opaque)?.into(),
            recovery_record: recovery_record.into(),
            recovery_wrap: wrap(&recovery_kek, WrapKind::Recovery)?.into(),
            identity: keys
                .identity
                .seal(keys.account_key, keys.user_id, 1)?
                .into(),
            key_bundle: keys.identity.key_bundle(keys.user_id, 1)?.encode().into(),
        })
    }
}

impl Profile {
    /// Decrypts the `account_key` without the server.
    pub(crate) fn unwrap(&self, password: &str) -> Result<AccountKey, Error> {
        let secret_key = SecretKey::from_bytes(self.secret_key.0);
        let kek = PasswordInput::new(&secret_key, password)?
            .local_kek(Level::from_number(self.level)?, &self.local_salt.0)?;
        AccountKey::unwrap(&self.local_wrap.0, &kek, &self.user_id.0, WrapKind::Local)
            .map_err(|_| Error::WrongPassword)
    }

    pub(crate) fn unwrap_quick(&self, key: &QuickKey) -> Result<AccountKey, Error> {
        let wrap = self.quick_wrap.as_ref().ok_or(Error::WrongPassword)?;
        AccountKey::unwrap(&wrap.0, &key.kek()?, &self.user_id.0, WrapKind::Quick)
            .map_err(|_| Error::WrongPassword)
    }

    /// Protects the `account_key` with the master password for unlocking
    /// without the server. The quick key stops working.
    pub(crate) fn protect(
        &mut self,
        password: &str,
        secret_key: &SecretKey,
        account_key: &AccountKey,
    ) -> Result<(), Error> {
        let level = Level::CURRENT;
        let salt = vault_crypto::random()?;
        let kek = PasswordInput::new(secret_key, password)?.local_kek(level, &salt)?;
        self.local_wrap = account_key
            .wrap(&kek, &self.user_id.0, WrapKind::Local)?
            .into();
        self.quick_wrap = None;
        self.local_salt = salt.into();
        self.level = level as u64;
        self.secret_key = (*secret_key.expose()).into();
        Ok(())
    }
}

fn empty_store(directory: &Path) -> Result<Store, Error> {
    let store = Store::open(directory)?;
    if store.has_profile() {
        return Err(Error::AccountExists);
    }
    Ok(store)
}

impl Client {
    /// Creates an account. The user must have saved the kit before.
    pub fn register(
        directory: &Path,
        server: &str,
        email: &str,
        password: &str,
        kit: &Kit,
        invite: Option<&str>,
    ) -> Result<Client, Error> {
        Self::register_with(
            directory,
            server,
            email,
            password,
            PasswordKind::Master,
            kit,
            invite,
        )
    }

    /// Like [`Self::register`], where `password` may be only for this device.
    pub fn register_with(
        directory: &Path,
        server: &str,
        email: &str,
        password: &str,
        kind: PasswordKind,
        kit: &Kit,
        invite: Option<&str>,
    ) -> Result<Client, Error> {
        let passwords = Passwords::new(kind, password, email)?;
        Self::create(directory, server, email, &passwords, kit, invite, None)
    }

    pub(crate) fn create(
        directory: &Path,
        server: &str,
        email: &str,
        passwords: &Passwords,
        kit: &Kit,
        invite: Option<&str>,
        invitation: Option<api::OrgInvitationId>,
    ) -> Result<Client, Error> {
        let transport: Arc<dyn Transport> = Arc::new(Http::new(server)?);
        let store = empty_store(directory)?;
        let (user_id, device_id): (Id, Id) = (vault_crypto::random()?, vault_crypto::random()?);
        let account_key = AccountKey::generate()?;
        let identity = Identity::generate()?;
        let keys = Keys {
            account_key: &account_key,
            identity: &identity,
            user_id: &user_id,
        };

        let (registration, password_request, recovery_request) =
            NewCredentials::start(passwords.for_login(), kit)?;
        let started = call(
            &*transport,
            None,
            &api::RegisterStart {
                user_id: user_id.into(),
                password_request,
                recovery_request,
            },
        )?;
        let credentials = registration.finish(&started, &keys)?;

        let device_key = DeviceKey::generate()?;
        let state = AccountState {
            user_id,
            number: 1,
            previous: None,
            identity: identity.fingerprint(),
            opaque_level: credentials.level,
            opaque_record: Some(blob_hash(&credentials.opaque_record.0)),
            recovery_record: blob_hash(&credentials.recovery_record.0),
            min_format: 1,
            devices: vec![Device {
                id: device_id,
                public_key: device_key.public_key(),
            }],
        };
        let states = vec![identity.sign(Kind::AccountState, state.encode())];
        let chain = AccountChain::open(&user_id, &identity.fingerprint(), &states)?;
        let states: Vec<api::Bytes> = states.iter().map(|s| s.encode().into()).collect();
        let (home, create_home) =
            LocalVault::create(&keys, LocalVault::genesis(&keys, None)?, None)?;
        call(
            &*transport,
            None,
            &api::RegisterFinish {
                user_id: user_id.into(),
                email: email.to_owned(),
                invite: invite.map(str::to_owned),
                invitation,
                credentials: credentials.clone(),
                states: states.clone(),
                vaults: vec![create_home],
            },
        )?;

        let mut profile = Profile::new(
            server.to_owned(),
            email.to_owned(),
            user_id.into(),
            device_id.into(),
        );
        profile.password_kind = passwords.kind;
        profile.protect(passwords.local, &kit.secret_key, &account_key)?;
        let home_id = *home.id();
        let mut client = Client {
            store,
            transport,
            profile,
            account_key,
            identity,
            chain,
            state: State {
                token: None,
                account_password: passwords.account.as_ref().map(|p| p.to_string()),
                password_refused: false,
                next_login: None,
                device_key: device_key.to_bytes().to_vec().into(),
                account: api::Account {
                    user_id: user_id.into(),
                    email: email.to_owned(),
                    credentials,
                    states,
                },
                vaults: BTreeMap::new(),
                emergency: api::Emergency::default(),
                offer_files: false,
                organizations: BTreeMap::new(),
            },
            vaults: BTreeMap::from([(home_id, home)]),
            organizations: BTreeMap::new(),
            unsynced: BTreeMap::new(),
            key_ticket: None,
            clock: ClockSource::new(device_id),
        };
        client.describe_vault(&home_id, HOME, true)?;
        // The account exists now. If this fails, a later sync makes up for it.
        if client.log_in(passwords.for_login()).is_ok() {
            let _ = client.sync();
        }
        client.save()?;
        Ok(client)
    }

    /// Sets up an existing account on this device.
    pub fn sign_in(
        directory: &Path,
        server: &str,
        email: &str,
        password: &str,
        secret_key: &SecretKey,
    ) -> Result<Client, Error> {
        let credential = Credential::Password(PasswordInput::new(secret_key, password)?);
        let mut client = Self::add_device(directory, server, email, credential, |_| Ok(()))?;
        client.sync()?;
        client.protect(password, secret_key)?;
        Ok(client)
    }

    /// Stores a new client on this device.
    pub(crate) fn protect(&mut self, password: &str, secret_key: &SecretKey) -> Result<(), Error> {
        self.profile
            .protect(password, secret_key, &self.account_key)?;
        self.save()
    }

    /// Gets back into an account with the recovery key. Sets a new password
    /// and replaces all keys. The user must have saved the new kit before.
    pub fn recover(
        directory: &Path,
        server: &str,
        email: &str,
        recovery_key: &RecoveryKey,
        new_password: &str,
        kit: &Kit,
    ) -> Result<Client, Error> {
        let kind = PasswordKind::Master;
        Self::recover_with(
            directory,
            server,
            email,
            recovery_key,
            new_password,
            kind,
            kit,
        )
    }

    /// Like [`Self::recover`], where the new password may be only for this
    /// device.
    pub fn recover_with(
        directory: &Path,
        server: &str,
        email: &str,
        recovery_key: &RecoveryKey,
        new_password: &str,
        kind: PasswordKind,
        kit: &Kit,
    ) -> Result<Client, Error> {
        let passwords = Passwords::new(kind, new_password, email)?;
        let credential = Credential::Recovery(recovery_key.clone());
        let mut client = Self::add_device(directory, server, email, credential, |_| Ok(()))?;
        client.sync_all()?;
        client.replace_keys(&passwords, kit, &[])?;
        Ok(client)
    }

    /// Logs in and adds this device to the account. Nothing is stored yet.
    /// `check` runs before the account changes.
    pub(crate) fn add_device(
        directory: &Path,
        server: &str,
        email: &str,
        credential: Credential,
        check: impl FnOnce(&Client) -> Result<(), Error>,
    ) -> Result<Client, Error> {
        let transport: Arc<dyn Transport> = Arc::new(Http::new(server)?);
        let store = empty_store(directory)?;
        let device_id: Id = vault_crypto::random()?;
        let kind = credential.wrap_kind();
        let login = log_in(&*transport, email, credential, device_id, Level::One)?;
        let account = call(&*transport, Some(&login.token), &api::GetAccount {})?;
        if account.user_id.0 != login.user_id {
            return Err(Error::Response);
        }
        let wrap = match kind {
            WrapKind::Recovery => &account.credentials.recovery_wrap,
            _ => &account.credentials.password_wrap,
        };
        let account_key = AccountKey::unwrap(&wrap.0, &login.kek, &login.user_id, kind)?;
        let (identity, chain) = open(&account, &account_key)?;
        let device_key = DeviceKey::generate()?;
        let mut client = Client {
            store,
            transport,
            profile: Profile::new(
                server.to_owned(),
                email.to_owned(),
                login.user_id.into(),
                device_id.into(),
            ),
            account_key,
            identity,
            chain,
            state: State {
                token: Some(login.token),
                account_password: None,
                password_refused: false,
                next_login: None,
                device_key: device_key.to_bytes().to_vec().into(),
                account,
                vaults: BTreeMap::new(),
                emergency: api::Emergency::default(),
                offer_files: false,
                organizations: BTreeMap::new(),
            },
            vaults: BTreeMap::new(),
            organizations: BTreeMap::new(),
            unsynced: BTreeMap::new(),
            key_ticket: None,
            clock: ClockSource::new(device_id),
        };
        check(&client)?;
        let mut next = client.next_state();
        next.devices.push(Device {
            id: device_id,
            public_key: device_key.public_key(),
        });
        next.devices.sort_by_key(|d| d.id);
        let states = vec![client.sign_state(&next)];
        client.call(&api::AppendStates {
            states: states.clone(),
        })?;
        client.adopt_states(&states)?;
        Ok(client)
    }

    /// Fails if the server does not show a state that the account had before.
    pub(crate) fn require_state(&self, hash: &Hash) -> Result<(), Error> {
        for state in &self.state.account.states {
            let state = Signed::decode(&state.0)?;
            if AccountState::decode(state.verify(Kind::AccountState)?.0)?.hash() == *hash {
                return Ok(());
            }
        }
        Err(Error::AccountFork)
    }

    fn next_state(&self) -> AccountState {
        let mut state = self.chain.current().clone();
        state.previous = Some(state.hash());
        state.number += 1;
        state
    }

    fn sign_state(&self, state: &AccountState) -> api::Bytes {
        self.identity
            .sign(Kind::AccountState, state.encode())
            .encode()
            .into()
    }

    fn adopt_states(&mut self, states: &[api::Bytes]) -> Result<(), Error> {
        self.chain.advance(&decode_states(states)?)?;
        self.state.account.states.extend_from_slice(states);
        Ok(())
    }

    /// Ids of the devices that are signed in, and whether each is this one.
    pub fn devices(&self) -> Vec<(Id, bool)> {
        let own = self.profile.device_id.0;
        let devices = self.chain.current().devices.iter();
        devices.map(|d| (d.id, d.id == own)).collect()
    }

    fn known_level(&self) -> Result<Level, Error> {
        Ok(Level::from_number(self.chain.current().opaque_level)?)
    }

    /// What the password on this device opens.
    pub fn password_kind(&self) -> PasswordKind {
        self.profile.password_kind
    }

    /// The password for the server, after checking the one for this device.
    fn login_password(&self, password: &str) -> Result<Zeroizing<String>, Error> {
        match (&self.state.account_password, self.profile.password_kind) {
            (Some(account), PasswordKind::Device) => {
                self.profile.unwrap(password)?;
                Ok(account.clone().into())
            }
            _ => Ok(password.to_owned().into()),
        }
    }

    /// Starts a new session if that is possible without asking the user.
    pub(crate) fn renew_session(&mut self) -> Result<(), Error> {
        let password = self.state.account_password.clone().map(Zeroizing::new);
        let password = password.ok_or(ErrorCode::Unauthorized)?;
        if self.state.password_refused {
            return Err(ErrorCode::Unauthorized.into());
        }
        match self.log_in(&password) {
            Ok(_) => self.save(),
            Err(Error::WrongPassword) => {
                // `reconnect` finds out why.
                self.state.password_refused = true;
                self.save()?;
                Err(ErrorCode::Unauthorized.into())
            }
            Err(error) => Err(error),
        }
    }

    fn log_in(&mut self, password: &str) -> Result<Kek, Error> {
        let input = PasswordInput::new(&self.secret_key(), password)?;
        let login = log_in(
            &*self.transport,
            &self.profile.email,
            Credential::Password(input),
            self.profile.device_id.0,
            self.known_level()?,
        )?;
        if login.user_id != self.user_id() {
            return Err(Error::Response);
        }
        self.state.token = Some(login.token);
        Ok(login.kek)
    }

    /// Starts a new session. Necessary when the old one has expired, after the
    /// password was changed on another device, and after the server was
    /// restored from a backup. `secret_key` is needed if that was replaced.
    pub fn reconnect(
        &mut self,
        password: &str,
        secret_key: Option<&SecretKey>,
    ) -> Result<(), Error> {
        let login_password = self.login_password(password)?;
        let old_secret_key = self.profile.secret_key;
        if let Some(secret_key) = secret_key {
            self.profile.secret_key = (*secret_key.expose()).into();
        }
        let result = match self.log_in(&login_password) {
            Ok(kek) => self.refresh_account(password, &kek),
            Err(Error::Refused(ErrorCode::ReconcileRequired)) => self.reconcile(),
            // A restored server may still have the records of an old password.
            Err(Error::WrongPassword) if self.profile.unwrap(password).is_ok() => {
                if let Some(next) = self.state.next_login.clone()
                    && self.use_next_login(password, &next)?
                {
                    return Ok(());
                }
                match self.reconcile() {
                    Err(Error::Refused(ErrorCode::Forbidden)) => {
                        Err(match self.profile.password_kind {
                            PasswordKind::Master => Error::WrongPassword,
                            PasswordKind::Device => Error::KeysReplaced,
                        })
                    }
                    other => other,
                }
            }
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            self.profile.secret_key = old_secret_key;
            return Err(error);
        }
        self.state.password_refused = false;
        self.state.next_login = None;
        // A restored server may have lost files that only this device has.
        self.state.offer_files = true;
        self.save()
    }

    /// Tries credentials whose answer from the server got lost.
    fn use_next_login(&mut self, password: &str, next: &NextLogin) -> Result<bool, Error> {
        let old = self.profile.clone();
        self.profile.secret_key = next.secret_key;
        self.profile.password_kind = next.kind;
        let local = match next.kind {
            PasswordKind::Master => &next.password,
            PasswordKind::Device => password,
        };
        let result = self
            .log_in(&next.password)
            .and_then(|kek| self.refresh_account(local, &kek));
        if let Err(error) = result {
            self.profile = old;
            return match error {
                Error::WrongPassword => Ok(false),
                error => Err(error),
            };
        }
        self.state.account_password = match next.kind {
            PasswordKind::Master => None,
            PasswordKind::Device => Some(next.password.clone()),
        };
        self.state.password_refused = false;
        self.state.next_login = None;
        self.state.offer_files = true;
        self.save()?;
        Ok(true)
    }

    /// Takes over an `account_key` that another device has replaced.
    fn refresh_account(&mut self, password: &str, kek: &Kek) -> Result<(), Error> {
        // They can't be read with the new key.
        self.take_pending()?;
        let account = self.call(&api::GetAccount {})?;
        let wrap = &account.credentials.password_wrap.0;
        // Only someone with the password can have created this wrap, so this
        // is not the server showing another account.
        if let Ok(key) = AccountKey::unwrap(wrap, kek, &self.user_id(), WrapKind::Opaque)
            && let Ok((identity, _)) = open(&account, &key)
            && identity.fingerprint() != self.fingerprint()
        {
            return Err(Error::IdentityReplaced);
        }
        if self.server_is_behind(&account)? {
            return self.repair_account(&account);
        }
        let account_key = AccountKey::unwrap(wrap, kek, &self.user_id(), WrapKind::Opaque)?;
        let (identity, chain) = open(&account, &account_key)?;
        let mut profile = self.profile.clone();
        profile.protect(password, &self.secret_key(), &account_key)?;
        if account_key.expose() == self.account_key.expose() {
            profile.quick_wrap = self.profile.quick_wrap.take();
        }
        self.profile = profile;
        self.account_key = account_key;
        self.identity = identity;
        self.chain = chain;
        self.state.account = account;
        self.check_own_device()
    }

    fn check_own_device(&self) -> Result<(), Error> {
        if self.devices().iter().any(|(_, own)| *own) {
            Ok(())
        } else {
            Err(Error::DeviceRemoved)
        }
    }

    /// Whether the server has an earlier state of the account. Fails if it has
    /// a different history.
    fn server_is_behind(&self, account: &api::Account) -> Result<bool, Error> {
        let ours = state_payloads(&self.state.account.states)?;
        let theirs = state_payloads(&account.states)?;
        if theirs.starts_with(&ours) {
            Ok(false)
        } else if ours.starts_with(&theirs) {
            Ok(true)
        } else {
            Err(Error::AccountFork)
        }
    }

    /// Verifies the account on the server and adopts changes from other
    /// devices.
    pub(crate) fn sync_account(&mut self) -> Result<(), Error> {
        let account = self.call(&api::GetAccount {})?;
        if account.user_id != self.profile.user_id {
            return Err(Error::Response);
        }
        if self.server_is_behind(&account)? {
            return self.repair_account(&account);
        }
        // Only the new ones. Nobody checks the signatures of the others again.
        let new = account.states.get(self.state.account.states.len()..);
        self.adopt_states(new.unwrap_or_default())?;
        self.check_own_device()
    }

    /// Brings the server's copy of the account up to date.
    fn repair_account(&mut self, account: &api::Account) -> Result<(), Error> {
        let missing = self
            .state
            .account
            .states
            .get(account.states.len()..)
            .unwrap_or_default();
        let request = api::ReplaceCredentials {
            credentials: self.state.account.credentials.clone(),
            states: missing.to_vec(),
            pushes: self.own_grants(&self.account_key)?,
        };
        self.call(&request)?;
        Ok(())
    }

    /// Current keys of all vaults, wrapped for the user's own devices.
    pub(crate) fn own_grants(
        &self,
        account_key: &AccountKey,
    ) -> Result<Vec<api::PushVault>, Error> {
        let available = self.call(&api::ListVaults {})?.vaults;
        self.vaults
            .values()
            .filter(|vault| {
                // The server ignores its own state here, so it has to match.
                available
                    .iter()
                    .any(|h| h.vault_id.0 == *vault.id() && h.manifest.0 == *vault.state.head())
            })
            .map(|vault| self.regrant(vault, account_key))
            .collect()
    }

    fn regrant(
        &self,
        vault: &LocalVault,
        account_key: &AccountKey,
    ) -> Result<api::PushVault, Error> {
        let (epoch, key) = vault.key()?;
        let grant = own_grant(account_key, &self.user_id(), vault.id(), epoch, key)?;
        let mut push = vault.full_push(&self.identity, vec![grant])?;
        push.headers.clear();
        push.lists.clear();
        push.blobs.clear();
        Ok(api::PushVault {
            vault_id: (*vault.id()).into(),
            push,
        })
    }

    /// Proves to a restored server which state is the newest.
    fn reconcile(&mut self) -> Result<(), Error> {
        let user_id = self.profile.user_id;
        let started = call(&*self.transport, None, &api::ReconcileStart { user_id })?;
        let challenge = record([
            Value::Uint(1),
            Value::Bytes(started.server_id.0.to_vec()),
            Value::Bytes(started.nonce.0.to_vec()),
            Value::Bytes(user_id.0.to_vec()),
            Value::Bytes(self.profile.device_id.0.to_vec()),
        ]);
        let challenge = self
            .identity
            .sign(Kind::ServerChallenge, challenge.encode());
        let reconciled = call(
            &*self.transport,
            None,
            &api::ReconcileFinish {
                user_id,
                challenge: challenge.encode().into(),
                states: self.state.account.states.clone(),
            },
        )?;
        self.state.token = Some(reconciled.token);
        if reconciled.credentials_outdated {
            // Vaults first, so that their keys can be wrapped again.
            self.sync_vaults()?;
            let account = self.state.account.clone();
            self.repair_account(&account)?;
        }
        Ok(())
    }

    /// Changes the master password. All other devices have to sign in again
    /// with the new one. Keep the Secret Key in `kit` unless it should be
    /// replaced too. The user must have saved the new kit before.
    pub fn change_password(
        &mut self,
        old_password: &str,
        new_password: &str,
        kit: &Kit,
    ) -> Result<(), Error> {
        self.change_password_kind(old_password, new_password, PasswordKind::Master, kit)
    }

    /// Changes the password and what it opens. All other devices have to be set
    /// up again if the new one is only for this device.
    pub fn change_password_kind(
        &mut self,
        old_password: &str,
        new_password: &str,
        kind: PasswordKind,
        kit: &Kit,
    ) -> Result<(), Error> {
        let passwords = Passwords::new(kind, new_password, &self.profile.email)?;
        let stays = kind == PasswordKind::Device && self.is_managed();
        if stays {
            self.require_key_login()?;
        }
        self.reconnect(old_password, None)?;
        self.sync_all()?;
        self.replace_keys(&passwords, kit, &[])?;
        if !stays {
            // The keys on the key server are worthless now.
            self.forget_key_server()?;
        }
        Ok(())
    }

    /// Changes a password that is only for this device. Nothing else changes.
    pub fn change_device_password(&mut self, old: &str, new: &str) -> Result<(), Error> {
        if self.profile.password_kind != PasswordKind::Device {
            return Err(Error::NotPermitted);
        }
        check_password(new, &self.profile.email)?;
        self.profile.unwrap(old)?;
        self.protect(new, &self.secret_key())
    }

    /// Removes lost devices and replaces everything they knew. `kit` needs a
    /// new Secret Key. The identity key stays the same. If a device was taken
    /// over while it was unlocked, use [`Self::replace_identity`].
    pub fn remove_devices(
        &mut self,
        devices: &[Id],
        password: &str,
        kit: &Kit,
    ) -> Result<(), Error> {
        self.require_new_secret_key(kit)?;
        self.require_key_login()?;
        self.reconnect(password, None)?;
        self.sync_all()?;
        let passwords = Passwords::new(self.password_kind(), password, &self.profile.email)?;
        self.replace_keys(&passwords, kit, devices)
    }

    /// A lost device knows the old one.
    pub(crate) fn require_new_secret_key(&self, kit: &Kit) -> Result<(), Error> {
        if *kit.secret_key.expose() == self.profile.secret_key.0 {
            return Err(Error::NotPermitted);
        }
        Ok(())
    }

    /// Replaces the `account_key` and all credentials, and rotates the keys of
    /// all vaults the user manages, in one transaction.
    fn replace_keys(
        &mut self,
        passwords: &Passwords,
        kit: &Kit,
        removed_devices: &[Id],
    ) -> Result<(), Error> {
        let account_key = AccountKey::generate()?;
        let user_id = self.user_id();
        let (registration, password_request, recovery_request) =
            NewCredentials::start(passwords.for_login(), kit)?;
        let started = self.call(&api::CredentialsStart {
            password_request,
            recovery_request,
        })?;
        let keys = Keys {
            account_key: &account_key,
            identity: &self.identity,
            user_id: &user_id,
        };
        let credentials = registration.finish(&started, &keys)?;

        let mut state = self.next_state();
        state.opaque_level = credentials.level;
        state.opaque_record = Some(blob_hash(&credentials.opaque_record.0));
        state.recovery_record = blob_hash(&credentials.recovery_record.0);
        state.devices.retain(|d| !removed_devices.contains(&d.id));
        let states = vec![self.sign_state(&state)];

        let mut pushes = Vec::new();
        let mut rotated = Vec::new();
        for (id, vault) in self.vaults.iter().filter(|(_, v)| v.available) {
            if vault.role(&self.fingerprint()) < Some(Role::Manage) {
                pushes.push(self.regrant(vault, &account_key)?);
                continue;
            }
            let change = Change {
                members: None,
                new_key: true,
                root: None,
            };
            let prepared = vault.prepare(&self.store, &self.identity, change, now())?;
            let mut grants = vault.shares(&self.identity, &prepared, &self.member_keys(id)?)?;
            grants.push(vault.own_grant(&prepared, &keys)?);
            let mut push = vault.push(&prepared, grants)?;
            self.upload_missing(id, &mut push)?;
            pushes.push(api::PushVault {
                vault_id: (*id).into(),
                push,
            });
            rotated.push((*id, prepared));
        }

        let mut profile = self.profile.clone();
        profile.password_kind = passwords.kind;
        profile.protect(passwords.local, &kit.secret_key, &account_key)?;
        self.store_new_keys(passwords, kit, state.hash())?;
        if passwords.account.is_some() || self.state.account_password.is_some() {
            // The user could not enter it if the answer gets lost.
            self.state.next_login = Some(NextLogin {
                kind: passwords.kind,
                password: passwords.for_login().to_owned(),
                secret_key: (*kit.secret_key.expose()).into(),
            });
            self.save()?;
        }
        let result = self.call(&api::ReplaceCredentials {
            credentials: credentials.clone(),
            states: states.clone(),
            pushes,
        });
        if let Err(error) = result {
            if matches!(error, Error::Refused(_)) {
                self.state.next_login = None;
                self.save()?;
            }
            return Err(error);
        }

        // Passkeys that were added since the sync need the old key.
        let pending = self.read_pending()?;
        self.profile = profile;
        self.account_key = account_key;
        self.state.account_password = passwords.account.as_ref().map(|p| p.to_string());
        self.state.password_refused = false;
        self.state.next_login = None;
        self.state.account.credentials = credentials;
        self.adopt_states(&states)?;
        for (id, prepared) in rotated {
            if let Some(vault) = self.vaults.get_mut(&id) {
                vault.adopt(&self.store, prepared)?;
            }
        }
        self.save()?;
        self.forget_old_keys();
        self.take(pending)?;
        self.collect_garbage()
    }

    /// Lets the server send notifications to this device, or ends that. They
    /// have no contents. `handle` is from [`crate::push_handle`].
    pub fn set_push(&mut self, handle: Option<String>) -> Result<(), Error> {
        self.call(&api::SetPush { handle })?;
        Ok(())
    }

    /// Deletes the account with all vaults the user owns from the server and
    /// from this device. The client must not be used afterwards. Fails with
    /// [`Error::OwnsOrganization`] for owners.
    pub fn delete_account(&mut self, password: &str) -> Result<(), Error> {
        self.require_key_login()?;
        let capabilities = server_info(self.server())?.capabilities;
        if !capabilities.iter().any(|c| c == api::ACCOUNT_DELETION) {
            return Err(Error::Response);
        }
        self.reconnect(password, None)?;
        // Problems with single vaults do not matter anymore.
        self.sync()?;
        let mut organizations = self.organizations();
        organizations.retain(|organization| organization.available);
        if organizations.iter().any(|o| o.role == Some(OrgRole::Owner)) {
            return Err(Error::OwnsOrganization);
        }
        for organization in organizations {
            // Lets the others replace the keys right away. If it does not work,
            // an admin still can remove the account.
            if let Err(Error::Network(e)) = self.leave_organization(&organization.id) {
                return Err(Error::Network(e));
            }
        }
        match self.call(&api::DeleteAccount {}) {
            Err(Error::Refused(ErrorCode::Forbidden)) => return Err(Error::OwnsOrganization),
            result => result?,
        };
        self.delete_stored_keys();
        self.clear()
    }

    /// Ends the session on the server. Local data stays.
    pub fn log_out(&mut self) -> Result<(), Error> {
        self.call(&api::Logout {})?;
        self.state.token = None;
        self.save()
    }
}
