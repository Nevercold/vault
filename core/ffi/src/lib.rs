//! Bindings of the client library for Swift and Kotlin.
//!
//! Functions that change something or contact the server block, so apps call
//! them on a background thread. Reading is always fast: it uses a copy that is
//! replaced after each change and does not wait for a running sync.

mod error;
mod item;
mod key_server;
mod organization;

use std::fs::File;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

pub use error::VaultError;
pub use item::{Field, FieldValue, UrlRule, VaultItem};
pub use key_server::{KeyLogin, ManagedSetup};
pub use organization::{
    IdentityProvider, JoinRequest, Organization, OrganizationInvitation, OrganizationLogin,
    OrganizationMember, OrganizationPreview, OrganizationRole, OrganizationVault,
    PendingOrganization,
};
use vault_client::{Client, Hash, Id, Kit, Person, QuickKey, RecoveryKey, SecretKey};
use vault_model::Totp;

uniffi::setup_scaffolding!();

type Result<T, E = VaultError> = std::result::Result<T, E>;

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex<const N: usize>(text: &str) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    if text.len() != 2 * N || !text.is_ascii() {
        return Err(VaultError::NotFound);
    }
    for (i, byte) in bytes.iter_mut().enumerate() {
        let digits = text.get(2 * i..2 * i + 2).ok_or(VaultError::NotFound)?;
        *byte = u8::from_str_radix(digits, 16).map_err(|_| VaultError::NotFound)?;
    }
    Ok(bytes)
}

/// Groups of four digits are easier to compare.
fn fingerprint(hash: &Hash) -> String {
    let groups: Vec<String> = hash.chunks(2).map(to_hex).collect();
    groups.join(" ")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Role {
    Read,
    Write,
    Manage,
    Owner,
}

impl From<vault_client::Role> for Role {
    fn from(role: vault_client::Role) -> Self {
        match role {
            vault_client::Role::Read => Role::Read,
            vault_client::Role::Write => Role::Write,
            vault_client::Role::Manage => Role::Manage,
            vault_client::Role::Owner => Role::Owner,
        }
    }
}

impl From<Role> for vault_client::Role {
    fn from(role: Role) -> Self {
        match role {
            Role::Read => vault_client::Role::Read,
            Role::Write => vault_client::Role::Write,
            Role::Manage => vault_client::Role::Manage,
            Role::Owner => vault_client::Role::Owner,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct VaultMember {
    pub user_id: String,
    /// Empty if the member is not a contact.
    pub email: String,
    pub role: Role,
    pub is_self: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct Vault {
    pub id: String,
    pub name: String,
    pub role: Role,
    /// The private vault. It cannot be shared or deleted.
    pub is_home: bool,
    pub organization_id: Option<String>,
    pub may_export: bool,
    pub is_available: bool,
    pub has_changes: bool,
    pub members: Vec<VaultMember>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DeviceInfo {
    pub id: String,
    pub is_current: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct Contact {
    pub email: String,
    pub user_id: String,
    pub fingerprint: String,
}

impl From<Person> for Contact {
    fn from(person: Person) -> Self {
        Contact {
            email: person.email,
            user_id: to_hex(&person.user_id),
            fingerprint: fingerprint(&person.fingerprint),
        }
    }
}

/// Someone who can get access to vaults of this user.
#[derive(Debug, Clone, uniffi::Record)]
pub struct EmergencyContact {
    pub user_id: String,
    pub email: String,
    /// Length of the waiting period.
    pub days: u64,
    pub vault_ids: Vec<String>,
    /// False until the contact has the current keys.
    pub is_active: bool,
    /// When the contact gets access, in seconds since 1970, if they have
    /// asked for it.
    pub available_at: Option<u64>,
}

/// Access that someone else has given to this user.
#[derive(Debug, Clone, uniffi::Record)]
pub struct EmergencyOffer {
    pub user_id: String,
    pub email: String,
    /// False if the owner is not a contact with this identity.
    pub is_trusted: bool,
    pub days: u64,
    pub available_at: Option<u64>,
}

/// Everything there is to show.
#[derive(Debug, Clone, Default, uniffi::Record)]
pub struct Snapshot {
    /// The user's own.
    pub fingerprint: String,
    pub password_kind: PasswordKind,
    /// Whether an organization has the keys of this account.
    pub is_managed: bool,
    pub emergency_contacts: Vec<EmergencyContact>,
    pub emergency_offers: Vec<EmergencyOffer>,
    pub vaults: Vec<Vault>,
    pub organizations: Vec<Organization>,
    /// Organizations that have not accepted this user yet.
    pub pending_organizations: Vec<PendingOrganization>,
    /// Including deleted items.
    pub items: Vec<VaultItem>,
    pub contacts: Vec<Contact>,
    pub devices: Vec<DeviceInfo>,
}

/// A shared vault whose owner is not a contact yet.
#[derive(Debug, Clone, uniffi::Record)]
pub struct Invitation {
    pub vault_id: String,
    pub owner_fingerprint: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct VaultProblem {
    pub vault_id: String,
    pub message: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SyncReport {
    pub invitations: Vec<Invitation>,
    /// Contacts with a new identity. The user has to compare the fingerprint
    /// again before [`Session::add_contact`].
    pub changed_contacts: Vec<Contact>,
    pub problems: Vec<VaultProblem>,
}

#[derive(Clone, uniffi::Record)]
pub struct Account {
    pub server: String,
    pub email: String,
    pub password: String,
}

/// What the password of the user opens.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, uniffi::Enum)]
pub enum PasswordKind {
    /// The account, on every device and together with the Secret Key.
    #[default]
    Master,
    /// Only the copy on this device. Other devices have their own passwords.
    Device,
}

impl From<vault_client::PasswordKind> for PasswordKind {
    fn from(kind: vault_client::PasswordKind) -> Self {
        match kind {
            vault_client::PasswordKind::Master => PasswordKind::Master,
            vault_client::PasswordKind::Device => PasswordKind::Device,
        }
    }
}

impl From<PasswordKind> for vault_client::PasswordKind {
    fn from(kind: PasswordKind) -> Self {
        match kind {
            PasswordKind::Master => vault_client::PasswordKind::Master,
            PasswordKind::Device => vault_client::PasswordKind::Device,
        }
    }
}

/// The keys a user has to keep. The app lets the user save them before it
/// passes them on.
#[derive(Clone, uniffi::Record)]
pub struct EmergencyKit {
    pub secret_key: String,
    pub recovery_key: String,
}

impl EmergencyKit {
    fn parse(&self) -> Result<Kit> {
        Ok(Kit {
            secret_key: parse_secret_key(&self.secret_key)?,
            recovery_key: parse_recovery_key(&self.recovery_key)?,
        })
    }
}

fn unreadable(error: std::io::Error) -> VaultError {
    VaultError::UnreadableFile(error.to_string())
}

fn parse_secret_key(text: &str) -> Result<SecretKey> {
    SecretKey::from_text(text).map_err(|_| VaultError::InvalidKey)
}

fn parse_recovery_key(text: &str) -> Result<RecoveryKey> {
    RecoveryKey::from_words(text).map_err(|_| VaultError::InvalidKey)
}

#[uniffi::export]
pub fn new_emergency_kit() -> Result<EmergencyKit> {
    let kit = Kit::generate()?;
    Ok(EmergencyKit {
        secret_key: kit.secret_key.to_text().to_string(),
        recovery_key: kit
            .recovery_key
            .to_words()
            .map_err(|e| VaultError::Other(e.to_string()))?
            .to_string(),
    })
}

#[uniffi::export]
pub fn is_valid_secret_key(text: &str) -> bool {
    SecretKey::from_text(text).is_ok()
}

#[uniffi::export]
pub fn is_strong_password(password: &str, email: &str) -> bool {
    vault_client::check_password(password, email).is_ok()
}

#[uniffi::export]
pub fn generate_password(
    length: u32,
    letters: bool,
    digits: bool,
    symbols: bool,
) -> Result<String> {
    let characters = vault_client::Characters {
        letters,
        digits,
        symbols,
    };
    Ok(vault_client::generate_password(length as usize, characters)?.to_string())
}

#[uniffi::export]
pub fn generate_passphrase(words: u32) -> Result<String> {
    Ok(vault_client::generate_passphrase(words as usize)?.to_string())
}

#[derive(uniffi::Record)]
pub struct PasswordSuggestions {
    pub strong: String,
    /// Without special characters.
    pub alphanumeric: Option<String>,
    pub passphrase: Option<String>,
}

/// `rules` are in the format of the HTML attribute `passwordrules`, or empty.
#[uniffi::export]
pub fn suggest_passwords(rules: &str) -> Result<PasswordSuggestions> {
    let suggestions = vault_client::suggest_passwords(rules)?;
    Ok(PasswordSuggestions {
        strong: suggestions.strong.to_string(),
        alphanumeric: suggestions.alphanumeric.map(|p| p.to_string()),
        passphrase: suggestions.passphrase.map(|p| p.to_string()),
    })
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OneTimeCode {
    pub code: String,
    pub remaining_seconds: u64,
    pub period: u64,
}

/// Fails if `settings` is neither an `otpauth` URI nor a base32 secret.
#[uniffi::export]
pub fn one_time_code(settings: &str, unix_seconds: u64) -> Result<OneTimeCode> {
    let invalid = |e: vault_model::Error| VaultError::Other(e.to_string());
    let totp = Totp::parse(settings).map_err(invalid)?;
    let (code, remaining_seconds) = totp.code(unix_seconds).map_err(invalid)?;
    Ok(OneTimeCode {
        code,
        remaining_seconds,
        period: totp.period(),
    })
}

/// Whether there is an account in this directory.
#[uniffi::export]
pub fn account_exists(directory: &str) -> Result<bool> {
    Ok(Client::exists(Path::new(directory))?)
}

/// Deletes the local copy of an account without unlocking it.
#[uniffi::export]
pub fn remove_account(directory: &str) -> Result<()> {
    Ok(Client::remove(Path::new(directory))?)
}

fn parse_quick_key(bytes: Vec<u8>) -> Result<QuickKey> {
    let bytes = zeroize::Zeroizing::new(bytes);
    let key = bytes.as_slice().try_into();
    Ok(QuickKey::from_bytes(
        key.map_err(|_| VaultError::WrongPassword)?,
    ))
}

/// Answer to the request of a website to sign in with a passkey.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PasskeyAssertion {
    pub user_handle: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PasskeyRegistration {
    pub credential_id: Vec<u8>,
    pub attestation_object: Vec<u8>,
}

/// An unlocked account for AutoFill. It also works while a session is open in
/// another process, and can only add passkeys.
#[derive(uniffi::Object)]
pub struct Reader(Mutex<Client>);

impl Reader {
    fn client(&self) -> MutexGuard<'_, Client> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[uniffi::export]
impl Reader {
    #[uniffi::constructor]
    pub fn unlock(directory: &str, password: &str) -> Result<Arc<Reader>> {
        let client = Client::read(Path::new(directory), password)?;
        Ok(Arc::new(Reader(Mutex::new(client))))
    }

    /// `key` is from [`Session::create_quick_key`].
    #[uniffi::constructor]
    pub fn unlock_quick(directory: &str, key: Vec<u8>) -> Result<Arc<Reader>> {
        let client = Client::read_quick(Path::new(directory), &parse_quick_key(key)?)?;
        Ok(Arc::new(Reader(Mutex::new(client))))
    }

    pub fn snapshot(&self) -> Snapshot {
        snapshot(&self.client())
    }

    /// The system has checked that the request comes from the website with
    /// this domain, or from an app that belongs to it.
    pub fn use_passkey(
        &self,
        credential_id: Vec<u8>,
        rp_id: &str,
        client_data_hash: Vec<u8>,
    ) -> Result<PasskeyAssertion> {
        let passkey = self
            .client()
            .passkey(&credential_id, rp_id)
            .ok_or(VaultError::NotFound)?;
        let assertion = passkey
            .sign(&client_data_hash)
            .map_err(|e| VaultError::Other(e.to_string()))?;
        Ok(PasskeyAssertion {
            user_handle: passkey.user_handle,
            authenticator_data: assertion.authenticator_data,
            signature: assertion.signature,
        })
    }

    /// Creates and saves a passkey, in a new item without `item_id`, and in
    /// the home vault without `vault_id`. The session in the app takes it over
    /// with its next sync.
    pub fn create_passkey(
        &self,
        rp_id: &str,
        user_name: &str,
        user_handle: Vec<u8>,
        vault_id: Option<String>,
        item_id: Option<String>,
    ) -> Result<PasskeyRegistration> {
        let target = item_target(vault_id, item_id)?;
        let passkey = Client::new_passkey(rp_id, user_name, &user_handle)?;
        let registration = PasskeyRegistration {
            credential_id: passkey.credential_id.clone(),
            attestation_object: passkey
                .attestation()
                .map_err(|e| VaultError::Other(e.to_string()))?,
        };
        self.client().add_passkey(passkey, target)?;
        Ok(registration)
    }

    /// Saves a login in the same way. In an existing item it replaces the
    /// password. `title` and `url` are for a new one.
    pub fn save_login(
        &self,
        title: String,
        url: String,
        user_name: String,
        password: String,
        vault_id: Option<String>,
        item_id: Option<String>,
    ) -> Result<()> {
        let login = vault_client::NewLogin {
            title,
            url,
            user_name,
            password: password.into(),
        };
        let target = item_target(vault_id, item_id)?;
        Ok(self.client().save_login(login, target)?)
    }
}

fn item_target(vault: Option<String>, item: Option<String>) -> Result<vault_client::Target> {
    let Some(vault) = vault else {
        return Ok(None);
    };
    let item = item.map(|item| from_hex(&item)).transpose()?;
    Ok(Some((from_hex(&vault)?, item)))
}

/// Whether an item with this URL may be filled in at `target`, which is a URL
/// or a host name. Patterns are left to the browser extension.
#[uniffi::export]
pub fn url_matches(url: &str, rule: UrlRule, target: &str) -> bool {
    let rule = match rule {
        UrlRule::ExactHost => vault_client::UrlRule::ExactHost,
        UrlRule::Domain => vault_client::UrlRule::Domain,
        UrlRule::Regex => return false,
    };
    vault_client::url_matches(url, rule, target)
}

#[derive(uniffi::Object)]
pub struct Watcher(vault_client::Watcher);

#[uniffi::export]
impl Watcher {
    /// Blocks until the server has something new, or for about 25 seconds.
    /// Returns whether a sync is needed.
    pub fn wait(&self) -> Result<bool> {
        Ok(self.0.wait()?)
    }
}

/// Sets up another device that has a code from this one.
#[derive(uniffi::Object)]
pub struct DeviceOffer {
    code: String,
    offer: Mutex<vault_client::DeviceOffer>,
}

impl DeviceOffer {
    fn offer(&self) -> MutexGuard<'_, vault_client::DeviceOffer> {
        self.offer.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[uniffi::export]
impl DeviceOffer {
    pub fn code(&self) -> String {
        self.code.clone()
    }

    /// Blocks until a device has entered the code, or for about 25 seconds.
    /// Returns the number that both devices then show.
    pub fn wait(&self) -> Result<Option<String>> {
        Ok(self.offer().wait()?)
    }

    /// Only call this after the user has compared the numbers.
    pub fn approve(&self) -> Result<()> {
        Ok(self.offer().approve()?)
    }
}

/// Sets up this device with a code from another one.
#[derive(uniffi::Object)]
pub struct DeviceRequest {
    number: String,
    request: Mutex<vault_client::DeviceRequest>,
}

impl DeviceRequest {
    fn request(&self) -> MutexGuard<'_, vault_client::DeviceRequest> {
        self.request.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[uniffi::export]
impl DeviceRequest {
    /// Fails with [`VaultError::NotFound`] if the code is wrong, was used or
    /// has expired.
    #[uniffi::constructor]
    pub fn new(server: &str, code: &str) -> Result<Arc<DeviceRequest>> {
        let (request, number) = vault_client::DeviceRequest::new(server, code)?;
        Ok(Arc::new(DeviceRequest {
            number,
            request: Mutex::new(request),
        }))
    }

    /// The number to compare with the other device.
    pub fn number(&self) -> String {
        self.number.clone()
    }

    /// Blocks until the user has confirmed on the other device, or for about
    /// 25 seconds. Returns the email address of the account.
    pub fn wait(&self) -> Result<Option<String>> {
        Ok(self.request().wait()?)
    }

    /// Whether the user chooses a password for this device instead of entering
    /// the master password.
    pub fn needs_new_password(&self) -> bool {
        self.request().needs_new_password()
    }

    /// Can be repeated after a wrong password.
    pub fn sign_in(&self, directory: &str, password: &str) -> Result<Arc<Session>> {
        let client = self.request().sign_in(Path::new(directory), password)?;
        Ok(Session::new(client))
    }
}

/// An unlocked account. Dropping the last reference locks it.
#[derive(uniffi::Object)]
pub struct Session {
    client: Mutex<Client>,
    snapshot: RwLock<Snapshot>,
    email: String,
    server: String,
}

impl Session {
    fn new(client: Client) -> Arc<Session> {
        Arc::new(Session {
            snapshot: RwLock::new(snapshot(&client)),
            email: client.email().to_owned(),
            server: client.server().to_owned(),
            client: Mutex::new(client),
        })
    }

    fn client(&self) -> MutexGuard<'_, Client> {
        self.client.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `action` and publishes the new state, even after an error: a
    /// failed sync may have changed some of the vaults.
    fn update<T>(
        &self,
        action: impl FnOnce(&mut Client) -> Result<T, vault_client::Error>,
    ) -> Result<T> {
        let mut client = self.client();
        let result = action(&mut client);
        let new = snapshot(&client);
        *self
            .snapshot
            .write()
            .unwrap_or_else(PoisonError::into_inner) = new;
        Ok(result?)
    }
}

fn snapshot(client: &Client) -> Snapshot {
    let contacts: Vec<Contact> = client
        .contacts()
        .into_iter()
        .map(|c| c.person.into())
        .collect();
    let own = client.fingerprint();
    let mut items = Vec::new();
    let mut vaults = Vec::new();
    for vault in client.vaults() {
        // It has nothing but the keys of an organization.
        if vault.owners_vault {
            continue;
        }
        if let Ok(current) = client.items(&vault.id) {
            items.extend(current.map(|(id, item)| VaultItem::new(&vault.id, id, item, None)));
        }
        if let Ok(deleted) = client.deleted_items(&vault.id) {
            items.extend(
                deleted
                    .filter(|(_, item, _)| !vault_client::is_record(item))
                    .map(|(id, item, at)| VaultItem::new(&vault.id, id, item, Some(at))),
            );
        }
        let members = vault.members.members.iter().map(|member| {
            let user_id = to_hex(&member.user_id);
            let contact = contacts.iter().find(|c| c.user_id == user_id);
            let is_self = member.fingerprint == own;
            VaultMember {
                email: match contact {
                    Some(contact) => contact.email.clone(),
                    None if is_self => client.email().to_owned(),
                    None => String::new(),
                },
                user_id,
                role: member.role.into(),
                is_self,
            }
        });
        vaults.push(Vault {
            id: to_hex(&vault.id),
            members: members.collect(),
            name: vault.name,
            role: vault.role.into(),
            is_home: vault.home,
            organization_id: vault.organization.map(|id| to_hex(&id)),
            may_export: client.may_export(&vault.id),
            is_available: vault.available,
            has_changes: vault.has_changes,
        });
    }
    let emergency_contacts = client.emergency_contacts().into_iter().map(|contact| {
        let vaults = contact.settings.vaults.iter();
        EmergencyContact {
            user_id: to_hex(&contact.person.user_id),
            email: contact.person.email,
            days: contact.settings.days,
            vault_ids: vaults.map(|id| to_hex(id)).collect(),
            is_active: contact.active,
            available_at: contact.available_at,
        }
    });
    let emergency_offers = client
        .emergency_offers()
        .into_iter()
        .map(|offer| EmergencyOffer {
            user_id: to_hex(&offer.owner.user_id),
            email: offer.owner.email,
            is_trusted: offer.trusted,
            days: offer.days,
            available_at: offer.available_at,
        });
    Snapshot {
        fingerprint: fingerprint(&own),
        password_kind: client.password_kind().into(),
        is_managed: client.is_managed(),
        emergency_contacts: emergency_contacts.collect(),
        emergency_offers: emergency_offers.collect(),
        vaults,
        organizations: organization::organizations(client),
        pending_organizations: organization::pending(client),
        items,
        contacts,
        devices: client
            .devices()
            .iter()
            .map(|(id, own)| DeviceInfo {
                id: to_hex(id),
                is_current: *own,
            })
            .collect(),
    }
}

#[uniffi::export]
impl Session {
    #[uniffi::constructor]
    pub fn register(
        directory: &str,
        account: Account,
        kind: PasswordKind,
        kit: EmergencyKit,
        invite: Option<String>,
    ) -> Result<Arc<Session>> {
        let client = Client::register_with(
            Path::new(directory),
            &account.server,
            &account.email,
            &account.password,
            kind.into(),
            &kit.parse()?,
            invite.as_deref(),
        )?;
        Ok(Session::new(client))
    }

    #[uniffi::constructor]
    pub fn sign_in(directory: &str, account: Account, secret_key: &str) -> Result<Arc<Session>> {
        let client = Client::sign_in(
            Path::new(directory),
            &account.server,
            &account.email,
            &account.password,
            &parse_secret_key(secret_key)?,
        )?;
        Ok(Session::new(client))
    }

    /// The password in `account` is the new one.
    #[uniffi::constructor]
    pub fn recover(
        directory: &str,
        account: Account,
        kind: PasswordKind,
        recovery_key: &str,
        kit: EmergencyKit,
    ) -> Result<Arc<Session>> {
        let client = Client::recover_with(
            Path::new(directory),
            &account.server,
            &account.email,
            &parse_recovery_key(recovery_key)?,
            &account.password,
            kind.into(),
            &kit.parse()?,
        )?;
        Ok(Session::new(client))
    }

    #[uniffi::constructor]
    pub fn unlock(directory: &str, password: &str) -> Result<Arc<Session>> {
        Ok(Session::new(Client::unlock(
            Path::new(directory),
            password,
        )?))
    }

    #[uniffi::constructor]
    pub fn unlock_quick(directory: &str, key: Vec<u8>) -> Result<Arc<Session>> {
        let key = parse_quick_key(key)?;
        Ok(Session::new(Client::unlock_quick(
            Path::new(directory),
            &key,
        )?))
    }

    /// Creates a key that unlocks the account on this device without the
    /// password. It belongs into the key store of the system. The previous one
    /// stops working.
    pub fn create_quick_key(&self) -> Result<Vec<u8>> {
        self.update(|client| Ok(client.create_quick_key()?.expose().to_vec()))
    }

    pub fn delete_quick_key(&self) -> Result<()> {
        self.update(Client::delete_quick_key)
    }

    pub fn email(&self) -> String {
        self.email.clone()
    }

    pub fn server(&self) -> String {
        self.server.clone()
    }

    pub fn secret_key(&self) -> String {
        self.client().secret_key().to_text().to_string()
    }

    pub fn snapshot(&self) -> Snapshot {
        self.snapshot
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    // Server

    pub fn sync(&self) -> Result<SyncReport> {
        let report = self.update(Client::sync)?;
        Ok(SyncReport {
            invitations: report
                .invitations
                .iter()
                .map(|invitation| Invitation {
                    vault_id: to_hex(&invitation.vault_id),
                    owner_fingerprint: fingerprint(&invitation.owner),
                })
                .collect(),
            changed_contacts: report
                .changed_contacts
                .into_iter()
                .map(Contact::from)
                .collect(),
            problems: report
                .problems
                .iter()
                .map(|(vault, error)| VaultProblem {
                    vault_id: to_hex(vault),
                    message: error.to_string(),
                })
                .collect(),
        })
    }

    /// Waits for changes after the current state. It has no access to keys or
    /// items, so it does not keep a locked account in memory.
    pub fn watcher(&self) -> Arc<Watcher> {
        Arc::new(Watcher(self.client().watcher()))
    }

    /// Starts a new session with the server. `secret_key` is only needed if it
    /// was replaced on another device.
    pub fn reconnect(&self, password: &str, secret_key: Option<String>) -> Result<()> {
        let secret_key = secret_key.map(|k| parse_secret_key(&k)).transpose()?;
        self.update(|client| client.reconnect(password, secret_key.as_ref()))
    }

    // Items

    /// Creates an item, or changes the one with the given id. Fields that are
    /// not mentioned stay as they are. Returns the id.
    pub fn save_item(
        &self,
        vault_id: &str,
        id: Option<String>,
        fields: Vec<Field>,
        removed: Vec<String>,
    ) -> Result<String> {
        let vault: Hash = from_hex(vault_id)?;
        let id: Option<Id> = id.map(|id| from_hex(&id)).transpose()?;
        self.update(|client| {
            let edit = |item: &mut vault_client::ItemWriter| {
                for field in &fields {
                    if let Some(value) = field.value.encode() {
                        item.set(&field.name, value)?;
                    }
                }
                for name in &removed {
                    if item.item().get(name).is_some() {
                        item.remove(name)?;
                    }
                }
                Ok(())
            };
            match id {
                Some(id) => client.edit_item(&vault, &id, edit).map(|()| id),
                None => client.create_item(&vault, edit),
            }
        })
        .map(|id| to_hex(&id))
    }

    pub fn delete_item(&self, vault_id: &str, id: &str) -> Result<()> {
        let (vault, id) = (from_hex(vault_id)?, from_hex(id)?);
        self.update(|client| client.delete_item(&vault, &id))
    }

    pub fn restore_item(&self, vault_id: &str, id: &str) -> Result<()> {
        let (vault, id) = (from_hex(vault_id)?, from_hex(id)?);
        self.update(|client| client.restore_item(&vault, &id))
    }

    /// Encrypts a file and adds it to an item. It is uploaded with the next
    /// sync.
    pub fn add_attachment(
        &self,
        vault_id: &str,
        item_id: &str,
        path: &str,
        file_name: &str,
    ) -> Result<()> {
        let (vault, item) = (from_hex(vault_id)?, from_hex(item_id)?);
        let mut file = File::open(path).map_err(unreadable)?;
        self.update(|client| client.add_attachment(&vault, &item, file_name, &mut file))?;
        Ok(())
    }

    /// Downloads an attachment if necessary and writes it to a file.
    /// `field` is the name of its field.
    pub fn save_attachment(
        &self,
        vault_id: &str,
        item_id: &str,
        field: &str,
        path: &str,
    ) -> Result<()> {
        let (vault, item) = (from_hex(vault_id)?, from_hex(item_id)?);
        let id = field.strip_prefix("attachment.").unwrap_or_default();
        let id: Id = from_hex(id)?;
        self.update(|client| {
            let attachment = client.attachment(&vault, &item, &id)?;
            client.fetch_attachment(&vault, &attachment)?;
            let mut file = File::create(path)?;
            let result = client.read_attachment(&vault, &item, &attachment, &mut file);
            if result.is_err() {
                // Nobody should mistake a part for the whole file.
                let _ = std::fs::remove_file(path);
            }
            result
        })
    }

    /// Returns how many items were imported. `password` is needed for files
    /// that fail with [`VaultError::EncryptedFile`].
    pub fn import_items(
        &self,
        vault_id: &str,
        contents: Vec<u8>,
        password: Option<String>,
    ) -> Result<u32> {
        let contents = zeroize::Zeroizing::new(contents);
        let vault: Hash = from_hex(vault_id)?;
        let import = match password {
            Some(password) => vault_exchange::import_encrypted(&contents, &password)?,
            None => vault_exchange::import(&contents)?,
        };
        self.update(|client| {
            for draft in &import.drafts {
                client.create_item(&vault, |item| {
                    draft
                        .fields
                        .iter()
                        .try_for_each(|(name, value)| item.set(name, value.clone()))
                })?;
            }
            Ok(import.drafts.len() as u32)
        })
    }

    /// Without a password the file is not encrypted. Vaults with
    /// [`Vault::may_export`] false are left out.
    pub fn export_items(&self, password: Option<String>) -> Result<Vec<u8>> {
        let client = self.client();
        let (items, _) = client.exportable_items()?;
        let items = items.into_iter();
        Ok(match password {
            Some(password) => vault_exchange::export_encrypted(items, &password)?,
            None => vault_exchange::export_plain(items)?.to_vec(),
        })
    }

    // Vaults and people

    pub fn create_vault(&self, name: &str) -> Result<String> {
        self.update(|client| client.create_vault(name))
            .map(|id| to_hex(&id))
    }

    pub fn rename_vault(&self, id: &str, name: &str) -> Result<()> {
        let id = from_hex(id)?;
        self.update(|client| client.rename_vault(&id, name))
    }

    /// Removes the local copy of a vault that is not on the server anymore.
    pub fn forget_vault(&self, id: &str) -> Result<()> {
        let id = from_hex(id)?;
        self.update(|client| client.forget_vault(&id))
    }

    /// Deletes a vault for all its members.
    pub fn delete_vault(&self, id: &str) -> Result<()> {
        let id = from_hex(id)?;
        self.update(|client| client.delete_vault(&id))
    }

    pub fn share_vault(&self, id: &str, email: &str, role: Role) -> Result<()> {
        let id = from_hex(id)?;
        self.update(|client| client.share_vault(&id, email, role.into()))
    }

    pub fn remove_member(&self, vault_id: &str, user_id: &str) -> Result<()> {
        let (vault, user) = (from_hex(vault_id)?, from_hex(user_id)?);
        self.update(|client| client.remove_member(&vault, &user))
    }

    /// Looks a person up. They are not trusted until [`Self::add_contact`].
    pub fn find_person(&self, email: &str) -> Result<Contact> {
        Ok(self.client().find_person(email)?.into())
    }

    /// Trusts a person after the user has compared the fingerprint.
    pub fn add_contact(&self, contact: Contact) -> Result<()> {
        let person = Person {
            email: contact.email,
            user_id: from_hex(&contact.user_id)?,
            fingerprint: from_hex(&contact.fingerprint.replace(' ', ""))?,
        };
        self.update(|client| client.add_contact(&person))
    }

    // Emergency access

    /// Lets a contact read own vaults after a waiting period.
    pub fn set_emergency_access(
        &self,
        user_id: &str,
        days: u64,
        vault_ids: Vec<String>,
    ) -> Result<()> {
        let user = from_hex(user_id)?;
        let vaults = vault_ids.iter().map(|id| from_hex(id));
        let settings = vault_client::EmergencySettings {
            days,
            vaults: vaults.collect::<Result<_>>()?,
        };
        self.update(|client| client.set_emergency_access(&user, Some(settings)))
    }

    /// Ends the access and replaces the keys of the vaults.
    pub fn remove_emergency_access(&self, user_id: &str) -> Result<()> {
        let user = from_hex(user_id)?;
        self.update(|client| client.set_emergency_access(&user, None))
    }

    /// Denies the request of a contact, who can ask again.
    pub fn refuse_emergency_access(&self, user_id: &str) -> Result<()> {
        let user = from_hex(user_id)?;
        self.update(|client| client.refuse_emergency_access(&user))
    }

    /// Starts the waiting period for access to the vaults of someone else.
    pub fn request_emergency_access(&self, user_id: &str) -> Result<()> {
        let user = from_hex(user_id)?;
        self.update(|client| client.request_emergency_access(&user))
    }

    /// Copies the items into new vaults and returns their ids.
    pub fn use_emergency_access(&self, user_id: &str) -> Result<Vec<String>> {
        let user = from_hex(user_id)?;
        let vaults = self.update(|client| client.use_emergency_access(&user))?;
        Ok(vaults.iter().map(|id| to_hex(id)).collect())
    }

    // Account

    /// Whether the server sends notifications through `relay`. The app has to
    /// know this address itself.
    pub fn offers_notifications(&self, relay: &str) -> Result<bool> {
        let theirs = vault_client::server_info(&self.server)?.push_relay;
        let relay = relay.trim_end_matches('/');
        Ok(theirs.is_some_and(|theirs| theirs.trim_end_matches('/') == relay))
    }

    /// Lets the server send notifications when the user has to react to
    /// something. `token` is from Apple. Fails with [`VaultError::NotFound`] if
    /// the server does not use this relay.
    pub fn enable_notifications(&self, relay: &str, token: Vec<u8>, sandbox: bool) -> Result<()> {
        if !self.offers_notifications(relay)? {
            return Err(VaultError::NotFound);
        }
        let token = token.iter().map(|byte| format!("{byte:02x}")).collect();
        let handle = vault_client::push_handle(relay, token, sandbox)?;
        self.update(|client| client.set_push(Some(handle)))
    }

    pub fn disable_notifications(&self) -> Result<()> {
        self.update(|client| client.set_push(None))
    }

    /// Starts to set up another device.
    pub fn offer_device(&self) -> Result<Arc<DeviceOffer>> {
        let offer = self.update(Client::offer_device)?;
        Ok(Arc::new(DeviceOffer {
            code: offer.code().to_string(),
            offer: Mutex::new(offer),
        }))
    }

    /// Changes the password and what it opens. The Secret Key in `kit` may stay
    /// the same.
    pub fn change_password(
        &self,
        old: &str,
        new: &str,
        kind: PasswordKind,
        kit: EmergencyKit,
    ) -> Result<()> {
        let kit = kit.parse()?;
        self.update(|client| client.change_password_kind(old, new, kind.into(), &kit))
    }

    /// Changes a password that is only for this device.
    pub fn change_device_password(&self, old: &str, new: &str) -> Result<()> {
        self.update(|client| client.change_device_password(old, new))
    }

    /// Removes a lost device. `kit` needs a new Secret Key.
    pub fn remove_device(&self, id: &str, password: &str, kit: EmergencyKit) -> Result<()> {
        let (id, kit) = (from_hex(id)?, kit.parse()?);
        self.update(|client| client.remove_devices(&[id], password, &kit))
    }

    /// Replaces the identity and all keys, after someone had access to an
    /// unlocked device. `kit` needs a new Secret Key. All vaults the user owns
    /// get new ids.
    pub fn replace_identity(&self, old: &str, new: &str, kit: EmergencyKit) -> Result<()> {
        let kit = kit.parse()?;
        self.update(|client| client.replace_identity(old, new, &kit))
    }

    /// Deletes the account with all own vaults from the server, and the local
    /// copy. The session must not be used afterwards.
    pub fn delete_account(&self, password: &str) -> Result<()> {
        self.update(|client| client.delete_account(password))
    }

    /// Deletes the local copy. The session must not be used afterwards.
    pub fn remove_from_device(&self) -> Result<()> {
        self.update(Client::clear)
    }
}
