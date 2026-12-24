//! Passkeys, and the way they and new passwords get from an AutoFill extension
//! into the account.
//!
//! An extension runs next to the app and only reads the account. It leaves
//! what is new in an encrypted file, which the app takes over when it is
//! unlocked and with each sync.

use std::collections::BTreeMap;
use std::path::PathBuf;

use vault_model::{Item, Passkey};
use vault_state::cbor::{Value, record};
use vault_state::{Hash, Id, Role};
use zeroize::Zeroizing;

use crate::Error;
use crate::client::{Client, ItemWriter, now};
use crate::vault::{ABOUT, LocalVault};

/// The vault for something new, and the item if it belongs to an existing one.
/// Without a target it is a new item in the home vault.
pub type Target = Option<(Hash, Option<Id>)>;

/// A login that was entered on a website or in an app.
#[derive(Clone)]
pub struct NewLogin {
    /// Only used for a new item, like `url`.
    pub title: String,
    /// Empty if there is none.
    pub url: String,
    pub user_name: String,
    pub password: Zeroizing<String>,
}

enum Content {
    Passkey(Passkey),
    Login { created_at: u64, login: NewLogin },
}

/// A passkey or login with the item it belongs to.
pub(crate) struct Pending {
    vault: Hash,
    item: Id,
    content: Content,
}

impl Pending {
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let vault = Value::Bytes(self.vault.to_vec());
        let item = Value::Bytes(self.item.to_vec());
        let value = match &self.content {
            Content::Passkey(passkey) => record([
                Value::Uint(1),
                vault,
                item,
                Value::Text(passkey.field_name()),
                passkey.to_value(),
            ]),
            Content::Login { created_at, login } => record([
                Value::Uint(2),
                vault,
                item,
                Value::Uint(*created_at),
                Value::Text(login.title.clone()),
                Value::Text(login.url.clone()),
                Value::Text(login.user_name.clone()),
                Value::Text(login.password.to_string()),
            ]),
        };
        Zeroizing::new(value.encode())
    }

    fn decode(input: &[u8]) -> Option<Pending> {
        Self::decode_passkey(input).or_else(|| Self::decode_login(input))
    }

    fn decode_passkey(input: &[u8]) -> Option<Pending> {
        let [version, vault, item, name, value] = Value::decode(input).ok()?.fields().ok()?;
        let (Value::Uint(1), Value::Text(name)) = (version, name) else {
            return None;
        };
        Some(Pending {
            vault: vault.fixed().ok()?,
            item: item.fixed().ok()?,
            content: Content::Passkey(Passkey::from_field(&name, &value)?),
        })
    }

    fn decode_login(input: &[u8]) -> Option<Pending> {
        let [
            version,
            vault,
            item,
            created_at,
            title,
            url,
            user_name,
            password,
        ] = Value::decode(input).ok()?.fields().ok()?;
        let (
            Value::Uint(2),
            Value::Uint(created_at),
            Value::Text(title),
            Value::Text(url),
            Value::Text(user_name),
            Value::Text(password),
        ) = (version, created_at, title, url, user_name, password)
        else {
            return None;
        };
        Some(Pending {
            vault: vault.fixed().ok()?,
            item: item.fixed().ok()?,
            content: Content::Login {
                created_at,
                login: NewLogin {
                    title,
                    url,
                    user_name,
                    password: Zeroizing::new(password),
                },
            },
        })
    }

    /// The newest password for an item has to be written last. The order of
    /// passkeys does not matter.
    fn order(&self) -> u64 {
        match &self.content {
            Content::Passkey(_) => u64::MAX,
            Content::Login { created_at, .. } => *created_at,
        }
    }

    /// Follows a vault that was replaced.
    pub(crate) fn follow(&mut self, replaced: &BTreeMap<Hash, Hash>) {
        if let Some(new) = replaced.get(&self.vault) {
            self.vault = *new;
        }
    }

    fn write(&self, item: &mut ItemWriter) -> Result<(), Error> {
        let (title, url, user_name) = match &self.content {
            Content::Passkey(passkey) => (&passkey.rp_id, &passkey.rp_id, &passkey.user_name),
            Content::Login { login, .. } => (&login.title, &login.url, &login.user_name),
        };
        let is_new = item.item().get("type").is_none();
        if is_new {
            item.set_text("type", "login")?;
            item.set_text("title", title)?;
            if !url.is_empty() {
                let url = record([Value::Text(url.clone()), Value::Uint(0)]);
                let id: String = self.item.iter().map(|b| format!("{b:02x}")).collect();
                item.set(&format!("url.{id}"), url)?;
            }
        }
        match &self.content {
            Content::Passkey(passkey) => {
                if is_new && !user_name.is_empty() {
                    item.set_text("username", user_name)?;
                }
                item.set(&passkey.field_name(), passkey.to_value())
            }
            Content::Login { login, .. } => {
                let has_name = matches!(item.item().get("username"), Some(Value::Text(name)) if !name.is_empty());
                if !has_name && !user_name.is_empty() {
                    item.set_text("username", user_name)?;
                }
                item.set_text("password", &login.password)
            }
        }
    }

    fn is_in(&self, item: &Item) -> bool {
        match &self.content {
            // Also if it was removed since.
            Content::Passkey(passkey) => {
                let name = passkey.field_name();
                item.get(&name).is_some() || item.history(&name).next().is_some()
            }
            Content::Login { login, .. } => {
                matches!(item.get("password"), Some(Value::Text(p)) if *p == *login.password)
            }
        }
    }
}

fn passkeys(vault: &LocalVault) -> impl Iterator<Item = Passkey> {
    vault
        .items()
        .filter(|(_, _, deleted_at)| deleted_at.is_none())
        .flat_map(|(_, item, _)| item.fields())
        .filter_map(|(name, value)| Passkey::from_field(name, value))
}

impl Client {
    /// Passkeys of all items that are not deleted.
    pub fn passkeys(&self) -> impl Iterator<Item = Passkey> {
        self.vaults.values().flat_map(passkeys)
    }

    /// Saves a new passkey. Also works for a client that can only read.
    pub fn add_passkey(&mut self, passkey: Passkey, target: Target) -> Result<(), Error> {
        self.add_pending(Content::Passkey(passkey), target)
    }

    /// Saves a login from a website. In an existing item it replaces the
    /// password. Also works for a client that can only read.
    pub fn save_login(&mut self, login: NewLogin, target: Target) -> Result<(), Error> {
        let created_at = now();
        self.add_pending(Content::Login { created_at, login }, target)
    }

    fn add_pending(&mut self, content: Content, target: Target) -> Result<(), Error> {
        let (vault, item) = match target {
            Some(target) => target,
            None => (self.home().ok_or(Error::NotFound)?, None),
        };
        self.require_role(&vault, Role::Write)?;
        let item = match item {
            Some(ABOUT) => return Err(Error::NotFound),
            Some(item) => {
                self.item(&vault, &item)?;
                item
            }
            None => vault_crypto::random()?,
        };
        let pending = Pending {
            vault,
            item,
            content,
        };
        let sealed = self
            .account_key
            .seal_pending(&self.user_id(), &pending.encode())?;
        self.store.put_pending(&sealed)?;
        self.take_pending()?;
        // Otherwise the website would get a passkey that is not stored.
        let is_stored = self.vaults.values().any(|vault| {
            let item = vault.item(&pending.item);
            item.is_some_and(|item| pending.is_in(item))
        });
        if is_stored {
            Ok(())
        } else {
            Err(Error::NotFound)
        }
    }

    /// The passkey for a request of a website. Members of a shared vault could
    /// add another one with the same id, so vaults that only the user has
    /// access to come first, starting with the home vault.
    pub fn passkey(&self, credential_id: &[u8], rp_id: &str) -> Option<Passkey> {
        let home = self.home();
        let mut vaults: Vec<_> = self.vaults.values().collect();
        vaults.sort_by_key(|vault| {
            let is_shared = vault.state.members().members.len() > 1;
            (Some(*vault.id()) != home, is_shared)
        });
        vaults
            .into_iter()
            .flat_map(passkeys)
            .find(|p| p.credential_id == credential_id && p.rp_id == rp_id)
    }

    /// Takes over new passkeys and logins from other processes.
    pub(crate) fn take_pending(&mut self) -> Result<(), Error> {
        let pending = self.read_pending()?;
        self.take(pending)
    }

    pub(crate) fn read_pending(&self) -> Result<Vec<(PathBuf, Pending)>, Error> {
        Ok(self.decrypt(self.store.pending()?))
    }

    /// Unreadable files stay where they are. They may be damaged, or belong to
    /// an account that was here before.
    pub(crate) fn decrypt(&self, files: Vec<(PathBuf, Vec<u8>)>) -> Vec<(PathBuf, Pending)> {
        let user_id = self.user_id();
        let mut pending: Vec<_> = files
            .into_iter()
            .filter_map(|(path, contents)| {
                let contents = self.account_key.open_pending(&user_id, &contents).ok()?;
                Some((path, Pending::decode(&contents)?))
            })
            .collect();
        pending.sort_by_key(|(_, pending)| pending.order());
        pending
    }

    pub(crate) fn take(&mut self, pending: Vec<(PathBuf, Pending)>) -> Result<(), Error> {
        for (path, pending) in pending {
            // One bad entry must not keep the user out. It is tried again with
            // the next sync.
            if self.accept(&pending).is_err() {
                continue;
            }
            if self.store.is_writable() {
                self.store.remove_pending(&path)?;
            }
        }
        Ok(())
    }

    /// Has no effect if it is already there, or a passkey that was removed
    /// since.
    fn accept(&mut self, pending: &Pending) -> Result<(), Error> {
        let known = self.vaults.values().any(|vault| match &pending.content {
            Content::Passkey(_) => vault.items().any(|(_, item, _)| pending.is_in(item)),
            Content::Login { .. } => vault
                .items()
                .any(|(id, item, _)| *id == pending.item && pending.is_in(item)),
        });
        if known {
            return Ok(());
        }
        // The user may have lost access to the vault in the meantime.
        let vault = if self.require_role(&pending.vault, Role::Write).is_ok() {
            pending.vault
        } else {
            self.home().ok_or(Error::NotFound)?
        };
        let mut item = self
            .vault(&vault)?
            .item(&pending.item)
            .cloned()
            .unwrap_or_else(Item::new);
        pending.write(&mut ItemWriter::new(&mut item, &mut self.clock))?;
        if self.store.is_writable() {
            // Brings the item back if it was deleted.
            self.put(&vault, pending.item, item, None)
        } else {
            let vault = self.vaults.get_mut(&vault).ok_or(Error::NotFound)?;
            vault.preview(pending.item, item);
            Ok(())
        }
    }

    /// Creates a passkey for a website. It has to be saved with
    /// [`Self::add_passkey`] before the website learns about it.
    pub fn new_passkey(rp_id: &str, user_name: &str, user_handle: &[u8]) -> Result<Passkey, Error> {
        Ok(Passkey::create(rp_id, user_name, user_handle, now())?)
    }
}
