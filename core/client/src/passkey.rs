//! Passkeys, and the way they get from an AutoFill extension into the account.
//!
//! An extension runs next to the app and only reads the account. It leaves a
//! new passkey in an encrypted file, which the app takes over when it is
//! unlocked and with each sync.

use std::collections::BTreeMap;
use std::path::PathBuf;

use vault_model::{Item, Passkey};
use vault_state::cbor::{Value, record};
use vault_state::{Hash, Id, Role};
use zeroize::Zeroizing;

use crate::Error;
use crate::client::{Client, ItemWriter, now};
use crate::vault::ABOUT;

/// A passkey with the item it belongs to.
pub(crate) struct Pending {
    vault: Hash,
    item: Id,
    passkey: Passkey,
}

impl Pending {
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let value = record([
            Value::Uint(1),
            Value::Bytes(self.vault.to_vec()),
            Value::Bytes(self.item.to_vec()),
            Value::Text(self.passkey.field_name()),
            self.passkey.to_value(),
        ]);
        Zeroizing::new(value.encode())
    }

    fn decode(input: &[u8]) -> Option<Pending> {
        let [version, vault, item, name, value] = Value::decode(input).ok()?.fields().ok()?;
        let (Value::Uint(1), Value::Text(name)) = (version, name) else {
            return None;
        };
        Some(Pending {
            vault: vault.fixed().ok()?,
            item: item.fixed().ok()?,
            passkey: Passkey::from_field(&name, &value)?,
        })
    }

    /// Follows a vault that was replaced.
    pub(crate) fn follow(&mut self, replaced: &BTreeMap<Hash, Hash>) {
        if let Some(new) = replaced.get(&self.vault) {
            self.vault = *new;
        }
    }

    fn write(&self, item: &mut ItemWriter) -> Result<(), Error> {
        let passkey = &self.passkey;
        if item.item().get("type").is_none() {
            item.set_text("type", "login")?;
            item.set_text("title", &passkey.rp_id)?;
            if !passkey.user_name.is_empty() {
                item.set_text("username", &passkey.user_name)?;
            }
            let url = record([Value::Text(passkey.rp_id.clone()), Value::Uint(0)]);
            let id: String = self.item.iter().map(|b| format!("{b:02x}")).collect();
            item.set(&format!("url.{id}"), url)?;
        }
        item.set(&passkey.field_name(), passkey.to_value())
    }
}

impl Client {
    /// Passkeys of all items that are not deleted.
    pub fn passkeys(&self) -> impl Iterator<Item = Passkey> {
        self.vaults
            .values()
            .flat_map(|vault| vault.items())
            .filter(|(_, _, deleted_at)| deleted_at.is_none())
            .flat_map(|(_, item, _)| item.fields())
            .filter_map(|(name, value)| Passkey::from_field(name, value))
    }

    /// Saves a new passkey in an existing item, or in a new one in the home
    /// vault. Also works for a client that can only read.
    pub fn add_passkey(
        &mut self,
        passkey: Passkey,
        target: Option<(Hash, Id)>,
    ) -> Result<(), Error> {
        let (vault, item) = match target {
            Some((vault, item)) => {
                if item == ABOUT {
                    return Err(Error::NotFound);
                }
                self.require_role(&vault, Role::Write)?;
                self.item(&vault, &item)?;
                (vault, item)
            }
            None => (self.home().ok_or(Error::NotFound)?, vault_crypto::random()?),
        };
        let pending = Pending {
            vault,
            item,
            passkey,
        };
        let sealed = self
            .account_key
            .seal_pending(&self.user_id(), &pending.encode())?;
        self.store.put_pending(&sealed)?;
        self.take_pending()?;
        // Otherwise the website would get a passkey that is not stored.
        self.passkey(&pending.passkey.credential_id)
            .map(|_| ())
            .ok_or(Error::NotFound)
    }

    pub fn passkey(&self, credential_id: &[u8]) -> Option<Passkey> {
        self.passkeys().find(|p| p.credential_id == credential_id)
    }

    /// Takes over new passkeys from other processes.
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
        files
            .into_iter()
            .filter_map(|(path, contents)| {
                let contents = self.account_key.open_pending(&user_id, &contents).ok()?;
                Some((path, Pending::decode(&contents)?))
            })
            .collect()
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

    /// Has no effect if the passkey is already there or was removed since.
    fn accept(&mut self, pending: &Pending) -> Result<(), Error> {
        let known = self.vaults.values().any(|vault| {
            vault.items().any(|(_, item, _)| {
                let name = pending.passkey.field_name();
                item.get(&name).is_some() || item.history(&name).next().is_some()
            })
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
