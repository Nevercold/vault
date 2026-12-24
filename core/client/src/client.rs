use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use vault_crypto::{AccountKey, Identity, QuickKey, SecretKey, WrapKind};
use vault_model::{ClockSource, Item};
use vault_protocol::Call;
use vault_state::cbor::Value;
use vault_state::{AccountChain, Hash, Id, MemberList, Role};
use zeroize::Zeroizing;

use crate::key_server::KeyTicket;
use crate::organizations::{Org, is_record};
use crate::store::{Profile, State, Store};
use crate::transport::{Http, Transport, call};
use crate::vault::{ABOUT, Keys, LocalVault};
use crate::{Error, account};

/// An unlocked account on this device.
///
/// Edits are stored locally right away and reach the server with the next
/// [`Client::sync`].
pub struct Client {
    pub(crate) store: Store,
    pub(crate) transport: Arc<dyn Transport>,
    pub(crate) profile: Profile,
    pub(crate) account_key: AccountKey,
    pub(crate) identity: Identity,
    pub(crate) chain: AccountChain,
    pub(crate) state: State,
    pub(crate) vaults: BTreeMap<Hash, LocalVault>,
    pub(crate) organizations: BTreeMap<Hash, Org>,
    /// What the server has for vaults that could not be synced or opened.
    pub(crate) unsynced: BTreeMap<Hash, Hash>,
    pub(crate) clock: ClockSource,
    pub(crate) key_ticket: Option<KeyTicket>,
}

#[derive(Debug, Clone)]
pub struct VaultInfo {
    pub id: Hash,
    pub name: String,
    pub role: Role,
    /// Private vault with the user's contacts. It cannot be shared.
    pub home: bool,
    pub organization: Option<Hash>,
    /// Holds the keys of the organization. Its members are the owners.
    pub owners_vault: bool,
    pub members: MemberList,
    /// False if the server no longer offers the vault. Its contents are kept.
    pub available: bool,
    pub has_changes: bool,
}

/// Writes fields of an item.
pub struct ItemWriter<'a> {
    item: &'a mut Item,
    clock: &'a mut ClockSource,
}

impl<'a> ItemWriter<'a> {
    pub(crate) fn new(item: &'a mut Item, clock: &'a mut ClockSource) -> Self {
        ItemWriter { item, clock }
    }

    pub fn item(&self) -> &Item {
        self.item
    }

    /// Writing a value that is already there has no effect.
    pub fn set(&mut self, name: &str, value: Value) -> Result<(), Error> {
        if self.item.get(name) != Some(&value) {
            self.item.repair_clocks(name, self.clock, now())?;
            self.item.set(name, value, self.clock.tick(now())?)?;
        }
        Ok(())
    }

    pub fn set_text(&mut self, name: &str, value: &str) -> Result<(), Error> {
        self.set(name, Value::Text(value.to_owned()))
    }

    pub fn remove(&mut self, name: &str) -> Result<(), Error> {
        self.item.repair_clocks(name, self.clock, now())?;
        Ok(self.item.remove(name, self.clock.tick(now())?)?)
    }
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

impl Client {
    /// Opens the account on this device without contacting the server.
    pub fn unlock(directory: &Path, password: &str) -> Result<Client, Error> {
        Self::open(Store::open(directory)?, |p| p.unwrap(password))
    }

    /// Like [`Client::unlock`], with a key from [`Client::create_quick_key`].
    pub fn unlock_quick(directory: &Path, key: &QuickKey) -> Result<Client, Error> {
        Self::open(Store::open(directory)?, |p| p.unwrap_quick(key))
    }

    /// Opens the account even if another process is using it. The client can
    /// only be used for reading.
    pub fn read(directory: &Path, password: &str) -> Result<Client, Error> {
        Self::open_for_reading(directory, |p| p.unwrap(password))
    }

    /// Like [`Client::read`], with a key from [`Client::create_quick_key`].
    pub fn read_quick(directory: &Path, key: &QuickKey) -> Result<Client, Error> {
        Self::open_for_reading(directory, |p| p.unwrap_quick(key))
    }

    fn open_for_reading(
        directory: &Path,
        unwrap: impl Fn(&Profile) -> Result<AccountKey, Error>,
    ) -> Result<Client, Error> {
        let open = || Self::open(Store::open_for_reading(directory), &unwrap);
        match open() {
            // The other process may just have replaced a file.
            Err(Error::Storage(_) | Error::DamagedStorage) => open(),
            result => result,
        }
    }

    fn open(
        store: Store,
        unwrap: impl FnOnce(&Profile) -> Result<AccountKey, Error>,
    ) -> Result<Client, Error> {
        // Before the state: another process may be moving them there.
        let pending = store.pending()?;
        let profile = store.load()?;
        let transport = Arc::new(Http::new(&profile.server)?);
        let user_id = profile.user_id.0;
        let account_key = unwrap(&profile)?;
        let state = account_key
            .open_local(&user_id, &profile.state.0)
            .map_err(|_| Error::DamagedStorage)?;
        let state: State = serde_json::from_slice(&state).map_err(|_| Error::DamagedStorage)?;
        let (identity, chain) = account::open(&state.account, &account_key)?;

        let mut client = Client {
            clock: ClockSource::new(profile.device_id.0),
            vaults: BTreeMap::new(),
            organizations: BTreeMap::new(),
            unsynced: BTreeMap::new(),
            key_ticket: None,
            store,
            transport,
            profile,
            account_key,
            identity,
            chain,
            state,
        };
        for (id, data) in &client.state.organizations {
            client.organizations.insert(id.0, Org::load(&id.0, data)?);
        }
        for (id, data) in &client.state.vaults {
            let mut vault = LocalVault::load(&client.store, &id.0, data)?;
            vault.organization = client.organization_of(vault.state.genesis());
            client.vaults.insert(id.0, vault);
        }
        client.observe_items();
        client.take(client.decrypt(pending))?;
        Ok(client)
    }

    /// Whether there is an account in this directory. Works while another
    /// client uses it.
    pub fn exists(directory: &Path) -> Result<bool, Error> {
        Ok(Store::profile_path(directory).try_exists()?)
    }

    pub fn email(&self) -> &str {
        &self.profile.email
    }

    pub fn server(&self) -> &str {
        &self.profile.server
    }

    /// Fingerprint that contacts compare.
    pub fn fingerprint(&self) -> Hash {
        self.identity.fingerprint()
    }

    pub fn secret_key(&self) -> SecretKey {
        SecretKey::from_bytes(self.profile.secret_key.0)
    }

    /// Creates a key that unlocks the account on this device without the
    /// password. It replaces the previous one, and stops working when the keys
    /// of the account change.
    pub fn create_quick_key(&mut self) -> Result<QuickKey, Error> {
        let key = QuickKey::generate()?;
        let wrap = self
            .account_key
            .wrap(&key.kek()?, &self.user_id(), WrapKind::Quick)?;
        self.profile.quick_wrap = Some(wrap.into());
        self.save()?;
        Ok(key)
    }

    pub fn delete_quick_key(&mut self) -> Result<(), Error> {
        self.profile.quick_wrap = None;
        self.save()
    }

    /// Removes the account from this device. Changes that were not synced are
    /// lost. The client must not be used afterwards.
    pub fn clear(&mut self) -> Result<(), Error> {
        self.vaults.clear();
        self.profile.local_wrap = Default::default();
        self.store.clear()
    }

    /// Like `clear`, for an account that can't be unlocked anymore.
    pub fn remove(directory: &Path) -> Result<(), Error> {
        Store::open(directory)?.clear()
    }

    pub(crate) fn user_id(&self) -> Id {
        self.profile.user_id.0
    }

    pub(crate) fn keys(&self) -> Keys<'_> {
        Keys {
            account_key: &self.account_key,
            identity: &self.identity,
            user_id: &self.profile.user_id.0,
        }
    }

    pub(crate) fn call<C: Call>(&self, request: &C) -> Result<C::Response, Error> {
        call(&*self.transport, self.state.token.as_ref(), request)
    }

    pub(crate) fn observe_items(&mut self) {
        for vault in self.vaults.values() {
            for (_, item, _) in vault.items() {
                item.observe(&mut self.clock, now());
            }
        }
    }

    /// Has no effect until the `account_key` is protected by a password.
    pub(crate) fn save(&mut self) -> Result<(), Error> {
        if self.profile.local_wrap.0.is_empty() {
            return Ok(());
        }
        self.state.vaults = self
            .vaults
            .iter()
            .map(|(id, vault)| ((*id).into(), vault.data()))
            .collect();
        self.state.organizations = self
            .organizations
            .iter()
            .map(|(id, org)| ((*id).into(), org.data.clone()))
            .collect();
        let state =
            Zeroizing::new(serde_json::to_vec(&self.state).map_err(|_| Error::DamagedStorage)?);
        self.profile.state = self.account_key.seal_local(&self.user_id(), &state)?.into();
        self.store.save(&self.profile)
    }

    // Vaults

    pub(crate) fn vault(&self, id: &Hash) -> Result<&LocalVault, Error> {
        self.vaults.get(id).ok_or(Error::NotFound)
    }

    pub(crate) fn require_role(&self, id: &Hash, role: Role) -> Result<(), Error> {
        if self.vault(id)?.role(&self.fingerprint()) >= Some(role) {
            Ok(())
        } else {
            Err(Error::NotPermitted)
        }
    }

    pub(crate) fn is_home(&self, vault: &LocalVault) -> bool {
        vault.owner() == Some(&self.fingerprint())
            && vault.state.members().members.len() == 1
            && vault
                .item(&ABOUT)
                .is_some_and(|item| item.get("home").is_some())
    }

    /// The vault with the user's contacts. If there are several, all devices
    /// pick the same one.
    pub fn home(&self) -> Option<Hash> {
        let mut vaults = self.vaults.values();
        vaults.find(|v| self.is_home(v)).map(|v| *v.id())
    }

    pub fn vaults(&self) -> Vec<VaultInfo> {
        let own = self.fingerprint();
        self.vaults
            .iter()
            .map(|(id, vault)| VaultInfo {
                id: *id,
                name: vault
                    .item(&ABOUT)
                    .and_then(|item| item.text("title"))
                    .unwrap_or_default()
                    .to_owned(),
                role: vault.role(&own).unwrap_or(Role::Read),
                home: self.is_home(vault),
                organization: vault.state.genesis().organization,
                owners_vault: vault
                    .organization
                    .as_ref()
                    .is_some_and(|o| o.current().owners_vault == *id),
                members: vault.state.members().clone(),
                available: vault.available,
                has_changes: vault.has_changes(),
            })
            .collect()
    }

    pub fn create_vault(&mut self, name: &str) -> Result<Hash, Error> {
        let (vault, request) =
            LocalVault::create(&self.keys(), LocalVault::genesis(&self.keys(), None)?, None)?;
        let id = *vault.id();
        self.call(&request)?;
        self.vaults.insert(id, vault);
        self.describe_vault(&id, name, false)?;
        Ok(id)
    }

    pub fn rename_vault(&mut self, id: &Hash, name: &str) -> Result<(), Error> {
        let home = self.is_home(self.vault(id)?);
        self.describe_vault(id, name, home)
    }

    pub(crate) fn describe_vault(
        &mut self,
        id: &Hash,
        name: &str,
        home: bool,
    ) -> Result<(), Error> {
        self.write(id, ABOUT, |about| {
            about.set_text("type", "vault")?;
            about.set_text("title", name)?;
            if home {
                about.set_text("home", "")?;
            }
            Ok(())
        })
    }

    // Items

    /// Items of a vault, without deleted ones and without the client's own
    /// records.
    pub fn items(&self, vault: &Hash) -> Result<impl Iterator<Item = (&Id, &Item)>, Error> {
        Ok(self
            .vault(vault)?
            .items()
            .filter(|(_, item, deleted_at)| deleted_at.is_none() && !is_record(item))
            .map(|(id, item, _)| (id, item)))
    }

    /// Items that can still be restored, with the time of their deletion.
    pub fn deleted_items(
        &self,
        vault: &Hash,
    ) -> Result<impl Iterator<Item = (&Id, &Item, u64)>, Error> {
        Ok(self
            .vault(vault)?
            .items()
            .filter_map(|(id, item, deleted_at)| Some((id, item, deleted_at?))))
    }

    pub fn item(&self, vault: &Hash, id: &Id) -> Result<&Item, Error> {
        self.vault(vault)?.item(id).ok_or(Error::NotFound)
    }

    pub fn create_item(
        &mut self,
        vault: &Hash,
        edit: impl FnOnce(&mut ItemWriter) -> Result<(), Error>,
    ) -> Result<Id, Error> {
        let id = vault_crypto::random()?;
        self.write(vault, id, edit)?;
        Ok(id)
    }

    pub fn edit_item(
        &mut self,
        vault: &Hash,
        id: &Id,
        edit: impl FnOnce(&mut ItemWriter) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.item(vault, id)?;
        self.write(vault, *id, edit)
    }

    pub(crate) fn write(
        &mut self,
        vault: &Hash,
        id: Id,
        edit: impl FnOnce(&mut ItemWriter) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.require_role(vault, Role::Write)?;
        let old = self.vault(vault)?.item(&id).cloned();
        let mut item = old.clone().unwrap_or_default();
        edit(&mut ItemWriter::new(&mut item, &mut self.clock))?;
        if old.as_ref() == Some(&item) {
            return Ok(());
        }
        self.put(vault, id, item, None)
    }

    pub(crate) fn put(
        &mut self,
        vault: &Hash,
        id: Id,
        item: Item,
        deleted_at: Option<u64>,
    ) -> Result<(), Error> {
        let vault = self.vaults.get_mut(vault).ok_or(Error::NotFound)?;
        vault.put(&self.store, id, item, deleted_at)?;
        self.save()
    }

    /// Deleted items can be restored for 30 days.
    pub fn delete_item(&mut self, vault: &Hash, id: &Id) -> Result<(), Error> {
        self.require_role(vault, Role::Write)?;
        if *id == ABOUT {
            return Err(Error::NotPermitted);
        }
        let item = self.item(vault, id)?.clone();
        self.put(vault, *id, item, Some(now()))
    }

    pub fn restore_item(&mut self, vault: &Hash, id: &Id) -> Result<(), Error> {
        self.require_role(vault, Role::Write)?;
        let item = self.item(vault, id)?.clone();
        self.put(vault, *id, item, None)
    }
}
