use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use vault_crypto::{
    AccountKey, Identity, ItemRef, KeyBundle, OrgKeys, OrgRecovery, SealedItem, Share, VaultKey,
};
use vault_model::{Entry, Item, ItemList, Resolution, resolve};
use vault_protocol as api;
use vault_state::cbor::Value;
use vault_state::{
    Genesis, Hash, Id, Kind, Manifest, Member, MemberList, OrgRole, Organization, Outcome, Role,
    Signed, Vault, hash,
};

use crate::Error;
use crate::attachments::attachments;
use crate::store::{Store, VaultData};

/// The item that describes the vault itself.
pub(crate) const ABOUT: Id = [0; 16];
/// How long deleted items can be restored, in milliseconds.
const RETENTION: u64 = 30 * 24 * 60 * 60 * 1000;

/// A vault with its decrypted items.
#[derive(Clone)]
pub(crate) struct LocalVault {
    pub state: Vault,
    genesis: api::Bytes,
    lists: Vec<api::Bytes>,
    manifest: api::Bytes,
    item_list: api::Bytes,
    keys: BTreeMap<u64, VaultKey>,
    /// Contents of `item_list`.
    published: ItemList,
    /// `published` with local changes.
    working: ItemList,
    items: BTreeMap<Id, Item>,
    /// Blocks of the attachments by the blob of their item, for all readable
    /// items of both lists.
    files: BTreeMap<Hash, Vec<Hash>>,
    pub available: bool,
    /// Newest known state of the organization the vault belongs to.
    pub organization: Option<Arc<Organization>>,
}

/// A signed change that becomes local state once the server has accepted it.
pub(crate) struct Prepared {
    signed: Signed,
    lists: Vec<Signed>,
    list: ItemList,
    sealed_list: Vec<u8>,
    key: (u64, VaultKey),
    /// Payloads of headers that are new to this device.
    headers: Vec<Vec<u8>>,
    /// All blobs that the new list needs.
    needed: BTreeSet<Hash>,
    released: Vec<api::Hash>,
    /// Blobs that the server may not have yet.
    blobs: Vec<Hash>,
    recovery: Option<api::Bytes>,
}

/// Another history of the vault that is merged into ours.
struct Other {
    head: Hash,
    seq: u64,
    headers: Vec<Vec<u8>>,
    lists: Vec<Signed>,
}

/// What a new manifest should change besides the items.
#[derive(Default)]
pub(crate) struct Change {
    pub members: Option<Vec<Member>>,
    pub new_key: bool,
    /// Signs the new list if the user does not manage the vault yet.
    pub root: Option<OrgKeys>,
}

pub(crate) fn decode_all(items: &[api::Bytes]) -> Result<Vec<Signed>, Error> {
    items.iter().map(|s| Ok(Signed::decode(&s.0)?)).collect()
}

fn payloads(headers: &[api::Bytes]) -> Vec<Vec<u8>> {
    headers.iter().map(|h| h.0.clone()).collect()
}

fn decode_list(signed: &Signed) -> Result<MemberList, Error> {
    Ok(MemberList::decode(signed.verify(Kind::MemberList)?.0)?)
}

fn position(vault_id: Hash, item_id: Id, entry: &Entry) -> ItemRef {
    ItemRef {
        vault_id,
        item_id,
        revision: entry.revision,
    }
}

fn open_item(
    store: &Store,
    key: &VaultKey,
    vault_id: Hash,
    item_id: Id,
    entry: &Entry,
) -> Result<Item, Error> {
    let blob = SealedItem::decode(&store.blob(&entry.blob)?)?;
    Ok(Item::open(&blob, key, &position(vault_id, item_id, entry))?)
}

fn next_revision(revision: u64) -> Result<u64, Error> {
    revision
        .checked_add(1)
        .ok_or(vault_model::Error::InvalidList.into())
}

/// Hashes of all blocks of an item's attachments.
fn blocks(item: &Item) -> Vec<Hash> {
    attachments(item).flat_map(|file| file.blocks).collect()
}

/// Stores a new revision of an item.
pub(crate) fn seal_item(
    store: &Store,
    key: &VaultKey,
    vault_id: Hash,
    item_id: Id,
    item: &Item,
    revision: u64,
    deleted_at: Option<u64>,
) -> Result<Entry, Error> {
    let mut entry = Entry {
        revision,
        blob: [0; 32],
        deleted_at,
    };
    let sealed = item.seal(key, &position(vault_id, item_id, &entry))?;
    entry.blob = store.put_blob(&sealed.encode())?;
    Ok(entry)
}

/// A `vault_key` wrapped for the user's own devices.
pub(crate) fn own_grant(
    account_key: &AccountKey,
    user_id: &Id,
    vault_id: &Hash,
    epoch: u64,
    key: &VaultKey,
) -> Result<api::Grant, Error> {
    Ok(api::Grant {
        user_id: (*user_id).into(),
        key_epoch: epoch,
        kind: api::GrantKind::Own,
        data: key.wrap(account_key, vault_id, epoch)?.into(),
    })
}

/// A `vault_key` for another member.
pub(crate) fn share_grant(
    identity: &Identity,
    member: &Member,
    bundle: &KeyBundle,
    vault_id: &Hash,
    epoch: u64,
    key: &VaultKey,
) -> Result<api::Grant, Error> {
    let share = Share::create(identity, bundle, vault_id, epoch, member.role, key)?;
    Ok(api::Grant {
        user_id: member.user_id.into(),
        key_epoch: epoch,
        kind: api::GrantKind::Share,
        data: share.encode().into(),
    })
}

/// Finds the `vault_key` of an epoch among the grants for this user.
fn key_from_grants(
    grants: &[api::Grant],
    epoch: u64,
    account_key: &AccountKey,
    identity: &Identity,
    user_id: &Id,
    list: &MemberList,
) -> Result<VaultKey, Error> {
    let grant = grants
        .iter()
        .find(|g| g.key_epoch == epoch && g.user_id.0 == *user_id)
        .ok_or(Error::NotFound)?;
    match grant.kind {
        api::GrantKind::Own => Ok(VaultKey::unwrap(
            &grant.data.0,
            account_key,
            &list.vault_id,
            epoch,
        )?),
        api::GrantKind::Share => {
            let share = Share::open(&Signed::decode(&grant.data.0)?, identity, user_id, list)?;
            if share.key_epoch != epoch {
                return Err(Error::Response);
            }
            Ok(share.vault_key)
        }
    }
}

/// Keys of the user, needed to open grants.
pub(crate) struct Keys<'a> {
    pub account_key: &'a AccountKey,
    pub identity: &'a Identity,
    pub user_id: &'a Id,
}

impl LocalVault {
    /// First record of a new vault, optionally in an organization.
    pub fn genesis(keys: &Keys, organization: Option<Hash>) -> Result<Genesis, Error> {
        Ok(Genesis {
            random: vault_crypto::random()?,
            owner: keys.identity.fingerprint(),
            organization,
        })
    }

    /// Creates an empty vault and the request that publishes it.
    pub fn create(
        keys: &Keys,
        genesis: Genesis,
        organization: Option<Arc<Organization>>,
    ) -> Result<(LocalVault, api::CreateVault), Error> {
        let (vault, grant) = Self::create_with(keys, genesis, organization, &[], |_, _| {
            Ok(ItemList::default())
        })?;
        let request = vault.create_request(keys.identity, vec![grant])?;
        Ok((vault, request))
    }

    /// Creates a vault with members and items. `fill` gets its id and key.
    /// Returns the user's own grant.
    pub fn create_with(
        keys: &Keys,
        genesis: Genesis,
        organization: Option<Arc<Organization>>,
        others: &[Member],
        fill: impl FnOnce(&Hash, &VaultKey) -> Result<ItemList, Error>,
    ) -> Result<(LocalVault, api::Grant), Error> {
        let owner = genesis.owner;
        let vault_id = genesis.vault_id();
        let genesis = keys.identity.sign(Kind::VaultGenesis, genesis.encode());
        let mut members = MemberList {
            vault_id,
            number: 1,
            previous: None,
            members: others.to_vec(),
            organization: newest(organization.as_deref()),
        };
        members.members.push(Member {
            user_id: *keys.user_id,
            fingerprint: owner,
            role: if organization.is_some() {
                Role::Manage
            } else {
                Role::Owner
            },
        });
        members.members.sort_by_key(|m| m.user_id);
        let key = VaultKey::generate()?;
        let items = fill(&vault_id, &key)?;
        let (item_list, items_root) = items.seal(&key, &vault_id, 1)?;
        let manifest = Manifest {
            vault_id,
            seq: 1,
            key_epoch: 1,
            parents: Vec::new(),
            items_root,
            list_number: 1,
            list_hash: members.hash(),
        };
        let list = keys.identity.sign(Kind::MemberList, members.encode());
        let manifest = keys.identity.sign(Kind::Manifest, manifest.encode());
        let state = Vault::open(
            &vault_id,
            &genesis,
            std::slice::from_ref(&list),
            &manifest,
            &[],
            organization.as_deref(),
        )?;
        let grant = own_grant(keys.account_key, keys.user_id, &vault_id, 1, &key)?;
        let vault = LocalVault {
            state,
            genesis: genesis.encode().into(),
            lists: vec![list.encode().into()],
            manifest: manifest.encode().into(),
            item_list: item_list.into(),
            keys: BTreeMap::from([(1, key)]),
            published: items.clone(),
            working: items,
            items: BTreeMap::new(),
            files: BTreeMap::new(),
            available: true,
            organization,
        };
        Ok((vault, grant))
    }

    /// Publishes the vault on a server that does not know it.
    pub fn create_request(
        &self,
        identity: &Identity,
        grants: Vec<api::Grant>,
    ) -> Result<api::CreateVault, Error> {
        Ok(api::CreateVault {
            vault_id: (*self.id()).into(),
            genesis: self.genesis.clone(),
            push: self.full_push(identity, grants)?,
        })
    }

    /// Verifies a vault this device has not seen before. The caller decides
    /// whether the owner is trusted. `fetch` gets the hashes of blobs to load.
    pub fn open(
        store: &Store,
        keys: &Keys,
        vault_id: &Hash,
        remote: &api::VaultState,
        organization: Option<Arc<Organization>>,
        fetch: impl FnOnce(&[Hash]) -> Result<(), Error>,
    ) -> Result<LocalVault, Error> {
        let own = keys.identity.fingerprint();
        let current = organization.clone();
        let is_manager = move |list: &MemberList| {
            list.role_of(&own) == Some(Role::Manage)
                && current.is_some_and(|o| o.current().role_of(&own) >= Some(OrgRole::Admin))
        };
        let find_key = |epoch: u64, members: &MemberList| {
            key_from_grants(
                &remote.grants,
                epoch,
                keys.account_key,
                keys.identity,
                keys.user_id,
                members,
            )
        };
        Self::open_with(
            store,
            vault_id,
            remote,
            organization,
            is_manager,
            find_key,
            fetch,
        )
    }

    /// Like [`Self::open`], with a function that returns the key of an epoch.
    pub fn open_with(
        store: &Store,
        vault_id: &Hash,
        remote: &api::VaultState,
        organization: Option<Arc<Organization>>,
        may_confirm: impl FnOnce(&MemberList) -> bool,
        find_key: impl FnOnce(u64, &MemberList) -> Result<VaultKey, Error>,
        fetch: impl FnOnce(&[Hash]) -> Result<(), Error>,
    ) -> Result<LocalVault, Error> {
        let state = verify_new(vault_id, remote, organization.as_deref(), may_confirm)?;
        let manifest = state.manifest().ok_or(Error::Response)?;
        let (epoch, seq, root) = (manifest.key_epoch, manifest.seq, manifest.items_root);
        let key = find_key(epoch, state.members())?;
        let list = ItemList::open(&remote.item_list.0, &root, &key, vault_id, seq)?;
        fetch(&missing_blobs(store, &list))?;
        let mut vault = LocalVault {
            state,
            genesis: remote.genesis.clone(),
            lists: remote.lists.clone(),
            manifest: remote.manifest.clone(),
            item_list: remote.item_list.clone(),
            keys: BTreeMap::from([(epoch, key)]),
            working: list.clone(),
            published: list,
            items: BTreeMap::new(),
            files: BTreeMap::new(),
            available: true,
            organization,
        };
        vault.read_items(store);
        Ok(vault)
    }

    pub fn load(store: &Store, vault_id: &Hash, data: &VaultData) -> Result<LocalVault, Error> {
        let genesis = Genesis::verify(&Signed::decode(&data.genesis.0)?, vault_id)?;
        let lists = decode_all(&data.lists)?;
        let manifest = Signed::decode(&data.manifest.0)?;
        let head = hash(Kind::Manifest, manifest.verify(Kind::Manifest)?.0);
        let state = Vault::reload(genesis, &lists, head, &payloads(&data.headers))?;
        let manifest = state.manifest().ok_or(Error::DamagedStorage)?;
        let keys: BTreeMap<u64, VaultKey> = data
            .keys
            .iter()
            .map(|(epoch, key)| (*epoch, VaultKey::from_bytes(key.0)))
            .collect();
        let key = keys.get(&manifest.key_epoch).ok_or(Error::DamagedStorage)?;
        let published = ItemList::open(
            &data.item_list.0,
            &manifest.items_root,
            key,
            vault_id,
            manifest.seq,
        )?;
        let mut vault = LocalVault {
            genesis: data.genesis.clone(),
            lists: data.lists.clone(),
            manifest: data.manifest.clone(),
            item_list: data.item_list.clone(),
            published,
            working: ItemList::decode(&data.working.0)?,
            items: BTreeMap::new(),
            files: BTreeMap::new(),
            available: data.available,
            organization: None,
            state,
            keys,
        };
        vault.read_items(store);
        Ok(vault)
    }

    pub fn data(&self) -> VaultData {
        VaultData {
            genesis: self.genesis.clone(),
            lists: self.lists.clone(),
            manifest: self.manifest.clone(),
            headers: self
                .state
                .headers()
                .map(|(_, h)| h.encode().into())
                .collect(),
            item_list: self.item_list.clone(),
            keys: self
                .keys
                .iter()
                .map(|(epoch, key)| (*epoch, (*key.expose()).into()))
                .collect(),
            working: self.working.encode().into(),
            available: self.available,
        }
    }

    /// Decrypts all items. Unreadable ones keep their entry, but are not
    /// shown.
    pub fn read_items(&mut self, store: &Store) {
        let Ok((_, key)) = self.key() else { return };
        let vault_id = *self.id();
        let read = |id: &Id, entry: &Entry| open_item(store, key, vault_id, *id, entry).ok();
        let (mut items, mut files) = (BTreeMap::new(), BTreeMap::new());
        for (id, entry) in &self.working.entries {
            if let Some(item) = read(id, entry) {
                files.insert(entry.blob, blocks(&item));
                items.insert(*id, item);
            }
        }
        for (id, entry) in &self.published.entries {
            if !files.contains_key(&entry.blob)
                && let Some(item) = read(id, entry)
            {
                files.insert(entry.blob, blocks(&item));
            }
        }
        self.items = items;
        self.files = files;
    }

    /// Hashes of all blobs that a list needs, including attachments.
    fn needed(&self, list: &ItemList) -> BTreeSet<Hash> {
        let blobs = list.entries.values().map(|e| e.blob);
        blobs
            .flat_map(|blob| {
                let files = self.files.get(&blob).into_iter().flatten().copied();
                std::iter::once(blob).chain(files)
            })
            .collect()
    }

    pub fn id(&self) -> &Hash {
        &self.state.members().vault_id
    }

    /// `None` for vaults of an organization.
    pub fn owner(&self) -> Option<&Hash> {
        let genesis = self.state.genesis();
        genesis.organization.is_none().then_some(&genesis.owner)
    }

    /// Who signed the newest member list.
    pub fn list_signer(&self) -> Result<Hash, Error> {
        let list = self.lists.last().ok_or(Error::DamagedStorage)?;
        Ok(Signed::decode(&list.0)?.verify(Kind::MemberList)?.1)
    }

    /// The organization when the newest list was signed. People who have left
    /// since then may have made the last changes. Managers take those over and
    /// then sign a new list, so that this does not work any longer.
    fn earlier_organization(&self, own: &Hash) -> Option<Organization> {
        let organization = self.organization.as_ref()?;
        let (number, _) = self.state.members().organization?;
        let manages = self.role(own) == Some(Role::Manage)
            && organization.current().role_of(own) >= Some(OrgRole::Admin);
        organization.until(number).filter(|_| manages)
    }

    /// The current key for the recovery key of the organization.
    fn recovery(
        &self,
        identity: &Identity,
        (epoch, key): (u64, &VaultKey),
    ) -> Result<Option<api::Bytes>, Error> {
        let Some(organization) = &self.organization else {
            return Ok(None);
        };
        let state = organization.current();
        let recovery = OrgRecovery {
            org_id: state.org_id,
            vault_id: *self.id(),
            key_epoch: epoch,
        };
        let signed = recovery.seal(identity, &state.recovery_key, key)?;
        Ok(Some(signed.encode().into()))
    }

    fn head(&self) -> Result<&Manifest, Error> {
        self.state.manifest().ok_or(Error::DamagedStorage)
    }

    /// The current `vault_key` with its epoch.
    pub fn key(&self) -> Result<(u64, &VaultKey), Error> {
        let epoch = self.head()?.key_epoch;
        let key = self.keys.get(&epoch).ok_or(Error::DamagedStorage)?;
        Ok((epoch, key))
    }

    pub fn role(&self, fingerprint: &Hash) -> Option<Role> {
        self.state.members().role_of(fingerprint)
    }

    pub fn item(&self, id: &Id) -> Option<&Item> {
        self.items.get(id)
    }

    /// Items with the time of their deletion.
    pub fn items(&self) -> impl Iterator<Item = (&Id, &Item, Option<u64>)> {
        self.items.iter().filter_map(|(id, item)| {
            let entry = self.working.entries.get(id)?;
            Some((id, item, entry.deleted_at))
        })
    }

    pub fn has_changes(&self) -> bool {
        self.working != self.published
    }

    pub fn has_attachments(&self) -> bool {
        self.files.values().any(|blocks| !blocks.is_empty())
    }

    /// Hashes of all blobs that are needed locally.
    pub fn blobs(&self) -> BTreeSet<Hash> {
        let mut blobs = self.needed(&self.published);
        blobs.extend(self.needed(&self.working));
        blobs
    }

    /// Stores an item. Changes stay local until the next sync.
    pub fn put(
        &mut self,
        store: &Store,
        id: Id,
        item: Item,
        deleted_at: Option<u64>,
    ) -> Result<(), Error> {
        let revision = next_revision(self.working.entries.get(&id).map_or(0, |e| e.revision))?;
        let (_, key) = self.key()?;
        let entry = seal_item(store, key, *self.id(), id, &item, revision, deleted_at)?;
        self.working.entries.insert(id, entry);
        self.files.insert(entry.blob, blocks(&item));
        self.items.insert(id, item);
        Ok(())
    }

    /// Shows an item without storing it, for clients that only read.
    pub fn preview(&mut self, id: Id, item: Item) {
        let entry = self.working.entries.entry(id).or_insert(Entry {
            revision: 1,
            blob: [0; 32],
            deleted_at: None,
        });
        entry.deleted_at = None;
        self.items.insert(id, item);
    }

    /// Takes over a newer state from the server. Local changes are kept.
    pub fn receive(
        &mut self,
        store: &Store,
        keys: &Keys,
        remote: &api::VaultState,
        fetch: impl FnOnce(&[Hash]) -> Result<(), Error>,
    ) -> Result<Received, Error> {
        let signed = Signed::decode(&remote.manifest.0)?;
        let headers = payloads(&remote.headers);
        let lists = decode_all(&remote.lists)?;
        let mut state = self.state.clone();
        let mut accept = |organization: Option<&Organization>| {
            state.accept(&signed, &headers, &lists, organization)
        };
        let own = keys.identity.fingerprint();
        let outcome = match accept(self.organization.as_deref()) {
            Err(vault_state::Error::Unconfirmed) => match self.earlier_organization(&own) {
                Some(earlier) => accept(Some(&earlier))?,
                None => return Err(vault_state::Error::Unconfirmed.into()),
            },
            other => other?,
        };
        let signer_may_write = match outcome {
            Outcome::Unchanged => return Ok(Received::Unchanged),
            Outcome::ServerBehind => return Ok(Received::ServerBehind),
            Outcome::Advanced => true,
            Outcome::Fork { signer_may_write } => signer_may_write,
        };

        let (payload, _) = signed.verify(Kind::Manifest)?;
        let theirs = Manifest::decode(payload)?;
        // Verified by now, also if the states have diverged.
        let newest = match lists.last().map(decode_list).transpose()? {
            Some(list) if list.number > self.state.members().number => list,
            _ => self.state.members().clone(),
        };
        let forked = matches!(outcome, Outcome::Fork { .. });
        let may_write = newest.role_of(&keys.identity.fingerprint()) >= Some(Role::Write);
        if forked && !(signer_may_write && may_write) {
            return Err(Error::VaultFork(*self.id()));
        }

        let their_key = match self.keys.get(&theirs.key_epoch) {
            Some(key) => key.clone(),
            None => key_from_grants(
                &remote.grants,
                theirs.key_epoch,
                keys.account_key,
                keys.identity,
                keys.user_id,
                &newest,
            )?,
        };
        let their_list = ItemList::open(
            &remote.item_list.0,
            &theirs.items_root,
            &their_key,
            self.id(),
            theirs.seq,
        )?;
        fetch(&missing_blobs(store, &their_list))?;

        // The published list is only a common state if nothing has diverged.
        let base = (!forked).then_some(&self.published);
        let (our_epoch, our_key) = self.key()?;
        let merged = Merge {
            store,
            vault_id: *self.id(),
            ours: (our_epoch, our_key),
            theirs: (theirs.key_epoch, &their_key),
        }
        .run(base, &self.working, &their_list)?;

        if !forked {
            self.state = state;
            self.add_lists(&lists)?;
            self.manifest = remote.manifest.clone();
            self.item_list = remote.item_list.clone();
            self.keys.insert(theirs.key_epoch, their_key);
            self.published = their_list;
            self.working = merged;
            self.available = true;
            self.read_items(store);
            return Ok(Received::Updated);
        }

        let other = Other {
            head: hash(Kind::Manifest, payload),
            seq: theirs.seq,
            headers: [headers, vec![payload.to_vec()]].concat(),
            lists,
        };
        let key = if theirs.key_epoch > our_epoch {
            (theirs.key_epoch, their_key)
        } else {
            (our_epoch, our_key.clone())
        };
        let merge = self.seal(
            store,
            keys.identity,
            merged,
            key,
            newest,
            Vec::new(),
            Some(other),
        )?;
        Ok(Received::Merged(Box::new(merge)))
    }

    /// Signs the local state, optionally with other members or a new key.
    pub fn prepare(
        &self,
        store: &Store,
        identity: &Identity,
        change: Change,
        now: u64,
    ) -> Result<Prepared, Error> {
        let (epoch, key) = self.key()?;
        let mut key = (epoch, key.clone());
        let mut list = self.working.clone();
        list.entries.retain(|_, e| {
            e.deleted_at
                .is_none_or(|t| t.saturating_add(RETENTION) > now)
        });

        if change.new_key {
            key = (epoch + 1, VaultKey::generate()?);
            for (id, entry) in &mut list.entries {
                // Unreadable items stay as they are.
                if let Some(item) = self.items.get(id) {
                    let revision = next_revision(entry.revision)?;
                    let vault_id = *self.id();
                    *entry = seal_item(
                        store,
                        &key.1,
                        vault_id,
                        *id,
                        item,
                        revision,
                        entry.deleted_at,
                    )?;
                }
            }
        }

        let mut members = self.state.members().clone();
        let mut lists = Vec::new();
        if let Some(new) = change.members {
            members = MemberList {
                vault_id: *self.id(),
                number: members.number + 1,
                previous: Some(members.hash()),
                members: new,
                organization: newest(self.organization.as_deref()),
            };
            members.members.sort_by_key(|m| m.user_id);
            lists.push(match &change.root {
                Some(root) => root.sign(Kind::MemberList, members.encode()),
                None => identity.sign(Kind::MemberList, members.encode()),
            });
        }
        self.seal(store, identity, list, key, members, lists, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn seal(
        &self,
        store: &Store,
        identity: &Identity,
        list: ItemList,
        key: (u64, VaultKey),
        members: MemberList,
        mut lists: Vec<Signed>,
        other: Option<Other>,
    ) -> Result<Prepared, Error> {
        let mut parents = vec![*self.state.head()];
        let mut seq = self.head()?.seq;
        let mut headers = Vec::new();
        if let Some(other) = other {
            parents.push(other.head);
            parents.sort_unstable();
            seq = seq.max(other.seq);
            headers = other.headers;
            lists = other.lists;
        }
        let seq = seq + 1;
        let (sealed_list, items_root) = list.seal(&key.1, self.id(), seq)?;
        let manifest = Manifest {
            vault_id: *self.id(),
            seq,
            key_epoch: key.0,
            parents,
            items_root,
            list_number: members.number,
            list_hash: members.hash(),
        };
        let old = self.needed(&self.published);
        let mut new = self.needed(&list);
        for (id, entry) in &list.entries {
            if !self.files.contains_key(&entry.blob)
                && let Ok(item) = open_item(store, &key.1, *self.id(), *id, entry)
            {
                new.extend(blocks(&item));
            }
        }
        Ok(Prepared {
            recovery: self.recovery(identity, (key.0, &key.1))?,
            signed: identity.sign(Kind::Manifest, manifest.encode()),
            lists,
            sealed_list,
            key,
            headers,
            released: old.difference(&new).map(|h| (*h).into()).collect(),
            blobs: new.difference(&old).copied().collect(),
            needed: new,
            list,
        })
    }

    /// The request for a prepared change on top of the last known state. Fails
    /// if other devices would not accept the change, so that nothing leaves
    /// this device then.
    pub fn push(&self, prepared: &Prepared, grants: Vec<api::Grant>) -> Result<api::Push, Error> {
        self.accept_prepared(&mut self.state.clone(), prepared)?;
        Ok(api::Push {
            manifest: prepared.signed.encode().into(),
            headers: Vec::new(),
            lists: prepared.lists.iter().map(|l| l.encode().into()).collect(),
            item_list: prepared.sealed_list.clone().into(),
            blobs: prepared.blobs.iter().map(|h| (*h).into()).collect(),
            released: prepared.released.clone(),
            grants,
            recovery: prepared.recovery.clone(),
        })
    }

    fn accept_prepared(&self, state: &mut Vault, prepared: &Prepared) -> Result<(), Error> {
        let outcome = state.accept(
            &prepared.signed,
            &prepared.headers,
            &prepared.lists,
            self.organization.as_deref(),
        )?;
        if outcome == Outcome::Advanced {
            Ok(())
        } else {
            Err(Error::DamagedStorage)
        }
    }

    /// Like [`Self::push`], for a server that does not know our last state.
    pub fn merge_push(
        &self,
        prepared: &Prepared,
        grants: Vec<api::Grant>,
    ) -> Result<api::Push, Error> {
        let mut push = self.push(prepared, grants)?;
        push.headers = self.header_payloads();
        push.lists = self.lists.clone();
        for list in &prepared.lists {
            if decode_list(list)?.number > self.state.members().number {
                push.lists.push(list.encode().into());
            }
        }
        // Blobs of our own history may be missing there.
        push.blobs = prepared.needed.iter().map(|h| (*h).into()).collect();
        Ok(push)
    }

    /// Everything a server needs to catch up with our last published state.
    pub fn full_push(
        &self,
        identity: &Identity,
        grants: Vec<api::Grant>,
    ) -> Result<api::Push, Error> {
        Ok(api::Push {
            manifest: self.manifest.clone(),
            headers: self.header_payloads(),
            lists: self.lists.clone(),
            item_list: self.item_list.clone(),
            blobs: self
                .needed(&self.published)
                .into_iter()
                .map(Into::into)
                .collect(),
            released: Vec::new(),
            grants,
            recovery: self.recovery(identity, self.key()?)?,
        })
    }

    fn header_payloads(&self) -> Vec<api::Bytes> {
        self.state
            .headers()
            .map(|(_, h)| h.encode().into())
            .collect()
    }

    /// Makes a change permanent after the server has accepted it.
    pub fn adopt(&mut self, store: &Store, prepared: Prepared) -> Result<(), Error> {
        let mut state = self.state.clone();
        self.accept_prepared(&mut state, &prepared)?;
        self.state = state;
        self.add_lists(&prepared.lists)?;
        self.manifest = prepared.signed.encode().into();
        self.item_list = prepared.sealed_list.into();
        self.keys.insert(prepared.key.0, prepared.key.1);
        self.published = prepared.list.clone();
        self.working = prepared.list;
        self.available = true;
        self.read_items(store);
        Ok(())
    }

    fn add_lists(&mut self, lists: &[Signed]) -> Result<(), Error> {
        let last = self.lists.last().ok_or(Error::DamagedStorage)?;
        let mut newest = decode_list(&Signed::decode(&last.0)?)?.number;
        for signed in lists {
            let number = decode_list(signed)?.number;
            if number > newest {
                self.lists.push(signed.encode().into());
                newest = number;
            }
        }
        Ok(())
    }

    /// Wraps the key of a prepared change for all other members.
    pub fn shares(
        &self,
        identity: &Identity,
        prepared: &Prepared,
        bundles: &BTreeMap<Id, KeyBundle>,
    ) -> Result<Vec<api::Grant>, Error> {
        let members = match prepared.lists.last() {
            Some(list) => decode_list(list)?,
            None => self.state.members().clone(),
        };
        let own = identity.fingerprint();
        let others = members.members.iter().filter(|m| m.fingerprint != own);
        others
            .filter_map(|member| Some((member, bundles.get(&member.user_id)?)))
            .map(|(member, bundle)| {
                let (epoch, key) = &prepared.key;
                share_grant(identity, member, bundle, self.id(), *epoch, key)
            })
            .collect()
    }

    /// The key of a prepared change, wrapped for the user's own devices.
    pub fn own_grant(&self, prepared: &Prepared, keys: &Keys) -> Result<api::Grant, Error> {
        let (epoch, key) = &prepared.key;
        own_grant(keys.account_key, keys.user_id, self.id(), *epoch, key)
    }
}

/// Number and hash of the state that a new member list refers to.
fn newest(organization: Option<&Organization>) -> Option<(u64, Hash)> {
    organization.map(|o| (o.current().number, o.current().hash()))
}

/// Checks a vault without deciding whether its owner is trusted. `may_confirm`
/// decides whether changes by former members of an organization are taken over.
/// The caller then has to sign a new list.
pub(crate) fn verify_new(
    vault_id: &Hash,
    remote: &api::VaultState,
    organization: Option<&Organization>,
    may_confirm: impl FnOnce(&MemberList) -> bool,
) -> Result<Vault, Error> {
    let genesis = Signed::decode(&remote.genesis.0)?;
    let lists = decode_all(&remote.lists)?;
    let manifest = Signed::decode(&remote.manifest.0)?;
    let headers = payloads(&remote.headers);
    let open = |organization: Option<&Organization>| {
        Vault::open(
            vault_id,
            &genesis,
            &lists,
            &manifest,
            &headers,
            organization,
        )
    };
    match open(organization) {
        Err(vault_state::Error::Unconfirmed) => {}
        other => return Ok(other?),
    }
    let list = decode_list(lists.last().ok_or(Error::Response)?)?;
    let earlier = list
        .organization
        .and_then(|(number, _)| organization?.until(number))
        .filter(|_| may_confirm(&list));
    Ok(open(Some(
        &earlier.ok_or(vault_state::Error::Unconfirmed)?,
    ))?)
}

/// Whether a state of a vault descends from an earlier one. Does not check who
/// signed the states, so the vault still has to be opened.
pub(crate) fn descends_from(remote: &api::VaultState, earlier: &Hash) -> Result<bool, Error> {
    let newest = Signed::decode(&remote.manifest.0)?;
    let (newest, _) = newest.verify(Kind::Manifest)?;
    let mut headers = HashMap::new();
    for payload in remote
        .headers
        .iter()
        .map(|h| h.0.as_slice())
        .chain([newest])
    {
        headers.insert(hash(Kind::Manifest, payload), Manifest::decode(payload)?);
    }
    let mut pending = vec![hash(Kind::Manifest, newest)];
    while let Some(current) = pending.pop() {
        // Each one is only visited once.
        if let Some(manifest) = headers.remove(&current) {
            if current == *earlier {
                return Ok(true);
            }
            pending.extend(manifest.parents);
        }
    }
    Ok(false)
}

fn missing_blobs(store: &Store, list: &ItemList) -> Vec<Hash> {
    let hashes: HashSet<Hash> = list.entries.values().map(|e| e.blob).collect();
    hashes.into_iter().filter(|h| !store.has_blob(h)).collect()
}

pub(crate) enum Received {
    Unchanged,
    /// The server has to be brought up to date.
    ServerBehind,
    Updated,
    /// The histories had diverged. The merge has to be published.
    Merged(Box<Prepared>),
}

struct Merge<'a> {
    store: &'a Store,
    vault_id: Hash,
    /// Epoch and key of each side. The result uses the newer one.
    ours: (u64, &'a VaultKey),
    theirs: (u64, &'a VaultKey),
}

impl Merge<'_> {
    fn run(
        &self,
        base: Option<&ItemList>,
        ours: &ItemList,
        theirs: &ItemList,
    ) -> Result<ItemList, Error> {
        let mut result = ItemList::default();
        for (id, resolution) in resolve(base, ours, theirs) {
            let entry = match resolution {
                Resolution::Remove => continue,
                Resolution::Keep(entry) if theirs.entries.get(&id) == Some(&entry) => {
                    self.keep(id, entry, self.theirs)?
                }
                Resolution::Keep(entry) => self.keep(id, entry, self.ours)?,
                Resolution::Merge { ours, theirs } => self.merge(id, ours, theirs)?,
            };
            result.entries.insert(id, entry);
        }
        Ok(result)
    }

    fn target(&self) -> (u64, &VaultKey) {
        if self.ours.0 > self.theirs.0 {
            self.ours
        } else {
            self.theirs
        }
    }

    fn open(&self, id: Id, entry: &Entry, key: &VaultKey) -> Result<Item, Error> {
        open_item(self.store, key, self.vault_id, id, entry)
    }

    fn seal(
        &self,
        id: Id,
        item: &Item,
        revision: u64,
        deleted_at: Option<u64>,
    ) -> Result<Entry, Error> {
        let (_, key) = self.target();
        seal_item(
            self.store,
            key,
            self.vault_id,
            id,
            item,
            revision,
            deleted_at,
        )
    }

    /// Encrypts an entry again if its key is outdated.
    fn keep(&self, id: Id, entry: Entry, (epoch, key): (u64, &VaultKey)) -> Result<Entry, Error> {
        if epoch == self.target().0 {
            return Ok(entry);
        }
        match self.open(id, &entry, key) {
            Ok(item) => {
                let revision = next_revision(entry.revision)?;
                self.seal(id, &item, revision, entry.deleted_at)
            }
            Err(_) => Ok(entry),
        }
    }

    fn merge(&self, id: Id, ours: Entry, theirs: Entry) -> Result<Entry, Error> {
        // If one side cannot be read, only the other one is worth keeping.
        let Ok(our_item) = self.open(id, &ours, self.ours.1) else {
            return self.keep(id, theirs, self.theirs);
        };
        let Ok(their_item) = self.open(id, &theirs, self.theirs.1) else {
            return self.keep(id, ours, self.ours);
        };
        let mut merged = our_item.clone();
        merged.merge(&their_item);
        let target = self.target().0;
        if merged == their_item && self.theirs.0 == target {
            return Ok(theirs);
        }
        if merged == our_item && self.ours.0 == target && ours.revision > theirs.revision {
            return Ok(ours);
        }
        let revision = next_revision(ours.revision.max(theirs.revision))?;
        self.seal(id, &merged, revision, None)
    }
}

/// Reads a field with a fixed number of bytes.
pub(crate) fn bytes<const N: usize>(item: &Item, name: &str) -> Option<[u8; N]> {
    match item.get(name)? {
        Value::Bytes(bytes) => bytes.as_slice().try_into().ok(),
        _ => None,
    }
}
