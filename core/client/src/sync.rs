use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use vault_crypto::{KeyBundle, blob_hash};
use vault_protocol as api;
use vault_protocol::{ErrorCode, MAX_BLOB, MAX_FETCH};
use vault_state::{Genesis, Hash, Id, Role, Signed};

use crate::client::now;
use crate::store::Store;
use crate::transport::{Transport, call};
use crate::vault::{ABOUT, Change, LocalVault, Prepared, Received, own_grant};
use crate::{Client, Error, Person};

const ATTEMPTS: usize = 5;
/// Size of a batch of blobs in one request.
const BATCH: usize = 8 << 20;

/// Result of a sync. Problems with one vault do not affect the others.
#[derive(Debug, Default)]
pub struct Report {
    /// Shared vaults whose owner has not been verified.
    pub invitations: Vec<Invitation>,
    /// Contacts with a new identity. The user has to compare fingerprints
    /// again and pass them to [`Client::add_contact`].
    pub changed_contacts: Vec<Person>,
    pub problems: Vec<(Hash, Error)>,
}

/// A shared vault that is not opened, because its owner is not a contact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invitation {
    pub vault_id: Hash,
    /// Fingerprint of the owner. Has to be compared with the person.
    pub owner: Hash,
}

/// Downloads blobs and stores them after checking their hashes.
pub(crate) fn fetch_blobs(
    transport: &dyn Transport,
    token: Option<&api::Hash>,
    store: &Store,
    vault_id: &Hash,
    hashes: &[Hash],
) -> Result<(), Error> {
    for hashes in hashes.chunks(MAX_FETCH) {
        let request = api::FetchBlobs {
            vault_id: (*vault_id).into(),
            hashes: hashes.iter().map(|h| (*h).into()).collect(),
        };
        let blobs = call(transport, token, &request)?.blobs;
        let valid = blobs.len() == hashes.len()
            && blobs.iter().zip(hashes).all(|(b, h)| blob_hash(&b.0) == *h);
        if !valid {
            return Err(Error::Response);
        }
        for blob in blobs {
            store.put_blob(&blob.0)?;
        }
    }
    Ok(())
}

impl Client {
    /// Exchanges all changes with the server, including new passkeys from the
    /// AutoFill extension.
    pub fn sync(&mut self) -> Result<Report, Error> {
        if self.state.next_login.is_some() {
            // `reconnect` finds out which credentials are right.
            return Err(ErrorCode::Unauthorized.into());
        }
        match self.sync_now() {
            Err(Error::Refused(ErrorCode::Unauthorized)) => {
                self.renew_session()?;
                self.sync_now()
            }
            result => result,
        }
    }

    fn sync_now(&mut self) -> Result<Report, Error> {
        self.take_pending()?;
        self.sync_account()?;
        let mut report = self.sync_vaults()?;
        self.maintain_organizations()?;
        if self.state.offer_files {
            self.offer_files()?;
        }
        // The contacts may be outdated if their vault has a problem.
        let home = self.home();
        if home.is_some() && report.problems.iter().all(|(id, _)| Some(*id) != home) {
            self.renew_members()?;
            self.sync_emergency()?;
            let invitations: Vec<Hash> = report.invitations.iter().map(|i| i.vault_id).collect();
            report.changed_contacts = self.changed_contacts(&invitations)?;
        }
        self.collect_garbage()?;
        Ok(report)
    }

    /// Like [`Self::sync`], but fails if any vault has a problem.
    pub(crate) fn sync_all(&mut self) -> Result<(), Error> {
        match self.sync()?.problems.pop() {
            Some((_, error)) => Err(error),
            None => Ok(()),
        }
    }

    pub(crate) fn sync_vaults(&mut self) -> Result<Report, Error> {
        let mut report = Report::default();
        let heads = self.call(&api::ListVaults {})?.vaults;
        let offered: Vec<Hash> = heads.iter().map(|head| head.vault_id.0).collect();
        let new: Vec<Hash> = offered
            .iter()
            .filter(|id| !self.vaults.contains_key(*id))
            .copied()
            .collect();

        // Own vaults first. One of them contains the contacts that decide
        // whether the others are trusted.
        let mut foreign = Vec::new();
        let mut in_organizations = Vec::new();
        for id in new {
            match self.pull(&id, None).and_then(|remote| {
                let genesis = Genesis::verify(&Signed::decode(&remote.genesis.0)?, &id)?;
                let owner = genesis.owner;
                if genesis.organization.is_some() {
                    in_organizations.push((id, genesis, remote));
                } else if owner == self.fingerprint() {
                    self.open_vault(&id, &remote)?;
                } else {
                    foreign.push((id, owner, remote));
                }
                Ok(())
            }) {
                Ok(()) => {}
                Err(Error::Network(e)) => return Err(Error::Network(e)),
                Err(error) => report.problems.push((id, error)),
            }
        }

        // Then the home vault, which has the contacts, organizations and
        // deleted vaults.
        let home = self.home();
        let mut known: Vec<Hash> = self.vaults.keys().copied().collect();
        known.sort_by_key(|id| Some(*id) != home);
        if home.is_none() {
            self.sync_organizations(&mut report)?;
        }
        for id in known {
            let result = if self.is_deleted(&id) {
                self.finish_deletion(&id, offered.contains(&id))
            } else if offered.contains(&id) {
                // Whoever has the old identity of the owner could still sign
                // changes.
                match self.vault(&id).map(|vault| vault.owner().copied()) {
                    Ok(Some(owner)) if self.is_outdated(&owner) => Err(Error::ChangedIdentity),
                    _ => self.sync_vault(&id),
                }
            } else {
                self.handle_missing(&id)
            };
            match result {
                Ok(()) => {}
                Err(Error::Network(e)) => return Err(Error::Network(e)),
                Err(error) => report.problems.push((id, error)),
            }
            if Some(id) == home {
                self.sync_organizations(&mut report)?;
            }
        }

        for (id, genesis, remote) in in_organizations {
            // Nobody can add the user to an organization they did not join.
            if self.organization_of(&genesis).is_none() {
                continue;
            }
            match self.open_vault(&id, &remote) {
                Ok(()) => {}
                Err(Error::Network(e)) => return Err(Error::Network(e)),
                Err(error) => report.problems.push((id, error)),
            }
        }

        for (vault_id, owner, remote) in foreign {
            if !self.is_trusted(&owner) {
                report.invitations.push(Invitation { vault_id, owner });
            } else if let Err(error) = self.open_vault(&vault_id, &remote) {
                report.problems.push((vault_id, error));
            }
        }
        self.unsynced = heads
            .into_iter()
            .map(|head| (head.vault_id.0, head.manifest.0))
            .filter(|(id, _)| {
                let has_problem = report.problems.iter().any(|(problem, _)| problem == id);
                !self.is_deleted(id) && (has_problem || !self.vaults.contains_key(id))
            })
            .collect();
        // The organization already says so.
        report
            .problems
            .retain(|(_, e)| !matches!(e, Error::Refused(api::ErrorCode::LoginRequired)));
        self.observe_items();
        self.save()?;
        Ok(report)
    }

    pub(crate) fn pull(
        &self,
        id: &Hash,
        vault: Option<&LocalVault>,
    ) -> Result<api::VaultState, Error> {
        self.call(&api::Pull {
            vault_id: (*id).into(),
            known: vault.map(|v| (*v.state.head()).into()),
            list_number: vault.map_or(0, |v| v.state.members().number),
        })
    }

    fn open_vault(&mut self, id: &Hash, remote: &api::VaultState) -> Result<(), Error> {
        let fetch = |hashes: &[Hash]| {
            let token = self.state.token.as_ref();
            fetch_blobs(&*self.transport, token, &self.store, id, hashes)
        };
        let genesis = Genesis::verify(&Signed::decode(&remote.genesis.0)?, id)?;
        let organization = self.organization_of(&genesis);
        let vault = LocalVault::open(&self.store, &self.keys(), id, remote, organization, fetch)?;
        // Replaces a share by a wrap that only depends on this account.
        if remote
            .grants
            .iter()
            .any(|g| g.kind == api::GrantKind::Share)
        {
            self.store_own_key(&vault)?;
        }
        self.vaults.insert(*id, vault);
        Ok(())
    }

    fn store_own_key(&self, vault: &LocalVault) -> Result<(), Error> {
        let (epoch, key) = vault.key()?;
        let grant = own_grant(&self.account_key, &self.user_id(), vault.id(), epoch, key)?;
        let mut push = vault.full_push(&self.identity, vec![grant])?;
        push.blobs.clear();
        match self.send(vault.id(), push) {
            // Someone else was faster. The share stays usable until next time.
            Err(Error::Refused(ErrorCode::Conflict)) => Ok(()),
            other => other,
        }
    }

    pub(crate) fn sync_vault(&mut self, id: &Hash) -> Result<(), Error> {
        for _ in 0..ATTEMPTS {
            let vault = self.vault(id)?;
            let remote = self.pull(id, Some(vault))?;
            let mut vault = vault.clone();
            let fetch = |hashes: &[Hash]| {
                let token = self.state.token.as_ref();
                fetch_blobs(&*self.transport, token, &self.store, id, hashes)
            };
            let received = vault.receive(&self.store, &self.keys(), &remote, fetch)?;
            let result = match received {
                Received::Unchanged => {
                    if let Some(vault) = self.vaults.get_mut(id) {
                        vault.available = true;
                    }
                    Ok(())
                }
                Received::Updated => {
                    self.vaults.insert(*id, vault);
                    self.save()?;
                    if remote
                        .grants
                        .iter()
                        .any(|g| g.kind == api::GrantKind::Share)
                    {
                        self.store_own_key(self.vault(id)?)?;
                    }
                    Ok(())
                }
                Received::ServerBehind => self.catch_up(id),
                Received::Merged(prepared) => {
                    let grants = vec![vault.own_grant(&prepared, &self.keys())?];
                    let mut push = vault.merge_push(&prepared, grants)?;
                    self.upload_missing(id, &mut push)?;
                    self.send(id, push).and_then(|()| {
                        vault.adopt(&self.store, *prepared)?;
                        self.vaults.insert(*id, vault);
                        self.save()
                    })
                }
            };
            match result.and_then(|()| self.publish(id)) {
                Err(Error::Refused(ErrorCode::Conflict)) => {}
                other => return other,
            }
        }
        Err(Error::Busy)
    }

    fn send(&self, id: &Hash, push: api::Push) -> Result<(), Error> {
        self.call(&api::PushVault {
            vault_id: (*id).into(),
            push,
        })?;
        Ok(())
    }

    /// Uploads our last published state to a server that has an older one.
    fn catch_up(&self, id: &Hash) -> Result<(), Error> {
        let vault = self.vault(id)?;
        let (epoch, key) = vault.key()?;
        let grant = own_grant(&self.account_key, &self.user_id(), id, epoch, key)?;
        let mut push = vault.full_push(&self.identity, vec![grant])?;
        self.upload_missing(id, &mut push)?;
        self.send(id, push)
    }

    /// Uploads attachments that the server has lost.
    fn offer_files(&mut self) -> Result<(), Error> {
        for (id, vault) in &self.vaults {
            if !vault.available || !vault.has_attachments() {
                continue;
            }
            // Other errors mean that the vault has a problem that the report
            // mentions, or that it has just changed.
            if let Err(Error::Network(e)) = self.catch_up(id) {
                return Err(Error::Network(e));
            }
        }
        self.state.offer_files = false;
        self.save()
    }

    /// Publishes local changes. Fails with `Conflict` if the server has newer
    /// ones.
    fn publish(&mut self, id: &Hash) -> Result<(), Error> {
        let vault = self.vault(id)?;
        if !vault.has_changes() {
            return Ok(());
        }
        if vault.role(&self.fingerprint()) < Some(Role::Write) {
            return Err(Error::NotPermitted);
        }
        let prepared = vault.prepare(&self.store, &self.identity, Change::default(), now())?;
        self.commit(id, prepared, Vec::new())
    }

    /// Publishes a change of the members. `keys` are the keys of everyone who
    /// needs a new share.
    pub(crate) fn publish_members(
        &mut self,
        id: &Hash,
        change: Change,
        keys: &BTreeMap<Id, KeyBundle>,
    ) -> Result<(), Error> {
        let vault = self.vault(id)?;
        let prepared = vault.prepare(&self.store, &self.identity, change, now())?;
        let mut grants = vault.shares(&self.identity, &prepared, keys)?;
        grants.push(vault.own_grant(&prepared, &self.keys())?);
        self.commit(id, prepared, grants)
    }

    fn commit(
        &mut self,
        id: &Hash,
        prepared: Prepared,
        grants: Vec<api::Grant>,
    ) -> Result<(), Error> {
        let mut push = self.vault(id)?.push(&prepared, grants)?;
        self.upload_missing(id, &mut push)?;
        self.send(id, push)?;
        if let Some(vault) = self.vaults.get_mut(id) {
            vault.adopt(&self.store, prepared)?;
        }
        self.save()
    }

    fn upload(&self, vault_id: &Hash, hashes: &[Hash]) -> Result<(), Error> {
        let send = |blobs: Vec<api::Bytes>| {
            self.call(&api::UploadBlobs {
                vault_id: (*vault_id).into(),
                blobs,
            })
        };
        let (mut batch, mut size) = (Vec::new(), 0);
        for hash in hashes {
            let blob = self.store.blob(hash)?;
            if size + blob.len() > BATCH.max(MAX_BLOB) {
                send(std::mem::take(&mut batch))?;
                size = 0;
            }
            size += blob.len();
            batch.push(blob.into());
        }
        if !batch.is_empty() {
            send(batch)?;
        }
        Ok(())
    }

    /// Uploads the blobs of a push that the server does not have. Blocks of
    /// attachments that are not on this device either are left out, because
    /// the server would refuse the push. Another device may still have them.
    pub(crate) fn upload_missing(
        &self,
        vault_id: &Hash,
        push: &mut api::Push,
    ) -> Result<(), Error> {
        if push.blobs.is_empty() {
            return Ok(());
        }
        let missing = self.call(&api::FindMissingBlobs {
            vault_id: (*vault_id).into(),
            hashes: push.blobs.clone(),
        })?;
        let (ours, lost): (Vec<Hash>, Vec<Hash>) = missing
            .hashes
            .iter()
            .map(|h| h.0)
            .partition(|h| self.store.has_blob(h));
        push.blobs.retain(|h| !lost.contains(&h.0));
        self.upload(vault_id, &ours)
    }

    // Vaults that are missing on the server

    fn deletion_field(id: &Hash) -> String {
        let id: String = id.iter().map(|b| format!("{b:02x}")).collect();
        format!("deleted.{id}")
    }

    fn is_deleted(&self, id: &Hash) -> bool {
        self.home()
            .and_then(|home| self.vaults.get(&home)?.item(&ABOUT))
            .is_some_and(|about| about.get(&Self::deletion_field(id)).is_some())
    }

    /// Deletes a vault for all its members.
    pub fn delete_vault(&mut self, id: &Hash) -> Result<(), Error> {
        let vault = self.vault(id)?;
        match &vault.organization {
            None => self.require_role(id, Role::Owner)?,
            Some(o) if o.current().owners_vault == *id => return Err(Error::NotPermitted),
            Some(_) => self.require_role(id, Role::Manage)?,
        }
        let home = self.home().ok_or(Error::NotFound)?;
        if *id == home {
            return Err(Error::HomeVault);
        }
        // Recorded first, so that other devices can tell this apart from a
        // server that hides the vault.
        let field = Self::deletion_field(id);
        self.write(&home, ABOUT, |about| about.set_text(&field, ""))?;
        self.sync_all()
    }

    fn finish_deletion(&mut self, id: &Hash, offered: bool) -> Result<(), Error> {
        if offered {
            self.call(&api::DeleteVault {
                vault_id: (*id).into(),
            })?;
        }
        self.vaults.remove(id);
        Ok(())
    }

    /// Removes the local copy of a vault the server no longer offers.
    pub fn forget_vault(&mut self, id: &Hash) -> Result<(), Error> {
        if self.vault(id)?.available {
            return Err(Error::NotPermitted);
        }
        self.vaults.remove(id);
        self.save()?;
        self.collect_garbage()
    }

    /// The owner puts a vault back that a restored server does not know. For
    /// everyone else it only becomes unavailable.
    fn handle_missing(&mut self, id: &Hash) -> Result<(), Error> {
        let vault = self.vault(id)?;
        // Someone else may have deleted a vault of an organization. It is only
        // put back if the server may have lost it.
        let role = vault.role(&self.fingerprint());
        let restore = match &vault.organization {
            None => role == Some(Role::Owner),
            Some(_) => role == Some(Role::Manage) && self.state.offer_files,
        };
        if restore {
            let (epoch, key) = vault.key()?;
            let grant = own_grant(&self.account_key, &self.user_id(), id, epoch, key)?;
            let mut request = vault.create_request(&self.identity, vec![grant.clone()])?;
            // The server only takes blobs for vaults it knows.
            request.push.blobs.clear();
            self.call(&request)?;
            self.catch_up(id)?;
            return self.sync_vault(id);
        }
        if let Some(vault) = self.vaults.get_mut(id) {
            vault.available = false;
        }
        Ok(())
    }

    pub(crate) fn collect_garbage(&self) -> Result<(), Error> {
        let used: HashSet<Hash> = self.vaults.values().flat_map(LocalVault::blobs).collect();
        self.store.retain_blobs(&used)
    }

    /// A handle that can wait for changes while the client is used elsewhere.
    pub fn watcher(&self) -> Watcher {
        Watcher {
            transport: self.transport.clone(),
            token: self.state.token,
            request: api::WaitForChanges {
                vaults: self
                    .vaults
                    .values()
                    .filter(|v| v.available && !self.unsynced.contains_key(v.id()))
                    .map(|v| (v.id(), v.state.head()))
                    // Otherwise the server would always have changes.
                    .chain(&self.unsynced)
                    .map(|(id, head)| api::Head {
                        vault_id: (*id).into(),
                        manifest: (*head).into(),
                    })
                    .collect(),
                state_number: self.chain.current().number,
                emergency: self.state.emergency.version,
                organizations: self.organization_heads(),
            },
        }
    }
}

pub struct Watcher {
    transport: Arc<dyn Transport>,
    token: Option<api::Hash>,
    request: api::WaitForChanges,
}

impl Watcher {
    /// Blocks until the server has something new, or for about 25 seconds.
    /// Returns whether a sync is needed.
    pub fn wait(&self) -> Result<bool, Error> {
        Ok(call(&*self.transport, self.token.as_ref(), &self.request)?.changed)
    }
}
