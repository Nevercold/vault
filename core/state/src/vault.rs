use std::collections::{HashMap, HashSet};

use crate::{
    Error, Genesis, Hash, Kind, Manifest, MemberList, OrgRole, Organization, Role, Signed, hash,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The server has the state we already know.
    Unchanged,
    /// The new manifest descends from ours and was adopted. The caller still
    /// has to check the item list against `items_root`.
    Advanced,
    /// The server has an older state. The caller should upload ours.
    ServerBehind,
    /// The histories have diverged. Nothing was adopted.
    Fork {
        /// Whether the other head was signed by someone who may write
        /// according to the newest member list. Only then may it be merged.
        signer_may_write: bool,
    },
}

/// The last verified state of a vault.
#[derive(Debug, Clone)]
pub struct Vault {
    genesis: Genesis,
    list: MemberList,
    head: Hash,
    /// Verified headers, including the head.
    history: HashMap<Hash, Manifest>,
}

impl Vault {
    /// Opens a vault on a device that has no earlier state of it. The server
    /// can present an old state here. Devices that were set up from another
    /// device have to compare the result with the state they received.
    ///
    /// `headers` are the payloads of all earlier manifests. Without them, later
    /// merges could not be verified. Vaults of an organization can only be
    /// opened with the newest known state of it.
    pub fn open(
        vault_id: &Hash,
        genesis: &Signed,
        lists: &[Signed],
        manifest: &Signed,
        headers: &[Vec<u8>],
        organization: Option<&Organization>,
    ) -> Result<Vault, Error> {
        let genesis = Genesis::verify(genesis, vault_id)?;
        let list = MemberList::advance(&genesis, None, lists, organization)?;
        let (payload, signer) = manifest.verify(Kind::Manifest)?;
        let manifest = Manifest::decode(payload)?;
        if manifest.vault_id != *vault_id {
            return Err(Error::WrongSubject);
        }
        check_authority(&manifest, &signer, &list)?;
        if !is_current(&signer, vault_id, genesis.organization(organization)?) {
            return Err(Error::Unconfirmed);
        }
        let head = hash(Kind::Manifest, payload);
        let (history, _) = walk(&HashMap::new(), head, manifest, headers)?;
        Ok(Vault {
            genesis,
            list,
            head,
            history,
        })
    }

    /// Rebuilds a vault from storage and verifies the complete chain of member
    /// lists again. The headers must have been verified before they were stored,
    /// and have to include the head.
    pub fn reload(
        genesis: Genesis,
        lists: &[Signed],
        head: Hash,
        headers: &[Vec<u8>],
    ) -> Result<Vault, Error> {
        let list = MemberList::reload(&genesis, lists)?;
        let vault = Vault::from_trusted(genesis, list, head, headers)?;
        let manifest = vault.manifest().ok_or(Error::MissingHeader)?;
        if manifest.list_number != vault.list.number || manifest.list_hash != vault.list.hash() {
            return Err(Error::DivergedMemberLists);
        }
        Ok(vault)
    }

    /// Rebuilds a vault from the newest list. Everything passed here must have
    /// been verified before it was stored. `headers` has to include the head.
    pub fn from_trusted(
        genesis: Genesis,
        list: MemberList,
        head: Hash,
        headers: &[Vec<u8>],
    ) -> Result<Vault, Error> {
        let history: HashMap<Hash, Manifest> = headers
            .iter()
            .map(|payload| Ok((hash(Kind::Manifest, payload), Manifest::decode(payload)?)))
            .collect::<Result<_, Error>>()?;
        if !history.contains_key(&head) {
            return Err(Error::MissingHeader);
        }
        Ok(Vault {
            genesis,
            list,
            head,
            history,
        })
    }

    pub fn genesis(&self) -> &Genesis {
        &self.genesis
    }

    /// Verified headers with their hashes, in no particular order.
    pub fn headers(&self) -> impl Iterator<Item = (&Hash, &Manifest)> {
        self.history.iter()
    }

    pub fn head(&self) -> &Hash {
        &self.head
    }

    pub fn manifest(&self) -> Option<&Manifest> {
        self.history.get(&self.head)
    }

    pub fn members(&self) -> &MemberList {
        &self.list
    }

    /// Evaluates a manifest from the server. `headers` are manifest payloads
    /// between our history and the new manifest, in any order. State changes
    /// only if the result is [`Outcome::Advanced`].
    pub fn accept(
        &mut self,
        manifest: &Signed,
        headers: &[Vec<u8>],
        lists: &[Signed],
        organization: Option<&Organization>,
    ) -> Result<Outcome, Error> {
        let (payload, signer) = manifest.verify(Kind::Manifest)?;
        let new = Manifest::decode(payload)?;
        if new.vault_id != self.list.vault_id {
            return Err(Error::WrongSubject);
        }
        let new_hash = hash(Kind::Manifest, payload);
        if new_hash == self.head {
            return Ok(Outcome::Unchanged);
        }
        if self.history.contains_key(&new_hash) {
            return Ok(Outcome::ServerBehind);
        }

        let list = MemberList::advance(&self.genesis, Some(&self.list), lists, organization)?;
        let organization = self.genesis.organization(organization)?;
        let is_current = is_current(&signer, &new.vault_id, organization);
        let (visited, reached) = walk(&self.history, new_hash, new.clone(), headers)?;
        if !reached.contains(&self.head) {
            return Ok(Outcome::Fork {
                signer_may_write: is_current && list.role_of(&signer) >= Some(Role::Write),
            });
        }
        check_authority(&new, &signer, &list)?;
        if !is_current {
            return Err(Error::Unconfirmed);
        }

        self.history.extend(visited);
        self.list = list;
        self.head = new_hash;
        Ok(Outcome::Advanced)
    }
}

/// Follows parents from `new` until every branch ends in `history` or at a
/// first manifest. Checks the rules for each header on the way. Returns the
/// new headers and the hashes in `history` that were reached.
fn walk(
    history: &HashMap<Hash, Manifest>,
    new_hash: Hash,
    new: Manifest,
    headers: &[Vec<u8>],
) -> Result<(HashMap<Hash, Manifest>, HashSet<Hash>), Error> {
    let mut available: HashMap<Hash, &[u8]> = headers
        .iter()
        .map(|payload| (hash(Kind::Manifest, payload), payload.as_slice()))
        .collect();
    let mut visited = HashMap::from([(new_hash, new)]);
    let mut pending = vec![new_hash];
    let mut reached = HashSet::new();

    while let Some(current) = pending.pop() {
        let parents = visited
            .get(&current)
            .map(|m| m.parents.clone())
            .unwrap_or_default();
        for parent in &parents {
            if history.contains_key(parent) {
                reached.insert(*parent);
            } else if !visited.contains_key(parent) {
                let payload = available.remove(parent).ok_or(Error::MissingHeader)?;
                visited.insert(*parent, Manifest::decode(payload)?);
                pending.push(*parent);
            }
        }
        let resolved: Vec<&Manifest> = parents
            .iter()
            .filter_map(|p| visited.get(p).or_else(|| history.get(p)))
            .collect();
        if let Some(manifest) = visited.get(&current) {
            manifest.check_parents(&resolved)?;
        }
    }
    Ok((visited, reached))
}

/// Whether the signer of a manifest is still in the organization, if there is
/// one, and still an owner in case of the owners vault.
fn is_current(signer: &Hash, vault_id: &Hash, organization: Option<&Organization>) -> bool {
    organization.is_none_or(|organization| {
        let state = organization.current();
        let role = state.role_of(signer);
        role.is_some() && (state.owners_vault != *vault_id || role == Some(OrgRole::Owner))
    })
}

fn check_authority(manifest: &Manifest, signer: &Hash, list: &MemberList) -> Result<(), Error> {
    if manifest.list_number > list.number {
        return Err(Error::MissingMemberList);
    }
    if manifest.list_number < list.number {
        return Err(Error::StaleMemberList);
    }
    if manifest.list_hash != list.hash() {
        return Err(Error::DivergedMemberLists);
    }
    if list.role_of(signer) < Some(Role::Write) {
        return Err(Error::NotPermitted);
    }
    Ok(())
}
