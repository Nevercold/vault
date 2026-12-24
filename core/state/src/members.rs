use std::collections::BTreeSet;

use crate::cbor::{Value, optional, record};
use crate::{Error, Hash, Id, Kind, OrgRole, Organization, Signed, hash};

/// First record of a vault. Its hash is the `vault_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Genesis {
    pub random: [u8; 32],
    /// Fingerprint of the user who created the vault. In private vaults, this
    /// is the owner.
    pub owner: Hash,
    /// The `org_id` for vaults of an organization.
    pub organization: Option<Hash>,
}

impl Genesis {
    pub fn encode(&self) -> Vec<u8> {
        let version = Value::Uint(1);
        let random = Value::Bytes(self.random.to_vec());
        let owner = Value::Bytes(self.owner.to_vec());
        match self.organization {
            None => record([version, random, Value::Uint(0), owner]),
            Some(id) => record([
                version,
                random,
                Value::Uint(1),
                owner,
                Value::Bytes(id.to_vec()),
            ]),
        }
        .encode()
    }

    pub fn vault_id(&self) -> Hash {
        hash(Kind::VaultGenesis, &self.encode())
    }

    /// Returns the organization the vault belongs to, which has to be the given
    /// one.
    pub(crate) fn organization<'a>(
        &self,
        known: Option<&'a Organization>,
    ) -> Result<Option<&'a Organization>, Error> {
        let Some(id) = self.organization else {
            return Ok(None);
        };
        let known = known.ok_or(Error::Organization)?;
        if known.current().org_id != id {
            return Err(Error::WrongSubject);
        }
        Ok(Some(known))
    }

    pub fn verify(signed: &Signed, vault_id: &Hash) -> Result<Genesis, Error> {
        let (payload, signer) = signed.verify(Kind::VaultGenesis)?;
        if hash(Kind::VaultGenesis, payload) != *vault_id {
            return Err(Error::WrongSubject);
        }
        let value = Value::decode(payload)?;
        let (version, random, kind, owner, organization) = if matches!(&value, Value::Map(entries) if entries.len() == 5)
        {
            let [version, random, kind, owner, id] = value.fields()?;
            (version, random, kind, owner, Some(id.fixed()?))
        } else {
            let [version, random, kind, owner] = value.fields()?;
            (version, random, kind, owner, None)
        };
        if version.uint()? != 1 {
            return Err(Error::Version);
        }
        if kind.uint()? != u64::from(organization.is_some()) {
            return Err(Error::Encoding);
        }
        let genesis = Genesis {
            random: random.fixed()?,
            owner: owner.fixed()?,
            organization,
        };
        if signer != genesis.owner {
            return Err(Error::NotPermitted);
        }
        Ok(genesis)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Read,
    Write,
    Manage,
    Owner,
}

impl Role {
    pub fn from_uint(n: u64) -> Result<Role, Error> {
        match n {
            0 => Ok(Role::Read),
            1 => Ok(Role::Write),
            2 => Ok(Role::Manage),
            3 => Ok(Role::Owner),
            _ => Err(Error::Encoding),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub user_id: Id,
    pub fingerprint: Hash,
    pub role: Role,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberList {
    pub vault_id: Hash,
    pub number: u64,
    pub previous: Option<Hash>,
    pub members: Vec<Member>,
    /// Number and hash of a state of the organization the vault belongs to.
    pub organization: Option<(u64, Hash)>,
}

impl MemberList {
    pub fn encode(&self) -> Vec<u8> {
        let members = self
            .members
            .iter()
            .map(|m| {
                record([
                    Value::Bytes(m.user_id.to_vec()),
                    Value::Bytes(m.fingerprint.to_vec()),
                    Value::Uint(m.role as u64),
                ])
            })
            .collect();
        let version = Value::Uint(1);
        let vault_id = Value::Bytes(self.vault_id.to_vec());
        let number = Value::Uint(self.number);
        let previous = optional(self.previous.as_ref().map(|h| h.as_slice()));
        let members = Value::Array(members);
        match self.organization {
            None => record([version, vault_id, number, previous, members]),
            Some((state, hash)) => record([
                version,
                vault_id,
                number,
                previous,
                members,
                record([Value::Uint(state), Value::Bytes(hash.to_vec())]),
            ]),
        }
        .encode()
    }

    pub fn hash(&self) -> Hash {
        hash(Kind::MemberList, &self.encode())
    }

    /// Decodes a list and checks everything that does not depend on its
    /// predecessor.
    pub fn decode(payload: &[u8]) -> Result<MemberList, Error> {
        let value = Value::decode(payload)?;
        let (version, vault_id, number, previous, members, organization) = if matches!(&value, Value::Map(entries) if entries.len() == 6)
        {
            let [version, vault_id, number, previous, members, state] = value.fields()?;
            let [state, hash] = state.fields()?;
            let state = Some((state.uint()?, hash.fixed()?));
            (version, vault_id, number, previous, members, state)
        } else {
            let [version, vault_id, number, previous, members] = value.fields()?;
            (version, vault_id, number, previous, members, None)
        };
        if version.uint()? != 1 {
            return Err(Error::Version);
        }
        let members = members
            .array()?
            .into_iter()
            .map(|member| {
                let [user_id, fingerprint, role] = member.fields()?;
                Ok(Member {
                    user_id: user_id.fixed()?,
                    fingerprint: fingerprint.fixed()?,
                    role: Role::from_uint(role.uint()?)?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let list = MemberList {
            vault_id: vault_id.fixed()?,
            number: number.uint()?,
            previous: previous.optional()?,
            members,
            organization,
        };

        if list.number == 0 {
            return Err(Error::InvalidMemberList);
        }
        let sorted = list.members.is_sorted_by(|a, b| a.user_id < b.user_id);
        let fingerprints: BTreeSet<_> = list.members.iter().map(|m| m.fingerprint).collect();
        let count = |role| list.members.iter().filter(|m| m.role == role).count();
        let managed = match list.organization {
            None => count(Role::Owner) == 1,
            Some(_) => count(Role::Owner) == 0 && count(Role::Manage) > 0,
        };
        if !sorted || fingerprints.len() != list.members.len() || !managed {
            return Err(Error::InvalidMemberList);
        }
        Ok(list)
    }

    pub fn role_of(&self, fingerprint: &Hash) -> Option<Role> {
        self.members
            .iter()
            .find(|m| m.fingerprint == *fingerprint)
            .map(|m| m.role)
    }

    fn member(&self, user_id: &Id) -> Option<&Member> {
        self.members.iter().find(|m| m.user_id == *user_id)
    }

    fn owner(&self) -> Option<&Member> {
        self.members.iter().find(|m| m.role == Role::Owner)
    }

    fn verify_first(signed: &Signed, genesis: &Genesis) -> Result<MemberList, Error> {
        let (payload, signer) = signed.verify(Kind::MemberList)?;
        let list = MemberList::decode(payload)?;
        if list.vault_id != genesis.vault_id() {
            return Err(Error::WrongSubject);
        }
        if list.number != 1 || list.previous.is_some() {
            return Err(Error::MissingMemberList);
        }
        if signer != genesis.owner
            || (genesis.organization.is_none() && list.role_of(&genesis.owner) != Some(Role::Owner))
        {
            return Err(Error::NotPermitted);
        }
        Ok(list)
    }

    /// Checks the members against the state that the list refers to.
    fn check_organization(&self, organization: &Organization) -> Result<(), Error> {
        let (number, hash) = self.organization.ok_or(Error::InvalidMemberList)?;
        let state = organization
            .state(number)
            .ok_or(Error::MissingOrganizationState)?;
        if state.hash() != hash {
            return Err(Error::DivergedOrganization);
        }
        let valid = self.members.iter().all(|member| {
            let minimum = if state.owners_vault == self.vault_id {
                OrgRole::Owner
            } else if member.role == Role::Manage {
                OrgRole::Admin
            } else {
                OrgRole::Member
            };
            state
                .member(&member.user_id)
                .is_some_and(|m| m.fingerprint == member.fingerprint && m.role >= minimum)
        });
        if valid {
            Ok(())
        } else {
            Err(Error::InvalidMemberList)
        }
    }

    fn verify_org_successor(
        &self,
        next: MemberList,
        signer: &Hash,
        organization: &Organization,
    ) -> Result<MemberList, Error> {
        let (Some((old, _)), Some((new, _))) = (self.organization, next.organization) else {
            return Err(Error::InvalidMemberList);
        };
        if new < old {
            return Err(Error::InvalidMemberList);
        }
        let is_root = organization.state(new).is_some_and(|s| s.root == *signer);
        if self.role_of(signer) != Some(Role::Manage) && !is_root {
            return Err(Error::NotPermitted);
        }
        Ok(next)
    }

    fn verify_successor(
        &self,
        next: MemberList,
        signer: &Hash,
        organization: Option<&Organization>,
    ) -> Result<MemberList, Error> {
        if Some(next.number) != self.number.checked_add(1) {
            return Err(Error::MissingMemberList);
        }
        if next.previous != Some(self.hash()) {
            return Err(Error::DivergedMemberLists);
        }
        if let Some(organization) = organization {
            return self.verify_org_successor(next, signer, organization);
        }
        let role = self.role_of(signer);
        // Ownership transfers are an open question in the specification.
        if role < Some(Role::Manage) || next.owner() != self.owner() {
            return Err(Error::NotPermitted);
        }
        if role == Some(Role::Owner) {
            return Ok(next);
        }

        let users: BTreeSet<Id> = self
            .members
            .iter()
            .chain(&next.members)
            .map(|m| m.user_id)
            .collect();
        for user_id in users {
            let (old, new) = (self.member(&user_id), next.member(&user_id));
            let privileged = [old, new].iter().flatten().any(|m| m.role >= Role::Manage);
            let leaves = new.is_none() && old.is_some_and(|m| m.fingerprint == *signer);
            if old != new && privileged && !leaves {
                return Err(Error::NotPermitted);
            }
        }
        Ok(next)
    }

    /// Verifies `lists` and returns the newest one. They have to be in strictly
    /// ascending order, so the last one is always the result if it is newer
    /// than `known`. Lists that are older than `known` are skipped. Without
    /// `known`, the lists have to be the complete chain. `organization` is only
    /// used for vaults that belong to one.
    pub(crate) fn advance(
        genesis: &Genesis,
        known: Option<&MemberList>,
        lists: &[Signed],
        organization: Option<&Organization>,
    ) -> Result<MemberList, Error> {
        let organization = genesis.organization(organization)?;
        let check = |list: &MemberList| match organization {
            Some(organization) => list.check_organization(organization),
            None if list.organization.is_some() => Err(Error::InvalidMemberList),
            None => Ok(()),
        };
        let mut current = known.cloned();
        let mut newest_signer = None;
        let mut last = 0;
        for signed in lists {
            let Some(list) = &current else {
                let first = MemberList::verify_first(signed, genesis)?;
                check(&first)?;
                last = first.number;
                current = Some(first);
                newest_signer = Some(genesis.owner);
                continue;
            };
            let (payload, signer) = signed.verify(Kind::MemberList)?;
            let next = MemberList::decode(payload)?;
            if next.vault_id != list.vault_id {
                return Err(Error::WrongSubject);
            }
            let is_other = next.number == list.number && next != *list;
            if next.number <= last || is_other {
                return Err(Error::DivergedMemberLists);
            }
            last = next.number;
            if next.number > list.number {
                let next = list.verify_successor(next, &signer, organization)?;
                check(&next)?;
                current = Some(next);
                newest_signer = Some(signer);
            }
        }
        // Earlier signers may have left. The newest one confirms their lists.
        if let (Some(organization), Some(signer)) = (organization, newest_signer) {
            let state = organization.current();
            let minimum = if state.owners_vault == genesis.vault_id() {
                OrgRole::Owner
            } else {
                OrgRole::Admin
            };
            if state.root != signer && state.role_of(&signer) < Some(minimum) {
                return Err(Error::Unconfirmed);
            }
        }
        current.ok_or(Error::MissingMemberList)
    }

    /// Verifies the complete chain of a vault from storage. In vaults of an
    /// organization, only the order and the first signer are checked again: the
    /// organization may be gone, and later signers may have left it.
    pub(crate) fn reload(genesis: &Genesis, lists: &[Signed]) -> Result<MemberList, Error> {
        if genesis.organization.is_none() {
            return MemberList::advance(genesis, None, lists, None);
        }
        let (first, rest) = lists.split_first().ok_or(Error::MissingMemberList)?;
        let mut current = MemberList::verify_first(first, genesis)?;
        for signed in rest {
            let next = MemberList::decode(signed.verify(Kind::MemberList)?.0)?;
            if next.vault_id != current.vault_id {
                return Err(Error::WrongSubject);
            }
            if Some(next.number) != current.number.checked_add(1)
                || next.previous != Some(current.hash())
            {
                return Err(Error::DivergedMemberLists);
            }
            current = next;
        }
        Ok(current)
    }
}
