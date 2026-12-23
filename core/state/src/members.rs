use std::collections::BTreeSet;

use crate::cbor::{Value, optional, record};
use crate::{Error, Hash, Id, Kind, Signed, hash};

/// First record of a private vault. Its hash is the `vault_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Genesis {
    pub random: [u8; 32],
    pub owner: Hash,
}

impl Genesis {
    pub fn encode(&self) -> Vec<u8> {
        record([
            Value::Uint(1),
            Value::Bytes(self.random.to_vec()),
            Value::Uint(0),
            Value::Bytes(self.owner.to_vec()),
        ])
        .encode()
    }

    pub fn vault_id(&self) -> Hash {
        hash(Kind::VaultGenesis, &self.encode())
    }

    pub fn verify(signed: &Signed, vault_id: &Hash) -> Result<Genesis, Error> {
        let (payload, signer) = signed.verify(Kind::VaultGenesis)?;
        if hash(Kind::VaultGenesis, payload) != *vault_id {
            return Err(Error::WrongSubject);
        }
        let value = Value::decode(payload)?;
        if matches!(&value, Value::Map(entries) if entries.contains(&(3, Value::Uint(1)))) {
            return Err(Error::Organization);
        }
        let [version, random, kind, owner] = value.fields()?;
        if version.uint()? != 1 {
            return Err(Error::Version);
        }
        if kind.uint()? != 0 {
            return Err(Error::Encoding);
        }
        let genesis = Genesis {
            random: random.fixed()?,
            owner: owner.fixed()?,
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
        record([
            Value::Uint(1),
            Value::Bytes(self.vault_id.to_vec()),
            Value::Uint(self.number),
            optional(self.previous.as_ref().map(|h| h.as_slice())),
            Value::Array(members),
        ])
        .encode()
    }

    pub fn hash(&self) -> Hash {
        hash(Kind::MemberList, &self.encode())
    }

    /// Decodes a list and checks everything that does not depend on its
    /// predecessor.
    pub fn decode(payload: &[u8]) -> Result<MemberList, Error> {
        let [version, vault_id, number, previous, members] = Value::decode(payload)?.fields()?;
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
        };

        let sorted = list.members.is_sorted_by(|a, b| a.user_id < b.user_id);
        let fingerprints: BTreeSet<_> = list.members.iter().map(|m| m.fingerprint).collect();
        let owners = list.members.iter().filter(|m| m.role == Role::Owner);
        if !sorted || fingerprints.len() != list.members.len() || owners.count() != 1 {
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
        if signer != genesis.owner || list.role_of(&genesis.owner) != Some(Role::Owner) {
            return Err(Error::NotPermitted);
        }
        Ok(list)
    }

    fn verify_successor(&self, next: MemberList, signer: &Hash) -> Result<MemberList, Error> {
        if Some(next.number) != self.number.checked_add(1) {
            return Err(Error::MissingMemberList);
        }
        if next.previous != Some(self.hash()) {
            return Err(Error::DivergedMemberLists);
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

    /// Verifies `lists`, in ascending order, and returns the newest one. Lists
    /// that are older than `known` are skipped.
    pub(crate) fn advance(
        genesis: &Genesis,
        known: Option<&MemberList>,
        lists: &[Signed],
    ) -> Result<MemberList, Error> {
        let mut current = known.cloned();
        for signed in lists {
            let Some(list) = &current else {
                current = Some(MemberList::verify_first(signed, genesis)?);
                continue;
            };
            let (payload, signer) = signed.verify(Kind::MemberList)?;
            let next = MemberList::decode(payload)?;
            if next.vault_id != list.vault_id {
                return Err(Error::WrongSubject);
            }
            if next.number == list.number && next != *list {
                return Err(Error::DivergedMemberLists);
            }
            if next.number > list.number {
                current = Some(list.verify_successor(next, &signer)?);
            }
        }
        current.ok_or(Error::MissingMemberList)
    }
}
