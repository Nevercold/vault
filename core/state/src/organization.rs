use std::cmp::Ordering;
use std::collections::BTreeSet;

use crate::cbor::{Value, optional, record};
use crate::{Error, Hash, Id, Kind, Signed, hash};

/// Length of a public X-Wing key.
const RECOVERY_KEY: usize = 1216;
const MAX_NAME: usize = 100;
const MAX_TEXT: usize = 500;
/// 30 days
const MAX_HOURS: u64 = 720;

/// First record of an organization. Its hash is the `org_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgGenesis {
    pub random: [u8; 32],
    /// Fingerprint of the first root key.
    pub root: Hash,
}

impl OrgGenesis {
    pub fn encode(&self) -> Vec<u8> {
        record([
            Value::Uint(1),
            Value::Bytes(self.random.to_vec()),
            Value::Bytes(self.root.to_vec()),
        ])
        .encode()
    }

    pub fn org_id(&self) -> Hash {
        hash(Kind::OrgGenesis, &self.encode())
    }

    pub fn verify(signed: &Signed, org_id: &Hash) -> Result<OrgGenesis, Error> {
        let (payload, signer) = signed.verify(Kind::OrgGenesis)?;
        if hash(Kind::OrgGenesis, payload) != *org_id {
            return Err(Error::WrongSubject);
        }
        let [version, random, root] = Value::decode(payload)?.fields()?;
        if version.uint()? != 1 {
            return Err(Error::Version);
        }
        let genesis = OrgGenesis {
            random: random.fixed()?,
            root: root.fixed()?,
        };
        if signer != genesis.root {
            return Err(Error::NotPermitted);
        }
        Ok(genesis)
    }
}

/// The numbers are those in a state. The order is by what a role may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrgRole {
    Member = 0,
    Admin = 1,
    Owner = 2,
    /// A service that may only add members. It cannot be in any vault.
    Confirmer = 3,
}

impl Ord for OrgRole {
    fn cmp(&self, other: &Self) -> Ordering {
        let rank = |role: &OrgRole| match role {
            OrgRole::Confirmer => 0,
            OrgRole::Member => 1,
            OrgRole::Admin => 2,
            OrgRole::Owner => 3,
        };
        rank(self).cmp(&rank(other))
    }
}

impl PartialOrd for OrgRole {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl OrgRole {
    pub fn from_uint(n: u64) -> Result<OrgRole, Error> {
        match n {
            0 => Ok(OrgRole::Member),
            1 => Ok(OrgRole::Admin),
            2 => Ok(OrgRole::Owner),
            3 => Ok(OrgRole::Confirmer),
            _ => Err(Error::Encoding),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgMember {
    pub user_id: Id,
    pub fingerprint: Hash,
    pub role: OrgRole,
}

/// Where members have to log in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgSso {
    /// Address of an OpenID provider.
    pub issuer: String,
    /// The app, as the provider knows it.
    pub client_id: String,
    /// How long a login lasts.
    pub hours: u64,
    /// Address of the server that keeps the keys of accounts which belong to
    /// the organization, if there are any.
    pub key_server: Option<String>,
}

impl OrgSso {
    fn encode(&self) -> Value {
        record([
            Value::Text(self.issuer.clone()),
            Value::Text(self.client_id.clone()),
            Value::Uint(self.hours),
            self.key_server.clone().map_or(Value::Null, Value::Text),
        ])
    }

    fn decode(value: Value) -> Result<Self, Error> {
        let [issuer, client_id, hours, key_server] = value.fields()?;
        let (Value::Text(issuer), Value::Text(client_id)) = (issuer, client_id) else {
            return Err(Error::Encoding);
        };
        Ok(OrgSso {
            issuer,
            client_id,
            hours: hours.uint()?,
            key_server: match key_server {
                Value::Null => None,
                Value::Text(address) => Some(address),
                _ => return Err(Error::Encoding),
            },
        })
    }

    fn is_valid(&self) -> bool {
        (1..=MAX_TEXT).contains(&self.issuer.len())
            && (1..=MAX_TEXT).contains(&self.client_id.len())
            && (1..=MAX_HOURS).contains(&self.hours)
            && self
                .key_server
                .as_ref()
                .is_none_or(|address| (1..=MAX_TEXT).contains(&address.len()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgState {
    pub org_id: Hash,
    pub number: u64,
    pub previous: Option<Hash>,
    /// Fingerprint of the root key.
    pub root: Hash,
    pub name: String,
    pub recovery_key: Vec<u8>,
    /// Holds the private root and recovery keys.
    pub owners_vault: Hash,
    pub allow_export: bool,
    /// Sorted by user id.
    pub members: Vec<OrgMember>,
    pub sso: Option<OrgSso>,
}

impl OrgState {
    pub fn encode(&self) -> Vec<u8> {
        let members = self.members.iter().map(|m| {
            record([
                Value::Bytes(m.user_id.to_vec()),
                Value::Bytes(m.fingerprint.to_vec()),
                Value::Uint(m.role as u64),
            ])
        });
        record([
            Value::Uint(1),
            Value::Bytes(self.org_id.to_vec()),
            Value::Uint(self.number),
            optional(self.previous.as_ref().map(|h| h.as_slice())),
            Value::Bytes(self.root.to_vec()),
            Value::Text(self.name.clone()),
            Value::Bytes(self.recovery_key.clone()),
            Value::Bytes(self.owners_vault.to_vec()),
            Value::Uint(self.allow_export.into()),
            Value::Array(members.collect()),
            self.sso.as_ref().map_or(Value::Null, OrgSso::encode),
        ])
        .encode()
    }

    pub fn hash(&self) -> Hash {
        hash(Kind::OrgState, &self.encode())
    }

    /// Decodes a state and checks everything that does not depend on its
    /// predecessor.
    pub fn decode(payload: &[u8]) -> Result<OrgState, Error> {
        let [
            version,
            org_id,
            number,
            previous,
            root,
            name,
            recovery_key,
            owners_vault,
            allow_export,
            members,
            sso,
        ] = Value::decode(payload)?.fields()?;
        if version.uint()? != 1 {
            return Err(Error::Version);
        }
        let Value::Text(name) = name else {
            return Err(Error::Encoding);
        };
        let members = members
            .array()?
            .into_iter()
            .map(|member| {
                let [user_id, fingerprint, role] = member.fields()?;
                Ok(OrgMember {
                    user_id: user_id.fixed()?,
                    fingerprint: fingerprint.fixed()?,
                    role: OrgRole::from_uint(role.uint()?)?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let state = OrgState {
            org_id: org_id.fixed()?,
            number: number.uint()?,
            previous: previous.optional()?,
            root: root.fixed()?,
            name,
            recovery_key: recovery_key.bytes()?,
            owners_vault: owners_vault.fixed()?,
            allow_export: match allow_export.uint()? {
                0 => false,
                1 => true,
                _ => return Err(Error::Encoding),
            },
            members,
            sso: match sso {
                Value::Null => None,
                value => Some(OrgSso::decode(value)?),
            },
        };
        if state.is_valid() {
            Ok(state)
        } else {
            Err(Error::InvalidOrganization)
        }
    }

    fn is_valid(&self) -> bool {
        // The root key takes part, so no member can have it.
        let fingerprints: BTreeSet<_> = self
            .members
            .iter()
            .map(|m| m.fingerprint)
            .chain([self.root])
            .collect();
        (1..=MAX_NAME).contains(&self.name.chars().count())
            && self.recovery_key.len() == RECOVERY_KEY
            && self.members.is_sorted_by(|a, b| a.user_id < b.user_id)
            && fingerprints.len() == self.members.len() + 1
            && self.owners().next().is_some()
            && self.sso.as_ref().is_none_or(OrgSso::is_valid)
    }

    pub fn role_of(&self, fingerprint: &Hash) -> Option<OrgRole> {
        self.members
            .iter()
            .find(|m| m.fingerprint == *fingerprint)
            .map(|m| m.role)
    }

    pub fn member(&self, user_id: &Id) -> Option<&OrgMember> {
        self.members.iter().find(|m| m.user_id == *user_id)
    }

    fn owners(&self) -> impl Iterator<Item = &OrgMember> {
        self.members.iter().filter(|m| m.role == OrgRole::Owner)
    }

    /// Whether more than half of the owners are among `signers`.
    fn has_majority(&self, signers: &BTreeSet<Hash>) -> bool {
        let approving = self
            .owners()
            .filter(|o| signers.contains(&o.fingerprint))
            .count();
        approving * 2 > self.owners().count()
    }

    fn check_successor(
        &self,
        next: &OrgState,
        signer: &Hash,
        approvals: &[(Hash, Hash)],
        confirmed: bool,
    ) -> Result<(), Error> {
        if Some(next.number) != self.number.checked_add(1) {
            return Err(Error::MissingOrganizationState);
        }
        if next.previous != Some(self.hash()) {
            return Err(Error::DivergedOrganization);
        }
        if next.root != self.root {
            if confirmed && *signer == next.root {
                return Ok(());
            }
            if *signer != self.root {
                return Err(Error::NotPermitted);
            }
            let hash = next.hash();
            let signers = approvals
                .iter()
                .filter(|(state, _)| *state == hash)
                .map(|(_, signer)| *signer)
                .collect();
            if confirmed || self.has_majority(&signers) {
                return Ok(());
            }
            return Err(Error::Unconfirmed);
        }
        if *signer == self.root {
            return Ok(());
        }

        // Everyone else may only change the list of members.
        let same_settings = OrgState {
            number: self.number,
            previous: self.previous,
            members: self.members.clone(),
            ..next.clone()
        } == *self;
        let role = self.role_of(signer).ok_or(Error::NotPermitted)?;
        let users: BTreeSet<Id> = self
            .members
            .iter()
            .chain(&next.members)
            .map(|m| m.user_id)
            .collect();
        let changes: Vec<_> = users
            .iter()
            .map(|id| (self.member(id), next.member(id)))
            .filter(|(old, new)| old != new)
            .collect();
        let leaves = role != OrgRole::Owner
            && matches!(changes.as_slice(), [(Some(old), None)] if old.fingerprint == *signer);
        let manages = role >= OrgRole::Admin
            && changes.iter().all(|(old, new)| {
                [old, new]
                    .into_iter()
                    .flatten()
                    .all(|m| m.role == OrgRole::Member)
            });
        let confirms = role == OrgRole::Confirmer
            && changes
                .iter()
                .all(|(old, new)| old.is_none() && new.is_some_and(|m| m.role == OrgRole::Member));
        if same_settings && (leaves || manages || confirms) {
            Ok(())
        } else {
            Err(Error::NotPermitted)
        }
    }
}

/// Signs the hash of a state with a new root key.
pub fn root_approval(state: &Hash) -> Vec<u8> {
    record([Value::Uint(1), Value::Bytes(state.to_vec())]).encode()
}

/// Returns the hash of the approved state and the signer.
pub fn verify_approval(signed: &Signed) -> Result<(Hash, Hash), Error> {
    let (payload, signer) = signed.verify(Kind::OrgRootApproval)?;
    let [version, state] = Value::decode(payload)?.fields()?;
    if version.uint()? != 1 {
        return Err(Error::Version);
    }
    Ok((state.fixed()?, signer))
}

/// The verified history of an organization.
#[derive(Debug, Clone)]
pub struct Organization {
    genesis: OrgGenesis,
    current: OrgState,
    /// All states before the current one, in order.
    earlier: Vec<OrgState>,
}

impl Organization {
    /// Verifies a chain from its first state. `approvals` are those for new
    /// root keys. `confirmed` is the hash of a state that the user got from
    /// someone they trust, such as in an invitation. It has to be part of the
    /// chain.
    pub fn open(
        org_id: &Hash,
        genesis: &Signed,
        states: &[Signed],
        approvals: &[Signed],
        confirmed: Option<&Hash>,
    ) -> Result<Self, Error> {
        let genesis = OrgGenesis::verify(genesis, org_id)?;
        let (first, _) = states
            .split_first()
            .ok_or(Error::MissingOrganizationState)?;
        let (payload, signer) = first.verify(Kind::OrgState)?;
        let current = OrgState::decode(payload)?;
        if current.org_id != *org_id {
            return Err(Error::WrongSubject);
        }
        if current.number != 1 || current.previous.is_some() {
            return Err(Error::MissingOrganizationState);
        }
        if signer != genesis.root || current.root != genesis.root {
            return Err(Error::NotPermitted);
        }
        let mut organization = Organization {
            genesis,
            current,
            earlier: Vec::new(),
        };
        organization.advance(states, approvals, confirmed)?;
        Ok(organization)
    }

    /// Rebuilds an organization from storage. All states must have been
    /// verified before they were stored. Only their order is checked again.
    pub fn from_trusted(genesis: OrgGenesis, mut states: Vec<OrgState>) -> Result<Self, Error> {
        let mut previous = None;
        for (number, state) in (1..).zip(&states) {
            if state.number != number || state.previous != previous {
                return Err(Error::DivergedOrganization);
            }
            previous = Some(state.hash());
        }
        let current = states.pop().ok_or(Error::MissingOrganizationState)?;
        Ok(Organization {
            genesis,
            current,
            earlier: states,
        })
    }

    /// The organization as it was when the state with this number was the newest
    /// one.
    pub fn until(&self, number: u64) -> Option<Organization> {
        let states = self.states().filter(|s| s.number <= number).cloned();
        let states: Vec<OrgState> = states.collect();
        Organization::from_trusted(self.genesis.clone(), states)
            .ok()
            .filter(|o| o.current.number == number)
    }

    pub fn genesis(&self) -> &OrgGenesis {
        &self.genesis
    }

    pub fn current(&self) -> &OrgState {
        &self.current
    }

    /// All states in order.
    pub fn states(&self) -> impl Iterator<Item = &OrgState> {
        self.earlier.iter().chain([&self.current])
    }

    pub fn state(&self, number: u64) -> Option<&OrgState> {
        self.states().find(|s| s.number == number)
    }

    /// Adopts all of `states`, in strictly ascending order, or none of them.
    /// States that are already known have to be the same.
    pub fn advance(
        &mut self,
        states: &[Signed],
        approvals: &[Signed],
        confirmed: Option<&Hash>,
    ) -> Result<(), Error> {
        let approvals = approvals
            .iter()
            .map(verify_approval)
            .collect::<Result<Vec<_>, _>>()?;
        let states = states
            .iter()
            .map(|signed| {
                let (payload, signer) = signed.verify(Kind::OrgState)?;
                Ok((OrgState::decode(payload)?, signer))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        // The confirmed state covers all states before it.
        let confirmed = match confirmed {
            None => 0,
            Some(hash) => self
                .states()
                .chain(states.iter().map(|(state, _)| state))
                .find(|state| state.hash() == *hash)
                .map(|state| state.number)
                .ok_or(Error::Unconfirmed)?,
        };

        let mut result = self.clone();
        let mut last = 0;
        for (next, signer) in states {
            if next.org_id != result.current.org_id {
                return Err(Error::WrongSubject);
            }
            if next.number <= last {
                return Err(Error::DivergedOrganization);
            }
            last = next.number;
            if next.number <= result.current.number {
                if result.state(next.number) != Some(&next) {
                    return Err(Error::DivergedOrganization);
                }
                continue;
            }
            let covered = next.number <= confirmed;
            result
                .current
                .check_successor(&next, &signer, &approvals, covered)?;
            let previous = std::mem::replace(&mut result.current, next);
            result.earlier.push(previous);
        }
        *self = result;
        Ok(())
    }
}
