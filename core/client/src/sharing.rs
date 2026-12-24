use std::collections::BTreeMap;

use vault_crypto::KeyBundle;
use vault_protocol as api;
use vault_state::cbor::Value;
use vault_state::{Hash, Id, Kind, Member, Role, Signed};

use crate::vault::{Change, bytes};
use crate::{Client, EmergencySettings, Error, emergency};

/// Someone the server knows. The user has to compare the fingerprint with
/// them through another channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    pub email: String,
    pub user_id: Id,
    pub fingerprint: Hash,
}

/// Someone whose identity the user has verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    pub item_id: Id,
    pub person: Person,
    pub emergency: Option<EmergencySettings>,
    /// Fingerprints that were replaced by the current one.
    pub(crate) previous: Vec<Hash>,
}

pub(crate) fn verify_bundle(user: &api::User, fingerprint: &Hash) -> Result<KeyBundle, Error> {
    let bundle = Signed::decode(&user.key_bundle.0)?;
    Ok(KeyBundle::verify(&bundle, &user.user_id.0, fingerprint, 1)?)
}

impl Client {
    pub fn find_person(&self, email: &str) -> Result<Person, Error> {
        let user = self.find_user(email)?;
        let bundle = Signed::decode(&user.key_bundle.0)?;
        let (_, fingerprint) = bundle.verify(Kind::KeyBundle)?;
        verify_bundle(&user, &fingerprint)?;
        Ok(Person {
            email: email.trim().to_lowercase(),
            user_id: user.user_id.0,
            fingerprint,
        })
    }

    fn find_user(&self, email: &str) -> Result<api::User, Error> {
        self.call(&api::FindUser {
            email: email.to_owned(),
        })
    }

    /// Contacts are items in the home vault, so all devices share them.
    pub fn contacts(&self) -> Vec<Contact> {
        let Some(home) = self.home().and_then(|id| self.vaults.get(&id)) else {
            return Vec::new();
        };
        home.items()
            .filter(|(_, item, deleted_at)| {
                deleted_at.is_none() && item.text("type") == Some("contact")
            })
            .filter_map(|(id, item, _)| {
                Some(Contact {
                    item_id: *id,
                    person: Person {
                        email: item.text("email")?.to_owned(),
                        user_id: bytes(item, "user_id")?,
                        fingerprint: bytes(item, "fingerprint")?,
                    },
                    emergency: emergency::settings(item),
                    previous: item
                        .history("fingerprint")
                        .filter_map(|(_, value)| value.clone().fixed().ok())
                        .collect(),
                })
            })
            .collect()
    }

    /// Trusts a person after the user has compared the fingerprint. Replaces
    /// an older identity of the same person.
    pub fn add_contact(&mut self, person: &Person) -> Result<(), Error> {
        let home = self.home().ok_or(Error::NotFound)?;
        let existing = self
            .contacts()
            .into_iter()
            .find(|c| c.person.user_id == person.user_id || c.person.email == person.email);
        let id = match existing {
            Some(contact) => contact.item_id,
            None => vault_crypto::random()?,
        };
        self.write(&home, id, |item| {
            item.set_text("type", "contact")?;
            item.set_text("email", &person.email)?;
            item.set("user_id", Value::Bytes(person.user_id.to_vec()))?;
            item.set("fingerprint", Value::Bytes(person.fingerprint.to_vec()))
        })
    }

    pub fn remove_contact(&mut self, contact: &Contact) -> Result<(), Error> {
        let home = self.home().ok_or(Error::NotFound)?;
        if contact.emergency.is_some() {
            self.set_emergency_access(&contact.person.user_id, None)?;
        }
        self.delete_item(&home, &contact.item_id)
    }

    pub(crate) fn is_trusted(&self, fingerprint: &Hash) -> bool {
        let contacts = self.contacts();
        contacts
            .iter()
            .any(|c| c.person.fingerprint == *fingerprint)
    }

    /// Encryption keys of all members, checked against the member list.
    pub(crate) fn member_keys(&self, vault_id: &Hash) -> Result<BTreeMap<Id, KeyBundle>, Error> {
        self.keys_for(vault_id, &self.vault(vault_id)?.state.members().members)
    }

    /// Like [`Self::member_keys`], for a list that is not published yet.
    pub(crate) fn keys_for(
        &self,
        vault_id: &Hash,
        members: &[Member],
    ) -> Result<BTreeMap<Id, KeyBundle>, Error> {
        if members.len() == 1 {
            return Ok(BTreeMap::new());
        }
        let users = self
            .call(&api::ListMembers {
                vault_id: (*vault_id).into(),
            })?
            .users;
        // Accounts that no longer exist have no keys, and people with a new
        // identity get none until someone has verified it.
        Ok(members
            .iter()
            .filter_map(|m| Some((m, users.iter().find(|u| u.user_id.0 == m.user_id)?)))
            .filter_map(|(m, user)| Some((m.user_id, verify_bundle(user, &m.fingerprint).ok()?)))
            .collect())
    }

    /// Shares a vault with a contact, or changes their role.
    pub fn share_vault(&mut self, vault_id: &Hash, email: &str, role: Role) -> Result<(), Error> {
        if self.vault(vault_id)?.owner().is_none() {
            return Err(Error::NotPermitted);
        }
        let email = email.trim().to_lowercase();
        let contact = self
            .contacts()
            .into_iter()
            .find(|c| c.person.email == email)
            .ok_or(Error::UnverifiedContact)?
            .person;
        let user = self.find_user(&email)?;
        if user.user_id.0 != contact.user_id {
            return Err(Error::ChangedIdentity);
        }
        let bundle =
            verify_bundle(&user, &contact.fingerprint).map_err(|_| Error::ChangedIdentity)?;

        let member = Member {
            user_id: contact.user_id,
            fingerprint: contact.fingerprint,
            role,
        };
        self.change_members(vault_id, &contact.user_id, Some((member, bundle)))
    }

    /// Whether the user has verified a newer identity of this person.
    pub(crate) fn is_outdated(&self, fingerprint: &Hash) -> bool {
        self.contacts()
            .iter()
            .any(|c| c.person.fingerprint != *fingerprint && c.previous.contains(fingerprint))
    }

    /// Gives contacts access with their new identity once the user has
    /// verified it. The vaults get new keys, because someone else may have the
    /// old identity. Vaults with problems are tried again with the next sync.
    pub(crate) fn renew_members(&mut self) -> Result<(), Error> {
        let own = self.fingerprint();
        let contacts = self.contacts();
        let mut outdated = Vec::new();
        for (id, vault) in self.vaults.iter() {
            if !vault.available || vault.owner().is_none() {
                continue;
            }
            let role = vault.role(&own);
            for member in &vault.state.members().members {
                // An unknown identity may be newer than the one verified here.
                let contact = contacts.iter().find(|c| {
                    c.person.user_id == member.user_id
                        && c.person.fingerprint != member.fingerprint
                        && c.previous.contains(&member.fingerprint)
                });
                if let Some(contact) = contact
                    && member.role != Role::Owner
                    && (role == Some(Role::Owner)
                        || role == Some(Role::Manage) && member.role < Role::Manage)
                {
                    outdated.push((*id, contact.person.email.clone(), member.role));
                }
            }
        }
        for (id, email, role) in outdated {
            if let Err(Error::Network(e)) = self.share_vault(&id, &email, role) {
                return Err(Error::Network(e));
            }
        }
        Ok(())
    }

    /// Contacts whose identity on the server is not the verified one. The user
    /// has to compare fingerprints again.
    pub(crate) fn changed_contacts(&self, invitations: &[Hash]) -> Result<Vec<Person>, Error> {
        let shared = self
            .vaults
            .iter()
            .filter(|(_, vault)| vault.available && vault.state.members().members.len() > 1);
        let mut users: Vec<api::User> = Vec::new();
        for id in shared.map(|(id, _)| id).chain(invitations) {
            let request = api::ListMembers {
                vault_id: (*id).into(),
            };
            match self.call(&request) {
                Ok(members) => users.extend(members.users),
                Err(Error::Network(e)) => return Err(Error::Network(e)),
                Err(_) => {}
            }
        }
        let emergency = &self.state.emergency;
        let entries = emergency.given.iter().chain(&emergency.received);
        users.extend(entries.map(|entry| entry.user.clone()));

        let contacts = self.contacts();
        let changed: BTreeMap<Id, Person> = users
            .iter()
            .filter_map(|user| {
                let contact = contacts
                    .iter()
                    .find(|c| c.person.user_id == user.user_id.0)?;
                let bundle = Signed::decode(&user.key_bundle.0).ok()?;
                let (_, fingerprint) = bundle.verify(Kind::KeyBundle).ok()?;
                (fingerprint != contact.person.fingerprint).then(|| {
                    let person = Person {
                        fingerprint,
                        ..contact.person.clone()
                    };
                    (person.user_id, person)
                })
            })
            .collect();
        Ok(changed.into_values().collect())
    }

    /// Removes a member and replaces the key of the vault. They may have kept
    /// a copy of everything they could read before.
    pub fn remove_member(&mut self, vault_id: &Hash, user_id: &Id) -> Result<(), Error> {
        if *user_id == self.user_id() {
            return Err(Error::NotPermitted);
        }
        self.change_members(vault_id, user_id, None)
    }

    /// Replaces the entry of a user in the member list, or removes it.
    pub(crate) fn change_members(
        &mut self,
        vault_id: &Hash,
        user_id: &Id,
        added: Option<(Member, KeyBundle)>,
    ) -> Result<(), Error> {
        self.require_role(vault_id, Role::Manage)?;
        if self.home() == Some(*vault_id) {
            return Err(Error::HomeVault);
        }
        for _ in 0..3 {
            self.sync_vault(vault_id)?;
            // The new list names the newest state of the organization. After
            // that, nobody would notice who has left before.
            match self.renew_org_vault(vault_id) {
                Err(Error::Refused(api::ErrorCode::Conflict)) => continue,
                other => other?,
            }
            let mut members = self.vault(vault_id)?.state.members().members.clone();
            let old = members.iter().position(|m| m.user_id == *user_id);
            let old = old.map(|index| members.remove(index));
            // Someone else may have the old identity.
            let new_key = match (&old, &added) {
                (Some(old), Some((new, _))) => old.fingerprint != new.fingerprint,
                (_, added) => added.is_none(),
            };
            let mut keys = if new_key {
                self.member_keys(vault_id)?
            } else {
                BTreeMap::new()
            };
            if let Some((member, bundle)) = &added {
                members.push(member.clone());
                keys.insert(member.user_id, bundle.clone());
            }
            let change = Change {
                members: Some(members),
                new_key,
                root: None,
            };
            match self.publish_members(vault_id, change, &keys) {
                Err(Error::Refused(api::ErrorCode::Conflict)) => {}
                other => return other,
            }
        }
        Err(Error::Busy)
    }
}
