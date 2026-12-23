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
        let members = &self.vault(vault_id)?.state.members().members;
        if members.len() == 1 {
            return Ok(BTreeMap::new());
        }
        let users = self
            .call(&api::ListMembers {
                vault_id: (*vault_id).into(),
            })?
            .users;
        // Accounts that no longer exist have no keys.
        members
            .iter()
            .filter_map(|m| Some((m, users.iter().find(|u| u.user_id.0 == m.user_id)?)))
            .map(|(m, user)| Ok((m.user_id, verify_bundle(user, &m.fingerprint)?)))
            .collect()
    }

    /// Shares a vault with a contact, or changes their role.
    pub fn share_vault(&mut self, vault_id: &Hash, email: &str, role: Role) -> Result<(), Error> {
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
        let keys = BTreeMap::from([(contact.user_id, bundle)]);
        self.change_members(vault_id, &contact.user_id, Some((member, keys)))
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
    fn change_members(
        &mut self,
        vault_id: &Hash,
        user_id: &Id,
        added: Option<(Member, BTreeMap<Id, KeyBundle>)>,
    ) -> Result<(), Error> {
        self.require_role(vault_id, Role::Manage)?;
        if self.home() == Some(*vault_id) {
            return Err(Error::HomeVault);
        }
        for _ in 0..3 {
            self.sync_vault(vault_id)?;
            let mut members = self.vault(vault_id)?.state.members().members.clone();
            members.retain(|m| m.user_id != *user_id);
            let result = match &added {
                Some((member, keys)) => {
                    members.push(member.clone());
                    let change = Change {
                        members: Some(members),
                        new_key: false,
                    };
                    self.publish_members(vault_id, change, keys)
                }
                None => {
                    let keys = self.member_keys(vault_id)?;
                    let change = Change {
                        members: Some(members),
                        new_key: true,
                    };
                    self.publish_members(vault_id, change, &keys)
                }
            };
            match result {
                Err(Error::Refused(api::ErrorCode::Conflict)) => {}
                other => return other,
            }
        }
        Err(Error::Busy)
    }
}
