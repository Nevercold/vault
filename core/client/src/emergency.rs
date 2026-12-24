//! Emergency access: a contact can read some vaults after a waiting period.
//!
//! The settings are fields of the contact in the home vault. Every sync
//! compares them with what the server has, so that the contact gets new keys
//! after a rotation, and so that the server cannot add anyone.

use vault_crypto::EmergencyAccess;
use vault_model::{Attachment, Item};
use vault_protocol as api;
use vault_protocol::ErrorCode;
use vault_state::cbor::Value;
use vault_state::{Hash, Id, Signed};

use crate::organizations::is_record;
use crate::sharing::verify_bundle;
use crate::sync::fetch_blobs;
use crate::vault::{ABOUT, Change, LocalVault, verify_new};
use crate::{Client, Contact, Error, Person};

const DAYS: &str = "emergency.days";
pub(crate) const VAULTS: &str = "emergency.vaults";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmergencySettings {
    /// Length of the waiting period.
    pub days: u64,
    pub vaults: Vec<Hash>,
}

/// Someone who can get access to vaults of this user.
#[derive(Debug, Clone)]
pub struct EmergencyContact {
    pub person: Person,
    pub settings: EmergencySettings,
    /// Whether the server has the current keys for this contact.
    pub active: bool,
    /// When the contact gets access, in seconds since 1970, if they have
    /// asked for it.
    pub available_at: Option<u64>,
}

/// Access that someone else has given to this user.
#[derive(Debug, Clone)]
pub struct EmergencyOffer {
    pub owner: Person,
    /// False if the owner is not a contact with this identity.
    pub trusted: bool,
    pub days: u64,
    pub vaults: usize,
    pub available_at: Option<u64>,
}

pub(crate) fn settings(contact: &Item) -> Option<EmergencySettings> {
    let (Value::Uint(days), Value::Array(vaults)) = (contact.get(DAYS)?, contact.get(VAULTS)?)
    else {
        return None;
    };
    let vaults: Result<_, _> = vaults.iter().map(|id| id.clone().fixed()).collect();
    Some(EmergencySettings {
        days: *days,
        vaults: vaults.ok()?,
    })
}

fn read(entry: &api::EmergencyEntry) -> Result<(EmergencyAccess, Hash), Error> {
    Ok(EmergencyAccess::read(&Signed::decode(&entry.data.0)?)?)
}

impl Client {
    /// What the server should have for a contact. Vaults the user no longer
    /// owns are left out.
    fn desired_access(&self, contact: &Contact) -> Option<EmergencyAccess> {
        let settings = contact.emergency.as_ref()?;
        let own = self.fingerprint();
        let vaults = settings.vaults.iter().filter_map(|id| {
            let vault = self.vaults.get(id)?;
            let (epoch, _) = vault.key().ok()?;
            (vault.available && vault.owner() == Some(&own)).then_some((*id, epoch))
        });
        Some(EmergencyAccess {
            owner: self.user_id(),
            contact: contact.person.user_id,
            fingerprint: contact.person.fingerprint,
            days: settings.days,
            vaults: vaults.collect(),
        })
    }

    fn given_entry(&self, contact: &Id) -> Option<&api::EmergencyEntry> {
        let given = &self.state.emergency.given;
        given.iter().find(|entry| entry.user.user_id.0 == *contact)
    }

    fn is_current(&self, access: &EmergencyAccess) -> bool {
        self.given_entry(&access.contact)
            .and_then(|entry| read(entry).ok())
            .is_some_and(|(theirs, signer)| theirs == *access && signer == self.fingerprint())
    }

    pub fn emergency_contacts(&self) -> Vec<EmergencyContact> {
        self.contacts()
            .into_iter()
            .filter_map(|contact| {
                let access = self.desired_access(&contact)?;
                let entry = self.given_entry(&access.contact);
                Some(EmergencyContact {
                    active: self.is_current(&access),
                    available_at: entry.and_then(|entry| entry.available_at),
                    settings: contact.emergency?,
                    person: contact.person,
                })
            })
            .collect()
    }

    pub fn emergency_offers(&self) -> Vec<EmergencyOffer> {
        let contacts = self.contacts();
        let received = self.state.emergency.received.iter();
        received
            .filter_map(|entry| {
                let (access, signer) = read(entry).ok()?;
                let owner = Person {
                    email: entry.user.email.clone(),
                    user_id: entry.user.user_id.0,
                    fingerprint: signer,
                };
                if access.owner != owner.user_id || access.fingerprint != self.fingerprint() {
                    return None;
                }
                Some(EmergencyOffer {
                    trusted: contacts.iter().any(|c| {
                        c.person.user_id == owner.user_id && c.person.fingerprint == signer
                    }),
                    owner,
                    days: access.days,
                    vaults: access.vaults.len(),
                    available_at: entry.available_at,
                })
            })
            .collect()
    }

    /// Changes or ends the emergency access of a contact. Vaults they lose
    /// get a new key, because the server may already have given them access.
    pub fn set_emergency_access(
        &mut self,
        user_id: &Id,
        settings: Option<EmergencySettings>,
    ) -> Result<(), Error> {
        let home = self.home().ok_or(Error::NotFound)?;
        let contacts = self.contacts();
        let contact = contacts
            .iter()
            .find(|c| c.person.user_id == *user_id)
            .ok_or(Error::UnverifiedContact)?;
        if settings.is_none() && contact.emergency.is_none() {
            return Ok(());
        }
        let own = self.fingerprint();
        for id in settings.iter().flat_map(|s| &s.vaults) {
            if self.vault(id)?.owner() != Some(&own) {
                return Err(Error::NotPermitted);
            }
        }
        let mut lost = match &contact.emergency {
            Some(old) => old.vaults.clone(),
            None => Vec::new(),
        };
        self.write(&home, contact.item_id, |item| {
            if let Some(settings) = &settings {
                let vaults = settings.vaults.iter().map(|id| Value::Bytes(id.to_vec()));
                item.set(DAYS, Value::Uint(settings.days))?;
                item.set(VAULTS, Value::Array(vaults.collect()))
            } else {
                item.remove(DAYS)?;
                item.remove(VAULTS)
            }
        })?;
        self.sync_all()?;
        if let Some(settings) = settings {
            lost.retain(|id| !settings.vaults.contains(id));
        }
        for id in lost {
            if self.vaults.contains_key(&id) {
                self.rotate_key(&id)?;
            }
        }
        self.sync_emergency()
    }

    fn rotate_key(&mut self, vault_id: &Hash) -> Result<(), Error> {
        for _ in 0..3 {
            self.sync_vault(vault_id)?;
            let keys = self.member_keys(vault_id)?;
            let change = Change {
                members: None,
                new_key: true,
                root: None,
            };
            match self.publish_members(vault_id, change, &keys) {
                Err(Error::Refused(ErrorCode::Conflict)) => {}
                other => return other,
            }
        }
        Err(Error::Busy)
    }

    /// Brings the server in line with the settings. Contacts it cannot be
    /// done for are not [`EmergencyContact::active`].
    pub(crate) fn sync_emergency(&mut self) -> Result<(), Error> {
        self.state.emergency = match self.call(&api::ListEmergency {}) {
            // Older servers do not know this.
            Err(Error::Response) => return Ok(()),
            other => other?,
        };
        let access: Vec<(String, EmergencyAccess)> = self
            .contacts()
            .iter()
            .filter_map(|c| Some((c.person.email.clone(), self.desired_access(c)?)))
            .collect();

        let mut changed = false;
        for entry in &self.state.emergency.given {
            let contact_id = entry.user.user_id;
            if access.iter().all(|(_, a)| a.contact != contact_id.0) {
                self.call(&api::DeleteEmergency { contact_id })?;
                changed = true;
            }
        }
        for (email, access) in &access {
            if self.is_current(access) {
                continue;
            }
            match self.give_access(email, access) {
                Ok(()) => changed = true,
                Err(Error::Network(e)) => return Err(Error::Network(e)),
                Err(_) => {}
            }
        }
        if changed {
            self.state.emergency = self.call(&api::ListEmergency {})?;
        }
        self.save()
    }

    fn give_access(&self, email: &str, access: &EmergencyAccess) -> Result<(), Error> {
        let user = self.call(&api::FindUser {
            email: email.to_owned(),
        })?;
        let bundle =
            verify_bundle(&user, &access.fingerprint).map_err(|_| Error::ChangedIdentity)?;
        let keys = access
            .vaults
            .iter()
            .map(|(id, _)| Ok(self.vault(id)?.key()?.1))
            .collect::<Result<Vec<_>, Error>>()?;
        let signed = access.seal(&self.identity, &bundle, &keys)?;
        self.call(&api::PutEmergency {
            data: signed.encode().into(),
        })?;
        Ok(())
    }

    /// Denies a request. The contact can ask again.
    pub fn refuse_emergency_access(&mut self, contact: &Id) -> Result<(), Error> {
        self.call(&api::RefuseEmergency {
            contact_id: (*contact).into(),
        })?;
        self.sync_emergency()
    }

    /// Starts the waiting period.
    pub fn request_emergency_access(&mut self, owner: &Id) -> Result<(), Error> {
        self.call(&api::RequestEmergency {
            owner_id: (*owner).into(),
        })?;
        self.sync_emergency()
    }

    /// Copies all items into new vaults after the waiting period. Returns
    /// their ids.
    pub fn use_emergency_access(&mut self, owner: &Id) -> Result<Vec<Hash>, Error> {
        self.sync_emergency()?;
        let contacts = self.contacts();
        let person = contacts
            .iter()
            .find(|c| c.person.user_id == *owner)
            .map(|c| &c.person)
            .ok_or(Error::UnverifiedContact)?;
        let received = &self.state.emergency.received;
        let entry = received
            .iter()
            .find(|entry| entry.user.user_id.0 == *owner)
            .ok_or(Error::NotFound)?;
        let signed = Signed::decode(&entry.data.0)?;
        let (access, keys) = EmergencyAccess::open(
            &signed,
            (owner, &person.fingerprint),
            (&self.user_id(), &self.identity),
        )?;

        // Everything is read before anything is created.
        let mut vaults = Vec::new();
        for ((id, epoch), key) in access.vaults.iter().zip(keys) {
            let remote = self.call(&api::Pull {
                vault_id: (*id).into(),
                known: None,
                list_number: 0,
            })?;
            if verify_new(id, &remote, None, |_| false)?.genesis().owner != person.fingerprint {
                return Err(Error::ChangedIdentity);
            }
            let fetch = |hashes: &[Hash]| {
                let token = self.state.token.as_ref();
                fetch_blobs(&*self.transport, token, &self.store, id, hashes)
            };
            let find_key = |current: u64, _: &_| {
                if current == *epoch {
                    Ok(key)
                } else {
                    Err(Error::Busy)
                }
            };
            vaults.push(LocalVault::open_with(
                &self.store,
                id,
                &remote,
                None,
                |_| false,
                find_key,
                fetch,
            )?);
        }

        let mut created = Vec::new();
        for vault in vaults {
            let id = *vault.id();
            let title = vault.item(&ABOUT).and_then(|item| item.text("title"));
            let name = format!("{} – {}", person.email, title.unwrap_or_default());
            let new = self.create_vault(&name)?;
            for (item_id, item, deleted_at) in vault.items() {
                if deleted_at.is_some() || is_record(item) {
                    continue;
                }
                let copy_id = self.create_item(&new, |copy| {
                    item.fields()
                        .filter(|(name, _)| !Attachment::is_field(name))
                        .try_for_each(|(name, value)| copy.set(name, value.clone()))
                })?;
                let files = self.copy_attachments((&id, item_id, item), (&new, &copy_id))?;
                self.edit_item(&new, &copy_id, |copy| {
                    files.iter().try_for_each(|file| {
                        copy.set(&Attachment::field_name(&file.id), file.to_value())
                    })
                })?;
            }
            created.push(new);
        }
        self.collect_garbage()?;
        Ok(created)
    }
}
