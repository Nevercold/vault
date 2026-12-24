use std::collections::BTreeSet;

use crate::cbor::{Value, optional, record};
use crate::{Error, Hash, Id, Kind, Signed, hash};

const MAX_DEVICES: usize = 200;
const MAX_PUBLIC_KEY: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub id: Id,
    /// P-256 public key of the device.
    pub public_key: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountState {
    pub user_id: Id,
    pub number: u64,
    pub previous: Option<Hash>,
    pub identity: Hash,
    pub opaque_level: u64,
    /// `None` for accounts without a master password.
    pub opaque_record: Option<Hash>,
    pub recovery_record: Hash,
    pub min_format: u64,
    /// Sorted by id.
    pub devices: Vec<Device>,
}

impl AccountState {
    pub fn encode(&self) -> Vec<u8> {
        let devices = self.devices.iter().map(|d| {
            record([
                Value::Bytes(d.id.to_vec()),
                Value::Bytes(d.public_key.clone()),
            ])
        });
        record([
            Value::Uint(1),
            Value::Bytes(self.user_id.to_vec()),
            Value::Uint(self.number),
            optional(self.previous.as_ref().map(|h| h.as_slice())),
            Value::Bytes(self.identity.to_vec()),
            Value::Uint(self.opaque_level),
            optional(self.opaque_record.as_ref().map(|h| h.as_slice())),
            Value::Bytes(self.recovery_record.to_vec()),
            Value::Uint(self.min_format),
            Value::Array(devices.collect()),
        ])
        .encode()
    }

    pub fn hash(&self) -> Hash {
        hash(Kind::AccountState, &self.encode())
    }

    fn verify(signed: &Signed) -> Result<AccountState, Error> {
        let (payload, signer) = signed.verify(Kind::AccountState)?;
        let state = AccountState::decode(payload)?;
        if state.identity != signer {
            return Err(Error::NotPermitted);
        }
        Ok(state)
    }

    pub fn decode(payload: &[u8]) -> Result<AccountState, Error> {
        let [
            version,
            user_id,
            number,
            previous,
            identity,
            opaque_level,
            opaque_record,
            recovery_record,
            min_format,
            devices,
        ] = Value::decode(payload)?.fields()?;
        if version.uint()? != 1 {
            return Err(Error::Version);
        }
        let devices = devices
            .array()?
            .into_iter()
            .map(|device| {
                let [id, public_key] = device.fields()?;
                Ok(Device {
                    id: id.fixed()?,
                    public_key: public_key.bytes()?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let state = AccountState {
            user_id: user_id.fixed()?,
            number: number.uint()?,
            previous: previous.optional()?,
            identity: identity.fixed()?,
            opaque_level: opaque_level.uint()?,
            opaque_record: opaque_record.optional()?,
            recovery_record: recovery_record.fixed()?,
            min_format: min_format.uint()?,
            devices,
        };
        let mut keys = state.devices.iter().map(|device| &device.public_key);
        if !state.devices.is_sorted_by(|a, b| a.id < b.id)
            || state.devices.len() > MAX_DEVICES
            || keys.any(|key| key.len() > MAX_PUBLIC_KEY)
        {
            return Err(Error::InvalidAccountState);
        }
        Ok(state)
    }
}

/// The verified history of an account's own state.
#[derive(Debug, Clone)]
pub struct AccountChain {
    current: AccountState,
    removed: BTreeSet<Id>,
}

impl AccountChain {
    /// Verifies a chain from its first state. `identity` is the fingerprint the
    /// client derived from its own private key.
    pub fn open(user_id: &Id, identity: &Hash, states: &[Signed]) -> Result<Self, Error> {
        let (first, rest) = states.split_first().ok_or(Error::InvalidAccountState)?;
        let first = AccountState::verify(first)?;
        if first.user_id != *user_id || first.identity != *identity {
            return Err(Error::WrongSubject);
        }
        if first.number != 1 || first.previous.is_some() {
            return Err(Error::InvalidAccountState);
        }
        let mut chain = AccountChain {
            current: first,
            removed: BTreeSet::new(),
        };
        chain.advance(rest)?;
        Ok(chain)
    }

    pub fn current(&self) -> &AccountState {
        &self.current
    }

    /// Adopts all of `states` or none of them.
    pub fn advance(&mut self, states: &[Signed]) -> Result<(), Error> {
        let mut chain = self.clone();
        for signed in states {
            chain.step(AccountState::verify(signed)?)?;
        }
        *self = chain;
        Ok(())
    }

    fn step(&mut self, next: AccountState) -> Result<(), Error> {
        let old = &self.current;
        if next.user_id != old.user_id || next.identity != old.identity {
            return Err(Error::WrongSubject);
        }
        let devices_valid = next.devices.iter().all(|device| {
            !self.removed.contains(&device.id)
                && old
                    .devices
                    .iter()
                    .all(|o| o.id != device.id || o.public_key == device.public_key)
        });
        let valid = Some(next.number) == old.number.checked_add(1)
            && next.previous == Some(old.hash())
            && next.opaque_level >= old.opaque_level
            && next.min_format >= old.min_format
            && devices_valid;
        if !valid {
            return Err(Error::InvalidAccountState);
        }
        let remaining: BTreeSet<Id> = next.devices.iter().map(|d| d.id).collect();
        let removed = old.devices.iter().map(|d| d.id);
        self.removed
            .extend(removed.filter(|id| !remaining.contains(id)));
        self.current = next;
        Ok(())
    }
}
