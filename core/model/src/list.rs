use std::collections::BTreeMap;

use vault_crypto::VaultKey;
use vault_state::cbor::{Value, record};
use vault_state::{Hash, Id};

use crate::Error;
use crate::padding::{MAX_LIST, pad, unpad};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub revision: u64,
    /// SHA-256 of the blob.
    pub blob: Hash,
    /// Time of deletion in milliseconds.
    pub deleted_at: Option<u64>,
}

/// All items of a vault. The manifest commits to its ciphertext.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ItemList {
    pub entries: BTreeMap<Id, Entry>,
}

impl ItemList {
    pub fn encode(&self) -> Vec<u8> {
        let entries = self.entries.iter().map(|(item_id, entry)| {
            record([
                Value::Bytes(item_id.to_vec()),
                Value::Uint(entry.revision),
                Value::Bytes(entry.blob.to_vec()),
                entry.deleted_at.map_or(Value::Null, Value::Uint),
            ])
        });
        record([Value::Uint(1), Value::Array(entries.collect())]).encode()
    }

    pub fn decode(input: &[u8]) -> Result<ItemList, Error> {
        let [version, items] = Value::decode(input)?.fields()?;
        if version.uint()? != 1 {
            return Err(vault_state::Error::Version.into());
        }
        let mut entries = BTreeMap::new();
        for item in items.array()? {
            let [item_id, revision, blob, deleted_at] = item.fields()?;
            let item_id: Id = item_id.fixed()?;
            let entry = Entry {
                revision: revision.uint()?,
                blob: blob.fixed()?,
                deleted_at: match deleted_at {
                    Value::Null => None,
                    other => Some(other.uint()?),
                },
            };
            let sorted = entries
                .last_key_value()
                .is_none_or(|(last, _)| *last < item_id);
            if !sorted || entry.revision == 0 {
                return Err(Error::InvalidList);
            }
            entries.insert(item_id, entry);
        }
        Ok(ItemList { entries })
    }

    /// Returns the ciphertext and its hash, which goes into the manifest.
    pub fn seal(
        &self,
        key: &VaultKey,
        vault_id: &Hash,
        seq: u64,
    ) -> Result<(Vec<u8>, Hash), Error> {
        let padded = pad(&self.encode(), MAX_LIST)?;
        let sealed = vault_crypto::seal_list(key, vault_id, seq, &padded)?;
        let root = vault_crypto::blob_hash(&sealed);
        Ok((sealed, root))
    }

    /// `root` is the value from the verified manifest.
    pub fn open(
        sealed: &[u8],
        root: &Hash,
        key: &VaultKey,
        vault_id: &Hash,
        seq: u64,
    ) -> Result<ItemList, Error> {
        if vault_crypto::blob_hash(sealed) != *root {
            return Err(Error::HashMismatch);
        }
        let padded = vault_crypto::open_list(key, vault_id, seq, sealed)?;
        ItemList::decode(unpad(&padded, MAX_LIST)?)
    }
}

/// What to do with one item when two lists are merged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    Keep(Entry),
    /// Drop the entry.
    Remove,
    /// Both sides were edited. The contents have to be merged.
    Merge {
        ours: Entry,
        theirs: Entry,
    },
}

/// Compares two lists item by item. `base` is the last common state.
pub fn resolve(
    base: Option<&ItemList>,
    ours: &ItemList,
    theirs: &ItemList,
) -> BTreeMap<Id, Resolution> {
    let ids = ours.entries.keys().chain(theirs.entries.keys());
    ids.map(|id| {
        let resolution = resolve_entry(
            base.map(|list| list.entries.get(id)),
            ours.entries.get(id),
            theirs.entries.get(id),
        );
        (*id, resolution)
    })
    .collect()
}

fn resolve_entry(
    base: Option<Option<&Entry>>,
    ours: Option<&Entry>,
    theirs: Option<&Entry>,
) -> Resolution {
    let one_side =
        |entry: Option<&Entry>| entry.map_or(Resolution::Remove, |e| Resolution::Keep(*e));
    if ours == theirs || base == Some(theirs) {
        return one_side(ours);
    }
    if base == Some(ours) {
        return one_side(theirs);
    }
    match (ours, theirs) {
        (Some(ours), Some(theirs)) => match (ours.deleted_at, theirs.deleted_at) {
            (None, None) => Resolution::Merge {
                ours: *ours,
                theirs: *theirs,
            },
            (None, Some(_)) => Resolution::Keep(*ours),
            (Some(_), None) => Resolution::Keep(*theirs),
            (Some(_), Some(_)) => {
                let rank = |e: &Entry| (e.revision, e.blob, e.deleted_at);
                Resolution::Keep(if rank(ours) >= rank(theirs) {
                    *ours
                } else {
                    *theirs
                })
            }
        },
        (entry, None) | (None, entry) => one_side(entry),
    }
}
