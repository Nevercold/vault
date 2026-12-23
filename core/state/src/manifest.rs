use crate::cbor::{Value, record};
use crate::{Error, Hash, Kind, hash};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub vault_id: Hash,
    pub seq: u64,
    pub key_epoch: u64,
    /// Sorted. More than one entry only for merges.
    pub parents: Vec<Hash>,
    pub items_root: Hash,
    pub list_number: u64,
    pub list_hash: Hash,
}

impl Manifest {
    pub fn encode(&self) -> Vec<u8> {
        let parents = self.parents.iter().map(|p| Value::Bytes(p.to_vec()));
        record([
            Value::Uint(1),
            Value::Bytes(self.vault_id.to_vec()),
            Value::Uint(self.seq),
            Value::Uint(self.key_epoch),
            Value::Array(parents.collect()),
            Value::Bytes(self.items_root.to_vec()),
            Value::Uint(self.list_number),
            Value::Bytes(self.list_hash.to_vec()),
        ])
        .encode()
    }

    pub fn hash(&self) -> Hash {
        hash(Kind::Manifest, &self.encode())
    }

    /// Decodes a manifest and checks everything that does not depend on its
    /// parents.
    pub fn decode(payload: &[u8]) -> Result<Manifest, Error> {
        let [
            version,
            vault_id,
            seq,
            key_epoch,
            parents,
            items_root,
            list_number,
            list_hash,
        ] = Value::decode(payload)?.fields()?;
        if version.uint()? != 1 {
            return Err(Error::Version);
        }
        let manifest = Manifest {
            vault_id: vault_id.fixed()?,
            seq: seq.uint()?,
            key_epoch: key_epoch.uint()?,
            parents: parents
                .array()?
                .into_iter()
                .map(Value::fixed)
                .collect::<Result<_, _>>()?,
            items_root: items_root.fixed()?,
            list_number: list_number.uint()?,
            list_hash: list_hash.fixed()?,
        };
        let valid = manifest.seq >= 1
            && manifest.key_epoch >= 1
            && manifest.list_number >= 1
            && manifest.parents.is_empty() == (manifest.seq == 1)
            && manifest.parents.is_sorted_by(|a, b| a < b);
        if valid {
            Ok(manifest)
        } else {
            Err(Error::InvalidManifest)
        }
    }

    /// Checks rules M2 to M4 against all parents.
    pub(crate) fn check_parents(&self, parents: &[&Manifest]) -> Result<(), Error> {
        let Some(max_seq) = parents.iter().map(|p| p.seq).max() else {
            return Ok(());
        };
        let valid = Some(self.seq) == max_seq.checked_add(1)
            && parents.iter().all(|p| {
                self.key_epoch >= p.key_epoch
                    && self.list_number >= p.list_number
                    && self.vault_id == p.vault_id
            });
        if valid {
            Ok(())
        } else {
            Err(Error::InvalidManifest)
        }
    }
}
