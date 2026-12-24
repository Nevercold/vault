use vault_crypto::{AttachmentKey, BlockRef};
use vault_state::cbor::{Value, record};
use vault_state::{Hash, Id};
use zeroize::Zeroizing;

use crate::Error;
use crate::padding::{MAX_BLOCK, PREFIX, pad, unpad};

const PREFIX_NAME: &str = "attachment.";

/// A file that belongs to an item. Its contents are stored as separate
/// encrypted blocks.
#[derive(Debug, Clone)]
pub struct Attachment {
    pub id: Id,
    pub name: String,
    /// Length of the contents in bytes.
    pub size: u64,
    pub key: AttachmentKey,
    /// Hashes of the encrypted blocks. There is at least one.
    pub blocks: Vec<Hash>,
}

impl Attachment {
    /// Bytes of the file in each block except for the last one.
    pub const BLOCK: usize = MAX_BLOCK - PREFIX;

    pub fn field_name(id: &Id) -> String {
        let id: String = id.iter().map(|b| format!("{b:02x}")).collect();
        format!("{PREFIX_NAME}{id}")
    }

    pub fn is_field(name: &str) -> bool {
        name.starts_with(PREFIX_NAME)
    }

    pub fn to_value(&self) -> Value {
        let blocks = self.blocks.iter().map(|hash| Value::Bytes(hash.to_vec()));
        record([
            Value::Text(self.name.clone()),
            Value::Uint(self.size),
            Value::Bytes(self.key.expose().to_vec()),
            Value::Array(blocks.collect()),
        ])
    }

    /// Reads a field. Returns `None` if it is not an attachment, or one of an
    /// unknown format.
    pub fn from_field(name: &str, value: &Value) -> Option<Attachment> {
        let id = u128::from_str_radix(name.strip_prefix(PREFIX_NAME)?, 16).ok()?;
        let id = id.to_be_bytes();
        let [Value::Text(file), Value::Uint(size), key, blocks] = value.clone().fields().ok()?
        else {
            return None;
        };
        let blocks: Result<Vec<Hash>, _> = blocks
            .array()
            .ok()?
            .into_iter()
            .map(|hash| hash.fixed())
            .collect();
        let blocks = blocks.ok()?;
        let expected = size.div_ceil(Self::BLOCK as u64).max(1);
        if Self::field_name(&id) != name || blocks.len() as u64 != expected {
            return None;
        }
        Some(Attachment {
            id,
            name: file,
            size,
            key: AttachmentKey::from_bytes(key.fixed().ok()?),
            blocks,
        })
    }

    pub fn seal_block(
        key: &AttachmentKey,
        position: &BlockRef,
        content: &[u8],
    ) -> Result<Vec<u8>, Error> {
        Ok(key.seal(position, &pad(content, MAX_BLOCK)?)?)
    }

    /// Decrypts a block. The caller has checked its hash.
    pub fn open_block(
        &self,
        vault_id: Hash,
        item_id: Id,
        number: usize,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let last = number + 1 == self.blocks.len();
        let position = BlockRef {
            vault_id,
            item_id,
            attachment_id: self.id,
            number: number as u64,
            last,
        };
        let padded = self.key.open(&position, sealed)?;
        let content = unpad(&padded, MAX_BLOCK)?;
        let expected = if last {
            self.size - (number * Self::BLOCK) as u64
        } else {
            Self::BLOCK as u64
        };
        if content.len() as u64 != expected {
            return Err(Error::InvalidItem);
        }
        Ok(Zeroizing::new(content.to_vec()))
    }
}
