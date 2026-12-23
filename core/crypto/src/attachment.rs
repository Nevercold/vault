use vault_state::cbor::Value;
use vault_state::{Hash, Id};
use zeroize::Zeroizing;

use crate::Error;
use crate::aead::{open, seal};
use crate::keys::AttachmentKey;

/// Position of a block in an attachment. Ciphertexts are bound to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockRef {
    pub vault_id: Hash,
    pub item_id: Id,
    pub attachment_id: Id,
    /// Starts at zero.
    pub number: u64,
    pub last: bool,
}

impl BlockRef {
    fn context(&self) -> Value {
        Value::Array(vec![
            Value::Text("vault/v1/attachment".into()),
            Value::Bytes(self.vault_id.to_vec()),
            Value::Bytes(self.item_id.to_vec()),
            Value::Bytes(self.attachment_id.to_vec()),
            Value::Uint(self.number),
            Value::Uint(self.last.into()),
        ])
    }
}

impl AttachmentKey {
    /// Encrypts a block. `plaintext` must already be padded.
    pub fn seal(&self, block: &BlockRef, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        seal(self.expose(), &block.context(), plaintext)
    }

    pub fn open(&self, block: &BlockRef, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        open(self.expose(), &block.context(), sealed)
    }
}
