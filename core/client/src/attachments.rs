//! Files that belong to an item. They are encrypted in blocks, which are
//! stored like items and only downloaded when someone opens the file.

use std::io::{Read, Write};

use vault_crypto::{AttachmentKey, BlockRef};
use vault_model::{Attachment, Item};
use vault_state::{Hash, Id, Role};
use zeroize::Zeroizing;

use crate::sync::fetch_blobs;
use crate::{Client, Error};

/// Largest file that can be attached, in bytes.
pub const MAX_ATTACHMENT: u64 = 100 << 20;

/// Blocks per request, so that slow connections do not run into the timeout.
const FETCH: usize = 4;

pub(crate) fn attachments(item: &Item) -> impl Iterator<Item = Attachment> {
    item.fields()
        .filter_map(|(name, value)| Attachment::from_field(name, value))
}

/// Reads until the block is full or the file ends.
fn read_block(contents: &mut dyn Read) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut block = Zeroizing::new(Vec::with_capacity(Attachment::BLOCK));
    contents
        .take(Attachment::BLOCK as u64)
        .read_to_end(&mut block)?;
    Ok(block)
}

impl Client {
    /// Encrypts a file and adds it to an item. It is uploaded with the next
    /// sync.
    pub fn add_attachment(
        &mut self,
        vault: &Hash,
        item: &Id,
        name: &str,
        contents: &mut dyn Read,
    ) -> Result<Id, Error> {
        self.require_role(vault, Role::Write)?;
        self.item(vault, item)?;
        let attachment = self.encrypt_file(vault, item, name, contents)?;
        self.edit_item(vault, item, |item| {
            item.set(
                &Attachment::field_name(&attachment.id),
                attachment.to_value(),
            )
        })?;
        Ok(attachment.id)
    }

    fn encrypt_file(
        &self,
        vault: &Hash,
        item: &Id,
        name: &str,
        contents: &mut dyn Read,
    ) -> Result<Attachment, Error> {
        let mut attachment = Attachment {
            id: vault_crypto::random()?,
            name: name.to_owned(),
            size: 0,
            key: AttachmentKey::generate()?,
            blocks: Vec::new(),
        };
        let mut block = read_block(contents)?;
        loop {
            let next = read_block(contents)?;
            attachment.size += block.len() as u64;
            if attachment.size > MAX_ATTACHMENT {
                return Err(vault_model::Error::TooLarge.into());
            }
            let position = BlockRef {
                vault_id: *vault,
                item_id: *item,
                attachment_id: attachment.id,
                number: attachment.blocks.len() as u64,
                last: next.is_empty(),
            };
            let sealed = Attachment::seal_block(&attachment.key, &position, &block)?;
            attachment.blocks.push(self.store.put_blob(&sealed)?);
            if position.last {
                return Ok(attachment);
            }
            block = next;
        }
    }

    pub fn attachment(&self, vault: &Hash, item: &Id, id: &Id) -> Result<Attachment, Error> {
        attachments(self.item(vault, item)?)
            .find(|attachment| attachment.id == *id)
            .ok_or(Error::NotFound)
    }

    /// Downloads the blocks this device does not have yet.
    pub fn fetch_attachment(&self, vault: &Hash, attachment: &Attachment) -> Result<(), Error> {
        let missing: Vec<Hash> = attachment
            .blocks
            .iter()
            .filter(|hash| !self.store.has_blob(hash))
            .copied()
            .collect();
        for hashes in missing.chunks(FETCH) {
            let token = self.state.token.as_ref();
            fetch_blobs(&*self.transport, token, &self.store, vault, hashes)?;
        }
        Ok(())
    }

    /// Decrypts a file after [`Self::fetch_attachment`].
    pub fn read_attachment(
        &self,
        vault: &Hash,
        item: &Id,
        attachment: &Attachment,
        output: &mut dyn Write,
    ) -> Result<(), Error> {
        for (number, hash) in attachment.blocks.iter().enumerate() {
            let sealed = self.store.blob(hash)?;
            output.write_all(&attachment.open_block(*vault, *item, number, &sealed)?)?;
        }
        Ok(())
    }

    /// Encrypts the files of an item again for a copy of it. Files the server
    /// has lost are left out.
    pub(crate) fn copy_attachments(
        &self,
        (vault, id, item): (&Hash, &Id, &Item),
        (new_vault, new_id): (&Hash, &Id),
    ) -> Result<Vec<Attachment>, Error> {
        let mut copies = Vec::new();
        for attachment in attachments(item) {
            match self.fetch_attachment(vault, &attachment) {
                Err(Error::Refused(vault_protocol::ErrorCode::NotFound)) => continue,
                other => other?,
            }
            let mut contents = Zeroizing::new(Vec::new());
            self.read_attachment(vault, id, &attachment, &mut *contents)?;
            copies.push(self.encrypt_file(
                new_vault,
                new_id,
                &attachment.name,
                &mut contents.as_slice(),
            )?);
        }
        Ok(copies)
    }
}
