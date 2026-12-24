# Items v1

Draft 0, not reviewed.

## 1. Clocks

Every write to a field carries a hybrid logical clock:

```cddl
clock = (millis: u, counter: u, device_id: id)
```

Clocks are compared in this order. `millis` is limited to 2^48 - 1 and `counter` to 2^32 - 1. Larger values are rejected.

A device writes with a clock that is higher than all it has seen. It ignores clocks that are more than 24 hours ahead of its own time. Otherwise a member of a shared vault could make the clocks of all others run out. When it changes a field that has such a write, it first gives the write a clock of its own.

For a new write, a device takes the larger of its own time and the largest `millis` it has seen. If that equals the largest one seen, it uses the largest `counter` seen for it plus one, otherwise zero. An edit made after seeing another edit therefore always wins, even if the device's own time is behind.

## 2. Item

An item is a set of named fields. Each field keeps its writes.

```cddl
item  = { 1: 1, 2: [* field] }                       ; sorted by name, no duplicates
field = { 1: tstr, 2: [+ write] }                    ; ascending clocks, no duplicates
write = { 1: u, 2: u, 3: id, 4: value }              ; millis, counter, device_id, value
```

- The write with the highest clock is the current value. `null` means the field was removed.
- Older writes are the history. Clients keep the 20 newest writes per field besides the current one.
- Values are any CBOR value allowed by the state model. Names are sorted by their UTF-8 bytes.
- Clients keep fields they do not know.

### Merge

The merge of two versions is the union of their writes, cut to the 21 newest per field. For [passkeys](#passkeys), other writes are kept. If two writes have the same clock and different values, the one with the larger encoding in byte order is kept. The merge is commutative, associative and idempotent, so all devices reach the same result in any order.

### Field names

Names with `<id>` can occur several times. The id is 32 hex digits and random unless stated otherwise.

| Name | Value |
| --- | --- |
| `type` | `login`, `passkey`, `totp`, `note`, `card`, `address`, `identity`, `bank_account` or `ssh_key` |
| `title`, `notes` | text |
| `username`, `password` | text |
| `totp` | `otpauth` URI |
| `url.<id>` | map with 1: URL or pattern, 2: rule (0 exact host, 1 whole domain, 2 regular expression) |
| `tag.<name>` | empty text |
| `passkey.<credential id in hex>` | map, see below |
| `attachment.<id>` | map, see below |
| `custom.<id>` | map with 1: label, 2: value, 3: hidden (0 or 1) |
| `cc-name`, `cc-number`, `given-name`, ... | text, named after the HTML `autocomplete` token |

### Passkeys

```cddl
passkey = {
  1: tstr,                            ; RP ID
  2: tstr,                            ; user name
  3: tstr,                            ; display name, may be empty
  4: bytes,                           ; user handle
  5: bytes,                           ; private key, PKCS #8
  6: u,                               ; time of creation in milliseconds, 0 if unknown
}
```

A `passkey` field is written once and can then only be removed. If there are more writes, only the first value and the first `null` count, and the value only if it is older than the `null`. Clients drop all others when they read or merge an item. Someone who may write to the vault can still remove a passkey or the whole item.

If several vaults have a passkey with the same credential id and RP ID, a client uses the one in the home vault, then one in a vault without other members. New credential ids are 32 random bytes. The key is ECDSA with P-256 and SHA-256 (ES256). Clients refuse to create a passkey if the website does not accept that.

- The signature counter is always 0, because several devices use the same passkey.
- The flags are user present, user verified, backup eligible and backed up. Clients unlock the account for every request, so the user is verified.
- The attestation has the format `none`, and the AAGUID is zero.
- A client only signs for the RP ID in the field. The browser or the operating system has checked that the website may use it.

The entries correspond to `passkey` credentials in the Credential Exchange Format (CXF), which also contain a PKCS #8 key.

### Attachments

```cddl
attachment = {
  1: tstr,                            ; file name
  2: u,                               ; size in bytes
  3: bytes .size 32,                  ; key
  4: [+ hash],                        ; encrypted blocks in order
}
```

The file is cut into blocks of 2^20 - 4 bytes. The last one may be shorter, and an empty file has one empty block. Each block is padded like an item and encrypted with XChaCha20-Poly1305 and a random nonce. The associated data is `["vault/v1/attachment", vault_id, item_id, attachment_id, number, last]`, where `number` starts at 0 and `last` is 1 for the last block and otherwise 0. The result is stored as a [blob](#4-blobs).

- Clients reject a field whose number of blocks does not match the size, and a block of another length than expected.
- A new `vault_key` protects the field with the attachment key, but the blocks stay as they are. Someone who has lost access may know the attachment key, as they may have kept the file. They can no longer download the blocks.
- Blocks are downloaded when the file is opened. After a new login, a client offers the blocks it has to the server again, in case a restored server has lost them.
- File names may come from other people. Clients remove any path from them before saving.
- Clients limit files to 100 MiB.
- To copy an item, the files are encrypted again with new keys.

### Items used by clients

Every vault has an item with the id zero and the type `vault`. Its `title` is the name of the vault.

The first vault of an account is its home vault. In the item with the id zero it has the field `home` with an empty text. A client only treats a vault as home if the user is its only member, and never shares it. It contains two more kinds of data:

- Pinned contacts, as items of the type `contact` with the fields `email` (text), `user_id` and `fingerprint` (bytes). All devices of a user therefore trust the same contacts, and the server cannot change them. If a contact has [emergency access](keys.md#10-emergency-access), the item also has the fields `emergency.days` (unsigned integer) and `emergency.vaults` (array of `vault_id`s).
- `deleted.<vault_id in hex>` with an empty text, in the item with the id zero, for each vault the user has deleted. If a vault is missing on the server without this field, clients keep their copy.

## 3. Padding

```
padded = length (4 bytes, big endian) || item || zero bytes
```

The total length is the smallest power of two that fits, at least 512 bytes and at most 1 MiB. Decoders reject any other length and nonzero padding.

## 4. Blobs

An encrypted item revision is stored as one blob:

```cddl
blob = { 1: bytes, 2: bytes }         ; wrapped item_key, item ciphertext
```

The blocks of attachments are stored as blobs too, without this structure. A push refers to the blobs of all items and to the blocks in the current values of their `attachment` fields.

A blob is identified by its SHA-256. The server does not learn which item a blob belongs to.

## 5. Item list

```cddl
item_list = { 1: 1, 2: [* entry] }    ; sorted by item_id, no duplicates
entry = {
  1: id,                              ; item_id
  2: u,                               ; revision, starts at 1
  3: hash,                            ; blob
  4: u / null,                        ; time of deletion in milliseconds
}
```

The list is padded like an item, with a maximum of 64 MiB, and encrypted with the `vault_key`. The associated data is `["vault/v1/item-list", vault_id, seq]`. `items_root` in the manifest is the SHA-256 of this ciphertext.

- A deleted item keeps its entry and blob for 30 days, so it can be restored. After that a client removes the entry.
- Every change to an item increases its `revision` and creates a new blob.

### Merging lists

`base` is the last common state, if the client still has it. For each item:

| Ours and theirs | Result |
| --- | --- |
| equal | keep |
| only one side changed since `base` | that side, including a deletion or a removed entry |
| missing on one side, no `base` or changed on the other | keep the one that exists |
| both changed, one deleted | the one that was edited |
| both changed, both active | merge the items |
| both deleted | the higher revision, then the larger hash |

Without `base`, everything counts as changed. The result may then bring back a deleted item but never loses an edit. A merged item gets the higher revision plus one.

## 6. Open questions

- I3: Vaults with many thousand items transfer the whole list on every change. Measure before changing this.
