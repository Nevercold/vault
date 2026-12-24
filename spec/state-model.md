# State model v1

Draft 0, not reviewed.

This document defines when a client accepts a state it receives from the server. The server is assumed to be malicious.

## 1. Guarantees and limits

After verifying state S, a client only accepts states that descend from S and are signed by someone who may write according to the newest member list the client knows.

Not guaranteed:

- Freshness. The server can withhold newer states.
- Consistency. The server can show different successors to different devices (a fork). Only the comparison in section 8 detects this.

## 2. Encoding and signatures

Signed objects use deterministic CBOR (RFC 8949, section 4.2.1). Maps have integer keys. Decoders MUST reject duplicate or unknown keys, indefinite lengths, non-minimal integers and trailing bytes.

```cddl
hash        = bytes .size 32          ; SHA-256
fingerprint = hash                    ; SHA-256 of the 32-byte Ed25519 public key
id          = bytes .size 16          ; random
u           = uint .size 8

signed = {
  1: tstr,                            ; type, e.g. "manifest"
  2: bytes,                           ; payload, the encoded object
  3: bytes .size 32,                  ; Ed25519 public key of the signer
  4: bytes .size 64,                  ; Ed25519 signature
}
```

The signature covers this byte string, where `||` is concatenation:

```
"vault/v1/" || type || 0x00 || payload
```

- Types consist of `a-z` and `-` only, so the zero byte is an unambiguous separator.
- The verifier supplies the expected type and rejects anything else in field 1.
- Verification uses the received `payload` bytes, never a re-encoding.
- Ed25519 verification is strict. Non-canonical values and small-order public keys are rejected.
- The key in field 3 proves nothing by itself. Callers compare its fingerprint with the genesis record, member list or account state.
- `H(x)` is SHA-256 over `"vault/v1/hash/" || type || 0x00 || payload`. It does not cover the signature.

## 3. Vault genesis (`vault-genesis`)

```cddl
genesis = {
  1: 1,                               ; format version
  2: bytes .size 32,                  ; random
  3: 0 / 1,                           ; 0 = private, 1 = organization
  4: fingerprint,                     ; owner, or creator for kind 1
  ? 5: hash,                          ; org_id, present only for kind 1
}
```

`vault_id = H(genesis)`. Clients MUST recompute the `vault_id` and verify the signature against field 4.

## 4. Member list (`member-list`)

Every vault has a member list. For a vault that is not shared it contains only the owner, so there is a single validation path.

```cddl
member_list = {
  1: 1,
  2: hash,                            ; vault_id
  3: u,                               ; number, starts at 1
  4: hash / null,                     ; H of the previous list, null only for number 1
  5: [+ member],                      ; sorted by user_id, no duplicates
}
member = {
  1: id,                              ; user_id
  2: fingerprint,
  3: 0 / 1 / 2 / 3,                   ; read, write, manage, owner
}
```

Rules for private vaults:

1. List 1 is signed by the key from the genesis record and names it as the only owner. It may contain other members.
2. List n+1 references list n in field 4. Its signer has role 2 or 3 in list n.
3. Only the owner may grant role 2 or 3, or change entries that have one of them. Managers may remove themselves.
4. There is always exactly one owner. Clients reject any change to the owner's entry. An owner with a new identity key moves to a new vault, see section 9.
5. Fingerprints are unique within a list.

The server keeps all lists, because a new device verifies the chain from list 1. A client MUST reject an answer whose lists are not in strictly ascending order, and MUST NOT store a list it has not verified. When it loads a vault from its own storage, it verifies the chain again. Vaults of an [organization](organizations.md) have another field and other rules.

## 5. Manifest (`manifest`)

```cddl
manifest = {
  1: 1,
  2: hash,                            ; vault_id
  3: u,                               ; seq, starts at 1
  4: u,                               ; key_epoch, starts at 1
  5: [* hash],                        ; parents, sorted, no duplicates
  6: hash,                            ; hash of the encrypted item list
  7: u,                               ; member list number
  8: hash,                            ; H of that member list
}
```

For a manifest M with parents P:

| Rule | Condition |
| --- | --- |
| M1 | `parents` is empty if and only if `seq` = 1 |
| M2 | `seq` = max(P.seq) + 1 |
| M3 | `key_epoch` ≥ max(P.key_epoch) |
| M4 | member list number ≥ max(P.number) |
| M5 | more than one parent only in a merge (section 7). Binds writers; readers cannot check it. |

The server accepts a new member list only together with the manifest that references it, in one transaction.

`items_root` is the SHA-256 of the encrypted item list, which is defined in [items](items.md).

## 6. Accepting a manifest

For each vault the client stores the last accepted manifest `known` with its signature and ciphertexts, the headers it has verified so far (`history`, which includes `known`), and the newest verified member list `known_list`.

```
accept(new, headers, lists):
  1. verify signature and format of new; new.vault_id is the expected one
  2. new = known               -> done
     new is in history         -> server is behind, section 7
  3. verify lists from known_list onwards as in section 4, giving L
  4. follow parents from new until every branch ends in history or at seq 1,
     checking M1 to M4 for new and each header on the way
  5. known was not reached     -> fork, section 7
  6. require new.number = L.number and new.list_hash = H(L)
  7. require that the signer of new has role >= 1 (write) in L
  8. check the item list against its root and each ciphertext against the list
  9. replace known and known_list and extend history, atomically
```

- Step 2 comes before any check of the member list. A restored server also has an old list, and that must not look like an error.
- The ancestor search follows `parents` by hash. Intermediate headers need no permission check of their own, since the signer of `new` commits to them through the hashes.
- If a header or list is missing, the client accepts nothing and reports it.
- Ancestry is decided by hashes. `seq` alone never decides anything.
- A device without `known` verifies the lists from genesis, needs all headers back to `seq` 1, and accepts `new` without an ancestor check. If it was set up from another device, it received a state from there and uses that as `known`.

## 7. Server behind, forks and merges

### Server behind

The client uploads the missing lists, headers, `known` and ciphertexts unchanged. The server accepts them if its own state is an ancestor and the signatures are valid. The uploading client does not need write permission.

Example: the server is at 40, A at 48 and B at 50, all on one line. A brings the server to 48, then B brings it to 50. No new manifest is created.

### Fork

If the client may write, and the signers of both heads may write according to the newest member list, it merges without asking:

1. Find the last common ancestor and merge the items per field.
2. Sign a manifest with both heads as `parents`. M2 to M4 apply.
3. If the `key_epoch`s differ, the higher one is used. Items from the other side are re-encrypted with its `vault_key`.

Otherwise nothing is merged, and the client reports the fork to the user.

Before a client sends a manifest of its own, it applies the rules of section 6 to it. Encrypted keys must not leave the device with a change that others would reject.

Diverged member lists are never merged automatically. The owner signs a new list, and new shares pause until then (O3).

### Ordinary conflicts

A normal write conflict is not a fork. The server responds with `409`. The client applies its unpublished change on top of the current state and signs a manifest with one parent.

## 8. Comparing devices without the server

A device shows `[vault_id, seq, H(manifest)]` for each vault as a signed object of type `device-sync`, or only a hash over all of them if there are many. The other device compares:

| Result | Meaning |
| --- | --- |
| Equal | No fork up to this state |
| One is an ancestor | Sync and compare again. If it stays that way, the server is withholding changes. |
| Neither is an ancestor | Fork |

## 9. Account state (`account-state`)

```cddl
account_state = {
  1: 1,
  2: id,                              ; user_id
  3: u,                               ; number, starts at 1
  4: hash / null,                     ; H of the previous state
  5: fingerprint,                     ; identity key
  6: u,                               ; OPAQUE level
  7: hash / null,                     ; hash of the OPAQUE record, null for SSO without master password
  8: hash,                            ; hash of the recovery record
  9: u,                               ; minimum format version
  10: [* { 1: id, 2: bytes }],        ; devices: device_id and P-256 public key
}
```

- Signed by the user's identity key. `number` increases by exactly 1, and field 4 references the previous state.
- The OPAQUE level and the minimum format version never decrease.
- A removed `device_id` MUST NOT return. A device that comes back gets a new one.
- A state has at most 200 devices, and their public keys at most 128 bytes.
- Diverged states are not merged automatically. The user decides on an unlocked device. Anything removed on one side stays removed.

### Replacing the identity key

A user replaces the identity key when someone else may have it, for example because a device was used while it was unlocked. A signature by the old key proves nothing from then on, so nothing links the new key to the old one. Contacts compare the new fingerprint in person.

- The new key starts a new chain at 1. Its only device is the one that replaced the key. Other devices are set up again and MUST NOT adopt the new key on their own.
- The genesis record of a vault names the old key, so every vault the user owns is replaced by a new one with new keys. Items keep their ids and their history. Attachments are encrypted again.
- The new vault starts with the members of the old one whose fingerprint belongs to a contact of the user. Others are left out, because whoever has the old key could have added them.
- The server replaces everything in one transaction and deletes the old vaults.
- The user's role in the vaults of others stays with the old fingerprint. Once the owner, or a manager for roles below `manage`, has verified the new one, their client updates the entry and replaces the `vault_key`.
- A client that has verified a newer fingerprint of an owner accepts no more changes to vaults of the old one.

## 10. Restore mode

| Account status | Allowed |
| --- | --- |
| `pending` | Challenges to existing devices and uploads of newer states. No password or recovery login. |
| `reconciled` | Everything |
| `blocked` | Nothing until the admin decides |

- `pending` to `reconciled`: a device answers the challenge (`server-challenge`: server ID, nonce, `user_id`, `device_id`), its account state is equal to or descends from the server's, and the OPAQUE records match the hashes in it or have been registered again.
- `pending` to `blocked`: a device presents a state where neither it nor the server's is an ancestor of the other.
- A device whose identity key is not the one the server knows is rejected and the account stays `pending`. The key may have been replaced after the backup or before it. Only the admin can tell.
- The admin can move `pending` and `blocked` accounts to `reconciled` after verifying the person. The devices of the account are not told.

Restore mode protects against stale credentials after an honest restore. Only sections 4 to 9 protect against a malicious server.

## 11. Required test cases

The cases are implemented in `core/state/tests/state_model.rs`. Encoded objects are in the [test vectors](vectors/README.md).

1. Catching up from 10 to 50 with all headers, and again with one header missing.
2. Restore with the server at 40, A at 48 and B at 50 on one line.
3. Restore, then C writes 41'. B merges 50 and 41'. A at 48 accepts the result.
4. A manifest by a removed member that references the old list.
5. A higher `seq` that does not descend from `known`.
6. A valid signature with the wrong type.
7. A manager who promotes themselves to owner or appoints another manager.
8. A manifest with a wrong `vault_id`, a wrong `seq`, a decreasing `key_epoch` or a decreasing list number.
9. Non-canonical CBOR: duplicate keys, trailing bytes, unknown keys.
10. An account state with a returning `device_id` or a lower OPAQUE level.
11. Member lists out of order, with the number 0 or sent twice, from the server and from storage.

## 12. Open questions

- O1: Handing a vault over to another owner. Until this is specified, the new owner has to copy the items.
- O3: How to present and resolve diverged member lists.
- O5: Headers and lists grow forever. Truncating them needs signed checkpoints with their own rules.
- O6: The server can read manifest headers and member lists.
