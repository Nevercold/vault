# Keys and wraps v1

Draft 0, not reviewed.

Encoding, signatures and `fingerprint` are defined in the [state model](state-model.md). All keys are 32 random bytes from the operating system unless stated otherwise.

## 1. Password input

```
pw_input = HMAC-SHA-256(key = secret_key, message = UTF-8(NFC(master_password)))
```

`secret_key` is 16 random bytes. The password is not trimmed, truncated or changed in any other way.

## 2. Stretching levels

| Level | Argon2id (version 0x13) |
| --- | --- |
| 1 | m = 64 MiB, t = 3, p = 4 |
| 2 | m = 256 MiB, t = 3, p = 4 |

Clients reject unknown levels and levels below the one stored for the account. New accounts use level 2, subject to measurements. The server may name the level of a record but never supplies parameters.

## 3. OPAQUE

- RFC 9807 with ristretto255-SHA512 for the OPRF and 3DH over ristretto255 with SHA-512.
- The key stretching function is Argon2id with the parameters of the level, a salt of 16 zero bytes and an output of 64 bytes.
- The context is `vault/v1/opaque`. Client and server identities are left at their defaults, which are the public keys.
- `credential_identifier` is `user_id || 0x00` for the master password and `user_id || 0x01` for the recovery key. It does not contain the email address, so that can change without a new registration.
- The password input is `pw_input` or the 32-byte recovery key.

For an unknown email the server uses a `user_id` derived with a keyed hash from the email and a server secret. Repeated requests then look the same as for an existing account.

The hashes of records in the account state are SHA-256 over the serialized registration upload.

## 4. Key encryption keys

`HKDF(ikm, info)` is HKDF-SHA-256 without salt and with 32 bytes of output.

| Key | Derivation |
| --- | --- |
| `kek_opaque` | `HKDF(export_key, "vault/v1/kek/opaque")` |
| `kek_recovery` | `HKDF(export_key, "vault/v1/kek/recovery")`, from the recovery registration |
| `kek_local` | `HKDF(Argon2id(pw_input, local_salt), "vault/v1/kek/local")` with a random 16-byte salt and 32 bytes of Argon2id output |
| `kek_quick` | `HKDF(quick_key, "vault/v1/kek/quick")` |

The bearer token of a session is `HKDF(session_key, "vault/v1/session")`, where `session_key` is the result of the OPAQUE login. The server stores only its SHA-256.

## 5. Symmetric encryption

XChaCha20-Poly1305. A ciphertext is `nonce (24) || ciphertext || tag (16)` with a random nonce.

The associated data is a deterministic CBOR array. Its first element names the purpose.

| Plaintext | Key | Associated data |
| --- | --- | --- |
| Item | `item_key` | `["vault/v1/item", vault_id, item_id, revision]` |
| `item_key` | `vault_key` | `["vault/v1/item-key", vault_id, item_id, revision]` |
| Item list | `vault_key` | `["vault/v1/item-list", vault_id, seq]` |
| Own `vault_key` | `account_key` | `["vault/v1/vault-key", vault_id, key_epoch]` |
| Local state of a device | `account_key` | `["vault/v1/local-state", user_id]` |
| New passkey or login that is not part of the local state yet | `account_key` | `["vault/v1/pending-item", user_id]` |
| `account_key` | one of the keys above | `["vault/v1/account-key", user_id, "opaque" / "recovery" / "local" / "quick"]` |
| Identity | `account_key` | `["vault/v1/identity", user_id, number]` |

Every item revision has a new `item_key`. Items and item lists are padded before encryption as described in [items](items.md).

XChaCha20-Poly1305 does not commit to its key. A ciphertext could therefore be built to decrypt under two different keys. For items the manifest fixes the ciphertext hash, and an authorized writer gains nothing beyond what they can write anyway.

## 6. Identity

```cddl
identity = {                          ; plaintext, encrypted with account_key
  1: 1,
  2: bytes .size 32,                  ; Ed25519 seed
  3: bytes .size 32,                  ; X-Wing private key
}

key_bundle = {                        ; signed, type "key-bundle"
  1: 1,
  2: id,                              ; user_id
  3: u,                               ; number, starts at 1
  4: [+ { 1: u, 2: bytes }],          ; suite and public key, sorted by suite
}
```

The fingerprint users compare covers only the Ed25519 key. The key bundle ties the encryption keys to it.

- The signer MUST have the fingerprint the client has pinned or verified for this user.
- `number` MUST NOT be lower than the highest one seen for this fingerprint. Otherwise the server could bring back a replaced key. So far clients only create bundles with number 1, and new encryption keys always come with a new identity. A client that creates higher numbers has to store the highest one with the contact.
- Unknown suites are ignored. At least one known suite MUST be present.
- A client computes its own public keys from its private keys.
- A new identity key is not announced with a signature by the old one. Clients notice that the key bundle on the server has another fingerprint than the contact, stop sharing with this contact, and ask the user to compare fingerprints again. See [state model](state-model.md#replacing-the-identity-key).

| Suite | HPKE base mode |
| --- | --- |
| 2 | X-Wing (0x647a), HKDF-SHA256, ChaCha20-Poly1305 |

X-Wing combines X25519 with ML-KEM-768 and is secure as long as one of them is. Its private key is a seed of 32 bytes, its public key has 1216 bytes. Suite 1, X25519 alone, was only used before the first release and MUST NOT be accepted.

## 7. Share

```cddl
share = {                             ; signed, type "share"
  1: 1,
  2: hash,                            ; vault_id
  3: u,                               ; key_epoch
  4: id,                              ; user_id of the recipient
  5: fingerprint,                     ; identity of the recipient
  6: 0 / 1 / 2 / 3,                   ; role
  7: u,                               ; suite
  8: bytes,                           ; HPKE encapsulated key
  9: bytes,                           ; encrypted vault_key
}
```

HPKE `info` is `vault/v1/share`. The associated data is the CBOR array of fields 2 to 7.

The recipient verifies the vault's member list first and then requires:

1. The signer has role 2 or 3 in that list.
2. Recipient and fingerprint are their own.
3. The role equals their role in the list.
4. `key_epoch` is the one in the current manifest, or an older one that is only used to read the history.

## 8. Devices

A device that is signed in can set up a new one. The user carries a code of 80 random bits from the first to the second. Instead of typing it, they can scan a QR code with the text `vault-device:<code>@<server address>`. The devices then exchange four messages through the [server](server-api.md#4-setting-up-a-device), which does not learn the code.

```
derived = Argon2id(code, salt = "vault/v1/pairing", level 1, 48 bytes)
pairing_id = derived[0..16]
mac_key = derived[16..48]
opening = nonce || public_key
commitment = SHA-256("vault/v1/pairing/commitment" || 0x00 || opening)
```

`nonce` is 32 random bytes, and `public_key` belongs to an Ed25519 key that the first device creates for this exchange.

| Step | From | Payload |
| --- | --- | --- |
| 0 | first device | `commitment` |
| 1 | new device | An ephemeral X-Wing public key |
| 2 | first device | `opening` |
| 3 | first device | `sealed` |

A message is `payload || HMAC-SHA-256(mac_key, transcript)`. The transcript is the CBOR array of all payloads up to and including this one. A device stops at the first message that does not verify, and the new device also if the opening does not match the commitment.

After step 2 both devices show a check number. It consists of the first 8 bytes of `SHA-256("vault/v1/pairing/number" || 0x00 || transcript)` as a big-endian number modulo 1000000. The first device sends step 3 only after the user has confirmed there that the numbers are the same, and the new device also asks before it signs in. This protects users whose code was seen by someone else: the commitment leaves an attacker one guess in a million.

```cddl
sealed = {
  1: bytes,                           ; HPKE encapsulated key
  2: bytes,                           ; encrypted device-package
  3: bytes .size 64,                  ; Ed25519 signature with the key from step 2
}

device-package = {
  1: 2,
  2: tstr,                            ; email address
  3: bytes .size 16,                  ; secret_key
  4: fingerprint,                     ; identity of the user
  5: hash,                            ; newest account state
  6: [* { 1: hash, 2: hash }],        ; vault_id and hash of its manifest
  7: tstr / null,                     ; password of the account, if the user does not know it
}
```

The package is encrypted with HPKE base mode and suite 2 from section 6. `info` is `vault/v1/pairing` and the associated data is the transcript up to step 2. The signature covers the CBOR array `["vault/v1/pairing/package", transcript, field 1, field 2]` with the same transcript as a byte string. Without it, everyone who has seen the code could send a package for an account of their own. The new device MUST verify it before it decrypts anything.

The package does not contain the `account_key`. The new device signs in with the Secret Key from the package and the master password, which the user enters there, or the password in the package. It MUST then check that

1. the identity has the fingerprint from the package,
2. the account states from the server contain the one from the package, and
3. every vault from the package is there, and its history contains the manifest from the package.

Otherwise it discards everything. The server could otherwise show it an old state. The new device checks this before it adds itself to the account, and the vaults again after it has verified them.

Users can have a separate password on each device instead of a master password. The master password in this document is then 32 random bytes as 64 hexadecimal digits. Each device stores it encrypted with the `account_key`, and the package above contains it. The local wrap of a device is made with the password for that device, to which the same rules apply. Nothing else changes, and the server cannot tell the difference. When the credentials are replaced, the devices that are not told the new password have to be set up again. A client MUST store new credentials before it sends them, because the user could not enter them if the answer gets lost.

`quick_key` unlocks the account on one device without the master password. It is 32 random bytes in the key store of the system, which releases it only after biometrics and deletes it when the enrolled fingers or faces change. Clients remove the wrap made with it when the `account_key` changes.

## 9. Text forms

- Secret Key: the 16 bytes followed by the first 4 bytes of `SHA-256("vault/v1/secret-key" || 0x00 || secret_key)`, in Crockford's base32 as eight groups of four characters. Clients accept lower case, any grouping, `O` for `0`, and `I` and `L` for `1`.
- Code for a new device: the 10 bytes in the same alphabet as four groups of four characters, without a checksum.
- Recovery key: 24 words from the English BIP-39 list. Only the encoding is used, not the seed derivation.

## 10. Emergency access

```cddl
emergency-access = {                  ; signed by the owner, type "emergency-access"
  1: 1,
  2: id,                              ; user_id of the owner
  3: id,                              ; user_id of the contact
  4: fingerprint,                     ; identity of the contact
  5: u,                               ; waiting period in days
  6: [* { 1: hash, 2: u }],           ; vault_id and key_epoch
  7: u,                               ; suite
  8: bytes,                           ; HPKE encapsulated key
  9: bytes,                           ; encrypted [* bytes .size 32], the vault_keys in the order of field 6
}
```

HPKE `info` is `vault/v1/emergency-access`. The associated data is the CBOR array of fields 2 to 7.

- The owner only creates this object for contacts whose fingerprint they have compared, and only for vaults they own.
- After every sync, the owner's client compares the objects on the server with its settings. It replaces those with other contents, such as an old `key_epoch`, and deletes those of contacts it has no settings for.
- When a contact loses access to a vault, the owner replaces its `vault_key`.
- The contact opens the object only if the signer is one of their own contacts. They verify the vaults like those shared with them, except that they are not in the member list.

Only the server enforces the waiting period. A malicious server can let the contact in earlier, but cannot read the vaults itself. A contact who works together with the server can therefore read them at any time.

## 11. Key servers

An organization can keep the keys of accounts, so that a login at its identity provider is enough to set up a device. The key server can decrypt everything in these accounts. Its address is in the state of the organization, which is signed by the root key.

Such an account works like one with separate passwords for each device in section 8. The key server also has the password of the account and the Secret Key.

1. The client creates an X-Wing key pair and logs in at the identity provider with this nonce:

   ```
   nonce = hex(SHA-256(CBOR(["vault/v1/key-server", public_key])))
   ```

2. It sends the ID token and `public_key` to `keys/open`. The key server verifies the token like in section 8 of [organizations](organizations.md), and that it is at most 10 minutes old. Each token works once.
3. The answer is encrypted with HPKE base mode and suite 2. `info` is `vault/v1/key-server` and there is no associated data. It contains a ticket and, if the subject of the token has an account, its server, email address and logins. Somebody who only has the token cannot read it.
4. With the ticket, `keys/store` replaces the logins within 15 minutes, and `keys/delete` deletes them.

A login is a password with a Secret Key, and the hash of an account state. The key server has up to two, the newest one first. Before a client replaces the keys of an account, it stores the new login together with the current one. A new device tries them in this order. As soon as the main server has the new keys, the client stores the new login alone. Before a client creates an account, it stores the login without a hash, so that an interrupted attempt can be repeated, and adds the hash afterwards.

A new device refuses the account if the main server does not show the state with this hash or one that follows it. It MUST NOT create an account if one of the logins has a hash, even if the main server accepts none of them. The main server can therefore not show the account as it was before its keys were replaced. It can still hide what has changed since then, as with every device that is set up without another one. If a change was interrupted before the current login was removed, this applies to the state before that change.

When a user deletes the account, the client needs a ticket first. It calls `keys/delete` as soon as the main server has deleted the account, because the rule above would otherwise rule out another one.

The key server encrypts what it stores with XChaCha20-Poly1305 and the associated data `["vault/v1/key-server/account", subject]`. It MUST NOT keep the key together with the database.

An item of the type `key-server` in the home vault tells all devices of an account where its keys are. When the user chooses a master password, the client replaces all keys and deletes this item. The logins on the key server are worthless then. The recovery key of such an account is random and nobody gets it.

The nonce for joining an organization differs from this one, so the main server cannot use tokens it has seen to ask for keys.

## 12. Open questions

- K1: Format of a package that gives the remaining devices new keys after one was lost.
- K2: Whether the Secure Enclave and Android key stores can serve as the DHKEM private key on all supported versions.
