# Design

This document describes how the password manager works and why. Exact byte formats and validation rules live in [`spec/`](../spec/README.md).

Status: draft. Nothing here has been reviewed externally yet.

## Goals

- End-to-end encryption for passwords, passkeys, TOTP seeds, notes, attachments and item names. The server stores ciphertext and metadata.
- A server that is easy to self-host, with official apps in the stores. One server URL per account.
- Native clients that register as the system password manager. iOS and macOS come first.
- Full offline use, including edits. Sync happens when the server is reachable.

There is one exception to the first point. Organizations can run a key server for managed accounts (see [Single sign-on](#single-sign-on)). Whoever controls that key server can decrypt those accounts.

### Non-goals for 1.0

- Protecting an unlocked device that is fully compromised.
- Hiding all metadata. The server sees the number and approximate size of items, change times, IP addresses and who shares with whom.
- Availability. The server can delete data or refuse service. Local copies and exports are the remedy.
- Preventing forks. A malicious server can show an old but validly signed state to a new device, or keep existing devices on separate valid histories. Clients cannot reliably detect this through the server. Comparing two devices directly does detect it.
- Recovery without either the master password plus Secret Key, or the recovery key.

## Threat model

| Attacker | Defense |
| --- | --- |
| Has a database dump | End-to-end encryption. The Secret Key is part of the OPAQUE input, so guessing the password offline is not feasible without it. |
| Controls the server | Every public key must chain back to a key the client pinned itself. All ciphertexts and key wraps are bound to their context. Signed manifests cover rollback, omission and injection. Minimum parameters are compiled into the client. |
| Controls the network | TLS with a hybrid key exchange (X25519 and ML-KEM-768) if the proxy supports it, in addition to end-to-end encryption. |
| Stole a device and may know its passcode | The local vault is encrypted. Biometric keys are bound to the currently enrolled biometrics and never fall back to the passcode. |
| Runs a phishing page | Autofill matches the exact host by default. Passkeys are bound to their RP ID. |
| Runs a page that attacks the browser extension | Selection and confirmation happen only in extension popups or windows, never in the page, not even in an iframe. |
| Compromises a client release | Signed and reproducible builds, minimal permissions. |

## Components

All clients share a Rust core for cryptography, sync and import. Only the user interface is native to each platform.

The server stores blobs, manages accounts, sessions and shares, and distributes sync signals. It runs as one container and keeps everything in a SQLite database. Postgres may follow for large installations. Clients learn about changes through a request that stays open until something happens.

Releases include Docker images for amd64 and arm64. They run as an unprivileged user, need no writable root filesystem, and are signed. Tags follow the server version.

A push relay operated by the project forwards notifications to APNs, because the push credentials belong to the store apps. It is off by default and self-hosters can turn it on. The address of the relay is built into the app, so a server cannot name another one that would learn the real address of a device. A notification only says that something in the app needs attention, for example a request for emergency access. The relay stores nothing. Servers get an encrypted address for each device, so they do not learn the real one, and the relay does not learn whose device it is.

## Cryptography

| Purpose | Choice |
| --- | --- |
| Login | OPAQUE (RFC 9807) |
| Password input | `pw_input = HMAC-SHA-256(secret_key, NFC(master_password))`, password encoded as UTF-8, no trimming or truncation |
| Password hardening | Argon2id, both as the OPAQUE key stretching function and for the local unlock key |
| Key derivation | HKDF-SHA-256 with a separate context per purpose |
| Encryption | XChaCha20-Poly1305 with random nonces and associated data everywhere |
| Wrapping for users | HPKE base mode (RFC 9180) with X-Wing, which combines X25519 and ML-KEM-768 |
| Wrapping for devices | Not used yet. The key in secure hardware has to be combined with ML-KEM, P-256 alone is not enough |
| Signatures | Ed25519 with domain separation and strict verification |
| Passkeys | ECDSA P-256 |

HPKE base mode does not authenticate the sender. Every wrap that travels through the server is therefore signed by the sender's identity key, and clients reject unsigned ones.

We use established libraries and do not implement primitives ourselves. The published audit of `opaque-ke` dates from 2021 and covers an old release, so the version we ship has to be part of our own audit.

### Keys

- `account_key`: random, 256 bits, never derived from the password. It wraps the user's private keys and the keys of their own vaults.
- `vault_key`: random, one per vault and key epoch. Sharing a vault means sharing this key.
- `item_key`: random, new for every item revision, wrapped with the `vault_key`.
- Identity key: Ed25519 for signatures plus X-Wing for receiving shares.
- Secret Key: 128 bits, generated on the device. The server never sees it.
- Recovery key: 256 bits, shown as 24 words and a QR code.

The `account_key` is wrapped up to four times: with a key from the OPAQUE `export_key`, with the local unlock key, with a key derived from the recovery login, and for the hardware key of each device.

### Associated data

| Ciphertext | Bound to |
| --- | --- |
| Item | purpose, format version, `vault_id`, `item_id`, `revision` |
| Wrapped `item_key` | purpose, `vault_id`, `item_id`, `revision` |
| Wrapped `account_key` | purpose, `user_id`, kind of wrap, `device_id` for devices |
| Private keys | purpose, `user_id`, key version |
| Item list | purpose, `vault_id`, `seq` |
| Shared `vault_key` | purpose, `vault_id`, `key_epoch`, recipient, role |
| Attachment block | purpose, `vault_id`, `item_id`, `attachment_id`, block number, last-block flag |

An item is one ciphertext. Fields are not encrypted separately, so they cannot be swapped between items. Plaintext is padded to fixed size classes before encryption.

### Downgrade protection

- OPAQUE and Argon2id parameters are numbered levels compiled into the client. The server only names the level of a record. Unknown levels are rejected.
- The default for new accounts is Argon2id with m = 256 MiB, t = 3, p = 4, subject to measurements on the slowest supported devices and in WebAssembly. The hard minimum is m = 64 MiB, t = 3, p = 4.
- Each device remembers the highest level and format version it has seen for an account and never goes below it.
- There is no unauthenticated format, including for imports.

### Post-quantum

Someone could copy the server today and decrypt the data once there are quantum computers. Vaults are encrypted with 256-bit symmetric keys, which such a computer cannot break. The keys that are encrypted for other people and for new devices use X-Wing, so breaking elliptic curves is not enough to read them. Backups are encrypted with a hybrid key as well.

Signatures (Ed25519), the login (OPAQUE) and passkeys (ECDSA, required by WebAuthn) still use elliptic curves only. A quantum computer could forge them from the day it exists, but it gains nothing from recordings: signatures protect against changes, and the wrap that OPAQUE releases also depends on the Secret Key. They have to be replaced before that day. All signed objects name their type and version, and each share its suite, so that this is possible.

## Account flows

### Registration

1. Generate the Secret Key, recovery key, `account_key` and identity key.
2. The user picks a master password of at least 12 characters. It is checked locally against a list of common passwords. The app suggests a random passphrase.
3. Register with OPAQUE using `pw_input`, and a second time with the recovery key under `user_id/recovery`. Both `export_key`s yield a key that wraps the `account_key`.
4. Upload the wraps, the encrypted private keys, the signed public keys and the first signed account state.
5. The user has to save two documents, separately:
   - Emergency kit: server URL, email and Secret Key. Needed together with the master password to sign in on a new device.
   - Recovery kit: server URL, email and recovery key. Gives full access on its own and belongs in a safe place offline.

Someone holding only the emergency kit can guess the password online, within the rate limits. With the kit and a database dump, offline guessing is limited only by Argon2id.

### Signing in on a new device

With the emergency kit, the client runs an OPAQUE login, unwraps the `account_key`, derives its own public keys and compares them with the server's. It then checks the account state and adds itself to the device list. All other devices are notified. For unknown emails the server answers with a fake record as described in RFC 9807.

With an existing device:

1. The existing device asks for biometrics or the password of the computer. It then shows a code of 80 bits, which the user enters on the new device or scans as a QR code.
2. Both devices derive a key from the code with Argon2id and use it to authenticate all messages that they exchange through the server. The new device sends a public key.
3. Both devices display a check number that depends on all messages. The user confirms it on the existing device first. This catches someone else using the code. The new device then shows the server and the email address and asks as well, so that nobody ends up in the account of someone else.
4. The existing device sends the Secret Key, its identity fingerprint, and the hashes of the latest account and vault states, encrypted for the new device.
5. The user enters the master password on the new device, which then signs in like with the emergency kit. It only accepts states that are equal to or descend from the ones it received.

The `account_key` is not part of the exchange, so a stolen code never opens the account without the master password. Codes work once and expire after five minutes.

### Unlocking

- With the master password: `local_kek = HKDF(Argon2id(pw_input, local_salt))`. Salt, wrap and Secret Key are in a file of the app, which is not part of device backups and cannot be read while an iPhone or iPad is locked. Someone who gets hold of this file can guess the password offline, limited only by Argon2id.
- With biometrics: through the hardware key. Enrolling a new finger or face invalidates it.
- The master password is required after a reboot and after a configurable period of 1 to 30 days, 14 by default.
- Keys are wiped from memory when the app locks.

### Changing the master password

This requires a fresh OPAQUE login with the old password or the recovery key. Biometrics are never enough.

The client registers with OPAQUE again and rotates the `account_key` and the `vault_key`s of the user's own vaults, re-encrypting their items. Without the rotation, an old database copy plus the old credentials would also open future items. The user gets a new recovery kit. Data contained in an old database copy stays readable with the old credentials.

Using the recovery key runs the same rotation, and also replaces the Secret Key and both kits.

### Deleting an account

The app deletes the account from the server after asking for the password. The user's own vaults disappear for everyone they were shared with, but others keep the copies on their devices. The user leaves all organizations before that. Owners of an organization first have to delete it or let another owner change their role, because the root key has to be replaced without them. Other devices of the user keep their local copy until it is removed there. Backups of the server contain the encrypted data until they expire.

### Lost or stolen device

The app offers two levels. In both, the device is removed from the account state, its sessions end, the Secret Key and `account_key` are replaced, and the user's own vaults are re-encrypted. For shared vaults, the user rotates the key if they manage the vault. Otherwise the managers are asked to.

- Lost while locked: the remaining devices receive a signed package with the new `account_key` and Secret Key. Each device asks for the master password once and recreates its own local wrap.
- Compromised: the attacker may have the identity key and could sign such packages. There are no packages. The user gets a new identity key and new vaults with the same items, all devices are set up again, contacts verify the new fingerprint, and admins of organizations accept the new key. The app reminds the user to change the stored passwords as well.

## Sharing

A client never wraps a key for a public key it only knows from the server.

- A client derives its own public keys from its private keys.
- The fingerprint of a user covers their signing key. A signed key bundle ties the encryption keys to it.
- Contacts are verified once by QR code or safety number and then pinned. If a contact's key changes, new shares pause until it is verified again.
- Every vault starts with a signed genesis record that names its owner or organization. The `vault_id` is the hash of that record, so the server cannot assign a different owner.
- Every vault has a signed, numbered member list. Only the owner appoints managers, and nobody can remove the owner.

A share contains the wrapped `vault_key` and is signed by the sender. The recipient checks the signature and the sender's role before showing the vault.

Anyone holding the `vault_key` could write ciphertext. Roles are therefore enforced by the readers: clients only accept manifests signed by someone who may write according to the member list. Read access cannot be restricted beyond handing out the key.

When a member is removed, the client creates a new `vault_key`, re-encrypts all items with new `item_key`s, and publishes a new member list and manifest. The app lists the passwords the member had access to and suggests changing them.

## Organizations

- The owner's client creates an Ed25519 root key. All members, their roles and the settings are in a chain of signed states that starts with this key. Members pin a state when they join. Its hash is part of the invitation link, which the organization distributes through its own channels and never through the server's SMTP. The link opens the app and not a web page, so the server never sees it.
- The root key signs states that change admins, owners, settings or the organization recovery key. Admins sign states that add or remove ordinary members. A removal is a state like any other, so there is no revocation list that a server could withhold.
- Only owners hold the private root key and the private recovery key. Admins hold the keys of the vaults assigned to them.
- A member's `account_key` is never wrapped for an organization key. Organization recovery covers organization vaults only.
- Policies such as password strength, mandatory 2FA and export restrictions are enforced by clients. The server checks what it can.

### When admins or owners leave

For an admin, a new state without them is signed, and every vault they had access to gets a new key and a new member list. For an owner, the root key, the organization recovery key and the keys of all organization vaults are replaced as well.

A signature by the old root key is not enough to introduce a new one, because a former owner could make it too. Clients accept a new root key automatically only if the old root key and more than half of the owners in the last known state signed the transition. Otherwise members compare the new fingerprint through another channel. A client that sees two different successors pauses all sharing in the organization.

If all owners are lost, the root key is gone. The app recommends at least two owners and warns while there is only one.

### Single sign-on

An identity provider proves who someone is. It cannot supply the `account_key`. There are three modes:

| Mode | How it works | Trade-off |
| --- | --- | --- |
| SSO and master password (default) | SSO login, unlock with master password and Secret Key | Users keep a second password |
| SSO and trusted devices | There is no master password. A device that is signed in approves a new one. | Without another device, the account needs the recovery kit |
| SSO and key server | A service run by the organization releases the key after login | Not end-to-end encrypted against the organization. Off by default, only for accounts created this way, clearly labeled |

In the trusted-device mode, the password of the account is random and only the devices know it. Each device has a password of its own, with the same requirements as a master password, that opens the local copy and confirms sensitive actions. It is useless on any other device. Every user can choose this, also without an organization, and the server does not notice. Someone who has lost all devices and the recovery kit starts over with a new account. An admin can then add it to the organization again and share its vaults. The private vault is lost.

The key server is a program of its own and should run on another host than the server. Whoever controls it, or the identity provider, can open the accounts it has keys for. The app says so before it creates such an account, and in the settings afterwards. The answer of the identity provider comes back through an address that other apps on the device could claim as well. Until it is a website that only this app may open, such an app can get the keys if the user completes a login that it has started. Existing accounts never hand over their keys. Choosing a master password replaces all keys except for the identity key, so the organization can no longer log in or decrypt anything that is stored from then on. If it may have opened the account before, the user should also replace the identity.

To bind an identity to a key, the app starts the OIDC flow itself, using a client ID reserved for this purpose, and sets the `nonce` to the hash of its public key. The verifier checks the ID token against the identity provider's JWKS, including `aud` and `nonce`, before it signs a state with the new member. The server must never be able to start a login with this client ID. SAML has no equivalent field, so an admin compares fingerprints instead.

SCIM can end access and tells admins who is missing. It cannot make anyone a member. Organizations that do not want to accept everyone by hand can run a confirmation service (`vault confirm`). It adds plain members after checking the SSO binding. Its role allows nothing else, and it never receives vault keys. It should run on a different host than the server. Wrapping vault keys is always done by an admin's client.

## Emergency access

Users can give a trusted contact access to selected vaults after a waiting period. The `vault_key`s are wrapped for the contact's pinned key. The server enforces the waiting period, so a malicious server could shorten it, but it gains no access itself. The owner is told about a request and can refuse it. After the period, the contact copies the items into vaults of their own. Rotating a vault key renews the wrap. Removing the contact rotates the affected vault keys.

## Data and sync

Item types are login, passkey, TOTP, note, card, address, identity, bank account and SSH key. The type is encrypted. Card and address fields follow the HTML `autocomplete` tokens.

A signed manifest per vault commits to the list of valid items with their revision and ciphertext hash. Manifests form a hash chain. Clients accept a new manifest only if it descends from the last one they verified. The rules are in [`spec/state-model.md`](../spec/state-model.md).

- Merges are done by the client, per field. The later change wins, based on a hybrid logical clock. Losing values are kept in the item's history.
- If one side deletes an item and the other edits it, the edit wins and the user is told.
- Deleted items can be restored for 30 days.
- Passkeys are only created or deleted, never merged. Their signature counter is always 0.
- Attachments are encrypted in blocks with their own key, which is stored inside the encrypted item.
- An item carries the last 20 values of each field in its encrypted content.
- The list of items is encrypted too. The server stores blobs without knowing which item they belong to.

## Platforms

| Platform | Integration | Notes |
| --- | --- | --- |
| iOS, iPadOS | `ASCredentialProviderExtension` | Passwords, passkeys from iOS 17, codes from iOS 18. Suggests and saves new passwords from iOS 26.2. The extension has little memory, so it unlocks with the hardware key and never runs Argon2id. |
| macOS | Same extension, plus a Safari web extension | |
| Android | Credential Manager from Android 14, Autofill Framework | No accessibility service. |
| Windows 11 | Passkey provider API | Passwords through the browser extension. |
| Linux | None | Browser extension. |
| Browsers | WebExtension, Manifest V3 | |

The extension needs biometrics. A wrap for those who have none, whose key expires after five minutes, is planned.

### Autofill rules

- The system decides which suggestions it shows above the keyboard. The app registers the address of each login for that, but it does not learn which page the suggestion is for. The rules below hold for the list that the extension shows.
- The default is the exact host. "Whole domain" follows the Public Suffix List. Regular expressions are an explicit exception per item and are never imported automatically.
- Logins are never filled into cross-origin iframes. Cards may be, after the user picked one and saw the target origin.
- Cards and identity data are never filled without a selection.
- Before filling, the content script checks that the field is visible, not transparent and not covered.

### Browser extension keys

Browsers have no keychain, so the Secret Key is never stored there in plaintext.

- Connected mode uses native messaging to the desktop app. The extension holds no account keys. The app checks the host rule again and releases a single item after confirmation.
- Standalone mode requires a passkey or security key with the WebAuthn PRF extension. Its output protects the Secret Key and the local wrap. The master password is still required. Without PRF there is no standalone mode.

In standalone mode, unlocked keys sit in `storage.session`, encrypted with a non-extractable WebCrypto key that is recreated on every browser start.

## Server compatibility

Store apps update themselves, but self-hosted servers often lag behind by months.

- `GET /api/info` returns the server version, the minimum client version and a list of capabilities. Clients enable features by capability. Security parameters never come from this response.
- Each API version is supported for at least 12 months after it is superseded.
- CI tests new clients against older server releases.

## Backup and restore

The server creates daily backups, encrypted with age to a public key whose private half only the admin has. Backups may be kept for years, so the keys are post-quantum hybrids. A backup includes the OPAQUE server state (`oprf_seed` and the server's private key). Without it no existing password or recovery login works.

Backups are tested in three ways:

1. Before encryption, the server restores each snapshot into a temporary database and checks it.
2. Once a day it reads all stored backups back and compares their hashes.
3. The admin runs `vault-server verify` with the private key on their own machine.

After a restore the server is older than its clients. Clients cannot tell this apart from a rollback attack, so they never accept the older state. They upload their newer signed state. Password and recovery logins stay blocked for an account until one of its devices has reconciled it or the admin has released it.

Users can export all items into a file encrypted with a separate password. It is a regular age file containing JSON in the format of Bitwarden, so other tools can open it. CXF will follow for direct transfers between apps. An export without encryption shows a warning first. Attachments are not part of it and have to be saved separately.

## Further reading

- [RFC 9807, OPAQUE](https://www.rfc-editor.org/rfc/rfc9807.html)
- [RFC 9180, HPKE](https://www.rfc-editor.org/rfc/rfc9180.html)
- [Zero Knowledge (About) Encryption](https://zkae.io/), attacks on password managers with a malicious server
- [DOM-based extension clickjacking](https://marektoth.com/blog/dom-based-extension-clickjacking/)
