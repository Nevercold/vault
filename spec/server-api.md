# Server API v1

Draft 0, not reviewed.

The message types are defined in `core/protocol`, which client and server share. This document covers what the types do not say.

## 1. Transport

- `GET /api/info` returns version, supported API versions, capabilities, the registration mode and the address of the relay for notifications. `GET /healthz` checks the database.
- Every other call is a `POST` to `/api/v1/<path>` with a JSON body. Field names are the ones in `core/protocol`. Byte strings are unpadded base64url.
- Calls marked with S need `Authorization: Bearer <token>`. The token is derived from the login on both sides as described in [keys](keys.md) and never transmitted in a response. Only the reconcile call returns a random one.
- Bodies are limited to 32 MiB, blobs to 2 MiB. Calls without a session and `changes` are limited to 4 MiB, those with messages for pairing to 512 KiB, and those that only consist of a few ids, tokens or keys to 64 KiB.
- The server checks the session before it reads the body.
- Errors have a status other than 200 and the body `{"error": "<code>"}`.
- Each call runs in one database transaction.

| Code | Status | Meaning |
| --- | --- | --- |
| `malformed` | 400 | The body is not a valid message |
| `invalid` | 400 | A signature, hash or rule of the state model does not hold |
| `unauthorized` | 401 | Wrong credentials, or the session has ended |
| `fresh_login_required` | 403 | The session is older than 10 minutes |
| `reconcile_required` | 403 | The server was restored, see section 9 |
| `account_blocked` | 403 | The admin has to decide |
| `forbidden` | 403 | The role does not allow this |
| `registration_closed` | 403 | No registration without a valid code or invitation |
| `not_found` | 404 | Also returned for vaults the user is not a member of |
| `taken` | 409 | The email address or id is in use |
| `conflict` | 409 | The server's state is not an ancestor of the new one |
| `too_many_requests` | 429 | Rate limit |
| `login_required` | 403 | The organization wants a login at its identity provider |
| `unknown_provider` | 403 | The server does not allow this identity provider |
| `storage_full` | 507 | The owner of the vault has reached the limit in section 8 |
| `internal` | 500 | See the server's log |

## 2. Accounts

| Path | S | Purpose |
| --- | --- | --- |
| `register/start`, `register/finish` | | Both OPAQUE registrations, the first account state and the first vault |
| `login/start`, `login/finish` | | OPAQUE login with the password or the recovery key |
| `logout` | S | Ends the session |
| `account/get` | S | Wraps, encrypted private keys, key bundle, OPAQUE records and all account states |
| `account/delete` | S | Deletes the account |
| `account/states` | S | Appends signed account states |
| `account/credentials/start`, `account/credentials/finish` | S | Replaces credentials and rotates vault keys |
| `account/identity` | S | Replaces the identity key, all credentials and the user's own vaults |
| `reconcile/start`, `reconcile/finish` | | After a restore, see section 7 |
| `user/find` | S | Key bundle for an email address |

- The client chooses `user_id` and `device_id` at random.
- Email addresses are trimmed and converted to lower case.
- The server checks that the account states form a valid chain and that the newest one contains the hashes of the stored OPAQUE records.
- A new state MUST have a higher number than the newest stored one. Otherwise the call fails with `conflict`.
- An account state has at most 200 devices.
- Removing a device from the account state ends its sessions and needs a fresh login.
- Sessions of blocked accounts are not accepted.
- `account/credentials/finish` needs a fresh login. It contains all vault pushes that belong to the rotation, so either everything changes or nothing. If the password wrap differs from the stored one, all other sessions end and all wraps under the old `account_key` are deleted.
- With the registration mode `organizations`, `register/finish` accepts the id of an open invitation instead of a code, if the organization has an identity provider.
- `account/identity` needs a fresh login, and new registrations from `account/credentials/start`. It contains a new chain of account states and a replacement for every vault the user owns, together with the manifest that was copied. If the user owns other vaults or one of them has changed, the call fails with `conflict`. The new vaults take over the blobs they refer to, which were uploaded to the old ones. All other sessions end.
- `account/delete` needs a fresh login. It fails with `forbidden` if the user is an owner of an organization. The server deletes the vaults the user owns for all members, everything else about the user, and emergency access in both directions. Lists of members that others have signed still contain the `user_id`. The server therefore keeps it and never accepts it for a new account. The email address is free again. Clients leave all organizations first, so that the keys get replaced. The capability `account-deletion` in `/api/info` says that the server knows this call.
- For unknown email addresses `login/start` returns a stable fake `user_id` and the current level. The login then fails in the second step like one with a wrong password.
- `register/start` does not reveal whether a `user_id` is taken. The call then works with another id, so nobody can test the password of an account with it.
- `reconcile/start` answers `forbidden` for unknown ids, like for accounts that are not `pending`.
- `register/finish` does reveal whether an address is registered. Servers in the invite mode check the invite first.

Sessions last 30 days. If the device is not in the account state, they end after 10 minutes, unless the device adds itself before. Otherwise someone with the credentials could use the account without appearing in the list of devices. The server stores the SHA-256 of the token.

## 3. Vaults

| Path | S | Purpose |
| --- | --- | --- |
| `vault/list` | S | Current manifest hash of every vault the user is a member of |
| `vault/create` | S | Genesis, member lists, headers and a first manifest |
| `vault/pull` | S | Everything that is new since `known` and `list_number` |
| `vault/push` | S | A new manifest with what belongs to it |
| `vault/delete` | S | Only for the owner, or in organizations for those with the role `manage` |
| `vault/members` | S | Key bundles of all members |
| `vault/blobs/put`, `vault/blobs/get`, `vault/blobs/missing` | S | Upload, download, check |
| `changes` | S | Waits until something differs from the client's state |

### Push

The server applies the rules from the [state model](state-model.md) with the same code as the clients:

| Its state is | Result |
| --- | --- |
| an ancestor of the new manifest | store it, if the signature and the member list are valid |
| the new manifest | store only the grants and, if the user may write, the blob references |
| anything else | `conflict` |

Any member may push. What counts is who signed the manifest. This way a member with read access can bring a restored server up to date.

- `item_list` MUST match the hash in the manifest.
- `blobs` names uploaded blobs that the new list refers to. All of them MUST exist.
- `released` names blobs that are no longer used. The server deletes them after 30 days. It ignores the field if the user may not write.
- A user may store grants for themselves. Grants for others need the role `manage`, and never replace one that a user has made for their own devices. Grants for users who are not members are dropped.
- Grants have at most 8 KiB. Those of older key epochs are deleted, and new ones for another epoch than the one of the manifest are dropped.

The server cannot read item lists, so it cannot check whether `blobs` and `released` are complete. A wrong value by a writer only harms a vault they could overwrite anyway.

### Blobs

Blobs are uploaded before the push that refers to them. Without such a push they are deleted after 30 days. A download contains at most 16 blobs.

### Changes

`changes` returns immediately if the vault list, the organizations or the number of the newest account state differ from the one sent, and otherwise after 25 seconds at most. The client then syncs and calls it again.

## 4. Setting up a device

| Path | S | Purpose |
| --- | --- | --- |
| `pairing/open` | S | Leaves the first message under a `pairing_id` that the device derived from its code |
| `pairing/send` | | Adds the message for the next step |
| `pairing/receive` | | Waits up to 25 seconds for the message of a step |

The messages are defined in [keys](keys.md#8-devices). The server only passes them on and cannot verify them. It keeps them in memory for five minutes. A user has one exchange at a time, and opening another one ends it. Every step can be written once, so the second device that uses a code gets `conflict`. Unknown and expired ids get `not_found`.

## 5. Emergency access

| Path | S | Purpose |
| --- | --- | --- |
| `emergency/list` | S | Access the user has given and received |
| `emergency/put` | S | Adds or replaces the access of a contact |
| `emergency/delete` | S | Ends the access of a contact |
| `emergency/request` | S | Called by the contact, starts the waiting period |
| `emergency/refuse` | S | Called by the owner, ends the waiting period |

The objects are defined in [keys](keys.md#10-emergency-access). The server checks the signature of the owner, that they own all the vaults, and that the period is at most 365 days. Replacing an object does not restart a waiting period.

After the period, the contact can call `vault/pull` and `vault/blobs/get` for the vaults in the object until the owner refuses or deletes the access.

`emergency/list` returns a `version` that changes with any of the entries. Clients pass it to `changes`, so that a request reaches the owner right away.

## 6. Organizations

The states, invitations and keys are described in [organizations](organizations.md).

| Call | Purpose |
| --- | --- |
| `organization/list` | Organizations of the user, each with a hash that changes with anything in `organization/get` |
| `organization/get` | New states and approvals. Admins also get the members and their own invitations, unless they have to log in first. People who are not members need the id of an invitation. |
| `organization/preview` | States of an organization, for people who have an invitation but no account yet. Without a key server, the answer is `not_found`. Needs no session. |
| `organization/create` | First state and owners vault. Owners also use it to put an organization back on a restored server. |
| `organization/update` | New states, together with changes of vaults |
| `organization/delete` | By owners after a fresh login, with all vaults |
| `organization/approve` | Approval of a new root key by an owner |
| `organization/vaults` | All vaults with their keys for the recovery key, for owners |
| `organization/invitations/create`, `organization/invitations/delete` | By admins |
| `organization/join` | Leaves `user_id` and code for the admin who created the invitation |
| `organization/login` | Takes a token of the identity provider |
| `organization/provisioning` | Creates or deletes the token for SCIM, for owners |

- Without a recent login, calls for the vaults of an organization with an identity provider fail with `login_required`.
- Another duration for logins keeps the logins there are, but shortens them if necessary. Another provider or client ends them.
- `organization/update` fails with `conflict` if the last state in the request is not the newest one afterwards.
- Approvals are only stored for states of the chain and for the current proposal, and only if they are from an owner in the state before.
- People who are not in the newest state have no access to vaults of the organization, even if they are still in a member list.
- Owners have access to the ciphertext of all vaults.
- The hash of the newest states is part of `changes`.

## 7. Notifications

A server can notify devices when a contact asks for emergency access, or when someone wants to join an organization and an admin has to confirm it. For this it uses a relay, because only the publisher of an app can send notifications to it.

| Path | On | Purpose |
| --- | --- | --- |
| `push/register` | Relay | Turns the address of a device into a handle |
| `push/set` | Server, S | Stores or deletes the handle of the device |
| `push/send` | Relay | Notifies the devices of up to 100 handles. Returns those that will never work again. |

The handle is the address, encrypted with a key that only the relay has. It has at most 512 characters of base64url. A user can have 100 of them, and another one fails with `too_many_requests`. All notifications are the same and say nothing about the reason. The server deletes the handle when the session of the device ends.

## 8. Limits

| Limit | Value |
| --- | --- |
| Logins per email address | 10 per minute |
| Calls without a session per client address | 60 per minute |
| Open `changes` calls per user | 50 |
| Calls with more than 4 MiB at the same time per user | 8 |
| Hashes in one list of blobs | 200,000 |
| Open connections | 10,000, and 500 per client address without a proxy |
| Time for the headers of a request | 60 seconds |
| Time for a body | 30 seconds, and one more for each 64 KiB that the call allows |
| States, member lists, manifests, grants and approvals per account | 128 MiB |

IPv6 addresses count as the same client if their first 64 bits are the same.

The admin can also limit the storage of each account. The item lists and blobs of a vault count for its owner. The members of an organization who have joined with an account share the sum of their limits for its vaults. Requests that add up to 256 KiB may exceed the limit by 10 percent, so that passwords can be saved when attachments have filled it. Blobs that are not referred to only count towards a second limit, which is twice as high and includes everything. A request that needs no additional space always succeeds.

The server takes the client address from `X-Forwarded-For` only if it is configured to run behind a proxy. It then uses the last entry, which is the one the proxy added.

## 9. Restore

Restoring a backup sets all accounts to `pending` and deletes all sessions. Logins fail with `reconcile_required` until a device has shown the newest account state.

An account that was deleted after the backup comes back as `pending`. Nobody can use it unless one of its devices still has the account and shows its state.

A backup can bring back what someone has ended since. The server therefore also forgets requests for emergency access, tokens for SCIM, logins at identity providers, invite codes and queued notifications.

The device signs this object with the type `server-challenge`:

```cddl
server_challenge = {
  1: 1,
  2: id,                              ; server ID
  3: bytes .size 32,                  ; nonce, valid once and for one minute
  4: id,                              ; user_id
  5: id,                              ; device_id, must be in the account state
}
```

| The device's chain | Result |
| --- | --- |
| equals or continues the server's | stored, new session |
| is shorter than the server's | `conflict`, another device has to do it |
| differs | the account is blocked |

If the stored OPAQUE records do not match the newest state, the response has `credentials_outdated`. The device then uploads the current ones with `account/credentials/finish`. Until that is done, nobody can log in.

A client whose login fails because of wrong credentials, although the password unlocks the local data, tries to reconcile as well. The server may have been restored to a time before a password change.
