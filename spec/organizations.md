# Organizations

Status: draft.

An organization is a list of people with roles, signed by a root key or by admins. It owns vaults that do not depend on a single account. The types and notation are those of the [state model](state-model.md).

## 1. Keys

| Key | Held by | Purpose |
| --- | --- | --- |
| Root key (Ed25519) | owners | Appoints admins and owners, replaces the recovery key |
| Recovery key (X-Wing) | owners | Opens vaults whose managers are all gone |
| Identity keys | each member | Everything else |

The private root and recovery keys are stored in the item with the id `01` (16 times) of the owners vault, an ordinary organization vault that only owners may be members of. The `account_key` of a member is never encrypted for the organization.

## 2. Genesis (`org-genesis`)

```cddl
org_genesis = {
  1: 1,
  2: bytes .size 32,                  ; random
  3: fingerprint,                     ; first root key
}
```

`org_id = H(org_genesis)`. It is signed by the root key.

## 3. Organization state (`org-state`)

```cddl
org_state = {
  1: 1,
  2: hash,                            ; org_id
  3: u,                               ; number, starts at 1
  4: hash / null,                     ; H of the previous state, null only for number 1
  5: fingerprint,                     ; root key
  6: tstr,                            ; name, 1 to 100 characters
  7: bytes .size 1216,                ; public recovery key
  8: hash,                            ; vault_id of the owners vault
  9: 0 / 1,                           ; whether members may export items
  10: [+ org_member],                 ; sorted by user_id, no duplicates
  11: org_sso / null,
}
org_sso = {
  1: tstr,                            ; issuer
  2: tstr,                            ; client_id
  3: 1..720,                          ; hours that a login lasts
  4: tstr / null,                     ; address of the key server, see section 11 of keys.md
}
org_member = {
  1: id,                              ; user_id
  2: fingerprint,
  3: 0 / 1 / 2 / 3,                   ; member, admin, owner, confirmation service
}
```

Rules:

1. State 1 is signed by the key from the genesis record and names it in field 5.
2. State n+1 references state n in field 4.
3. The root key may change everything except field 5.
4. Admins and owners may sign with their identity key. They may only add, change or remove entries that have role 0 before and after.
5. Everyone except owners may sign a state that differs only in the absence of their own entry. This is how they leave. Confirmation services may also sign a state that only has additional entries with role 0.
6. There is always at least one owner. Fingerprints are unique, and none of them is the root key.
7. Field 5 changes only as described in section 4.

Clients and the server keep all states. A client MUST reject an answer whose states are not in strictly ascending order, and only stores those it has verified. A client never replaces a state it knows by another one with the same number. If it is shown one, the server or an owner is misbehaving, and the client stops all changes in the organization.

A chain has two advantages over certificates: a removal is a state like any other and needs no revocation list that a server could withhold, and vaults can refer to a certain state.

## 4. Replacing the root key

An owner who leaves knows the root key, so it has to be replaced. A signature by the old key is not enough for that, because a former owner could make one too.

```cddl
root_approval = {                     ; signed, type "org-root-approval"
  1: 1,
  2: hash,                            ; H of the state with the new root key
}
```

A state with another key in field 5 is signed by the old root key. Clients accept it if approvals by more than half of the owners in the previous state exist, signed with their identity keys.

If there are not enough owners left, members have to get the hash of the new state through another channel, as in a new invitation. A state confirmed that way may be signed by the old or the new root key. The hash also covers all states before it.

The recovery key is replaced in the same state, and the managers replace the keys of all vaults afterwards.

An owner who removes another one, or takes this role from them, proceeds as follows:

1. Publish the state without that owner, together with a new key and member list of the owners vault.
2. Store new root and recovery keys in the owners vault, as field `next`. Field `keys` has the current ones and `previous` all earlier ones.
3. Publish the state with the new keys.

Clients of the other owners approve that state without asking, if it contains the keys from `next` and nothing else has changed. Only current owners can write to the owners vault. Earlier recovery keys are kept for vaults that have no manager who could replace their key.

## 5. Vaults

The genesis record of an organization vault has kind 1. Field 4 is the fingerprint of the admin who created it and signed the record, field 5 the `org_id`. The member list has one more field:

```cddl
  6: { 1: u, 2: hash },               ; number and H of an organization state
```

These rules replace rules 1 to 5 for private vaults:

1. List 1 is signed by the key from the genesis record.
2. List n+1 references list n. Its signer has role 2 (`manage`) in list n, or is the root key in the state from field 6 of list n+1.
3. The number in field 6 never decreases, and the hash is that of the state with this number.
4. Role 3 does not exist. At least one member has role 2.
5. All members are in the state named in field 6, with the same fingerprint, and are not confirmation services. Those with role 2 are admins or owners there. In the owners vault, everyone is an owner.
6. The signer of the newest list is an admin, an owner or the root key in the newest state the client knows.
7. The signer of the newest manifest is in the newest state the client knows, in addition to the rules for manifests.

Rule 6 and 7 apply to what a client receives, not to what it has accepted before. The newest signer confirms everything before it through the hashes, so older signers may have left. Without rule 6, a former admin could sign a list that refers to an old state.

When someone leaves, the vaults they had access to get a new `vault_key`, a new member list and a new manifest, signed by one of the remaining managers. Until that has happened, a device without an earlier state of the vault cannot open it. It reports this as unconfirmed, not as an attack.

This also applies to people who have come back in the meantime. Managers therefore compare the member list with every state since the one it names, not only with the newest one, before they sign a new list.

A manager may have to accept a change that someone made shortly before leaving. If rule 6 or 7 fails, their client checks both against the organization state named by the member list it knows, and by the newest list if it does not know the vault yet. It then has to publish a new list right away. From then on the list names a state without the former member. Until then, a former member who works together with the server can still change what they were allowed to change before.

A client that receives a list referring to an organization state it does not know fetches the missing states first. The server cannot hide a removal from someone who sees newer changes to a vault.

## 6. Recovery

```cddl
org-recovery = {                      ; signed, type "org-recovery"
  1: 1,
  2: hash,                            ; org_id
  3: hash,                            ; vault_id
  4: u,                               ; key_epoch
  5: u,                               ; suite, see keys.md
  6: bytes,                           ; HPKE encapsulated key
  7: bytes,                           ; encrypted vault_key
}
```

HPKE `info` is `vault/v1/org-recovery`. The associated data is the CBOR array of fields 2 to 5. The server rejects new keys of organization vaults without this object. It cannot check whether the key in it is the right one. Owners notice a wrong one because the item list, whose hash is in the signed manifest, cannot be decrypted with it.

Every member who uploads a vault signs this object. Clients of owners MUST reject it if the signer is in none of the vault's member lists. The signer does not have to be in the newest one: they may have left, and vaults that everyone has left are what the recovery key is for.

If a vault has no manager left, an owner opens it with the recovery key and signs a new member list with the root key. All members see in the list that this has happened.

Private vaults of members are not covered. Losing all owners means losing the root key.

## 7. Invitations

An invitation is a link that the organization sends through its own channels, never through the server:

```
vault-invite:<org_id>.<H(newest state)>.<invitation_id>.<secret>@<server address>
```

The link opens the app. It MUST NOT be a web address, because a page of the server could then read the secret. `secret` consists of 32 random bytes and is stored in the home vault of the admin who created the invitation. All values are base64url without padding.

1. The new member's client loads the states and requires that the state with the hash from the link is one of them.
2. It sends `user_id`, its fingerprint and `HMAC-SHA-256(secret, request)` to the server, where `request` is the CBOR array `["vault/v1/org-join", org_id, invitation_id, user_id, fingerprint]`.
3. The admin's client checks the code and adds the member to a new state. An invitation works once and expires after 7 days.

Each user stores the `org_id` and the hash from the link in their home vault, so that all their devices accept the same organization. Clients ignore organizations that are not stored there. The member can also confirm a state with a new root key this way, by opening a new link.

Whoever has the link chooses the `user_id` in the request, and the server says which email address belongs to it. An ordinary invitation MUST therefore only add an entry. The admin's client refuses it if the `user_id` is already in the state. Otherwise an invited person who works together with the server could put their own fingerprint into the entry of an owner.

Members who have replaced their identity need an invitation that was made for them. The admin's client stores their `user_id` with the secret, refuses requests with another one, and replaces the fingerprint in their entry after the admin has confirmed that. The role stays the same. Owners cannot be replaced this way. They are removed, which also replaces the root key, and then invited as new members.

The link authenticates both sides: the organization through the hash, and the new member through the secret. Whoever sees the link before it is used can take the place of the invited person, so admins see the email address of the account before they confirm.

The state only has the `user_id` and the fingerprint of each member. The email addresses come from the server, which could exchange them, so that an owner appoints the wrong person. Clients show the address that the user has stored for a contact with this fingerprint, and never show the address of a contact for anyone else. Before the user makes someone an admin or owner who is not a contact, clients SHOULD show the fingerprint.

## 8. Single sign-on

An identity provider proves who someone is. It cannot decrypt anything, so members keep their own password and Secret Key. It does two things:

- Admins see who is behind a request to join, without trusting the server.
- The server only gives the vaults of the organization to members with a recent login.

Organizations that run a [key server](keys.md#11-key-servers) are the exception. There, a login gives access to the accounts that were created with it.

Field 11 of the state names an OpenID provider and the client ID of the app there. Because it is signed by the root key, the server cannot send members to another login page.

The app uses the authorization code flow with PKCE as a public client, with the redirect address `digital.wltr.vault:/login`. The client ID MUST NOT have any other redirect address. The nonce binds the token to the keys of the account:

```
nonce = hex(SHA-256(CBOR(["vault/v1/org-login", org_id, user_id, fingerprint])))
```

The app compares `state` in the address it is called back with, and `iss` as described in [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207). If the provider announces `authorization_response_iss_parameter_supported`, a login without `iss` is refused.

Whoever checks an ID token gets the keys of the provider themselves, over TLS from the address in the state. They check the signature, `iss`, `aud`, `azp`, `nonce` and `iat`. The algorithm has to fit the key. Supported are RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384 and EdDSA.

1. Joining: the new member adds an ID token to their request. The admin's client accepts it for 8 days and shows the email address or user name in it, but no address with `email_verified` set to false. Without a valid token it refuses to add the member.
2. Syncing: members send an ID token that is at most 10 minutes old. The server then gives them access for the hours in the state. The first login of a member decides which subject belongs to them, and a subject belongs to one member only.

Owners need no login. Otherwise a broken or hostile provider could lock everyone out. Without a login, members can still read what is on their device.

The operator of a server lists the providers it works with. This keeps users from making the server connect to any address.

### Provisioning

Owners can create a token for the provider, which then manages a list of people with [SCIM 2.0](https://www.rfc-editor.org/rfc/rfc7644) at `/scim/v2/Users`. The server compares `userName` with the email address and the user name of the last login, and `externalId` with the subject.

- Active people who are not members are shown to admins. Only an admin can add them, because that needs a signature.
- Deactivated members lose access to the server right away, except owners. Admins see this and remove them, which replaces the keys. Until then they still have the old keys, but get no data.
- `DELETE` deactivates. Groups, passwords and other attributes are ignored.

The token of the provider cannot give anyone access. It can only take it away.

### Confirmation service

An organization can let a service add members, so that no admin has to be there. The service is an ordinary account, used by a program that runs without a user. An owner gives it role 3. It can add members with role 0 and nothing else, and it can never be in a vault. It needs no login itself.

1. The service creates an open invitation. The link has the same form as in section 7, but it does not expire, and many people can use it.
2. New members send an ID token with their request, as described above. The service checks the token and the code, and signs a state with the new members. It declines all other requests.
3. People who are members already cannot use an open invitation. Replacing the fingerprint in their entry needs an admin.

Whoever controls the service can add members. They get no vaults until an admin shares one with them, so admins should look at the email address before they do. The service SHOULD run on another host than the server.

## 9. Required test cases

The cases for sections 2 to 5 are in `core/state/tests/organizations.rs`.

1. An admin who appoints another admin, changes the name or removes an owner.
2. A member who removes someone else, or changes their own role.
3. Two different states with the same number.
4. A new root key without approvals, with half of the owners, with approvals by former owners, and with a hash from another channel.
5. A removed admin who signs a member list that refers to an old state.
6. A removed member who signs a manifest.
7. A member list with someone who is not in the organization, or with a manager who is not an admin.
8. A vault of one organization presented with the state of another one.
9. An owners vault with an admin in it.
10. A confirmation service that adds an admin, changes or removes a member, or is in a member list of a vault.
11. States out of order, from the server and from storage.
12. A request with the `user_id` of an owner, for an ordinary invitation.
13. A member who is removed and added again before a manager of their vaults has synced.
