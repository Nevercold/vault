# Specification

The specification defines formats and validation rules for the core, the server and all clients. The [design document](../docs/design.md) explains the reasoning.

- [State model](state-model.md): signatures, vault genesis, member list, manifest, account state, restore (draft)
- [Keys and wraps](keys.md): password input, OPAQUE, key hierarchy, associated data, sharing (draft)
- [Items](items.md): clocks, fields, merging, padding, item list (draft)
- [Test vectors](vectors/README.md)
- [Organizations](organizations.md): root key, state, vaults, recovery, invitations (draft)
- [Server API](server-api.md): calls, errors, limits, restore

MUST, MUST NOT and SHOULD are used as described in RFC 2119.
