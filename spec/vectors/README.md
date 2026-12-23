# Test vectors

`keys.json` covers the formats in [keys](../keys.md), signed objects from the [state model](../state-model.md), and the login nonce and join code of [organizations](../organizations.md). Bytes are in hexadecimal digits.

- `inputs` are chosen.
- `derived` follows from the inputs and the identities. An implementation has to get exactly these values.
- `sealed` contains random nonces and keys. An implementation has to decrypt these to the inputs. The identities under `identity` and `contact_identity` have to be opened first.

The keys are only used here. OPAQUE has its own vectors in [RFC 9807](https://www.rfc-editor.org/rfc/rfc9807).
