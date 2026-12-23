# vault

A self-hosted password manager with end-to-end encryption. `vault` is only the package name; the app does not have a name yet.

This is an early draft. So far there is a design, part of the specification, and Rust crates for state validation (`core/state`) the key hierarchy (`core/crypto`) and items (`core/model`). Nothing has been reviewed externally. Do not use it for real passwords.

- [Design](docs/design.md)
- [Specification](spec/README.md)

## Layout

| Directory | Contents | License |
| --- | --- | --- |
| `spec/` | Protocol and formats, test vectors | to be decided |
| `core/` | Rust workspace shared by clients and server | GPL-3.0 |
| `server/` | Server | AGPL-3.0 |
| `apps/` | Client apps and browser extension | GPL-3.0 |

More directories will follow for the push relay, the organization services and the command line tool.

## Development

Rust 1.88 or newer is required.

```
cd core
cargo test
cargo clippy --all-targets -- -D warnings
```

Format changes start in `spec/`. The core, the server and the test vectors change in the same commit.
