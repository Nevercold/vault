# vault

A self-hosted password manager with end-to-end encryption. `vault` is only the package name; the app does not have a name yet.

This is at the specification stage. Nothing has been reviewed externally. Do not use it for real passwords.

- [Design](docs/design.md)
- [Specification](spec/README.md)

## Layout

| Directory | Contents | License |
| --- | --- | --- |
| `spec/` | Protocol and formats, test vectors | to be decided |
| `core/` | Rust workspace shared by all clients | to be decided |
| `server/` | Server | AGPL-3.0 |
| `apps/` | Client apps and browser extension | GPL-3.0 |

More directories will follow for the push relay, the organization services and the command line tool.

Format changes start in `spec/`. The core, the server and the test vectors change in the same commit.
