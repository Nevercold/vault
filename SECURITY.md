# Security

This is an early draft that nobody has reviewed externally. Do not use it for real passwords yet.

## Reporting a vulnerability

Please do not open a public issue. Use [Report a vulnerability](https://github.com/Nevercold/vault/security/advisories/new) instead, which only the maintainers can read.

Helpful details are the commit, the steps to reproduce the problem, and what an attacker gains. Please use test accounts and your own server, and do not send real vault data.

## Scope

Everything in this repository, including mistakes in the [specification](spec/README.md) and the [design](docs/design.md). Particularly interesting is anything that lets a server or somebody on the network read or change the contents of a vault, or replace the keys of a user without being noticed.

There are no releases yet, so fixes only go to `main`.
