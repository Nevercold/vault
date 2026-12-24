# Push relay

Only the publisher of an app can send notifications to it. Servers of other people therefore send them to this relay, which forwards them to Apple. If you publish the app under your own account, run your own. Its address is built into the app, see `apps/apple/Signing.xcconfig`.

```
vault-relay new-key
vault-relay serve --apns-key-file AuthKey.p8 --apns-key-id <key ID> --apns-team-id <team ID>
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `VAULT_RELAY_LISTEN` | `127.0.0.1:8070` | Address and port |
| `VAULT_RELAY_KEY_FILE` | `relay.key` | Key for the handles. With another one, all devices have to register again. |
| `VAULT_RELAY_BEHIND_PROXY` | `false` | Read client addresses from `X-Forwarded-For` |
| `VAULT_RELAY_APNS_KEY_FILE` | none | Key for the Apple Push Notification service, from the developer account |
| `VAULT_RELAY_APNS_KEY_ID` | none | ID of this key |
| `VAULT_RELAY_APNS_TEAM_ID` | none | ID of the developer team |
| `VAULT_RELAY_APNS_TOPIC` | `digital.wltr.vault` | Identifier of the app |

It needs a reverse proxy with TLS, and is part of the Docker image of the server.

- The app sends the address of the device to `push/register` and gets a handle, which is this address in encrypted form. It gives the handle to its server.
- The server sends handles to `push/send`. The answer lists those that do not work anymore.

The relay stores nothing and there are no accounts. It sees the addresses of servers and devices, and when a server notifies which device. All notifications are the same. A device gets at most 30 in a day.
