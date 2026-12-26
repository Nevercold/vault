# Single sign-on for organizations

This guide is for people who run a server for an organization. How it works is in the [design](design.md#single-sign-on) and the [specification](../spec/organizations.md).

## Identity provider

1. Create a public OpenID Connect client with PKCE (S256) at your provider. The only redirect address is `digital.wltr.vault:/login`. The app needs the scopes `openid`, `email` and `profile`.
2. Allow the provider on the server, with the exact issuer: `VAULT_SSO_ISSUERS=https://login.example.org`.
3. An owner enters the issuer and the client ID in the app, in the settings of the organization.

The app can also create a token for SCIM there. With it, your provider can end the access of people who leave.

## Key server

Usually people set up new devices with their Secret Key, or with another device. With a key server, the login at your provider is enough, also after someone has lost everything. In return, you can open these accounts. Everyone who controls the key server or the identity provider can do the same, so protect both accordingly.

Another app on the device of a user could start the same login and receive the answer, because any app can use the redirect address. It would then get the keys of the account. Let your provider ask for consent or a second factor at every login to this client, so that people notice a login they did not start. With managed devices, only allow apps you trust.

Run it on another host than the server, behind a reverse proxy with TLS. It is part of the Docker image of the server, as `vault-key-server`.

```
export VAULT_KEYS_DATA=/var/lib/vault-keys
export VAULT_KEYS_KEY_FILE=/etc/vault-keys/key
vault-key-server new-key
vault-key-server serve --issuer https://login.example.org --client-id vault --behind-proxy
```

It takes at most 60 requests per minute from each client. `--behind-proxy` makes it read the client address from `X-Forwarded-For`, so only use it if nobody can reach the key server without the proxy.

Back up the key and the database, but not in the same place. Without them, people who lose all their devices lose their accounts.

An owner then enters the address in the app, below the identity provider. New people choose "Set Up with Your Organization" in the app and enter an invitation link. The same link works for their other devices. With `VAULT_REGISTRATION=organizations` on the server, they need no code to create the account.

Accounts that exist already are not affected. When someone leaves, end their account at the provider and delete their keys with `vault-key-server list` and `vault-key-server remove`. If they had logged in within the last 15 minutes, check the list again afterwards.

## Adding members automatically

Without this, an admin invites every person and accepts them. The confirmation service adds everyone who can log in at your provider. It cannot do anything else, but whoever controls it can add members. Run it on another machine than the server.

Set it up once, with an account of its own:

```
export VAULT_DIR=/var/lib/vault-confirm
vault register --server https://vault.example.org --email confirm@example.org
vault confirm join
```

It asks for a link, which is an invitation that an owner has created in the app. The owner then chooses "Accept as Service".

Now start the service. It reads the master password from standard input:

```
vault --stdin confirm run < /etc/vault-confirm/password
```

It prints a link for new members, which you can put on your intranet. The link stays valid until the service is removed from the organization. Only people your provider lets log in to the client can use it, so restrict the client to the right group there.

New members see nothing until an admin shares a vault with them. When someone leaves, end their account at the provider first. Otherwise they could join again.
