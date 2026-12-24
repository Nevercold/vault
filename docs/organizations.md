# Single sign-on for organizations

This guide is for people who run a server for an organization. How it works is in the [design](design.md#single-sign-on) and the [specification](../spec/organizations.md).

## Identity provider

1. Create a public OpenID Connect client with PKCE (S256) at your provider. The only redirect address is `digital.wltr.vault:/login`. The app needs the scopes `openid`, `email` and `profile`.
2. Allow the provider on the server, with the exact issuer: `VAULT_SSO_ISSUERS=https://login.example.org`.
3. An owner enters the issuer and the client ID in the app, in the settings of the organization.

The app can also create a token for SCIM there. With it, your provider can end the access of people who leave.

## Adding members automatically

Without this, an admin invites every person and accepts them. The confirmation service adds everyone who can log in at your provider. It cannot do anything else, but whoever controls it can add members. Run it on another machine than the server.

Set it up once, with an account of its own:

```
export VAULT_DIR=/var/lib/vault-confirm
vault register --server https://vault.example.org --email confirm@example.org
vault confirm join 'vault-invite:…'
```

The link is an invitation that an owner has created in the app. The owner then chooses "Accept as Service".

Now start the service. It reads the master password from standard input:

```
vault --stdin confirm run < /etc/vault-confirm/password
```

It prints a link for new members, which you can put on your intranet. The link stays valid until the service is removed from the organization. Only people your provider lets log in to the client can use it, so restrict the client to the right group there.

New members see nothing until an admin shares a vault with them. When someone leaves, end their account at the provider first. Otherwise they could join again.
