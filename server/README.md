# Server

Stores encrypted vaults in a SQLite database. It needs a reverse proxy that handles TLS, because clients only connect to `https://` addresses.

## Running it

```
age-keygen -pq -o backup-key.txt        # on your own machine, age 1.3 or newer
export VAULT_BACKUP_RECIPIENT=age1pq1…  # the public key it prints
docker compose -f server/compose.yaml up -d
docker compose -f server/compose.yaml exec vault vault-server invite
```

The last command prints a code for one registration.

The compose file builds the image from this repository. Releases are also published as `ghcr.io/nevercold/vault-server` for amd64 and arm64. To check that such an image was built from this repository by its own workflow:

```
gh attestation verify oci://ghcr.io/nevercold/vault-server:<version> --repo Nevercold/vault
```

Without Docker, run `cargo run --release --package vault-server -- serve`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `VAULT_LISTEN` | `127.0.0.1:8080` | Address and port |
| `VAULT_DATA` | `data` | Directory of the database |
| `VAULT_REGISTRATION` | `invite` | `open`, `invite`, `organizations` or `closed`. With `organizations`, an invitation of an organization that has an identity provider also works. Such an invitation admits any number of accounts, and every account can create an organization, so everyone with an account can let others in. |
| `VAULT_BEHIND_PROXY` | `false` | Read client addresses from `X-Forwarded-For` |
| `VAULT_STORAGE_LIMIT` | `2048` | MiB each account can store, `0` for no limit. Signed states and keys have a limit of their own, which is always 128 MiB. |
| `VAULT_SSO_ISSUERS` | none | Addresses of identity providers that organizations may use, separated by commas |
| `VAULT_PUSH_RELAY` | none | Address of the relay for notifications on iPhones and iPads. There are none without it. |
| `VAULT_BACKUP_RECIPIENT` | none | Public age key. There are no backups without it. |
| `VAULT_BACKUP_DIR` | `backups` | Directory for backups |

The Docker image sets its own paths and listens on all interfaces of the container.

Set `VAULT_BEHIND_PROXY` only if the server cannot be reached without the proxy. Otherwise clients can choose their own address and avoid the rate limits. The proxy has to allow requests of 32 MiB that take 30 seconds. It should limit the connections and the time of a request for each client, because the server only sees the proxy.

Clients offer the hybrid key exchange `X25519MLKEM768` first. Use a proxy that supports it, such as Caddy 2.10 or nginx with OpenSSL 3.5. Vaults are end-to-end encrypted either way, but email addresses and other metadata are only protected by TLS.

## Backups

The server creates a backup when it starts and then every 24 hours. It keeps 7 daily, 4 weekly and 12 monthly ones, and reads all of them back once a day to find damaged files. Copy the directory to another machine, or [to a bucket](#to-a-bucket).

Check from time to time that you can decrypt a backup. This needs the private key, so do it on your own machine:

```
vault-server verify --identity backup-key.txt vault-1767225600.db.age
```

This does not prove who created the file, because the key for encryption is public. Only restore backups from a place that nobody else can write to.

To restore, stop the server, move the old database away and run:

```
vault-server restore --identity backup-key.txt vault-1767225600.db.age
```

After that, nobody can sign in until one of their devices has connected and shown its newest state. This prevents an old password from working again. If someone has lost all their devices, verify who they are and run `vault-server release <email>`.

The server also forgets what a backup must not bring back. Contacts have to ask for emergency access again, organizations need a new token for SCIM, their members log in at the identity provider once more, and unused invite codes are gone.

### To a bucket

`compose.s3.yaml` copies new backups to any storage with an S3 interface once an hour. They are already encrypted with your age key. Choose another location than the one of the server, and a bucket that nothing else uses.

Create the bucket with object lock, so that nobody can delete the backups of the last 14 days, not even with the access key. The lifecycle rules remove them after 90 days. Wait a few minutes before the first upload, because the settings may not apply right away. `aws s3api get-object-retention` shows whether a backup is protected.

```
export AWS_ENDPOINT_URL=https://<location>.your-objectstorage.com
aws s3api create-bucket --bucket <bucket> --object-lock-enabled-for-bucket
aws s3api put-object-lock-configuration --bucket <bucket> --object-lock-configuration file://server/s3/object-lock.json
aws s3api put-bucket-lifecycle-configuration --bucket <bucket> --lifecycle-configuration file://server/s3/lifecycle.json
```

If the provider supports it, create another access key for the server that can only list, read and write objects. Then create `server/.env`, readable only for you:

```
VAULT_BACKUP_RECIPIENT=age1pq1…
S3_ENDPOINT=https://<location>.your-objectstorage.com
S3_BUCKET=<bucket>
S3_ACCESS_KEY_ID=…
S3_SECRET_ACCESS_KEY=…
PING_URL=…
```

`PING_URL` is optional. It is called after each upload, for services that warn you when the calls stop. The container is also marked as unhealthy when there was no upload for two hours, or no new backup for 26 hours.

```
docker compose -f server/compose.yaml -f server/compose.s3.yaml up -d
```
