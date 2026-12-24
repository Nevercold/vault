use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use vault_crypto::opaque::Server as Opaque;

use crate::Error;
use crate::app::{now, random};

/// Each entry upgrades the schema by one version.
const MIGRATIONS: &[&str] = &[
    "
    CREATE TABLE meta (key TEXT PRIMARY KEY, value BLOB NOT NULL) STRICT;
    CREATE TABLE users (
        id BLOB PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        status TEXT NOT NULL,
        fingerprint BLOB NOT NULL,
        level INTEGER NOT NULL,
        password_record BLOB NOT NULL,
        password_wrap BLOB NOT NULL,
        recovery_record BLOB NOT NULL,
        recovery_wrap BLOB NOT NULL,
        identity BLOB NOT NULL,
        key_bundle BLOB NOT NULL
    ) STRICT;
    CREATE TABLE account_states (
        user_id BLOB NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        number INTEGER NOT NULL,
        data BLOB NOT NULL,
        PRIMARY KEY (user_id, number)
    ) STRICT;
    CREATE TABLE sessions (
        token_hash BLOB PRIMARY KEY,
        user_id BLOB NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        device_id BLOB NOT NULL,
        fresh_until INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE invites (code_hash BLOB PRIMARY KEY, expires_at INTEGER NOT NULL) STRICT;
    CREATE TABLE vaults (
        id BLOB PRIMARY KEY,
        genesis BLOB NOT NULL,
        head BLOB NOT NULL,
        manifest BLOB NOT NULL,
        item_list BLOB NOT NULL
    ) STRICT;
    CREATE TABLE headers (
        vault_id BLOB NOT NULL REFERENCES vaults (id) ON DELETE CASCADE,
        hash BLOB NOT NULL,
        payload BLOB NOT NULL,
        PRIMARY KEY (vault_id, hash)
    ) STRICT;
    CREATE TABLE member_lists (
        vault_id BLOB NOT NULL REFERENCES vaults (id) ON DELETE CASCADE,
        number INTEGER NOT NULL,
        data BLOB NOT NULL,
        PRIMARY KEY (vault_id, number)
    ) STRICT;
    CREATE TABLE members (
        vault_id BLOB NOT NULL REFERENCES vaults (id) ON DELETE CASCADE,
        user_id BLOB NOT NULL,
        role INTEGER NOT NULL,
        PRIMARY KEY (vault_id, user_id)
    ) STRICT;
    CREATE INDEX members_by_user ON members (user_id);
    CREATE TABLE grants (
        vault_id BLOB NOT NULL REFERENCES vaults (id) ON DELETE CASCADE,
        user_id BLOB NOT NULL,
        key_epoch INTEGER NOT NULL,
        kind TEXT NOT NULL,
        data BLOB NOT NULL,
        PRIMARY KEY (vault_id, user_id, key_epoch)
    ) STRICT;
    CREATE TABLE blobs (
        vault_id BLOB NOT NULL REFERENCES vaults (id) ON DELETE CASCADE,
        hash BLOB NOT NULL,
        data BLOB NOT NULL,
        released_at INTEGER,
        PRIMARY KEY (vault_id, hash)
    ) STRICT;
",
    "
    CREATE TABLE emergency (
        owner_id BLOB NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        contact_id BLOB NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        days INTEGER NOT NULL,
        data BLOB NOT NULL,
        requested_at INTEGER,
        PRIMARY KEY (owner_id, contact_id)
    ) STRICT;
    CREATE INDEX emergency_by_contact ON emergency (contact_id);
    CREATE TABLE emergency_vaults (
        owner_id BLOB NOT NULL,
        contact_id BLOB NOT NULL,
        vault_id BLOB NOT NULL REFERENCES vaults (id) ON DELETE CASCADE,
        PRIMARY KEY (owner_id, contact_id, vault_id),
        FOREIGN KEY (owner_id, contact_id)
            REFERENCES emergency (owner_id, contact_id) ON DELETE CASCADE
    ) STRICT;
    CREATE INDEX emergency_by_vault ON emergency_vaults (vault_id);
",
    "
    CREATE TABLE orgs (id BLOB PRIMARY KEY, genesis BLOB NOT NULL) STRICT;
    CREATE TABLE org_states (
        org_id BLOB NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
        number INTEGER NOT NULL,
        data BLOB NOT NULL,
        PRIMARY KEY (org_id, number)
    ) STRICT;
    CREATE TABLE org_members (
        org_id BLOB NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
        user_id BLOB NOT NULL,
        role INTEGER NOT NULL,
        PRIMARY KEY (org_id, user_id)
    ) STRICT;
    CREATE INDEX org_members_by_user ON org_members (user_id);
    CREATE TABLE org_approvals (
        org_id BLOB NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
        state BLOB NOT NULL,
        signer BLOB NOT NULL,
        data BLOB NOT NULL,
        PRIMARY KEY (org_id, state, signer)
    ) STRICT;
    CREATE TABLE org_proposals (
        org_id BLOB PRIMARY KEY REFERENCES orgs (id) ON DELETE CASCADE,
        data BLOB NOT NULL
    ) STRICT;
    CREATE TABLE org_invites (
        id BLOB PRIMARY KEY,
        org_id BLOB NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
        created_by BLOB NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        expires_at INTEGER NOT NULL,
        requested_by BLOB REFERENCES users (id) ON DELETE CASCADE,
        code BLOB
    ) STRICT;
    CREATE INDEX org_invites_by_org ON org_invites (org_id, created_by);
    ALTER TABLE vaults ADD COLUMN org_id BLOB REFERENCES orgs (id) ON DELETE CASCADE;
    CREATE INDEX vaults_by_org ON vaults (org_id);
    CREATE TABLE vault_recovery (
        vault_id BLOB PRIMARY KEY REFERENCES vaults (id) ON DELETE CASCADE,
        key_epoch INTEGER NOT NULL,
        data BLOB NOT NULL
    ) STRICT;
",
    "
    ALTER TABLE orgs ADD COLUMN sso_issuer TEXT;
    ALTER TABLE orgs ADD COLUMN provisioning_token BLOB;
    ALTER TABLE org_invites ADD COLUMN id_token TEXT;
    CREATE UNIQUE INDEX orgs_by_token ON orgs (provisioning_token);
    CREATE TABLE org_logins (
        org_id BLOB NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
        user_id BLOB NOT NULL,
        subject TEXT NOT NULL,
        email TEXT,
        user_name TEXT,
        valid_until INTEGER NOT NULL,
        PRIMARY KEY (org_id, user_id),
        UNIQUE (org_id, subject)
    ) STRICT;
    CREATE TABLE org_people (
        id BLOB PRIMARY KEY,
        org_id BLOB NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
        user_name TEXT NOT NULL,
        external_id TEXT,
        active INTEGER NOT NULL,
        UNIQUE (org_id, user_name)
    ) STRICT;
    -- Owners always have access. Otherwise a broken identity provider could
    -- lock everyone out.
    CREATE VIEW org_access AS
        SELECT org_id, user_id, role,
            role < 2 AND EXISTS (
                SELECT 1 FROM org_logins l JOIN org_people p ON p.org_id = l.org_id
                WHERE l.org_id = m.org_id AND l.user_id = m.user_id AND NOT p.active
                    AND (p.user_name IN (l.email, l.user_name) OR p.external_id = l.subject)
            ) AS deactivated,
            role < 2 AND sso_issuer IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM org_logins l
                WHERE l.org_id = m.org_id AND l.user_id = m.user_id
                    AND l.valid_until > unixepoch()
            ) AS login_required
        FROM org_members m JOIN orgs ON orgs.id = org_id;
",
    "
    ALTER TABLE org_invites ADD COLUMN is_open INTEGER NOT NULL DEFAULT 0;
    CREATE TABLE org_requests (
        invitation_id BLOB NOT NULL REFERENCES org_invites (id) ON DELETE CASCADE,
        user_id BLOB NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        code BLOB NOT NULL,
        id_token TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (invitation_id, user_id)
    ) STRICT;
",
    "
    CREATE TABLE push_handles (
        user_id BLOB NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        device_id BLOB NOT NULL,
        handle TEXT NOT NULL,
        PRIMARY KEY (user_id, device_id)
    ) STRICT;
    CREATE TABLE push_queue (
        user_id BLOB PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
        created_at INTEGER NOT NULL
    ) STRICT;
",
];

pub struct Database(pub(crate) Connection);

impl Database {
    /// Opens or creates a database and brings its schema up to date.
    pub fn open(path: &Path) -> Result<Self, Error> {
        create_private(path)?;
        let mut connection = Connection::open(path)?;
        connection.busy_timeout(std::time::Duration::from_secs(10))?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        connection.pragma_update(None, "foreign_keys", true)?;
        connection.pragma_update(None, "secure_delete", true)?;
        migrate(&mut connection)?;
        Ok(Database(connection))
    }

    /// Creates a code for one registration.
    pub fn create_invite(&self) -> Result<String, Error> {
        let code = vault_protocol::Id::from(random()?).to_string();
        let hash: [u8; 32] = Sha256::digest(&code).into();
        self.0.execute(
            "INSERT INTO invites (code_hash, expires_at) VALUES (?1, ?2)",
            params![hash, now() + 7 * 24 * 60 * 60],
        )?;
        Ok(code)
    }

    /// Unlocks an account after a restore. Returns whether there was one.
    pub fn release(&self, email: &str) -> Result<bool, Error> {
        let changed = self.0.execute(
            "UPDATE users SET status = 'active' WHERE email = ?1 AND status != 'active'",
            [email.trim().to_lowercase()],
        )?;
        Ok(changed == 1)
    }
}

/// Creates an empty file that only this user can read, if there is none.
/// SQLite uses the same mode for the files next to it.
pub(crate) fn create_private(path: &Path) -> Result<(), Error> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    Ok(())
}

fn migrate(connection: &mut Connection) -> Result<(), Error> {
    let tx = connection.transaction()?;
    let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let applied = usize::try_from(version).unwrap_or(usize::MAX);
    let Some(pending) = MIGRATIONS.get(applied..) else {
        return Err(Error::Internal(
            "the database was created by a newer version of the server".into(),
        ));
    };
    for migration in pending {
        tx.execute_batch(migration)?;
    }
    if version == 0 {
        let entries = [
            ("opaque", Opaque::generate().to_bytes().to_vec()),
            ("enumeration_key", random::<32>()?.to_vec()),
            ("server_id", random::<16>()?.to_vec()),
        ];
        for (key, value) in entries {
            tx.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2)",
                params![key, value],
            )?;
        }
    }
    tx.pragma_update(None, "user_version", MIGRATIONS.len() as i64)?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn meta(connection: &Connection, key: &str) -> Result<Vec<u8>, Error> {
    connection
        .query_row("SELECT value FROM meta WHERE key = ?1", [key], |row| {
            row.get(0)
        })
        .optional()?
        .ok_or_else(|| Error::Internal(format!("{key} is missing from the database")))
}
