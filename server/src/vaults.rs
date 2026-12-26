use std::collections::{HashMap, HashSet};

use rusqlite::{OptionalExtension, Transaction, params};
use vault_crypto::{OrgRecovery, blob_hash};
use vault_protocol as api;
use vault_protocol::{ErrorCode, GrantKind};
use vault_state::{
    Genesis, Hash, Id, Kind, Manifest, MemberList, OrgRole, Organization, Outcome, Role, Signed,
    Vault, hash,
};

use crate::accounts::{decode_all, read_user};
use crate::app::{ensure, now};
use crate::storage::{self, Payer};
use crate::{Error, emergency, organizations};

/// The largest ones are shares, with an encrypted key and a signature.
const MAX_GRANT: usize = 8 << 10;

/// Contacts with emergency access can read a vault without being a member.
fn require_read(tx: &Transaction, vault_id: &Hash, user_id: &Id) -> Result<(), Error> {
    if !emergency::may_read(tx, vault_id, user_id)? {
        role(tx, vault_id, user_id)?;
    }
    Ok(())
}

/// Owners of an organization can take over its vaults, so they have access to all
/// of them. People who left it have none, even if they are still in a list.
pub(crate) fn role(tx: &Transaction, vault_id: &Hash, user_id: &Id) -> Result<Role, Error> {
    let found: Option<(Option<i64>, bool)> = tx
        .query_row(
            "SELECT CASE WHEN org_access.role = ?3 THEN ?4 ELSE members.role END,
                COALESCE(login_required, 0)
             FROM vaults
             LEFT JOIN members ON vault_id = vaults.id AND members.user_id = ?2
             LEFT JOIN org_access
                ON org_access.org_id = vaults.org_id AND org_access.user_id = ?2
             WHERE vaults.id = ?1 AND (vaults.org_id IS NULL OR NOT deactivated)",
            params![
                vault_id,
                user_id,
                OrgRole::Owner as i64,
                Role::Manage as i64
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    // Do not reveal whether the vault exists.
    let (Some(role), login_required) = found.unwrap_or_default() else {
        return Err(ErrorCode::NotFound.into());
    };
    ensure(!login_required, ErrorCode::LoginRequired)?;
    Ok(Role::from_uint(role as u64)?)
}

fn headers(tx: &Transaction, vault_id: &Hash) -> Result<Vec<Vec<u8>>, Error> {
    let mut query = tx.prepare("SELECT payload FROM headers WHERE vault_id = ?1")?;
    let rows = query.query_map([vault_id], |row| row.get(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

fn decode_list(signed: &[u8]) -> Result<MemberList, Error> {
    let signed = Signed::decode(signed)?;
    Ok(MemberList::decode(signed.verify(Kind::MemberList)?.0)?)
}

/// Loads what was verified when it was stored.
fn load(tx: &Transaction, vault_id: &Hash) -> Result<Vault, Error> {
    let (genesis, head): (Vec<u8>, Hash) = tx.query_row(
        "SELECT genesis, head FROM vaults WHERE id = ?1",
        [vault_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let list: Vec<u8> = tx.query_row(
        "SELECT data FROM member_lists WHERE vault_id = ?1 ORDER BY number DESC LIMIT 1",
        [vault_id],
        |row| row.get(0),
    )?;
    Ok(Vault::from_trusted(
        Genesis::verify(&Signed::decode(&genesis)?, vault_id)?,
        decode_list(&list)?,
        head,
        &headers(tx, vault_id)?,
    )?)
}

/// The organization that a new vault belongs to.
fn organization_id(request: &api::CreateVault) -> Result<Option<Hash>, Error> {
    let genesis = Signed::decode(&request.genesis.0)?;
    Ok(Genesis::verify(&genesis, &request.vault_id.0)?.organization)
}

fn organization(tx: &Transaction, genesis: &Genesis) -> Result<Option<Organization>, Error> {
    let id = genesis.organization.as_ref();
    id.map(|id| organizations::load(tx, id)).transpose()
}

pub(crate) fn create(
    tx: &Transaction,
    limit: u64,
    user_id: &Id,
    request: api::CreateVault,
) -> Result<api::Empty, Error> {
    let payer = match organization_id(&request)? {
        Some(id) => Payer::Organization(id),
        None => Payer::User(*user_id),
    };
    storage::limited(tx, limit, &payer, || insert(tx, user_id, request, None))
}

/// Adds a vault. It takes over the blobs it needs from the vault it replaces.
fn insert(
    tx: &Transaction,
    user_id: &Id,
    request: api::CreateVault,
    replaced: Option<&Hash>,
) -> Result<api::Empty, Error> {
    let vault_id = request.vault_id.0;
    let org_id = organization_id(&request)?;
    let exists: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM vaults WHERE id = ?1)",
        [vault_id],
        |row| row.get(0),
    )?;
    ensure(!exists, ErrorCode::Taken)?;
    let organization = org_id.map(|id| organizations::load(tx, &id)).transpose()?;
    let push = request.push;
    check_hashes(&push)?;
    let vault = Vault::open(
        &vault_id,
        &Signed::decode(&request.genesis.0)?,
        &decode_all(&push.lists)?,
        &Signed::decode(&push.manifest.0)?,
        &payloads(&push.headers),
        organization.as_ref(),
    )?;
    let role = vault
        .members()
        .members
        .iter()
        .find(|m| m.user_id == *user_id)
        .map(|m| m.role);
    // Nobody has a higher role in vaults of organizations.
    let required = if org_id.is_some() {
        Role::Manage
    } else {
        Role::Owner
    };
    ensure(role == Some(required), ErrorCode::Forbidden)?;
    tx.execute(
        "INSERT INTO vaults (id, genesis, head, manifest, item_list, org_id)
         VALUES (?1, ?2, x'', x'', x'', ?3)",
        params![vault_id, request.genesis.0, org_id],
    )?;
    if let Some(old) = replaced {
        for blob in &push.blobs {
            tx.execute(
                "UPDATE blobs SET vault_id = ?1 WHERE vault_id = ?2 AND hash = ?3",
                params![vault_id, old, blob.0],
            )?;
        }
    }
    store(tx, user_id, required, &vault_id, &vault, 0, push)
}

/// Puts new vaults in the place of all vaults the user owns.
pub(crate) fn replace_owned(
    tx: &Transaction,
    limit: u64,
    user_id: &Id,
    vaults: Vec<api::ReplaceVault>,
) -> Result<(), Error> {
    let mut query = tx.prepare(
        "SELECT id, head FROM vaults JOIN members ON vault_id = id
         WHERE user_id = ?1 AND role = ?2",
    )?;
    let owned: HashMap<Hash, Hash> = query
        .query_map(params![user_id, Role::Owner as i64], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?
        .collect::<Result<_, _>>()?;
    let known: HashMap<Hash, Hash> = vaults
        .iter()
        .map(|vault| (vault.old.vault_id.0, vault.old.manifest.0))
        .collect();
    ensure(known.len() == vaults.len(), ErrorCode::Invalid)?;
    ensure(owned == known, ErrorCode::Conflict)?;
    storage::limited(tx, limit, &Payer::User(*user_id), || {
        for vault in vaults {
            let old = vault.old.vault_id.0;
            ensure(organization_id(&vault.new)?.is_none(), ErrorCode::Invalid)?;
            insert(tx, user_id, vault.new, Some(&old))?;
            tx.execute("DELETE FROM vaults WHERE id = ?1", [old])?;
        }
        Ok(())
    })
}

/// Any member may bring the server up to date. Whether the change is allowed
/// depends on who signed it.
pub(crate) fn push(
    tx: &Transaction,
    limit: u64,
    user_id: &Id,
    request: api::PushVault,
) -> Result<api::Empty, Error> {
    let role = role(tx, &request.vault_id.0, user_id)?;
    let payer = storage::payer(tx, &request.vault_id.0)?;
    storage::limited(tx, limit, &payer, || accept(tx, user_id, role, request))
}

fn accept(
    tx: &Transaction,
    user_id: &Id,
    role: Role,
    request: api::PushVault,
) -> Result<api::Empty, Error> {
    let vault_id = request.vault_id.0;
    let push = request.push;
    check_hashes(&push)?;
    let mut vault = load(tx, &vault_id)?;
    let organization = organization(tx, vault.genesis())?;
    let known_list = vault.members().number;
    let outcome = vault.accept(
        &Signed::decode(&push.manifest.0)?,
        &payloads(&push.headers),
        &decode_all(&push.lists)?,
        organization.as_ref(),
    )?;
    match outcome {
        Outcome::Advanced => store(tx, user_id, role, &vault_id, &vault, known_list, push),
        Outcome::Unchanged => {
            // Nobody signed the references, so they need the right to write.
            // Others may send them, but they have no effect.
            if role >= Role::Write {
                release_blobs(tx, &vault_id, &push.released)?;
                refer_to_blobs(tx, &vault_id, &push.blobs)?;
            }
            let epoch = vault.manifest().ok_or(ErrorCode::Invalid)?.key_epoch;
            store_grants(tx, user_id, role, &vault_id, epoch, push.grants)?;
            Ok(api::Empty {})
        }
        Outcome::ServerBehind | Outcome::Fork { .. } => Err(ErrorCode::Conflict.into()),
    }
}

fn check_hashes(push: &api::Push) -> Result<(), Error> {
    let longest = push.blobs.len().max(push.released.len());
    ensure(longest <= api::MAX_HASHES, ErrorCode::Invalid)
}

fn payloads(headers: &[api::Bytes]) -> Vec<Vec<u8>> {
    headers.iter().map(|h| h.0.clone()).collect()
}

/// Stores a verified push.
fn store(
    tx: &Transaction,
    user_id: &Id,
    role: Role,
    vault_id: &Hash,
    vault: &Vault,
    known_list: u64,
    push: api::Push,
) -> Result<api::Empty, Error> {
    let manifest = vault.manifest().ok_or(ErrorCode::Invalid)?;
    ensure(
        blob_hash(&push.item_list.0) == manifest.items_root
            && i64::try_from(manifest.key_epoch).is_ok(),
        ErrorCode::Invalid,
    )?;
    tx.execute(
        "UPDATE vaults SET head = ?2, manifest = ?3, item_list = ?4 WHERE id = ?1",
        params![vault_id, vault.head(), push.manifest.0, push.item_list.0],
    )?;
    for (hash, header) in vault.headers() {
        tx.execute(
            "INSERT OR IGNORE INTO headers (vault_id, hash, payload) VALUES (?1, ?2, ?3)",
            params![vault_id, hash, header.encode()],
        )?;
    }

    for signed in &push.lists {
        let list = decode_list(&signed.0)?;
        if list.number > known_list {
            tx.execute(
                "INSERT INTO member_lists (vault_id, number, data) VALUES (?1, ?2, ?3)",
                params![vault_id, list.number as i64, signed.0],
            )?;
        }
    }
    if vault.members().number > known_list {
        tx.execute("DELETE FROM members WHERE vault_id = ?1", [vault_id])?;
        for member in &vault.members().members {
            tx.execute(
                "INSERT INTO members (vault_id, user_id, role) VALUES (?1, ?2, ?3)",
                params![vault_id, member.user_id, member.role as i64],
            )?;
        }
        tx.execute(
            "DELETE FROM grants WHERE vault_id = ?1
             AND user_id NOT IN (SELECT user_id FROM members WHERE vault_id = ?1)",
            [vault_id],
        )?;
    }

    // Released first, so that a blob in both lists is kept.
    if role >= Role::Write {
        release_blobs(tx, vault_id, &push.released)?;
    }
    refer_to_blobs(tx, vault_id, &push.blobs)?;
    // After a rotation, nothing is encrypted with the old keys anymore.
    tx.execute(
        "DELETE FROM grants WHERE vault_id = ?1 AND key_epoch < ?2",
        params![vault_id, manifest.key_epoch as i64],
    )?;
    store_grants(tx, user_id, role, vault_id, manifest.key_epoch, push.grants)?;
    if let Some(org_id) = vault.genesis().organization {
        let expected = OrgRecovery {
            org_id,
            vault_id: *vault_id,
            key_epoch: manifest.key_epoch,
        };
        store_recovery(tx, &expected, push.recovery)?;
    }
    Ok(api::Empty {})
}

/// Makes sure that the owners could recover the vault.
fn store_recovery(
    tx: &Transaction,
    expected: &OrgRecovery,
    recovery: Option<api::Bytes>,
) -> Result<(), Error> {
    if let Some(recovery) = recovery {
        let read = OrgRecovery::read(&Signed::decode(&recovery.0)?)?;
        ensure(read == *expected, ErrorCode::Invalid)?;
        tx.execute(
            "INSERT OR REPLACE INTO vault_recovery (vault_id, key_epoch, data)
             VALUES (?1, ?2, ?3)",
            params![expected.vault_id, expected.key_epoch as i64, recovery.0],
        )?;
        return Ok(());
    }
    let exists: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM vault_recovery WHERE vault_id = ?1 AND key_epoch = ?2)",
        params![expected.vault_id, expected.key_epoch as i64],
        |row| row.get(0),
    )?;
    ensure(exists, ErrorCode::Invalid)
}

/// Lets blobs be deleted after the retention period.
fn release_blobs(tx: &Transaction, vault_id: &Hash, hashes: &[api::Hash]) -> Result<(), Error> {
    for hash in hashes {
        tx.execute(
            "UPDATE blobs SET released_at = ?3
             WHERE vault_id = ?1 AND hash = ?2 AND released_at IS NULL",
            params![vault_id, hash.0, now()],
        )?;
    }
    Ok(())
}

/// Keeps blobs that were uploaded before.
fn refer_to_blobs(tx: &Transaction, vault_id: &Hash, hashes: &[api::Hash]) -> Result<(), Error> {
    for hash in hashes {
        let found = tx.execute(
            "UPDATE blobs SET released_at = NULL WHERE vault_id = ?1 AND hash = ?2",
            params![vault_id, hash.0],
        )?;
        ensure(found == 1, ErrorCode::Invalid)?;
    }
    Ok(())
}

fn store_grants(
    tx: &Transaction,
    user_id: &Id,
    role: Role,
    vault_id: &Hash,
    epoch: u64,
    grants: Vec<api::Grant>,
) -> Result<(), Error> {
    for grant in grants {
        ensure(grant.data.0.len() <= MAX_GRANT, ErrorCode::Invalid)?;
        if grant.key_epoch != epoch {
            continue;
        }
        let own = grant.user_id.0 == *user_id;
        let kind = match grant.kind {
            GrantKind::Own => "own",
            GrantKind::Share => "share",
        };
        ensure(
            own || (grant.kind == GrantKind::Share && role >= Role::Manage),
            ErrorCode::Forbidden,
        )?;
        // Grants for people who are not members are dropped. Only they
        // themselves can replace their own grant.
        tx.execute(
            "INSERT INTO grants (vault_id, user_id, key_epoch, kind, data)
             SELECT ?1, ?2, ?3, ?4, ?5
             WHERE EXISTS (SELECT 1 FROM members WHERE vault_id = ?1 AND user_id = ?2)
             ON CONFLICT DO UPDATE SET kind = excluded.kind, data = excluded.data
             WHERE kind != 'own' OR ?6",
            params![
                vault_id,
                grant.user_id.0,
                grant.key_epoch as i64,
                kind,
                grant.data.0,
                own
            ],
        )?;
    }
    Ok(())
}

pub(crate) fn list(tx: &Transaction, user_id: &Id) -> Result<api::Vaults, Error> {
    let mut query = tx.prepare(
        "SELECT id, head FROM vaults JOIN members ON vault_id = id
         WHERE user_id = ?1 AND (org_id IS NULL OR EXISTS (
            SELECT 1 FROM org_access
            WHERE org_access.org_id = vaults.org_id AND org_access.user_id = ?1
                AND NOT deactivated
         )) ORDER BY id",
    )?;
    let rows = query.query_map([user_id], |row| {
        Ok(api::Head {
            vault_id: row.get::<_, Hash>(0)?.into(),
            manifest: row.get::<_, Hash>(1)?.into(),
        })
    })?;
    Ok(api::Vaults {
        vaults: rows.collect::<Result<_, _>>()?,
    })
}

/// Hashes of a manifest and everything it descends from.
fn ancestors(start: Hash, headers: &HashMap<Hash, Manifest>) -> HashSet<Hash> {
    let mut found = HashSet::new();
    let mut pending = vec![start];
    while let Some(current) = pending.pop() {
        if let Some(manifest) = headers.get(&current)
            && found.insert(current)
        {
            pending.extend(&manifest.parents);
        }
    }
    found
}

pub(crate) fn pull(
    tx: &Transaction,
    user_id: &Id,
    request: api::Pull,
) -> Result<api::VaultState, Error> {
    let vault_id = request.vault_id.0;
    require_read(tx, &vault_id, user_id)?;
    let (genesis, head, manifest, item_list): (Vec<u8>, Hash, Vec<u8>, Vec<u8>) = tx.query_row(
        "SELECT genesis, head, manifest, item_list FROM vaults WHERE id = ?1",
        [vault_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;

    let headers: HashMap<Hash, Manifest> = headers(tx, &vault_id)?
        .iter()
        .map(|payload| Ok((hash(Kind::Manifest, payload), Manifest::decode(payload)?)))
        .collect::<Result<_, Error>>()?;
    let known = request
        .known
        .map(|known| ancestors(known.0, &headers))
        .unwrap_or_default();
    let missing = ancestors(head, &headers)
        .into_iter()
        .filter(|hash| *hash != head && !known.contains(hash))
        .filter_map(|hash| headers.get(&hash))
        .map(|header| header.encode().into())
        .collect();

    let mut query = tx.prepare(
        "SELECT data FROM member_lists WHERE vault_id = ?1 AND number > ?2 ORDER BY number",
    )?;
    let lists = query
        .query_map(params![vault_id, request.list_number as i64], |row| {
            row.get(0).map(api::Bytes)
        })?
        .collect::<Result<_, _>>()?;
    let mut query = tx
        .prepare("SELECT key_epoch, kind, data FROM grants WHERE vault_id = ?1 AND user_id = ?2")?;
    let grants = query
        .query_map(params![vault_id, user_id], |row| {
            Ok(api::Grant {
                user_id: (*user_id).into(),
                key_epoch: row.get::<_, i64>(0)? as u64,
                kind: if row.get::<_, String>(1)? == "own" {
                    GrantKind::Own
                } else {
                    GrantKind::Share
                },
                data: api::Bytes(row.get(2)?),
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(api::VaultState {
        genesis: genesis.into(),
        lists,
        manifest: manifest.into(),
        headers: missing,
        item_list: item_list.into(),
        grants,
    })
}

pub(crate) fn blobs(
    tx: &Transaction,
    user_id: &Id,
    request: api::FetchBlobs,
) -> Result<api::Blobs, Error> {
    require_read(tx, &request.vault_id.0, user_id)?;
    ensure(request.hashes.len() <= api::MAX_FETCH, ErrorCode::Invalid)?;
    let mut query = tx.prepare("SELECT data FROM blobs WHERE vault_id = ?1 AND hash = ?2")?;
    let mut blobs = Vec::new();
    for hash in &request.hashes {
        let blob: Option<Vec<u8>> = query
            .query_row(params![request.vault_id.0, hash.0], |row| row.get(0))
            .optional()?;
        blobs.push(blob.ok_or(ErrorCode::NotFound)?.into());
    }
    Ok(api::Blobs { blobs })
}

/// Any member may upload, because any of them may have to repair the server.
pub(crate) fn upload(
    tx: &Transaction,
    limit: u64,
    user_id: &Id,
    request: api::UploadBlobs,
) -> Result<api::Empty, Error> {
    let vault_id = request.vault_id.0;
    let may_write = role(tx, &vault_id, user_id)? >= Role::Write;
    storage::limited(tx, limit, &storage::payer(tx, &vault_id)?, || {
        for blob in &request.blobs {
            ensure(blob.0.len() <= api::MAX_BLOB, ErrorCode::Invalid)?;
            // Members who only read cannot delay the deletion of old blobs.
            tx.execute(
                "INSERT INTO blobs (vault_id, hash, data, released_at) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT DO UPDATE SET released_at = excluded.released_at
                 WHERE released_at IS NOT NULL AND ?5",
                params![vault_id, blob_hash(&blob.0), blob.0, now(), may_write],
            )?;
        }
        Ok(api::Empty {})
    })
}

pub(crate) fn missing(
    tx: &Transaction,
    user_id: &Id,
    request: api::FindMissingBlobs,
) -> Result<api::MissingBlobs, Error> {
    let vault_id = request.vault_id.0;
    role(tx, &vault_id, user_id)?;
    ensure(request.hashes.len() <= api::MAX_HASHES, ErrorCode::Invalid)?;
    let mut query = tx.prepare("SELECT 1 FROM blobs WHERE vault_id = ?1 AND hash = ?2")?;
    let mut hashes = Vec::new();
    for hash in request.hashes {
        if !query.exists(params![vault_id, hash.0])? {
            hashes.push(hash);
        }
    }
    Ok(api::MissingBlobs { hashes })
}

pub(crate) fn members(
    tx: &Transaction,
    user_id: &Id,
    request: api::ListMembers,
) -> Result<api::Members, Error> {
    let vault_id = request.vault_id.0;
    role(tx, &vault_id, user_id)?;
    let mut query = tx.prepare(
        "SELECT id, email, key_bundle FROM users JOIN members ON user_id = id
         WHERE vault_id = ?1 ORDER BY id",
    )?;
    let users = query
        .query_map([vault_id], read_user)?
        .collect::<Result<_, _>>()?;
    Ok(api::Members { users })
}

pub(crate) fn delete(
    tx: &Transaction,
    user_id: &Id,
    request: api::DeleteVault,
) -> Result<api::Empty, Error> {
    let vault_id = request.vault_id.0;
    let role = role(tx, &vault_id, user_id)?;
    let allowed = match organization(tx, load(tx, &vault_id)?.genesis())? {
        None => role == Role::Owner,
        Some(organization) => {
            role == Role::Manage && organization.current().owners_vault != vault_id
        }
    };
    ensure(allowed, ErrorCode::Forbidden)?;
    tx.execute("DELETE FROM vaults WHERE id = ?1", [vault_id])?;
    Ok(api::Empty {})
}
