//! Access for a contact after a waiting period.

use rusqlite::{Transaction, params};
use sha2::{Digest, Sha256};
use vault_crypto::EmergencyAccess;
use vault_protocol as api;
use vault_protocol::ErrorCode;
use vault_state::{Hash, Id, Role, Signed};

use crate::accounts::{Session, fingerprint, read_user};
use crate::app::{ensure, now};
use crate::vaults::role;
use crate::{Error, push};

const DAY: i64 = 24 * 60 * 60;
const MAX_DAYS: u64 = 365;

fn entries(tx: &Transaction, query: &str, user_id: &Id) -> Result<Vec<api::EmergencyEntry>, Error> {
    let mut query = tx.prepare(query)?;
    let rows = query.query_map([user_id], |row| {
        let requested_at: Option<i64> = row.get(4)?;
        let days: i64 = row.get(5)?;
        Ok(api::EmergencyEntry {
            user: read_user(row)?,
            data: api::Bytes(row.get(3)?),
            available_at: requested_at.map(|at| (at + days * DAY) as u64),
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

pub(crate) fn list(tx: &Transaction, user_id: &Id) -> Result<api::Emergency, Error> {
    let given = entries(
        tx,
        "SELECT id, email, key_bundle, data, requested_at, days
         FROM emergency JOIN users ON id = contact_id WHERE owner_id = ?1 ORDER BY id",
        user_id,
    )?;
    let received = entries(
        tx,
        "SELECT id, email, key_bundle, data, requested_at, days
         FROM emergency JOIN users ON id = owner_id WHERE contact_id = ?1 ORDER BY id",
        user_id,
    )?;
    let contents =
        serde_json::to_vec(&(&given, &received)).map_err(|e| Error::Internal(e.to_string()))?;
    let version: Hash = Sha256::digest(contents).into();
    Ok(api::Emergency {
        version: Some(version.into()),
        given,
        received,
    })
}

pub(crate) fn put(
    tx: &Transaction,
    session: &Session,
    request: api::PutEmergency,
) -> Result<api::Empty, Error> {
    let (access, signer) = EmergencyAccess::read(&Signed::decode(&request.data.0)?)?;
    let owner = session.user_id;
    ensure(
        signer == fingerprint(tx, &owner)?
            && access.owner == owner
            && access.contact != owner
            && access.days <= MAX_DAYS,
        ErrorCode::Invalid,
    )?;
    let exists: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM users WHERE id = ?1)",
        [access.contact],
        |row| row.get(0),
    )?;
    ensure(exists, ErrorCode::NotFound)?;
    tx.execute(
        "INSERT INTO emergency (owner_id, contact_id, days, data) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT DO UPDATE SET days = excluded.days, data = excluded.data",
        params![owner, access.contact, access.days as i64, request.data.0],
    )?;
    tx.execute(
        "DELETE FROM emergency_vaults WHERE owner_id = ?1 AND contact_id = ?2",
        params![owner, access.contact],
    )?;
    for (vault_id, _) in access.vaults {
        ensure(
            role(tx, &vault_id, &owner)? == Role::Owner,
            ErrorCode::Forbidden,
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO emergency_vaults (owner_id, contact_id, vault_id)
             VALUES (?1, ?2, ?3)",
            params![owner, access.contact, vault_id],
        )?;
    }
    Ok(api::Empty {})
}

pub(crate) fn delete(
    tx: &Transaction,
    session: &Session,
    request: api::DeleteEmergency,
) -> Result<api::Empty, Error> {
    tx.execute(
        "DELETE FROM emergency WHERE owner_id = ?1 AND contact_id = ?2",
        params![session.user_id, request.contact_id.0],
    )?;
    Ok(api::Empty {})
}

pub(crate) fn request(
    tx: &Transaction,
    session: &Session,
    request: api::RequestEmergency,
) -> Result<api::Empty, Error> {
    let is_new: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM emergency
            WHERE owner_id = ?1 AND contact_id = ?2 AND requested_at IS NULL)",
        params![request.owner_id.0, session.user_id],
        |row| row.get(0),
    )?;
    if is_new {
        push::notify(tx, &request.owner_id.0)?;
    }
    // Asking again does not start the period again.
    let found = tx.execute(
        "UPDATE emergency SET requested_at = coalesce(requested_at, ?3)
         WHERE owner_id = ?1 AND contact_id = ?2",
        params![request.owner_id.0, session.user_id, now()],
    )?;
    ensure(found == 1, ErrorCode::NotFound)?;
    Ok(api::Empty {})
}

pub(crate) fn refuse(
    tx: &Transaction,
    session: &Session,
    request: api::RefuseEmergency,
) -> Result<api::Empty, Error> {
    tx.execute(
        "UPDATE emergency SET requested_at = NULL WHERE owner_id = ?1 AND contact_id = ?2",
        params![session.user_id, request.contact_id.0],
    )?;
    Ok(api::Empty {})
}

/// Whether a waiting period for this vault has ended.
pub(crate) fn may_read(tx: &Transaction, vault_id: &Hash, user_id: &Id) -> Result<bool, Error> {
    Ok(tx.query_row(
        "SELECT EXISTS (
            SELECT 1 FROM emergency
            JOIN emergency_vaults USING (owner_id, contact_id)
            JOIN members ON members.vault_id = emergency_vaults.vault_id
                AND members.user_id = owner_id AND members.role = ?4
            WHERE emergency_vaults.vault_id = ?1 AND contact_id = ?2
                AND requested_at + days * ?5 <= ?3
         )",
        params![vault_id, user_id, now(), Role::Owner as i64, DAY],
        |row| row.get(0),
    )?)
}
