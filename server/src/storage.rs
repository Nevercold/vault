//! Limits how much each account can store.
//!
//! A vault counts for its owner, no matter who uploads something. The members of
//! an organization share the sum of their limits for its vaults.

use rusqlite::{OptionalExtension, Transaction, params};
use vault_protocol::ErrorCode;
use vault_state::{Hash, Id, Role};

use crate::Error;
use crate::app::ensure;

/// A request that adds less may exceed the limit by a tenth. Otherwise nobody
/// could save a password after filling the storage with attachments.
const SMALL: u64 = 256 * 1024;

/// Signed states, member lists, grants and headers of one account. They do not
/// count towards the limit, so that a full account can still remove a device.
/// Normal use stays far below this.
const MAX_METADATA: u64 = 128 << 20;

#[derive(Debug, Clone, Copy, Default)]
struct Usage {
    /// What the vaults refer to.
    current: u64,
    /// Also counts what is deleted after the retention period, or was uploaded
    /// and is not referred to yet.
    total: u64,
    metadata: u64,
}

/// Who a vault counts for.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Payer {
    User(Id),
    Organization(Hash),
}

impl Payer {
    /// How many accounts share the limit. The states of an organization can
    /// name anyone, so only those that exist count.
    fn accounts(&self, tx: &Transaction) -> Result<u64, Error> {
        let Payer::Organization(id) = self else {
            return Ok(1);
        };
        let members: i64 = tx.query_row(
            "SELECT count(*) FROM org_members JOIN users ON id = user_id WHERE org_id = ?1",
            [id],
            |row| row.get(0),
        )?;
        Ok(members as u64)
    }
}

fn usage(tx: &Transaction, payer: &Payer) -> Result<Usage, Error> {
    // Ids of users and organizations have different lengths.
    let id = match payer {
        Payer::User(id) => id.as_slice(),
        Payer::Organization(id) => id.as_slice(),
    };
    let owned = params![id, Role::Owner as i64];
    let lists: i64 = tx.query_row(
        "SELECT COALESCE(SUM(length(item_list)), 0) FROM vaults
         WHERE org_id = ?1
            OR id IN (SELECT vault_id FROM members WHERE user_id = ?1 AND role = ?2)",
        owned,
        |row| row.get(0),
    )?;
    let (current, total): (i64, i64) = tx.query_row(
        "SELECT COALESCE(SUM(length(data)) FILTER (WHERE released_at IS NULL), 0),
                COALESCE(SUM(length(data)), 0) FROM blobs
         WHERE vault_id IN (SELECT id FROM vaults WHERE org_id = ?1
            UNION SELECT vault_id FROM members WHERE user_id = ?1 AND role = ?2)",
        owned,
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let metadata: i64 = tx.query_row(
        "WITH v AS (SELECT id FROM vaults WHERE org_id = ?1
            UNION SELECT vault_id FROM members WHERE user_id = ?1 AND role = ?2)
         SELECT COALESCE(SUM(size), 0) FROM (
            SELECT length(payload) AS size FROM headers WHERE vault_id IN v
            UNION ALL SELECT length(data) FROM member_lists WHERE vault_id IN v
            UNION ALL SELECT length(data) FROM grants WHERE vault_id IN v
            UNION ALL SELECT length(data) FROM account_states WHERE user_id = ?1
            UNION ALL SELECT length(data) FROM org_states WHERE org_id = ?1
            UNION ALL SELECT length(data) FROM org_approvals WHERE org_id = ?1)",
        owned,
        |row| row.get(0),
    )?;
    Ok(Usage {
        current: (lists + current) as u64,
        total: (lists + total) as u64,
        metadata: metadata as u64,
    })
}

/// Fails if the vault does not exist.
pub(crate) fn payer(tx: &Transaction, vault_id: &Hash) -> Result<Payer, Error> {
    let found = tx
        .query_row(
            "SELECT org_id, user_id FROM vaults
             LEFT JOIN members ON vault_id = id AND role = ?2 WHERE id = ?1",
            params![vault_id, Role::Owner as i64],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    match found.ok_or(ErrorCode::NotFound)? {
        (Some(organization), _) => Ok(Payer::Organization(organization)),
        (None, Some(owner)) => Ok(Payer::User(owner)),
        (None, None) => Err(Error::Internal("a vault has no owner".into())),
    }
}

/// Runs `f` and fails if that brings the payer over the limit. What
/// needs no more space than before is always possible, so that people can
/// delete something. A limit of 0 turns this off.
pub(crate) fn limited<T>(
    tx: &Transaction,
    limit: u64,
    payer: &Payer,
    f: impl FnOnce() -> Result<T, Error>,
) -> Result<T, Error> {
    if limit == 0 {
        return f();
    }
    let before = usage(tx, payer)?;
    let result = f()?;
    let after = usage(tx, payer)?;
    let accounts = payer.accounts(tx)?;
    let metadata_allowed = after.metadata <= before.metadata
        || after.metadata <= MAX_METADATA.saturating_mul(accounts);
    ensure(
        metadata_allowed && is_allowed(limit.saturating_mul(accounts), before, after),
        ErrorCode::StorageFull,
    )?;
    Ok(result)
}

/// Like [`limited`] for calls that check each vault themselves. Only counts
/// what does not belong to the limit.
pub(crate) fn limited_metadata<T>(
    tx: &Transaction,
    limit: u64,
    payer: &Payer,
    f: impl FnOnce() -> Result<T, Error>,
) -> Result<T, Error> {
    if limit == 0 {
        return f();
    }
    let before = usage(tx, payer)?.metadata;
    let result = f()?;
    let after = usage(tx, payer)?.metadata;
    ensure(
        after <= before || after <= MAX_METADATA.saturating_mul(payer.accounts(tx)?),
        ErrorCode::StorageFull,
    )?;
    Ok(result)
}

fn is_allowed(limit: u64, before: Usage, after: Usage) -> bool {
    let added = after.total.saturating_sub(before.total);
    if added == 0 && after.current <= before.current {
        return true;
    }
    let limit = if added <= SMALL {
        limit.saturating_add(limit / 10)
    } else {
        limit
    };
    // New blobs do not belong to the current ones before the push.
    let current = after.current.max(before.current.saturating_add(added));
    current <= limit && after.total <= limit.saturating_mul(2)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MB: u64 = 1_000_000;

    fn allowed(before: (u64, u64), after: (u64, u64)) -> bool {
        let usage = |(current, total)| Usage {
            current: current * MB,
            total: total * MB,
            metadata: 0,
        };
        is_allowed(100 * MB, usage(before), usage(after))
    }

    #[test]
    fn attachments_stop_at_the_limit() {
        assert!(allowed((0, 0), (0, 100)));
        assert!(!allowed((0, 0), (0, 101)));
        assert!(!allowed((60, 60), (60, 101)));
        // Deleted ones make room, but not without end.
        assert!(allowed((10, 100), (10, 190)));
        assert!(!allowed((10, 190), (10, 201)));
    }

    #[test]
    fn uploads_in_parts_do_not_get_around_it() {
        assert!(allowed((0, 90), (0, 180)));
        assert!(!allowed((0, 180), (180, 180)));
    }

    #[test]
    fn passwords_can_be_saved_when_it_is_full() {
        let full = Usage {
            current: 100 * MB,
            total: 120 * MB,
            metadata: 0,
        };
        let more = Usage {
            total: full.total + 5000,
            ..full
        };
        assert!(is_allowed(100 * MB, full, more));
        let end = Usage {
            current: 110 * MB,
            ..full
        };
        assert!(!is_allowed(
            100 * MB,
            end,
            Usage {
                total: end.total + 5000,
                ..end
            }
        ));
    }

    #[test]
    fn deleting_works_after_the_limit_was_lowered() {
        assert!(allowed((500, 500), (400, 500)));
        assert!(allowed((500, 500), (500, 500)));
        assert!(!allowed((500, 500), (500, 501)));
    }
}
