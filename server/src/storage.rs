//! Limits how much each account can store.
//!
//! A vault counts for its owner, no matter who uploads something.

use rusqlite::{Transaction, params};
use vault_protocol::ErrorCode;
use vault_state::{Hash, Id, Role};

use crate::Error;
use crate::app::ensure;

/// A request that adds less may exceed the limit by a tenth. Otherwise nobody
/// could save a password after filling the storage with attachments.
const SMALL: u64 = 256 * 1024;

#[derive(Debug, Clone, Copy, Default)]
struct Usage {
    /// What the vaults refer to.
    current: u64,
    /// Also counts what is deleted after the retention period, or was uploaded
    /// and is not referred to yet.
    total: u64,
}

fn usage(tx: &Transaction, owner: &Id) -> Result<Usage, Error> {
    let owned = params![owner, Role::Owner as i64];
    let lists: i64 = tx.query_row(
        "SELECT COALESCE(SUM(length(item_list)), 0) FROM vaults
         WHERE id IN (SELECT vault_id FROM members WHERE user_id = ?1 AND role = ?2)",
        owned,
        |row| row.get(0),
    )?;
    let (current, total): (i64, i64) = tx.query_row(
        "SELECT COALESCE(SUM(length(data)) FILTER (WHERE released_at IS NULL), 0),
                COALESCE(SUM(length(data)), 0) FROM blobs
         WHERE vault_id IN (SELECT vault_id FROM members WHERE user_id = ?1 AND role = ?2)",
        owned,
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    Ok(Usage {
        current: (lists + current) as u64,
        total: (lists + total) as u64,
    })
}

pub(crate) fn owners(tx: &Transaction, vault_id: &Hash) -> Result<Vec<Id>, Error> {
    let mut query = tx.prepare("SELECT user_id FROM members WHERE vault_id = ?1 AND role = ?2")?;
    let rows = query.query_map(params![vault_id, Role::Owner as i64], |row| row.get(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Runs `f` and fails if that brings one of the owners over the limit. What
/// needs no more space than before is always possible, so that people can
/// delete something. A limit of 0 turns this off.
pub(crate) fn limited<T>(
    tx: &Transaction,
    limit: u64,
    owners: &[Id],
    f: impl FnOnce() -> Result<T, Error>,
) -> Result<T, Error> {
    if limit == 0 {
        return f();
    }
    let measure = || {
        let usages = owners.iter().map(|owner| usage(tx, owner));
        usages.collect::<Result<Vec<_>, _>>()
    };
    let before = measure()?;
    let result = f()?;
    for (before, after) in before.into_iter().zip(measure()?) {
        ensure(is_allowed(limit, before, after), ErrorCode::StorageFull)?;
    }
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
