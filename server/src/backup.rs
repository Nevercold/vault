//! Encrypted backups. The server only knows the public key.

use std::cmp::Reverse;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use rusqlite::Connection;
use sha2::{Digest, Sha256};
use vault_crypto::opaque::Server as Opaque;

use crate::{Database, Error, db};

const PREFIX: &str = "vault-";
const SUFFIX: &str = ".db.age";
const DAY: i64 = 24 * 60 * 60;

fn other(error: impl std::fmt::Display) -> Error {
    Error::Internal(error.to_string())
}

/// Writes a consistent copy of the database.
pub(crate) fn snapshot(database: &Database, path: &Path) -> Result<(), Error> {
    db::create_private(path)?;
    let path = path.to_str().ok_or_else(|| other("path is not UTF-8"))?;
    database.0.execute("VACUUM INTO ?1", [path])?;
    Ok(())
}

/// Checks that a snapshot is complete and can be used.
fn check(path: &Path) -> Result<(), Error> {
    let connection = Connection::open(path)?;
    let integrity: String =
        connection.pragma_query_value(None, "integrity_check", |row| row.get(0))?;
    if integrity != "ok" {
        return Err(other(format!("integrity check failed: {integrity}")));
    }
    let violations: i64 =
        connection.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
            row.get(0)
        })?;
    if violations != 0 {
        return Err(other("backup contains dangling references"));
    }
    Opaque::from_bytes(&db::meta(&connection, "opaque")?)?;
    connection.query_row("SELECT count(*) FROM users", [], |_| Ok(()))?;
    Ok(())
}

/// Tests a snapshot and encrypts it into `directory`.
pub(crate) fn create(
    snapshot: impl FnOnce(&Path) -> Result<(), Error>,
    directory: &Path,
    recipient: &str,
    now: i64,
) -> Result<PathBuf, Error> {
    let recipient = age::pq::Recipient::from_str(recipient).map_err(other)?;
    fs::create_dir_all(directory)?;
    let plain = directory.join("snapshot.tmp");
    let encrypted = directory.join("backup.tmp");
    let target = directory.join(format!("{PREFIX}{now}{SUFFIX}"));
    let _ = fs::remove_file(&plain);
    let result = (|| {
        snapshot(&plain)?;
        check(&plain)?;
        let recipients = std::iter::once(&recipient as &dyn age::Recipient);
        let mut writer = age::Encryptor::with_recipients(recipients)
            .map_err(other)?
            .wrap_output(File::create(&encrypted)?)?;
        io::copy(&mut File::open(&plain)?, &mut writer)?;
        writer.finish()?.sync_all()?;
        fs::write(checksum_path(&target), checksum(&encrypted)?)?;
        fs::rename(&encrypted, &target)?;
        Ok(target)
    })();
    let _ = fs::remove_file(&plain);
    let _ = fs::remove_file(&encrypted);
    result
}

fn checksum_path(backup: &Path) -> PathBuf {
    backup.with_extension("age.sha256")
}

fn checksum(path: &Path) -> Result<String, Error> {
    let mut hasher = Sha256::new();
    let mut file = File::open(path)?;
    let mut buffer = vec![0; 1 << 16];
    loop {
        let n = file.read(&mut buffer)?;
        match buffer.get(..n) {
            Some(chunk) if !chunk.is_empty() => hasher.update(chunk),
            _ => break,
        }
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

/// Reads a backup back and compares it with the checksum from its creation.
pub fn check_stored(backup: &Path) -> Result<(), Error> {
    if fs::read_to_string(checksum_path(backup))?.trim() == checksum(backup)? {
        Ok(())
    } else {
        Err(other(format!("{} is damaged", backup.display())))
    }
}

/// Backups with their creation time, newest first.
pub fn list(directory: &Path) -> Result<Vec<(i64, PathBuf)>, Error> {
    let mut backups = Vec::new();
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        let time = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| {
                name.strip_prefix(PREFIX)?
                    .strip_suffix(SUFFIX)?
                    .parse()
                    .ok()
            });
        if let Some(time) = time {
            backups.push((time, path));
        }
    }
    backups.sort_by_key(|(time, _)| Reverse(*time));
    Ok(backups)
}

/// Keeps the newest backup of each of the last 7 days, 4 weeks and 12 months
/// that have one, and removes the rest. A month has 30 days here.
pub fn prune(directory: &Path) -> Result<(), Error> {
    let backups = list(directory)?;
    let mut keep = HashSet::new();
    for (period, count) in [(DAY, 7), (7 * DAY, 4), (30 * DAY, 12)] {
        let mut periods = Vec::new();
        for (time, path) in &backups {
            let index = time.div_euclid(period);
            if periods.len() < count && periods.last() != Some(&index) {
                periods.push(index);
                keep.insert(path);
            }
        }
    }
    for (_, path) in &backups {
        if !keep.contains(path) {
            fs::remove_file(path)?;
            let _ = fs::remove_file(checksum_path(path));
        }
    }
    Ok(())
}

/// Decrypts a backup and checks its contents.
pub fn decrypt(backup: &Path, identity_file: &Path, target: &Path) -> Result<(), Error> {
    let text = fs::read_to_string(identity_file)?;
    let identity = text
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("AGE-SECRET-KEY-PQ-"))
        .ok_or_else(|| other("no post-quantum age identity found"))?;
    let identity = age::pq::Identity::from_str(identity).map_err(other)?;
    let mut reader = age::Decryptor::new(File::open(backup)?)
        .map_err(other)?
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(other)?;
    let mut file = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(target)?;
    io::copy(&mut reader, &mut file)?;
    file.sync_all()?;
    check(target)
}

/// Puts a decrypted backup in place. All accounts have to be reconciled by
/// one of their devices before anyone can log in again.
pub fn restore(backup: &Path, identity_file: &Path, database: &Path) -> Result<(), Error> {
    // SQLite would apply what is left of an old database to the new one.
    for suffix in ["", "-wal", "-shm"] {
        let mut path = database.as_os_str().to_owned();
        path.push(suffix);
        if Path::new(&path).exists() {
            return Err(other(format!("{} exists", Path::new(&path).display())));
        }
    }
    let temporary = database.with_extension("restore");
    let result = (|| {
        decrypt(backup, identity_file, &temporary)?;
        let restored = Database::open(&temporary)?;
        restored.0.execute_batch(
            "UPDATE users SET status = 'pending' WHERE status = 'active';
             DELETE FROM sessions;
             -- What was refused or replaced after the backup must not be valid
             -- again. Contacts have to ask again, and people have to log in at
             -- their identity provider.
             UPDATE emergency SET requested_at = NULL;
             UPDATE orgs SET provisioning_token = NULL;
             DELETE FROM org_logins;
             DELETE FROM invites;
             DELETE FROM push_queue;",
        )?;
        // Leaves a single file that can be moved.
        restored.0.pragma_update(None, "journal_mode", "DELETE")?;
        drop(restored);
        fs::rename(&temporary, database)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn pruning_keeps_daily_weekly_and_monthly_backups() {
        let directory = tempfile::tempdir().unwrap();
        let start = 20_000 * DAY;
        for day in 0..400 {
            let name = format!("{PREFIX}{}{SUFFIX}", start + day * DAY);
            fs::write(directory.path().join(name), "").unwrap();
        }
        prune(directory.path()).unwrap();
        let days: Vec<i64> = list(directory.path())
            .unwrap()
            .iter()
            .map(|(time, _)| (time - start) / DAY)
            .collect();
        assert!(days.starts_with(&[399, 398, 397, 396, 395, 394, 393]));
        assert!((18..=23).contains(&days.len()), "{days:?}");
        assert!(days.last().is_some_and(|day| *day < 100));
    }
}
