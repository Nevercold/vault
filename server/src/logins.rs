//! Logins of members at the identity provider of their organization.
//!
//! They decide who gets encrypted data. Who may read it depends on the keys
//! and the signed lists alone.

use rusqlite::{Transaction, params};
use vault_protocol as api;
use vault_protocol::ErrorCode;
use vault_sso::{Claims, Expected};
use vault_state::{Hash, Id, OrgSso};

use crate::accounts::fingerprint;
use crate::app::{ensure, now};
use crate::{App, Error, organizations};

/// Tokens are sent right after the login.
const MAX_AGE: u64 = 10 * 60;

fn verify(app: &App, token: &str, expected: &Expected) -> Result<Claims, Error> {
    app.verifier
        .verify(token, expected)
        .map_err(|error| match error {
            vault_sso::Error::Network(_) | vault_sso::Error::Response => {
                Error::Internal(format!("{}: {error}", expected.issuer))
            }
            error => {
                tracing::warn!("rejected a login: {error}");
                ErrorCode::Invalid.into()
            }
        })
}

/// Organizations can only use providers that the operator of the server has
/// allowed. Otherwise anyone could make it connect to any address.
pub(crate) fn check_issuer(issuers: &[String], sso: Option<&OrgSso>) -> Result<(), Error> {
    ensure(
        sso.is_none_or(|sso| issuers.contains(&sso.issuer)),
        ErrorCode::UnknownProvider,
    )
}

/// Applies new settings to the logins there are.
pub(crate) fn adapt(
    tx: &Transaction,
    org_id: &Hash,
    old: Option<&OrgSso>,
    new: Option<&OrgSso>,
) -> Result<(), Error> {
    let provider = |sso: &OrgSso| (sso.issuer.clone(), sso.client_id.clone());
    match new {
        Some(new) if old.map(provider) == Some(provider(new)) => {
            tx.execute(
                "UPDATE org_logins SET valid_until = min(valid_until, ?2) WHERE org_id = ?1",
                params![org_id, valid_until(new)],
            )?;
        }
        // Subjects are only unique for one provider.
        _ => {
            tx.execute("DELETE FROM org_logins WHERE org_id = ?1", [org_id])?;
        }
    }
    Ok(())
}

/// When a login from now ends.
fn valid_until(sso: &OrgSso) -> i64 {
    now() + sso.hours as i64 * 60 * 60
}

/// False for people who are not members.
pub(crate) fn is_required(tx: &Transaction, org_id: &Hash, user_id: &Id) -> Result<bool, Error> {
    Ok(tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM org_access
            WHERE org_id = ?1 AND user_id = ?2 AND login_required)",
        params![org_id, user_id],
        |row| row.get(0),
    )?)
}

/// Members that the identity provider has deactivated, including owners.
pub(crate) fn deactivated(tx: &Transaction, org_id: &Hash) -> Result<Vec<api::Id>, Error> {
    let mut query = tx.prepare(
        "SELECT DISTINCT l.user_id FROM org_logins l JOIN org_people p ON p.org_id = l.org_id
         WHERE l.org_id = ?1 AND NOT p.active
            AND (p.user_name IN (l.email, l.user_name) OR p.external_id = l.subject)
         ORDER BY l.user_id",
    )?;
    let rows = query.query_map([org_id], |row| Ok(row.get::<_, Id>(0)?.into()))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

pub(crate) fn log_in(
    app: &App,
    user: impl FnOnce(&Transaction) -> Result<Id, Error>,
    request: api::LogInToOrganization,
) -> Result<api::Empty, Error> {
    let org_id = request.org_id.0;
    let (user_id, sso, nonce) = app.transaction(|tx| {
        let user_id = user(tx)?;
        organizations::role(tx, &org_id, &user_id)?;
        let sso = organizations::load(tx, &org_id)?.current().sso.clone();
        let nonce = vault_crypto::login_nonce(&org_id, &user_id, &fingerprint(tx, &user_id)?);
        Ok((user_id, sso.ok_or(ErrorCode::Invalid)?, nonce))
    })?;
    check_issuer(&app.config.sso_issuers, Some(&sso))?;
    let expected = Expected {
        issuer: &sso.issuer,
        client_id: &sso.client_id,
        nonce: &nonce,
        now: now() as u64,
        max_age: MAX_AGE,
    };
    let claims = verify(app, &request.id_token, &expected)?;
    app.transaction(|tx| {
        // Both may have changed in the meantime.
        organizations::role(tx, &org_id, &user_id)?;
        let current = organizations::load(tx, &org_id)?.current().sso.clone();
        ensure(current.as_ref() == Some(&sso), ErrorCode::Conflict)?;
        // The first login decides which person this member is.
        let taken: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM org_logins
                WHERE org_id = ?1 AND (user_id = ?2) != (subject = ?3))",
            params![org_id, user_id, claims.subject],
            |row| row.get(0),
        )?;
        ensure(!taken, ErrorCode::Taken)?;
        tx.execute(
            "INSERT OR REPLACE INTO org_logins
                (org_id, user_id, subject, email, user_name, valid_until)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                org_id,
                user_id,
                claims.subject,
                claims.email,
                claims.user_name,
                valid_until(&sso)
            ],
        )?;
        // The provider may have deactivated this person.
        organizations::role(tx, &org_id, &user_id)?;
        Ok(api::Empty {})
    })
}
