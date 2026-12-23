//! Logins of members at the identity provider of their organization.
//!
//! They decide who gets encrypted data. Who may read it depends on the keys
//! and the signed lists alone.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rusqlite::{Transaction, params};
use vault_protocol as api;
use vault_protocol::ErrorCode;
use vault_sso::{Claims, Expected, Keys, Provider};
use vault_state::{Hash, Id, OrgSso};

use crate::accounts::fingerprint;
use crate::app::{ensure, now};
use crate::{App, Error, organizations};

/// Tokens are sent right after the login.
const MAX_AGE: u64 = 10 * 60;
const KEY_LIFETIME: Duration = Duration::from_secs(60 * 60);
/// Unknown keys must not lead to a request each time.
const KEY_RETRY: Duration = Duration::from_secs(60);

/// Keys of the identity providers.
#[derive(Default)]
pub(crate) struct Providers(Mutex<HashMap<String, (Arc<Keys>, Instant)>>);

impl Providers {
    fn keys(&self, issuer: &str, lifetime: Duration) -> Result<Arc<Keys>, Error> {
        let known = {
            let known = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            known.get(issuer).cloned()
        };
        if let Some((keys, loaded)) = known
            && loaded.elapsed() < lifetime
        {
            return Ok(keys);
        }
        let keys = Provider::discover(issuer).and_then(|provider| provider.keys());
        let keys = Arc::new(keys.map_err(|e| Error::Internal(format!("{issuer}: {e}")))?);
        let mut known = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        known.insert(issuer.to_owned(), (keys.clone(), Instant::now()));
        Ok(keys)
    }

    fn verify(&self, token: &str, expected: &Expected) -> Result<Claims, Error> {
        let keys = self.keys(expected.issuer, KEY_LIFETIME)?;
        let mut result = vault_sso::verify(token, &keys, expected);
        if result == Err(vault_sso::Error::UnknownKey) {
            let keys = self.keys(expected.issuer, KEY_RETRY)?;
            result = vault_sso::verify(token, &keys, expected);
        }
        result.map_err(|error| {
            tracing::warn!("rejected a login: {error}");
            ErrorCode::Invalid.into()
        })
    }
}

/// Organizations can only use providers that the operator of the server has
/// allowed. Otherwise anyone could make it connect to any address.
pub(crate) fn check_issuer(issuers: &[String], sso: Option<&OrgSso>) -> Result<(), Error> {
    ensure(
        sso.is_none_or(|sso| issuers.contains(&sso.issuer)),
        ErrorCode::UnknownProvider,
    )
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
    let claims = app.providers.verify(&request.id_token, &expected)?;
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
                now() + sso.hours as i64 * 60 * 60
            ],
        )?;
        // The provider may have deactivated this person.
        organizations::role(tx, &org_id, &user_id)?;
        Ok(api::Empty {})
    })
}
