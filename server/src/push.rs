//! Notifications for people who have to react to something. The relay only
//! learns which device should show one, and nothing about the reason.

use std::sync::Arc;
use std::time::Duration;

use rusqlite::{Transaction, params};
use ureq::tls::{RootCerts, TlsConfig};
use vault_protocol::{self as api, Call, ErrorCode};
use vault_state::Id;

use crate::accounts::Session;
use crate::app::{ensure, now};
use crate::{App, Error};

/// The handles of a user always fit into one request to the relay.
const MAX_HANDLE: usize = 512;
const RETRY: Duration = Duration::from_secs(60);
/// Nobody needs a notification after that.
const LIFETIME: i64 = 24 * 60 * 60;

pub(crate) fn set(
    app: &App,
    tx: &Transaction,
    session: &Session,
    request: api::SetPush,
) -> Result<api::Empty, Error> {
    let device_id = session.device_id(tx)?;
    let Some(handle) = request.handle else {
        forget(tx, &session.user_id, &device_id)?;
        return Ok(api::Empty {});
    };
    ensure(app.config.push_relay.is_some(), ErrorCode::NotFound)?;
    let valid = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
    ensure(
        handle.len() <= MAX_HANDLE && handle.bytes().all(valid),
        ErrorCode::Invalid,
    )?;
    let others: i64 = tx.query_row(
        "SELECT count(*) FROM push_handles WHERE user_id = ?1 AND device_id != ?2",
        params![session.user_id, device_id],
        |row| row.get(0),
    )?;
    ensure(others < api::MAX_PUSH as i64, ErrorCode::TooManyRequests)?;
    tx.execute(
        "INSERT OR REPLACE INTO push_handles (user_id, device_id, handle) VALUES (?1, ?2, ?3)",
        params![session.user_id, device_id, handle],
    )?;
    Ok(api::Empty {})
}

pub(crate) fn forget(tx: &Transaction, user_id: &Id, device_id: &Id) -> Result<(), Error> {
    tx.execute(
        "DELETE FROM push_handles WHERE user_id = ?1 AND device_id = ?2",
        params![user_id, device_id],
    )?;
    Ok(())
}

/// Sends a notification to all devices of a user after this transaction.
pub(crate) fn notify(tx: &Transaction, user_id: &Id) -> Result<(), Error> {
    tx.execute(
        "INSERT OR IGNORE INTO push_queue (user_id, created_at)
         SELECT ?1, ?2 WHERE EXISTS (SELECT 1 FROM push_handles WHERE user_id = ?1)",
        params![user_id, now()],
    )?;
    Ok(())
}

/// Sends notifications until the server stops.
pub(crate) async fn run(app: Arc<App>) {
    let Some(relay) = app.config.push_relay.clone() else {
        return;
    };
    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(60)))
        .tls_config(
            TlsConfig::builder()
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .build()
        .new_agent();
    let relay = Arc::new(Relay {
        address: relay.trim_end_matches('/').to_owned(),
        agent,
    });
    let mut changes = app.subscribe();
    loop {
        changes.mark_unchanged();
        let (app, relay) = (app.clone(), relay.clone());
        let task = tokio::task::spawn_blocking(move || relay.send_all(&app));
        let result = task.await.map_err(|e| Error::Internal(e.to_string()));
        if let Err(error) = result.and_then(|result| result) {
            tracing::warn!("notifications could not be sent: {error}");
            tokio::time::sleep(RETRY).await;
        } else if changes.changed().await.is_err() {
            return;
        }
    }
}

struct Relay {
    address: String,
    agent: ureq::Agent,
}

impl Relay {
    fn send_all(&self, app: &App) -> Result<(), Error> {
        loop {
            let next = app.transaction(|tx| {
                let mut query = tx.prepare(
                    "SELECT user_id, created_at FROM push_queue ORDER BY created_at LIMIT 1",
                )?;
                let mut rows = query.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
                let next: Option<(Id, i64)> = rows.next().transpose()?;
                let Some((user_id, created_at)) = next else {
                    return Ok(None);
                };
                let mut query = tx.prepare("SELECT handle FROM push_handles WHERE user_id = ?1")?;
                let handles = query
                    .query_map([user_id], |row| row.get(0))?
                    .collect::<Result<Vec<String>, _>>()?;
                Ok(Some((user_id, created_at, handles)))
            })?;
            let Some((user_id, created_at, handles)) = next else {
                return Ok(());
            };
            let mut gone = Vec::new();
            if created_at + LIFETIME > now() {
                for handles in handles.chunks(api::MAX_PUSH) {
                    gone.extend(self.send(handles)?);
                }
            }
            app.transaction(|tx| {
                tx.execute("DELETE FROM push_queue WHERE user_id = ?1", [user_id])?;
                for handle in gone {
                    tx.execute(
                        "DELETE FROM push_handles WHERE user_id = ?1 AND handle = ?2",
                        params![user_id, handle],
                    )?;
                }
                Ok(())
            })?;
        }
    }

    /// Returns the handles that do not work anymore.
    fn send(&self, handles: &[String]) -> Result<Vec<String>, Error> {
        let internal = |error: &dyn std::fmt::Display| Error::Internal(error.to_string());
        let request = api::SendPush {
            handles: handles.to_vec(),
        };
        let body = serde_json::to_vec(&request).map_err(|e| internal(&e))?;
        let url = format!("{}{}", self.address, api::SendPush::PATH);
        let request = self.agent.post(&url).content_type("application/json");
        let mut response = request.send(&body).map_err(|e| internal(&e))?;
        let status = response.status().as_u16();
        if matches!(status, 400 | 413 | 422) {
            // Trying again would not help, and others are waiting.
            tracing::warn!("the relay refused a notification with {status}");
            return Ok(Vec::new());
        }
        if status != 200 {
            return Err(internal(&format!("the relay answered with {status}")));
        }
        let body = response
            .body_mut()
            .read_to_vec()
            .map_err(|e| internal(&e))?;
        let sent: api::PushSent = serde_json::from_slice(&body).map_err(|e| internal(&e))?;
        Ok(sent.gone)
    }
}
