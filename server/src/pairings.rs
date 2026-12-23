use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use vault_protocol::{Bytes, ErrorCode, MAX_PAIRING_MESSAGE, PAIRING_STEPS};
use vault_state::Id;

use crate::Error;
use crate::app::ensure;

const LIFETIME: Duration = Duration::from_secs(5 * 60);
const CAPACITY: usize = 1000;

struct Pairing {
    user_id: Id,
    created: Instant,
    messages: Vec<Bytes>,
}

/// Passes messages between two devices of a user. The devices authenticate
/// them with a code that the server does not know.
pub(crate) struct Pairings {
    entries: Mutex<HashMap<Id, Pairing>>,
    changes: watch::Sender<()>,
}

impl Pairings {
    pub fn new() -> Self {
        Pairings {
            entries: Mutex::default(),
            changes: watch::Sender::new(()),
        }
    }

    pub fn subscribe(&self) -> watch::Receiver<()> {
        self.changes.subscribe()
    }

    /// Runs `f` with all exchanges that have not expired.
    fn with<T>(
        &self,
        f: impl FnOnce(&mut HashMap<Id, Pairing>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, pairing| pairing.created.elapsed() < LIFETIME);
        f(&mut entries)
    }

    pub fn open(&self, user_id: Id, id: Id, message: Bytes) -> Result<(), Error> {
        ensure(message.0.len() <= MAX_PAIRING_MESSAGE, ErrorCode::Malformed)?;
        self.with(|entries| {
            entries.retain(|_, pairing| pairing.user_id != user_id);
            ensure(entries.len() < CAPACITY, ErrorCode::TooManyRequests)?;
            ensure(!entries.contains_key(&id), ErrorCode::Taken)?;
            let pairing = Pairing {
                user_id,
                created: Instant::now(),
                messages: vec![message],
            };
            entries.insert(id, pairing);
            Ok(())
        })
    }

    pub fn send(&self, id: &Id, step: usize, message: Bytes) -> Result<(), Error> {
        ensure(
            message.0.len() <= MAX_PAIRING_MESSAGE && step < PAIRING_STEPS,
            ErrorCode::Malformed,
        )?;
        self.with(|entries| {
            let pairing = entries.get_mut(id).ok_or(ErrorCode::NotFound)?;
            ensure(pairing.messages.len() == step, ErrorCode::Conflict)?;
            pairing.messages.push(message);
            Ok(())
        })?;
        self.changes.send_replace(());
        Ok(())
    }

    pub fn message(&self, id: &Id, step: usize) -> Result<Option<Bytes>, Error> {
        self.with(|entries| {
            let pairing = entries.get(id).ok_or(ErrorCode::NotFound)?;
            Ok(pairing.messages.get(step).cloned())
        })
    }
}
