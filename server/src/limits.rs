use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use vault_state::Id;

/// How many requests of each user are open at the moment.
#[derive(Default)]
pub(crate) struct Waiting(Mutex<HashMap<Id, usize>>);

pub(crate) struct WaitingGuard {
    waiting: Arc<Waiting>,
    user_id: Id,
}

impl Waiting {
    pub fn enter(self: &Arc<Self>, user_id: Id, limit: usize) -> Option<WaitingGuard> {
        let mut counts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let count = counts.entry(user_id).or_insert(0);
        if *count >= limit {
            return None;
        }
        *count += 1;
        Some(WaitingGuard {
            waiting: self.clone(),
            user_id,
        })
    }
}

impl Drop for WaitingGuard {
    fn drop(&mut self) {
        let mut counts = self
            .waiting
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.user_id) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.user_id);
            }
        }
    }
}

/// Short-lived entries that can be taken once.
pub(crate) struct Pending<K, V> {
    lifetime: Duration,
    capacity: usize,
    entries: Mutex<HashMap<K, (Instant, V)>>,
}

impl<K: Clone + Eq + Hash, V> Pending<K, V> {
    pub fn new(lifetime: Duration, capacity: usize) -> Self {
        Pending {
            lifetime,
            capacity,
            entries: Mutex::default(),
        }
    }

    /// Drops the oldest entry if there are too many. Refusing new ones would let
    /// a few clients block everyone else for the whole lifetime.
    pub fn insert(&self, key: K, value: V) {
        let now = Instant::now();
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, (created, _)| now - *created < self.lifetime);
        if entries.len() >= self.capacity {
            let oldest = entries.iter().min_by_key(|(_, (created, _))| *created);
            if let Some(oldest) = oldest.map(|(key, _)| key.clone()) {
                entries.remove(&oldest);
            }
        }
        entries.insert(key, (now, value));
    }

    pub fn take(&self, key: &K) -> Option<V> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let (created, value) = entries.remove(key)?;
        (created.elapsed() < self.lifetime).then_some(value)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn waiting_requests_are_limited_per_user() {
        let waiting = Arc::new(Waiting::default());
        let first = waiting.enter([1; 16], 1);
        assert!(first.is_some());
        assert!(waiting.enter([1; 16], 1).is_none());
        assert!(waiting.enter([2; 16], 1).is_some());
        drop(first);
        assert!(waiting.enter([1; 16], 1).is_some());
        assert!(waiting.0.lock().unwrap().is_empty());
    }

    #[test]
    fn pending_entries_are_taken_once_and_expire() {
        let pending = Pending::new(Duration::from_millis(50), 1);
        pending.insert(1, "x");
        assert_eq!(pending.take(&1), Some("x"));
        assert_eq!(pending.take(&1), None);
        pending.insert(2, "y");
        pending.insert(3, "z");
        assert_eq!(pending.take(&2), None);
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(pending.take(&3), None);
    }
}
