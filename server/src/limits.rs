use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Counts events per key in fixed windows.
pub(crate) struct RateLimit<K> {
    limit: u32,
    window: Duration,
    counts: Mutex<HashMap<K, (Instant, u32)>>,
}

impl<K: Eq + Hash> RateLimit<K> {
    pub fn new(limit: u32, window: Duration) -> Self {
        RateLimit {
            limit,
            window,
            counts: Mutex::default(),
        }
    }

    pub fn allow(&self, key: K) -> bool {
        let now = Instant::now();
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        if counts.len() > 10_000 {
            counts.retain(|_, (start, _)| now - *start < self.window);
        }
        let (start, count) = counts.entry(key).or_insert((now, 0));
        if now - *start >= self.window {
            (*start, *count) = (now, 0);
        }
        *count = count.saturating_add(1);
        *count <= self.limit
    }
}

/// Short-lived entries that can be taken once.
pub(crate) struct Pending<K, V> {
    lifetime: Duration,
    capacity: usize,
    entries: Mutex<HashMap<K, (Instant, V)>>,
}

impl<K: Eq + Hash, V> Pending<K, V> {
    pub fn new(lifetime: Duration, capacity: usize) -> Self {
        Pending {
            lifetime,
            capacity,
            entries: Mutex::default(),
        }
    }

    /// Returns false if there are too many entries.
    pub fn insert(&self, key: K, value: V) -> bool {
        let now = Instant::now();
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, (created, _)| now - *created < self.lifetime);
        if entries.len() >= self.capacity {
            return false;
        }
        entries.insert(key, (now, value));
        true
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
    fn limits_reset_after_the_window() {
        let limit = RateLimit::new(2, Duration::from_millis(50));
        assert!(limit.allow("a") && limit.allow("a"));
        assert!(!limit.allow("a"));
        assert!(limit.allow("b"));
        std::thread::sleep(Duration::from_millis(60));
        assert!(limit.allow("a"));
    }

    #[test]
    fn pending_entries_are_taken_once_and_expire() {
        let pending = Pending::new(Duration::from_millis(50), 1);
        assert!(pending.insert(1, "x"));
        assert!(!pending.insert(2, "y"));
        assert_eq!(pending.take(&1), Some("x"));
        assert_eq!(pending.take(&1), None);
        assert!(pending.insert(3, "z"));
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(pending.take(&3), None);
    }
}
