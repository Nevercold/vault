use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::http::HeaderMap;

/// Old entries are removed when there are this many.
const PRUNE: usize = 10_000;

/// Counts events per key in fixed windows.
pub struct RateLimit<K> {
    limit: u32,
    window: Duration,
    counts: Mutex<Counts<K>>,
}

struct Counts<K> {
    entries: HashMap<K, (Instant, u32)>,
    prune_at: usize,
}

impl<K: Eq + Hash> RateLimit<K> {
    pub fn new(limit: u32, window: Duration) -> Self {
        RateLimit {
            limit,
            window,
            counts: Mutex::new(Counts {
                entries: HashMap::new(),
                prune_at: PRUNE,
            }),
        }
    }

    pub fn allow(&self, key: K) -> bool {
        let now = Instant::now();
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        if counts.entries.len() >= counts.prune_at {
            counts
                .entries
                .retain(|_, (start, _)| now - *start < self.window);
            // If most of them are recent, the next call must not try it again.
            counts.prune_at = PRUNE.max(2 * counts.entries.len());
        }
        let (start, count) = counts.entries.entry(key).or_insert((now, 0));
        if now - *start >= self.window {
            (*start, *count) = (now, 0);
        }
        *count = count.saturating_add(1);
        *count <= self.limit
    }
}

/// Who sent a request, for limits. Behind a proxy, this is the last entry of
/// `X-Forwarded-For`, which is the one the proxy has added.
pub fn client_address(peer: IpAddr, headers: &HeaderMap, behind_proxy: bool) -> IpAddr {
    let forwarded = || {
        let value = headers.get_all("x-forwarded-for").iter().next_back()?;
        value.to_str().ok()?.rsplit(',').next()?.trim().parse().ok()
    };
    network(behind_proxy.then(forwarded).flatten().unwrap_or(peer))
}

/// Everyone with IPv6 has at least a /64, so its addresses count as one client.
pub(crate) fn network(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => {
            Ipv6Addr::from_bits(address.to_bits() & !u128::from(u64::MAX)).into()
        }
        address => address,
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
    fn old_entries_are_removed() {
        let limit = RateLimit::new(1, Duration::from_millis(50));
        for key in 0..PRUNE {
            assert!(limit.allow(key));
        }
        std::thread::sleep(Duration::from_millis(60));
        assert!(limit.allow(PRUNE));
        assert_eq!(limit.counts.lock().unwrap().entries.len(), 1);
    }

    #[test]
    fn a_network_counts_as_one_client() {
        let network = |address: &str| super::network(address.parse().unwrap());
        assert_eq!(network("2001:db8::1"), network("2001:db8::ffff:0:0:2"));
        assert_ne!(network("2001:db8::1"), network("2001:db8:0:1::1"));
        assert_ne!(network("192.0.2.1"), network("192.0.2.2"));
        assert_eq!(network("::ffff:192.0.2.1"), network("192.0.2.1"));
    }

    #[test]
    fn only_the_entry_of_the_proxy_counts() {
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", "192.0.2.1, 192.0.2.2".parse().unwrap());
        let peer = "192.0.2.3".parse().unwrap();
        let address = |behind_proxy| client_address(peer, &headers, behind_proxy).to_string();
        assert_eq!(address(true), "192.0.2.2");
        assert_eq!(address(false), "192.0.2.3");
    }
}
