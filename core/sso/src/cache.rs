use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::{Claims, Error, Expected, Keys, Provider, verify};

const LIFETIME: Duration = Duration::from_secs(60 * 60);
/// Unknown keys must not lead to a request each time.
const RETRY: Duration = Duration::from_secs(60);

/// Verifies tokens and remembers the keys of the identity providers.
#[derive(Default)]
pub struct Verifier(Mutex<HashMap<String, (Arc<Keys>, Instant)>>);

impl Verifier {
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
        let keys = Arc::new(Provider::discover(issuer)?.keys()?);
        let mut known = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        known.insert(issuer.to_owned(), (keys.clone(), Instant::now()));
        Ok(keys)
    }

    pub fn verify(&self, token: &str, expected: &Expected) -> Result<Claims, Error> {
        let keys = self.keys(expected.issuer, LIFETIME)?;
        match verify(token, &keys, expected) {
            Err(Error::UnknownKey) => verify(token, &*self.keys(expected.issuer, RETRY)?, expected),
            result => result,
        }
    }
}
