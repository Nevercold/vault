//! Requests to the push service of Apple.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use base64::Engine;
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};
use serde_json::json;

use crate::Error;

const PRODUCTION: &str = "https://api.push.apple.com";
const SANDBOX: &str = "https://api.sandbox.push.apple.com";
/// Apple wants a new token at least every hour, and not more than one in 20
/// minutes.
const TOKEN_LIFETIME: Duration = Duration::from_secs(40 * 60);
/// How long Apple keeps a notification for a device that is off.
const EXPIRATION: Duration = Duration::from_secs(7 * 24 * 60 * 60);

const MAX_REASON: usize = 4 << 10;

/// Access to the push service, from the developer account.
pub struct Credentials {
    /// The key as Apple offers it for download, in PEM.
    pub key: String,
    pub key_id: String,
    pub team_id: String,
    /// Identifier of the app.
    pub topic: String,
}

pub(crate) struct Apns {
    key: EcdsaKeyPair,
    credentials: Credentials,
    client: reqwest::Client,
    token: Mutex<Option<(String, Instant)>>,
    /// Instead of the servers of Apple, for tests.
    address: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Sent,
    /// The app was removed or has a new token.
    Gone,
    Failed,
}

fn now() -> u64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH);
    elapsed.map_or(0, |d| d.as_secs())
}

fn internal(error: impl std::fmt::Display) -> Error {
    Error::Internal(error.to_string())
}

fn read_key(pem: &str) -> Result<EcdsaKeyPair, Error> {
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("---"))
        .collect();
    let der = BASE64_STANDARD.decode(body.trim()).map_err(internal)?;
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der).map_err(internal)
}

impl Apns {
    pub fn new(credentials: Credentials, address: Option<String>) -> Result<Apns, Error> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none());
        let client = match address {
            // Without TLS, the client can't find out about HTTP/2.
            Some(_) => client.http2_prior_knowledge(),
            None => client.https_only(true),
        };
        Ok(Apns {
            key: read_key(&credentials.key)?,
            credentials,
            client: client.build().map_err(internal)?,
            token: Mutex::default(),
            address,
        })
    }

    fn token(&self) -> Result<String, Error> {
        let mut token = self.token.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((token, created)) = token.as_ref()
            && created.elapsed() < TOKEN_LIFETIME
        {
            return Ok(token.clone());
        }
        let encode = |value: serde_json::Value| BASE64_URL_SAFE_NO_PAD.encode(value.to_string());
        let header = encode(json!({"alg": "ES256", "kid": self.credentials.key_id}));
        let claims = encode(json!({"iss": self.credentials.team_id, "iat": now()}));
        let message = format!("{header}.{claims}");
        let signature = self
            .key
            .sign(&SystemRandom::new(), message.as_bytes())
            .map_err(internal)?;
        let new = format!("{message}.{}", BASE64_URL_SAFE_NO_PAD.encode(signature));
        *token = Some((new.clone(), Instant::now()));
        Ok(new)
    }

    /// `device` has to consist of hexadecimal digits. The text is in the app,
    /// so that it is in the language of the user.
    pub async fn send(&self, device: &str, sandbox: bool) -> Result<Outcome, Error> {
        let address = match &self.address {
            Some(address) => address,
            None if sandbox => SANDBOX,
            None => PRODUCTION,
        };
        let payload = json!({"aps": {
            "alert": {"loc-key": "NOTIFICATION"},
            "sound": "default",
        }});
        let request = self
            .client
            .post(format!("{address}/3/device/{device}"))
            .bearer_auth(self.token()?)
            .header("apns-topic", &self.credentials.topic)
            .header("apns-push-type", "alert")
            .header("apns-expiration", now() + EXPIRATION.as_secs())
            // A new one replaces the one before.
            .header("apns-collapse-id", "attention")
            .body(payload.to_string());
        let mut response = match request.send().await {
            Ok(response) => response,
            Err(error) => {
                tracing::warn!("Apple can't be reached: {}", error.without_url());
                return Ok(Outcome::Failed);
            }
        };
        let status = response.status().as_u16();
        let mut reason = Vec::new();
        while let Ok(Some(chunk)) = response.chunk().await
            && reason.len() < MAX_REASON
        {
            reason.extend_from_slice(&chunk);
        }
        let reason = String::from_utf8_lossy(&reason);
        Ok(match status {
            200 => Outcome::Sent,
            410 => Outcome::Gone,
            400 if reason.contains("BadDeviceToken") => Outcome::Gone,
            _ => {
                tracing::error!("Apple answered with {status}: {reason}");
                Outcome::Failed
            }
        })
    }
}
