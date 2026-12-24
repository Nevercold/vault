//! Stands in for the push service of Apple.

use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri, Version};
use base64::Engine;
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};
use tokio::runtime::Runtime;
use vault_crypto::StorageKey;

pub struct Request {
    pub path: String,
    pub topic: String,
    pub body: String,
}

pub struct PushService {
    address: String,
    key: String,
    requests: Receiver<Request>,
}

#[derive(Clone)]
struct Shared {
    public_key: Vec<u8>,
    requests: Sender<Request>,
}

async fn answer(
    State(shared): State<Shared>,
    version: Version,
    uri: Uri,
    headers: HeaderMap,
    body: String,
) -> (StatusCode, &'static str) {
    assert_eq!(version, Version::HTTP_2);
    let header = |name: &str| headers[name].to_str().unwrap().to_owned();
    let authorization = header("authorization");
    let token = authorization.strip_prefix("Bearer ").unwrap();
    let (message, signature) = token.rsplit_once('.').unwrap();
    let signature = BASE64_URL_SAFE_NO_PAD.decode(signature).unwrap();
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &shared.public_key)
        .verify(message.as_bytes(), &signature)
        .unwrap();
    let path = uri.path().to_owned();
    let is_gone = path.ends_with("/dead");
    let topic = header("apns-topic");
    // Fails when the test is over.
    let _ = shared.requests.send(Request { path, topic, body });
    if is_gone {
        (StatusCode::GONE, r#"{"reason":"Unregistered"}"#)
    } else {
        (StatusCode::OK, "")
    }
}

impl PushService {
    pub fn start(runtime: &Runtime) -> PushService {
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let (sender, requests) = channel();
        let shared = Shared {
            public_key: key.public_key().as_ref().to_vec(),
            requests: sender,
        };
        let router = axum::Router::new().fallback(answer).with_state(shared);
        let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"));
        let listener = listener.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        runtime.spawn(async move { axum::serve(listener, router).await });
        let der = key.to_pkcs8v1().unwrap();
        let body = BASE64_STANDARD.encode(der.as_ref());
        PushService {
            address,
            key: format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n"),
            requests,
        }
    }

    /// Returns the address of a relay that uses this service.
    pub fn start_relay(&self, runtime: &Runtime) -> String {
        let config = vault_relay::Config {
            credentials: vault_relay::Credentials {
                key: self.key.clone(),
                key_id: "KEY".into(),
                team_id: "TEAM".into(),
                topic: "org.example.vault".into(),
            },
            behind_proxy: false,
            apns_address: Some(self.address.clone()),
        };
        let app = vault_relay::App::new(StorageKey::from_bytes([7; 32]), config).unwrap();
        let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"));
        let listener = listener.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        runtime.spawn(vault_relay::serve(app, listener));
        address
    }

    /// The next request, if there is one soon.
    pub fn next(&self) -> Option<Request> {
        self.requests.recv_timeout(Duration::from_secs(2)).ok()
    }
}
