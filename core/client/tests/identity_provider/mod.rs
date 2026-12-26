//! A small OpenID provider without a login page.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use url::Url;

fn encode(bytes: impl AsRef<[u8]>) -> String {
    BASE64_URL_SAFE_NO_PAD.encode(bytes)
}

struct State {
    issuer: String,
    key: EcdsaKeyPair,
    /// Subject and email address of the person at the browser.
    user: Mutex<(String, String)>,
    /// Parameters of the logins, by code.
    logins: Mutex<HashMap<String, HashMap<String, String>>>,
    announces_issuer: AtomicBool,
}

pub struct IdentityProvider {
    pub issuer: String,
    state: Arc<State>,
}

impl IdentityProvider {
    pub fn start() -> IdentityProvider {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(State {
            issuer: issuer.clone(),
            key: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap(),
            user: Mutex::default(),
            logins: Mutex::default(),
            announces_issuer: AtomicBool::default(),
        });
        let shared = state.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                shared.answer(stream);
            }
        });
        IdentityProvider { issuer, state }
    }

    pub fn set_user(&self, subject: &str, email: &str) {
        *self.state.user.lock().unwrap() = (subject.into(), email.into());
    }

    /// Says that it names itself when it sends the browser back.
    pub fn announce_issuer(&self) {
        self.state.announces_issuer.store(true, Ordering::SeqCst);
    }

    /// Logs the user in and returns where the browser is sent to.
    pub fn browse(&self, url: &str) -> String {
        let url = Url::parse(url).unwrap();
        assert_eq!(url.path(), "/authorize");
        let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
        let mut logins = self.state.logins.lock().unwrap();
        let code = format!("code{}", logins.len());
        let (target, state) = (&query["redirect_uri"], &query["state"]);
        let callback = format!("{target}?code={code}&state={state}");
        logins.insert(code, query);
        callback
    }
}

impl State {
    fn answer(&self, mut stream: TcpStream) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        let mut length = 0;
        reader.read_line(&mut line).unwrap();
        loop {
            let mut header = String::new();
            reader.read_line(&mut header).unwrap();
            let header = header.trim().to_lowercase();
            if header.is_empty() {
                break;
            }
            if let Some(value) = header.strip_prefix("content-length:") {
                length = value.trim().parse().unwrap();
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        let response = match line.split(' ').nth(1) {
            Some("/.well-known/openid-configuration") => Some(self.configuration()),
            Some("/keys") => Some(self.keys()),
            Some("/token") => self.token(&body),
            _ => None,
        };
        let (status, body) = match response {
            Some(body) => ("200 OK", body),
            None => ("400 Bad Request", json!({"error": "invalid_grant"})),
        };
        let body = body.to_string();
        let length = body.len();
        let head = format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {length}");
        write!(stream, "{head}\r\n\r\n{body}").unwrap();
    }

    fn configuration(&self) -> Value {
        json!({
            "issuer": self.issuer,
            "authorization_endpoint": format!("{}/authorize", self.issuer),
            "token_endpoint": format!("{}/token", self.issuer),
            "jwks_uri": format!("{}/keys", self.issuer),
            "authorization_response_iss_parameter_supported":
                self.announces_issuer.load(Ordering::SeqCst),
        })
    }

    fn keys(&self) -> Value {
        let point = self.key.public_key().as_ref();
        json!({"keys": [{
            "kty": "EC", "crv": "P-256",
            "x": encode(&point[1..33]), "y": encode(&point[33..]),
        }]})
    }

    fn token(&self, body: &[u8]) -> Option<Value> {
        let form: HashMap<String, String> =
            url::form_urlencoded::parse(body).into_owned().collect();
        // Codes work once.
        let login = self.logins.lock().unwrap().remove(form.get("code")?)?;
        let challenge = encode(digest(&SHA256, form["code_verifier"].as_bytes()));
        if login["code_challenge"] != challenge
            || login["client_id"] != form["client_id"]
            || login["redirect_uri"] != form["redirect_uri"]
        {
            return None;
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let (subject, email) = self.user.lock().unwrap().clone();
        let payload = json!({
            "iss": self.issuer, "sub": subject, "aud": login["client_id"],
            "iat": now.as_secs(), "exp": now.as_secs() + 300,
            "nonce": login["nonce"], "email": email,
        });
        let header = encode(json!({"alg": "ES256"}).to_string());
        let message = format!("{header}.{}", encode(payload.to_string()));
        let signature = self.key.sign(&SystemRandom::new(), message.as_bytes());
        Some(json!({"id_token": format!("{message}.{}", encode(signature.unwrap()))}))
    }
}

/// Sends a request like a provider that manages people.
pub fn send(server: &str, method: &str, path: &str, token: &str, body: &str) -> (u16, Value) {
    let address = server.strip_prefix("http://").unwrap();
    let mut stream = TcpStream::connect(address).unwrap();
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\
         Authorization: Bearer {token}\r\nContent-Type: application/scim+json\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let status = response.split(' ').nth(1).unwrap().parse().unwrap();
    let (_, body) = response.split_once("\r\n\r\n").unwrap();
    (status, serde_json::from_str(body).unwrap_or_default())
}
