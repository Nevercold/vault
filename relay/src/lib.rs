//! Forwards notifications to devices. Only the operator of the app can send
//! them, so all servers use the same relay.
//!
//! It stores nothing. A server gets a handle for each device, which is the
//! address of the device, encrypted by the relay. The notifications have no
//! contents.

mod apns;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

pub use apns::Credentials;
use apns::{Apns, Outcome};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::{Router, body::Body};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use vault_crypto::StorageKey;
use vault_http::{RateLimit, client_address, read_body};
use vault_protocol::{self as api, Call, ErrorCode};

const PURPOSE: &str = "vault/v1/relay/device";
const MINUTE: Duration = Duration::from_secs(60);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("request rejected: {0:?}")]
    Rejected(ErrorCode),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Internal(String),
}

impl From<ErrorCode> for Error {
    fn from(code: ErrorCode) -> Self {
        Error::Rejected(code)
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, error) = match self {
            Error::Rejected(ErrorCode::TooManyRequests) => {
                (StatusCode::TOO_MANY_REQUESTS, ErrorCode::TooManyRequests)
            }
            Error::Rejected(code) => (StatusCode::BAD_REQUEST, code),
            other => {
                tracing::error!("{other}");
                (StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::Internal)
            }
        };
        (status, Json(api::Failure { error })).into_response()
    }
}

/// Contents of a handle.
#[derive(Serialize, Deserialize)]
struct Device {
    token: String,
    sandbox: bool,
}

pub struct Config {
    pub credentials: Credentials,
    /// Take the client address from the last `X-Forwarded-For` entry.
    pub behind_proxy: bool,
    /// Instead of the servers of Apple, for tests.
    pub apns_address: Option<String>,
}

pub struct App {
    key: StorageKey,
    apns: Apns,
    behind_proxy: bool,
    by_address: RateLimit<IpAddr>,
    by_device: RateLimit<String>,
}

impl App {
    /// `key` encrypts the handles. With another key, all of them are invalid.
    pub fn new(key: StorageKey, config: Config) -> Result<Arc<App>, Error> {
        Ok(Arc::new(App {
            key,
            apns: Apns::new(config.credentials, config.apns_address)?,
            behind_proxy: config.behind_proxy,
            by_address: RateLimit::new(120, MINUTE),
            by_device: RateLimit::new(30, DAY),
        }))
    }

    fn register(&self, request: api::RegisterPush) -> Result<api::PushHandle, Error> {
        let token = request.token;
        let is_valid =
            (1..=256).contains(&token.len()) && token.bytes().all(|byte| byte.is_ascii_hexdigit());
        if !is_valid {
            return Err(ErrorCode::Invalid.into());
        }
        let device = Device {
            token: token.to_ascii_lowercase(),
            sandbox: request.sandbox,
        };
        let device = serde_json::to_vec(&device).map_err(|e| Error::Internal(e.to_string()))?;
        let sealed = self.key.seal(PURPOSE, "", &device);
        let sealed = sealed.map_err(|e| Error::Internal(e.to_string()))?;
        Ok(api::PushHandle {
            handle: BASE64_URL_SAFE_NO_PAD.encode(sealed),
        })
    }

    fn open(&self, handle: &str) -> Option<Device> {
        let sealed = BASE64_URL_SAFE_NO_PAD.decode(handle).ok()?;
        let device = self.key.open(PURPOSE, "", &sealed).ok()?;
        serde_json::from_slice(&device).ok()
    }

    async fn push(&self, request: api::SendPush) -> Result<api::PushSent, Error> {
        if request.handles.len() > api::MAX_PUSH {
            return Err(ErrorCode::Invalid.into());
        }
        let mut gone = Vec::new();
        for handle in request.handles {
            let Some(device) = self.open(&handle) else {
                gone.push(handle);
                continue;
            };
            if !self.by_device.allow(device.token.clone()) {
                continue;
            }
            if self.apns.send(&device.token, device.sandbox).await? == Outcome::Gone {
                gone.push(handle);
            }
        }
        Ok(api::PushSent { gone })
    }
}

async fn parse<C: Call>(
    app: &App,
    peer: SocketAddr,
    headers: &HeaderMap,
    body: Body,
) -> Result<C, Error> {
    let address = client_address(peer.ip(), headers, app.behind_proxy);
    if !app.by_address.allow(address) {
        return Err(ErrorCode::TooManyRequests.into());
    }
    let body = read_body(body, C::MAX_REQUEST).await;
    Ok(api::parse_request(&body.ok_or(ErrorCode::Malformed)?)?)
}

async fn register(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<api::PushHandle>, Error> {
    let request = parse(&app, peer, &headers, body).await?;
    app.register(request).map(Json)
}

async fn push(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<api::PushSent>, Error> {
    let request = parse(&app, peer, &headers, body).await?;
    app.push(request).await.map(Json)
}

/// Runs until the process is asked to stop.
pub async fn serve(app: Arc<App>, listener: TcpListener) -> Result<(), Error> {
    let behind_proxy = app.behind_proxy;
    let router = Router::new()
        .route(api::RegisterPush::PATH, post(register))
        .route(api::SendPush::PATH, post(push))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(app);
    Ok(vault_http::serve(listener, router, behind_proxy).await?)
}
