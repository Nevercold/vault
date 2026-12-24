//! Forwards notifications to devices. Only the operator of the app can send
//! them, so all servers use the same relay.
//!
//! It stores nothing. A server gets a handle for each device, which is the
//! address of the device, encrypted by the relay. The notifications have no
//! contents.

mod apns;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

pub use apns::Credentials;
use apns::{Apns, Outcome};
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::{Router, body::Bytes};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use vault_crypto::StorageKey;
use vault_protocol::{self as api, Call, ErrorCode};

const PURPOSE: &str = "vault/v1/relay/device";
const MAX_BODY: usize = 64 << 10;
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

/// Counts events per key in fixed windows.
struct RateLimit<K> {
    limit: u32,
    window: Duration,
    counts: Mutex<HashMap<K, (Instant, u32)>>,
}

impl<K: Eq + std::hash::Hash> RateLimit<K> {
    fn new(limit: u32, window: Duration) -> Self {
        RateLimit {
            limit,
            window,
            counts: Mutex::default(),
        }
    }

    fn allow(&self, key: K) -> bool {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        if counts.len() > 100_000 {
            counts.retain(|_, (start, _)| start.elapsed() < self.window);
        }
        let (start, count) = counts.entry(key).or_insert((Instant::now(), 0));
        if start.elapsed() >= self.window {
            (*start, *count) = (Instant::now(), 0);
        }
        *count = count.saturating_add(1);
        *count <= self.limit
    }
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

    fn client_address(&self, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
        let forwarded = || {
            let value = headers.get_all("x-forwarded-for").iter().next_back()?;
            value.to_str().ok()?.rsplit(',').next()?.trim().parse().ok()
        };
        let address = self.behind_proxy.then(forwarded).flatten();
        match address.unwrap_or(peer.ip()).to_canonical() {
            // Everyone with IPv6 has at least a /64.
            IpAddr::V6(address) => {
                Ipv6Addr::from_bits(address.to_bits() & !u128::from(u64::MAX)).into()
            }
            address => address,
        }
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

fn parse<C: Call>(
    app: &App,
    peer: SocketAddr,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<C, Error> {
    if !app.by_address.allow(app.client_address(peer, headers)) {
        return Err(ErrorCode::TooManyRequests.into());
    }
    serde_json::from_slice(body).map_err(|_| ErrorCode::Malformed.into())
}

async fn register(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<api::PushHandle>, Error> {
    let request = parse(&app, peer, &headers, &body)?;
    app.register(request).map(Json)
}

async fn push(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<api::PushSent>, Error> {
    let request = parse(&app, peer, &headers, &body)?;
    app.push(request).await.map(Json)
}

/// Runs until the process is asked to stop.
pub async fn serve(app: Arc<App>, listener: TcpListener) -> Result<(), Error> {
    let router = Router::new()
        .route(api::RegisterPush::PATH, post(register))
        .route(api::SendPush::PATH, post(push))
        .route("/healthz", get(|| async { "ok" }))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(app);
    let service = router.into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, service)
        .with_graceful_shutdown(stopped())
        .await?;
    Ok(())
}

async fn stopped() {
    let interrupt = tokio::signal::ctrl_c();
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => signal.recv().await,
            Err(_) => std::future::pending().await,
        }
    };
    tokio::select! {
        _ = interrupt => {}
        _ = terminate => {}
    }
}
