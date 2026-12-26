//! Accepts connections for the server, the key server and the relay, and keeps
//! single clients from using all of them.

mod connections;
mod limits;

use std::time::Duration;

use axum::body::{Body, Bytes};
use http_body_util::BodyExt;

pub use connections::serve;
pub use limits::{RateLimit, client_address};

/// Slower clients are cut off, in bytes per second.
const MIN_SPEED: usize = 64 << 10;

/// How long a client may take to send a body.
fn body_time(limit: usize) -> Duration {
    Duration::from_secs(30 + (limit / MIN_SPEED) as u64)
}

/// Reads a body. Returns nothing if it is too large or takes too long.
pub async fn read_body(mut body: Body, limit: usize) -> Option<Bytes> {
    let read = async {
        let mut contents = Vec::new();
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame.ok()?.into_data() {
                if contents.len() + data.len() > limit {
                    return None;
                }
                contents.extend_from_slice(&data);
            }
        }
        Some(contents.into())
    };
    let contents = tokio::time::timeout(body_time(limit), read).await;
    match contents.ok()? {
        Some(contents) => Some(contents),
        None => {
            discard_body(body, limit).await;
            None
        }
    }
}

/// Reads a body without keeping it. Clients that are still sending would not
/// see the answer otherwise.
pub async fn discard_body(mut body: Body, limit: usize) {
    let read = async {
        let mut length = 0;
        while let Some(Ok(frame)) = body.frame().await {
            length += frame.data_ref().map_or(0, Bytes::len);
            if length > limit {
                break;
            }
        }
    };
    let _ = tokio::time::timeout(body_time(limit), read).await;
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bodies_have_a_limit() {
        let read = |length: usize| read_body(Body::from(vec![7; length]), 1000);
        assert_eq!(read(1000).await.unwrap().len(), 1000);
        assert!(read(1001).await.is_none());
        assert!(read(0).await.unwrap().is_empty());
    }
}
