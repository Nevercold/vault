use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::extract::ConnectInfo;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::Sleep;
use tower_service::Service;

use crate::limits::network;

/// More have to wait until another one ends. Each device keeps one open while
/// it waits for changes.
const MAX_CONNECTIONS: u32 = 10_000;
/// Connections of one client. A proxy may use all of them.
const MAX_PER_ADDRESS: usize = 500;
/// For the start of a request, and between two of them.
const HEADER_TIME: Duration = Duration::from_secs(60);
/// How long a client may take none of the answer.
const WRITE_TIME: Duration = Duration::from_secs(60);
/// For requests that are not finished when the server stops.
const GRACE: Duration = Duration::from_secs(2);

/// Runs until the process is asked to stop.
pub async fn serve(listener: TcpListener, router: Router, behind_proxy: bool) -> io::Result<()> {
    let mut stop = pin!(stop_signal()?);
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS as usize));
    let addresses = Arc::new(Addresses::default());
    let (stopping, stopped) = watch::channel(());
    loop {
        let (stream, peer, slot) = tokio::select! {
            accepted = accept(&listener, &slots) => accepted,
            () = &mut stop => break,
        };
        let entry = if behind_proxy {
            None
        } else {
            match addresses.enter(network(peer.ip())) {
                Some(entry) => Some(entry),
                None => continue,
            }
        };
        let (router, stopped) = (router.clone(), stopped.clone());
        tokio::spawn(async move {
            answer(stream, peer, router, stopped).await;
            drop((slot, entry));
        });
    }
    drop((listener, stopped));
    stopping.send_replace(());
    let _ = tokio::time::timeout(GRACE, slots.acquire_many(MAX_CONNECTIONS)).await;
    Ok(())
}

async fn accept(
    listener: &TcpListener,
    slots: &Arc<Semaphore>,
) -> (TcpStream, SocketAddr, OwnedSemaphorePermit) {
    loop {
        let Ok(slot) = slots.clone().acquire_owned().await else {
            return std::future::pending().await;
        };
        match listener.accept().await {
            Ok((stream, peer)) => return (stream, peer, slot),
            Err(error) => {
                // Probably too many open files.
                tracing::error!("cannot accept a connection: {error}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

async fn answer(
    stream: TcpStream,
    peer: SocketAddr,
    router: Router,
    mut stopped: watch::Receiver<()>,
) {
    let _ = stream.set_nodelay(true);
    let service = service_fn(move |mut request: hyper::Request<Incoming>| {
        request.extensions_mut().insert(ConnectInfo(peer));
        router.clone().call(request)
    });
    let stream = TokioIo::new(Connection {
        stream,
        stalled: None,
    });
    let mut connection = pin!(
        http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_TIME)
            .serve_connection(stream, service)
    );
    // Errors are up to the client, for example when it has gone away.
    tokio::select! {
        _ = &mut connection => return,
        _ = stopped.changed() => connection.as_mut().graceful_shutdown(),
    }
    let _ = connection.await;
}

fn stop_signal() -> io::Result<impl Future<Output = ()>> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    })
}

/// Ends when the client takes no data for a while.
struct Connection {
    stream: TcpStream,
    stalled: Option<Pin<Box<Sleep>>>,
}

impl Connection {
    fn watch<T>(
        &mut self,
        context: &mut Context,
        result: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if result.is_ready() {
            self.stalled = None;
            return result;
        }
        let stalled = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(WRITE_TIME)));
        stalled
            .as_mut()
            .poll(context)
            .map(|()| Err(io::ErrorKind::TimedOut.into()))
    }
}

impl AsyncRead for Connection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context,
        buffer: &mut ReadBuf,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(context, buffer)
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(context, data);
        self.watch(context, result)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

/// How many connections each client has.
#[derive(Default)]
struct Addresses(Mutex<HashMap<IpAddr, usize>>);

struct Entry {
    addresses: Arc<Addresses>,
    address: IpAddr,
}

impl Addresses {
    fn enter(self: &Arc<Self>, address: IpAddr) -> Option<Entry> {
        let mut counts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let count = counts.entry(address).or_insert(0);
        if *count >= MAX_PER_ADDRESS {
            return None;
        }
        *count += 1;
        Some(Entry {
            addresses: self.clone(),
            address,
        })
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        let counts = &self.addresses.0;
        let mut counts = counts.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.address) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.address);
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use axum::body::Body;
    use axum::routing::{get, post};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::Instant;

    use super::*;

    async fn start() -> SocketAddr {
        let read = |body: Body| async {
            let body = crate::read_body(body, 1000).await;
            body.map_or("refused".into(), |body| body.len().to_string())
        };
        let router = Router::new()
            .route("/", get(|| async { "hello" }))
            .route("/read", post(read));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, router, false));
        address
    }

    async fn send(address: SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        answer
    }

    #[tokio::test]
    async fn slow_clients_are_cut_off() {
        let address = start().await;
        let complete = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
        assert!(send(address, complete).await.ends_with("hello"));

        // The clock jumps ahead while there is nothing else to do.
        tokio::time::pause();
        let start = Instant::now();
        assert!(
            !send(address, "GET / HTTP/1.1\r\nHost:")
                .await
                .contains("hello")
        );
        assert!(start.elapsed() < HEADER_TIME * 2);

        let start = Instant::now();
        let request =
            "POST /read HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 9\r\n\r\nabc";
        assert!(send(address, request).await.ends_with("refused"));
        assert!(start.elapsed() < HEADER_TIME * 2);
    }

    #[test]
    fn one_client_cannot_use_all_connections() {
        let addresses = Arc::new(Addresses::default());
        let (one, other) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        let mut entries: Vec<_> = (0..MAX_PER_ADDRESS)
            .map(|_| addresses.enter(one).unwrap())
            .collect();
        assert!(addresses.enter(one).is_none());
        assert!(addresses.enter(other).is_some());
        entries.pop();
        assert!(addresses.enter(one).is_some());
        entries.clear();
        assert!(addresses.0.lock().unwrap().is_empty());
    }
}
