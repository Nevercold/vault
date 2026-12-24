//! Sits between a client and a real server and changes the answers.

use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use serde_json::Value;
use tokio::runtime::Runtime;
use vault_client::{Http, Transport};
use vault_protocol::{Call, ErrorCode, Failure};

/// Gets the last part of the path, the request and the answer.
type Change = Box<dyn FnMut(&str, &mut Value, &mut dyn FnMut(&Value) -> Value) -> Value + Send>;

#[derive(Clone)]
struct Shared {
    server: Arc<Http>,
    change: Arc<Mutex<Option<Change>>>,
    token: Arc<Mutex<Option<String>>>,
}

pub struct HostileServer {
    pub url: String,
    shared: Shared,
    _runtime: Runtime,
}

impl Shared {
    fn answer(&self, path: &str, token: Option<&str>, body: &[u8]) -> (u16, Vec<u8>) {
        if let Some(token) = token {
            *self.token.lock().unwrap() = Some(token.to_owned());
        }
        let mut request: Value = serde_json::from_slice(body).unwrap_or_default();
        let mut status = 200;
        let mut forward = |request: &Value| {
            let body = serde_json::to_vec(request).unwrap();
            let body = (!request.is_null()).then_some(body);
            let (code, answer) = self.server.send(path, token, body.as_deref()).unwrap();
            status = code;
            serde_json::from_slice(&answer).unwrap_or_default()
        };
        let name = path.strip_prefix("/api/v1/").unwrap_or(path);
        // Not locked meanwhile, because some requests wait for changes.
        let answer = if name == "changes" {
            forward(&request)
        } else {
            match self.change.lock().unwrap().as_mut() {
                Some(change) => change(name, &mut request, &mut forward),
                None => forward(&request),
            }
        };
        (status, serde_json::to_vec(&answer).unwrap())
    }
}

async fn answer(
    State(shared): State<Shared>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Vec<u8>) {
    let header = headers.get("authorization").map(|h| h.to_str().unwrap());
    let token = header.and_then(|h| h.strip_prefix("Bearer "));
    let (path, token) = (uri.path().to_owned(), token.map(str::to_owned));
    let work = move || shared.answer(&path, token.as_deref(), &body);
    let (status, answer) = tokio::task::spawn_blocking(work).await.unwrap();
    (StatusCode::from_u16(status).unwrap(), answer)
}

impl HostileServer {
    pub fn start(server: &str) -> HostileServer {
        let runtime = Runtime::new().unwrap();
        let shared = Shared {
            server: Arc::new(Http::new(server).unwrap()),
            change: Arc::default(),
            token: Arc::default(),
        };
        let router = axum::Router::new()
            .fallback(answer)
            .layer(axum::extract::DefaultBodyLimit::disable())
            .with_state(shared.clone());
        let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"));
        let listener = listener.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        runtime.spawn(async move { axum::serve(listener, router).await });
        HostileServer {
            url,
            shared,
            _runtime: runtime,
        }
    }

    /// Changes the answers of the server.
    pub fn change_answers(&self, mut change: impl FnMut(&str, &mut Value) + Send + 'static) {
        self.handle(move |name, request, forward| {
            let mut answer = forward(request);
            change(name, &mut answer);
            answer
        });
    }

    /// Handles requests, which can be forwarded to the server.
    pub fn handle(
        &self,
        change: impl FnMut(&str, &mut Value, &mut dyn FnMut(&Value) -> Value) -> Value + Send + 'static,
    ) {
        *self.shared.change.lock().unwrap() = Some(Box::new(change));
    }

    /// Sends a request of its own with the token that was used last.
    pub fn call<C: Call>(&self, call: &C) -> Result<C::Response, ErrorCode> {
        let token = self.shared.token.lock().unwrap().clone();
        let body = serde_json::to_vec(call).unwrap();
        let server = &self.shared.server;
        let (status, answer) = server.send(C::PATH, token.as_deref(), Some(&body)).unwrap();
        if status == 200 {
            Ok(serde_json::from_slice(&answer).unwrap())
        } else {
            Err(serde_json::from_slice::<Failure>(&answer).unwrap().error)
        }
    }

    pub fn behave(&self) {
        *self.shared.change.lock().unwrap() = None;
    }
}
