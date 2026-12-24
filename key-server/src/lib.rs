//! Keeps the passwords and Secret Keys of accounts that belong to an
//! organization, and gives them to whoever logs in at its identity provider.
//! Whoever runs this can open these accounts.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::{Router, body::Bytes};
use rusqlite::{Connection, OptionalExtension, params};
use tokio::net::TcpListener;
use vault_crypto::{KeyServerAnswer, StorageKey, key_server_nonce, random};
use vault_protocol::{self as api, Call, ErrorCode};
use vault_sso::{Expected, Verifier};
use zeroize::Zeroizing;

/// Tokens are sent right after the login.
const MAX_AGE: u64 = 10 * 60;
/// Enough time to replace all keys of an account.
const TICKET_LIFETIME: Duration = Duration::from_secs(15 * 60);
const MAX_TICKETS: usize = 10_000;
const MAX_BODY: usize = 64 << 10;
const MAX_LOGINS: usize = 2;
const MAX_EMAIL: usize = 254;
const PURPOSE: &str = "vault/v1/key-server/account";
/// Encrypted with the storage key, to notice a wrong one.
const CHECK: &str = "check";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("request rejected: {0:?}")]
    Rejected(ErrorCode),
    #[error("database: {0}")]
    Database(#[from] rusqlite::Error),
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

impl From<vault_crypto::Error> for Error {
    fn from(error: vault_crypto::Error) -> Self {
        Error::Internal(error.to_string())
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, error) = match self {
            Error::Rejected(ErrorCode::Unauthorized) => {
                (StatusCode::UNAUTHORIZED, ErrorCode::Unauthorized)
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

/// The identity provider, and the app as it knows it. Both have to be the same
/// as in the settings of the organization.
#[derive(Debug, Clone)]
pub struct Config {
    pub issuer: String,
    pub client_id: String,
}

pub struct StoredAccount {
    pub subject: String,
    pub email: String,
    /// In seconds since 1970.
    pub updated_at: i64,
}

pub struct App {
    config: Config,
    key: StorageKey,
    verifier: Verifier,
    database: Mutex<Connection>,
    /// Who may store something, by ticket.
    tickets: Mutex<HashMap<api::Hash, (String, Instant)>>,
}

fn now() -> u64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH);
    elapsed.map_or(0, |d| d.as_secs())
}

/// Opens the database and checks that it belongs to the key.
pub fn open_database(path: &Path, key: &StorageKey) -> Result<Connection, Error> {
    let database = Connection::open(path)?;
    database.pragma_update(None, "journal_mode", "WAL")?;
    database.execute_batch(
        "CREATE TABLE IF NOT EXISTS accounts (
            subject TEXT PRIMARY KEY,
            email TEXT NOT NULL,
            data BLOB NOT NULL,
            updated_at INTEGER NOT NULL
        ) STRICT;
        CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, data BLOB NOT NULL) STRICT;",
    )?;
    let mut query = database.prepare("SELECT data FROM meta WHERE name = ?1")?;
    let check: Option<Vec<u8>> = query.query_row([CHECK], |row| row.get(0)).optional()?;
    drop(query);
    match check {
        Some(check) => {
            let wrong = |_| Error::Internal("the database belongs to another key".into());
            key.open(CHECK, "", &check).map_err(wrong)?;
        }
        None => {
            database.execute(
                "INSERT INTO meta (name, data) VALUES (?1, ?2)",
                params![CHECK, key.seal(CHECK, "", &[])?],
            )?;
        }
    }
    Ok(database)
}

pub fn accounts(database: &Connection) -> Result<Vec<StoredAccount>, Error> {
    let mut query =
        database.prepare("SELECT subject, email, updated_at FROM accounts ORDER BY email")?;
    let accounts = query.query_map([], |row| {
        Ok(StoredAccount {
            subject: row.get(0)?,
            email: row.get(1)?,
            updated_at: row.get(2)?,
        })
    })?;
    Ok(accounts.collect::<Result<_, _>>()?)
}

/// Returns whether there was such an account.
pub fn remove(database: &Connection, subject: &str) -> Result<bool, Error> {
    Ok(database.execute("DELETE FROM accounts WHERE subject = ?1", [subject])? > 0)
}

impl App {
    pub fn new(database: Connection, key: StorageKey, config: Config) -> Arc<App> {
        Arc::new(App {
            config,
            key,
            verifier: Verifier::default(),
            database: Mutex::new(database),
            tickets: Mutex::default(),
        })
    }

    /// Returns the keys of the person who has logged in.
    fn open(&self, request: api::OpenKeys) -> Result<api::SealedKeys, Error> {
        let expected = Expected {
            issuer: &self.config.issuer,
            client_id: &self.config.client_id,
            nonce: &key_server_nonce(&request.public_key.0),
            now: now(),
            max_age: MAX_AGE,
        };
        let claims = self.verifier.verify(&request.id_token, &expected);
        let subject = match claims {
            Ok(claims) => claims.subject,
            Err(vault_sso::Error::Network(error)) => return Err(Error::Internal(error)),
            Err(error) => {
                tracing::warn!("rejected a login: {error}");
                return Err(ErrorCode::Unauthorized.into());
            }
        };
        let account = self.find(&subject)?;
        let ticket = api::Hash::from(random::<32>()?);
        self.add_ticket(ticket, subject)?;
        let answer = serde_json::to_vec(&api::OpenedKeys { ticket, account });
        let answer = Zeroizing::new(answer.map_err(|e| Error::Internal(e.to_string()))?);
        let sealed = KeyServerAnswer::seal(&request.public_key.0, &answer)
            .map_err(|_| ErrorCode::Invalid)?;
        Ok(api::SealedKeys {
            encapsulated: sealed.encapsulated.into(),
            ciphertext: sealed.ciphertext.into(),
        })
    }

    fn find(&self, subject: &str) -> Result<Option<api::ManagedAccount>, Error> {
        let sealed: Option<Vec<u8>> = {
            let database = self.database.lock().unwrap_or_else(PoisonError::into_inner);
            let mut query = database.prepare("SELECT data FROM accounts WHERE subject = ?1")?;
            query.query_row([subject], |row| row.get(0)).optional()?
        };
        let Some(sealed) = sealed else {
            return Ok(None);
        };
        let account = self.key.open(PURPOSE, subject, &sealed)?;
        let account =
            serde_json::from_slice(&account).map_err(|e| Error::Internal(e.to_string()))?;
        Ok(Some(account))
    }

    fn add_ticket(&self, ticket: api::Hash, subject: String) -> Result<(), Error> {
        let mut tickets = self.tickets.lock().unwrap_or_else(PoisonError::into_inner);
        // One for each person, so that nobody can fill the table alone.
        tickets
            .retain(|_, (owner, created)| created.elapsed() < TICKET_LIFETIME && *owner != subject);
        if tickets.len() >= MAX_TICKETS {
            return Err(ErrorCode::TooManyRequests.into());
        }
        tickets.insert(ticket, (subject, Instant::now()));
        Ok(())
    }

    fn store(&self, request: api::StoreKeys) -> Result<api::Empty, Error> {
        let subject = {
            let tickets = self.tickets.lock().unwrap_or_else(PoisonError::into_inner);
            tickets
                .get(&request.ticket)
                .filter(|(_, created)| created.elapsed() < TICKET_LIFETIME)
                .map(|(subject, _)| subject.clone())
                .ok_or(ErrorCode::Unauthorized)?
        };
        // It is only shown to the operator, who must be able to rely on the list.
        let email = &request.account.email;
        if !(1..=MAX_LOGINS).contains(&request.account.logins.len())
            || email.len() > MAX_EMAIL
            || email.contains(char::is_control)
        {
            return Err(ErrorCode::Invalid.into());
        }
        let account = serde_json::to_vec(&request.account);
        let account = Zeroizing::new(account.map_err(|e| Error::Internal(e.to_string()))?);
        let sealed = self.key.seal(PURPOSE, &subject, &account)?;
        let database = self.database.lock().unwrap_or_else(PoisonError::into_inner);
        database.execute(
            "INSERT OR REPLACE INTO accounts (subject, email, data, updated_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![subject, request.account.email, sealed, now() as i64],
        )?;
        tracing::info!("stored the keys of {}", request.account.email);
        Ok(api::Empty {})
    }
}

async fn run<C>(
    app: Arc<App>,
    body: Bytes,
    f: fn(&App, C) -> Result<C::Response, Error>,
) -> Result<Json<C::Response>, Error>
where
    C: Call + Send + 'static,
    C::Response: Send + 'static,
{
    let request = serde_json::from_slice(&body).map_err(|_| ErrorCode::Malformed)?;
    tokio::task::spawn_blocking(move || f(&app, request))
        .await
        .map_err(|e| Error::Internal(e.to_string()))?
        .map(Json)
}

/// Runs until the process is asked to stop.
pub async fn serve(app: Arc<App>, listener: TcpListener) -> Result<(), Error> {
    let open = |State(app): State<Arc<App>>, body: Bytes| run(app, body, App::open);
    let store = |State(app): State<Arc<App>>, body: Bytes| run(app, body, App::store);
    let router = Router::new()
        .route(api::OpenKeys::PATH, post(open))
        .route(api::StoreKeys::PATH, post(store))
        .route("/healthz", get(|| async { "ok" }))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(app);
    axum::serve(listener, router)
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
