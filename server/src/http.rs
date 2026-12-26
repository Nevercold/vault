use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, header};
use axum::response::Json;
use axum::routing::{get, post};
use rusqlite::Transaction;
use tokio::net::TcpListener;
use vault_http::{client_address, discard_body, read_body};
use vault_protocol as api;
use vault_protocol::{Call, ErrorCode};
use vault_state::Id;

use crate::accounts::{self, Session};
use crate::limits::WaitingGuard;
use crate::storage::Payer;
use crate::{App, Error, emergency, logins, organizations, provisioning, push, storage, vaults};

/// How long a request for changes stays open.
const POLL: Duration = Duration::from_secs(25);
/// Collects changes that follow each other, so that not every single one makes
/// all open requests look for something new.
const SETTLE: Duration = Duration::from_millis(250);
/// Requests for changes that one user can keep open, about one per device.
const MAX_WAITING: usize = 50;
/// Large requests that one user can send at the same time.
const MAX_UPLOADS: usize = 8;

pub(crate) type Reply<T> = Result<Json<T>, Error>;
pub(crate) type Routes = Router<Arc<App>>;

pub async fn serve(app: Arc<App>, listener: TcpListener) -> Result<(), Error> {
    tokio::spawn(push::run(app.clone()));
    let behind_proxy = app.config.behind_proxy;
    Ok(vault_http::serve(listener, router(app), behind_proxy).await?)
}

fn router(app: Arc<App>) -> Router {
    let mut r = Router::new()
        .route("/api/info", get(info))
        .route("/healthz", get(health))
        .route(api::WaitForChanges::PATH, post(wait_for_changes))
        .route(api::ReceivePairing::PATH, post(receive_pairing))
        .route(api::LogInToOrganization::PATH, post(log_in));

    r = public::<api::RegisterStart>(r, |app, tx, c| app.register_start(tx, c).map(Ok));
    r = public::<api::RegisterFinish>(r, |app, tx, c| app.register_finish(tx, c).map(Ok));
    r = public::<api::LoginStart>(r, |app, tx, c| app.login_start(tx, c).map(Ok));
    r = public::<api::LoginFinish>(r, |app, tx, c| app.login_finish(tx, c).map(Ok));
    r = public::<api::ReconcileStart>(r, |app, tx, c| app.reconcile_start(tx, c).map(Ok));
    r = public::<api::ReconcileFinish>(r, |app, tx, c| app.reconcile_finish(tx, c));

    r = public::<api::SendPairing>(r, |app, _, c| {
        app.pairings.send(&c.pairing_id.0, c.step, c.message)?;
        Ok(Ok(api::Empty {}))
    });

    r = private::<api::OpenPairing>(r, |app, _, s, c| {
        app.pairings.open(s.user_id, c.pairing_id.0, c.message)?;
        Ok(api::Empty {})
    });
    r = private::<api::SetPush>(r, push::set);
    r = private::<api::Logout>(r, |_, tx, s, _| accounts::logout(tx, s));
    r = private::<api::GetAccount>(r, |_, tx, s, _| accounts::get(tx, s));
    r = private::<api::DeleteAccount>(r, |_, tx, s, _| accounts::delete(tx, s));
    r = private::<api::AppendStates>(r, |app, tx, s, c| {
        storage::limited(
            tx,
            app.config.storage_limit,
            &Payer::User(s.user_id),
            || accounts::append(tx, s, c),
        )
    });
    r = private::<api::CredentialsStart>(r, |app, _, s, c| accounts::credentials_start(app, s, c));
    r = private::<api::ReplaceCredentials>(r, |app, tx, s, c| {
        let limit = app.config.storage_limit;
        storage::limited_metadata(tx, limit, &Payer::User(s.user_id), || {
            accounts::replace_credentials(tx, limit, s, c)
        })
    });
    r = private::<api::ReplaceIdentity>(r, |app, tx, s, c| {
        let limit = app.config.storage_limit;
        storage::limited_metadata(tx, limit, &Payer::User(s.user_id), || {
            accounts::replace_identity(tx, limit, s, c)
        })
    });
    r = private::<api::FindUser>(r, |_, tx, _, c| accounts::find(tx, c));
    r = private::<api::ListVaults>(r, |_, tx, s, _| vaults::list(tx, &s.user_id));
    r = private::<api::CreateVault>(r, |app, tx, s, c| {
        vaults::create(tx, app.config.storage_limit, &s.user_id, c)
    });
    r = private::<api::Pull>(r, |_, tx, s, c| vaults::pull(tx, &s.user_id, c));
    r = private::<api::PushVault>(r, |app, tx, s, c| {
        vaults::push(tx, app.config.storage_limit, &s.user_id, c)
    });
    r = private::<api::DeleteVault>(r, |_, tx, s, c| vaults::delete(tx, &s.user_id, c));
    r = private::<api::FetchBlobs>(r, |_, tx, s, c| vaults::blobs(tx, &s.user_id, c));

    r = private::<api::FindMissingBlobs>(r, |_, tx, s, c| vaults::missing(tx, &s.user_id, c));
    r = private::<api::UploadBlobs>(r, |app, tx, s, c| {
        vaults::upload(tx, app.config.storage_limit, &s.user_id, c)
    });
    r = private::<api::ListMembers>(r, |_, tx, s, c| vaults::members(tx, &s.user_id, c));

    r = private::<api::ListEmergency>(r, |_, tx, s, _| emergency::list(tx, &s.user_id));
    r = private::<api::PutEmergency>(r, |_, tx, s, c| emergency::put(tx, s, c));
    r = private::<api::DeleteEmergency>(r, |_, tx, s, c| emergency::delete(tx, s, c));
    r = private::<api::RequestEmergency>(r, |_, tx, s, c| emergency::request(tx, s, c));
    r = private::<api::RefuseEmergency>(r, |_, tx, s, c| emergency::refuse(tx, s, c));

    r = private::<api::ListOrganizations>(r, |_, tx, s, _| organizations::list(tx, &s.user_id));
    r = private::<api::GetOrganization>(r, |_, tx, s, c| organizations::get(tx, &s.user_id, c));
    r = public::<api::PreviewOrganization>(r, |_, tx, c| Ok(Ok(organizations::preview(tx, c)?)));
    r = private::<api::CreateOrganization>(r, |app, tx, s, c| {
        let payer = Payer::Organization(c.org_id.0);
        storage::limited(tx, app.config.storage_limit, &payer, || {
            organizations::create(tx, &app.config, &s.user_id, c)
        })
    });
    r = private::<api::UpdateOrganization>(r, |app, tx, s, c| {
        let payer = Payer::Organization(c.org_id.0);
        storage::limited(tx, app.config.storage_limit, &payer, || {
            organizations::update(tx, &app.config, &s.user_id, c)
        })
    });
    r = private::<api::DeleteOrganization>(r, |_, tx, s, c| organizations::delete(tx, s, c));
    r = private::<api::ApproveRoot>(r, |_, tx, s, c| organizations::approve(tx, &s.user_id, c));
    r = private::<api::ListOrgVaults>(r, |_, tx, s, c| organizations::recovery(tx, &s.user_id, c));
    r = private::<api::CreateInvitation>(r, |_, tx, s, c| organizations::invite(tx, &s.user_id, c));
    r = private::<api::DeleteInvitation>(r, |_, tx, s, c| {
        organizations::delete_invitation(tx, &s.user_id, c)
    });
    r = private::<api::JoinOrganization>(r, |_, tx, s, c| organizations::join(tx, &s.user_id, c));

    r = private::<api::SetProvisioning>(r, |_, tx, s, c| provisioning::set(tx, s, c));

    r.merge(provisioning::routes()).with_state(app)
}

type Public<C> =
    fn(&App, &Transaction, C) -> Result<Result<<C as Call>::Response, ErrorCode>, Error>;
type Private<C> = fn(&App, &Transaction, &Session, C) -> Result<<C as Call>::Response, Error>;

/// Adds a call that needs no session. An inner error is returned to the
/// client, but the transaction is committed.
fn public<C>(router: Routes, f: Public<C>) -> Routes
where
    C: Call + Send + 'static,
    C::Response: Send + 'static,
{
    let handler = move |State(app): State<Arc<App>>,
                        ConnectInfo(peer): ConnectInfo<SocketAddr>,
                        headers: HeaderMap,
                        body: Body| async move {
        let body = receive_public::<C>(&app, peer, &headers, body).await?;
        blocking(app, move |app| {
            let call = api::parse_request(&body)?;
            Ok(app.transaction(|tx| f(app, tx, call))??)
        })
        .await
    };
    router.route(C::PATH, post(handler))
}

async fn receive_public<C: Call>(
    app: &App,
    peer: SocketAddr,
    headers: &HeaderMap,
    body: Body,
) -> Result<Bytes, Error> {
    let address = client_address(peer.ip(), headers, app.config.behind_proxy);
    if !app.attempts_by_address.allow(address) {
        discard_body(body, C::MAX_REQUEST).await;
        return Err(ErrorCode::TooManyRequests.into());
    }
    let body = read_body(body, C::MAX_REQUEST).await;
    Ok(body.ok_or(ErrorCode::Malformed)?)
}

/// A request of someone who has a session.
struct Received {
    token: [u8; 32],
    user_id: Id,
    body: Bytes,
    _upload: Option<WaitingGuard>,
}

async fn receive<C: Call>(
    app: &Arc<App>,
    headers: &HeaderMap,
    body: Body,
) -> Result<Received, Error> {
    let find = async {
        let token = token(headers)?;
        let Json(user_id) = blocking(app.clone(), move |app| {
            app.transaction(|tx| Ok(Session::find(tx, &token)?.user_id))
        })
        .await?;
        let is_large = C::MAX_REQUEST > api::MAX_MEDIUM_REQUEST;
        let upload = is_large.then(|| app.uploads.enter(user_id, MAX_UPLOADS));
        let upload = upload.map(|u| u.ok_or(ErrorCode::TooManyRequests));
        Ok((token, user_id, upload.transpose()?))
    };
    match find.await {
        Ok((token, user_id, _upload)) => {
            let body = read_body(body, C::MAX_REQUEST).await;
            Ok(Received {
                token,
                user_id,
                body: body.ok_or(ErrorCode::Malformed)?,
                _upload,
            })
        }
        Err(error) => {
            discard_body(body, C::MAX_REQUEST).await;
            Err(error)
        }
    }
}

/// Adds a call that needs a session.
fn private<C>(router: Routes, f: Private<C>) -> Routes
where
    C: Call + Send + 'static,
    C::Response: Send + 'static,
{
    let handler = move |State(app): State<Arc<App>>, headers: HeaderMap, body: Body| async move {
        let received = receive::<C>(&app, &headers, body).await?;
        blocking(app, move |app| {
            // Large bodies take a while, so nobody else waits for this one.
            let call = api::parse_request(&received.body)?;
            let token = received.token;
            app.transaction(|tx| f(app, tx, &Session::find(tx, &token)?, call))
        })
        .await
    };
    router.route(C::PATH, post(handler))
}

pub(crate) async fn blocking<T: Send + 'static>(
    app: Arc<App>,
    f: impl FnOnce(&App) -> Result<T, Error> + Send + 'static,
) -> Reply<T> {
    tokio::task::spawn_blocking(move || f(&app))
        .await
        .map_err(|e| Error::Internal(e.to_string()))?
        .map(Json)
}

fn token(headers: &HeaderMap) -> Result<[u8; 32], Error> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .and_then(|token| token.parse::<api::Hash>().ok())
        .map(|token| token.0)
        .ok_or(ErrorCode::Unauthorized.into())
}

async fn info(State(app): State<Arc<App>>) -> Json<api::Info> {
    let mut capabilities = vec!["sharing", "pairing", "emergency", "organizations"];
    capabilities.push(api::ACCOUNT_DELETION);
    if !app.config.sso_issuers.is_empty() {
        capabilities.push("sso");
    }
    Json(api::Info {
        version: env!("CARGO_PKG_VERSION").into(),
        api: vec![1],
        capabilities: capabilities.into_iter().map(String::from).collect(),
        registration: app.config.registration,
        push_relay: app.config.push_relay.clone(),
    })
}

async fn health(State(app): State<Arc<App>>) -> Reply<api::Empty> {
    blocking(app, |app| {
        app.transaction(|tx| crate::db::meta(tx, "server_id"))?;
        Ok(api::Empty {})
    })
    .await
}

/// Asks the identity provider, which must not happen during a transaction.
async fn log_in(State(app): State<Arc<App>>, headers: HeaderMap, body: Body) -> Reply<api::Empty> {
    let received = receive::<api::LogInToOrganization>(&app, &headers, body).await?;
    let (token, body) = (received.token, received.body);
    blocking(app, move |app| {
        let call = api::parse_request::<api::LogInToOrganization>(&body)?;
        logins::log_in(app, |tx| Ok(Session::find(tx, &token)?.user_id), call)
    })
    .await
}

/// Needs no session, because the new device has none.
async fn receive_pairing(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Reply<api::PairingMessage> {
    let body = receive_public::<api::ReceivePairing>(&app, peer, &headers, body).await?;
    let call = api::parse_request::<api::ReceivePairing>(&body)?;
    let mut changes = app.pairings.subscribe();
    let deadline = tokio::time::Instant::now() + POLL;
    loop {
        changes.borrow_and_update();
        let message = app.pairings.message(&call.pairing_id.0, call.step)?;
        if message.is_some()
            || tokio::time::timeout_at(deadline, changes.changed())
                .await
                .is_err()
        {
            return Ok(Json(api::PairingMessage { message }));
        }
    }
}

async fn wait_for_changes(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    body: Body,
) -> Reply<api::Changed> {
    let received = receive::<api::WaitForChanges>(&app, &headers, body).await?;
    let (token, user_id, body) = (received.token, received.user_id, received.body);
    let _waiting = app
        .waiting
        .enter(user_id, MAX_WAITING)
        .ok_or(ErrorCode::TooManyRequests)?;
    let mut known = api::parse_request::<api::WaitForChanges>(&body)?;
    known.vaults.sort_by_key(|head| head.vault_id);
    if let Some(organizations) = &mut known.organizations {
        organizations.sort_by_key(|head| head.org_id);
    }
    let known = Arc::new(known);
    let mut changes = app.subscribe();
    let deadline = tokio::time::Instant::now() + POLL;
    loop {
        changes.borrow_and_update();
        let known = known.clone();
        let Json(changed) = blocking(app.clone(), move |app| {
            app.transaction(|tx| {
                let session = Session::find(tx, &token)?;
                let organizations = if known.organizations.is_some() {
                    organizations::list(tx, &session.user_id)?.organizations
                } else {
                    Vec::new()
                };
                Ok(vaults::list(tx, &session.user_id)?.vaults != known.vaults
                    || accounts::latest_state_number(tx, &session.user_id)? != known.state_number
                    || known.emergency.is_some()
                        && emergency::list(tx, &session.user_id)?.version != known.emergency
                    || known
                        .organizations
                        .as_ref()
                        .is_some_and(|o| *o != organizations))
            })
        })
        .await?;
        if changed {
            return Ok(Json(api::Changed { changed }));
        }
        if tokio::time::timeout_at(deadline, changes.changed())
            .await
            .is_err()
        {
            return Ok(Json(api::Changed { changed: false }));
        }
        tokio::time::sleep(SETTLE).await;
    }
}
