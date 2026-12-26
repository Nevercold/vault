//! Lists of people from an identity provider, sent with SCIM 2.0.
//!
//! Only users are supported, and only what decides about their access. Being on
//! the list makes nobody a member, because that needs the signature of an
//! admin. Deactivated members lose access until an admin removes them.

use std::sync::Arc;

use axum::extract::{FromRequest, Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use rusqlite::{OptionalExtension, Row, Transaction, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use vault_http::read_body;
use vault_protocol as api;
use vault_protocol::ErrorCode;
use vault_state::{Hash, Id, OrgRole};

use crate::accounts::Session;
use crate::app::random;
use crate::http::Routes;
use crate::{App, Error, organizations};

const PATH: &str = "/scim/v2/Users";
const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const MAX_TEXT: usize = 500;
const MAX_PEOPLE: i64 = 50_000;
const PAGE: i64 = 200;

pub(crate) fn is_enabled(tx: &Transaction, org_id: &Hash) -> Result<bool, Error> {
    Ok(tx.query_row(
        "SELECT provisioning_token IS NOT NULL FROM orgs WHERE id = ?1",
        [org_id],
        |row| row.get(0),
    )?)
}

/// Active people who have not logged in as a member.
pub(crate) fn expected(tx: &Transaction, org_id: &Hash) -> Result<Vec<String>, Error> {
    let mut query = tx.prepare(
        "SELECT user_name FROM org_people p WHERE org_id = ?1 AND active AND NOT EXISTS (
            SELECT 1 FROM org_logins l WHERE l.org_id = p.org_id
                AND (p.user_name IN (l.email, l.user_name) OR p.external_id = l.subject)
         ) ORDER BY user_name",
    )?;
    let rows = query.query_map([org_id], |row| row.get(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

pub(crate) fn set(
    tx: &Transaction,
    session: &Session,
    request: api::SetProvisioning,
) -> Result<api::Provisioning, Error> {
    let org_id = request.org_id.0;
    organizations::require(tx, &org_id, &session.user_id, OrgRole::Owner)?;
    let token = request.enabled.then(random::<32>).transpose()?;
    let token = token.map(api::Hash::from);
    let hash: Option<Hash> = token.map(|token| Sha256::digest(token.to_string()).into());
    tx.execute(
        "UPDATE orgs SET provisioning_token = ?2 WHERE id = ?1",
        params![org_id, hash],
    )?;
    if !request.enabled {
        tx.execute("DELETE FROM org_people WHERE org_id = ?1", [org_id])?;
    }
    Ok(api::Provisioning { token })
}

pub(crate) fn routes() -> Routes {
    Routes::new()
        .route("/scim/v2/ServiceProviderConfig", get(config))
        .route(PATH, get(list).post(create))
        .route(
            &format!("{PATH}/{{id}}"),
            get(read).put(replace).patch(patch).delete(delete),
        )
}

struct Person {
    id: Id,
    user_name: String,
    external_id: Option<String>,
    active: bool,
}

impl Person {
    fn from_row(row: &Row) -> rusqlite::Result<Person> {
        Ok(Person {
            id: row.get(0)?,
            user_name: row.get(1)?,
            external_id: row.get(2)?,
            active: row.get(3)?,
        })
    }

    fn find(tx: &Transaction, org_id: &Hash, id: &str) -> Result<Person, Failure> {
        let id: api::Id = id.parse().map_err(|_| Failure::NotFound)?;
        let person = tx
            .query_row(
                "SELECT id, user_name, external_id, active FROM org_people
                 WHERE org_id = ?1 AND id = ?2",
                params![org_id, id.0],
                Person::from_row,
            )
            .optional()?;
        person.ok_or(Failure::NotFound)
    }

    /// Takes over what is in a user resource, or in the value of a change.
    fn apply(&mut self, resource: &Value) -> Result<(), Failure> {
        for (name, value) in resource.as_object().ok_or(Failure::Invalid)? {
            self.set(name, value)?;
        }
        Ok(())
    }

    /// Names of attributes don't depend on case. Unknown ones are ignored.
    fn set(&mut self, name: &str, value: &Value) -> Result<(), Failure> {
        let text = || match value.as_str() {
            Some(text) if text.len() <= MAX_TEXT => Ok(text.trim()),
            _ => Err(Failure::Invalid),
        };
        match name.to_ascii_lowercase().as_str() {
            "username" => self.user_name = text()?.to_lowercase(),
            "externalid" if value.is_null() => self.external_id = None,
            "externalid" => self.external_id = Some(text()?.to_owned()),
            // Some providers send it as text.
            "active" => {
                self.active = match value {
                    Value::Bool(active) => *active,
                    Value::String(text) => match text.to_ascii_lowercase().as_str() {
                        "true" => true,
                        "false" => false,
                        _ => return Err(Failure::Invalid),
                    },
                    _ => return Err(Failure::Invalid),
                };
            }
            _ => {}
        }
        Ok(())
    }

    fn save(&self, tx: &Transaction, org_id: &Hash) -> Result<(), Failure> {
        if self.user_name.is_empty() {
            return Err(Failure::Invalid);
        }
        let taken: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM org_people
                WHERE org_id = ?1 AND user_name = ?2 AND id != ?3)",
            params![org_id, self.user_name, self.id],
            |row| row.get(0),
        )?;
        if taken {
            return Err(Failure::Taken);
        }
        tx.execute(
            "INSERT INTO org_people (id, org_id, user_name, external_id, active)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (id) DO UPDATE SET user_name = excluded.user_name,
                external_id = excluded.external_id, active = excluded.active",
            params![
                self.id,
                org_id,
                self.user_name,
                self.external_id,
                self.active
            ],
        )?;
        Ok(())
    }

    fn to_json(&self) -> Value {
        let id = api::Id::from(self.id).to_string();
        let mut resource = json!({
            "schemas": [USER_SCHEMA],
            "userName": self.user_name,
            "active": self.active,
            "meta": {"resourceType": "User", "location": format!("{PATH}/{id}")},
            "id": id,
        });
        if let (Some(external_id), Some(fields)) = (&self.external_id, resource.as_object_mut()) {
            fields.insert("externalId".into(), json!(external_id));
        }
        resource
    }
}

enum Failure {
    Unauthorized,
    NotFound,
    Invalid,
    Taken,
    Full,
    Server(Error),
}

impl From<rusqlite::Error> for Failure {
    fn from(error: rusqlite::Error) -> Self {
        Failure::Server(error.into())
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Failure::Server(error)
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let (status, kind) = match self {
            Failure::Unauthorized => (StatusCode::UNAUTHORIZED, None),
            Failure::NotFound => (StatusCode::NOT_FOUND, None),
            Failure::Invalid => (StatusCode::BAD_REQUEST, Some("invalidValue")),
            Failure::Taken => (StatusCode::CONFLICT, Some("uniqueness")),
            Failure::Full => (StatusCode::PAYLOAD_TOO_LARGE, None),
            Failure::Server(error) => {
                tracing::error!("{error}");
                (StatusCode::INTERNAL_SERVER_ERROR, None)
            }
        };
        let mut body = json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
            "status": status.as_str(),
        });
        if let (Some(kind), Some(fields)) = (kind, body.as_object_mut()) {
            fields.insert("scimType".into(), json!(kind));
        }
        reply(status, &body)
    }
}

fn reply(status: StatusCode, body: &Value) -> Response {
    let kind = [(header::CONTENT_TYPE, "application/scim+json")];
    (status, kind, body.to_string()).into_response()
}

/// Runs `f` for the organization that the token belongs to.
async fn run(
    app: Arc<App>,
    headers: HeaderMap,
    f: impl FnOnce(&Transaction, &Hash) -> Result<Response, Failure> + Send + 'static,
) -> Response {
    let work = move || {
        let token = headers.get(header::AUTHORIZATION);
        let token = token
            .and_then(|value| value.to_str().ok()?.strip_prefix("Bearer "))
            .ok_or(Failure::Unauthorized)?;
        let hash: Hash = Sha256::digest(token.trim()).into();
        let mut failure = None;
        let result = app.transaction(|tx| {
            let org_id: Option<Hash> = tx
                .query_row(
                    "SELECT id FROM orgs WHERE provisioning_token = ?1",
                    [hash],
                    |row| row.get(0),
                )
                .optional()?;
            let result = org_id
                .ok_or(Failure::Unauthorized)
                .and_then(|org_id| f(tx, &org_id));
            // An error of the server type rolls the transaction back.
            result.map_err(|e| {
                failure = Some(e);
                ErrorCode::Invalid.into()
            })
        });
        result.map_err(|error| failure.unwrap_or(Failure::Server(error)))
    };
    match tokio::task::spawn_blocking(work).await {
        Ok(Ok(response)) => response,
        Ok(Err(failure)) => failure.into_response(),
        Err(error) => Failure::Server(Error::Internal(error.to_string())).into_response(),
    }
}

/// The body of a request. It is read before the token is checked, so it has to
/// be small.
struct Resource(Value);

impl<S: Sync> FromRequest<S> for Resource {
    type Rejection = Response;

    async fn from_request(request: Request, _: &S) -> Result<Self, Response> {
        let body = read_body(request.into_body(), api::MAX_SMALL_REQUEST).await;
        body.and_then(|body| serde_json::from_slice(&body).ok())
            .map(Resource)
            .ok_or_else(|| Failure::Invalid.into_response())
    }
}

async fn config() -> Response {
    let no = json!({"supported": false});
    let body = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": {"supported": true},
        "bulk": {"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": true, "maxResults": PAGE},
        "changePassword": no, "sort": no, "etag": no,
        "authenticationSchemes": [{
            "type": "oauthbearertoken",
            "name": "Bearer token",
            "description": "The token from the settings of the organization",
        }],
    });
    reply(StatusCode::OK, &body)
}

/// The only filters that providers need: `userName eq "…"` and
/// `externalId eq "…"`.
fn parse_filter(filter: &str) -> Option<(&'static str, String)> {
    let mut parts = filter.trim().splitn(3, ' ');
    let column = match parts.next()?.to_ascii_lowercase().as_str() {
        "username" => "user_name",
        "externalid" => "external_id",
        _ => return None,
    };
    if !parts.next()?.eq_ignore_ascii_case("eq") {
        return None;
    }
    let value: String = serde_json::from_str(parts.next()?.trim()).ok()?;
    let value = value.trim();
    let is_name = column == "user_name";
    Some((
        column,
        if is_name {
            value.to_lowercase()
        } else {
            value.to_owned()
        },
    ))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListQuery {
    filter: Option<String>,
    start_index: Option<i64>,
    count: Option<i64>,
}

async fn list(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Response {
    run(app, headers, move |tx, org_id| {
        let filter = query.filter.as_deref();
        let filter = filter.map(|f| parse_filter(f).ok_or(Failure::Invalid));
        // The name of the column comes from the list above.
        let (condition, value) = match filter.transpose()? {
            Some((column, value)) => (format!("{column} = ?2"), value),
            None => ("?2 = ''".to_owned(), String::new()),
        };
        let start = query.start_index.unwrap_or(1).max(1);
        let count = query.count.unwrap_or(PAGE).clamp(0, PAGE);
        let total: i64 = tx.query_row(
            &format!("SELECT count(*) FROM org_people WHERE org_id = ?1 AND {condition}"),
            params![org_id, value],
            |row| row.get(0),
        )?;
        let mut people = tx.prepare(&format!(
            "SELECT id, user_name, external_id, active FROM org_people
             WHERE org_id = ?1 AND {condition} ORDER BY user_name LIMIT ?3 OFFSET ?4"
        ))?;
        let people: Vec<Value> = people
            .query_map(params![org_id, value, count, start - 1], |row| {
                Ok(Person::from_row(row)?.to_json())
            })?
            .collect::<Result<_, _>>()?;
        let body = json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
            "totalResults": total,
            "startIndex": start,
            "itemsPerPage": people.len(),
            "Resources": people,
        });
        Ok(reply(StatusCode::OK, &body))
    })
    .await
}

async fn create(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Resource(body): Resource,
) -> Response {
    run(app, headers, move |tx, org_id| {
        let count: i64 = tx.query_row(
            "SELECT count(*) FROM org_people WHERE org_id = ?1",
            [org_id],
            |row| row.get(0),
        )?;
        if count >= MAX_PEOPLE {
            return Err(Failure::Full);
        }
        let mut person = Person {
            id: random()?,
            user_name: String::new(),
            external_id: None,
            active: true,
        };
        person.apply(&body)?;
        // Someone who was deleted has come back.
        let deleted: Option<Id> = tx
            .query_row(
                "SELECT id FROM org_people WHERE org_id = ?1 AND user_name = ?2 AND NOT active",
                params![org_id, person.user_name],
                |row| row.get(0),
            )
            .optional()?;
        person.id = deleted.unwrap_or(person.id);
        person.save(tx, org_id)?;
        Ok(reply(StatusCode::CREATED, &person.to_json()))
    })
    .await
}

async fn read(State(app): State<Arc<App>>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    run(app, headers, move |tx, org_id| {
        let person = Person::find(tx, org_id, &id)?;
        Ok(reply(StatusCode::OK, &person.to_json()))
    })
    .await
}

async fn replace(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Resource(body): Resource,
) -> Response {
    run(app, headers, move |tx, org_id| {
        let mut person = Person::find(tx, org_id, &id)?;
        person.external_id = None;
        person.apply(&body)?;
        person.save(tx, org_id)?;
        Ok(reply(StatusCode::OK, &person.to_json()))
    })
    .await
}

async fn patch(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Resource(body): Resource,
) -> Response {
    run(app, headers, move |tx, org_id| {
        let mut person = Person::find(tx, org_id, &id)?;
        let operations = body.get("Operations").and_then(Value::as_array);
        for operation in operations.ok_or(Failure::Invalid)? {
            let kind = operation.get("op").and_then(Value::as_str);
            let kind = kind.ok_or(Failure::Invalid)?.to_ascii_lowercase();
            let path = operation.get("path").and_then(Value::as_str);
            let value = operation.get("value").unwrap_or(&Value::Null);
            match (kind.as_str(), path) {
                ("add" | "replace", Some(path)) => person.set(path, value)?,
                ("add" | "replace", None) => person.apply(value)?,
                ("remove", Some(path)) if path.eq_ignore_ascii_case("externalId") => {
                    person.external_id = None;
                }
                ("remove", Some(path))
                    if !["active", "username"].contains(&path.to_ascii_lowercase().as_str()) => {}
                _ => return Err(Failure::Invalid),
            }
        }
        person.save(tx, org_id)?;
        Ok(reply(StatusCode::OK, &person.to_json()))
    })
    .await
}

/// Keeps the person as deactivated. If the entry were gone, a member with a
/// valid login would have access again.
async fn delete(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    run(app, headers, move |tx, org_id| {
        let mut person = Person::find(tx, org_id, &id)?;
        person.active = false;
        person.save(tx, org_id)?;
        Ok(StatusCode::NO_CONTENT.into_response())
    })
    .await
}
