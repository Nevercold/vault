//! Organizations. Their states are signed by members, and clients verify them
//! again. The server makes sure that everyone sees the same ones.

use std::collections::HashMap;

use rusqlite::{OptionalExtension, Transaction, params};
use sha2::{Digest, Sha256};
use vault_protocol as api;
use vault_protocol::ErrorCode;
use vault_state::{Hash, Id, Kind, OrgGenesis, OrgRole, OrgState, Organization, Signed};

use crate::accounts::{Session, decode_all, fingerprint, read_user};
use crate::app::{ensure, now};
use crate::{Config, Error, logins, provisioning, push, vaults};

const INVITATION_LIFETIME: i64 = 7 * 24 * 60 * 60;
/// Open invitations of one admin.
const MAX_INVITATIONS: i64 = 200;
const MAX_TOKEN: usize = 32 << 10;
/// Open invitations are valid until they are deleted.
const FOREVER: i64 = 253_402_300_799;
/// Requests that are waiting for a confirmation service.
const MAX_REQUESTS: i64 = 1000;
pub(crate) const REQUEST_LIFETIME: i64 = 8 * 24 * 60 * 60;

/// Loads what was verified when it was stored.
pub(crate) fn load(tx: &Transaction, org_id: &Hash) -> Result<Organization, Error> {
    let genesis: Option<Vec<u8>> = tx
        .query_row("SELECT genesis FROM orgs WHERE id = ?1", [org_id], |row| {
            row.get(0)
        })
        .optional()?;
    let genesis = Signed::decode(&genesis.ok_or(ErrorCode::NotFound)?)?;
    let states = states(tx, org_id, 0)?
        .iter()
        .map(|state| {
            let signed = Signed::decode(&state.0)?;
            Ok(OrgState::decode(signed.verify(Kind::OrgState)?.0)?)
        })
        .collect::<Result<_, Error>>()?;
    Ok(Organization::from_trusted(
        OrgGenesis::verify(&genesis, org_id)?,
        states,
    )?)
}

fn states(tx: &Transaction, org_id: &Hash, known: u64) -> Result<Vec<api::Bytes>, Error> {
    let mut query = tx
        .prepare("SELECT data FROM org_states WHERE org_id = ?1 AND number > ?2 ORDER BY number")?;
    let rows = query.query_map(params![org_id, known as i64], |row| {
        row.get(0).map(api::Bytes)
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

pub(crate) fn role(tx: &Transaction, org_id: &Hash, user_id: &Id) -> Result<OrgRole, Error> {
    let role: Option<i64> = tx
        .query_row(
            "SELECT role FROM org_access
             WHERE org_id = ?1 AND user_id = ?2 AND NOT deactivated",
            params![org_id, user_id],
            |row| row.get(0),
        )
        .optional()?;
    // Do not reveal whether the organization exists.
    let role = role.ok_or(ErrorCode::NotFound)?;
    Ok(OrgRole::from_uint(role as u64)?)
}

pub(crate) fn require(
    tx: &Transaction,
    org_id: &Hash,
    user_id: &Id,
    minimum: OrgRole,
) -> Result<(), Error> {
    ensure(role(tx, org_id, user_id)? >= minimum, ErrorCode::Forbidden)?;
    ensure(
        !logins::is_required(tx, org_id, user_id)?,
        ErrorCode::LoginRequired,
    )
}

/// Stores the states after `known` and the members of the newest one.
fn store(
    tx: &Transaction,
    organization: &Organization,
    known: u64,
    states: &[api::Bytes],
    approvals: &[api::Bytes],
) -> Result<(), Error> {
    let current = organization.current();
    for state in states {
        let signed = Signed::decode(&state.0)?;
        let number = OrgState::decode(signed.verify(Kind::OrgState)?.0)?.number;
        if number > known {
            tx.execute(
                "INSERT INTO org_states (org_id, number, data) VALUES (?1, ?2, ?3)",
                params![current.org_id, number as i64, state.0],
            )?;
        }
    }
    if current.number > known {
        tx.execute(
            "DELETE FROM org_members WHERE org_id = ?1",
            [current.org_id],
        )?;
        for member in &current.members {
            tx.execute(
                "INSERT INTO org_members (org_id, user_id, role) VALUES (?1, ?2, ?3)",
                params![current.org_id, member.user_id, member.role as i64],
            )?;
        }
        tx.execute(
            "UPDATE orgs SET sso_issuer = ?2 WHERE id = ?1",
            params![current.org_id, current.sso.as_ref().map(|sso| &sso.issuer)],
        )?;
        tx.execute(
            "DELETE FROM org_logins WHERE org_id = ?1 AND user_id NOT IN
                (SELECT user_id FROM org_members WHERE org_id = ?1)",
            [current.org_id],
        )?;
        // It was made for a state that is not the newest one anymore.
        tx.execute(
            "DELETE FROM org_proposals WHERE org_id = ?1",
            [current.org_id],
        )?;
        tx.execute(
            "DELETE FROM org_invites WHERE org_id = ?1 AND created_by NOT IN
                (SELECT user_id FROM org_members WHERE org_id = ?1 AND role >= ?2)",
            params![current.org_id, OrgRole::Admin as i64],
        )?;
        tx.execute(
            "DELETE FROM org_requests WHERE user_id IN
                (SELECT user_id FROM org_members WHERE org_id = ?1)
                AND invitation_id IN (SELECT id FROM org_invites WHERE org_id = ?1)",
            [current.org_id],
        )?;
    }
    store_approvals(tx, organization, approvals)
}

/// Stores the approvals by owners, and drops those for states that never became
/// part of the organization. Everyone gets them, so others have no place there.
fn store_approvals(
    tx: &Transaction,
    organization: &Organization,
    approvals: &[api::Bytes],
) -> Result<(), Error> {
    let org_id = organization.current().org_id;
    let proposal: Option<Vec<u8>> = tx
        .query_row(
            "SELECT data FROM org_proposals WHERE org_id = ?1",
            [org_id],
            |row| row.get(0),
        )
        .optional()?;
    let proposal = proposal
        .map(|data| {
            let signed = Signed::decode(&data)?;
            Ok::<_, Error>(OrgState::decode(signed.verify(Kind::OrgState)?.0)?)
        })
        .transpose()?;
    // The owners in the state before each one can approve it.
    let approvers: HashMap<Hash, &OrgState> = organization
        .states()
        .zip(organization.states().skip(1).chain(&proposal))
        .map(|(previous, state)| (state.hash(), previous))
        .collect();
    for approval in approvals {
        let (state, signer) = vault_state::verify_approval(&Signed::decode(&approval.0)?)?;
        let previous = approvers.get(&state);
        if previous.and_then(|p| p.role_of(&signer)) != Some(OrgRole::Owner) {
            continue;
        }
        tx.execute(
            "INSERT OR REPLACE INTO org_approvals (org_id, state, signer, data)
             VALUES (?1, ?2, ?3, ?4)",
            params![org_id, state, signer, approval.0],
        )?;
    }
    let mut query = tx.prepare("SELECT DISTINCT state FROM org_approvals WHERE org_id = ?1")?;
    let stored: Vec<Hash> = query
        .query_map([org_id], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    for state in stored
        .iter()
        .filter(|state| !approvers.contains_key(*state))
    {
        tx.execute(
            "DELETE FROM org_approvals WHERE org_id = ?1 AND state = ?2",
            params![org_id, state],
        )?;
    }
    Ok(())
}

pub(crate) fn create(
    tx: &Transaction,
    config: &Config,
    user_id: &Id,
    request: api::CreateOrganization,
) -> Result<api::Empty, Error> {
    let org_id = request.org_id.0;
    let exists: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM orgs WHERE id = ?1)",
        [org_id],
        |row| row.get(0),
    )?;
    ensure(!exists, ErrorCode::Taken)?;
    // After a restore, an owner sends all states again. Whether the root keys
    // in them were approved is up to the clients.
    let states = decode_all(&request.states)?;
    let newest = states.last().ok_or(ErrorCode::Invalid)?;
    let newest = OrgState::decode(newest.verify(Kind::OrgState)?.0)?.hash();
    let organization = Organization::open(
        &org_id,
        &Signed::decode(&request.genesis.0)?,
        &states,
        &decode_all(&request.approvals)?,
        Some(&newest),
    )?;
    logins::check_issuer(&config.sso_issuers, organization.current().sso.as_ref())?;
    let member = organization.current().member(user_id);
    ensure(
        member.is_some_and(|m| m.role == OrgRole::Owner),
        ErrorCode::Forbidden,
    )?;
    tx.execute(
        "INSERT INTO orgs (id, genesis) VALUES (?1, ?2)",
        params![org_id, request.genesis.0],
    )?;
    store(tx, &organization, 0, &request.states, &request.approvals)?;
    for vault in request.vaults {
        vaults::create(tx, config.storage_limit, user_id, vault)?;
    }
    Ok(api::Empty {})
}

/// Any member may bring the server up to date. Whether the change is allowed
/// depends on who signed it.
pub(crate) fn update(
    tx: &Transaction,
    config: &Config,
    user_id: &Id,
    request: api::UpdateOrganization,
) -> Result<api::Empty, Error> {
    let org_id = request.org_id.0;
    let role = role(tx, &org_id, user_id)?;
    let mut organization = load(tx, &org_id)?;
    let known = organization.current().number;
    let known_sso = organization.current().sso.clone();
    // Members can only leave, which needs no login.
    ensure(
        role != OrgRole::Admin || !logins::is_required(tx, &org_id, user_id)?,
        ErrorCode::LoginRequired,
    )?;
    let states = decode_all(&request.states)?;
    let approvals = decode_all(&request.approvals)?;
    let mut result = organization.advance(&states, &approvals, None);
    // If too few owners are left, the members have to confirm the new root key
    // themselves.
    if result == Err(vault_state::Error::Unconfirmed)
        && role == OrgRole::Owner
        && let Some(newest) = states.last()
    {
        let newest = OrgState::decode(newest.verify(Kind::OrgState)?.0)?.hash();
        result = organization.advance(&states, &approvals, Some(&newest));
    }
    match result {
        Err(
            vault_state::Error::DivergedOrganization | vault_state::Error::MissingOrganizationState,
        ) => return Err(ErrorCode::Conflict.into()),
        other => other?,
    }
    // Someone else has made a change that this one does not know.
    let last = states.last().map(|s| s.verify(Kind::OrgState));
    if let Some(last) = last {
        let last = OrgState::decode(last?.0)?;
        ensure(&last == organization.current(), ErrorCode::Conflict)?;
    }
    let sso = &organization.current().sso;
    if *sso != known_sso {
        logins::check_issuer(&config.sso_issuers, sso.as_ref())?;
        logins::adapt(tx, &org_id, known_sso.as_ref(), sso.as_ref())?;
    }
    store(
        tx,
        &organization,
        known,
        &request.states,
        &request.approvals,
    )?;
    for push in request.pushes {
        vaults::push(tx, config.storage_limit, user_id, push)?;
    }
    if let Some(invitation) = request.used_invitation {
        let request = api::DeleteInvitation {
            org_id: request.org_id,
            invitation_id: invitation,
            user_id: None,
        };
        delete_invitation(tx, user_id, request)?;
    }
    Ok(api::Empty {})
}

pub(crate) fn get(
    tx: &Transaction,
    user_id: &Id,
    request: api::GetOrganization,
) -> Result<api::Organization, Error> {
    let org_id = request.org_id.0;
    let role = match (role(tx, &org_id, user_id), request.invitation) {
        (Err(_), Some(invitation)) => {
            // Members who are deactivated cannot get around it this way.
            let invited = is_invited(tx, &org_id, &invitation.0)?;
            ensure(
                invited && !is_member(tx, &org_id, user_id)?,
                ErrorCode::NotFound,
            )?;
            OrgRole::Member
        }
        (role, _) => role?,
    };
    let genesis: Vec<u8> =
        tx.query_row("SELECT genesis FROM orgs WHERE id = ?1", [org_id], |row| {
            row.get(0)
        })?;
    let proposal = if role == OrgRole::Owner {
        tx.query_row(
            "SELECT data FROM org_proposals WHERE org_id = ?1",
            [org_id],
            |row| row.get(0).map(api::Bytes),
        )
        .optional()?
    } else {
        None
    };
    // Others only see who is in the same vaults.
    let login_required = logins::is_required(tx, &org_id, user_id)?;
    let is_admin = role >= OrgRole::Admin && !login_required;
    let users = if is_admin {
        let mut query = tx.prepare(
            "SELECT id, email, key_bundle FROM users JOIN org_members ON user_id = id
             WHERE org_id = ?1 ORDER BY id",
        )?;
        query
            .query_map([org_id], read_user)?
            .collect::<Result<_, _>>()?
    } else {
        Vec::new()
    };
    Ok(api::Organization {
        genesis: genesis.into(),
        states: states(tx, &org_id, request.known)?,
        approvals: approvals(tx, &org_id)?,
        proposal,
        users,
        // Confirmation services have no login.
        invitations: if role == OrgRole::Admin && login_required {
            Vec::new()
        } else {
            invitations(tx, &org_id, user_id)?
        },
        login_required,
        deactivated: if is_admin {
            logins::deactivated(tx, &org_id)?
        } else {
            Vec::new()
        },
        expected: if is_admin {
            provisioning::expected(tx, &org_id)?
        } else {
            Vec::new()
        },
        provisioning: provisioning::is_enabled(tx, &org_id)?,
    })
}

/// The invitations that a user has created.
fn invitations(
    tx: &Transaction,
    org_id: &Hash,
    user_id: &Id,
) -> Result<Vec<api::OrgInvitation>, Error> {
    let mut query = tx.prepare(
        "SELECT users.id, email, key_bundle, i.id, expires_at, i.code, i.id_token, is_open
         FROM org_invites i LEFT JOIN users ON users.id = requested_by
         WHERE org_id = ?1 AND created_by = ?2 AND expires_at > ?3
         UNION ALL
         SELECT users.id, email, key_bundle, i.id, expires_at, r.code, r.id_token, is_open
         FROM org_requests r JOIN org_invites i ON i.id = invitation_id
            JOIN users ON users.id = user_id
         WHERE org_id = ?1 AND created_by = ?2 AND expires_at > ?3
         ORDER BY 4, 1",
    )?;
    let rows = query.query_map(params![org_id, user_id, now()], |row| {
        let requested: Option<Id> = row.get(0)?;
        let request = match requested {
            None => None,
            Some(_) => Some(api::JoinRequest {
                user: read_user(row)?,
                code: row.get::<_, Hash>(5)?.into(),
                id_token: row.get(6)?,
            }),
        };
        Ok(api::OrgInvitation {
            invitation_id: row.get::<_, Id>(3)?.into(),
            expires_at: row.get::<_, i64>(4)? as u64,
            open: row.get(7)?,
            request,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

pub(crate) fn list(tx: &Transaction, user_id: &Id) -> Result<api::Organizations, Error> {
    // Triggers change the version with everything that `get` returns. The rest
    // depends on the user and on the time.
    let mut query = tx.prepare(
        "SELECT org_id, version, role, login_required,
            (SELECT count(*) FROM org_invites i
                WHERE i.org_id = a.org_id AND created_by = ?1 AND expires_at > ?2)
         FROM org_access a JOIN orgs ON orgs.id = org_id
         WHERE user_id = ?1 AND NOT deactivated ORDER BY org_id",
    )?;
    let heads = query.query_map(params![user_id, now()], |row| {
        let version: Vec<u8> = row.get(1)?;
        let (role, login_required): (i64, bool) = (row.get(2)?, row.get(3)?);
        let invitations: i64 = row.get(4)?;
        let version: Hash = Sha256::new()
            .chain_update(role.to_be_bytes())
            .chain_update([login_required.into()])
            .chain_update(invitations.to_be_bytes())
            .chain_update(version)
            .finalize()
            .into();
        Ok(api::OrgHead {
            org_id: row.get::<_, Hash>(0)?.into(),
            version: version.into(),
        })
    })?;
    Ok(api::Organizations {
        organizations: heads.collect::<Result<_, _>>()?,
    })
}

/// For people without an account. They can only create one with the key server,
/// so other organizations stay hidden.
pub(crate) fn preview(
    tx: &Transaction,
    request: api::PreviewOrganization,
) -> Result<api::OrganizationPreview, Error> {
    let org_id = request.org_id.0;
    let organization = load(tx, &org_id)?;
    let sso = organization.current().sso.as_ref();
    ensure(
        sso.is_some_and(|sso| sso.key_server.is_some()),
        ErrorCode::NotFound,
    )?;
    let genesis: Vec<u8> =
        tx.query_row("SELECT genesis FROM orgs WHERE id = ?1", [org_id], |row| {
            row.get(0)
        })?;
    Ok(api::OrganizationPreview {
        genesis: genesis.into(),
        states: states(tx, &org_id, 0)?,
        approvals: approvals(tx, &org_id)?,
    })
}

/// Whether an invitation is enough to create an account.
pub(crate) fn allows_registration(
    tx: &Transaction,
    invitation: Option<&api::OrgInvitationId>,
) -> Result<bool, Error> {
    let Some(invitation) = invitation else {
        return Ok(false);
    };
    let org_id = invitation.org_id.0;
    Ok(is_invited(tx, &org_id, &invitation.invitation_id.0)?
        && load(tx, &org_id)?.current().sso.is_some())
}

/// Whether someone is in the newest state, even if they are deactivated.
fn is_member(tx: &Transaction, org_id: &Hash, user_id: &Id) -> Result<bool, Error> {
    Ok(tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM org_members WHERE org_id = ?1 AND user_id = ?2)",
        params![org_id, user_id],
        |row| row.get(0),
    )?)
}

fn is_invited(tx: &Transaction, org_id: &Hash, invitation_id: &Id) -> Result<bool, Error> {
    Ok(tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM org_invites
            WHERE org_id = ?1 AND id = ?2 AND expires_at > ?3)",
        params![org_id, invitation_id, now()],
        |row| row.get(0),
    )?)
}

fn approvals(tx: &Transaction, org_id: &Hash) -> Result<Vec<api::Bytes>, Error> {
    let mut query =
        tx.prepare("SELECT data FROM org_approvals WHERE org_id = ?1 ORDER BY state, signer")?;
    let approvals = query.query_map([org_id], |row| row.get(0).map(api::Bytes))?;
    Ok(approvals.collect::<Result<_, _>>()?)
}

pub(crate) fn delete(
    tx: &Transaction,
    session: &Session,
    request: api::DeleteOrganization,
) -> Result<api::Empty, Error> {
    session.require_fresh()?;
    require(tx, &request.org_id.0, &session.user_id, OrgRole::Owner)?;
    tx.execute("DELETE FROM orgs WHERE id = ?1", [request.org_id.0])?;
    Ok(api::Empty {})
}

/// Collects approvals for a state with a new root key before it is published.
pub(crate) fn approve(
    tx: &Transaction,
    user_id: &Id,
    request: api::ApproveRoot,
) -> Result<api::Empty, Error> {
    let org_id = request.org_id.0;
    require(tx, &org_id, user_id, OrgRole::Owner)?;
    let organization = load(tx, &org_id)?;
    let current = organization.current();
    let signed = Signed::decode(&request.state.0)?;
    let (payload, signer) = signed.verify(Kind::OrgState)?;
    let state = OrgState::decode(payload)?;
    ensure(state.previous == Some(current.hash()), ErrorCode::Conflict)?;
    let (approved, approver) = vault_state::verify_approval(&Signed::decode(&request.approval.0)?)?;
    ensure(
        state.org_id == org_id
            && signer == current.root
            && approved == state.hash()
            && approver == fingerprint(tx, user_id)?,
        ErrorCode::Invalid,
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO org_proposals (org_id, data) VALUES (?1, ?2)",
        params![org_id, request.state.0],
    )?;
    store_approvals(tx, &organization, &[request.approval])?;
    Ok(api::Empty {})
}

pub(crate) fn invite(
    tx: &Transaction,
    user_id: &Id,
    request: api::CreateInvitation,
) -> Result<api::Empty, Error> {
    let org_id = request.org_id.0;
    if request.open {
        let is_service = role(tx, &org_id, user_id)? == OrgRole::Confirmer;
        ensure(is_service, ErrorCode::Forbidden)?;
    } else {
        require(tx, &org_id, user_id, OrgRole::Admin)?;
    }
    let count: i64 = tx.query_row(
        "SELECT count(*) FROM org_invites WHERE org_id = ?1 AND created_by = ?2",
        params![org_id, user_id],
        |row| row.get(0),
    )?;
    ensure(count < MAX_INVITATIONS, ErrorCode::TooManyRequests)?;
    let added = tx.execute(
        "INSERT OR IGNORE INTO org_invites (id, org_id, created_by, expires_at, is_open)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            request.invitation_id.0,
            org_id,
            user_id,
            if request.open {
                FOREVER
            } else {
                now() + INVITATION_LIFETIME
            },
            request.open
        ],
    )?;
    ensure(added == 1, ErrorCode::Taken)?;
    Ok(api::Empty {})
}

/// Leaves a request for the admin. The server cannot check the code. Members
/// use this as well after they have replaced their identity.
pub(crate) fn join(
    tx: &Transaction,
    user_id: &Id,
    request: api::JoinOrganization,
) -> Result<api::Empty, Error> {
    let org_id = request.org_id.0;
    let token = &request.id_token;
    ensure(
        token.as_ref().is_none_or(|t| t.len() <= MAX_TOKEN),
        ErrorCode::Invalid,
    )?;
    let is_open: Option<bool> = tx
        .query_row(
            "SELECT is_open FROM org_invites WHERE org_id = ?1 AND id = ?2",
            params![org_id, request.invitation_id.0],
            |row| row.get(0),
        )
        .optional()?;
    if is_open == Some(true) {
        return join_open(tx, user_id, request);
    }
    let found = tx.execute(
        "UPDATE org_invites SET requested_by = ?3, code = ?4, id_token = ?6
         WHERE org_id = ?1 AND id = ?2 AND expires_at > ?5
            AND (requested_by IS NULL OR requested_by = ?3)",
        params![
            org_id,
            request.invitation_id.0,
            user_id,
            request.code.0,
            now(),
            token
        ],
    )?;
    ensure(found == 1, ErrorCode::NotFound)?;
    let admin: Id = tx.query_row(
        "SELECT created_by FROM org_invites WHERE id = ?1",
        [request.invitation_id.0],
        |row| row.get(0),
    )?;
    push::notify(tx, &admin)?;
    Ok(api::Empty {})
}

/// Leaves a request for a confirmation service. Members with a new identity
/// have to ask an admin, because the service cannot change their entry.
fn join_open(
    tx: &Transaction,
    user_id: &Id,
    request: api::JoinOrganization,
) -> Result<api::Empty, Error> {
    let token = request.id_token.ok_or(ErrorCode::LoginRequired)?;
    ensure(
        !is_member(tx, &request.org_id.0, user_id)?,
        ErrorCode::Taken,
    )?;
    let count: i64 = tx.query_row(
        "SELECT count(*) FROM org_requests WHERE invitation_id = ?1",
        [request.invitation_id.0],
        |row| row.get(0),
    )?;
    ensure(count < MAX_REQUESTS, ErrorCode::TooManyRequests)?;
    tx.execute(
        "INSERT OR REPLACE INTO org_requests (invitation_id, user_id, code, id_token, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            request.invitation_id.0,
            user_id,
            request.code.0,
            token,
            now()
        ],
    )?;
    Ok(api::Empty {})
}

pub(crate) fn delete_invitation(
    tx: &Transaction,
    user_id: &Id,
    request: api::DeleteInvitation,
) -> Result<api::Empty, Error> {
    let (org_id, invitation_id) = (request.org_id.0, request.invitation_id.0);
    if let Some(declined) = request.user_id {
        tx.execute(
            "DELETE FROM org_requests WHERE user_id = ?4 AND invitation_id IN
                (SELECT id FROM org_invites WHERE org_id = ?1 AND id = ?2 AND created_by = ?3)",
            params![org_id, invitation_id, user_id, declined.0],
        )?;
        return Ok(api::Empty {});
    }
    tx.execute(
        "DELETE FROM org_invites WHERE org_id = ?1 AND id = ?2 AND created_by = ?3",
        params![org_id, invitation_id, user_id],
    )?;
    Ok(api::Empty {})
}

/// All vaults of the organization with their keys for the recovery key.
pub(crate) fn recovery(
    tx: &Transaction,
    user_id: &Id,
    request: api::ListOrgVaults,
) -> Result<api::OrgVaults, Error> {
    let org_id = request.org_id.0;
    require(tx, &org_id, user_id, OrgRole::Owner)?;
    let mut query = tx.prepare(
        "SELECT id, data FROM vaults JOIN vault_recovery ON vault_id = id
         WHERE org_id = ?1 ORDER BY id",
    )?;
    let vaults = query
        .query_map([org_id], |row| {
            Ok(api::OrgVault {
                vault_id: row.get::<_, Hash>(0)?.into(),
                recovery: api::Bytes(row.get(1)?),
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(api::OrgVaults { vaults })
}
