//! Messages between clients and the server.

mod bytes;
mod request;

pub use bytes::{Bytes, Fixed, Hash, Id};
pub use request::parse_request;
use serde::{Deserialize, Serialize};

pub const MAX_BODY: usize = 32 << 20;
/// For calls that only need a few ids, tokens or keys.
pub const MAX_SMALL_REQUEST: usize = 64 << 10;
/// For calls without a session, and those with lists of ids or states.
pub const MAX_MEDIUM_REQUEST: usize = 4 << 20;
pub const MAX_BLOB: usize = 2 << 20;
/// Most blobs that can be requested at once.
pub const MAX_FETCH: usize = 16;
pub const MAX_PAIRING_MESSAGE: usize = 256 << 10;
pub const MAX_PAIRING_REQUEST: usize = 2 * MAX_PAIRING_MESSAGE;
/// Most hashes of blobs in one list.
pub const MAX_HASHES: usize = 200_000;
/// Most handles in one request to a relay.
pub const MAX_PUSH: usize = 100;
/// Capability of servers that know [`DeleteAccount`].
pub const ACCOUNT_DELETION: &str = "account-deletion";
/// Messages in one exchange between two devices.
pub const PAIRING_STEPS: usize = 4;

/// One API call: its path and its messages.
pub trait Call: Serialize + for<'de> Deserialize<'de> {
    const PATH: &'static str;
    /// Largest request in bytes.
    const MAX_REQUEST: usize = MAX_BODY;
    type Response: Serialize + for<'de> Deserialize<'de>;
}

macro_rules! calls {
    ($($request:ident => $response:ty, $path:literal $(, $limit:ident)?;)*) => {
        $(impl Call for $request {
            const PATH: &'static str = concat!("/api/v1/", $path);
            $(const MAX_REQUEST: usize = $limit;)?
            type Response = $response;
        })*
    };
}

calls! {
    RegisterStart => RegisterStarted, "register/start", MAX_SMALL_REQUEST;
    RegisterFinish => Empty, "register/finish", MAX_MEDIUM_REQUEST;
    LoginStart => LoginStarted, "login/start", MAX_SMALL_REQUEST;
    LoginFinish => Empty, "login/finish", MAX_SMALL_REQUEST;
    Logout => Empty, "logout", MAX_SMALL_REQUEST;
    GetAccount => Account, "account/get", MAX_SMALL_REQUEST;
    DeleteAccount => Empty, "account/delete", MAX_SMALL_REQUEST;
    AppendStates => Empty, "account/states";
    CredentialsStart => RegisterStarted, "account/credentials/start", MAX_SMALL_REQUEST;
    ReplaceCredentials => Empty, "account/credentials/finish";
    ReplaceIdentity => Empty, "account/identity";
    ReconcileStart => ReconcileStarted, "reconcile/start", MAX_SMALL_REQUEST;
    ReconcileFinish => Reconciled, "reconcile/finish", MAX_MEDIUM_REQUEST;
    FindUser => User, "user/find", MAX_SMALL_REQUEST;
    ListVaults => Vaults, "vault/list", MAX_SMALL_REQUEST;
    CreateVault => Empty, "vault/create";
    Pull => VaultState, "vault/pull", MAX_SMALL_REQUEST;
    PushVault => Empty, "vault/push";
    DeleteVault => Empty, "vault/delete", MAX_SMALL_REQUEST;
    ListMembers => Members, "vault/members", MAX_SMALL_REQUEST;
    FetchBlobs => Blobs, "vault/blobs/get", MAX_SMALL_REQUEST;
    FindMissingBlobs => MissingBlobs, "vault/blobs/missing";
    UploadBlobs => Empty, "vault/blobs/put";
    WaitForChanges => Changed, "changes", MAX_MEDIUM_REQUEST;
    ListEmergency => Emergency, "emergency/list", MAX_SMALL_REQUEST;
    PutEmergency => Empty, "emergency/put", MAX_MEDIUM_REQUEST;
    DeleteEmergency => Empty, "emergency/delete", MAX_SMALL_REQUEST;
    RequestEmergency => Empty, "emergency/request", MAX_SMALL_REQUEST;
    RefuseEmergency => Empty, "emergency/refuse", MAX_SMALL_REQUEST;
    ListOrganizations => Organizations, "organization/list", MAX_SMALL_REQUEST;
    GetOrganization => Organization, "organization/get", MAX_SMALL_REQUEST;
    PreviewOrganization => OrganizationPreview, "organization/preview", MAX_SMALL_REQUEST;
    CreateOrganization => Empty, "organization/create";
    UpdateOrganization => Empty, "organization/update";
    DeleteOrganization => Empty, "organization/delete", MAX_SMALL_REQUEST;
    ApproveRoot => Empty, "organization/approve";
    ListOrgVaults => OrgVaults, "organization/vaults", MAX_SMALL_REQUEST;
    CreateInvitation => Empty, "organization/invitations/create", MAX_SMALL_REQUEST;
    DeleteInvitation => Empty, "organization/invitations/delete", MAX_SMALL_REQUEST;
    JoinOrganization => Empty, "organization/join", MAX_SMALL_REQUEST;
    LogInToOrganization => Empty, "organization/login", MAX_SMALL_REQUEST;
    SetProvisioning => Provisioning, "organization/provisioning", MAX_SMALL_REQUEST;
    OpenPairing => Empty, "pairing/open", MAX_PAIRING_REQUEST;
    SendPairing => Empty, "pairing/send", MAX_PAIRING_REQUEST;
    ReceivePairing => PairingMessage, "pairing/receive", MAX_SMALL_REQUEST;
    OpenKeys => SealedKeys, "keys/open", MAX_SMALL_REQUEST;
    StoreKeys => Empty, "keys/store", MAX_SMALL_REQUEST;
    DeleteKeys => Empty, "keys/delete", MAX_SMALL_REQUEST;
    SetPush => Empty, "push/set", MAX_SMALL_REQUEST;
    RegisterPush => PushHandle, "push/register", MAX_SMALL_REQUEST;
    SendPush => PushSent, "push/send", MAX_SMALL_REQUEST;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Info {
    pub version: String,
    pub api: Vec<u32>,
    pub capabilities: Vec<String>,
    pub registration: RegistrationMode,
    /// Address of the relay for notifications, if the server uses one.
    #[serde(default)]
    pub push_relay: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationMode {
    Open,
    Invite,
    /// With an invitation of an organization that has an identity provider, or
    /// with a code.
    Organizations,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Malformed,
    Invalid,
    Unauthorized,
    FreshLoginRequired,
    ReconcileRequired,
    AccountBlocked,
    Forbidden,
    NotFound,
    /// The email address or an id is already in use.
    Taken,
    /// The server has a state that the request does not descend from.
    Conflict,
    RegistrationClosed,
    TooManyRequests,
    /// The owner of the vault has no space left.
    StorageFull,
    /// The organization wants a login at its identity provider.
    LoginRequired,
    /// The server does not work with this identity provider.
    UnknownProvider,
    Internal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Failure {
    pub error: ErrorCode,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Empty {}

// Registration and login

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterStart {
    pub user_id: Id,
    pub password_request: Bytes,
    pub recovery_request: Bytes,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterStarted {
    pub password_response: Bytes,
    pub recovery_response: Bytes,
}

/// Everything that depends on the user's credentials.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Credentials {
    pub level: u64,
    #[serde(rename = "password_record")]
    pub opaque_record: Bytes,
    pub password_wrap: Bytes,
    pub recovery_record: Bytes,
    pub recovery_wrap: Bytes,
    /// Private keys, encrypted with the `account_key`.
    pub identity: Bytes,
    /// Signed public keys.
    pub key_bundle: Bytes,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterFinish {
    pub user_id: Id,
    pub email: String,
    pub invite: Option<String>,
    #[serde(default)]
    pub invitation: Option<OrgInvitationId>,
    pub credentials: Credentials,
    pub states: Vec<Bytes>,
    pub vaults: Vec<CreateVault>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Slot {
    Password,
    Recovery,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginStart {
    pub email: String,
    pub slot: Slot,
    pub request: Bytes,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginStarted {
    pub login_id: Id,
    pub user_id: Id,
    pub level: u64,
    pub response: Bytes,
}

/// Both sides derive the session token from the login, so the response is
/// empty.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginFinish {
    pub login_id: Id,
    pub finalization: Bytes,
    pub device_id: Id,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Logout {}

// Account

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetAccount {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    pub user_id: Id,
    pub email: String,
    pub credentials: Credentials,
    pub states: Vec<Bytes>,
}

/// Deletes the account and all vaults the user owns. Not possible for owners of
/// an organization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteAccount {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppendStates {
    pub states: Vec<Bytes>,
}

/// Starts new OPAQUE registrations for an existing account.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialsStart {
    pub password_request: Bytes,
    pub recovery_request: Bytes,
}

/// Replaces credentials and rotates vault keys in one transaction. All other
/// sessions end if the `account_key` has changed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplaceCredentials {
    pub credentials: Credentials,
    pub states: Vec<Bytes>,
    pub pushes: Vec<PushVault>,
}

/// Replaces the identity key and everything that depends on it in one
/// transaction. All other sessions end.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplaceIdentity {
    pub credentials: Credentials,
    /// A new chain, signed by the new key.
    pub states: Vec<Bytes>,
    /// All vaults the user owns.
    pub vaults: Vec<ReplaceVault>,
    /// New grants for the vaults of others.
    pub pushes: Vec<PushVault>,
}

/// A vault that takes the place of another one. Its blobs have to be uploaded
/// to the old one before.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplaceVault {
    /// The state that was copied. Nothing happens if there is a newer one.
    pub old: Head,
    pub new: CreateVault,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconcileStart {
    pub user_id: Id,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconcileStarted {
    pub server_id: Id,
    pub nonce: Hash,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconcileFinish {
    pub user_id: Id,
    pub challenge: Bytes,
    /// The complete chain of account states.
    pub states: Vec<Bytes>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reconciled {
    pub token: Hash,
    /// The server's records are outdated and have to be registered again.
    pub credentials_outdated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindUser {
    pub email: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub user_id: Id,
    pub email: String,
    pub key_bundle: Bytes,
}

// Vaults

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantKind {
    /// Wrapped with the `account_key` of the user.
    Own,
    /// A signed share.
    Share,
}

/// A `vault_key` for one user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Grant {
    pub user_id: Id,
    pub key_epoch: u64,
    pub kind: GrantKind,
    pub data: Bytes,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Push {
    pub manifest: Bytes,
    /// Payloads of manifests between the server's state and `manifest`.
    pub headers: Vec<Bytes>,
    /// New member lists in ascending order.
    pub lists: Vec<Bytes>,
    pub item_list: Bytes,
    /// Uploaded blobs that the new item list refers to. Blobs from earlier
    /// lists do not have to be repeated.
    pub blobs: Vec<Hash>,
    /// Blobs that the new item list no longer refers to.
    pub released: Vec<Hash>,
    pub grants: Vec<Grant>,
    /// The `vault_key` for the recovery key of the organization. Needed for its
    /// vaults whenever the key is new.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<Bytes>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateVault {
    pub vault_id: Hash,
    pub genesis: Bytes,
    pub push: Push,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushVault {
    pub vault_id: Hash,
    pub push: Push,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteVault {
    pub vault_id: Hash,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListVaults {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    pub vault_id: Hash,
    pub manifest: Hash,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vaults {
    pub vaults: Vec<Head>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pull {
    pub vault_id: Hash,
    /// Hash of the last manifest the client verified.
    pub known: Option<Hash>,
    /// Number of the newest member list the client verified, or 0.
    pub list_number: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultState {
    pub genesis: Bytes,
    pub lists: Vec<Bytes>,
    pub manifest: Bytes,
    pub headers: Vec<Bytes>,
    pub item_list: Bytes,
    pub grants: Vec<Grant>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchBlobs {
    pub vault_id: Hash,
    pub hashes: Vec<Hash>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Blobs {
    /// In the order of the request.
    pub blobs: Vec<Bytes>,
}

/// Blobs are deleted after 30 days unless a push refers to them.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadBlobs {
    pub vault_id: Hash,
    pub blobs: Vec<Bytes>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindMissingBlobs {
    pub vault_id: Hash,
    pub hashes: Vec<Hash>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissingBlobs {
    pub hashes: Vec<Hash>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListMembers {
    pub vault_id: Hash,
}

/// Clients check the key bundles against the signed member list.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Members {
    pub users: Vec<User>,
}

/// Returns as soon as the server's state differs from the given one, or after
/// a timeout.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaitForChanges {
    pub vaults: Vec<Head>,
    pub state_number: u64,
    /// From the last [`Emergency`].
    #[serde(default)]
    pub emergency: Option<Hash>,
    /// From the last [`Organizations`].
    #[serde(default)]
    pub organizations: Option<Vec<OrgHead>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Changed {
    pub changed: bool,
}

// Emergency access

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListEmergency {}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Emergency {
    /// Changes with any of the entries.
    pub version: Option<Hash>,
    /// Access the user has given to others.
    pub given: Vec<EmergencyEntry>,
    pub received: Vec<EmergencyEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmergencyEntry {
    /// The other person.
    pub user: User,
    /// Signed by the owner.
    pub data: Bytes,
    /// When the waiting period ends, in seconds since 1970. Empty if the
    /// contact has not asked for access.
    pub available_at: Option<u64>,
}

/// Adds or replaces the entry for the contact named in `data`. The waiting
/// period goes on if it has started.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PutEmergency {
    pub data: Bytes,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteEmergency {
    pub contact_id: Id,
}

/// Starts the waiting period. After it, the contact can pull the vaults.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestEmergency {
    pub owner_id: Id,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefuseEmergency {
    pub contact_id: Id,
}

// Organizations

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListOrganizations {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgHead {
    pub org_id: Hash,
    /// Changes with anything in [`Organization`].
    pub version: Hash,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Organizations {
    pub organizations: Vec<OrgHead>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetOrganization {
    pub org_id: Hash,
    /// Number of the newest state the client verified, or 0.
    pub known: u64,
    /// Lets people who are not members yet see the states.
    pub invitation: Option<Id>,
}

/// Needs no session. Only for organizations with a key server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreviewOrganization {
    pub org_id: Hash,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrganizationPreview {
    pub genesis: Bytes,
    pub states: Vec<Bytes>,
    pub approvals: Vec<Bytes>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct OrgInvitationId {
    pub org_id: Hash,
    pub invitation_id: Id,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Organization {
    pub genesis: Bytes,
    pub states: Vec<Bytes>,
    /// Approvals of new root keys.
    pub approvals: Vec<Bytes>,
    /// For owners, a state with a new root key that is not published yet.
    pub proposal: Option<Bytes>,
    /// For admins and owners, all members.
    pub users: Vec<User>,
    /// Invitations created by the user.
    pub invitations: Vec<OrgInvitation>,
    /// Whether the user has to log in at the identity provider before they can
    /// access the vaults.
    #[serde(default)]
    pub login_required: bool,
    /// For admins, members that the identity provider has deactivated.
    #[serde(default)]
    pub deactivated: Vec<Id>,
    /// For admins, names of people from the identity provider who are not
    /// members yet.
    #[serde(default)]
    pub expected: Vec<String>,
    /// Whether the identity provider can send a list of people.
    #[serde(default)]
    pub provisioning: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgInvitation {
    pub invitation_id: Id,
    /// In seconds since 1970.
    pub expires_at: u64,
    /// Whether many people can use it. Each request is listed separately.
    #[serde(default)]
    pub open: bool,
    pub request: Option<JoinRequest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinRequest {
    pub user: User,
    pub code: Hash,
    /// From the identity provider. Admins verify it themselves.
    #[serde(default)]
    pub id_token: Option<String>,
}

/// Creates an organization with its first vaults. Owners also use this to put
/// it back on a server that was restored.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateOrganization {
    pub org_id: Hash,
    pub genesis: Bytes,
    pub states: Vec<Bytes>,
    pub approvals: Vec<Bytes>,
    pub vaults: Vec<CreateVault>,
}

/// Adds states and changes vaults in one transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateOrganization {
    pub org_id: Hash,
    pub states: Vec<Bytes>,
    pub approvals: Vec<Bytes>,
    pub pushes: Vec<PushVault>,
    /// The invitation of the person who was added.
    pub used_invitation: Option<Id>,
}

/// Also deletes all vaults of the organization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteOrganization {
    pub org_id: Hash,
}

/// Proposes or approves a state with a new root key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApproveRoot {
    pub org_id: Hash,
    pub state: Bytes,
    pub approval: Bytes,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListOrgVaults {
    pub org_id: Hash,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgVaults {
    pub vaults: Vec<OrgVault>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgVault {
    pub vault_id: Hash,
    pub recovery: Bytes,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateInvitation {
    pub org_id: Hash,
    pub invitation_id: Id,
    /// For everyone who can log in at the identity provider. Only confirmation
    /// services can create these.
    #[serde(default)]
    pub open: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteInvitation {
    pub org_id: Hash,
    pub invitation_id: Id,
    /// Only declines the request of this person.
    #[serde(default)]
    pub user_id: Option<Id>,
}

/// Asks the admin who created the invitation to add the user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinOrganization {
    pub org_id: Hash,
    pub invitation_id: Id,
    pub code: Hash,
    #[serde(default)]
    pub id_token: Option<String>,
}

/// Shows that the user has logged in at the identity provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogInToOrganization {
    pub org_id: Hash,
    pub id_token: String,
}

/// Creates a token with which the identity provider can send a list of people,
/// or removes the token and the list.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetProvisioning {
    pub org_id: Hash,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Provisioning {
    pub token: Option<Hash>,
}

// Notifications

/// Sets or removes the handle for the device of this session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetPush {
    pub handle: Option<String>,
}

/// For the relay, which is another server with its own address.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterPush {
    /// From Apple, in hexadecimal digits.
    pub token: String,
    /// Whether the app is a development build.
    pub sandbox: bool,
}

/// The address of a device that only the relay can read.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushHandle {
    pub handle: String,
}

/// From a server to the relay.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendPush {
    pub handles: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushSent {
    /// Handles that will never work again.
    pub gone: Vec<String>,
}

// Key server of an organization. It is another server with its own address.

/// Asks for the keys of the person who has logged in.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenKeys {
    pub id_token: String,
    /// For the answer. Its hash is the nonce in the token.
    pub public_key: Bytes,
}

/// [`OpenedKeys`] as JSON, encrypted for the key in the request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedKeys {
    pub encapsulated: Bytes,
    pub ciphertext: Bytes,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct OpenedKeys {
    /// For [`StoreKeys`] and [`DeleteKeys`].
    pub ticket: Hash,
    pub account: Option<ManagedAccount>,
}

/// Replaces what the key server has. Works for 15 minutes after a login.
#[derive(Clone, Serialize, Deserialize)]
pub struct StoreKeys {
    pub ticket: Hash,
    pub account: ManagedAccount,
}

/// For an account that does not exist anymore. Uses up the ticket.
#[derive(Clone, Serialize, Deserialize)]
pub struct DeleteKeys {
    pub ticket: Hash,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ManagedAccount {
    /// Address of the server with the vaults.
    pub server: String,
    pub email: String,
    /// The newest one first. The second one is for the case that a change of
    /// the keys was interrupted.
    pub logins: Vec<ManagedLogin>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ManagedLogin {
    pub password: String,
    pub secret_key: Fixed<16>,
    /// Hash of an account state that devices with this login have to see.
    /// Missing until the account exists.
    #[serde(default)]
    pub state: Option<Hash>,
}

// Setting up a device from another one

/// Starts an exchange and leaves its first message. It ends after five
/// minutes, or when the user starts another one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenPairing {
    pub pairing_id: Id,
    pub message: Bytes,
}

/// Each message can only be written once.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendPairing {
    pub pairing_id: Id,
    pub step: usize,
    pub message: Bytes,
}

/// Returns as soon as the message is there, or after a timeout without one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceivePairing {
    pub pairing_id: Id,
    pub step: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingMessage {
    pub message: Option<Bytes>,
}
