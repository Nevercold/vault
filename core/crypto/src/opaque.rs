//! Login with OPAQUE (RFC 9807). Messages are opaque byte strings.

use opaque_ke::errors::{InternalError, ProtocolError};
use opaque_ke::generic_array::{ArrayLength, GenericArray};
use opaque_ke::key_exchange::tripledh::TripleDh;
use opaque_ke::ksf::Ksf;
use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialFinalization, CredentialRequest,
    CredentialResponse, Identifiers, RegistrationRequest, RegistrationResponse, RegistrationUpload,
    Ristretto255, ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup,
};
use rand_core::OsRng;
use vault_state::Id;
use zeroize::Zeroizing;

use crate::{Error, Kek, Level, PasswordInput, RecoveryKey, WrapKind};

const CONTEXT: &[u8] = b"vault/v1/opaque";

struct Suite;

impl CipherSuite for Suite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, sha2_opaque::Sha512>;
    type Ksf = Stretch;
}

struct Stretch(Level);

// Required by the trait. All calls pass the level explicitly.
impl Default for Stretch {
    fn default() -> Self {
        Stretch(Level::CURRENT)
    }
}

impl Ksf for Stretch {
    fn hash<L: ArrayLength<u8>>(
        &self,
        input: GenericArray<u8, L>,
    ) -> Result<GenericArray<u8, L>, InternalError> {
        let mut output = GenericArray::default();
        self.0
            .stretch(&input, &[0; 16], &mut output)
            .map_err(|_| InternalError::KsfError)?;
        Ok(output)
    }
}

impl From<ProtocolError> for Error {
    fn from(error: ProtocolError) -> Self {
        match error {
            ProtocolError::InvalidLoginError => Error::InvalidLogin,
            ProtocolError::LibraryError(InternalError::KsfError) => Error::Stretching,
            _ => Error::Protocol,
        }
    }
}

/// What the user proves knowledge of.
#[derive(Debug, Clone)]
pub enum Credential {
    Password(PasswordInput),
    Recovery(RecoveryKey),
}

impl Credential {
    fn input(&self) -> &[u8] {
        match self {
            Credential::Password(input) => input.as_bytes(),
            Credential::Recovery(key) => key.expose(),
        }
    }

    /// The kind of `account_key` wrap that belongs to this credential.
    pub fn wrap_kind(&self) -> WrapKind {
        match self {
            Credential::Password(_) => WrapKind::Opaque,
            Credential::Recovery(_) => WrapKind::Recovery,
        }
    }

    fn kek(&self, export_key: &[u8]) -> Result<Kek, Error> {
        let info = match self {
            Credential::Password(_) => "vault/v1/kek/opaque",
            Credential::Recovery(_) => "vault/v1/kek/recovery",
        };
        Kek::derive(export_key, info)
    }
}

pub type SessionKey = Zeroizing<Vec<u8>>;

/// Bearer token for the API. Both sides derive it, so it is never part of a
/// response.
pub fn session_token(key: &SessionKey) -> Result<[u8; 32], Error> {
    Kek::derive(key, "vault/v1/session").map(|token| token.0)
}

/// Client side of a registration.
pub struct Registration {
    credential: Credential,
    state: ClientRegistration<Suite>,
}

impl Registration {
    /// Returns the state and the request for the server.
    pub fn start(credential: Credential) -> Result<(Self, Vec<u8>), Error> {
        let start = ClientRegistration::<Suite>::start(&mut OsRng, credential.input())?;
        let request = start.message.serialize().to_vec();
        let state = start.state;
        Ok((Registration { credential, state }, request))
    }

    /// Returns the record for the server and the key for the wrap.
    pub fn finish(self, response: &[u8], level: Level) -> Result<(Vec<u8>, Kek), Error> {
        let stretch = Stretch(level);
        let result = self.state.finish(
            &mut OsRng,
            self.credential.input(),
            RegistrationResponse::deserialize(response)?,
            ClientRegistrationFinishParameters::new(Identifiers::default(), Some(&stretch)),
        )?;
        let export_key = Zeroizing::new(result.export_key.to_vec());
        Ok((
            result.message.serialize().to_vec(),
            self.credential.kek(&export_key)?,
        ))
    }
}

/// Client side of a login.
pub struct Login {
    credential: Credential,
    state: ClientLogin<Suite>,
}

/// Result of a successful login on the client.
#[derive(Debug)]
pub struct LoggedIn {
    /// Last message for the server.
    pub finalization: Vec<u8>,
    pub session_key: SessionKey,
    pub kek: Kek,
}

impl Login {
    pub fn start(credential: Credential) -> Result<(Self, Vec<u8>), Error> {
        let start = ClientLogin::<Suite>::start(&mut OsRng, credential.input())?;
        let request = start.message.serialize().to_vec();
        let state = start.state;
        Ok((Login { credential, state }, request))
    }

    /// `level` is named by the server. The caller has to reject levels below
    /// the one it knows for this account.
    pub fn finish(self, response: &[u8], level: Level) -> Result<LoggedIn, Error> {
        let stretch = Stretch(level);
        let result = self.state.finish(
            &mut OsRng,
            self.credential.input(),
            CredentialResponse::deserialize(response)?,
            ClientLoginFinishParameters::new(Some(CONTEXT), Identifiers::default(), Some(&stretch)),
        )?;
        let export_key = Zeroizing::new(result.export_key.to_vec());
        Ok(LoggedIn {
            finalization: result.message.serialize().to_vec(),
            session_key: Zeroizing::new(result.session_key.to_vec()),
            kek: self.credential.kek(&export_key)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    Password = 0,
    Recovery = 1,
}

fn credential_identifier(user_id: &Id, slot: Slot) -> Vec<u8> {
    [user_id.as_slice(), &[slot as u8]].concat()
}

/// Long-term state of the server. If it is lost, no existing record can be
/// used again.
pub struct Server(ServerSetup<Suite>);

/// Server state between the two steps of a login.
pub struct PendingLogin(ServerLogin<Suite>);

impl Server {
    pub fn generate() -> Self {
        Server(ServerSetup::new(&mut OsRng))
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.serialize().to_vec())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Server(ServerSetup::deserialize(bytes)?))
    }

    pub fn register(&self, request: &[u8], user_id: &Id, slot: Slot) -> Result<Vec<u8>, Error> {
        let result = ServerRegistration::<Suite>::start(
            &self.0,
            RegistrationRequest::deserialize(request)?,
            &credential_identifier(user_id, slot),
        )?;
        Ok(result.message.serialize().to_vec())
    }

    /// Checks the format of a record before it is stored.
    pub fn check_record(record: &[u8]) -> Result<(), Error> {
        RegistrationUpload::<Suite>::deserialize(record)?;
        Ok(())
    }

    /// Without a record, the response is indistinguishable from that of an
    /// existing account, and the login fails in the last step.
    pub fn start_login(
        &self,
        request: &[u8],
        user_id: &Id,
        slot: Slot,
        record: Option<&[u8]>,
    ) -> Result<(PendingLogin, Vec<u8>), Error> {
        let record = record
            .map(RegistrationUpload::<Suite>::deserialize)
            .transpose()?
            .map(ServerRegistration::finish);
        let result = ServerLogin::start(
            &mut OsRng,
            &self.0,
            record,
            CredentialRequest::deserialize(request)?,
            &credential_identifier(user_id, slot),
            parameters(),
        )?;
        let response = result.message.serialize().to_vec();
        Ok((PendingLogin(result.state), response))
    }
}

impl PendingLogin {
    pub fn finish(self, finalization: &[u8]) -> Result<SessionKey, Error> {
        let result = self.0.finish(
            CredentialFinalization::deserialize(finalization)?,
            parameters(),
        )?;
        Ok(Zeroizing::new(result.session_key.to_vec()))
    }
}

fn parameters() -> ServerLoginParameters<'static, 'static> {
    ServerLoginParameters {
        context: Some(CONTEXT),
        identifiers: Identifiers::default(),
    }
}
