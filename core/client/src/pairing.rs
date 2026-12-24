//! Setting up a new device with the help of one that is signed in.
//!
//! The new device gets the Secret Key, and what it needs to notice when the
//! server shows it another account or an old state. If there is a master
//! password, the user still has to enter it. Otherwise the new device also gets
//! the password of the account, and the user chooses one for the new device.

use std::path::Path;
use std::sync::Arc;

use vault_crypto::opaque::Credential;
use vault_crypto::{PairingCode, PairingReceiver, PairingSender, PasswordInput, SecretKey};
use vault_protocol as api;
use vault_protocol::{Call, ErrorCode};
use vault_state::cbor::{Value, record};
use vault_state::{AccountState, Hash, Id, Kind, Signed};
use zeroize::Zeroizing;

use crate::transport::{Http, Transport, call};
use crate::vault::descends_from;
use crate::{Client, Error, PasswordKind, check_password};

struct Package {
    email: String,
    secret_key: SecretKey,
    fingerprint: Hash,
    /// Newest account state.
    state: Hash,
    /// Vaults with their newest manifests.
    vaults: Vec<(Hash, Hash)>,
    /// If the user does not know it.
    password: Option<Zeroizing<String>>,
}

impl Package {
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let vaults = self
            .vaults
            .iter()
            .map(|(id, head)| record([Value::Bytes(id.to_vec()), Value::Bytes(head.to_vec())]));
        let package = record([
            Value::Uint(2),
            Value::Text(self.email.clone()),
            Value::Bytes(self.secret_key.expose().to_vec()),
            Value::Bytes(self.fingerprint.to_vec()),
            Value::Bytes(self.state.to_vec()),
            Value::Array(vaults.collect()),
            match &self.password {
                Some(password) => Value::Text(password.to_string()),
                None => Value::Null,
            },
        ]);
        Zeroizing::new(package.encode())
    }

    fn decode(input: &[u8]) -> Result<Package, Error> {
        let [
            version,
            email,
            secret_key,
            fingerprint,
            state,
            vaults,
            password,
        ] = Value::decode(input)?.fields()?;
        let (2, Value::Text(email)) = (version.uint()?, email) else {
            return Err(Error::Response);
        };
        let vaults = vaults.array()?.into_iter().map(|vault| {
            let [id, head] = vault.fields()?;
            Ok((id.fixed()?, head.fixed()?))
        });
        Ok(Package {
            email,
            secret_key: SecretKey::from_bytes(secret_key.fixed()?),
            fingerprint: fingerprint.fixed()?,
            state: state.fixed()?,
            vaults: vaults.collect::<Result<_, Error>>()?,
            password: match password {
                Value::Null => None,
                Value::Text(password) => Some(password.into()),
                _ => return Err(Error::Response),
            },
        })
    }

    /// Whether the server shows the account and the vaults as the other device
    /// knows them, or newer ones.
    fn check(&self, client: &Client) -> Result<(), Error> {
        if client.fingerprint() != self.fingerprint {
            return Err(Error::ChangedIdentity);
        }
        let is_known = client.state.account.states.iter().any(|state| {
            Signed::decode(&state.0)
                .and_then(|s| AccountState::decode(s.verify(Kind::AccountState)?.0))
                .is_ok_and(|state| state.hash() == self.state)
        });
        if !is_known {
            return Err(Error::AccountFork);
        }
        for (id, head) in &self.vaults {
            let remote = client.pull(id, None).map_err(|error| match error {
                Error::Refused(ErrorCode::NotFound | ErrorCode::LoginRequired) => {
                    Error::VaultFork(*id)
                }
                other => other,
            })?;
            if !descends_from(&remote, head)? {
                return Err(Error::VaultFork(*id));
            }
        }
        Ok(())
    }
}

fn send(transport: &dyn Transport, id: &Id, step: usize, message: Vec<u8>) -> Result<(), Error> {
    let request = api::SendPairing {
        pairing_id: (*id).into(),
        step,
        message: message.into(),
    };
    call(transport, None, &request).map(|_: <api::SendPairing as Call>::Response| ())
}

fn receive(transport: &dyn Transport, id: &Id, step: usize) -> Result<Option<Vec<u8>>, Error> {
    let request = api::ReceivePairing {
        pairing_id: (*id).into(),
        step,
    };
    let response = call(transport, None, &request)?;
    Ok(response.message.map(|message| message.0))
}

/// An offer to set up another device. It is independent of the client, which
/// can go on syncing meanwhile.
pub struct DeviceOffer {
    transport: Arc<dyn Transport>,
    code: PairingCode,
    sender: PairingSender,
    package: Zeroizing<Vec<u8>>,
}

impl Client {
    /// Starts to set up another device. The user enters the code there.
    pub fn offer_device(&mut self) -> Result<DeviceOffer, Error> {
        // The new device can only know states that are on the server.
        self.sync()?;
        let vaults = self
            .vaults
            .values()
            .filter(|vault| vault.available && !vault.has_changes());
        let package = Package {
            email: self.email().to_owned(),
            secret_key: self.secret_key(),
            fingerprint: self.fingerprint(),
            state: self.chain.current().hash(),
            vaults: vaults
                .map(|vault| (*vault.id(), *vault.state.head()))
                .collect(),
            password: self.state.account_password.clone().map(Zeroizing::new),
        };
        let code = PairingCode::generate()?;
        let (sender, message) = PairingSender::new(&code)?;
        self.call(&api::OpenPairing {
            pairing_id: (*sender.id()).into(),
            message: message.into(),
        })?;
        Ok(DeviceOffer {
            transport: self.transport.clone(),
            code,
            sender,
            package: package.encode(),
        })
    }
}

impl DeviceOffer {
    pub fn code(&self) -> Zeroizing<String> {
        self.code.to_text()
    }

    /// Blocks until a device has entered the code, or for about 25 seconds.
    /// Returns the number that both devices then show. The server refuses the
    /// request when the code has expired.
    pub fn wait(&mut self) -> Result<Option<String>, Error> {
        let Some(message) = receive(&*self.transport, self.sender.id(), 1)? else {
            return Ok(None);
        };
        let (answer, number) = self.sender.receive_key(&message)?;
        send(&*self.transport, self.sender.id(), 2, answer)?;
        Ok(Some(number))
    }

    /// Hands over the package. Only call this after the user has compared the
    /// numbers.
    pub fn approve(&mut self) -> Result<(), Error> {
        let message = self.sender.seal(&self.package)?;
        send(&*self.transport, self.sender.id(), 3, message)
    }
}

/// The new device's side of a [`DeviceOffer`].
pub struct DeviceRequest {
    transport: Arc<dyn Transport>,
    server: String,
    receiver: PairingReceiver,
    package: Option<Package>,
}

impl DeviceRequest {
    /// Answers an offer. Returns the number to compare as well.
    pub fn new(server: &str, code: &str) -> Result<(DeviceRequest, String), Error> {
        let transport: Arc<dyn Transport> = Arc::new(Http::new(server)?);
        let mut receiver = PairingReceiver::new(&PairingCode::from_text(code)?)?;
        let id = *receiver.id();
        let first = receive(&*transport, &id, 0)?.ok_or(Error::NotFound)?;
        send(&*transport, &id, 1, receiver.start(&first)?).map_err(|error| match error {
            // Another device was faster.
            Error::Refused(ErrorCode::Conflict) => Error::NotFound,
            other => other,
        })?;
        let opening = receive(&*transport, &id, 2)?.ok_or(Error::NotFound)?;
        let number = receiver.receive_opening(&opening)?;
        let request = DeviceRequest {
            transport,
            server: server.to_owned(),
            receiver,
            package: None,
        };
        Ok((request, number))
    }

    /// Blocks until the other device has approved this one, or for about 25
    /// seconds. Returns the email address of the account.
    pub fn wait(&mut self) -> Result<Option<String>, Error> {
        let id = *self.receiver.id();
        let Some(message) = receive(&*self.transport, &id, 3)? else {
            return Ok(None);
        };
        let package = Package::decode(&self.receiver.open(&message)?)?;
        let email = package.email.clone();
        self.package = Some(package);
        Ok(Some(email))
    }

    /// Whether the user chooses a password for this device instead of entering
    /// the master password.
    pub fn needs_new_password(&self) -> bool {
        self.package.as_ref().is_some_and(|p| p.password.is_some())
    }

    /// Can be repeated after a wrong password.
    pub fn sign_in(&self, directory: &Path, password: &str) -> Result<Client, Error> {
        let package = self.package.as_ref().ok_or(Error::NotFound)?;
        if package.password.is_some() {
            check_password(password, &package.email)?;
        }
        let login = package.password.as_deref().map_or(password, String::as_str);
        let credential = Credential::Password(PasswordInput::new(&package.secret_key, login)?);
        let mut client = Client::add_device(
            directory,
            &self.server,
            &package.email,
            credential,
            |client| package.check(client),
        )?;
        client.sync()?;
        // The server could have answered differently before.
        for (id, head) in &package.vaults {
            let is_known = client
                .vaults
                .get(id)
                .is_some_and(|vault| vault.state.headers().any(|(hash, _)| hash == head));
            if !is_known {
                return Err(Error::VaultFork(*id));
            }
        }
        if let Some(account) = &package.password {
            client.state.account_password = Some(account.to_string());
            client.profile.password_kind = PasswordKind::Device;
        }
        client.protect(password, &package.secret_key)?;
        Ok(client)
    }
}
