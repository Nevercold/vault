//! Sends a package from one device of a user to a new one. Implements section
//! 8 of `spec/keys.md`.

use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use vault_state::Id;
use vault_state::cbor::{Value, record};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::kem::{self, DecryptionKey, Sealed};
use crate::keys::random;
use crate::text::{decode, encode};
use crate::{Error, Level};

const INFO: &[u8] = b"vault/v1/pairing";
const TAG: usize = 32;

/// 80 bits that the user carries from one device to the other.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PairingCode([u8; 10]);

impl PairingCode {
    pub fn generate() -> Result<Self, Error> {
        Ok(PairingCode(random()?))
    }

    /// Four groups of four characters.
    pub fn to_text(&self) -> Zeroizing<String> {
        encode(&self.0)
    }

    /// Accepts the same variations as [`crate::SecretKey::from_text`].
    pub fn from_text(text: &str) -> Result<Self, Error> {
        let bytes = decode(text)?;
        let code = bytes.as_slice().try_into().map_err(|_| Error::KeyText)?;
        Ok(PairingCode(code))
    }
}

/// What both devices derive from the code, and the messages so far.
struct Channel {
    id: Id,
    key: Zeroizing<[u8; 32]>,
    transcript: Vec<Value>,
}

impl Channel {
    fn new(code: &PairingCode) -> Result<Self, Error> {
        let mut derived = Zeroizing::new([0; 48]);
        // Codes are only valid for minutes, so the lower level is enough.
        Level::One.stretch(&code.0, b"vault/v1/pairing", derived.as_mut_slice())?;
        let (id, key) = derived.split_first_chunk().ok_or(Error::Stretching)?;
        Ok(Channel {
            id: *id,
            key: Zeroizing::new(key.try_into().map_err(|_| Error::Stretching)?),
            transcript: Vec::new(),
        })
    }

    /// The tag covers all messages up to this one.
    fn mac(&self) -> Result<Hmac<Sha256>, Error> {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(self.key.as_slice()).map_err(|_| Error::Protocol)?;
        mac.update(&Value::Array(self.transcript.clone()).encode());
        Ok(mac)
    }

    fn send(&mut self, payload: Vec<u8>) -> Result<Vec<u8>, Error> {
        self.transcript.push(Value::Bytes(payload.clone()));
        let tag = self.mac()?.finalize().into_bytes();
        Ok([payload.as_slice(), tag.as_slice()].concat())
    }

    fn receive(&mut self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let length = message.len().checked_sub(TAG).ok_or(Error::Protocol)?;
        let (payload, tag) = message.split_at(length);
        self.transcript.push(Value::Bytes(payload.to_vec()));
        if self.mac()?.verify_slice(tag).is_err() {
            self.transcript.pop();
            return Err(Error::Protocol);
        }
        Ok(payload.to_vec())
    }

    fn context(&self) -> Vec<u8> {
        Value::Array(self.transcript.clone()).encode()
    }

    /// Six digits that depend on all messages.
    fn check_number(&self) -> String {
        let digest: [u8; 32] = Sha256::new()
            .chain_update(b"vault/v1/pairing/number\0")
            .chain_update(self.context())
            .finalize()
            .into();
        let number = digest
            .iter()
            .take(8)
            .fold(0u64, |n, b| n << 8 | u64::from(*b));
        format!("{:06}", number % 1_000_000)
    }
}

/// Without it, someone who knows the code could try keys until the check
/// numbers of both devices are the same. The opening is a nonce and the key
/// that signs the package.
fn commitment(opening: &[u8]) -> Vec<u8> {
    Sha256::new()
        .chain_update(b"vault/v1/pairing/commitment\0")
        .chain_update(opening)
        .finalize()
        .to_vec()
}

/// What the first device signs. `context` are all messages before.
fn package_message(context: &[u8], sealed: &Sealed) -> Vec<u8> {
    let signed = Value::Array(vec![
        Value::Text("vault/v1/pairing/package".into()),
        Value::Bytes(context.to_vec()),
        Value::Bytes(sealed.encapsulated.clone()),
        Value::Bytes(sealed.ciphertext.clone()),
    ]);
    signed.encode()
}

/// The device that is signed in.
pub struct PairingSender {
    channel: Channel,
    opening: Vec<u8>,
    key: SigningKey,
    recipient: Option<Vec<u8>>,
}

impl PairingSender {
    /// Returns the first message.
    pub fn new(code: &PairingCode) -> Result<(Self, Vec<u8>), Error> {
        let mut channel = Channel::new(code)?;
        let key = SigningKey::from_bytes(&Zeroizing::new(random()?));
        let nonce: [u8; 32] = random()?;
        let opening = [nonce, key.verifying_key().to_bytes()].concat();
        let message = channel.send(commitment(&opening))?;
        let sender = PairingSender {
            channel,
            opening,
            key,
            recipient: None,
        };
        Ok((sender, message))
    }

    /// Identifies the exchange on the server.
    pub fn id(&self) -> &Id {
        &self.channel.id
    }

    /// Takes the key of the new device. Returns the next message and the
    /// check number the user has to compare.
    pub fn receive_key(&mut self, message: &[u8]) -> Result<(Vec<u8>, String), Error> {
        self.recipient = Some(self.channel.receive(message)?);
        let message = self.channel.send(self.opening.clone())?;
        Ok((message, self.channel.check_number()))
    }

    /// Encrypts the package. Only call this after the user has confirmed the
    /// check number.
    pub fn seal(&mut self, package: &[u8]) -> Result<Vec<u8>, Error> {
        let recipient = self.recipient.as_ref().ok_or(Error::Encrypt)?;
        let context = self.channel.context();
        let sealed = kem::seal(recipient, INFO, package, &context)?;
        let signature = self.key.sign(&package_message(&context, &sealed));
        let sealed = record([
            Value::Bytes(sealed.encapsulated),
            Value::Bytes(sealed.ciphertext),
            Value::Bytes(signature.to_bytes().to_vec()),
        ]);
        self.channel.send(sealed.encode())
    }
}

/// The device that is being set up.
pub struct PairingReceiver {
    channel: Channel,
    commitment: Vec<u8>,
    sender: Option<VerifyingKey>,
    key: DecryptionKey,
}

impl PairingReceiver {
    pub fn new(code: &PairingCode) -> Result<Self, Error> {
        Ok(PairingReceiver {
            channel: Channel::new(code)?,
            commitment: Vec::new(),
            sender: None,
            key: DecryptionKey::generate()?,
        })
    }

    pub fn id(&self) -> &Id {
        &self.channel.id
    }

    /// Takes the first message and answers with a new public key.
    pub fn start(&mut self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.commitment = self.channel.receive(message)?;
        self.channel.send(self.key.public_key()?)
    }

    /// Returns the check number.
    pub fn receive_opening(&mut self, message: &[u8]) -> Result<String, Error> {
        let opening = self.channel.receive(message)?;
        let (_, key) = opening.split_first_chunk::<32>().ok_or(Error::Protocol)?;
        if commitment(&opening) != self.commitment {
            return Err(Error::Protocol);
        }
        let key = key.try_into().map_err(|_| Error::Protocol)?;
        self.sender = Some(VerifyingKey::from_bytes(key).map_err(|_| Error::Protocol)?);
        Ok(self.channel.check_number())
    }

    /// Everyone who has seen the code can encrypt a package. The signature
    /// shows that it is from the device with the same check number.
    pub fn open(&mut self, message: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let context = self.channel.context();
        let sender = self.sender.as_ref().ok_or(Error::Protocol)?;
        let [encapsulated, ciphertext, signature] =
            Value::decode(&self.channel.receive(message)?)?.fields()?;
        let sealed = Sealed {
            encapsulated: encapsulated.bytes()?,
            ciphertext: ciphertext.bytes()?,
        };
        let signature = Signature::from_bytes(&signature.fixed()?);
        sender
            .verify_strict(&package_message(&context, &sealed), &signature)
            .map_err(|_| Error::Protocol)?;
        self.key.open(&sealed, INFO, &context)
    }
}

impl fmt::Debug for PairingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairingCode(..)")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn packages_reach_the_new_device() {
        let code = PairingCode::generate().unwrap();
        let text = code.to_text();
        assert_eq!(text.len(), 19);
        let typed = PairingCode::from_text(&text.to_lowercase().replace('-', "")).unwrap();

        let (mut sender, first) = PairingSender::new(&code).unwrap();
        let mut receiver = PairingReceiver::new(&typed).unwrap();
        assert_eq!(sender.id(), receiver.id());
        assert!(sender.seal(b"too early").is_err());

        let key = receiver.start(&first).unwrap();
        let (nonce, number) = sender.receive_key(&key).unwrap();
        assert_eq!(receiver.receive_opening(&nonce).unwrap(), number);
        assert_eq!(number.len(), 6);
        let package = sender.seal(b"package").unwrap();
        assert_eq!(receiver.open(&package).unwrap().as_slice(), b"package");
    }

    #[test]
    fn changed_messages_are_rejected() {
        let code = PairingCode::from_text("0000-0000-0000-0000").unwrap();
        let (mut sender, first) = PairingSender::new(&code).unwrap();
        let mut receiver = PairingReceiver::new(&code).unwrap();
        let mut key = receiver.start(&first).unwrap();
        key[5] ^= 1;
        assert_eq!(sender.receive_key(&key).err(), Some(Error::Protocol));
        assert_eq!(receiver.start(b"short").err(), Some(Error::Protocol));
        assert!(PairingCode::from_text("0000-0000").is_err());
    }

    #[test]
    fn someone_with_the_code_cannot_choose_the_nonce_later() {
        let code = PairingCode::from_text("0000-0000-0000-0000").unwrap();
        let mut receiver = PairingReceiver::new(&code).unwrap();
        let mut attacker = Channel::new(&code).unwrap();
        let first = attacker.send(commitment(&[1; 32])).unwrap();
        let key = receiver.start(&first).unwrap();
        attacker.receive(&key).unwrap();
        let nonce = attacker.send(vec![2; 32]).unwrap();
        assert_eq!(
            receiver.receive_opening(&nonce).err(),
            Some(Error::Protocol)
        );
    }

    #[test]
    fn someone_with_the_code_cannot_replace_the_package() {
        let code = PairingCode::from_text("0000-0000-0000-0000").unwrap();
        let (mut sender, first) = PairingSender::new(&code).unwrap();
        let mut receiver = PairingReceiver::new(&code).unwrap();
        let key = receiver.start(&first).unwrap();
        let (opening, _) = sender.receive_key(&key).unwrap();
        receiver.receive_opening(&opening).unwrap();

        // The attacker has read everything so far.
        let mut channel = Channel::new(&code).unwrap();
        for message in [&first, &key, &opening] {
            channel.receive(message).unwrap();
        }
        let mut attacker = PairingSender {
            recipient: Some(key[..key.len() - TAG].to_vec()),
            channel,
            opening: Vec::new(),
            key: SigningKey::from_bytes(&[1; 32]),
        };
        let forged = attacker.seal(b"forged").unwrap();
        assert_eq!(receiver.open(&forged).err(), Some(Error::Protocol));
    }
}
