use aws_lc_rs::signature::{
    self, RsaParameters, RsaPublicKeyComponents, UnparsedPublicKey, VerificationAlgorithm,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::{Error, decode};

const MAX_TOKEN: usize = 32 << 10;
/// Clocks may differ by this many seconds.
const TOLERANCE: u64 = 120;

/// Public keys of an identity provider.
#[derive(Debug, Clone)]
pub struct Keys(Vec<Key>);

#[derive(Debug, Clone, Deserialize)]
struct Key {
    kid: Option<String>,
    kty: String,
    #[serde(rename = "use")]
    purpose: Option<String>,
    alg: Option<String>,
    crv: Option<String>,
    n: Option<String>,
    e: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

impl Keys {
    /// Reads a JSON Web Key Set. Keys of unknown kinds are ignored.
    pub fn parse(json: &[u8]) -> Result<Keys, Error> {
        #[derive(Deserialize)]
        struct Set {
            keys: Vec<serde_json::Value>,
        }
        let set: Set = serde_json::from_slice(json).map_err(|_| Error::Response)?;
        let keys = set.keys.into_iter();
        let keys = keys.filter_map(|key| serde_json::from_value(key).ok());
        Ok(Keys(keys.collect()))
    }
}

impl Key {
    /// `None` if the key does not fit the algorithm. The algorithm in the token
    /// must not decide how a key is used.
    fn verify(&self, algorithm: &str, message: &[u8], signature: &[u8]) -> Option<bool> {
        if self.purpose.as_deref().is_some_and(|p| p != "sig")
            || self.alg.as_deref().is_some_and(|a| a != algorithm)
        {
            return None;
        }
        let field = |value: &Option<String>| decode(value.as_deref()?);
        let rsa = |parameters: &'static RsaParameters| {
            let key = RsaPublicKeyComponents {
                n: field(&self.n)?,
                e: field(&self.e)?,
            };
            Some(key.verify(parameters, message, signature).is_ok())
        };
        let raw = |algorithm: &'static dyn VerificationAlgorithm, key: Vec<u8>| {
            let key = UnparsedPublicKey::new(algorithm, key);
            Some(key.verify(message, signature).is_ok())
        };
        let point = || Some([vec![4], field(&self.x)?, field(&self.y)?].concat());
        match (self.kty.as_str(), self.crv.as_deref(), algorithm) {
            ("RSA", _, "RS256") => rsa(&signature::RSA_PKCS1_2048_8192_SHA256),
            ("RSA", _, "RS384") => rsa(&signature::RSA_PKCS1_2048_8192_SHA384),
            ("RSA", _, "RS512") => rsa(&signature::RSA_PKCS1_2048_8192_SHA512),
            ("RSA", _, "PS256") => rsa(&signature::RSA_PSS_2048_8192_SHA256),
            ("RSA", _, "PS384") => rsa(&signature::RSA_PSS_2048_8192_SHA384),
            ("RSA", _, "PS512") => rsa(&signature::RSA_PSS_2048_8192_SHA512),
            ("EC", Some("P-256"), "ES256") => raw(&signature::ECDSA_P256_SHA256_FIXED, point()?),
            ("EC", Some("P-384"), "ES384") => raw(&signature::ECDSA_P384_SHA384_FIXED, point()?),
            ("OKP", Some("Ed25519"), "EdDSA") => raw(&signature::ED25519, field(&self.x)?),
            _ => None,
        }
    }
}

/// What a token has to be for.
#[derive(Debug, Clone, Copy)]
pub struct Expected<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub nonce: &'a str,
    /// Current time in seconds since 1970.
    pub now: u64,
    /// How old the token may be, in seconds. It counts instead of the time that
    /// the provider has set, because a proof may be checked days later.
    pub max_age: u64,
}

/// Who has logged in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    /// Never changes for a person at one provider.
    pub subject: String,
    /// Both are chosen by the provider and may change.
    pub email: Option<String>,
    pub user_name: Option<String>,
}

impl Claims {
    /// What to show for this person.
    pub fn name(&self) -> &str {
        let name = self.email.as_ref().or(self.user_name.as_ref());
        name.unwrap_or(&self.subject)
    }
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: Option<String>,
    /// Extensions that have to be understood. There are none here.
    crit: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
struct Payload {
    iss: String,
    sub: String,
    aud: Audience,
    azp: Option<String>,
    iat: u64,
    nonce: Option<String>,
    email: Option<String>,
    /// Some providers send it as text.
    email_verified: Option<serde_json::Value>,
    preferred_username: Option<String>,
}

fn parse<T: DeserializeOwned>(part: &str) -> Result<T, Error> {
    let invalid = Error::InvalidToken("format");
    let json = decode(part).ok_or(invalid.clone())?;
    serde_json::from_slice(&json).map_err(|_| invalid)
}

/// Checks an ID token.
pub fn verify(token: &str, keys: &Keys, expected: &Expected) -> Result<Claims, Error> {
    let format = Error::InvalidToken("format");
    if token.len() > MAX_TOKEN {
        return Err(format);
    }
    let (message, signature) = token.rsplit_once('.').ok_or(format.clone())?;
    let (header, payload) = message.split_once('.').ok_or(format.clone())?;
    let signature = decode(signature).ok_or(format.clone())?;
    let header: Header = parse(header)?;
    if header.crit.is_some() {
        return Err(format);
    }

    let results: Vec<bool> = keys
        .0
        .iter()
        .filter(|key| header.kid.is_none() || key.kid == header.kid)
        .filter_map(|key| key.verify(&header.alg, message.as_bytes(), &signature))
        .collect();
    if results.is_empty() {
        return Err(Error::UnknownKey);
    }
    if !results.contains(&true) {
        return Err(Error::InvalidToken("signature"));
    }

    let payload: Payload = parse(payload)?;
    if payload.iss != expected.issuer {
        return Err(Error::InvalidToken("issuer"));
    }
    let is_audience = match &payload.aud {
        Audience::One(audience) => audience == expected.client_id,
        Audience::Many(audiences) => {
            audiences.iter().any(|a| a == expected.client_id)
                && (audiences.len() == 1 || payload.azp.is_some())
        }
    };
    if !is_audience || payload.azp.is_some_and(|azp| azp != expected.client_id) {
        return Err(Error::InvalidToken("audience"));
    }
    if payload.nonce.as_deref() != Some(expected.nonce) {
        return Err(Error::InvalidToken("nonce"));
    }
    if payload.iat > expected.now.saturating_add(TOLERANCE)
        || payload.iat.saturating_add(expected.max_age + TOLERANCE) < expected.now
    {
        return Err(Error::InvalidToken("time"));
    }
    if payload.sub.is_empty() {
        return Err(Error::InvalidToken("subject"));
    }
    let clean = |name: Option<String>| {
        let name = name?.trim().to_lowercase();
        (!name.is_empty()).then_some(name)
    };
    // Anyone could have entered it.
    let is_unverified = payload
        .email_verified
        .is_some_and(|v| v != true && v != "true");
    Ok(Claims {
        subject: payload.sub,
        email: clean(payload.email.filter(|_| !is_unverified)),
        user_name: clean(payload.preferred_username),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, RSA_PKCS1_SHA256,
    };
    use serde_json::{Value, json};

    use super::*;
    use crate::encode;

    const NOW: u64 = 1_800_000_000;

    struct Issuer {
        key: EcdsaKeyPair,
        keys: Keys,
    }

    fn payload() -> Value {
        json!({
            "iss": "https://id.example.org", "sub": "248289761001", "aud": "vault",
            "iat": NOW - 5, "exp": NOW + 300, "nonce": "n",
            "email": "Ada@Example.org", "preferred_username": "ada",
        })
    }

    fn expected() -> Expected<'static> {
        Expected {
            issuer: "https://id.example.org",
            client_id: "vault",
            nonce: "n",
            now: NOW,
            max_age: 600,
        }
    }

    #[test]
    fn unverified_addresses_are_ignored() {
        let issuer = Issuer::new();
        let name = |verified: Value| {
            let mut payload = payload();
            payload["email_verified"] = verified;
            let token = issuer.sign(json!({"alg": "ES256", "kid": "1"}), &payload);
            let claims = verify(&token, &issuer.keys, &expected()).unwrap();
            claims.name().to_owned()
        };
        assert_eq!(name(json!(true)), "ada@example.org");
        assert_eq!(name(json!("true")), "ada@example.org");
        assert_eq!(name(json!(false)), "ada");
        assert_eq!(name(json!("false")), "ada");
    }

    impl Issuer {
        fn new() -> Issuer {
            let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
            let point = key.public_key().as_ref();
            let set = json!({"keys": [
                {"kty": "unknown", "kid": 7},
                {"kty": "EC", "crv": "P-256", "kid": "1", "use": "sig",
                 "x": encode(&point[1..33]), "y": encode(&point[33..])},
            ]});
            let keys = Keys::parse(set.to_string().as_bytes()).unwrap();
            Issuer { key, keys }
        }

        fn sign(&self, header: Value, payload: &Value) -> String {
            let message = format!(
                "{}.{}",
                encode(header.to_string().as_bytes()),
                encode(payload.to_string().as_bytes())
            );
            let signature = self.key.sign(&SystemRandom::new(), message.as_bytes());
            format!("{message}.{}", encode(signature.unwrap().as_ref()))
        }

        fn check(&self, payload: &Value) -> Result<Claims, Error> {
            let token = self.sign(json!({"alg": "ES256", "kid": "1"}), payload);
            verify(&token, &self.keys, &expected())
        }
    }

    #[test]
    fn valid_tokens_name_the_person() {
        let claims = Issuer::new().check(&payload()).unwrap();
        assert_eq!(claims.subject, "248289761001");
        assert_eq!(claims.name(), "ada@example.org");
        assert_eq!(claims.user_name.as_deref(), Some("ada"));
    }

    #[test]
    fn every_claim_is_checked() {
        let issuer = Issuer::new();
        let changes = [
            ("iss", json!("https://other.example.org")),
            ("aud", json!("other")),
            ("aud", json!(["vault", "other"])),
            ("azp", json!("other")),
            ("nonce", json!("m")),
            ("nonce", json!(null)),
            ("iat", json!(NOW - 1000)),
            ("iat", json!(NOW + 1000)),
            ("sub", json!("")),
        ];
        for (name, value) in changes {
            let mut payload = payload();
            payload[name] = value.clone();
            let result = issuer.check(&payload);
            assert!(
                matches!(result, Err(Error::InvalidToken(_))),
                "{name} {value}"
            );
        }
        let mut several = payload();
        several["aud"] = json!(["vault", "other"]);
        several["azp"] = json!("vault");
        assert!(issuer.check(&several).is_ok());
    }

    #[test]
    fn signatures_are_checked() {
        let issuer = Issuer::new();
        let header = json!({"alg": "ES256", "kid": "1"});
        let foreign = Issuer::new().sign(header.clone(), &payload());
        assert_eq!(
            verify(&foreign, &issuer.keys, &expected()),
            Err(Error::InvalidToken("signature"))
        );
        // Tokens cannot choose how their key is used.
        for header in [
            json!({"alg": "none"}),
            json!({"alg": "HS256", "kid": "1"}),
            json!({"alg": "RS256", "kid": "1"}),
            json!({"alg": "ES256", "kid": "2"}),
        ] {
            let token = issuer.sign(header, &payload());
            assert_eq!(
                verify(&token, &issuer.keys, &expected()),
                Err(Error::UnknownKey)
            );
        }
        let token = issuer.sign(json!({"alg": "ES256", "crit": ["b64"]}), &payload());
        assert!(verify(&token, &issuer.keys, &expected()).is_err());
        let token = issuer.sign(header, &payload());
        let (message, _) = token.rsplit_once('.').unwrap();
        assert!(verify(&format!("{message}."), &issuer.keys, &expected()).is_err());
        assert!(verify("a.b", &issuer.keys, &expected()).is_err());
    }

    #[test]
    fn rsa_keys_work() {
        let pair = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        // A sequence of the modulus with a leading zero, and 65537.
        let public = pair.public_key();
        let set = json!({"keys": [{
            "kty": "RSA", "alg": "RS256",
            "n": encode(&public.as_ref()[9..265]),
            "e": encode(&[1, 0, 1]),
        }]});
        let keys = Keys::parse(set.to_string().as_bytes()).unwrap();
        let header = json!({"alg": "RS256"}).to_string();
        let message = format!(
            "{}.{}",
            encode(header.as_bytes()),
            encode(payload().to_string().as_bytes())
        );
        let mut signature = vec![0; pair.public_modulus_len()];
        pair.sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            message.as_bytes(),
            &mut signature,
        )
        .unwrap();
        let token = format!("{message}.{}", encode(&signature));
        assert!(verify(&token, &keys, &expected()).is_ok());
    }
}
