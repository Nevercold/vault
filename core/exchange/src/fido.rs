use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use vault_model::Passkey;
use zeroize::Zeroizing;

/// A passkey in the format of Bitwarden.
#[derive(Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Credential {
    /// A UUID, or `b64.` and base64.
    credential_id: String,
    key_type: String,
    key_algorithm: String,
    key_curve: String,
    /// PKCS #8 in base64
    key_value: String,
    rp_id: String,
    user_handle: Option<String>,
    user_name: Option<String>,
    counter: String,
    rp_name: Option<String>,
    user_display_name: Option<String>,
    discoverable: String,
    creation_date: Option<String>,
}

fn decode(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text.trim_end_matches('=')).ok()
}

impl Credential {
    pub fn new(passkey: &Passkey) -> Credential {
        let id = &passkey.credential_id;
        let credential_id = match <[u8; 16]>::try_from(id.as_slice()) {
            Ok(id) => crate::uuid(id),
            Err(_) => format!("b64.{}", URL_SAFE_NO_PAD.encode(id)),
        };
        let created = i128::from(passkey.created_at) * 1_000_000;
        Credential {
            credential_id,
            key_type: "public-key".into(),
            key_algorithm: "ECDSA".into(),
            key_curve: "P-256".into(),
            key_value: URL_SAFE_NO_PAD.encode(&*passkey.key),
            rp_id: passkey.rp_id.clone(),
            user_handle: Some(URL_SAFE_NO_PAD.encode(&passkey.user_handle)),
            user_name: Some(passkey.user_name.clone()),
            counter: "0".into(),
            rp_name: Some(passkey.rp_id.clone()),
            user_display_name: Some(passkey.display_name.clone()),
            discoverable: "true".into(),
            creation_date: OffsetDateTime::from_unix_timestamp_nanos(created)
                .ok()
                .and_then(|date| date.format(&Rfc3339).ok()),
        }
    }

    /// Returns `None` if the key is damaged or of an unsupported type.
    pub fn passkey(&self) -> Option<Passkey> {
        let credential_id = match self.credential_id.strip_prefix("b64.") {
            Some(id) => decode(id)?,
            None => {
                let digits = self.credential_id.replace('-', "");
                if digits.len() != 32 {
                    return None;
                }
                let id = u128::from_str_radix(&digits, 16).ok()?;
                id.to_be_bytes().to_vec()
            }
        };
        let created = self
            .creation_date
            .as_deref()
            .and_then(|date| OffsetDateTime::parse(date, &Rfc3339).ok())
            .and_then(|date| u64::try_from(date.unix_timestamp_nanos() / 1_000_000).ok());
        let passkey = Passkey {
            credential_id,
            rp_id: self.rp_id.clone(),
            user_name: self.user_name.clone().unwrap_or_default(),
            display_name: self.user_display_name.clone().unwrap_or_default(),
            user_handle: decode(self.user_handle.as_deref().unwrap_or_default())?,
            key: Zeroizing::new(decode(&self.key_value)?),
            created_at: created.unwrap_or_default(),
        };
        passkey.attestation().ok()?;
        Some(passkey)
    }
}
