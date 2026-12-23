use vault_client::{Attachment, Item, Passkey, Value};
use vault_state::cbor::record;

/// How a URL is matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum UrlRule {
    ExactHost,
    Domain,
    Regex,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FieldValue {
    Text {
        text: String,
    },
    Url {
        url: String,
        rule: UrlRule,
    },
    Custom {
        label: String,
        text: String,
        hidden: bool,
    },
    Tag {
        name: String,
    },
    /// The private key stays in the library. These fields can be removed, but
    /// not written.
    Passkey {
        credential_id: Vec<u8>,
        rp_id: String,
        user_name: String,
        user_handle: Vec<u8>,
        /// Milliseconds since 1970, or 0 if unknown.
        created_at: u64,
    },
    /// Can be removed, but not written. See [`crate::Session::add_attachment`].
    Attachment {
        file_name: String,
        /// Bytes.
        size: u64,
    },
}

/// A field of an item. The names are described in `spec/items.md`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Field {
    pub name: String,
    pub value: FieldValue,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VaultItem {
    pub id: String,
    pub vault_id: String,
    pub kind: String,
    pub title: String,
    /// All fields this version understands, except for type and title.
    pub fields: Vec<Field>,
    /// Milliseconds since 1970 if the item was deleted.
    pub deleted_at: Option<u64>,
}

impl VaultItem {
    pub(crate) fn new(vault_id: &[u8], id: &[u8], item: &Item, deleted_at: Option<u64>) -> Self {
        let text = |name| item.text(name).unwrap_or_default().to_owned();
        VaultItem {
            id: crate::to_hex(id),
            vault_id: crate::to_hex(vault_id),
            kind: text("type"),
            title: text("title"),
            fields: item
                .fields()
                .filter(|(name, _)| !matches!(*name, "type" | "title"))
                .filter_map(|(name, value)| {
                    Some(Field {
                        name: name.to_owned(),
                        value: FieldValue::decode(name, value)?,
                    })
                })
                .collect(),
            deleted_at,
        }
    }
}

impl FieldValue {
    fn decode(name: &str, value: &Value) -> Option<FieldValue> {
        if let Some(tag) = name.strip_prefix("tag.") {
            return Some(FieldValue::Tag { name: tag.into() });
        }
        if name.starts_with("url.") {
            let [Value::Text(url), Value::Uint(rule)] = value.clone().fields().ok()? else {
                return None;
            };
            let rule = match rule {
                0 => UrlRule::ExactHost,
                1 => UrlRule::Domain,
                2 => UrlRule::Regex,
                _ => return None,
            };
            return Some(FieldValue::Url { url, rule });
        }
        if name.starts_with("custom.") {
            let [Value::Text(label), Value::Text(text), Value::Uint(hidden)] =
                value.clone().fields().ok()?
            else {
                return None;
            };
            let hidden = hidden == 1;
            return Some(FieldValue::Custom {
                label,
                text,
                hidden,
            });
        }
        if name.starts_with("passkey.") {
            let passkey = Passkey::from_field(name, value)?;
            return Some(FieldValue::Passkey {
                credential_id: passkey.credential_id,
                rp_id: passkey.rp_id,
                user_name: passkey.user_name,
                user_handle: passkey.user_handle,
                created_at: passkey.created_at,
            });
        }
        if Attachment::is_field(name) {
            let attachment = Attachment::from_field(name, value)?;
            return Some(FieldValue::Attachment {
                file_name: attachment.name,
                size: attachment.size,
            });
        }
        match value {
            Value::Text(text) => Some(FieldValue::Text { text: text.clone() }),
            _ => None,
        }
    }

    /// Returns `None` for fields that cannot be written.
    pub(crate) fn encode(&self) -> Option<Value> {
        Some(match self {
            FieldValue::Text { text } => Value::Text(text.clone()),
            FieldValue::Url { url, rule } => {
                let rule = match rule {
                    UrlRule::ExactHost => 0,
                    UrlRule::Domain => 1,
                    UrlRule::Regex => 2,
                };
                record([Value::Text(url.clone()), Value::Uint(rule)])
            }
            FieldValue::Custom {
                label,
                text,
                hidden,
            } => record([
                Value::Text(label.clone()),
                Value::Text(text.clone()),
                Value::Uint((*hidden).into()),
            ]),
            FieldValue::Tag { .. } => Value::Text(String::new()),
            FieldValue::Passkey { .. } | FieldValue::Attachment { .. } => return None,
        })
    }
}
