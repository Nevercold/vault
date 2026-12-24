//! Import from other password managers, and export.
//!
//! Exports use the JSON format of Bitwarden, because most password managers
//! can read it.

mod bitwarden;
mod fido;
mod table;

use std::io::{Read, Write};

use age::secrecy::SecretString;
use vault_model::{Item, Passkey};
use vault_state::cbor::{Value, record};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("unknown file format")]
    UnknownFormat,
    #[error("this export is encrypted, create one without encryption")]
    Encrypted,
    #[error("wrong password")]
    WrongPassword,
    #[error("the file is damaged: {0}")]
    Damaged(String),
    #[error(transparent)]
    Crypto(#[from] vault_crypto::Error),
}

/// How a URL is matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlRule {
    ExactHost = 0,
    Domain = 1,
    Regex = 2,
}

/// Fields of an item that does not exist yet.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Draft {
    pub fields: Vec<(String, Value)>,
}

fn random_name(prefix: &str) -> Result<String, Error> {
    let id: [u8; 16] = vault_crypto::random()?;
    let id: String = id.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("{prefix}.{id}"))
}

fn uuid(bytes: [u8; 16]) -> String {
    let bytes = u128::from_be_bytes(bytes);
    format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        bytes >> 96,
        bytes >> 80 & 0xffff,
        bytes >> 64 & 0xffff,
        bytes >> 48 & 0xffff,
        bytes & 0xffff_ffff_ffff
    )
}

impl Draft {
    pub fn new(kind: &str, title: &str) -> Draft {
        let mut draft = Draft::default();
        draft.text("type", kind);
        draft.text("title", if title.is_empty() { "Untitled" } else { title });
        draft
    }

    /// Ignores empty values.
    pub fn text(&mut self, name: &str, value: &str) {
        if !value.is_empty() {
            self.fields.push((name.into(), Value::Text(value.into())));
        }
    }

    pub fn url(&mut self, url: &str, rule: UrlRule) -> Result<(), Error> {
        if !url.is_empty() {
            let value = record([Value::Text(url.into()), Value::Uint(rule as u64)]);
            self.fields.push((random_name("url")?, value));
        }
        Ok(())
    }

    pub fn custom(&mut self, label: &str, value: &str, hidden: bool) -> Result<(), Error> {
        if !value.is_empty() {
            let value = record([
                Value::Text(label.into()),
                Value::Text(value.into()),
                Value::Uint(hidden.into()),
            ]);
            self.fields.push((random_name("custom")?, value));
        }
        Ok(())
    }

    /// Ignores a passkey that is already there, because an item can't have it
    /// twice.
    pub fn passkey(&mut self, passkey: &Passkey) {
        let name = passkey.field_name();
        if self.fields.iter().all(|(other, _)| *other != name) {
            self.fields.push((name, passkey.to_value()));
        }
    }

    pub fn tag(&mut self, name: &str) {
        if !name.is_empty() {
            let field = (format!("tag.{name}"), Value::Text(String::new()));
            self.fields.push(field);
        }
    }
}

/// Items from a file, and how many entries could not be used.
#[derive(Debug, Default)]
pub struct Import {
    pub drafts: Vec<Draft>,
    pub skipped: usize,
}

/// Reads an unencrypted Bitwarden export or a CSV file with column names.
pub fn import(contents: &[u8]) -> Result<Import, Error> {
    let contents = contents.strip_prefix(b"\xef\xbb\xbf").unwrap_or(contents);
    if contents.starts_with(b"age-encryption.org/") {
        return Err(Error::Encrypted);
    }
    match contents.iter().find(|b| !b.is_ascii_whitespace()) {
        Some(b'{') => bitwarden::read(contents),
        Some(_) => table::read(contents),
        None => Err(Error::UnknownFormat),
    }
}

/// All items in an unprotected file.
pub fn export_plain<'a>(
    items: impl Iterator<Item = &'a Item>,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    bitwarden::write(items)
}

/// Like [`export_plain`], encrypted with a password. The result is a regular
/// age file, so it can be opened without this program.
pub fn export_encrypted<'a>(
    items: impl Iterator<Item = &'a Item>,
    password: &str,
) -> Result<Vec<u8>, Error> {
    let plain = export_plain(items)?;
    let damaged = |e: std::io::Error| Error::Damaged(e.to_string());
    let mut encrypted = Vec::new();
    let mut writer = age::Encryptor::with_user_passphrase(SecretString::from(password.to_owned()))
        .wrap_output(&mut encrypted)
        .map_err(damaged)?;
    writer.write_all(&plain).map_err(damaged)?;
    writer.finish().map_err(damaged)?;
    Ok(encrypted)
}

pub fn import_encrypted(contents: &[u8], password: &str) -> Result<Import, Error> {
    let identity = age::scrypt::Identity::new(SecretString::from(password.to_owned()));
    let mut plain = Zeroizing::new(Vec::new());
    age::Decryptor::new(contents)
        .map_err(|e| Error::Damaged(e.to_string()))?
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|_| Error::WrongPassword)?
        .read_to_end(&mut plain)
        .map_err(|e| Error::Damaged(e.to_string()))?;
    import(&plain)
}
