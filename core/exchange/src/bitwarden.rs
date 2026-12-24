use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use vault_model::{Item, Passkey};
use vault_state::cbor::Value;
use zeroize::Zeroizing;

use crate::fido::Credential;
use crate::{Draft, Error, Import, UrlRule, uuid};

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct File {
    encrypted: bool,
    folders: Vec<Folder>,
    /// Exports of organizations have these instead of folders.
    #[serde(skip_serializing)]
    collections: Vec<Folder>,
    items: Vec<Entry>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Folder {
    id: String,
    name: String,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Entry {
    id: Option<String>,
    folder_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    collection_ids: Option<Vec<String>>,
    #[serde(rename = "type")]
    kind: u8,
    name: Option<String>,
    notes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fields: Option<Vec<Custom>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    login: Option<Login>,
    #[serde(skip_serializing_if = "Option::is_none")]
    card: Option<BTreeMap<String, Option<String>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity: Option<BTreeMap<String, Option<String>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssh_key: Option<BTreeMap<String, Option<String>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secure_note: Option<serde_json::Value>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Custom {
    name: Option<String>,
    value: Option<String>,
    #[serde(rename = "type")]
    kind: u8,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Login {
    uris: Option<Vec<Uri>>,
    username: Option<String>,
    password: Option<String>,
    totp: Option<String>,
    fido2_credentials: Option<Vec<Credential>>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Uri {
    #[serde(rename = "match")]
    rule: Option<u8>,
    uri: Option<String>,
}

const LOGIN: u8 = 1;
const NOTE: u8 = 2;
const CARD: u8 = 3;
const IDENTITY: u8 = 4;
const SSH_KEY: u8 = 5;

const HIDDEN: u8 = 1;

const MATCH_DOMAIN: u8 = 0;
const MATCH_HOST: u8 = 1;
const MATCH_REGEX: u8 = 4;

/// Names in the file and in our items.
const CARD_FIELDS: &[(&str, &str)] = &[
    ("cardholderName", "cc-name"),
    ("number", "cc-number"),
    ("expMonth", "cc-exp-month"),
    ("expYear", "cc-exp-year"),
    ("code", "cc-csc"),
    ("brand", "cc-type"),
];

const IDENTITY_FIELDS: &[(&str, &str)] = &[
    ("title", "honorific-prefix"),
    ("firstName", "given-name"),
    ("middleName", "additional-name"),
    ("lastName", "family-name"),
    ("company", "organization"),
    ("address1", "address-line1"),
    ("address2", "address-line2"),
    ("address3", "address-line3"),
    ("city", "address-level2"),
    ("state", "address-level1"),
    ("postalCode", "postal-code"),
    ("country", "country"),
    ("email", "email"),
    ("phone", "tel"),
    ("username", "username"),
];

const SSH_FIELDS: &[(&str, &str)] = &[
    ("privateKey", "private-key"),
    ("publicKey", "public-key"),
    ("keyFingerprint", "fingerprint"),
];

type Fields = BTreeMap<String, Option<String>>;

fn read_fields(draft: &mut Draft, fields: &Fields, names: &[(&str, &str)]) -> Result<(), Error> {
    for (name, value) in fields {
        let value = value.as_deref().unwrap_or_default();
        match names.iter().find(|(theirs, _)| theirs == name) {
            Some((_, ours)) => draft.text(ours, value),
            None => draft.custom(name, value, true)?,
        }
    }
    Ok(())
}

pub(crate) fn read(contents: &[u8]) -> Result<Import, Error> {
    let json: serde_json::Value =
        serde_json::from_slice(contents).map_err(|e| Error::Damaged(e.to_string()))?;
    if json.get("encrypted") == Some(&serde_json::Value::Bool(true)) {
        return Err(Error::Encrypted);
    }
    if !json.get("items").is_some_and(serde_json::Value::is_array) {
        return Err(Error::UnknownFormat);
    }
    let file: File = serde_json::from_value(json).map_err(|e| Error::Damaged(e.to_string()))?;
    let folders: BTreeMap<&str, &str> = file
        .folders
        .iter()
        .chain(&file.collections)
        .map(|f| (f.id.as_str(), f.name.as_str()))
        .collect();

    let mut import = Import::default();
    for entry in &file.items {
        let kind = match entry.kind {
            LOGIN => "login",
            NOTE => "note",
            CARD => "card",
            IDENTITY => "identity",
            SSH_KEY => "ssh_key",
            _ => {
                import.skipped += 1;
                continue;
            }
        };
        let mut draft = Draft::new(kind, entry.name.as_deref().unwrap_or_default());
        draft.text("notes", entry.notes.as_deref().unwrap_or_default());
        if let Some(login) = &entry.login {
            draft.text("username", login.username.as_deref().unwrap_or_default());
            draft.text("password", login.password.as_deref().unwrap_or_default());
            draft.text("totp", login.totp.as_deref().unwrap_or_default());
            for uri in login.uris.iter().flatten() {
                // A pattern from a file could match any site, so only the
                // user can turn that on.
                let rule = match uri.rule {
                    Some(MATCH_DOMAIN) => UrlRule::Domain,
                    Some(MATCH_REGEX) => continue,
                    _ => UrlRule::ExactHost,
                };
                draft.url(uri.uri.as_deref().unwrap_or_default(), rule)?;
            }
            for credential in login.fido2_credentials.iter().flatten() {
                match credential.passkey() {
                    Some(passkey) => draft.passkey(&passkey),
                    None => import.skipped += 1,
                }
            }
        }
        for (fields, names) in [
            (&entry.card, CARD_FIELDS),
            (&entry.identity, IDENTITY_FIELDS),
            (&entry.ssh_key, SSH_FIELDS),
        ] {
            read_fields(&mut draft, fields.as_ref().unwrap_or(&Fields::new()), names)?;
        }
        for field in entry.fields.iter().flatten() {
            draft.custom(
                field.name.as_deref().unwrap_or_default(),
                field.value.as_deref().unwrap_or_default(),
                field.kind == HIDDEN,
            )?;
        }
        let tags = entry
            .folder_id
            .iter()
            .chain(entry.collection_ids.iter().flatten());
        for id in tags {
            draft.tag(folders.get(id.as_str()).copied().unwrap_or_default());
        }
        import.drafts.push(draft);
    }
    Ok(import)
}

pub(crate) fn write<'a>(
    items: impl Iterator<Item = &'a Item>,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut file = File::default();
    for item in items {
        let mut entry = Entry {
            id: Some(random_uuid()?),
            name: item.text("title").map(str::to_owned),
            notes: item.text("notes").map(str::to_owned),
            ..Entry::default()
        };
        let mut used = vec!["type", "title", "notes"];
        let mut pick = |names: &[(&str, &'static str)]| -> Fields {
            names
                .iter()
                .map(|(theirs, ours)| {
                    used.push(ours);
                    ((*theirs).to_owned(), item.text(ours).map(str::to_owned))
                })
                .collect()
        };
        match item.text("type") {
            Some("note") => {
                entry.kind = NOTE;
                entry.secure_note = Some(serde_json::json!({ "type": 0 }));
            }
            Some("card") => {
                entry.kind = CARD;
                entry.card = Some(pick(CARD_FIELDS));
            }
            Some("identity" | "address") => {
                entry.kind = IDENTITY;
                entry.identity = Some(pick(IDENTITY_FIELDS));
            }
            Some("ssh_key") => {
                entry.kind = SSH_KEY;
                entry.ssh_key = Some(pick(SSH_FIELDS));
            }
            _ => {
                entry.kind = LOGIN;
                used.extend(["username", "password", "totp"]);
                entry.login = Some(Login {
                    uris: Some(uris(item)),
                    username: item.text("username").map(str::to_owned),
                    password: item.text("password").map(str::to_owned),
                    totp: item.text("totp").map(str::to_owned),
                    fido2_credentials: Some(
                        item.fields()
                            .filter_map(|(name, value)| Passkey::from_field(name, value))
                            .map(|passkey| Credential::new(&passkey))
                            .collect(),
                    ),
                });
            }
        }

        let mut custom = Vec::new();
        for (name, value) in item.fields() {
            if let Some(tag) = name.strip_prefix("tag.") {
                entry.folder_id = Some(folder(&mut file.folders, tag)?);
            } else if let Some((label, value, hidden)) = custom_field(name, value) {
                custom.push(Custom {
                    name: Some(label),
                    value: Some(value),
                    kind: if hidden { HIDDEN } else { 0 },
                });
            } else if let Value::Text(text) = value
                && !used.contains(&name)
            {
                // Fields without an equivalent are kept under their own name.
                custom.push(Custom {
                    name: Some(name.to_owned()),
                    value: Some(text.clone()),
                    kind: HIDDEN,
                });
            }
        }
        entry.fields = Some(custom);
        file.items.push(entry);
    }
    serde_json::to_vec_pretty(&file)
        .map(Zeroizing::new)
        .map_err(|e| Error::Damaged(e.to_string()))
}

fn random_uuid() -> Result<String, Error> {
    let mut bytes = u128::from_be_bytes(vault_crypto::random()?);
    // Version 4, variant 1
    bytes = bytes & !(0xf << 76) | 4 << 76;
    bytes = bytes & !(0x3 << 62) | 2 << 62;
    Ok(uuid(bytes.to_be_bytes()))
}

fn folder(folders: &mut Vec<Folder>, name: &str) -> Result<String, Error> {
    if let Some(folder) = folders.iter().find(|f| f.name == name) {
        return Ok(folder.id.clone());
    }
    let id = random_uuid()?;
    folders.push(Folder {
        id: id.clone(),
        name: name.to_owned(),
    });
    Ok(id)
}

fn uris(item: &Item) -> Vec<Uri> {
    item.fields()
        .filter(|(name, _)| name.starts_with("url."))
        .filter_map(|(_, value)| {
            let [Value::Text(url), Value::Uint(rule)] = value.clone().fields().ok()? else {
                return None;
            };
            let rule = match rule {
                1 => MATCH_DOMAIN,
                2 => MATCH_REGEX,
                _ => MATCH_HOST,
            };
            Some(Uri {
                rule: Some(rule),
                uri: Some(url),
            })
        })
        .collect()
}

fn custom_field(name: &str, value: &Value) -> Option<(String, String, bool)> {
    name.strip_prefix("custom.")?;
    match value.clone().fields().ok()? {
        [Value::Text(label), Value::Text(value), Value::Uint(hidden)] => {
            Some((label, value, hidden == 1))
        }
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use vault_model::ClockSource;

    use super::*;
    use crate::{export_encrypted, export_plain, import, import_encrypted};

    const FILE: &str = r#"{
        "encrypted": false,
        "folders": [{"id": "f1", "name": "Work"}],
        "items": [
            {"id": "1", "folderId": "f1", "type": 1, "name": "Mail", "notes": null,
             "favorite": true, "reprompt": 0,
             "fields": [{"name": "PIN", "value": "1234", "type": 1}],
             "login": {"username": "ada", "password": "secret", "totp": null, "uris": [
                {"match": null, "uri": "https://mail.example.org"},
                {"match": 0, "uri": "https://example.org"},
                {"match": 4, "uri": ".*"}
             ]}},
            {"type": 3, "name": "Visa", "card": {"number": "4111", "expYear": "2030"}},
            {"type": 4, "name": "Me", "identity": {"firstName": "Ada", "ssn": "1"}},
            {"type": 99, "name": "From the future"}
        ]
    }"#;

    fn items(drafts: &[Draft]) -> Vec<Item> {
        let mut clock = ClockSource::new([1; 16]);
        let to_item = |draft: &Draft| {
            let mut item = Item::new();
            for (name, value) in &draft.fields {
                item.set(name, value.clone(), clock.tick(1).unwrap())
                    .unwrap();
            }
            item
        };
        drafts.iter().map(to_item).collect()
    }

    /// Fields without their random names.
    fn normalized(drafts: &[Draft]) -> Vec<Vec<(String, Value)>> {
        let normalize = |draft: &Draft| {
            let mut fields = draft.fields.clone();
            for (name, _) in &mut fields {
                if name.starts_with("url.") || name.starts_with("custom.") {
                    name.truncate(4);
                }
            }
            fields.sort_by_key(|(name, value)| (name.clone(), value.encode()));
            fields
        };
        drafts.iter().map(normalize).collect()
    }

    #[test]
    fn exports_can_be_imported_again() {
        let first = import(FILE.as_bytes()).unwrap();
        assert_eq!((first.drafts.len(), first.skipped), (3, 1));
        let items = items(&first.drafts);
        assert_eq!(items[0].text("password"), Some("secret"));
        assert_eq!(uris(&items[0]).len(), 2);
        assert_eq!(items[1].text("cc-number"), Some("4111"));
        assert!(items[0].get("tag.Work").is_some());

        let second = import(&export_plain(items.iter()).unwrap()).unwrap();
        assert_eq!(normalized(&second.drafts), normalized(&first.drafts));

        let encrypted = export_encrypted(items.iter(), "export password").unwrap();
        assert!(matches!(import(&encrypted), Err(Error::Encrypted)));
        assert!(matches!(
            import_encrypted(&encrypted, "wrong"),
            Err(Error::WrongPassword)
        ));
        let third = import_encrypted(&encrypted, "export password").unwrap();
        assert_eq!(normalized(&third.drafts), normalized(&first.drafts));
    }

    #[test]
    fn passkeys_survive_export_and_import() {
        let mut draft = Draft::new("login", "Mail");
        let mut passkey = Passkey::create("example.org", "ada", b"1", 1_700_000_000_123).unwrap();
        draft.passkey(&passkey);
        let fields = draft.fields.len();
        draft.passkey(&passkey);
        assert_eq!(draft.fields.len(), fields);
        passkey.credential_id.truncate(16);
        draft.passkey(&passkey);
        let export = export_plain(items(std::slice::from_ref(&draft)).iter()).unwrap();
        let import = import(&export).unwrap();
        assert_eq!(normalized(&import.drafts), normalized(&[draft]));

        let text = String::from_utf8(export.to_vec()).unwrap();
        assert!(text.contains("\"2023-11-14T22:13:20.123Z\""));
        let damaged = text.replace("\"keyValue\": \"", "\"keyValue\": \"AAAA");
        let import = super::read(damaged.as_bytes()).unwrap();
        assert_eq!((import.drafts.len(), import.skipped), (1, 2));
    }

    #[test]
    fn unusable_files_are_rejected() {
        assert!(matches!(
            import(br#"{"encrypted": true, "data": "x"}"#),
            Err(Error::Encrypted)
        ));
        assert!(matches!(import(b"{}"), Err(Error::UnknownFormat)));
        assert!(matches!(import(b"{"), Err(Error::Damaged(_))));
        assert!(matches!(import(b" "), Err(Error::UnknownFormat)));
    }
}
