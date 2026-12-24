#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use vault_client::RegistrationMode;
use vault_ffi::{
    Account, Field, FieldValue, PasswordKind, Reader, Session, UrlRule, VaultError, account_exists,
    new_emergency_kit, one_time_code,
};
use vault_server::{App, Config, Database};

fn text(name: &str, text: &str) -> Field {
    Field {
        name: name.into(),
        value: FieldValue::Text { text: text.into() },
    }
}

#[test]
fn items_survive_the_way_through_the_bindings() {
    let directory = tempfile::tempdir().unwrap();
    let config = Config {
        registration: RegistrationMode::Open,
        behind_proxy: false,
        storage_limit: 0,
        sso_issuers: Vec::new(),
        push_relay: None,
    };
    let database = Database::open(&directory.path().join("server.db")).unwrap();
    let app = App::new(database, config).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    runtime.spawn(vault_server::serve(app, listener));

    let path = |name: &str| directory.path().join(name).to_str().unwrap().to_owned();
    let (first, second) = (path("first"), path("second"));
    let account = Account {
        server,
        email: "ada@example.org".into(),
        password: "correct horse battery staple".into(),
    };
    assert!(!account_exists(&first).unwrap());
    let kit = new_emergency_kit().unwrap();
    let session = Session::register(
        &first,
        account.clone(),
        PasswordKind::Master,
        kit.clone(),
        None,
    )
    .unwrap();
    assert!(account_exists(&first).unwrap());

    let home = session.snapshot().vaults[0].id.clone();
    let url = Field {
        name: "url.1".into(),
        value: FieldValue::Url {
            url: "https://example.org".into(),
            rule: UrlRule::Domain,
        },
    };
    let fields = vec![
        text("type", "login"),
        text("title", "Mail"),
        text("username", "ada"),
        url.clone(),
    ];
    let id = session.save_item(&home, None, fields, vec![]).unwrap();
    let removed = vec!["username".into(), "never there".into()];
    session
        .save_item(&home, Some(id.clone()), vec![text("notes", "x")], removed)
        .unwrap();
    session.sync().unwrap();

    let other = Session::sign_in(&second, account.clone(), &kit.secret_key).unwrap();
    let item = other.snapshot().items.remove(0);
    assert_eq!((item.title.as_str(), item.kind.as_str()), ("Mail", "login"));
    assert_eq!(item.fields, [text("notes", "x"), url]);
    assert_eq!(other.snapshot().devices.len(), 2);

    other.delete_item(&home, &id).unwrap();
    assert!(other.snapshot().items[0].deleted_at.is_some());
    other.restore_item(&home, &id).unwrap();
    assert!(other.snapshot().items[0].deleted_at.is_none());

    drop(session);
    let wrong = Session::unlock(&first, "wrong");
    assert!(matches!(wrong, Err(VaultError::WrongPassword)));
    let session = Session::unlock(&first, &account.password).unwrap();
    assert_eq!(session.snapshot().items.len(), 1);
    let key = session.create_quick_key().unwrap();
    let reader = Reader::unlock_quick(&first, key).unwrap();
    assert_eq!(reader.snapshot().items.len(), 1);
    assert!(matches!(
        Reader::unlock_quick(&first, vec![0; 32]),
        Err(VaultError::WrongPassword)
    ));

    let created = reader
        .create_passkey(
            "example.org",
            "ada",
            vec![1],
            Some(home.clone()),
            Some(id.clone()),
        )
        .unwrap();
    let sign = |rp_id: &str| reader.use_passkey(created.credential_id.clone(), rp_id, vec![0; 32]);
    assert_eq!(sign("example.org").unwrap().user_handle, [1]);
    assert!(matches!(sign("example.com"), Err(VaultError::NotFound)));
    session.sync().unwrap();
    let mut fields = session.snapshot().items.remove(0).fields;
    let passkey = fields
        .iter()
        .find(|f| matches!(f.value, FieldValue::Passkey { .. }))
        .unwrap()
        .name
        .clone();
    // Apps send all fields back when they save an item.
    fields.push(text("username", "ada"));
    session
        .save_item(&home, Some(id.clone()), fields.clone(), vec![])
        .unwrap();
    assert_eq!(session.snapshot().items[0].fields.len(), fields.len());
    session
        .save_item(&home, Some(id.clone()), vec![], vec![passkey])
        .unwrap();
    assert_eq!(session.snapshot().items[0].fields.len(), fields.len() - 1);

    assert!(matches!(
        session.delete_item("zz", &id),
        Err(VaultError::NotFound)
    ));
    session.remove_from_device().unwrap();
    assert!(!account_exists(&first).unwrap());
}

#[test]
fn one_time_codes_show_the_remaining_time() {
    let code = one_time_code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59).unwrap();
    assert_eq!((code.code.as_str(), code.remaining_seconds), ("287082", 1));
    assert!(one_time_code("not base32!", 0).is_err());
}
